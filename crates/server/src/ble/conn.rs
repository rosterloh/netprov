//! Per-peer state driven by GATT events.
//!
//! Owns a Session, a Reassembler for inbound request fragments, and a channel
//! to the per-peer notify writer. All four GATT callbacks for this peer close
//! over an Arc<PeerSession>.

use crate::facade::NetworkFacade;
use crate::rate_limit::RateLimiter;
use crate::session::{AuthOutcome, Session, dispatch};
use netprov_protocol::{
    AUTH_PAYLOAD_LEN, BoundedString, FRAME_HEADER_LEN, InfoPayload, MAX_FRAME_LEN,
    MAX_MESSAGE_SIZE, PROTOCOL_VERSION, PSK_LEN, ProtocolError, Reassembler, Request, Response,
    SUPPORTED_OPS_ALL, decode_request, encode_response, fragment, parse_frame,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

/// Bytes that need to be written out on the Request/Response notify stream,
/// tagged with the id of the peer that produced them. Producer:
/// PeerSession::on_request dispatch. Consumer: the notify-io writer owned by
/// run_ble_server(). The tag lets the writer drop frames from a peer that has
/// since departed instead of leaking them onto the next peer's stream (see
/// run_ble_server and issue #13).
///
/// Bounded so a peer that keeps requesting but stops draining notifications
/// cannot make the daemon buffer without limit; filling it drops that peer's
/// session (#79).
pub type NotifyTx = mpsc::Sender<(String, Vec<u8>)>;
pub type NotifyRx = mpsc::Receiver<(String, Vec<u8>)>;

/// Notify queue depth: enough frames for one maximum-size message at the
/// 20-byte BLE value floor (23-byte ATT MTU minus the 3-byte ATT header).
pub const NOTIFY_QUEUE_FRAMES: usize =
    MAX_MESSAGE_SIZE.div_ceil(netprov_protocol::MIN_VALUE_LEN - FRAME_HEADER_LEN);

/// Time-write outcome, mirroring `AuthOutcome`'s separation of *why* a
/// privileged write was refused (the same reasoning as #18, applied to the
/// clock): the GATT layer maps each variant to a distinct ATT error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimeSetError {
    /// No authenticated session for this peer — the same bar `on_request`
    /// enforces. Setting a device's clock can silently expire or revive
    /// certificates, so link-layer encryption alone is not enough.
    NotAuthenticated,
    /// The 10-byte CTS value failed to parse.
    Malformed(String),
    /// Parsed, but outside the plausible window.
    OutOfClamp,
    /// The clock facade (timedated) refused or failed the write.
    ClockFailed(String),
}

/// Lower bound of the sanity clamp: a hardcoded date comfortably before this
/// release, bumped at each release. A device with no working clock always
/// starts before this instant, so any write below it is implausible; the
/// upper bound is `CLAMP_WINDOW_SECS` past it rather than "now" because the
/// device's own clock is exactly what cannot be trusted here.
const CLAMP_LOWER_BOUND_UNIX_SECS: i64 = 1_735_689_600; // 2025-01-01T00:00:00Z
const CLAMP_WINDOW_SECS: i64 = 10 * 365 * 24 * 3600; // ~10 years

fn time_in_clamp(unix_secs: i64) -> bool {
    (CLAMP_LOWER_BOUND_UNIX_SECS..=CLAMP_LOWER_BOUND_UNIX_SECS + CLAMP_WINDOW_SECS)
        .contains(&unix_secs)
}

/// The server's own wall clock, in Unix seconds. A free function (like
/// `info_payload`) because the CurrentTime *read* is unauthenticated and
/// stateless — see `server.rs`'s `on_time_read` closure.
pub fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// The Info characteristic's payload: constant for a given model.
///
/// A free function because Info is served without a session. Reading it used
/// to mint (and so evict) one, which let any device in radio range end an
/// operator's authenticated session with a single unencrypted read (#14).
pub fn info_payload(model: &str) -> Vec<u8> {
    let payload = InfoPayload {
        protocol_version: PROTOCOL_VERSION,
        supported_ops: SUPPORTED_OPS_ALL,
        model: model.to_string(),
    };
    let mut bytes = Vec::with_capacity(64);
    ciborium::into_writer(&payload, &mut bytes).expect("InfoPayload encodes");
    bytes
}

pub struct PeerSession<F: NetworkFacade> {
    /// Id of the peer this session serves (its BLE address, debug-formatted).
    /// Frames pushed to `notify_tx` are tagged with this so the notify writer
    /// can attribute — and drop — frames from a peer that has since departed.
    pub peer_id: String,
    pub session: Mutex<Session<F>>,
    pub reassembler: Mutex<Reassembler>,
    pub notify_tx: NotifyTx,
    pub model: String,
    /// Notify-side fragment ceiling, set to `notify_value_len` of the
    /// `CharacteristicWriter`'s ATT MTU once the peer subscribes.
    /// Defaults to `MAX_FRAME_LEN` so a response dispatched before subscribe
    /// completes still fragments to a safe ceiling.
    pub mtu: AtomicUsize,
    /// The server's auth tag for this session, published on the AuthResponse
    /// characteristic's read once the peer's own tag has verified. `None`
    /// until then, and cleared on any failed attempt.
    server_tag: Mutex<Option<netprov_protocol::Tag>>,
    /// Handles to in-flight dispatch tasks plus a "closed" flag, guarded by a
    /// single lock so `on_request`'s spawn-then-push can never race past
    /// `abort_handles`'s set-then-drain. Without this, a write arriving via
    /// the independent `CharacteristicWriteMethod::Fun` closure (gatt.rs)
    /// could push a new handle after `abort_handles` has already drained the
    /// vec, leaving it un-abortable and able to leak a late response onto
    /// the shared notify channel for the *next* peer.
    dispatch_state: Mutex<DispatchState>,
}

struct DispatchState {
    closed: bool,
    handles: Vec<JoinHandle<()>>,
}

impl<F: NetworkFacade + 'static> PeerSession<F> {
    pub fn new(
        psk: [u8; PSK_LEN],
        peer_id: String,
        facade: Arc<F>,
        rate_limiter: Arc<RateLimiter>,
        model: String,
        notify_tx: NotifyTx,
    ) -> Arc<Self> {
        Arc::new(Self {
            peer_id: peer_id.clone(),
            session: Mutex::new(Session::new(psk, peer_id, facade, rate_limiter)),
            reassembler: Mutex::new(Reassembler::new(MAX_MESSAGE_SIZE)),
            notify_tx,
            model,
            mtu: AtomicUsize::new(MAX_FRAME_LEN),
            server_tag: Mutex::new(None),
            dispatch_state: Mutex::new(DispatchState {
                closed: false,
                handles: Vec::new(),
            }),
        })
    }

    /// Sets the notify fragment ceiling, called once the peer subscribes and
    /// the writer's negotiated MTU is known.
    pub fn set_mtu(&self, mtu: usize) {
        self.mtu.store(mtu, Ordering::Relaxed);
    }

    /// Info read handler — unauthenticated. Encodes a CBOR InfoPayload.
    pub fn on_info(&self) -> Vec<u8> {
        info_payload(&self.model)
    }

    /// ChallengeNonce read handler — generates fresh nonce, invalidates any prior.
    pub fn on_nonce(&self) -> Vec<u8> {
        self.session.lock().unwrap().issue_nonce().to_vec()
    }

    /// AuthResponse write handler. On success it stashes the server's own tag
    /// for the peer to read back from the same characteristic (see
    /// [`Self::on_auth_read`]).
    ///
    /// The outcome is returned rather than a bare bool so the GATT layer can
    /// answer a locked-out peer with a different ATT error than a wrong key
    /// (#18).
    pub fn on_auth(&self, payload: Vec<u8>) -> AuthOutcome {
        if payload.len() != AUTH_PAYLOAD_LEN {
            *self.server_tag.lock().unwrap() = None;
            return AuthOutcome::BadTag;
        }
        let outcome = self.session.lock().unwrap().submit_auth(&payload);
        *self.server_tag.lock().unwrap() = match &outcome {
            AuthOutcome::Ok(tag) => Some(*tag),
            _ => None,
        };
        outcome
    }

    /// AuthResponse read handler — the server's proof that it holds the PSK.
    ///
    /// Only ever populated after a client tag verified, so an unauthenticated
    /// peer reading this learns nothing.
    pub fn on_auth_read(&self) -> Option<Vec<u8>> {
        self.server_tag
            .lock()
            .unwrap()
            .as_ref()
            .map(|tag| tag.to_vec())
    }

    /// CurrentTime write handler — sets the system clock via `clock`, gated
    /// on this peer already holding an authenticated session.
    ///
    /// Unlike `on_request`, this does not check `dispatch_state.closed`: it
    /// makes no async dispatch that could race a concurrent `abort_handles()`
    /// call (no spawned task, no handle to leak) — it runs synchronously
    /// against the clock within this single GATT write closure invocation,
    /// so there is nothing for a `closed` check to protect against.
    pub async fn on_set_time(
        &self,
        value: &[u8],
        clock: &dyn crate::clock::ClockFacade,
    ) -> Result<(), TimeSetError> {
        if self.is_closed() || !self.session.lock().unwrap().is_authenticated() {
            warn!("dropping time write from unauthenticated peer");
            return Err(TimeSetError::NotAuthenticated);
        }
        let unix_secs = netprov_protocol::decode_current_time(value)
            .map_err(|e| TimeSetError::Malformed(e.to_string()))?;
        if !time_in_clamp(unix_secs) {
            warn!(unix_secs, "rejecting implausible time write");
            return Err(TimeSetError::OutOfClamp);
        }
        clock
            .set_time(unix_secs)
            .await
            .map_err(|e| TimeSetError::ClockFailed(e.0))
    }

    /// Aborts all in-flight dispatch tasks and marks the session closed so
    /// any `on_request` call still in flight (racing this call via the
    /// separate GATT write closure) aborts its own handle instead of
    /// pushing it where it would never be seen again. Called when the peer
    /// session ends (disconnect/resubscribe) so no stray task lingers past
    /// the connection it was serving.
    /// True once the session was torn down — by disconnect or by overflowing
    /// the notify queue. A closed session runs nothing more and is replaced
    /// by a fresh, unauthenticated one on the peer's next handshake.
    pub fn is_closed(&self) -> bool {
        self.dispatch_state.lock().unwrap().closed
    }

    pub fn abort_handles(&self) {
        let mut state = self.dispatch_state.lock().unwrap();
        state.closed = true;
        for h in state.handles.drain(..) {
            h.abort();
        }
    }

    /// Request write handler — reassembles fragments, dispatches complete
    /// messages, emits fragmented responses back via notify_tx.
    pub fn on_request(self: &Arc<Self>, value: Vec<u8>) {
        if self.is_closed() {
            debug!("dropping request frame for a closed session");
            return;
        }
        if !self.session.lock().unwrap().is_authenticated() {
            warn!("dropping request frame from unauthenticated peer");
            return;
        }
        let parsed = match parse_frame(&value) {
            Ok(f) => f,
            Err(e) => {
                // A frame we can't parse carries no recoverable request_id,
                // so there is no id to address a reply to. The client's
                // request timeout is the only backstop here.
                warn!(error = ?e, "rejected malformed frame");
                return;
            }
        };
        // From here the request_id is known, so every failure below is
        // answered with an error Response addressed to it rather than
        // silently dropped — a dropped reply is indistinguishable from a
        // slow op and hangs the client until its timeout.
        let request_id = parsed.request_id;
        let complete = match self.reassembler.lock().unwrap().push(parsed) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return,
            Err(e) => {
                warn!(error = ?e, "reassembler rejected frame");
                self.emit_response(Response {
                    request_id,
                    result: Err(ProtocolError::InvalidArgument {
                        reason: BoundedString::truncated(format!("malformed request framing: {e}")),
                    }),
                });
                return;
            }
        };
        let req: Request = match decode_request(&complete) {
            Ok(r) => r,
            Err(e) => {
                warn!(error = ?e, "rejected malformed request");
                self.emit_response(Response {
                    request_id,
                    result: Err(ProtocolError::InvalidArgument {
                        reason: BoundedString::truncated(format!("undecodable request: {e}")),
                    }),
                });
                return;
            }
        };

        // Extract the data we need under the lock, then drop it before awaiting.
        let (facade, authed) = {
            let s = self.session.lock().unwrap();
            (s.facade_clone(), s.is_authenticated())
        };

        let this = self.clone();
        let handle = tokio::spawn(async move {
            let resp = if !authed {
                Response {
                    request_id: req.request_id,
                    result: Err(ProtocolError::NotAuthenticated),
                }
            } else {
                dispatch(&*facade, req).await
            };
            this.emit_response(resp);
        });
        let mut state = self.dispatch_state.lock().unwrap();
        if state.closed {
            // Lost the race with abort_handles: this session has already
            // been torn down, so don't let the new task linger unseen.
            handle.abort();
            return;
        }
        state.handles.retain(|h| !h.is_finished());
        state.handles.push(handle);
    }

    /// Encodes `resp`, fragments it to the peer's negotiated notify MTU
    /// (falling back to `MAX_FRAME_LEN` until subscribe sets it), and sends
    /// the frames on the notify channel.
    ///
    /// If `encode_response` fails the size check — e.g. an oversized
    /// dispatch result such as a large WifiScan — the response is replaced
    /// by a small, bounded `Internal` error carrying the same `request_id`.
    /// That substitute cannot itself exceed the limit, so the peer always
    /// receives a reply addressed to its request rather than hanging.
    fn emit_response(&self, resp: Response) {
        let request_id = resp.request_id;
        let bytes = match encode_response(&resp) {
            Ok(b) => b,
            Err(e) => {
                warn!(error = ?e, "failed to encode response; substituting Internal error");
                let fallback = Response {
                    request_id,
                    result: Err(ProtocolError::Internal {
                        message: BoundedString::truncated("response too large to encode"),
                    }),
                };
                encode_response(&fallback)
                    .expect("bounded Internal error response always encodes within the size limit")
            }
        };
        let max_fragment = self.mtu.load(Ordering::Relaxed);
        for f in fragment(request_id, &bytes, max_fragment) {
            // Tag each frame with this peer's id so the notify writer only
            // delivers it while this peer is still the active subscriber.
            match self.notify_tx.try_send((self.peer_id.clone(), f)) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    // Never block: the queue is shared, so a slow peer must
                    // not wedge the next one. Same treatment as a silent
                    // disconnect (#13).
                    warn!(peer = %self.peer_id, "notify queue full; dropping slow peer's session");
                    self.abort_handles();
                    return;
                }
                Err(TrySendError::Closed(_)) => {
                    debug!("notify channel closed");
                    return;
                }
            }
        }
    }
}

#[cfg(all(test, feature = "mock"))]
mod tests {
    use super::*;
    use crate::facade_mock::MockFacade;
    use crate::rate_limit::RateLimiter;
    use netprov_protocol::{
        FRAME_HEADER_LEN, NONCE_LEN, Op, Request, auth_payload, client_tag, decode_response,
        encode_request, fragment, verify_server_tag,
    };

    fn new_peer() -> (Arc<PeerSession<MockFacade>>, NotifyRx) {
        new_peer_with_queue(NOTIFY_QUEUE_FRAMES)
    }

    fn new_peer_with_queue(frames: usize) -> (Arc<PeerSession<MockFacade>>, NotifyRx) {
        let (notify_tx, notify_rx) = mpsc::channel(frames);
        let peer = PeerSession::new(
            [0x11u8; PSK_LEN],
            "peer".into(),
            Arc::new(MockFacade::new()),
            Arc::new(RateLimiter::with_defaults()),
            "test-model".into(),
            notify_tx,
        );
        (peer, notify_rx)
    }

    /// Drives the shared-PSK auth handshake so the peer is authenticated,
    /// mirroring what a real client does before writing requests.
    fn authenticate(peer: &Arc<PeerSession<MockFacade>>) {
        let nonce_bytes = peer.on_nonce();
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&nonce_bytes);
        let psk = [0x11u8; PSK_LEN];
        let client_nonce = [0x77u8; NONCE_LEN];
        let payload = auth_payload(&client_nonce, &client_tag(&psk, &nonce, &client_nonce));
        assert!(matches!(peer.on_auth(payload.to_vec()), AuthOutcome::Ok(_)));
        // The server's proof must be published for the peer to read back, and
        // must verify — the client refuses the session otherwise.
        let server = peer.on_auth_read().expect("server tag published");
        assert!(verify_server_tag(&psk, &nonce, &client_nonce, &server));
    }

    /// A failed attempt must not leave a readable server tag behind, or a peer
    /// with the wrong PSK could still be told "this is the real device".
    #[test]
    fn failed_auth_publishes_no_server_tag() {
        let (peer, _rx) = new_peer();
        let nonce_bytes = peer.on_nonce();
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&nonce_bytes);
        let client_nonce = [0x77u8; NONCE_LEN];
        let wrong = auth_payload(
            &client_nonce,
            &client_tag(&[0xEEu8; PSK_LEN], &nonce, &client_nonce),
        );
        assert_eq!(peer.on_auth(wrong.to_vec()), AuthOutcome::BadTag);
        assert!(peer.on_auth_read().is_none());
    }

    /// Reading the server tag before any write must yield nothing.
    #[test]
    fn no_server_tag_before_auth() {
        let (peer, _rx) = new_peer();
        assert!(peer.on_auth_read().is_none());
    }

    /// Drains the notify channel and reassembles the single response the
    /// server emitted, panicking if none arrived.
    fn recv_response(notify_rx: &mut NotifyRx) -> Response {
        let mut reassembler = Reassembler::new(MAX_MESSAGE_SIZE);
        while let Ok((_peer_id, frame)) = notify_rx.try_recv() {
            let parsed = parse_frame(&frame).expect("notify frame parses");
            if let Some(msg) = reassembler.push(parsed).expect("notify frames reassemble") {
                return decode_response(&msg).expect("response decodes");
            }
        }
        panic!("server produced no response");
    }

    /// A peer that lets the notify queue fill is dropped rather than
    /// buffered without limit, and its session runs nothing more (#79).
    #[tokio::test]
    async fn full_notify_queue_drops_the_peer() {
        let (peer, mut notify_rx) = new_peer_with_queue(2);
        authenticate(&peer);
        // A small fragment ceiling makes one reply need more than 2 frames.
        peer.set_mtu(FRAME_HEADER_LEN + 4);
        peer.emit_response(Response {
            request_id: 1,
            result: Err(ProtocolError::Internal {
                message: BoundedString::truncated("long enough to need several frames"),
            }),
        });
        assert!(peer.is_closed(), "overflow must close the session");

        while notify_rx.try_recv().is_ok() {}
        let req = encode_request(&Request {
            request_id: 2,
            op: Op::ListInterfaces,
        })
        .unwrap();
        for f in fragment(2, &req, MAX_FRAME_LEN) {
            peer.on_request(f);
        }
        tokio::task::yield_now().await;
        assert!(
            notify_rx.try_recv().is_err(),
            "closed session must not answer"
        );
    }

    /// A multi-fragment reply at a real ATT MTU must fit BlueZ's per-notify
    /// value limit (MTU−3, 512 cap) and still reassemble (#77).
    #[test]
    fn multi_fragment_reply_fits_notify_value_len() {
        use netprov_protocol::{OpResult, Security, WifiNetwork, notify_value_len};
        let networks: Vec<WifiNetwork> = (0..40)
            .map(|i| WifiNetwork {
                ssid: format!("network-{i:02}-with-a-long-ssid"),
                signal: Some(50),
                security: Some(Security::Wpa2Psk),
                bssid: format!("de:ad:be:ef:00:{i:02x}"),
            })
            .collect();
        for att_mtu in [247, 517] {
            let (peer, mut notify_rx) = new_peer();
            let limit = notify_value_len(att_mtu);
            peer.set_mtu(limit);
            peer.emit_response(Response {
                request_id: 7,
                result: Ok(OpResult::WifiNetworks(networks.clone())),
            });
            let frames: Vec<_> = std::iter::from_fn(|| notify_rx.try_recv().ok()).collect();
            assert!(
                frames.len() > 1,
                "reply must span fragments at MTU {att_mtu}"
            );
            assert!(frames.iter().all(|(_, f)| f.len() <= limit));
            let mut reassembler = Reassembler::new(MAX_MESSAGE_SIZE);
            let msg = frames
                .into_iter()
                .find_map(|(_, f)| reassembler.push(parse_frame(&f).unwrap()).unwrap())
                .expect("reply reassembles");
            let resp = decode_response(&msg).unwrap();
            assert_eq!(resp.result, Ok(OpResult::WifiNetworks(networks.clone())));
        }
    }

    /// A well-framed but undecodable request (valid framing, garbage CBOR)
    /// must draw an error Response addressed to the frame's request_id
    /// rather than being silently dropped — otherwise the client hangs.
    #[tokio::test]
    async fn undecodable_request_gets_error_response() {
        let (peer, mut notify_rx) = new_peer();
        authenticate(&peer);

        let request_id = 0x2a;
        // 0xff is a CBOR "break" stop code, invalid as a top-level item, so
        // decode_request rejects the reassembled payload.
        for f in fragment(request_id, &[0xffu8; 8], MAX_FRAME_LEN) {
            peer.on_request(f);
        }

        let resp = recv_response(&mut notify_rx);
        assert_eq!(resp.request_id, request_id);
        assert!(
            matches!(resp.result, Err(ProtocolError::InvalidArgument { .. })),
            "undecodable request must map to InvalidArgument, got {:?}",
            resp.result
        );
    }

    /// A frame the reassembler rejects (here: one more concurrent partial
    /// than allowed) must also draw an error Response instead of a drop.
    #[tokio::test]
    async fn reassembler_rejection_gets_error_response() {
        let (peer, mut notify_rx) = new_peer();
        authenticate(&peer);

        // Open `max_partials` distinct never-completed messages by sending a
        // single non-FIN fragment of a 2-frame message for each request_id.
        // A small MTU forces >1 fragment so the first is non-FIN.
        let payload = [0u8; 32];
        let mtu = FRAME_HEADER_LEN + 16;
        for rid in 0..4u16 {
            let first = fragment(rid, &payload, mtu).remove(0);
            peer.on_request(first);
        }
        assert!(
            notify_rx.try_recv().is_err(),
            "unfinished partials must not yet produce any response"
        );

        // The 5th distinct request_id trips TooManyPartials.
        let rejected_id = 99;
        let first = fragment(rejected_id, &payload, mtu).remove(0);
        peer.on_request(first);

        let resp = recv_response(&mut notify_rx);
        assert_eq!(resp.request_id, rejected_id);
        assert!(
            matches!(resp.result, Err(ProtocolError::InvalidArgument { .. })),
            "reassembler rejection must map to InvalidArgument, got {:?}",
            resp.result
        );
    }

    /// A request frame from an unauthenticated peer must be dropped before
    /// it ever reaches the reassembler, and must not produce a response.
    #[tokio::test]
    async fn unauthenticated_request_leaves_no_reassembler_state() {
        let (peer, mut notify_rx) = new_peer();
        assert!(!peer.session.lock().unwrap().is_authenticated());

        let req = Request {
            request_id: 1,
            op: Op::ListInterfaces,
        };
        let bytes = encode_request(&req).unwrap();
        for f in fragment(req.request_id, &bytes, MAX_FRAME_LEN) {
            peer.on_request(f);
        }

        assert_eq!(
            peer.reassembler.lock().unwrap().partial_count(),
            0,
            "unauthenticated frame must not create reassembler state"
        );
        assert!(
            notify_rx.try_recv().is_err(),
            "unauthenticated request must not produce a response"
        );
    }

    /// Regression test for the abort_handles/on_request race: a write that
    /// arrives via the independent GATT write closure (gatt.rs) *after*
    /// abort_handles has already closed the session (the disconnect path in
    /// server.rs) must not spawn a task that lingers unseen — it must abort
    /// its own handle instead of pushing it. Without the `closed` flag
    /// serialized under the same lock as the handle vec, this stray task
    /// could later deliver a response frame to whichever peer connects next
    /// on the shared notify channel.
    #[tokio::test]
    async fn request_after_abort_handles_does_not_leak_a_task() {
        let (peer, mut notify_rx) = new_peer();

        // Authenticate, as a real client would before writing a request.
        authenticate(&peer);

        // Simulate the disconnect path: the peer session is torn down and
        // all in-flight handles aborted *before* the stray write below
        // arrives (mirrors server.rs calling peer.abort_handles() while the
        // GATT write closure still holds the same Arc<PeerSession> via
        // `current`).
        peer.abort_handles();

        let req = Request {
            request_id: 9,
            op: Op::ListInterfaces,
        };
        let bytes = encode_request(&req).unwrap();
        for f in fragment(req.request_id, &bytes, MAX_FRAME_LEN) {
            peer.on_request(f);
        }

        assert!(
            peer.dispatch_state.lock().unwrap().handles.is_empty(),
            "a request racing abort_handles must not leave a dangling handle"
        );
        assert!(
            notify_rx.try_recv().is_err(),
            "a request racing abort_handles must not deliver a response \
             onto the shared notify channel"
        );
    }

    use crate::clock_mock::MockClock;

    /// Mirrors `unauthenticated_request_leaves_no_reassembler_state`: a time
    /// write must be refused before any parsing happens, and the clock must
    /// never be touched.
    #[tokio::test]
    async fn unauthenticated_time_write_is_refused_and_clock_untouched() {
        let (peer, _rx) = new_peer();
        let clock = MockClock::new();
        let value = netprov_protocol::encode_current_time(1_735_689_600).to_vec();

        let err = peer.on_set_time(&value, &clock).await.unwrap_err();
        assert_eq!(err, TimeSetError::NotAuthenticated);
        assert!(clock.last_set_unix_secs.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn authenticated_write_reaches_the_clock() {
        let (peer, _rx) = new_peer();
        authenticate(&peer);
        let clock = MockClock::new();
        let value = netprov_protocol::encode_current_time(1_735_689_600).to_vec();

        peer.on_set_time(&value, &clock).await.unwrap();
        assert_eq!(
            *clock.last_set_unix_secs.lock().unwrap(),
            Some(1_735_689_600)
        );
    }

    #[tokio::test]
    async fn malformed_value_is_rejected_before_touching_the_clock() {
        let (peer, _rx) = new_peer();
        authenticate(&peer);
        let clock = MockClock::new();

        let err = peer.on_set_time(&[0u8; 3], &clock).await.unwrap_err();
        assert!(matches!(err, TimeSetError::Malformed(_)));
        assert!(clock.last_set_unix_secs.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn out_of_clamp_time_is_rejected() {
        let (peer, _rx) = new_peer();
        authenticate(&peer);
        let clock = MockClock::new();
        // Well before the clamp's lower bound.
        let value = netprov_protocol::encode_current_time(0).to_vec();

        let err = peer.on_set_time(&value, &clock).await.unwrap_err();
        assert_eq!(err, TimeSetError::OutOfClamp);
        assert!(clock.last_set_unix_secs.lock().unwrap().is_none());
    }
}
