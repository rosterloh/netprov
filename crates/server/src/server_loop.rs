use crate::facade::NetworkFacade;
use crate::rate_limit::{CheckResult, RateLimiter};
use crate::session::{AuthOutcome, Session};
use netprov_protocol::*;
use netprov_protocol::{NoiseStream, TransportError};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, ToSocketAddrs};
use tokio::time::timeout;
use tracing::{debug, info, warn};

#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error("decode: {0}")]
    Decode(#[from] CodecError),
}

/// The lane closes when no message arrives for this long, handshake
/// included, so an idle or half-open connection doesn't hold a task forever.
pub const IDLE_LEASE: Duration = Duration::from_secs(300);

pub struct ServerConfig {
    pub psk: Psk,
    pub peer_id: String,
}

pub async fn run_server<F, IO>(
    io: IO,
    cfg: ServerConfig,
    facade: Arc<F>,
    rate_limiter: Arc<RateLimiter>,
) -> Result<(), ServerError>
where
    F: NetworkFacade + 'static,
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let mut stream = match timeout(IDLE_LEASE, NoiseStream::accept(io, &cfg.psk)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(TransportError::Noise(_))) => {
            // Counts like a wrong HMAC tag: same peer, same lockout.
            warn!(peer = %cfg.peer_id, "noise handshake failed (wrong PSK?)");
            rate_limiter.record_failure(&cfg.peer_id);
            return Ok(());
        }
        Ok(Err(TransportError::Io(e))) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            debug!("peer closed connection during handshake");
            return Ok(());
        }
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => {
            debug!(peer = %cfg.peer_id, "handshake timed out");
            return Ok(());
        }
    };
    let mut session = Session::new(cfg.psk, cfg.peer_id.clone(), facade, rate_limiter.clone());

    loop {
        let bytes = match timeout(IDLE_LEASE, stream.recv()).await {
            Ok(Ok(b)) => b,
            Ok(Err(TransportError::Io(e))) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                debug!("peer closed connection");
                return Ok(());
            }
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {
                info!(peer = %cfg.peer_id, "idle lease expired; closing");
                return Ok(());
            }
        };
        let env: Envelope = decode(&bytes)?;

        let reply = match env {
            Envelope::NonceRequest => {
                if let CheckResult::Locked { retry_after } = rate_limiter.check(&cfg.peer_id) {
                    warn!(peer = %cfg.peer_id, retry_after_s = retry_after.as_secs(), "peer is locked out");
                    Envelope::AuthRateLimited {
                        retry_after_seconds: retry_after.as_secs().min(u32::MAX as u64) as u32,
                    }
                } else {
                    let nonce = session.issue_nonce();
                    Envelope::NonceReply(nonce.to_vec())
                }
            }
            Envelope::AuthSubmit(payload) => match session.submit_auth(&payload) {
                AuthOutcome::Ok(tag) => {
                    info!(peer = %cfg.peer_id, "authenticated");
                    Envelope::AuthOk(tag.to_vec())
                }
                AuthOutcome::BadTag => {
                    warn!(peer = %cfg.peer_id, "auth failed");
                    Envelope::AuthFail
                }
                AuthOutcome::Locked { retry_after } => {
                    warn!(peer = %cfg.peer_id, retry_after_s = retry_after.as_secs(), "peer is locked out");
                    Envelope::AuthRateLimited {
                        retry_after_seconds: retry_after.as_secs().min(u32::MAX as u64) as u32,
                    }
                }
            },
            Envelope::Req(req) => {
                let resp = session.handle_request(req).await;
                Envelope::Resp(resp)
            }
            // Client should never send these server-origin envelopes.
            Envelope::NonceReply(_)
            | Envelope::AuthOk(_)
            | Envelope::AuthFail
            | Envelope::AuthRateLimited { .. }
            | Envelope::Resp(_) => {
                warn!("client sent server-origin envelope; closing");
                return Ok(());
            }
        };

        let out = encode(&reply)?;
        stream.send(&out).await?;
    }
}

pub async fn run_tcp_server<F, A>(
    addr: A,
    psk: Psk,
    facade: Arc<F>,
    rate_limiter: Arc<RateLimiter>,
) -> anyhow::Result<()>
where
    F: NetworkFacade + 'static,
    A: ToSocketAddrs,
{
    let listener = TcpListener::bind(addr).await?;
    info!(addr = %listener.local_addr()?, "netprov tcp lane listening");
    loop {
        let (sock, peer) = listener.accept().await?;
        let facade = facade.clone();
        let rl = rate_limiter.clone();
        // Keyed by IP, not IP:port, so failed handshakes from one host
        // accumulate across reconnects.
        let peer_id = peer.ip().to_string();
        tokio::spawn(async move {
            if let Err(e) = run_server(
                sock,
                ServerConfig {
                    psk,
                    peer_id: peer_id.clone(),
                },
                facade,
                rl,
            )
            .await
            {
                warn!(peer = %peer_id, error = ?e, "session ended with error");
            }
        });
    }
}
