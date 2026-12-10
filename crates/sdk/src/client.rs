use crate::ops::{CLIENT_TIMEOUT, ProvisioningClient, SdkError, random_nonce};
use async_trait::async_trait;
use netprov_protocol::*;
use tokio::io::{AsyncRead, AsyncWrite};

/// Client for the TCP lane: the same session as BLE, over an encrypted
/// stream (see `netprov_protocol::transport`).
pub struct TcpClient<IO> {
    stream: NoiseStream<IO>,
    next_id: u16,
    authenticated: bool,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> TcpClient<IO> {
    /// Runs the PSK-keyed encryption handshake over `io`. Call
    /// [`ProvisioningClient::authenticate`] next, as on BLE.
    pub async fn connect(io: IO, psk: &Psk) -> Result<Self, SdkError> {
        let stream = tokio::time::timeout(CLIENT_TIMEOUT, NoiseStream::connect(io, psk))
            .await
            .map_err(|_| SdkError::Timeout(CLIENT_TIMEOUT))?
            .map_err(|e| match e {
                // The server hangs up on a handshake it cannot decrypt: our
                // PSK is wrong (or this host is locked out).
                TransportError::Io(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                    ) =>
                {
                    SdkError::AuthFailed
                }
                // Its reply didn't decrypt: it doesn't hold our PSK.
                TransportError::Noise(_) => SdkError::ServerAuthFailed,
                e => e.into(),
            })?;
        Ok(Self {
            stream,
            next_id: 1,
            authenticated: false,
        })
    }

    async fn send(&mut self, env: Envelope) -> Result<(), SdkError> {
        let bytes = encode(&env)?;
        self.stream.send(&bytes).await?;
        Ok(())
    }

    async fn recv(&mut self) -> Result<Envelope, SdkError> {
        let bytes = self.stream.recv().await?;
        Ok(decode(&bytes)?)
    }
}

impl<IO> TcpClient<IO>
where
    IO: AsyncRead + AsyncWrite + Send + Unpin,
{
    pub async fn authenticate(&mut self, psk: Psk) -> Result<(), SdkError> {
        <Self as ProvisioningClient>::authenticate(self, psk).await
    }

    pub async fn request(&mut self, op: Op) -> Result<OpResult, SdkError> {
        <Self as ProvisioningClient>::request(self, op).await
    }
}

#[async_trait]
impl<IO> ProvisioningClient for TcpClient<IO>
where
    IO: AsyncRead + AsyncWrite + Send + Unpin,
{
    async fn authenticate(&mut self, psk: Psk) -> Result<(), SdkError> {
        // `recv()` blocks forever on a silent peer, so bound the whole
        // exchange with the client deadline.
        tokio::time::timeout(CLIENT_TIMEOUT, async {
            self.send(Envelope::NonceRequest).await?;
            let nonce = match self.recv().await? {
                Envelope::NonceReply(bytes) => {
                    if bytes.len() != NONCE_LEN {
                        return Err(SdkError::UnexpectedMessage("nonce length"));
                    }
                    let mut n = [0u8; NONCE_LEN];
                    n.copy_from_slice(&bytes);
                    n
                }
                Envelope::AuthFail => return Err(SdkError::AuthFailed),
                Envelope::AuthRateLimited {
                    retry_after_seconds,
                } => {
                    return Err(SdkError::RateLimited {
                        retry_after_seconds: Some(retry_after_seconds),
                    });
                }
                _ => return Err(SdkError::UnexpectedMessage("expected NonceReply")),
            };
            let client_nonce = random_nonce();
            let tag = client_tag(&psk, &nonce, &client_nonce);
            self.send(Envelope::AuthSubmit(
                auth_payload(&client_nonce, &tag).to_vec(),
            ))
            .await?;
            match self.recv().await? {
                // The server's tag proves it holds the PSK too. Without this
                // check an impersonating peer would collect whatever the
                // caller sends next, Wi-Fi credentials included.
                Envelope::AuthOk(server) => {
                    if !verify_server_tag(&psk, &nonce, &client_nonce, &server) {
                        return Err(SdkError::ServerAuthFailed);
                    }
                    self.authenticated = true;
                    Ok(())
                }
                Envelope::AuthFail => Err(SdkError::AuthFailed),
                Envelope::AuthRateLimited {
                    retry_after_seconds,
                } => Err(SdkError::RateLimited {
                    retry_after_seconds: Some(retry_after_seconds),
                }),
                _ => Err(SdkError::UnexpectedMessage("expected AuthOk/AuthFail")),
            }
        })
        .await
        .map_err(|_| SdkError::Timeout(CLIENT_TIMEOUT))?
    }

    async fn request(&mut self, op: Op) -> Result<OpResult, SdkError> {
        tokio::time::timeout(CLIENT_TIMEOUT, async {
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(1);
            self.send(Envelope::Req(Request { request_id: id, op }))
                .await?;
            match self.recv().await? {
                Envelope::Resp(resp) => {
                    if resp.request_id != id {
                        return Err(SdkError::IdMismatch {
                            expected: id,
                            got: resp.request_id,
                        });
                    }
                    resp.result.map_err(Into::into)
                }
                _ => Err(SdkError::UnexpectedMessage("expected Resp")),
            }
        })
        .await
        .map_err(|_| SdkError::Timeout(CLIENT_TIMEOUT))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Connects to a peer that completes the encryption handshake and then
    /// says nothing. The server stream is returned so it stays open: the
    /// client's read parks pending rather than hitting EOF.
    async fn silent_peer() -> (
        TcpClient<tokio::io::DuplexStream>,
        NoiseStream<tokio::io::DuplexStream>,
    ) {
        let psk = [0u8; PSK_LEN];
        let (client_io, server_io) = tokio::io::duplex(1024);
        let server = tokio::spawn(async move { NoiseStream::accept(server_io, &psk).await });
        let client = TcpClient::connect(client_io, &psk).await.unwrap();
        (client, server.await.unwrap().unwrap())
    }

    /// A silent peer must not hang the client forever: `request` returns
    /// `SdkError::Timeout` once the client deadline elapses. `start_paused`
    /// auto-advances virtual time to the timer, so the test is instant.
    #[tokio::test(start_paused = true)]
    async fn request_times_out_when_peer_is_silent() {
        let (mut client, _server) = silent_peer().await;

        let err = client
            .request(Op::ListInterfaces)
            .await
            .expect_err("silent peer must not resolve");
        assert!(
            matches!(err, SdkError::Timeout(_)),
            "expected Timeout, got {err:?}"
        );
    }

    /// The same deadline guards the auth handshake.
    #[tokio::test(start_paused = true)]
    async fn authenticate_times_out_when_peer_is_silent() {
        let (mut client, _server) = silent_peer().await;

        let err = client
            .authenticate([0u8; PSK_LEN])
            .await
            .expect_err("silent peer must not resolve");
        assert!(
            matches!(err, SdkError::Timeout(_)),
            "expected Timeout, got {err:?}"
        );
    }

    /// So does the encryption handshake.
    #[tokio::test(start_paused = true)]
    async fn connect_times_out_when_peer_is_silent() {
        let (client_io, _server_io) = tokio::io::duplex(1024);
        let err = TcpClient::connect(client_io, &[0u8; PSK_LEN])
            .await
            .err()
            .expect("silent peer must not resolve");
        assert!(
            matches!(err, SdkError::Timeout(_)),
            "expected Timeout, got {err:?}"
        );
    }
}
