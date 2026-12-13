//! Encrypted message stream for the TCP lane (#78), shared by client and
//! server.
//!
//! BLE gets confidentiality from link-layer pairing. Over TCP the HMAC
//! handshake alone would leave every request (Wi-Fi passphrases included)
//! readable, and a man in the middle could relay the handshake and then read
//! the session. So the lane first runs `Noise_NNpsk0` keyed from the device
//! PSK: a peer without the PSK cannot complete it, and everything after it is
//! encrypted. The usual envelope exchange, HMAC auth included, runs inside.
//!
//! Each Noise message travels with a 2-byte big-endian length prefix.

use crate::{MAX_MESSAGE_SIZE, Psk};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const NOISE_PATTERN: &str = "Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s";
/// ChaChaPoly authentication tag appended to every transport message.
const TAG_LEN: usize = 16;
/// Largest wire message: a maximum-size envelope plus its tag. Handshake
/// messages (32-byte ephemeral key + tag) are far smaller.
const MAX_WIRE_LEN: usize = MAX_MESSAGE_SIZE + TAG_LEN;

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("message too large: {0} bytes (max {MAX_MESSAGE_SIZE})")]
    TooLarge(usize),
    /// Handshake or decryption failed: the peer does not hold the same PSK,
    /// or the stream was tampered with.
    #[error("noise: {0}")]
    Noise(#[from] snow::Error),
}

/// An established, encrypted message stream.
pub struct NoiseStream<IO> {
    io: IO,
    transport: snow::TransportState,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> NoiseStream<IO> {
    /// Client side of the handshake.
    pub async fn connect(mut io: IO, psk: &Psk) -> Result<Self, TransportError> {
        let mut hs = builder(psk)?.build_initiator()?;
        let mut buf = [0u8; 128];
        let n = hs.write_message(&[], &mut buf)?;
        write_frame(&mut io, &buf[..n]).await?;
        let reply = read_frame(&mut io).await?;
        hs.read_message(&reply, &mut buf)?;
        Ok(Self {
            io,
            transport: hs.into_transport_mode()?,
        })
    }

    /// Server side of the handshake.
    pub async fn accept(mut io: IO, psk: &Psk) -> Result<Self, TransportError> {
        let mut hs = builder(psk)?.build_responder()?;
        let mut buf = [0u8; 128];
        let hello = read_frame(&mut io).await?;
        hs.read_message(&hello, &mut buf)?;
        let n = hs.write_message(&[], &mut buf)?;
        write_frame(&mut io, &buf[..n]).await?;
        Ok(Self {
            io,
            transport: hs.into_transport_mode()?,
        })
    }

    pub async fn send(&mut self, body: &[u8]) -> Result<(), TransportError> {
        if body.len() > MAX_MESSAGE_SIZE {
            return Err(TransportError::TooLarge(body.len()));
        }
        let mut buf = vec![0u8; body.len() + TAG_LEN];
        let n = self.transport.write_message(body, &mut buf)?;
        write_frame(&mut self.io, &buf[..n]).await
    }

    pub async fn recv(&mut self) -> Result<Vec<u8>, TransportError> {
        let wire = read_frame(&mut self.io).await?;
        let mut buf = vec![0u8; wire.len()];
        let n = self.transport.read_message(&wire, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }
}

fn builder(psk: &Psk) -> Result<snow::Builder<'_>, TransportError> {
    let params = NOISE_PATTERN.parse().expect("valid Noise pattern");
    Ok(snow::Builder::new(params).psk(0, psk)?)
}

async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, bytes: &[u8]) -> Result<(), TransportError> {
    w.write_all(&(bytes.len() as u16).to_be_bytes()).await?;
    w.write_all(bytes).await?;
    w.flush().await?;
    Ok(())
}

async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Vec<u8>, TransportError> {
    let mut len_buf = [0u8; 2];
    r.read_exact(&mut len_buf).await?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len > MAX_WIRE_LEN {
        return Err(TransportError::TooLarge(len));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PSK_LEN;

    #[tokio::test]
    async fn round_trip_is_encrypted() {
        let psk = [7u8; PSK_LEN];
        let (a, b) = tokio::io::duplex(16 * 1024);
        let server = tokio::spawn(async move {
            let mut s = NoiseStream::accept(b, &psk).await.unwrap();
            let got = s.recv().await.unwrap();
            s.send(&got).await.unwrap();
        });
        let mut c = NoiseStream::connect(a, &psk).await.unwrap();
        c.send(b"secret-passphrase").await.unwrap();
        assert_eq!(c.recv().await.unwrap(), b"secret-passphrase");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn wire_does_not_carry_plaintext() {
        let psk = [7u8; PSK_LEN];
        let (a, b) = tokio::io::duplex(16 * 1024);
        let server = tokio::spawn(async move {
            let mut s = NoiseStream::accept(b, &psk).await.unwrap();
            // Read the raw wire message instead of `recv()`.
            let wire = read_frame(&mut s.io).await.unwrap();
            assert!(!wire.windows(6).any(|w| w == b"secret"));
            let mut buf = vec![0u8; wire.len()];
            let n = s.transport.read_message(&wire, &mut buf).unwrap();
            assert_eq!(&buf[..n], b"secret-passphrase");
        });
        let mut c = NoiseStream::connect(a, &psk).await.unwrap();
        c.send(b"secret-passphrase").await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn wrong_psk_fails_the_handshake() {
        let (a, b) = tokio::io::duplex(16 * 1024);
        let server =
            tokio::spawn(async move { NoiseStream::accept(b, &[1u8; PSK_LEN]).await.is_err() });
        // The server drops the stream on failure, so the client sees EOF.
        assert!(NoiseStream::connect(a, &[2u8; PSK_LEN]).await.is_err());
        assert!(server.await.unwrap(), "server must reject a wrong PSK");
    }

    #[tokio::test]
    async fn rejects_oversize_send() {
        let psk = [7u8; PSK_LEN];
        let (a, b) = tokio::io::duplex(16 * 1024);
        tokio::spawn(async move { NoiseStream::accept(b, &psk).await });
        let mut c = NoiseStream::connect(a, &psk).await.unwrap();
        let e = c.send(&vec![0u8; MAX_MESSAGE_SIZE + 1]).await.unwrap_err();
        assert!(matches!(e, TransportError::TooLarge(_)));
    }
}
