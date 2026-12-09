//! Minimal pure-Rust async SOCKS5 client (RFC 1928) for dialing `.onion` peers via Tor/Arti.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Opens a TCP tunnel to `(host, port)` through a local SOCKS5 proxy (no auth).
pub async fn connect_socks5(
    proxy: SocketAddr,
    host: &str,
    port: u16,
    timeout: Duration,
) -> io::Result<TcpStream> {
    tokio::time::timeout(timeout, async move {
        let mut stream = TcpStream::connect(proxy).await?;

        // Greeting: SOCKS5 (0x05), 1 auth method, NO AUTH (0x00).
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await?;
        if resp != [0x05, 0x00] {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("SOCKS5 proxy rejected no-auth greeting: {resp:02x?}"),
            ));
        }

        let host_bytes = host.as_bytes();
        if host_bytes.is_empty() || host_bytes.len() > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid SOCKS5 target hostname length",
            ));
        }

        // CONNECT (0x01), ATYP DOMAINNAME (0x03).
        let mut req = Vec::with_capacity(7 + host_bytes.len());
        req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
        req.extend_from_slice(host_bytes);
        req.extend_from_slice(&port.to_be_bytes());
        stream.write_all(&req).await?;

        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).await?;
        if hdr[0] != 0x05 || hdr[1] != 0x00 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("SOCKS5 connect failed with code 0x{:02x}", hdr[1]),
            ));
        }

        // Drain variable-length BND.ADDR + 2-byte BND.PORT.
        let tail_len = match hdr[3] {
            0x01 => 4 + 2,
            0x04 => 16 + 2,
            0x03 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                usize::from(len[0]) + 2
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid SOCKS5 ATYP 0x{other:02x}"),
                ));
            }
        };
        let mut discard = vec![0u8; tail_len];
        stream.read_exact(&mut discard).await?;

        Ok(stream)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 connect timed out"))?
}
