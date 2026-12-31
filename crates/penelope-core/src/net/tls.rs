//! TLS transport support (R3): a self-signed server config for TLS listeners
//! and a `Transport` wrapper that drives rustls by hand so mio readiness on
//! the underlying TCP socket keeps working.

use std::io::{Read, Write};
use std::sync::Arc;

use rustls::server::ServerConnection;
use rustls::ServerConfig;

/// Generate a self-signed certificate/key and build the server config.
/// Called once per process; TLS is opt-in per listener.
pub fn server_config() -> Result<Arc<ServerConfig>, String> {
    let cert = rcgen::generate_simple_self_signed(vec!["penelope.local".to_string()])
        .map_err(|e| format!("cert generation failed: {e}"))?;
    let cert_der = cert.cert.der().clone();
    let key_der = cert.key_pair.serialize_der();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(key_der),
    );
    #[allow(deprecated)]
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| format!("server cert config failed: {e}"))?;
    Ok(Arc::new(config))
}

/// Convert a mio stream to its std form by duplicating the fd (the mio
/// handle is dropped by the caller).
pub fn to_std_stream(stream: mio::net::TcpStream) -> std::io::Result<std::net::TcpStream> {
    use std::os::fd::{FromRawFd, IntoRawFd};
    let raw = stream.into_raw_fd();
    let fd = nix::unistd::dup(unsafe { std::os::fd::BorrowedFd::borrow_raw(raw) })
        .map_err(|e| std::io::Error::other(e.to_string()))?
        .into_raw_fd();
    // Close the original handle we took ownership of.
    drop(unsafe { std::net::TcpStream::from_raw_fd(raw) });
    Ok(unsafe { std::net::TcpStream::from_raw_fd(fd) })
}

/// Session transport: plain mio stream or rustls-driven TLS over one.
///
/// TLS is driven manually (`read_tls` / `process_new_packets` /
/// `write_tls`) so the underlying socket keeps its mio registration and the
/// handshake interleaves with normal read/write readiness.
pub struct Transport {
    sock: std::net::TcpStream,
    tls: Option<ServerConnection>,
}

impl Transport {
    /// Plain transport.
    pub fn plain(sock: std::net::TcpStream) -> Self {
        Transport { sock, tls: None }
    }

    /// TLS transport with an in-progress server handshake.
    pub fn tls(sock: std::net::TcpStream, conn: ServerConnection) -> Self {
        Transport {
            sock,
            tls: Some(conn),
        }
    }

    /// The underlying socket for mio registration.
    pub fn socket(&mut self) -> &mut std::net::TcpStream {
        &mut self.sock
    }

    /// Underlying fd (for TCP_INFO sampling).
    pub fn as_raw_fd(&self) -> i32 {
        use std::os::fd::AsRawFd;
        self.sock.as_raw_fd()
    }

    /// Register with a mio poll registry (delegates to the TCP socket).
    pub fn register(
        &mut self,
        registry: &mio::Registry,
        token: mio::Token,
        interest: mio::Interest,
    ) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;
        let mut source = mio::unix::SourceFd(&self.sock.as_raw_fd());
        registry.register(&mut source, token, interest)
    }

    /// Reregister with a mio poll registry.
    pub fn reregister(
        &mut self,
        registry: &mio::Registry,
        token: mio::Token,
        interest: mio::Interest,
    ) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;
        let mut source = mio::unix::SourceFd(&self.sock.as_raw_fd());
        registry.reregister(&mut source, token, interest)
    }

    /// Deregister from a mio poll registry.
    pub fn deregister(&mut self, registry: &mio::Registry) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;
        let mut source = mio::unix::SourceFd(&self.sock.as_raw_fd());
        registry.deregister(&mut source)
    }

    /// Whether the TLS handshake has completed.
    pub fn handshaking(&self) -> bool {
        self.tls
            .as_ref()
            .map(|c| c.is_handshaking())
            .unwrap_or(false)
    }

    fn drive_handshake(&mut self) -> std::io::Result<()> {
        let Some(conn) = self.tls.as_mut() else {
            return Ok(());
        };
        while conn.is_handshaking() {
            if conn.wants_write() {
                match conn.write_tls(&mut self.sock) {
                    Ok(0) => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "tls handshake write eof",
                        ))
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        return Err(e);
                    }
                    Err(e) => return Err(e),
                }
                continue;
            }
            if conn.wants_read() {
                match conn.read_tls(&mut self.sock) {
                    Ok(0) => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "tls handshake read eof",
                        ))
                    }
                    Ok(_) => {
                        conn.process_new_packets()
                            .map_err(|e| std::io::Error::other(format!("tls handshake: {e}")))?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        return Err(e);
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
    }

    /// Read decrypted application bytes.
    pub fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.handshaking() {
            self.drive_handshake()?;
        }
        let Some(conn) = self.tls.as_mut() else {
            return self.sock.read(buf);
        };
        loop {
            match conn.reader().read(buf) {
                Ok(0) => {
                    // Need more TLS records from the wire.
                    if conn.wants_write() {
                        let _ = conn.write_tls(&mut self.sock);
                    }
                    match conn.read_tls(&mut self.sock) {
                        Ok(0) => {
                            // EOF on the wire; surface a clean EOF when no
                            // plaintext remains.
                            let _ = conn.process_new_packets();
                            return Ok(0);
                        }
                        Ok(_) => {
                            conn.process_new_packets()
                                .map_err(|e| std::io::Error::other(format!("tls: {e}")))?;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            return Err(e);
                        }
                        Err(e) => return Err(e),
                    }
                }
                Ok(n) => return Ok(n),
                Err(e) => return Err(e),
            }
        }
    }

    /// Write application bytes; TLS records are flushed to the wire.
    pub fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.handshaking() {
            self.drive_handshake()?;
        }
        let Some(conn) = self.tls.as_mut() else {
            return self.sock.write(buf);
        };
        let n = conn.writer().write(buf).unwrap_or(0);
        self.flush_tls()?;
        Ok(n)
    }

    /// Push any pending TLS records to the wire.
    pub fn flush_tls(&mut self) -> std::io::Result<()> {
        let Some(conn) = self.tls.as_mut() else {
            return Ok(());
        };
        while conn.wants_write() {
            match conn.write_tls(&mut self.sock) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    // Leftover records stay buffered in the connection; the
                    // next WRITABLE event retries via session.flush_outbuf.
                    return Err(e);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Attempt a graceful TLS close (best effort).
    pub fn shutdown(&mut self) {
        if let Some(conn) = self.tls.as_mut() {
            conn.send_close_notify();
            let _ = conn.write_tls(&mut self.sock);
        }
        let _ = self.sock.shutdown(std::net::Shutdown::Both);
    }
}
