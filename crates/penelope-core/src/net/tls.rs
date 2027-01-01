//! TLS transport support (R3): a self-signed server config for TLS listeners
//! and a `Transport` wrapper that drives rustls by hand so mio readiness on
//! the underlying TCP socket keeps working.
//!
//! The wrapper holds the mio stream directly (cross-platform, no fd
//! duplication) and never loses plaintext: `write` buffers into rustls and
//! returns `Ok(n)` even when flushing records hits `WouldBlock`, with
//! `wants_write()` keeping `Interest::WRITABLE` alive.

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

/// Session transport: plain mio stream or rustls-driven TLS over one.
///
/// TLS is driven manually (`read_tls` / `process_new_packets` /
/// `write_tls`) so the underlying socket keeps its mio registration and the
/// handshake interleaves with normal read/write readiness.
pub struct Transport {
    sock: mio::net::TcpStream,
    tls: Option<ServerConnection>,
}

impl Transport {
    /// Plain transport.
    pub fn plain(sock: mio::net::TcpStream) -> Self {
        Transport { sock, tls: None }
    }

    /// TLS transport with an in-progress server handshake.
    pub fn tls(sock: mio::net::TcpStream, conn: ServerConnection) -> Self {
        Transport {
            sock,
            tls: Some(conn),
        }
    }

    /// The underlying socket for direct mio handling (prefer the
    /// register/reregister/deregister helpers).
    pub fn socket(&mut self) -> &mut mio::net::TcpStream {
        &mut self.sock
    }

    /// Underlying fd (for TCP_INFO sampling). Unix only.
    #[cfg(unix)]
    pub fn as_raw_fd(&self) -> i32 {
        use std::os::fd::AsRawFd;
        self.sock.as_raw_fd()
    }

    /// Register with a mio poll registry.
    pub fn register(
        &mut self,
        registry: &mio::Registry,
        token: mio::Token,
        interest: mio::Interest,
    ) -> std::io::Result<()> {
        registry.register(&mut self.sock, token, interest)
    }

    /// Reregister with a mio poll registry.
    pub fn reregister(
        &mut self,
        registry: &mio::Registry,
        token: mio::Token,
        interest: mio::Interest,
    ) -> std::io::Result<()> {
        registry.reregister(&mut self.sock, token, interest)
    }

    /// Deregister from a mio poll registry.
    pub fn deregister(&mut self, registry: &mio::Registry) -> std::io::Result<()> {
        registry.deregister(&mut self.sock)
    }

    /// Whether the TLS handshake is still in progress.
    pub fn handshaking(&self) -> bool {
        self.tls
            .as_ref()
            .map(|c| c.is_handshaking())
            .unwrap_or(false)
    }

    /// Whether rustls still wants to write (handshake in progress or pending
    /// records) — callers must keep `Interest::WRITABLE` alive for it.
    pub fn wants_write(&self) -> bool {
        self.tls
            .as_ref()
            .map(|c| c.is_handshaking() || c.wants_write())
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
                    // Need more TLS records from the wire. Flush pending
                    // records opportunistically but NEVER let a full send
                    // buffer block reads (C4): read_tls still consumes peer
                    // data/close records.
                    if conn.wants_write() {
                        while conn.wants_write() {
                            match conn.write_tls(&mut self.sock) {
                                Ok(0) => break,
                                Ok(_) => {}
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                                Err(e) => return Err(e),
                            }
                        }
                    }
                    match conn.read_tls(&mut self.sock) {
                        Ok(0) => {
                            // EOF on the wire: drain any remaining plaintext
                            // before surfacing EOF.
                            let state = conn
                                .process_new_packets()
                                .map_err(|e| std::io::Error::other(format!("tls: {e}")))?;
                            if state.plaintext_bytes_to_read() > 0 {
                                continue;
                            }
                            return Ok(0);
                        }
                        Ok(_) => {
                            conn.process_new_packets()
                                .map_err(|e| std::io::Error::other(format!("tls: {e}")))?;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            // No wire data yet; the caller waits on the poll.
                            return Err(e);
                        }
                        Err(e) => return Err(e),
                    }
                }
                Ok(n) => return Ok(n),
                // N1: an EMPTY decrypted buffer surfaces as WouldBlock on
                // rustls 0.23.x, NOT as Ok(0). Treat it as "need more wire
                // data": read_tls + process_new_packets, then retry (and
                // only surface WouldBlock when the wire itself is drained).
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if conn.wants_write() {
                        while conn.wants_write() {
                            match conn.write_tls(&mut self.sock) {
                                Ok(0) => break,
                                Ok(_) => {}
                                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                                Err(err) => return Err(err),
                            }
                        }
                    }
                    match conn.read_tls(&mut self.sock) {
                        Ok(0) => {
                            let state = conn
                                .process_new_packets()
                                .map_err(|err| std::io::Error::other(format!("tls: {err}")))?;
                            if state.plaintext_bytes_to_read() > 0 {
                                continue;
                            }
                            return Ok(0);
                        }
                        Ok(_) => {
                            conn.process_new_packets()
                                .map_err(|err| std::io::Error::other(format!("tls: {err}")))?;
                            continue;
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            return Err(err);
                        }
                        Err(err) => return Err(err),
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Write application bytes; TLS records are flushed to the wire. Returns
    /// `Ok(n)` once rustls accepted the plaintext even if flushing records
    /// hit `WouldBlock` — `wants_write()` keeps `Interest::WRITABLE` alive
    /// so the records drain later. Never lose or duplicate plaintext.
    pub fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.handshaking() {
            self.drive_handshake()?;
        }
        let Some(conn) = self.tls.as_mut() else {
            return self.sock.write(buf);
        };
        let n = conn.writer().write(buf).unwrap_or(0);
        // Flush as much as possible; WouldBlock leaves records buffered in
        // rustls (wants_write stays true).
        while conn.wants_write() {
            match conn.write_tls(&mut self.sock) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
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
                    // next WRITABLE event retries via wants_write().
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
