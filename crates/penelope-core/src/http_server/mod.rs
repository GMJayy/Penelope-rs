//! HTTP file server with optional PUT/POST uploads (event-loop driven).

use std::collections::VecDeque;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use mio::net::TcpListener;
use mio::{Interest, Token};

use crate::core::{App, TokenKind};
use crate::error::{Error, Result};
use crate::net::resolve_addr;
use crate::util::{color, paint, render_table, size_str, unix_seconds};

/// Maximum accepted HTTP request body (512 MiB).
pub const MAX_REQUEST_BODY: usize = 512 * 1024 * 1024;
/// Maximum request header bytes (64 KiB).
pub const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Maximum concurrent connections per file server (Slowloris cap).
const MAX_CONNS_PER_SERVER: usize = 64;
/// Idle-connection reaper threshold.
pub(crate) const HTTP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// File streaming chunk size (64 KiB).
const FILE_CHUNK: usize = 64 * 1024;
/// Maximum output buffer before pausing writes (2 MiB).
const MAX_OUTBUF: usize = 2 * 1024 * 1024;

/// One served item (URL path to local path).
#[derive(Debug, Clone)]
pub struct ServedItem {
    /// URL path (starts with `/`).
    pub url_path: String,
    /// Local filesystem path.
    pub path: PathBuf,
}

/// HTTP file server state.
pub struct HttpServer {
    /// Server id.
    pub id: u32,
    /// Bound host.
    pub host: String,
    /// Bound port.
    pub port: u16,
    /// URL prefix with trailing slash (or empty).
    pub url_prefix: String,
    /// Whether uploads are enabled.
    pub upload: bool,
    /// Directory for uploaded files.
    pub upload_dir: PathBuf,
    /// Served items.
    pub items: Vec<ServedItem>,
    /// Poll token.
    pub token: Token,
    /// Listener socket.
    pub listener: TcpListener,
}

impl HttpServer {
    /// Build the links banner printed when the server starts.
    pub fn links(&self, interfaces: &crate::platform::Interfaces) -> String {
        let ips = if self.host == "0.0.0.0" {
            interfaces.ips()
        } else {
            vec![self.host.clone()]
        };
        let mut output: Vec<String> = Vec::new();
        for ip in ips {
            let root = format!("http://{}:{}/{}", ip, self.port, self.url_prefix);
            output.push(format!(
                "{} http://{}:{}/{}",
                "->",
                paint(&ip, color::CYAN),
                paint(&self.port.to_string(), color::ORANGE),
                self.url_prefix
            ));
            if self.upload {
                output.push(format!(
                    "   Upload enabled -> {}",
                    paint(&self.upload_dir.display().to_string(), color::GREEN)
                ));
                output.push(format!("     Linux   :  curl {} -T <filepath>", root));
                output.push(format!(
                    "     Windows :  (New-Object Net.WebClient).UploadFile('{}','POST','<filepath>')",
                    root
                ));
            }
            let mut rows = Vec::new();
            for item in &self.items {
                let is_dir = item.path.is_dir();
                rows.push(vec![
                    format!(
                        "{} http://{}:{}{}",
                        if is_dir { "[DIR] " } else { "[FILE]" },
                        ip,
                        self.port,
                        item.url_path
                    ),
                    item.path.display().to_string(),
                ]);
            }
            if !rows.is_empty() {
                output.push(render_table(&[], &rows, " -> "));
            }
            output.push("-".repeat(root.len()));
        }
        output.join("\n")
    }
}

/// Connection state.
enum ConnState {
    /// Reading the request headers/body.
    Reading,
    /// Writing the response (headers in outbuf, optional streamed file).
    Writing { file: Option<(File, u64)> },
    /// Close after the output buffer drains.
    Closing,
}

/// One HTTP connection.
pub struct HttpConnection {
    server_id: u32,
    /// Last activity instant, for the idle-connection reaper (Slowloris).
    pub(crate) last_activity: Instant,
    stream: mio::net::TcpStream,
    token: Token,
    inbuf: Vec<u8>,
    outbuf: VecDeque<u8>,
    state: ConnState,
    peer: SocketAddr,
    write_interest: bool,
    /// Peer sent FIN while we were still writing; keep writing, then close.
    peer_eof: bool,
}

/// Parsed HTTP request.
struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    /// Content-Length exceeded MAX_REQUEST_BODY (answer with 413).
    too_large: bool,
    /// Transfer-Encoding other than identity (answer with 501).
    chunked: bool,
    /// Headers themselves exceeded MAX_HEADER_BYTES (answer with 400).
    headers_too_large: bool,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

impl App {
    /// Close idle HTTP file-server connections (Slowloris reaper). Runs on
    /// the event loop each step; called from App::step.
    pub(crate) fn reap_idle_http_conns(&mut self) {
        let now = Instant::now();
        let dead: Vec<u64> = self
            .http_conns
            .iter()
            .filter(|(_, c)| now.duration_since(c.last_activity) > HTTP_IDLE_TIMEOUT)
            .map(|(cid, _)| *cid)
            .collect();
        for conn_id in dead {
            if let Some(mut conn) = self.http_conns.remove(&conn_id) {
                let _ = self.poll.registry().deregister(&mut conn.stream);
                self.tokens
                    .retain(|_, k| !matches!(k, TokenKind::HttpConn(cid) if *cid == conn_id));
            }
        }
    }

    /// Stop a running file server and drop its token registration. Active
    /// client connections of this server are closed too (they used to leak
    /// in the map until process exit).
    pub fn stop_file_server(&mut self, id: u32) {
        if let Some(server) = self.fileservers.remove(&id) {
            self.tokens.remove(&server.token.0);
            drop(server);
            let conn_ids: Vec<u64> = self
                .http_conns
                .iter()
                .filter(|(_, c)| c.server_id == id)
                .map(|(cid, _)| *cid)
                .collect();
            for conn_id in conn_ids {
                if let Some(mut conn) = self.http_conns.remove(&conn_id) {
                    let _ = self.poll.registry().deregister(&mut conn.stream);
                    self.tokens
                        .retain(|_, k| !matches!(k, TokenKind::HttpConn(cid) if *cid == conn_id));
                }
            }
            self.logger.info(&format!("Fileserver #{} stopped", id));
        }
    }

    /// Start an HTTP file server; returns its id when any item or upload is active.
    #[allow(clippy::too_many_arguments)]
    pub fn start_file_server(
        &mut self,
        raw_items: &[String],
        host: &str,
        port: Option<u16>,
        url_prefix: Option<&str>,
        upload: bool,
        upload_dir: Option<&str>,
    ) -> Result<Option<u32>> {
        let ifaces = self.interfaces();
        let translated = ifaces.translate(if host.is_empty() { "0.0.0.0" } else { host });
        let prefix = match url_prefix {
            Some(p) if !p.is_empty() => format!("{}/", p.trim_matches('/')),
            _ => String::new(),
        };
        let mut items: Vec<ServedItem> = Vec::new();
        for raw in raw_items {
            let item = if raw == "/" {
                "/".to_string()
            } else {
                let expanded = crate::transfer::open::expand_local_path(raw);
                let path = PathBuf::from(expanded);
                let absolute = if path.is_absolute() {
                    path.clone()
                } else {
                    std::env::current_dir()
                        .unwrap_or_else(|_| PathBuf::from("."))
                        .join(&path)
                };
                if !absolute.exists() {
                    self.logger
                        .warn(&format!("'{}' does not exist and will be ignored.", raw));
                    continue;
                }
                absolute.display().to_string()
            };
            let path = PathBuf::from(&item);
            if let Some(existing) = items.iter().find(|s| s.path == path) {
                let _ = existing;
                continue;
            }
            let name = if item == "/" {
                format!("/{}[root]", prefix)
            } else {
                let base = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "item".to_string());
                let mut candidate = format!("/{}{}", prefix, base);
                while items.iter().any(|s| s.url_path == candidate) {
                    if let Some((stem, ext)) = candidate.rsplit_once('.') {
                        candidate = format!("{}_.{}", stem, ext);
                    } else {
                        candidate.push('_');
                    }
                }
                candidate
            };
            items.push(ServedItem {
                url_path: name,
                path,
            });
        }
        if items.is_empty() && !upload {
            return Ok(None);
        }
        let id = self.next_fileserver_id;
        self.next_fileserver_id += 1;
        let token = self.alloc_token(TokenKind::HttpListener(id));
        let bind_port = port
            .filter(|p| *p != 0)
            .unwrap_or(self.options.default_fileserver_port);
        let addr = resolve_addr(&translated, bind_port)?;
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(addr),
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .map_err(|e| Error::Net(format!("socket() failed: {e}")))?;
        let _ = socket.set_reuse_address(true);
        socket
            .bind(&addr.into())
            .map_err(|e| Error::Net(format!("could not bind {translated}:{bind_port}: {e}")))?;
        socket.listen(64).map_err(|e| {
            Error::Net(format!("could not listen on {translated}:{bind_port}: {e}"))
        })?;
        socket
            .set_nonblocking(true)
            .map_err(|e| Error::Net(format!("set_nonblocking failed: {e}")))?;
        let mut listener = TcpListener::from_std(socket.into());
        let bound_port = listener.local_addr().map(|a| a.port()).unwrap_or(bind_port);
        self.poll
            .registry()
            .register(&mut listener, token, Interest::READABLE)
            .map_err(|e| Error::Net(format!("poll register failed: {e}")))?;
        let upload_dir = match upload_dir {
            Some(dir) if !dir.is_empty() => {
                PathBuf::from(crate::transfer::open::expand_local_path(dir))
            }
            _ => std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
        };
        let server = HttpServer {
            id,
            host: translated,
            port: bound_port,
            url_prefix: prefix,
            upload,
            upload_dir,
            items,
            token,
            listener,
        };
        println!("{}", server.links(&ifaces));
        let _ = std::io::stdout().flush();
        self.fileservers.insert(id, server);
        Ok(Some(id))
    }

    /// Accept pending HTTP connections for a server.
    pub fn http_accept(&mut self, server_id: u32) {
        let mut accepted = Vec::new();
        if let Some(server) = self.fileservers.get_mut(&server_id) {
            loop {
                match server.listener.accept() {
                    Ok((stream, peer)) => accepted.push((stream, peer)),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }
        let active_conns = self
            .http_conns
            .values()
            .filter(|c| c.server_id == server_id)
            .count();
        let mut slot_left = MAX_CONNS_PER_SERVER.saturating_sub(active_conns);
        for (mut stream, peer) in accepted {
            if slot_left == 0 {
                // Connection cap (Slowloris): reject politely and close.
                let _ = stream.write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                continue;
            }
            slot_left -= 1;
            let conn_id = self.next_conn_id;
            self.next_conn_id += 1;
            let token = self.alloc_token(TokenKind::HttpConn(conn_id));
            if self
                .poll
                .registry()
                .register(&mut stream, token, Interest::READABLE)
                .is_err()
            {
                continue;
            }
            self.http_conns.insert(
                conn_id,
                HttpConnection {
                    server_id,
                    stream,
                    token,
                    inbuf: Vec::new(),
                    outbuf: VecDeque::new(),
                    state: ConnState::Reading,
                    peer,
                    write_interest: false,
                    last_activity: Instant::now(),
                    peer_eof: false,
                },
            );
        }
    }

    /// Handle readiness for an HTTP connection.
    pub fn http_event(&mut self, conn_id: u64, readable: bool, writable: bool) {
        let Some(mut conn) = self.http_conns.remove(&conn_id) else {
            return;
        };
        if readable {
            // Half-close safety (2.6): draining reads while WRITING used to
            // mark the conn Closing on client FIN, truncating the in-flight
            // response. Discard peer bytes while writing; EOF only sets a
            // flag - the response still completes, then the conn closes.
            if matches!(conn.state, ConnState::Reading) {
                conn.last_activity = Instant::now();
                conn.on_readable(self);
            } else {
                conn.discard_readable();
            }
        }
        if writable && !conn.is_closed() {
            conn.flush(self);
            conn.last_activity = Instant::now();
        }
        if conn.is_closed() {
            let _ = self.poll.registry().deregister(&mut conn.stream);
            let token = conn.token;
            self.tokens
                .retain(|_, k| !matches!(k, TokenKind::HttpConn(id) if *id == conn_id));
            let _ = token;
        } else {
            let wants_write = !conn.outbuf.is_empty()
                || matches!(conn.state, ConnState::Writing { .. } | ConnState::Closing);
            if wants_write != conn.write_interest {
                let interest = if wants_write {
                    Interest::READABLE | Interest::WRITABLE
                } else {
                    Interest::READABLE
                };
                if self
                    .poll
                    .registry()
                    .reregister(&mut conn.stream, conn.token, interest)
                    .is_ok()
                {
                    conn.write_interest = wants_write;
                }
            }
            self.http_conns.insert(conn_id, conn);
        }
    }
}

impl HttpConnection {
    fn is_closed(&self) -> bool {
        matches!(self.state, ConnState::Closing)
    }

    /// Drain and discard peer bytes while a response is being written.
    /// EOF is tolerated (peer_eof) without truncating the in-flight
    /// response; the connection closes when the outbuf drains.
    fn discard_readable(&mut self) {
        let mut buf = [0u8; 16384];
        loop {
            match self.stream.read(&mut buf) {
                Ok(0) => {
                    self.peer_eof = true;
                    return;
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return,
                Err(_) => {
                    // Hard read error while writing: nothing to send to.
                    self.state = ConnState::Closing;
                    return;
                }
            }
        }
    }

    fn on_readable(&mut self, app: &mut App) {
        let mut buf = [0u8; 16384];
        loop {
            match std::io::Read::read(&mut self.stream, &mut buf) {
                Ok(0) => {
                    self.state = ConnState::Closing;
                    return;
                }
                Ok(n) => {
                    self.inbuf.extend_from_slice(&buf[..n]);
                    if self.inbuf.len() > MAX_HEADER_BYTES + MAX_REQUEST_BODY {
                        self.state = ConnState::Closing;
                        return;
                    }
                    if let Some(req) = parse_request(&mut self.inbuf) {
                        self.handle_request(app, req);
                        return;
                    }
                    if n < buf.len() {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    self.state = ConnState::Closing;
                    return;
                }
            }
        }
    }

    fn handle_request(&mut self, app: &mut App, req: Request) {
        if req.headers_too_large {
            self.send_error(400, "Headers Too Large");
            return;
        }
        if req.too_large {
            self.send_error(413, "Payload Too Large");
            return;
        }
        if req.chunked {
            self.send_error(501, "Chunked Encoding Not Supported");
            return;
        }
        let Some(server) = app.fileservers.get(&self.server_id).map(|s| {
            (
                s.id,
                s.host.clone(),
                s.port,
                s.url_prefix.clone(),
                s.upload,
                s.upload_dir.clone(),
                s.items.clone(),
            )
        }) else {
            self.respond(500, "text/plain", b"server stopped");
            return;
        };
        let (server_id, host, port, prefix, upload, upload_dir, items) = server;
        let method = req.method.clone();
        let path = req.path.split(['?', '#']).next().unwrap_or("").to_string();
        if method == "GET" || method == "HEAD" {
            type ResponseSpec = (u16, String, Vec<u8>, Option<(File, u64)>);
            let not_found: ResponseSpec =
                (404, "text/plain".to_string(), b"not found".to_vec(), None);
            let response: ResponseSpec =
                if path == format!("/{}", prefix) || path == format!("/{}/", prefix) {
                    let html = render_index(&prefix, upload, &items);
                    (
                        200,
                        "text/html; charset=utf-8".to_string(),
                        html.into_bytes(),
                        None,
                    )
                } else if let Some((file_path, is_dir)) =
                    resolve_url_path(&items, &path, prefix.as_str())
                {
                    if is_dir {
                        let html = render_directory(&path, &file_path);
                        (
                            200,
                            "text/html; charset=utf-8".to_string(),
                            html.into_bytes(),
                            None,
                        )
                    } else if let Ok(file) = File::open(&file_path) {
                        let size = file.metadata().map(|m| m.len()).unwrap_or(0);
                        (
                            200,
                            "application/octet-stream".to_string(),
                            Vec::new(),
                            Some((file, size)),
                        )
                    } else {
                        not_found
                    }
                } else {
                    not_found
                };
            let (status, ctype, body, file) = response;
            log_request(
                app, server_id, &host, port, &self.peer, &method, &path, status,
            );
            self.send_response(status, &ctype, body, file, method == "HEAD");
        } else if method == "PUT" || method == "POST" {
            if !upload {
                self.send_error(501, &format!("Unsupported method ('{}')", method));
                return;
            }
            let saved = handle_upload(&req, &upload_dir, &prefix);
            match saved {
                Ok(files) => {
                    log_request(app, server_id, &host, port, &self.peer, &method, &path, 201);
                    let is_multipart = req
                        .header("Content-Type")
                        .map(|c| c.to_ascii_lowercase().starts_with("multipart/form-data"))
                        .unwrap_or(false);
                    if is_multipart {
                        self.respond_with_headers(
                            303,
                            "text/plain",
                            Vec::new(),
                            &[("Location", format!("/{}", prefix))],
                        );
                    } else {
                        let body = files.join("\n") + "\n";
                        self.respond(201, "text/plain", body.as_bytes());
                    }
                }
                Err(e) => {
                    app.logger.error(&format!("upload failed: {e}"));
                    self.send_error(500, "Internal Server Error");
                }
            }
        } else {
            self.send_error(501, &format!("Unsupported method ('{}')", method));
        }
    }

    fn respond(&mut self, status: u16, ctype: &str, body: &[u8]) {
        self.send_response(status, ctype, body.to_vec(), None, false);
    }

    fn send_error(&mut self, status: u16, reason: &str) {
        let body = format!("{} {}\n", status, reason);
        self.respond(status, "text/plain", body.as_bytes());
    }

    fn respond_with_headers(
        &mut self,
        status: u16,
        ctype: &str,
        body: Vec<u8>,
        extra: &[(&str, String)],
    ) {
        let mut headers = String::new();
        headers.push_str(&format!(
            "HTTP/1.1 {} {}\r\n",
            status,
            reason_phrase(status)
        ));
        headers.push_str(&format!("Content-Type: {}\r\n", ctype));
        headers.push_str(&format!("Content-Length: {}\r\n", body.len()));
        headers.push_str("Connection: close\r\n");
        for (name, value) in extra {
            headers.push_str(&format!("{}: {}\r\n", name, value));
        }
        headers.push_str("\r\n");
        self.outbuf.extend(headers.as_bytes());
        self.outbuf.extend(&body);
        self.state = ConnState::Writing { file: None };
    }

    fn send_response(
        &mut self,
        status: u16,
        ctype: &str,
        body: Vec<u8>,
        file: Option<(File, u64)>,
        head_only: bool,
    ) {
        let content_length = if let Some((_, size)) = &file {
            *size
        } else {
            body.len() as u64
        };
        let mut headers = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            status,
            reason_phrase(status),
            ctype,
            content_length
        );
        if head_only {
            headers.clear();
            headers.push_str(&format!(
                "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                status,
                reason_phrase(status),
                ctype,
                content_length
            ));
            self.outbuf.extend(headers.as_bytes());
            self.state = ConnState::Writing { file: None };
            return;
        }
        self.outbuf.extend(headers.as_bytes());
        self.outbuf.extend(&body);
        let mut file_opt = None;
        if let Some((mut f, size)) = file {
            let _ = f.seek(SeekFrom::Start(0));
            file_opt = Some((f, size));
        }
        self.state = ConnState::Writing { file: file_opt };
    }

    fn flush(&mut self, _app: &mut App) {
        loop {
            while let Some((file, remaining)) = match &mut self.state {
                ConnState::Writing { file, .. } => file.as_mut(),
                _ => None,
            } {
                if self.outbuf.len() >= MAX_OUTBUF || *remaining == 0 {
                    break;
                }
                let want = (*remaining as usize).min(FILE_CHUNK);
                let mut chunk = vec![0u8; want];
                match file.read(&mut chunk) {
                    Ok(0) => {
                        if let ConnState::Writing { file, .. } = &mut self.state {
                            *file = None;
                        }
                        break;
                    }
                    Ok(n) => {
                        self.outbuf.extend(&chunk[..n]);
                        *remaining -= n as u64;
                        if *remaining == 0 {
                            if let ConnState::Writing { file, .. } = &mut self.state {
                                *file = None;
                            }
                        }
                    }
                    Err(_) => {
                        if let ConnState::Writing { file, .. } = &mut self.state {
                            *file = None;
                        }
                        break;
                    }
                }
            }
            if self.outbuf.is_empty() {
                let done = match &self.state {
                    ConnState::Writing { file, .. } => file.is_none(),
                    ConnState::Closing => true,
                    ConnState::Reading => false,
                };
                if done {
                    self.state = ConnState::Closing;
                }
                break;
            }
            let (front, _) = self.outbuf.as_slices();
            match self.stream.write(front) {
                Ok(0) => {
                    self.state = ConnState::Closing;
                    break;
                }
                Ok(n) => {
                    self.outbuf.drain(..n);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    self.state = ConnState::Closing;
                    break;
                }
            }
        }
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        303 => "See Other",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        _ => "OK",
    }
}

fn parse_request(inbuf: &mut Vec<u8>) -> Option<Request> {
    // Audit finding 2: the terminator check alone let inbuf grow to
    // ~512 MiB when a client never sends \r\n\r\n. Cap headers even
    // before the terminator arrives.
    if find_header_end(inbuf).is_none() && inbuf.len() > MAX_HEADER_BYTES {
        inbuf.clear();
        return Some(Request {
            method: String::new(),
            path: String::new(),
            headers: Vec::new(),
            body: Vec::new(),
            too_large: false,
            chunked: false,
            headers_too_large: true,
        });
    }
    let header_end = find_header_end(inbuf)?;
    // Slowloris guard: oversized HEADERS get an explicit 400 instead of a
    // silent buffer clear that left the client hanging forever.
    if header_end > MAX_HEADER_BYTES {
        inbuf.clear();
        return Some(Request {
            method: String::new(),
            path: String::new(),
            headers: Vec::new(),
            body: Vec::new(),
            too_large: false,
            chunked: false,
            headers_too_large: true,
        });
    }
    let header_bytes = &inbuf[..header_end];
    let header_text = String::from_utf8_lossy(header_bytes).into_owned();
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    // Chunked transfer is not supported: flag it for a 501 response.
    let chunked = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("Transfer-Encoding"))
        .map(|(_, v)| !v.eq_ignore_ascii_case("identity"))
        .unwrap_or(false);
    let content_length = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("Content-Length"))
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    if content_length > MAX_REQUEST_BODY {
        inbuf.clear();
        return Some(Request {
            method,
            path,
            headers,
            body: Vec::new(),
            too_large: true,
            chunked,
            headers_too_large: false,
        });
    }
    let body_start = header_end.checked_add(4)?;
    let body_end = body_start.checked_add(content_length)?;
    if inbuf.len() < body_end {
        return None;
    }
    let body = inbuf[body_start..body_end].to_vec();
    *inbuf = Vec::new();
    Some(Request {
        method,
        path,
        headers,
        body,
        too_large: false,
        chunked,
        headers_too_large: false,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn decode_path(path: &str) -> Option<String> {
    let decoded = percent_encoding::percent_decode_str(path)
        .decode_utf8()
        .ok()?;
    let cleaned: Vec<&str> = decoded
        .split('/')
        .filter(|part| !part.is_empty() && *part != "." && *part != "..")
        .collect();
    Some(format!("/{}", cleaned.join("/")))
}

fn resolve_url_path(items: &[ServedItem], path: &str, _prefix: &str) -> Option<(PathBuf, bool)> {
    let path = decode_path(path)?;
    for item in items {
        if path == item.url_path {
            return Some((item.path.clone(), item.path.is_dir()));
        }
        if let Some(rest) = path.strip_prefix(&format!("{}/", item.url_path)) {
            let base = &item.path;
            let mut target = base.clone();
            for part in rest.split('/') {
                if part.is_empty() || part == "." || part == ".." {
                    continue;
                }
                if part.contains('\0') {
                    return None;
                }
                target.push(part);
            }
            // Ensure the resolved path is inside the served item.
            let canonical_base = base.canonicalize().ok()?;
            let canonical_target = target.canonicalize().ok()?;
            if !canonical_target.starts_with(&canonical_base) {
                return None;
            }
            return Some((canonical_target.clone(), canonical_target.is_dir()));
        }
    }
    None
}

fn html_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn render_index(prefix: &str, upload: bool, items: &[ServedItem]) -> String {
    let mut html = String::new();
    if upload {
        html.push_str(
            "<form method=\"POST\" enctype=\"multipart/form-data\"><input type=\"file\" name=\"file\" multiple><input type=\"submit\" value=\"Upload\"></form><hr>",
        );
    }
    for item in items {
        let p = html_escape(&item.url_path);
        html.push_str(&format!("<li><a href=\"{0}\">{0}</a></li>", p));
    }
    let _ = prefix;
    html
}

fn render_directory(url_path: &str, dir: &Path) -> String {
    let mut html = format!(
        "<html><body><h1>Directory listing for {}</h1><ul>",
        html_escape(url_path)
    );
    if url_path != "/" {
        html.push_str("<li><a href=\"../\">../</a></li>");
    }
    if let Ok(entries) = std::fs::read_dir(dir) {
        let mut names: Vec<String> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        for name in names {
            let escaped = html_escape(&name);
            html.push_str(&format!("<li><a href=\"{}\">{}</a></li>", escaped, escaped));
        }
    }
    html.push_str("</ul></body></html>");
    html
}

fn sanitize_upload_name(filename: &str) -> String {
    let norm = filename.replace('\\', "/");
    let base = norm.rsplit('/').next().unwrap_or("");
    let trimmed = base.trim_start_matches('.');
    let cleaned: String = trimmed
        .chars()
        .map(|c| {
            if c == '\0' || c == '/' || c == '\\' {
                '_'
            } else {
                c
            }
        })
        .collect();
    if cleaned.is_empty() {
        format!("upload_{}", unix_seconds())
    } else {
        cleaned
    }
}

fn save_upload(upload_dir: &Path, filename: &str, data: &[u8]) -> Result<PathBuf> {
    std::fs::create_dir_all(upload_dir)?;
    let name = sanitize_upload_name(filename);
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) => (s.to_string(), format!(".{}", e)),
        None => (name.clone(), String::new()),
    };
    for counter in 0..1000usize {
        let candidate = if counter == 0 {
            name.clone()
        } else {
            format!("{}_{}{}", stem, counter, ext)
        };
        let dest = upload_dir.join(candidate);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)
        {
            Ok(mut file) => {
                file.write_all(data)?;
                return Ok(dest);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Err(Error::Transfer(
        "could not allocate upload filename".to_string(),
    ))
}

fn handle_upload(req: &Request, upload_dir: &Path, _prefix: &str) -> Result<Vec<String>> {
    let content_type = req.header("Content-Type").unwrap_or("");
    if content_type
        .to_ascii_lowercase()
        .starts_with("multipart/form-data")
    {
        let boundary = content_type
            .split(';')
            .filter_map(|part| {
                let part = part.trim();
                let (k, v) = part.split_once('=')?;
                if k.eq_ignore_ascii_case("boundary") {
                    Some(v.trim_matches('"').to_string())
                } else {
                    None
                }
            })
            .next()
            .ok_or_else(|| Error::Transfer("missing multipart boundary".to_string()))?;
        let parts = split_multipart(&req.body, &boundary);
        let mut saved = Vec::new();
        for part in parts {
            let Some((headers, data)) = split_part(&part) else {
                continue;
            };
            let filename = headers
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("content-disposition:"))
                .and_then(extract_filename)
                .unwrap_or_default();
            if filename.is_empty() {
                continue;
            }
            let path = save_upload(upload_dir, &filename, &data)?;
            saved.push(path.display().to_string());
        }
        Ok(saved)
    } else {
        let url_name =
            percent_encoding::percent_decode_str(req.path.split(['?', '#']).next().unwrap_or(""))
                .decode_utf8_lossy()
                .into_owned();
        let path = save_upload(upload_dir, &url_name, &req.body)?;
        Ok(vec![path.display().to_string()])
    }
}

fn extract_filename(disposition: &str) -> Option<String> {
    for part in disposition.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.eq_ignore_ascii_case("filename") {
                return Some(v.trim_matches('"').to_string());
            }
        }
    }
    None
}

fn split_multipart(body: &[u8], boundary: &str) -> Vec<Vec<u8>> {
    let marker = format!("--{}", boundary);
    let marker_bytes = marker.as_bytes();
    let mut parts = Vec::new();
    let mut current: Vec<u8> = Vec::new();
    let mut index = 0usize;
    while index < body.len() {
        if body[index..].starts_with(marker_bytes) {
            if !current.is_empty() {
                let mut cleaned = current.clone();
                // Strip exactly ONE trailing CRLF: the part terminator.
                // Stripping all of them corrupts files ending in CRLF.
                if cleaned.ends_with(b"\r\n") {
                    cleaned.truncate(cleaned.len() - 2);
                }
                parts.push(cleaned);
                current.clear();
            }
            index += marker_bytes.len();
            if body[index..].starts_with(b"--") {
                break;
            }
            if body[index..].starts_with(b"\r\n") {
                index += 2;
            }
            continue;
        }
        current.push(body[index]);
        index += 1;
    }
    parts
}

fn split_part(part: &[u8]) -> Option<(String, Vec<u8>)> {
    let pos = part.windows(4).position(|w| w == b"\r\n\r\n")?;
    let headers = String::from_utf8_lossy(&part[..pos]).into_owned();
    let data = part[pos + 4..].to_vec();
    Some((headers, data))
}

#[allow(clippy::too_many_arguments)]
fn log_request(
    app: &mut App,
    _server_id: u32,
    host: &str,
    port: u16,
    peer: &SocketAddr,
    method: &str,
    path: &str,
    status: u16,
) {
    app.logger.info(&format!(
        "FileServer({}:{}) [{}] \"{} {} HTTP/1.1\" {}",
        host,
        port,
        peer.ip(),
        method,
        path,
        status
    ));
}

/// Format a size for directory listings (used by tests).
pub fn format_size(bytes: u64) -> String {
    size_str(bytes)
}

/// Parse a raw `host:port` argument for `-p` on the file server.
pub fn port_arg(value: Option<u16>, default_port: u16) -> u16 {
    value.filter(|p| *p != 0).unwrap_or(default_port)
}

#[cfg(test)]
mod tests {
    #[test]
    fn chunked_request_is_flagged() {
        let mut buf =
            b"POST /u HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                .to_vec();
        let req = parse_request(&mut buf).expect("req");
        assert!(req.chunked, "chunked must be flagged for a 501 response");
    }

    #[test]
    fn unterminated_header_flood_gets_400_marker() {
        // Audit finding 2: a client flooding headers WITHOUT ever sending
        // \r\n\r\n must hit the cap too, not grow inbuf to 512 MiB.
        let mut buf = b"GET / HTTP/1.1\r\nX-Junk: ".to_vec();
        buf.extend(vec![b'x'; MAX_HEADER_BYTES + 16]);
        let req = parse_request(&mut buf).expect("marker req");
        assert!(
            req.headers_too_large,
            "unterminated header flood must produce the 400 marker"
        );
    }

    #[test]
    fn oversized_headers_get_400_marker() {
        let mut buf = b"GET / HTTP/1.1\r\n".to_vec();
        buf.extend(vec![b'X'; MAX_HEADER_BYTES + 16]);
        buf.extend_from_slice(b"\r\n\r\n");
        let req = parse_request(&mut buf).expect("marker req");
        assert!(
            req.headers_too_large,
            "oversized headers must produce the 400 marker"
        );
    }

    use super::*;

    #[test]
    fn parses_simple_request() {
        let mut buf = b"GET /file.txt HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n".to_vec();
        let req = parse_request(&mut buf).expect("request");
        assert_eq!(req.method, "GET");
        assert_eq!(req.path, "/file.txt");
        assert_eq!(req.header("host"), Some("x"));
    }

    #[test]
    fn waits_for_body() {
        let mut buf = b"POST /u HTTP/1.1\r\nContent-Length: 5\r\n\r\nab".to_vec();
        assert!(parse_request(&mut buf).is_none());
        buf.extend_from_slice(b"cde");
        let req = parse_request(&mut buf).expect("request");
        assert_eq!(req.body, b"abcde");
    }

    #[test]
    fn upload_names_are_sanitized() {
        assert_eq!(sanitize_upload_name("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_upload_name("..\\\\..\\\\a.txt"), "a.txt");
        assert!(sanitize_upload_name("..").starts_with("upload_"));
    }

    #[test]
    fn save_upload_avoids_collisions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let a = save_upload(dir.path(), "a.txt", b"1").expect("save");
        let b = save_upload(dir.path(), "a.txt", b"2").expect("save");
        assert_ne!(a, b);
        assert_eq!(std::fs::read(&a).expect("read"), b"1");
        assert_eq!(std::fs::read(&b).expect("read"), b"2");
    }

    #[test]
    fn path_traversal_is_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let shared = dir.path().join("share");
        std::fs::create_dir_all(&shared).expect("mkdir");
        std::fs::write(shared.join("ok.txt"), b"ok").expect("write");
        let root = dir.path().join("secret.txt");
        std::fs::write(&root, b"secret").expect("write");
        let items = vec![ServedItem {
            url_path: "/s".to_string(),
            path: shared.clone(),
        }];
        assert!(resolve_url_path(&items, "/s/ok.txt", "").is_some());
        assert!(resolve_url_path(&items, "/s/../secret.txt", "").is_none());
        assert!(resolve_url_path(&items, "/s/%2e%2e/secret.txt", "").is_none());
    }

    #[test]
    fn multipart_parsing_extracts_parts() {
        let body = b"--X\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\nhello\r\n--X--\r\n";
        let parts = split_multipart(body, "X");
        assert_eq!(parts.len(), 1);
        let (headers, data) = split_part(&parts[0]).expect("part");
        assert!(headers.contains("filename=\"a.txt\""));
        assert_eq!(data, b"hello");
    }

    #[test]
    fn directory_render_escapes_html() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("a&b.txt"), b"x").expect("write");
        let html = render_directory("/d", dir.path());
        assert!(html.contains("a&amp;b.txt"));
    }
}
