//! MCP server over local HTTP with bearer-token authentication.

use std::collections::VecDeque;
use std::io::Write;
use std::path::{Path, PathBuf};

use mio::net::{TcpListener, TcpStream};
use mio::{Interest, Token};
use serde_json::{json, Value};
use subtle::ConstantTimeEq;

use crate::core::{App, TokenKind};
use crate::error::{Error, Result};

/// Supported MCP protocol versions (newest first).
pub const PROTOCOL_VERSIONS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];
/// Maximum request body and output size (10 MiB).
pub const MAX_OUTPUT: usize = 10 * 1024 * 1024;
/// Maximum header bytes for MCP requests.
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Bounded output queue per MCP connection (4 MiB).
// Must exceed MAX_OUTPUT plus HTTP header overhead, or large tool outputs
// are silently dropped and MCP clients hang.
const MAX_OUTBUF: usize = MAX_OUTPUT + 64 * 1024;

/// Pending asynchronous MCP tool call.
#[derive(Debug, Clone)]
pub struct McpPending {
    /// Connection that issued the request.
    pub conn_id: u64,
    /// JSON-RPC request id.
    pub request_id: Value,
    /// Tool name.
    pub tool: String,
}

/// Persisted MCP configuration.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct McpConfig {
    /// Bind host.
    #[serde(default)]
    pub host: String,
    /// Bind port.
    #[serde(default)]
    pub port: u16,
    /// Bearer token.
    #[serde(default)]
    pub token: String,
}

/// Running MCP server state.
pub struct McpServer {
    /// Bind host.
    pub host: String,
    /// Bound port.
    pub port: u16,
    /// Bearer token.
    pub token: String,
    /// Poll token.
    pub token_mio: Token,
    /// Listener socket.
    pub listener: TcpListener,
}

impl McpServer {
    /// URL the server listens on.
    pub fn url(&self) -> String {
        format!("http://{}:{}/", self.host, self.port)
    }
}

/// MCP connection state.
pub struct McpConnection {
    server_token: String,
    stream: TcpStream,
    token: Token,
    inbuf: Vec<u8>,
    outbuf: VecDeque<u8>,
    busy: bool,
    closing: bool,
    write_interest: bool,
}

impl McpConnection {
    fn flush_out(&mut self) -> bool {
        while !self.outbuf.is_empty() {
            let (front, _) = self.outbuf.as_slices();
            match self.stream.write(front) {
                Ok(0) => return false,
                Ok(n) => {
                    self.outbuf.drain(..n);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return true,
                Err(_) => return false,
            }
        }
        true
    }

    fn enqueue_http(&mut self, status: u16, json_body: Option<&str>) -> bool {
        let body = json_body.unwrap_or("");
        let reason = match status {
            200 => "OK",
            202 => "Accepted",
            400 => "Bad Request",
            401 => "Unauthorized",
            405 => "Method Not Allowed",
            413 => "Payload Too Large",
            500 => "Internal Server Error",
            _ => "OK",
        };
        let headers = if json_body.is_some() {
            format!(
                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                status,
                reason,
                body.len()
            )
        } else {
            format!(
                "HTTP/1.1 {} {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                status, reason
            )
        };
        if self.outbuf.len() + headers.len() + body.len() > MAX_OUTBUF {
            return false;
        }
        self.outbuf.extend(headers.as_bytes());
        self.outbuf.extend(body.as_bytes());
        true
    }
}

/// MCP config path: `<basedir>/mcp.json`.
pub fn config_path(basedir: &Path) -> PathBuf {
    basedir.join("mcp.json")
}

/// Load persisted config, returning default on missing/invalid files.
pub fn load_config(basedir: &Path) -> McpConfig {
    std::fs::read_to_string(config_path(basedir))
        .ok()
        .and_then(|text| serde_json::from_str::<McpConfig>(&text).ok())
        .unwrap_or_default()
}

/// Persist config with owner-only permissions (0600 on Unix).
pub fn save_config(basedir: &Path, config: &McpConfig) -> Result<()> {
    std::fs::create_dir_all(basedir)?;
    let path = config_path(basedir);
    // Never write through a symlink planted at the config path.
    if path.symlink_metadata().is_ok() {
        let meta = std::fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(Error::Mcp(format!(
                "refusing to write {}: path is a symlink",
                path.display()
            )));
        }
    }
    let data = serde_json::to_vec(config)
        .map_err(|e| Error::Mcp(format!("cannot serialize mcp config: {e}")))?;
    // Atomic write: temp file in the same directory, then rename over the
    // destination (a crash mid-write can no longer leave a truncated config).
    let tmp_path = path.with_extension("json.tmp");
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)?;
        file.write_all(&data)?;
        file.flush()?;
        std::fs::rename(&tmp_path, &path)?;
    }
    #[cfg(not(unix))]
    {
        let mut file = std::fs::File::create(&tmp_path)?;
        file.write_all(&data)?;
        file.flush()?;
        std::fs::rename(&tmp_path, &path)?;
    }
    #[cfg(unix)]
    {
        // The rename carries the temp file's mode; re-tighten on the final
        // path in case it pre-existed with looser permissions.
        use std::os::unix::io::AsRawFd;
        if let Ok(file) = std::fs::OpenOptions::new().write(true).open(&path) {
            unsafe {
                nix::libc::fchmod(file.as_raw_fd(), 0o600);
            }
        }
    }
    Ok(())
}

/// Constant-time token comparison.
pub fn token_matches(candidate: &str, expected: &str) -> bool {
    let a = candidate.as_bytes();
    let b = expected.as_bytes();
    if a.len() != b.len() {
        // Still compare consistently to avoid a fast path.
        let mut diff = 0u8;
        for (x, y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        return diff == 0 && a.len() == b.len();
    }
    bool::from(a.ct_eq(b))
}

/// Check whether an Origin header is localhost-only.
pub fn origin_allowed(origin: &str) -> bool {
    let re = regex::Regex::new(r"^https?://(127\.0\.0\.1|localhost)(:\d+)?$").ok();
    re.map(|r| r.is_match(origin)).unwrap_or(false)
}

/// Tool schemas advertised by `tools/list` (mirrors the Python `TOOLS` list).
pub fn tool_schemas() -> Value {
    json!([
        {
            "name": "list_sessions",
            "description": "List all active reverse-shell sessions in Penelope.",
            "inputSchema": {"type": "object", "properties": {}, "required": []},
            "annotations": {"title": "List sessions", "readOnlyHint": true, "openWorldHint": true}
        },
        {
            "name": "get_session_info",
            "description": "Detailed info about one session (OS, shell, user, hostname, cwd, arch).",
            "inputSchema": {
                "type": "object",
                "properties": {"session_id": {"type": "integer", "description": "Numeric session ID."}},
                "required": ["session_id"]
            },
            "annotations": {"title": "Get session info", "readOnlyHint": true, "openWorldHint": true}
        },
        {
            "name": "exec_in_session",
            "description": "Run a shell command in a session and return its output. WARNING: arbitrary command execution on the target.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "integer", "description": "Numeric session ID."},
                    "command": {"type": "string", "description": "Shell command to run on the target."}
                },
                "required": ["session_id", "command"]
            },
            "annotations": {"title": "Exec in session", "readOnlyHint": false, "destructiveHint": true, "openWorldHint": true}
        },
        {
            "name": "kill_session",
            "description": "Kill (close) a session. Returns once the kill is scheduled.",
            "inputSchema": {
                "type": "object",
                "properties": {"session_id": {"type": "integer", "description": "Numeric session ID."}},
                "required": ["session_id"]
            },
            "annotations": {"title": "Kill session", "readOnlyHint": false, "destructiveHint": true, "idempotentHint": true, "openWorldHint": true}
        },
        {
            "name": "upload_to_session",
            "description": "Upload local file(s)/URL(s) to a session. local_path supports globs (shlex). remote_path defaults to session cwd.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "integer", "description": "Numeric session ID."},
                    "local_path": {"type": "string", "description": "Local file path(s) or URL(s)."},
                    "remote_path": {"type": "string", "description": "Remote directory (optional)."}
                },
                "required": ["session_id", "local_path"]
            },
            "annotations": {"title": "Upload to session", "readOnlyHint": false, "destructiveHint": true, "openWorldHint": true}
        },
        {
            "name": "download_from_session",
            "description": "Download remote file(s) from a session (globs ok). Saved to the session downloads folder.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "integer", "description": "Numeric session ID."},
                    "remote_path": {"type": "string", "description": "Remote file path(s) or glob(s)."}
                },
                "required": ["session_id", "remote_path"]
            },
            "annotations": {"title": "Download from session", "readOnlyHint": false, "openWorldHint": true}
        }
    ])
}

impl App {
    /// Start the MCP server if not already running.
    pub fn start_mcp(&mut self) -> Result<()> {
        if self.mcp.is_some() {
            return Ok(());
        }
        let cfg = load_config(&self.options.basedir);
        let host = if !self.options.mcp_host.is_empty() {
            self.options.mcp_host.clone()
        } else if !cfg.host.is_empty() {
            cfg.host.clone()
        } else {
            "127.0.0.1".to_string()
        };
        let port = if self.options.mcp_port != 0 {
            self.options.mcp_port
        } else {
            cfg.port
        };
        let token = if !self.options.mcp_token.is_empty() {
            self.options.mcp_token.clone()
        } else if let Ok(env_token) = std::env::var("PENELOPE_MCP_TOKEN") {
            if !env_token.is_empty() {
                env_token
            } else if !cfg.token.is_empty() {
                cfg.token.clone()
            } else {
                crate::util::random_token(32)?
            }
        } else if !cfg.token.is_empty() {
            cfg.token.clone()
        } else {
            crate::util::random_token(32)?
        };
        let addr = crate::net::resolve_addr(&host, port)?;
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(addr),
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .map_err(|e| Error::Mcp(format!("socket() failed: {e}")))?;
        let _ = socket.set_reuse_address(true);
        socket
            .bind(&addr.into())
            .map_err(|e| Error::Mcp(format!("could not bind MCP server on {host}:{port}: {e}")))?;
        socket
            .listen(64)
            .map_err(|e| Error::Mcp(format!("could not listen on MCP server: {e}")))?;
        socket
            .set_nonblocking(true)
            .map_err(|e| Error::Mcp(format!("set_nonblocking failed: {e}")))?;
        let mut listener = TcpListener::from_std(socket.into());
        let bound_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
        let token_mio = self.alloc_token(TokenKind::McpListener);
        self.poll
            .registry()
            .register(&mut listener, token_mio, Interest::READABLE)
            .map_err(|e| Error::Mcp(format!("poll register failed: {e}")))?;
        let server = McpServer {
            host: host.clone(),
            port: bound_port,
            token: token.clone(),
            token_mio,
            listener,
        };
        if !(host == "127.0.0.1"
            || host == "localhost"
            || host == "::1"
            || host.starts_with("127."))
        {
            self.logger.warn(&format!(
                "MCP is bound to {} (non-loopback) and is reachable over the network. Prefer 127.0.0.1 and forward it instead: ssh -L {}:127.0.0.1:{} <host>",
                host, bound_port, bound_port
            ));
        }
        let url = server.url();
        self.logger
            .info(&format!("MCP server listening on {}. Register with:", url));
        println!(
            "claude mcp add --transport http penelope {} --header \"Authorization: Bearer {}\"",
            url, token
        );
        let _ = save_config(
            &self.options.basedir,
            &McpConfig {
                host: host.clone(),
                port: bound_port,
                token: token.clone(),
            },
        );
        self.mcp = Some(server);
        Ok(())
    }

    /// Accept pending MCP HTTP connections.
    pub fn mcp_accept(&mut self) {
        let mut accepted = Vec::new();
        let token = match self.mcp.as_ref() {
            Some(server) => {
                let listener = &server.listener;
                loop {
                    match listener.accept() {
                        Ok((stream, _peer)) => accepted.push(stream),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(_) => break,
                    }
                }
                server.token.clone()
            }
            None => return,
        };
        for mut stream in accepted {
            let conn_id = self.next_conn_id;
            self.next_conn_id += 1;
            let token_mio = self.alloc_token(TokenKind::McpConn(conn_id));
            if self
                .poll
                .registry()
                .register(&mut stream, token_mio, Interest::READABLE)
                .is_err()
            {
                continue;
            }
            self.mcp_conns.insert(
                conn_id,
                McpConnection {
                    server_token: token.clone(),
                    stream,
                    token: token_mio,
                    inbuf: Vec::new(),
                    outbuf: VecDeque::new(),
                    busy: false,
                    closing: false,
                    write_interest: false,
                },
            );
        }
    }

    /// Handle readiness for an MCP connection.
    pub fn mcp_event(&mut self, conn_id: u64, readable: bool, writable: bool) {
        let Some(mut conn) = self.mcp_conns.remove(&conn_id) else {
            return;
        };
        if readable && !conn.busy && !conn.closing {
            let mut buf = [0u8; 16384];
            loop {
                match std::io::Read::read(&mut conn.stream, &mut buf) {
                    Ok(0) => {
                        conn.closing = true;
                        break;
                    }
                    Ok(n) => {
                        conn.inbuf.extend_from_slice(&buf[..n]);
                        if conn.inbuf.len() > MAX_HEADER_BYTES + MAX_OUTPUT + 1024 {
                            conn.enqueue_http(400, None);
                            conn.closing = true;
                            break;
                        }
                        if let Some(request) = parse_mcp_request(&mut conn.inbuf) {
                            self.handle_mcp_request(conn_id, &mut conn, request);
                            break;
                        }
                        if n < buf.len() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        conn.closing = true;
                        break;
                    }
                }
            }
        }
        if (writable || !conn.outbuf.is_empty()) && !conn.flush_out() {
            conn.closing = true;
        }
        if conn.closing && conn.outbuf.is_empty() {
            let _ = self.poll.registry().deregister(&mut conn.stream);
            self.tokens
                .retain(|_, k| !matches!(k, TokenKind::McpConn(id) if *id == conn_id));
            return;
        }
        let wants_write = !conn.outbuf.is_empty();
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
        self.mcp_conns.insert(conn_id, conn);
    }

    fn handle_mcp_request(&mut self, conn_id: u64, conn: &mut McpConnection, request: McpRequest) {
        if request.method != "POST" {
            if conn.enqueue_http(405, None) {
                conn.closing = true;
            }
            return;
        }
        if let Some(origin) = request.header("Origin") {
            if !origin_allowed(origin) {
                conn.enqueue_http(401, None);
                conn.closing = true;
                return;
            }
        }
        let auth_ok = request
            .header("Authorization")
            .and_then(|value| value.strip_prefix("Bearer "))
            .map(|token| token_matches(token, &conn.server_token))
            .unwrap_or(false);
        if !auth_ok {
            conn.enqueue_http(401, None);
            conn.closing = true;
            return;
        }
        if request.body.len() > MAX_OUTPUT {
            conn.enqueue_http(400, None);
            conn.closing = true;
            return;
        }
        let parsed: std::result::Result<Value, _> = if request.body.is_empty() {
            Ok(json!({}))
        } else {
            serde_json::from_slice(&request.body)
        };
        let value = match parsed {
            Ok(v) => v,
            Err(_) => {
                let err = json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "Parse error"}});
                if conn.enqueue_http(200, Some(&err.to_string())) {
                    conn.closing = true;
                }
                return;
            }
        };
        if let Value::Array(items) = value {
            let mut replies = Vec::new();
            let mut async_used = false;
            for item in items {
                match self.handle_jsonrpc(conn_id, &item, false) {
                    RpcStep::Reply(reply) => replies.push(reply),
                    RpcStep::NoContent => {}
                    RpcStep::Async => {
                        async_used = true;
                    }
                }
            }
            if async_used {
                // Async tool replies arrive separately; do not drop the sync
                // replies already collected in this batch.
                if !replies.is_empty() {
                    let _ = conn.enqueue_http(200, Some(&Value::Array(replies).to_string()));
                }
                return;
            }
            if replies.is_empty() {
                conn.enqueue_http(202, None);
                conn.closing = true;
            } else if conn.enqueue_http(200, Some(&Value::Array(replies).to_string())) {
                conn.closing = true;
            }
            return;
        }
        match self.handle_jsonrpc(conn_id, &value, true) {
            RpcStep::Reply(reply) => {
                let text = reply.to_string();
                if conn.enqueue_http(200, Some(&text)) {
                    conn.closing = true;
                }
            }
            RpcStep::NoContent => {
                conn.enqueue_http(202, None);
                conn.closing = true;
            }
            RpcStep::Async => {
                conn.busy = true;
            }
        }
    }

    /// Send a JSON-RPC response for an asynchronous MCP tool call.
    pub fn mcp_send_jsonrpc(&mut self, conn_id: u64, message: Value) {
        let Some(mut conn) = self.mcp_conns.remove(&conn_id) else {
            return;
        };
        let text = message.to_string();
        conn.busy = false;
        // The response is terminal for this request: mark closing in BOTH
        // branches, otherwise a successful enqueue leaves the connection
        // registered READABLE|WRITABLE with an empty outbuf and the event
        // loop spins at 100% CPU.
        if !conn.enqueue_http(200, Some(&text)) {
            conn.closing = true;
            let _ = conn.enqueue_http(500, Some("{\"error\":\"response too large\"}"));
            self.logger
                .error("MCP response exceeded the output queue; sending 500");
        } else {
            conn.closing = true;
        }
        if !conn.flush_out() {
            conn.closing = true;
        }
        if !(conn.closing && conn.outbuf.is_empty()) {
            let interest = Interest::READABLE | Interest::WRITABLE;
            if self
                .poll
                .registry()
                .reregister(&mut conn.stream, conn.token, interest)
                .is_ok()
            {
                conn.write_interest = true;
            }
            self.mcp_conns.insert(conn_id, conn);
        } else {
            let _ = self.poll.registry().deregister(&mut conn.stream);
            // The connection is gone: free its token entry too (it leaked
            // until process exit).
            self.tokens
                .retain(|_, k| !matches!(k, TokenKind::McpConn(id) if *id == conn_id));
        }
    }
}

/// One parsed MCP HTTP request.
struct McpRequest {
    method: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl McpRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn parse_mcp_request(inbuf: &mut Vec<u8>) -> Option<McpRequest> {
    let header_end = inbuf.windows(4).position(|w| w == b"\r\n\r\n")?;
    if header_end > MAX_HEADER_BYTES {
        inbuf.clear();
        return None;
    }
    let header_text = String::from_utf8_lossy(&inbuf[..header_end]).into_owned();
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let _path = parts.next()?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let content_length = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("Content-Length"))
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    // Unauthenticated DoS guard: reject absurd lengths before any arithmetic
    // (usize::MAX used to overflow into an out-of-bounds slice panic).
    if content_length > MAX_OUTPUT {
        inbuf.clear();
        return None;
    }
    let body_start = header_end.checked_add(4)?;
    let body_end = body_start.checked_add(content_length)?;
    if inbuf.len() < body_end {
        return None;
    }
    let body = inbuf[body_start..body_end].to_vec();
    *inbuf = Vec::new();
    Some(McpRequest {
        method,
        headers,
        body,
    })
}

enum RpcStep {
    Reply(Value),
    NoContent,
    Async,
}

fn parse_session_id(args: &Value) -> std::result::Result<u32, String> {
    let value = args
        .get("session_id")
        .ok_or_else(|| "session_id must be an integer".to_string())?;
    // Truncating u64 -> u32 silently mapped huge ids onto valid sessions
    // (e.g. 4294967297 -> 1). Reject anything out of range instead.
    if let Some(n) = value.as_u64() {
        return u32::try_from(n).map_err(|_| "session_id out of range".to_string());
    }
    if let Some(n) = value.as_i64() {
        if n >= 0 {
            return u32::try_from(n).map_err(|_| "session_id out of range".to_string());
        }
    }
    if let Some(s) = value.as_str() {
        if let Ok(n) = s.trim().parse::<i64>() {
            if n >= 0 {
                return u32::try_from(n).map_err(|_| "session_id out of range".to_string());
            }
        }
    }
    Err("session_id must be an integer".to_string())
}

fn session_summary(session: &crate::session::Session) -> Value {
    json!({
        "id": session.id,
        "name": session.name,
        "ip": session.peer_ip,
        "port": session.peer_port,
        "OS": session.os.map(|o| o.as_str()),
        "type": session.session_type.as_str(),
        "subtype": session.subtype.map(|s| match s {
            crate::session::ShellSubtype::Cmd => "cmd",
            crate::session::ShellSubtype::Psh => "psh",
        }),
        "user": session.user,
        "source": session.source,
    })
}

impl App {
    fn handle_jsonrpc(&mut self, conn_id: u64, req: &Value, allow_async: bool) -> RpcStep {
        let Some(obj) = req.as_object() else {
            return RpcStep::Reply(
                json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32600, "message": "Invalid Request"}}),
            );
        };
        let req_id = obj.get("id").cloned().unwrap_or(Value::Null);
        let method = obj.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));
        match method {
            "initialize" => {
                let want = params
                    .get("protocolVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let version = if PROTOCOL_VERSIONS.contains(&want) {
                    want
                } else {
                    PROTOCOL_VERSIONS[0]
                };
                RpcStep::Reply(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": version,
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "penelope", "version": "1.0.0"}
                    }
                }))
            }
            "tools/list" => RpcStep::Reply(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": tool_schemas()}
            })),
            "tools/call" => {
                let name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match self.call_mcp_tool(conn_id, name, &args, &req_id, allow_async) {
                    ToolOutcome::Sync(result) => {
                        let text = if let Some(err) = result.get("error").and_then(|e| e.as_str()) {
                            format!("Error: {}", err)
                        } else {
                            serde_json::to_string_pretty(&result)
                                .unwrap_or_else(|_| "{}".to_string())
                        };
                        let (clamped, truncated) = truncate_output(&text);
                        let final_text = if truncated {
                            format!("{}\n...[truncated, {} bytes total]", clamped, text.len())
                        } else {
                            clamped
                        };
                        RpcStep::Reply(json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "content": [{"type": "text", "text": final_text}],
                                "isError": result.get("error").is_some()
                            }
                        }))
                    }
                    ToolOutcome::Error(message) => RpcStep::Reply(json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": message}
                    })),
                    ToolOutcome::Pending => RpcStep::Async,
                }
            }
            other if other.starts_with("notifications/") => RpcStep::NoContent,
            _ => {
                if req_id.is_null() {
                    RpcStep::NoContent
                } else {
                    RpcStep::Reply(json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32601, "message": format!("method not found: {}", method)}
                    }))
                }
            }
        }
    }

    fn call_mcp_tool(
        &mut self,
        conn_id: u64,
        name: &str,
        args: &Value,
        req_id: &Value,
        allow_async: bool,
    ) -> ToolOutcome {
        match name {
            "list_sessions" => {
                let sessions: Vec<Value> = self.sessions.values().map(session_summary).collect();
                ToolOutcome::Sync(json!({"sessions": sessions}))
            }
            "get_session_info" => {
                let sid = match parse_session_id(args) {
                    Ok(id) => id,
                    Err(e) => return ToolOutcome::Error(e),
                };
                let Some(session) = self.sessions.get(&sid) else {
                    return ToolOutcome::Error(format!("session {} not found", sid));
                };
                let mut info = session_summary(session);
                if let Some(obj) = info.as_object_mut() {
                    obj.insert("hostname".to_string(), json!(session.hostname));
                    obj.insert("system".to_string(), json!(session.system));
                    obj.insert("arch".to_string(), json!(session.arch));
                    obj.insert(
                        "cwd".to_string(),
                        json!(session.cwd_cache.clone().unwrap_or_default()),
                    );
                }
                ToolOutcome::Sync(info)
            }
            "kill_session" => {
                let sid = match parse_session_id(args) {
                    Ok(id) => id,
                    Err(e) => return ToolOutcome::Error(e),
                };
                if !self.sessions.contains_key(&sid) {
                    return ToolOutcome::Error(format!("session {} not found", sid));
                }
                self.kill_session_now(sid);
                ToolOutcome::Sync(json!({"ok": true}))
            }
            "exec_in_session" => {
                let sid = match parse_session_id(args) {
                    Ok(id) => id,
                    Err(e) => return ToolOutcome::Error(e),
                };
                if !self.sessions.contains_key(&sid) {
                    return ToolOutcome::Error(format!("session {} not found", sid));
                }
                let cmd = args
                    .get("command")
                    .and_then(|c| c.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if cmd.is_empty() {
                    return ToolOutcome::Error("command is required".to_string());
                }
                let max_cmd = self.options.max_agent_command();
                if cmd.len() > max_cmd {
                    return ToolOutcome::Error(format!(
                        "command too long ({} bytes, max {})",
                        cmd.len(),
                        max_cmd
                    ));
                }
                if !allow_async {
                    return ToolOutcome::Error(
                        "exec_in_session is not supported inside a JSON-RPC batch".to_string(),
                    );
                }
                let pending = McpPending {
                    conn_id,
                    request_id: req_id.clone(),
                    tool: "exec_in_session".to_string(),
                };
                if let Some(session) = self.sessions.get_mut(&sid) {
                    session.push_task(crate::session::Task::ExecCollect { cmd, mcp: pending });
                }
                ToolOutcome::Pending
            }
            "upload_to_session" => {
                let sid = match parse_session_id(args) {
                    Ok(id) => id,
                    Err(e) => return ToolOutcome::Error(e),
                };
                if !self.sessions.contains_key(&sid) {
                    return ToolOutcome::Error(format!("session {} not found", sid));
                }
                let local_path = args
                    .get("local_path")
                    .and_then(|c| c.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if local_path.is_empty() {
                    return ToolOutcome::Error("local_path is required".to_string());
                }
                if !allow_async {
                    return ToolOutcome::Error(
                        "upload_to_session is not supported inside a JSON-RPC batch".to_string(),
                    );
                }
                let remote = args
                    .get("remote_path")
                    .and_then(|c| c.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string());
                let items: Vec<String> = local_path
                    .split_whitespace()
                    .map(|s| s.to_string())
                    .collect();
                let pending = McpPending {
                    conn_id,
                    request_id: req_id.clone(),
                    tool: "upload_to_session".to_string(),
                };
                if let Some(session) = self.sessions.get_mut(&sid) {
                    session.push_task(crate::session::Task::Upload {
                        items,
                        remote_dir: remote,
                        mcp: Some(pending),
                        follow_up: None,
                    });
                }
                ToolOutcome::Pending
            }
            "download_from_session" => {
                let sid = match parse_session_id(args) {
                    Ok(id) => id,
                    Err(e) => return ToolOutcome::Error(e),
                };
                let Some(session) = self.sessions.get(&sid) else {
                    return ToolOutcome::Error(format!("session {} not found", sid));
                };
                let remote = args
                    .get("remote_path")
                    .and_then(|c| c.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if remote.is_empty() {
                    return ToolOutcome::Error("remote_path is required".to_string());
                }
                if !allow_async {
                    return ToolOutcome::Error(
                        "download_from_session is not supported inside a JSON-RPC batch"
                            .to_string(),
                    );
                }
                let dest = session.directory.join("downloads");
                let pending = McpPending {
                    conn_id,
                    request_id: req_id.clone(),
                    tool: "download_from_session".to_string(),
                };
                if let Some(session) = self.sessions.get_mut(&sid) {
                    session.push_task(crate::session::Task::Download {
                        items: vec![remote],
                        dest: Some(dest.display().to_string()),
                        open_after: false,
                        mcp: Some(pending),
                    });
                }
                ToolOutcome::Pending
            }
            other => ToolOutcome::Error(format!("unknown tool: {}", other)),
        }
    }

    pub(crate) fn kill_session_now(&mut self, id: u32) {
        self.run_module_end_hook(id);
        self.stop_forwardings_for_session(id);
        if let Some(mut session) = self.sessions.remove(&id) {
            session.fail_pending_mcp(self);
            let was_ready = session.ready();
            let host = session.name.clone();
            let _ = session.socket.deregister(self.poll.registry());
            session.shutdown();
            if self.attached == Some(id) {
                self.attached = None;
            }
            self.logger.warn(&format!("Session {} killed", id));
            if was_ready {
                self.maintain_after_death(&host);
            }
        }
    }
}

enum ToolOutcome {
    Sync(Value),
    Error(String),
    Pending,
}

/// Like `truncate_output` but with an explicit cap (char-boundary safe).
fn truncate_output_inner(text: &str, cap: usize) -> (String, bool) {
    if text.len() <= cap {
        return (text.to_string(), false);
    }
    let mut end = cap;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (text[..end].to_string(), true)
}

fn truncate_output(text: &str) -> (String, bool) {
    if text.len() <= MAX_OUTPUT {
        return (text.to_string(), false);
    }
    let mut end = MAX_OUTPUT;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (text[..end].to_string(), true)
}

fn tool_result_value(pending: &McpPending, result: std::result::Result<Value, String>) -> Value {
    match result {
        Ok(value) => {
            let text = if let Some(err) = value.get("error").and_then(|e| e.as_str()) {
                format!("Error: {}", err)
            } else {
                serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".to_string())
            };
            // C1 (final form): the inner text is embedded as an escaped JSON
            // string - control chars expand up to 6x. Cap it so even the
            // worst case always fits the output queue.
            const INNER_CAP: usize = MAX_OUTPUT / 8;
            let (clamped, truncated) = truncate_output_inner(&text, INNER_CAP);
            let final_text = if truncated {
                format!("{}\n...[truncated, {} bytes total]", clamped, text.len())
            } else {
                clamped
            };
            json!({
                "jsonrpc": "2.0",
                "id": pending.request_id,
                "result": {
                    "content": [{"type": "text", "text": final_text}],
                    "isError": value.get("error").is_some()
                }
            })
        }
        Err(message) => json!({
            "jsonrpc": "2.0",
            "id": pending.request_id,
            "result": {
                "content": [{"type": "text", "text": format!("Error: {}", message)}],
                "isError": true
            }
        }),
    }
}

/// Complete an async exec request with output or error.
pub fn complete_exec(
    app: &mut App,
    pending: &McpPending,
    result: std::result::Result<String, String>,
) {
    let value = match result {
        Ok(output) => tool_result_value(pending, Ok(json!({"output": output}))),
        Err(message) => tool_result_value(pending, Ok(json!({"error": message}))),
    };
    app.mcp_send_jsonrpc(pending.conn_id, value);
}

/// Complete an async upload request.
pub fn complete_upload(
    app: &mut App,
    pending: &McpPending,
    result: std::result::Result<Vec<String>, String>,
) {
    let value = match result {
        Ok(uploaded) => tool_result_value(pending, Ok(json!({"uploaded": uploaded}))),
        Err(message) => tool_result_value(pending, Ok(json!({"error": message}))),
    };
    app.mcp_send_jsonrpc(pending.conn_id, value);
}

/// Complete an async download request.
pub fn complete_download(
    app: &mut App,
    pending: &McpPending,
    result: std::result::Result<Vec<String>, String>,
) {
    let value = match result {
        Ok(downloaded) => tool_result_value(pending, Ok(json!({"downloaded": downloaded}))),
        Err(message) => tool_result_value(pending, Ok(json!({"error": message}))),
    };
    app.mcp_send_jsonrpc(pending.conn_id, value);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_compare_constant_time() {
        assert!(token_matches("secret", "secret"));
        assert!(!token_matches("secret", "secrex"));
        assert!(!token_matches("short", "longer"));
        assert!(!token_matches("", "x"));
    }

    #[test]
    fn origin_restriction() {
        assert!(origin_allowed("http://127.0.0.1:8080"));
        assert!(origin_allowed("http://localhost"));
        assert!(origin_allowed("https://localhost:3000"));
        assert!(!origin_allowed("http://evil.example"));
        assert!(!origin_allowed("http://127.0.0.1.evil.example"));
    }

    #[test]
    fn config_round_trip_with_private_mode() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = McpConfig {
            host: "127.0.0.1".to_string(),
            port: 12345,
            token: "abc".to_string(),
        };
        save_config(dir.path(), &config).expect("save");
        let loaded = load_config(dir.path());
        assert_eq!(loaded.host, "127.0.0.1");
        assert_eq!(loaded.port, 12345);
        assert_eq!(loaded.token, "abc");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(config_path(dir.path()))
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn parses_mcp_request_with_body() {
        let mut buf =
            b"POST / HTTP/1.1\r\nAuthorization: Bearer x\r\nContent-Length: 2\r\n\r\n{}".to_vec();
        let req = parse_mcp_request(&mut buf).expect("request");
        assert_eq!(req.method, "POST");
        assert_eq!(req.header("authorization"), Some("Bearer x"));
        assert_eq!(req.body, b"{}");
    }

    #[test]
    fn truncates_long_output() {
        let text = "a".repeat(MAX_OUTPUT + 10);
        let (clamped, truncated) = truncate_output(&text);
        assert!(truncated);
        assert_eq!(clamped.len(), MAX_OUTPUT);
        let (same, not_truncated) = truncate_output("hi");
        assert!(!not_truncated);
        assert_eq!(same, "hi");
    }

    #[test]
    fn tool_schemas_include_all_tools() {
        let schemas = tool_schemas();
        let names: Vec<&str> = schemas
            .as_array()
            .expect("array")
            .iter()
            .filter_map(|t| t.get("name").and_then(|n| n.as_str()))
            .collect();
        for expected in [
            "list_sessions",
            "get_session_info",
            "exec_in_session",
            "kill_session",
            "upload_to_session",
            "download_from_session",
        ] {
            assert!(names.contains(&expected), "missing {expected}");
        }
    }

    #[test]
    fn session_ids_parse_from_json() {
        assert_eq!(parse_session_id(&json!({"session_id": 3})).expect("id"), 3);
        assert_eq!(
            parse_session_id(&json!({"session_id": "4"})).expect("id"),
            4
        );
        assert!(parse_session_id(&json!({})).is_err());
        assert!(parse_session_id(&json!({"session_id": -1})).is_err());
    }
}
