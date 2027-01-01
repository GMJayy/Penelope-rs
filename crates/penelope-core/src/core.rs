//! Application context, event loop and cross-module coordination.

use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mio::net::TcpStream;
use mio::{Events, Interest, Poll, Token, Waker};

use crate::config::Options;
use crate::error::{Error, Result};
use crate::http_server::{HttpConnection, HttpServer};
use crate::log::Logger;
use crate::mcp::{McpConnection, McpPending, McpServer};
use crate::menu::lineedit::{LineAction, LineEditor};
use crate::menu::registry::{CommandRegistry, Resolution};
use crate::menu::MenuState;
use crate::modules::{register_builtin_modules, ModuleRegistry};
use crate::net::Listener;
use crate::platform::{Interfaces, TerminalGuard};
use crate::session::{self, Session, SessionType, Task};
use crate::terminal::{Key, KeyDecoder};
use crate::util::{color, paint};
use crate::worker::{LoopCallback, WorkerPool};

/// Maximum number of input bytes processed per event-loop turn on Windows.
#[cfg(windows)]
const WIN_INPUT_QUEUE: usize = 256;

/// What a poll token refers to.
#[derive(Debug, Clone)]
pub enum TokenKind {
    /// Worker pool / Windows input waker.
    Waker,
    /// Unix stdin terminal input.
    TerminalInput,
    /// Reverse shell listener.
    Listener(u32),
    /// Session socket.
    Session(u32),
    /// HTTP file server listener.
    HttpListener(u32),
    /// HTTP file server connection.
    HttpConn(u64),
    /// MCP HTTP listener.
    McpListener,
    /// MCP HTTP connection.
    McpConn(u64),
    /// Port forwarding local listener.
    PortFwdListener(u32),
    /// Port forwarding local client connection.
    PortFwdConn(u64),
}

/// Terminal input state.
pub struct TerminalState {
    /// Raw mode guard.
    pub guard: Option<TerminalGuard>,
    /// True when raw mode is active.
    pub raw: bool,
    /// Key decoder used for menu/readline input.
    pub decoder: KeyDecoder,
    /// Escape-sequence matching buffer for PTY detach keys.
    pub escape_buf: Vec<u8>,
    /// When the escape buffer first held bytes (flush partial holds).
    pub escape_at: Option<Instant>,
    /// Streaming bracketed-paste stripping state for raw sessions.
    pub paste_state: Vec<u8>,
    #[cfg(windows)]
    win_rx: Option<std::sync::mpsc::Receiver<Vec<u8>>>,
}

/// Port forwarding descriptor (local endpoint through a session).
#[derive(Debug, Clone)]
pub struct PortForward {
    /// Forwarding id.
    pub id: u32,
    /// Session used for the tunnel.
    pub session_id: u32,
    /// Local listen host.
    pub lhost: String,
    /// Local listen port.
    pub lport: u16,
    /// Remote host resolved by the target.
    pub rhost: String,
    /// Remote port.
    pub rport: u16,
    /// Poll token of the local listener.
    pub token: Token,
}

/// A local client connection of a port forwarding.
/// Session outbuf backpressure threshold for portfwd reads.
const MAX_PORTFWD_BACKPRESSURE: usize = 4 * 1024 * 1024;
/// Local client outbuf cap (OOM guard).
pub const MAX_PORTFWD_OUTBUF: usize = 8 * 1024 * 1024;

pub struct PortFwdConn {
    /// Client socket.
    pub socket: TcpStream,
    /// Poll token of this connection (from alloc_token).
    pub token: Token,
    /// READABLE removed while the session outbuf drains (R3 re-arm).
    pub throttled: bool,
    /// True when the socket was deregistered (needs register(), not
    /// reregister() — EPOLL_CTL_MOD on a removed fd fails with ENOENT).
    pub deregistered: bool,
    /// True when the stdin EOF frame was already sent by the session.
    pub eof_sent: bool,
    /// Forwarding id this connection belongs to.
    pub fwd_id: u32,
    /// Session serving this connection.
    pub session_id: u32,
    /// Agent stdin stream id (client -> target).
    pub stdin_id: [u8; 2],
    /// Pending data from the target waiting to be written to the client.
    pub outbuf: Vec<u8>,
    /// Whether WRITABLE interest is registered.
    pub write_interest: bool,
    /// Set when the target stream closed and the client should be closed
    /// after the outbuf is drained.
    pub remote_closed: bool,
}

/// Signal flags (Unix) used by the event loop.
struct SignalState {
    winch: Arc<AtomicBool>,
    interrupt: Arc<AtomicBool>,
    terminate: Arc<AtomicBool>,
}

/// The central application context. All state is owned here and passed
/// explicitly; there is no global mutable state outside the terminal restore
/// safety store.
pub struct App {
    /// Runtime options.
    pub options: Options,
    /// Host logger.
    pub logger: Logger,
    /// Poll instance.
    pub poll: Poll,
    /// Event buffer.
    pub events: Events,
    /// Waker used by workers and Windows input.
    pub waker: Arc<Waker>,
    /// Token table.
    pub tokens: HashMap<usize, TokenKind>,
    next_token: usize,
    /// Bounded worker pool.
    pub worker: WorkerPool,
    /// Reverse listeners by id.
    pub listeners: HashMap<u32, Listener>,
    /// Active sessions by id.
    pub sessions: HashMap<u32, Session>,
    /// Next listener id.
    pub next_listener_id: u32,
    /// Next session id.
    pub next_session_id: u32,
    /// File servers by id.
    pub fileservers: HashMap<u32, HttpServer>,
    /// File server connections by id.
    pub http_conns: HashMap<u64, HttpConnection>,
    /// Next file server id.
    pub next_fileserver_id: u32,
    /// MCP server, if enabled.
    pub mcp: Option<McpServer>,
    /// MCP connections by id.
    pub mcp_conns: HashMap<u64, McpConnection>,
    /// Local port forward descriptors.
    pub forwardings: HashMap<u32, PortForward>,
    /// Next forwarding id.
    pub next_forward_id: u32,
    /// Currently attached session.
    pub attached: Option<u32>,
    /// Menu state.
    pub menu: MenuState,
    /// Terminal state.
    pub terminal: TerminalState,
    /// Command registry (extensible).
    pub registry: CommandRegistry,
    /// Module registry (extensible).
    pub modules: ModuleRegistry,
    /// Cached network interfaces.
    pub interfaces_cache: Option<Interfaces>,
    /// Main loop running flag.
    pub running: bool,
    /// Whether the host terminal is interactive.
    pub interactive: bool,
    /// Connection id counter.
    pub next_conn_id: u64,
    /// Local client connections of port forwardings.
    pub portfwd_conns: HashMap<u64, PortFwdConn>,
    /// Local listeners of port forwardings.
    pub portfwd_listeners: HashMap<u32, mio::net::TcpListener>,
    /// Scripted input queue for tests/non-interactive runs.
    pub scripted_input: VecDeque<u8>,
    /// Trailing incomplete UTF-8 bytes held between stdin reads.
    #[cfg(unix)]
    input_hold: Vec<u8>,
    /// Local line editor for the attached Readline session.
    readline_editor: Option<crate::menu::lineedit::LineEditor>,
    /// Signal flags (Unix registers handlers).
    signals: SignalState,
    /// Last TCP signal sampling time.
    last_signal_sample: Option<Instant>,
    /// File servers scheduled to stop after their fetch window.
    deferred_server_stops: Vec<(Instant, u32)>,
    /// Lazily built self-signed TLS server config.
    tls_config: Option<Arc<rustls::ServerConfig>>,
    /// DNS resolutions still pending on the worker pool.
    pending_listeners: usize,
    listener_mode: bool,
}

impl App {
    /// Create the application context and prepare terminal/poll/worker state.
    pub fn new(options: Options) -> Result<Self> {
        let poll = Poll::new().map_err(|e| Error::Other(format!("poll create failed: {e}")))?;
        let events = Events::with_capacity(1024);
        let waker = Arc::new(
            Waker::new(poll.registry(), Token(0))
                .map_err(|e| Error::Other(format!("waker failed: {e}")))?,
        );
        let mut tokens = HashMap::new();
        tokens.insert(0usize, TokenKind::Waker);
        let logger = Logger::new(&options);
        let registry = crate::command::builtin_registry();
        let mut modules = ModuleRegistry::new();
        register_builtin_modules(&mut modules);
        if options.oscp_safe {
            crate::modules::apply_oscp_safe(&mut modules);
        }
        let menu = MenuState::new(&options);
        let interactive = crate::platform::is_stdin_tty();
        // P6: capture the local timezone BEFORE the worker threads spawn —
        // getrusage/localtime detection fails on multithreaded Linux.
        crate::util::init_local_offset();
        let worker = WorkerPool::new(4, Arc::clone(&waker));
        let signals = SignalState {
            winch: Arc::new(AtomicBool::new(false)),
            interrupt: Arc::new(AtomicBool::new(false)),
            terminate: Arc::new(AtomicBool::new(false)),
        };
        let mut terminal = TerminalState {
            guard: None,
            raw: false,
            decoder: KeyDecoder::new(),
            escape_buf: Vec::new(),
            escape_at: None,
            paste_state: Vec::new(),
            #[cfg(windows)]
            win_rx: None,
        };
        if interactive {
            match TerminalGuard::enter_raw() {
                Ok(guard) => {
                    terminal.guard = Some(guard);
                    terminal.raw = true;
                }
                Err(e) => {
                    logger.debug(&format!("cannot enter raw mode: {e}"));
                }
            }
        }
        let mut app = App {
            options,
            logger,
            poll,
            events,
            waker,
            tokens,
            next_token: 1,
            worker,
            listeners: HashMap::new(),
            sessions: HashMap::new(),
            next_listener_id: 1,
            next_session_id: 1,
            fileservers: HashMap::new(),
            http_conns: HashMap::new(),
            portfwd_conns: HashMap::new(),
            portfwd_listeners: HashMap::new(),
            next_fileserver_id: 1,
            mcp: None,
            mcp_conns: HashMap::new(),
            forwardings: HashMap::new(),
            next_forward_id: 1,
            attached: None,
            menu,
            terminal,
            registry,
            modules,
            interfaces_cache: None,
            running: false,
            interactive,
            next_conn_id: 1,
            scripted_input: VecDeque::new(),
            #[cfg(unix)]
            input_hold: Vec::new(),
            readline_editor: None,
            last_signal_sample: None,
            deferred_server_stops: Vec::new(),
            tls_config: None,
            pending_listeners: 0,
            listener_mode: false,
            signals,
        };
        // N6: capture the timezone before the worker pool spawns, also for
        // library users that do not go through the CLI main().
        crate::util::init_local_offset();
        if app.interactive {
            app.register_terminal_input();
            app.register_signals();
        }
        app.options.apply_proxy();
        if app.options.dev_mode {
            app.logger.critical("(!) THIS IS DEVELOPER MODE (!)");
        }
        Ok(app)
    }

    /// Allocate a poll token for a new readiness source.
    pub fn alloc_token(&mut self, kind: TokenKind) -> Token {
        let index = self.next_token;
        self.next_token += 1;
        self.tokens.insert(index, kind);
        Token(index)
    }

    /// Register terminal input and signal flags.
    fn register_terminal_input(&mut self) {
        // Unix: stdin is checked with poll(2) each loop iteration instead of
        // mio. O_NONBLOCK on fd 0 would leak to stdout through the shared
        // open file description and silently truncate large output.
        #[cfg(unix)]
        {}
        #[cfg(windows)]
        {
            use std::io::Read;
            use std::sync::mpsc::sync_channel;
            let (tx, rx) = sync_channel::<Vec<u8>>(WIN_INPUT_QUEUE);
            let waker = Arc::clone(&self.waker);
            let _ = std::thread::Builder::new()
                .name("penelope-console-input".to_string())
                .spawn(move || {
                    let mut stdin = std::io::stdin();
                    let mut buf = [0u8; 1024];
                    loop {
                        match stdin.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if tx.send(buf[..n].to_vec()).is_err() {
                                    break;
                                }
                                let _ = waker.wake();
                            }
                        }
                    }
                });
            self.terminal.win_rx = Some(rx);
        }
    }

    #[cfg(unix)]
    fn register_signals(&mut self) {
        use signal_hook::flag;
        let _ = flag::register(
            signal_hook::consts::SIGWINCH,
            Arc::clone(&self.signals.winch),
        );
        let _ = flag::register(
            signal_hook::consts::SIGINT,
            Arc::clone(&self.signals.interrupt),
        );
        for sig in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGHUP] {
            let _ = flag::register(sig, Arc::clone(&self.signals.terminate));
        }
    }

    #[cfg(not(unix))]
    fn register_signals(&mut self) {}

    /// Leave interactive mode (restore terminal, stop reading menu input).
    pub fn set_noninteractive(&mut self) {
        if let Some(mut guard) = self.terminal.guard.take() {
            guard.restore();
        }
        self.terminal.raw = false;
        self.interactive = false;
    }

    /// Network interfaces (cached).
    pub fn interfaces(&mut self) -> Interfaces {
        if self.interfaces_cache.is_none() {
            self.interfaces_cache = Some(Interfaces::discover());
        }
        self.interfaces_cache.clone().unwrap_or_default()
    }

    // ---------------------------------------------------------------------
    // Listeners and sessions
    // ---------------------------------------------------------------------

    /// Add a reverse shell listener. Returns the listener id.
    pub fn add_listener(
        &mut self,
        host: &str,
        port: Option<u16>,
        jump: Vec<String>,
    ) -> Result<u32> {
        self.add_listener_tls(host, port, jump, self.options.tls)
    }

    /// Add a reverse listener, optionally TLS.
    pub fn add_listener_tls(
        &mut self,
        host: &str,
        port: Option<u16>,
        jump: Vec<String>,
        tls: bool,
    ) -> Result<u32> {
        let ifaces = self.interfaces();
        let translated = ifaces.translate(if host.is_empty() { "0.0.0.0" } else { host });
        let port = port
            .filter(|p| *p != 0)
            .unwrap_or(self.options.default_listener_port);
        // Hostnames resolve on the worker pool; IP literals bind immediately.
        let is_literal = translated.parse::<std::net::IpAddr>().is_ok();
        if !is_literal {
            let host_s = translated.clone();
            self.pending_listeners += 1;
            let submitted = self.worker.submit(move || {
                // Resolve inside catch_unwind so a panic still produces the
                // accounting callback (pending_listeners never leaks).
                let resolved = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    crate::net::resolve_addr(&host_s, port)
                })) {
                    Ok(r) => r,
                    Err(_) => Err(Error::Net("DNS resolve panicked".to_string())),
                };
                Box::new(move |app: &mut App| {
                    app.pending_listeners = app.pending_listeners.saturating_sub(1);
                    match resolved {
                        Ok(addr) => {
                            let ip = addr.ip().to_string();
                            // 2.2: keep the tls flag through async resolution.
                            if let Err(e) = app.add_listener_tls(&ip, Some(port), jump.clone(), tls)
                            {
                                app.logger.error(&format!("listener bind failed: {e}"));
                            }
                        }
                        Err(e) => {
                            app.logger.error(&format!("listener bind failed: {e}"));
                        }
                    }
                })
            });
            if !submitted {
                self.pending_listeners = self.pending_listeners.saturating_sub(1);
                return Err(Error::Other("worker queue is full".to_string()));
            }
            return Ok(0);
        }
        let id = self.next_listener_id;
        self.next_listener_id += 1;
        let token = self.alloc_token(TokenKind::Listener(id));
        let bind_result = Listener::bind(id, token, &translated, port, jump, tls);
        let mut listener = match bind_result {
            Ok(l) => l,
            Err(e) => {
                self.tokens.remove(&token.0);
                return Err(e);
            }
        };
        if let Ok(addr) = listener.socket.local_addr() {
            listener.port = addr.port();
        }
        self.poll
            .registry()
            .register(&mut listener.socket, token, Interest::READABLE)
            .map_err(|e| {
                self.tokens.remove(&token.0);
                Error::Net(format!("poll register failed: {e}"))
            })?;
        self.logger
            .info(&crate::net::listener_banner(&listener, &ifaces));
        if self.options.payloads {
            let text = listener.payloads(None, crate::payloads::TargetOs::Both, &ifaces);
            print!("{}", text);
            let _ = std::io::stdout().flush();
        }
        self.listeners.insert(id, listener);
        Ok(id)
    }

    /// Stop (remove) a listener by id.
    pub fn stop_listener(&mut self, id: u32) {
        if let Some(listener) = self.listeners.remove(&id) {
            self.tokens
                .retain(|_, k| !matches!(k, TokenKind::Listener(lid) if *lid == id));
            self.logger.warn(&format!(
                "Stopping TCPListener({}:{})",
                listener.host, listener.port
            ));
        }
    }

    /// Handle a ready listener: accept pending connections.
    fn accept_on_listener(&mut self, listener_id: u32) {
        let mut accepted = Vec::new();
        if let Some(listener) = self.listeners.get_mut(&listener_id) {
            loop {
                match listener.socket.accept() {
                    Ok((stream, peer)) => accepted.push((stream, peer, listener.port)),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }
        for (mio_stream, peer, listener_port) in accepted {
            let tls = self
                .listeners
                .get(&listener_id)
                .map(|l| l.tls)
                .unwrap_or(false);
            // Convert to a std stream for the Transport wrapper; try_clone
            // duplicates the fd, then the mio handle is dropped.
            // Transport holds the mio stream directly (cross-platform).
            let std_stream = mio_stream;
            let transport = if tls {
                let config = self.tls_config();
                match config {
                    Some(config) => match rustls::ServerConnection::new(config) {
                        Ok(conn) => crate::net::tls::Transport::tls(std_stream, conn),
                        Err(e) => {
                            self.logger.error(&format!("TLS setup failed: {e}"));
                            continue;
                        }
                    },
                    None => crate::net::tls::Transport::plain(std_stream),
                }
            } else {
                crate::net::tls::Transport::plain(std_stream)
            };
            if self.options.max_sessions <= 0
                || self
                    .sessions
                    .values()
                    .filter(|s| s.peer_ip == peer.ip().to_string())
                    .count()
                    >= self.options.max_sessions as usize
            {
                self.logger.debug(&format!(
                    "Rejected {}: max sessions per host ({}) reached",
                    peer.ip(),
                    self.options.max_sessions
                ));
                continue;
            }
            let mut transport = transport;
            let local = transport.socket().local_addr().ok();
            if let Err(e) = self.spawn_session(
                transport,
                peer,
                local,
                Some(listener_id),
                "reverse",
                Some(listener_port),
            ) {
                self.logger.error(&format!("session setup failed: {e}"));
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_session(
        &mut self,
        mut transport: crate::net::tls::Transport,
        peer: SocketAddr,
        local: Option<SocketAddr>,
        listener_id: Option<u32>,
        source: &'static str,
        listener_port: Option<u16>,
    ) -> Result<u32> {
        let id = self.next_session_id;
        self.next_session_id += 1;
        let token = self.alloc_token(TokenKind::Session(id));
        transport
            .register(self.poll.registry(), token, Interest::READABLE)
            .map_err(|e| {
                self.tokens.remove(&token.0);
                Error::Net(format!("session register failed: {e}"))
            })?;
        let local_host = local
            .map(|a| a.ip().to_string())
            .unwrap_or_else(|| "127.0.0.1".to_string());
        let local_port = local.map(|a| a.port()).or(listener_port).unwrap_or(0);
        let mut session = Session::new(
            id,
            token,
            transport,
            peer.ip().to_string(),
            peer.port(),
            local_host,
            local_port,
            listener_id,
            source,
            &self.options,
        );
        session.begin(self);
        // boot probe bytes may already be queued; ensure WRITABLE interest if
        // the first write was partial (sessions start READABLE-only).
        if !session.outbuf.is_empty() && !session.write_interest {
            let interest = Interest::READABLE | Interest::WRITABLE;
            if session
                .socket
                .reregister(self.poll.registry(), session.token, interest)
                .is_ok()
            {
                session.write_interest = true;
            }
        }
        self.sessions.insert(id, session);
        Ok(id)
    }

    /// Connect out to a bind shell on `host:port`.
    pub fn connect_bind_shell(&mut self, host: &str, port: Option<u16>) -> Result<u32> {
        let port = port
            .filter(|p| *p != 0)
            .unwrap_or(self.options.default_bindshell_port);
        self.logger
            .info(&format!("Connecting to bind shell on {}:{}", host, port));
        // DNS + connect run on the worker pool so the event loop never blocks.
        let host_s = host.to_string();
        let submitted = self.worker.submit(move || {
            let result = crate::net::connect_bind(&host_s, port, Duration::from_secs(8));
            Box::new(move |app: &mut App| match result {
                Ok(stream) => {
                    let peer = stream.peer_addr().ok();
                    let local = stream.local_addr().ok();
                    let Some(peer) = peer else {
                        app.logger.error("connected stream has no peer address");
                        return;
                    };
                    let transport = crate::net::tls::Transport::plain(stream);
                    if let Err(e) = app.spawn_session(transport, peer, local, None, "bind", None) {
                        app.logger.error(&format!("bind shell session failed: {e}"));
                    }
                }
                Err(e) => {
                    app.logger.error(&format!("connect failed: {e}"));
                }
            })
        });
        if !submitted {
            return Err(Error::Other("worker queue is full".to_string()));
        }
        Ok(0)
    }

    /// Adopt an already connected standard library stream (library API).
    pub fn adopt_stream(
        &mut self,
        stream: std::net::TcpStream,
        peer_ip: &str,
        peer_port: u16,
    ) -> Result<u32> {
        stream.set_nonblocking(true)?;
        let peer = SocketAddr::new(
            peer_ip
                .parse::<std::net::IpAddr>()
                .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            peer_port,
        );
        let local = stream.local_addr().ok();
        let mio_stream = TcpStream::from_std(stream);
        self.spawn_session(
            crate::net::tls::Transport::plain(mio_stream),
            peer,
            local,
            None,
            "bind",
            None,
        )
    }

    /// Called by a session when its boot sequence finishes.
    pub fn on_session_ready(&mut self, id: u32) {
        // Clear the deferred flag first so this runs once per boot.
        if let Some(session) = self.sessions.get_mut(&id) {
            if !session.pending_ready {
                return;
            }
            session.pending_ready = false;
        } else {
            return;
        }
        let Some(snapshot) = self.sessions.get(&id) else {
            return;
        };
        let source = snapshot.source;
        let listener_id = snapshot.listener_id;
        let host_name = snapshot.name.clone();
        let session_type = snapshot.session_type;
        if self.options.single_session {
            if let Some(lid) = listener_id {
                self.stop_listener(lid);
            }
        }
        self.run_module_hook(true, false, id);
        // Maintain: spawn additional shells if below the configured count.
        if self.options.maintain > 1 {
            let count = self
                .sessions
                .values()
                .filter(|s| s.name == host_name)
                .count() as i64;
            if count < self.options.maintain {
                if let Some(session) = self.sessions.get_mut(&id) {
                    session.push_spawn(None, None);
                }
            }
        }

        let _ = (source, session_type);
        if self.attached.is_none() && !self.options.no_attach {
            if self.options.maintain > 1 {
                let count = self
                    .sessions
                    .values()
                    .filter(|s| s.name == host_name)
                    .count() as i64;
                if count >= self.options.maintain {
                    self.attach_session(id);
                }
            } else {
                self.attach_session(id);
            }
        }
        if self.interactive && self.attached.is_none() {
            self.menu.update_prompt();
            self.redraw_prompt();
        }
    }

    /// Run lifecycle module hooks (on_session_start / on_first_attach).
    pub fn run_module_hook(&mut self, on_start: bool, on_first_attach: bool, session_id: u32) {
        let modules = std::mem::take(&mut self.modules);
        let names: Vec<String> = modules
            .all()
            .iter()
            .filter(|m| {
                m.enabled()
                    && ((on_start && m.on_session_start())
                        || (on_first_attach && m.on_first_attach()))
            })
            .map(|m| m.name().to_string())
            .collect();
        for name in names {
            if let Some(module) = modules.get(&name) {
                if let Err(e) = module.run(self, session_id, "") {
                    self.logger.error(&format!("module hook failed: {e}"));
                }
            }
        }
        self.modules = modules;
    }

    /// Run `on_session_end` module hooks before a session is killed.
    pub fn run_module_end_hook(&mut self, session_id: u32) {
        let modules = std::mem::take(&mut self.modules);
        let names: Vec<String> = modules
            .all()
            .iter()
            .filter(|m| m.enabled() && m.on_session_end())
            .map(|m| m.name().to_string())
            .collect();
        for name in names {
            if let Some(module) = modules.get(&name) {
                if let Err(e) = module.run(self, session_id, "") {
                    self.logger.error(&format!("module hook failed: {e}"));
                }
            }
        }
        self.modules = modules;
    }

    /// Attach the terminal to a session.
    pub fn attach_session(&mut self, id: u32) -> bool {
        if self.attached.is_some() {
            return false;
        }
        let Some(session) = self.sessions.get(&id) else {
            return false;
        };
        let session_type = session.session_type;
        // Ctrl-C is forwarded to Raw shells (ISIG is off), so the detach key
        // there is the configured escape key (F12 by default), like PTY.
        let escape_key = if session_type == SessionType::Readline {
            "Ctrl-D".to_string()
        } else {
            self.options.escape.key.clone()
        };
        let log_path = session.log.path().map(|p| p.display().to_string());
        let last_lines: Vec<u8> = session.last_lines.iter().copied().collect();
        self.menu.editor.clear_line();
        self.logger.info(&format!(
            "Interacting with session [{}] - {} - Menu key {} <==",
            id,
            paint(session_type.as_str(), color::CYAN),
            paint(&escape_key, color::MAGENTA)
        ));
        if let Some(path) = log_path {
            self.logger.info(&format!("Session log: {}", path));
        }
        let run_first = self
            .sessions
            .get(&id)
            .map(|s| !s.first_attach_done)
            .unwrap_or(false);
        if run_first {
            if let Some(session) = self.sessions.get_mut(&id) {
                session.first_attach_done = true;
            }
            self.run_module_hook(false, true, id);
        }
        self.attached = Some(id);
        self.menu.set_selected(None);
        self.terminal.escape_buf.clear();
        self.terminal.paste_state.clear();
        self.terminal.decoder.reset();
        self.write_attached_raw(&Self::replay_lines(&last_lines, self.options.attach_lines));
        if session_type == SessionType::Pty {
            self.with_session(id, |_, session| session.on_host_resize());
        }
        true
    }

    /// Keep only the last `n` lines of the replay buffer (Python `attach_lines`).
    fn replay_lines(data: &[u8], n: usize) -> Vec<u8> {
        if n == 0 {
            return Vec::new();
        }
        let last_nl = data.iter().rposition(|&b| b == b'\n');
        let Some(last_nl) = last_nl else {
            return data.to_vec();
        };
        let mut count = 0usize;
        let mut start = 0usize;
        let mut i = last_nl;
        while i > 0 {
            if data[i - 1] == b'\n' {
                count += 1;
                if count == n {
                    start = i;
                    break;
                }
            }
            i -= 1;
        }
        if count < n {
            start = 0;
        }
        data[start..].to_vec()
    }

    /// Length of the leading complete UTF-8 portion of `bytes`.
    #[cfg(unix)]
    fn utf8_complete_len(bytes: &[u8]) -> usize {
        // Trust std: valid_up_to gives the complete boundary and error_len
        // distinguishes an incomplete tail (hold it) from an invalid
        // sequence (consume it so the input never wedges).
        match std::str::from_utf8(bytes) {
            Ok(_) => bytes.len(),
            Err(e) => match e.error_len() {
                // Incomplete sequence at the tail: hold the valid prefix.
                None => e.valid_up_to(),
                // Invalid bytes: consume them up to the boundary.
                Some(k) => e.valid_up_to() + k,
            },
        }
    }

    /// Detach the terminal from the currently attached session.
    pub fn detach_session(&mut self) {
        let Some(id) = self.attached.take() else {
            return;
        };
        self.terminal.escape_buf.clear();
        self.terminal.escape_at = None;
        self.terminal.paste_state.clear();
        self.terminal.decoder.reset();
        self.readline_editor = None;
        let _ = std::io::stdout().write_all(b"\r\n");
        let _ = std::io::stdout().flush();
        if self.sessions.contains_key(&id) {
            self.logger.warn("Session detached");
            self.menu.set_selected(Some(id));
            // Resync the cached remote cwd after detaching (Python sync_cwd).
            self.with_session(id, |_, session| {
                if session.agent {
                    session.push_task(Task::ChangeCwd {
                        path: ".".to_string(),
                    });
                }
            });
        } else if self.options.single_session && self.sessions.is_empty() {
            self.logger
                .info("Penelope exited due to Single Session mode");
            self.request_stop();
            return;
        } else {
            self.menu.set_selected(None);
        }
        self.menu.update_prompt();
        self.redraw_prompt();
    }

    /// Write raw bytes to stdout when attached.
    pub fn write_attached_raw(&mut self, data: &[u8]) {
        let mut out = std::io::stdout();
        let _ = out.write_all(data);
        let _ = out.flush();
    }

    /// Print the menu prompt (unless attached).
    pub fn redraw_prompt(&mut self) {
        if self.attached.is_some() || !self.interactive {
            return;
        }
        self.menu.editor.redraw();
    }

    /// Take a session out of the map for processing.
    fn take_session(&mut self, id: u32) -> Option<Session> {
        self.sessions.remove(&id)
    }

    /// Put a session back or finalize it when closed.
    fn put_session(&mut self, id: u32, mut session: Session) {
        if session.closed {
            session.shutdown();
            let _ = session.socket.deregister(self.poll.registry());
            self.tokens
                .retain(|_, k| !matches!(k, TokenKind::Session(sid) if *sid == id));
            self.on_session_closed(id, session);
        } else {
            let _ = self.tokens.get(&session.token.0).cloned();
            // Ensure readable interest plus writable interest when needed.
            let wants_write = !session.outbuf.is_empty() || session.socket.wants_write();
            if wants_write != session.write_interest {
                let interest = if wants_write {
                    Interest::READABLE | Interest::WRITABLE
                } else {
                    Interest::READABLE
                };
                if session
                    .socket
                    .reregister(self.poll.registry(), session.token, interest)
                    .is_ok()
                {
                    session.write_interest = wants_write;
                }
            }
            // Fire deferred boot-completion hooks now that the session is
            // back in the map (finish_boot runs while the session is taken).
            let fire_ready = session.pending_ready;
            self.sessions.insert(id, session);
            if fire_ready {
                self.on_session_ready(id);
            }
        }
    }

    /// Respawn a shell on `host` to satisfy `maintain` after a session of
    /// that host died (mirrors Python `Session.kill` -> `maintain`).
    pub fn maintain_after_death(&mut self, host: &str) {
        if self.options.maintain <= 1 || host.is_empty() {
            return;
        }
        let count = self
            .sessions
            .values()
            .filter(|s| s.ready() && s.name == host)
            .count() as i64;
        if count >= self.options.maintain {
            return;
        }
        // Python uses hosts[-1]: the last session of the host spawns.
        let candidate = self
            .sessions
            .values()
            .filter(|s| s.ready() && s.name == host)
            .map(|s| s.id)
            .max();
        if let Some(id) = candidate {
            self.logger.warn(&format!(
                " --- Session {} is trying to maintain {} active shells on {} ---",
                id, self.options.maintain, host
            ));
            self.with_session(id, |_, session| session.push_spawn(None, None));
        }
    }

    fn on_session_closed(&mut self, id: u32, mut _session: Session) {
        // Complete MCP pendings so clients never hang on a dead session.
        _session.fail_pending_mcp(self);
        if self.attached == Some(id) {
            self.attached = None;
            let _ = std::io::stdout().write_all(b"\r\n");
            self.logger.warn("Session detached (connection closed)");
            self.menu.set_selected(None);
            self.menu.update_prompt();
        }
        self.logger.warn(&format!("Session {} closed", id));
        if self.menu.selected == Some(id) {
            self.menu.set_selected(None);
        }
        if self.options.single_session && self.sessions.is_empty() {
            self.logger
                .info("Penelope exited due to Single Session mode");
            self.request_stop();
            return;
        }
        let host = _session.name.clone();
        let was_ready = _session.ready();
        self.stop_forwardings_for_session(id);
        if was_ready {
            self.maintain_after_death(&host);
        }
    }

    /// Number of DNS resolutions still pending for listeners.
    pub fn pending_listeners(&self) -> usize {
        self.pending_listeners
    }

    /// Set by the CLI listener mode: exit when every listener is gone.
    pub fn set_listener_mode(&mut self) {
        self.listener_mode = true;
    }

    /// Lazily generate the self-signed TLS server config.
    fn tls_config(&mut self) -> Option<Arc<rustls::ServerConfig>> {
        if self.tls_config.is_none() {
            match crate::net::tls::server_config() {
                Ok(config) => self.tls_config = Some(config),
                Err(e) => {
                    self.logger.error(&format!("TLS init failed: {e}"));
                }
            }
        }
        self.tls_config.clone()
    }

    /// Stop a file server after a delay (e.g. an agent fetch window).
    pub fn stop_file_server_after(&mut self, id: u32, secs: u64) {
        self.deferred_server_stops
            .push((Instant::now() + Duration::from_secs(secs), id));
    }

    /// Sample per-session TCP signal metrics every two seconds
    /// (mirrors Python `sample_signals`).
    fn sample_signals(&mut self) {
        let now = Instant::now();
        if let Some(last) = self.last_signal_sample {
            if now.duration_since(last) < Duration::from_secs(2) {
                return;
            }
        }
        self.last_signal_sample = Some(now);
        let ids: Vec<u32> = self.sessions.keys().copied().collect();
        for id in ids {
            let Some(mut session) = self.take_session(id) else {
                continue;
            };
            if let Some((rtt, jitter, retrans)) = session.tcp_signal() {
                let loss = match session.last_retrans {
                    Some(prev) => retrans > prev,
                    None => false,
                };
                session.last_retrans = Some(retrans);
                session.rtt_ms = Some(match session.rtt_ms {
                    None => rtt,
                    Some(prev) => 0.7 * prev + 0.3 * rtt,
                });
                session.jitter_ms = Some(match session.jitter_ms {
                    None => jitter,
                    Some(prev) => 0.7 * prev + 0.3 * jitter,
                });
                session.signal = crate::util::signal_level(session.rtt_ms, loss, session.jitter_ms);
            }
            self.put_session(id, session);
        }
    }

    /// Advance session timers and tasks.
    fn tick_sessions(&mut self) {
        let ids: Vec<u32> = self.sessions.keys().copied().collect();
        for id in ids {
            if let Some(mut session) = self.take_session(id) {
                session.tick(self);
                self.put_session(id, session);
            }
        }
    }

    // ---------------------------------------------------------------------
    // Terminal input
    // ---------------------------------------------------------------------

    /// Feed terminal bytes into the menu or attached session.
    pub fn feed_terminal_input(&mut self, bytes: &[u8]) {
        if let Some(id) = self.attached {
            self.handle_attached_input(id, bytes);
        } else {
            self.handle_menu_input(bytes);
        }
    }

    fn handle_menu_input(&mut self, bytes: &[u8]) {
        let keys = self.terminal.decoder.feed(bytes);
        if keys.is_empty() {
            return;
        }
        let mut editor = std::mem::take(&mut self.menu.editor);
        let mut action = LineAction::Continue;
        for key in keys {
            let mut completer = |text: &str| crate::menu::complete::complete_line(self, text);
            action = editor.handle_key(key, &mut completer);
            if action != LineAction::Continue {
                break;
            }
        }
        self.menu.editor = editor;
        match action {
            LineAction::Continue => {}
            LineAction::Submit(line) => {
                self.menu.editor.push_history(&line);
                self.menu.save_history();
                self.execute_line(&line);
                self.menu.update_prompt();
                self.redraw_prompt();
            }
            LineAction::Interrupt => {
                let _ = write!(std::io::stdout(), "^C\r\n");
                let _ = std::io::stdout().flush();
                self.redraw_prompt();
            }
            LineAction::Eof => {
                self.execute_line("EOF");
                self.menu.update_prompt();
                self.redraw_prompt();
            }
        }
    }

    fn handle_attached_input(&mut self, id: u32, bytes: &[u8]) {
        let Some(session) = self.sessions.get(&id) else {
            self.attached = None;
            return;
        };
        let session_type = session.session_type;
        match session_type {
            SessionType::Readline => {
                // Full local line editing (mirrors Python readline_loop):
                // echo, cursor movement, kill/yank-free basics and history.
                let keys = self.terminal.decoder.feed(bytes);
                for key in keys {
                    self.readline_key_action(key, id);
                    if self.attached.is_none() {
                        return;
                    }
                }
            }
            SessionType::Pty | SessionType::Raw => {
                let escape = self.options.escape.sequence.clone();
                self.terminal.escape_buf.extend_from_slice(bytes);
                if !self.terminal.escape_buf.is_empty() && self.terminal.escape_at.is_none() {
                    self.terminal.escape_at = Some(Instant::now());
                }
                // Match the detach sequence only when the buffer is exactly (or
                // ends with) the configured escape sequence.
                if !escape.is_empty() && self.terminal.escape_buf == escape {
                    self.terminal.escape_buf.clear();
                    self.terminal.escape_at = None;
                    self.detach_session();
                    return;
                }
                if !escape.is_empty()
                    && self.terminal.escape_buf.len() < escape.len()
                    && escape.starts_with(&self.terminal.escape_buf)
                {
                    return;
                }
                let data = std::mem::take(&mut self.terminal.escape_buf);
                self.terminal.escape_at = None;
                if session_type == SessionType::Raw {
                    // Ctrl-C is forwarded to the raw shell like upstream; the
                    // detach key (F12 / escape) is the only detach path.
                    let filtered = if self.options.keep_bracketed_paste {
                        data
                    } else {
                        self.strip_bracketed_paste(&data)
                    };
                    if filtered.is_empty() {
                        return;
                    }
                    self.with_session(id, |app, session| {
                        session.send_terminal_input(app, &filtered, true);
                    });
                } else {
                    self.with_session(id, |app, session| {
                        session.send_terminal_input(app, &data, false);
                    });
                }
            }
        }
    }

    /// Handle one decoded key for the attached Readline session with local
    /// line editing and history.
    fn readline_key_action(&mut self, key: Key, id: u32) {
        // Take the editor out so the completer can borrow `self`.
        let mut editor = self.readline_editor.take().unwrap_or_else(|| {
            let mut e = LineEditor::new();
            e.set_prompt("");
            e
        });
        let mut completer = |text: &str| crate::menu::complete::complete_line(self, text);
        let action = editor.handle_key(key, &mut completer);
        // Keep the editor (with history) except when detaching.
        if !matches!(action, LineAction::Eof) {
            self.readline_editor = Some(editor);
        }
        match action {
            LineAction::Continue => {}
            LineAction::Submit(line) => {
                let _ = write!(std::io::stdout(), "\r\n");
                let _ = std::io::stdout().flush();
                self.with_session(id, |_, session| session.send_line(&line));
            }
            LineAction::Interrupt => {
                // Clear the local line and interrupt the remote command.
                let _ = std::io::stdout().write_all(b"^C\r\n");
                let _ = std::io::stdout().flush();
                self.with_session(id, |app, session| {
                    session.send_terminal_input(app, b"\x03", true);
                });
            }
            LineAction::Eof => {
                // Ctrl-D on an empty line detaches (readline detach key).
                self.detach_session();
            }
        }
    }

    fn strip_bracketed_paste(&mut self, data: &[u8]) -> Vec<u8> {
        const START: &[u8] = b"\x1b[200~";
        const END: &[u8] = b"\x1b[201~";
        let mut out = Vec::with_capacity(data.len());
        let mut combined = std::mem::take(&mut self.terminal.paste_state);
        combined.extend_from_slice(data);
        let mut index = 0usize;
        while index < combined.len() {
            if combined[index..].starts_with(START) || combined[index..].starts_with(END) {
                index += 6;
                continue;
            }
            // Hold back any prefix (1-5 bytes) of a start/end marker that
            // straddles the read boundary, like the Python prefix table.
            let remaining = &combined[index..];
            let is_prefix =
                remaining.len() < 6 && (START.starts_with(remaining) || END.starts_with(remaining));
            if is_prefix {
                break;
            }
            out.push(combined[index]);
            index += 1;
        }
        // Stash the held prefix for the next read.
        if index < combined.len() {
            self.terminal.paste_state = combined[index..].to_vec();
        }
        out
    }

    // ---------------------------------------------------------------------
    // Menu execution
    // ---------------------------------------------------------------------

    /// Execute one menu line (also used by tests and library callers).
    pub fn execute_line(&mut self, line: &str) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        if let Some(rest) = trimmed.strip_prefix('!') {
            let recalled = rest
                .trim()
                .parse::<usize>()
                .ok()
                .and_then(|n| self.menu.editor.history().get(n.saturating_sub(1)).cloned());
            match recalled {
                Some(cmd) => {
                    let cmd_clone = cmd.clone();
                    self.execute_line(&cmd_clone);
                }
                None => self.logger.cmdlog_error("Invalid command number"),
            }
            return;
        }
        let (word, args) = match trimmed.split_once(' ') {
            Some((w, a)) => (w, a.trim()),
            None => (trimmed, ""),
        };
        let resolved = self.registry.resolve(word);
        let name = match resolved {
            Resolution::Found(name) => name,
            Resolution::NotFound => {
                if word == "EOF" {
                    name_for_eof(self, args);
                    return;
                }
                self.logger.cmdlog_warning(&format!(
                    "No such command: '{}'. Issue 'help' for all available commands",
                    trimmed
                ));
                return;
            }
            Resolution::Ambiguous(matches) => {
                self.logger.cmdlog_warning(&format!(
                    "Ambiguous command. Can mean any of: {:?}",
                    matches
                ));
                return;
            }
        };
        let Some(spec) = self.registry.find(name) else {
            return;
        };
        let handler = spec.handler;
        self.menu.lastcmd = trimmed.to_string();
        let stop = handler(self, args);
        if stop || self.menu.stop {
            self.request_stop();
        }
    }

    /// Request a clean shutdown.
    pub fn request_stop(&mut self) {
        self.menu.stop = true;
        self.running = false;
    }

    /// Kill everything and clean up (mirrors Core.stop()).
    pub fn shutdown(&mut self) {
        self.options.maintain = 0;
        let fwd_ids: Vec<u32> = self.forwardings.keys().copied().collect();
        for id in fwd_ids {
            self.stop_portfwd(id);
        }
        if !self.sessions.is_empty() {
            self.logger.warn("Killing sessions...");
            let ids: Vec<u32> = self.sessions.keys().copied().collect();
            for id in ids {
                if let Some(mut session) = self.sessions.remove(&id) {
                    session.shutdown();
                }
            }
        }
        let listener_ids: Vec<u32> = self.listeners.keys().copied().collect();
        for id in listener_ids {
            if let Some(listener) = self.listeners.remove(&id) {
                drop(listener);
                self.logger.warn(&format!("Stopping listener {}", id));
            }
        }
        let server_ids: Vec<u32> = self.fileservers.keys().copied().collect();
        for id in server_ids {
            if let Some(server) = self.fileservers.remove(&id) {
                self.logger
                    .warn(&format!("Shutting down Fileserver #{}", server.id));
            }
        }
        for (_, conn) in self.http_conns.drain() {
            drop(conn);
        }
        if let Some(mcp) = self.mcp.take() {
            self.logger
                .warn(&format!("Shutting down MCP server on {}", mcp.url()));
        }
        if let Some(mut guard) = self.terminal.guard.take() {
            guard.restore();
        }
        self.terminal.raw = false;
        self.menu.save_history();
    }

    // ---------------------------------------------------------------------
    // Event loop
    // ---------------------------------------------------------------------

    /// Run the event loop until stopped.
    pub fn run(&mut self) -> Result<()> {
        self.running = true;
        self.menu.active = true;
        if self.interactive && self.attached.is_none() {
            self.redraw_prompt();
        }
        while self.running && !self.menu.stop {
            // step() is the single processing path: poll, dispatch, signals,
            // workers, ticks, signal sampling, escape flush and stdin polling
            // all run identically here and in tests.
            self.step(Duration::from_millis(200));
        }
        Ok(())
    }

    /// Run one non-blocking event-loop iteration (used by tests and embedders).
    pub fn step(&mut self, timeout: Duration) {
        if self.poll.poll(&mut self.events, Some(timeout)).is_err() {
            return;
        }
        let ready: Vec<(Token, bool, bool)> = self
            .events
            .iter()
            .map(|e| (e.token(), e.is_readable(), e.is_writable()))
            .collect();
        for (token, readable, writable) in ready {
            self.dispatch_token(token, readable, writable);
        }
        self.check_signals();
        self.drain_workers();
        self.drain_windows_input();
        self.tick_sessions();
        #[cfg(unix)]
        if self.interactive && self.stdin_readable() {
            self.read_unix_stdin();
        }
        self.sample_signals();
        self.flush_stale_escape();
        self.run_deferred_stops();
        self.reap_idle_http_conns();
        // Listener-only mode with zero listeners left AND no active
        // sessions: nothing can ever arrive again - exit instead of
        // hanging forever. (Audit finding 1: stopping the last listener
        // used to kill live sessions.)
        if self.listener_mode
            && self.listeners.is_empty()
            && self.pending_listeners == 0
            && self.sessions.is_empty()
        {
            self.logger
                .warn("No listeners remain; exiting listener mode");
            self.request_stop();
        }
    }

    /// Stop file servers whose fetch window elapsed.
    fn run_deferred_stops(&mut self) {
        let now = Instant::now();
        let due: Vec<u32> = self
            .deferred_server_stops
            .iter()
            .filter(|(t, _)| *t <= now)
            .map(|(_, id)| *id)
            .collect();
        for id in due {
            self.deferred_server_stops.retain(|(_, sid)| *sid != id);
            self.stop_file_server(id);
        }
    }

    /// Non-blocking stdin readability check via poll(2) (no O_NONBLOCK, so
    /// stdout keeps its blocking flag through the shared file description).
    #[cfg(unix)]
    fn stdin_readable(&self) -> bool {
        use std::os::fd::AsRawFd;
        let fd = std::io::stdin().as_raw_fd();
        let mut pfd = [nix::poll::PollFd::new(
            unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) },
            nix::poll::PollFlags::POLLIN,
        )];
        matches!(
            nix::poll::poll(&mut pfd, nix::poll::PollTimeout::ZERO),
            Ok(n) if n > 0
        )
    }

    /// Flush escape bytes held too long so keystrokes are never swallowed.
    fn flush_stale_escape(&mut self) {
        let Some(t) = self.terminal.escape_at else {
            return;
        };
        if Instant::now().duration_since(t) <= Duration::from_millis(1000) {
            return;
        }
        self.terminal.escape_at = None;
        let data = std::mem::take(&mut self.terminal.escape_buf);
        if let Some(id) = self.attached {
            if !data.is_empty() {
                // send_terminal_input wraps PTY data in TLV frames and logs it.
                self.with_session(id, |app, session| {
                    session.send_terminal_input(app, &data, true);
                });
            }
        }
    }

    fn dispatch_token(&mut self, token: Token, readable: bool, writable: bool) {
        let Some(kind) = self.tokens.get(&token.0).cloned() else {
            return;
        };
        match kind {
            TokenKind::TerminalInput => {} // stdin is poll-driven on Unix
            TokenKind::Waker => {
                self.drain_workers();
            }
            TokenKind::Listener(id) => {
                if readable {
                    self.accept_on_listener(id);
                }
            }
            TokenKind::Session(id) => self.dispatch_session(id, readable, writable),
            TokenKind::HttpListener(id) => {
                if readable {
                    self.http_accept(id);
                }
            }
            TokenKind::HttpConn(conn_id) => self.http_event(conn_id, readable, writable),
            TokenKind::McpListener => {
                if readable {
                    self.mcp_accept();
                }
            }
            TokenKind::McpConn(conn_id) => self.mcp_event(conn_id, readable, writable),
            TokenKind::PortFwdListener(id) => {
                if readable {
                    self.portfwd_accept(id);
                }
            }
            TokenKind::PortFwdConn(conn_id) => self.portfwd_event(conn_id, readable, writable),
        }
    }

    fn dispatch_session(&mut self, id: u32, readable: bool, writable: bool) {
        if let Some(mut session) = self.take_session(id) {
            if readable {
                session.on_readable(self);
            }
            if writable && !session.closed {
                // C4: non-WouldBlock flush errors (EPIPE/ECONNRESET) mean
                // the session is dead - mark it instead of leaking it.
                if let Err(e) = session.socket.flush_tls() {
                    if e.kind() != std::io::ErrorKind::WouldBlock {
                        session.closed = true;
                    }
                }
                if !session.closed {
                    // N5: never re-flush a session just marked dead.
                    session.flush_outbuf();
                }
            }
            if !session.closed {
                session.pump_upload_stream();
            }
            self.put_session(id, session);
            self.resume_portfwd_throttle(id);
        }
    }

    fn drain_workers(&mut self) {
        let callbacks: Vec<LoopCallback> = self.worker.drain();
        for callback in callbacks {
            callback(self);
        }
    }

    #[cfg(unix)]
    fn read_unix_stdin(&mut self) {
        // fd 0 is blocking (O_NONBLOCK would leak to stdout); poll() gatekeeps
        // readability, so take a single read per iteration and drain the rest
        // on subsequent loops.
        let mut buf = [0u8; 8192];
        let mut data = Vec::new();
        match nix::unistd::read(std::io::stdin(), &mut buf) {
            Ok(n) if n > 0 => data.extend_from_slice(&buf[..n]),
            _ => {}
        }
        if !data.is_empty() {
            // Hold back an incomplete UTF-8 sequence at the read boundary so
            // multibyte characters split across reads are not mangled.
            self.input_hold.extend_from_slice(&data);
            let complete = Self::utf8_complete_len(&self.input_hold);
            let feed: Vec<u8> = self.input_hold.drain(..complete).collect();
            if !feed.is_empty() {
                self.feed_terminal_input(&feed);
            }
        }
    }

    #[cfg(not(unix))]
    fn read_unix_stdin(&mut self) {}

    #[cfg(windows)]
    fn drain_windows_input(&mut self) {
        let mut chunks = Vec::new();
        if let Some(rx) = self.terminal.win_rx.as_ref() {
            while let Ok(chunk) = rx.try_recv() {
                chunks.push(chunk);
                if chunks.len() >= WIN_INPUT_QUEUE {
                    break;
                }
            }
        }
        for chunk in chunks {
            self.feed_terminal_input(&chunk);
        }
    }

    #[cfg(not(windows))]
    fn drain_windows_input(&mut self) {}

    fn check_signals(&mut self) {
        if self.signals.terminate.swap(false, Ordering::Relaxed) {
            self.request_stop();
        }
        if self.signals.winch.swap(false, Ordering::Relaxed) {
            if let Some(id) = self.attached {
                self.with_session(id, |_, session| session.on_host_resize());
            }
        }
        if self.signals.interrupt.swap(false, Ordering::Relaxed) {
            if self.attached.is_some() {
                self.detach_session();
            } else if self.options.serve || !self.interactive {
                self.request_stop();
            } else {
                let _ = write!(std::io::stdout(), "^C\r\n");
                let _ = std::io::stdout().flush();
                self.redraw_prompt();
            }
        }
    }

    // ---------------------------------------------------------------------
    // Helpers used by sessions and modules
    // ---------------------------------------------------------------------

    /// Queue a task on a session (used by worker callbacks).
    pub fn queue_session_task(&mut self, session_id: u32, task: Task) {
        if let Some(session) = self.sessions.get_mut(&session_id) {
            if matches!(task, Task::UploadPrepared { .. }) {
                session.clear_upload_prep();
            }
            session.push_task(task);
        }
    }

    /// Run a closure with a session temporarily taken out of the registry.
    pub fn with_session<F: FnOnce(&mut App, &mut Session)>(&mut self, id: u32, f: F) {
        if let Some(mut session) = self.sessions.remove(&id) {
            f(self, &mut session);
            self.put_session(id, session);
        }
    }

    /// Kill a session by id (menu/MCP helper).
    pub fn kill_session_by_id(&mut self, id: u32) {
        self.kill_session_now(id);
    }

    /// Clear the upload preparation flag after a worker failure.
    pub fn clear_session_upload_prep(&mut self, session_id: u32) {
        if let Some(session) = self.sessions.get_mut(&session_id) {
            session.clear_upload_prep();
        }
    }

    /// Queue an upload on a session.
    pub fn session_push_upload(
        &mut self,
        session_id: u32,
        items: Vec<String>,
        remote: Option<String>,
    ) {
        if let Some(session) = self.sessions.get_mut(&session_id) {
            session.push_upload(items, remote);
        }
    }

    /// Queue an exec-print command on a session.
    pub fn session_push_exec_print(&mut self, session_id: u32, cmd: &str) {
        if let Some(session) = self.sessions.get_mut(&session_id) {
            session.push_exec_print(cmd);
        }
    }

    /// Download a script URL on the worker pool and queue it for execution.
    pub fn session_push_script_url(&mut self, session_id: u32, url: String) {
        let options = self.options.clone();
        let submitted = self.worker.submit(move || {
            let result = crate::transfer::url::fetch_url(&url, &options);
            Box::new(move |app| match result {
                Ok(downloaded) => app.queue_session_task(
                    session_id,
                    Task::Script {
                        content: downloaded.data,
                    },
                ),
                Err(e) => app.logger.error(&format!("script download failed: {e}")),
            })
        });
        if !submitted {
            self.logger
                .error("Worker queue is full; script download rejected");
        }
    }

    /// Download and extract an archive member, then queue an upload.
    pub fn session_upload_archive(
        &mut self,
        session_id: u32,
        url: String,
        member: Option<String>,
        flatten: bool,
        remote: Option<String>,
    ) {
        let options = self.options.clone();
        let submitted = self.worker.submit(move || {
            let prepared = prepare_archive_member(&url, member.as_deref(), flatten, &options);
            Box::new(move |app| match prepared {
                Ok(files) => app.queue_session_task(
                    session_id,
                    Task::UploadPrepared {
                        files,
                        remote_dir: remote,
                        mcp: None,
                        follow_up: None,
                    },
                ),
                Err(e) => app.logger.error(&format!("module download failed: {e}")),
            })
        });
        if !submitted {
            self.logger
                .error("Worker queue is full; module download rejected");
        }
    }

    /// Session facts for modules.
    pub fn session_meta(&self, id: u32) -> Option<crate::modules::SessionMeta> {
        let session = self.sessions.get(&id)?;
        Some(crate::modules::SessionMeta {
            os: session.os,
            system: session.system.clone(),
            arch: session.arch.clone(),
            cwd: session.cwd_cache.clone().unwrap_or_else(|| ".".to_string()),
            uploaded_paths: session.uploaded_paths.clone(),
        })
    }

    /// Local address of the session socket.
    pub fn session_local_host(&self, id: u32) -> Option<String> {
        self.sessions.get(&id).map(|s| s.local_host.clone())
    }

    /// Whether the session is a PowerShell subtype.
    pub fn session_is_psh(&self, id: u32) -> bool {
        self.sessions
            .get(&id)
            .map(|s| s.subtype == Some(session::ShellSubtype::Psh))
            .unwrap_or(false)
    }

    /// Clear tracked uploaded paths on a session.
    pub fn session_clear_uploaded_paths(&mut self, id: u32) {
        if let Some(session) = self.sessions.get_mut(&id) {
            session.uploaded_paths.clear();
        }
    }

    /// Start a local port forward through a session (not implemented yet).
    pub fn start_portfwd(
        &mut self,
        session_id: u32,
        lhost: &str,
        lport: u16,
        rhost: &str,
        rport: u16,
    ) {
        let agent = self
            .sessions
            .get(&session_id)
            .map(|s| s.agent)
            .unwrap_or(false);
        if !agent {
            self.logger
                .error("portfwd requires a session with the Python agent deployed");
            return;
        }
        let bind_host = if lhost.is_empty() { "127.0.0.1" } else { lhost };
        // Resolve hostnames on the worker pool; IP literals bind immediately.
        let parsed = if let Ok(ip) = bind_host.parse::<std::net::IpAddr>() {
            Some(std::net::SocketAddr::new(ip, lport))
        } else {
            None
        };
        let addr = match parsed {
            Some(a) => a,
            None => {
                let host_s = bind_host.to_string();
                let rhost_s = rhost.to_string();
                let submitted = self.worker.submit(move || {
                    let resolved = crate::net::resolve_addr(&host_s, lport);
                    Box::new(move |app: &mut App| match resolved {
                        Ok(addr) => app.finish_start_portfwd(session_id, addr, &rhost_s, rport),
                        Err(e) => {
                            app.logger.error(&format!("portfwd bind failed: {e}"));
                        }
                    })
                });
                if !submitted {
                    self.logger
                        .error("portfwd bind failed: worker queue is full");
                }
                return;
            }
        };
        self.finish_start_portfwd(session_id, addr, rhost, rport);
    }

    /// Bind the local port forwarding listener once the address is known.
    fn finish_start_portfwd(
        &mut self,
        session_id: u32,
        addr: std::net::SocketAddr,
        rhost: &str,
        rport: u16,
    ) {
        let bind_host = addr.ip().to_string();
        let lport = addr.port();
        let agent = self
            .sessions
            .get(&session_id)
            .map(|s| s.agent)
            .unwrap_or(false);
        if !agent {
            self.logger
                .error("portfwd requires a session with the Python agent deployed");
            return;
        }
        let id = self.next_forward_id;
        self.next_forward_id += 1;
        let mut socket = match mio::net::TcpListener::bind(addr) {
            Ok(s) => s,
            Err(e) => {
                self.logger.error(&format!("portfwd bind failed: {e}"));
                return;
            }
        };
        let token = self.alloc_token(TokenKind::PortFwdListener(id));
        if let Err(e) = self
            .poll
            .registry()
            .register(&mut socket, token, Interest::READABLE)
        {
            self.tokens.remove(&token.0);
            self.logger.error(&format!("portfwd register failed: {e}"));
            return;
        }
        self.portfwd_listeners.insert(id, socket);
        self.forwardings.insert(
            id,
            PortForward {
                id,
                session_id,
                lhost: bind_host.to_string(),
                lport,
                rhost: rhost.to_string(),
                rport,
                token,
            },
        );
        self.logger.info(&format!(
            "Setup Port Forwarding: {bind_host}:{lport} -> {rhost}:{rport}"
        ));
    }

    /// Stop a port forwarding and close its local connections.
    pub fn stop_portfwd(&mut self, id: u32) {
        let Some(fwd) = self.forwardings.remove(&id) else {
            return;
        };
        self.logger.warn(&format!(
            "Stopping Port Forwarding: {}:{} -> {}:{}",
            fwd.lhost, fwd.lport, fwd.rhost, fwd.rport
        ));
        self.tokens.remove(&fwd.token.0);
        self.portfwd_listeners.remove(&id);
        let conn_ids: Vec<u64> = self
            .portfwd_conns
            .iter()
            .filter(|(_, c)| c.fwd_id == id)
            .map(|(cid, _)| *cid)
            .collect();
        for cid in conn_ids {
            self.close_portfwd_conn(cid);
        }
    }

    /// Stop every forwarding of a session (used when the session dies).
    pub fn stop_forwardings_for_session(&mut self, session_id: u32) {
        let ids: Vec<u32> = self
            .forwardings
            .iter()
            .filter(|(_, f)| f.session_id == session_id)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            self.stop_portfwd(id);
        }
    }

    /// Accept a local client on a forwarding listener and open the tunnel.
    fn portfwd_accept(&mut self, fwd_id: u32) {
        loop {
            let mut accepted = None;
            if let Some(listener) = self.portfwd_listeners.get_mut(&fwd_id) {
                match listener.accept() {
                    Ok((socket, _)) => accepted = Some(socket),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(_) => {}
                }
            }
            let Some(socket) = accepted else {
                return;
            };
            let Some(fwd) = self.forwardings.get(&fwd_id).cloned() else {
                return;
            };
            self.open_portfwd_tunnel(&fwd, socket);
        }
    }

    /// Set up stream multiplexing and the target relay for one client.
    fn open_portfwd_tunnel(&mut self, fwd: &PortForward, socket: mio::net::TcpStream) {
        let conn_id = self.next_conn_id;
        self.next_conn_id += 1;
        let token = self.alloc_token(TokenKind::PortFwdConn(conn_id));
        let session_id = fwd.session_id;
        let (rhost, rport, buf_size) = (
            fwd.rhost.clone(),
            fwd.rport,
            self.options.network_buffer_size,
        );
        let mut conn_data = None;
        self.with_session(session_id, |app, session| {
            match session.open_portfwd_tunnel(app, conn_id, &rhost, rport, buf_size) {
                Ok(stdin_id) => {
                    let mut s = socket;
                    if app
                        .poll
                        .registry()
                        .register(&mut s, token, Interest::READABLE)
                        .is_ok()
                    {
                        conn_data = Some((s, stdin_id));
                    } else {
                        app.tokens.remove(&token.0);
                    }
                }
                Err(e) => {
                    app.logger
                        .error(&format!("portfwd tunnel setup failed: {e}"));
                    app.tokens.remove(&token.0);
                }
            }
        });
        if let Some((socket, stdin_id)) = conn_data {
            self.portfwd_conns.insert(
                conn_id,
                PortFwdConn {
                    socket,
                    token,
                    throttled: false,
                    deregistered: false,
                    eof_sent: false,
                    fwd_id: fwd.id,
                    session_id,
                    stdin_id,
                    outbuf: Vec::new(),
                    write_interest: false,
                    remote_closed: false,
                },
            );
        }
    }

    /// Write target-side data to a local client connection.
    pub fn portfwd_conn_data(&mut self, conn_id: u64, payload: &[u8]) {
        // N2/P3: a throttled conn may be fully deregistered; re-register
        // READABLE BEFORE touching the payload so nothing is lost.
        let was_throttled = self
            .portfwd_conns
            .get(&conn_id)
            .map(|c| c.throttled)
            .unwrap_or(false);
        if was_throttled {
            if let Some(conn) = self.portfwd_conns.get_mut(&conn_id) {
                conn.throttled = false;
            }
            self.register_portfwd_any(conn_id, Interest::READABLE);
        }
        let Some(conn) = self.portfwd_conns.get_mut(&conn_id) else {
            return;
        };
        if conn.outbuf.is_empty() {
            match conn.socket.write(payload) {
                Ok(n) if n == payload.len() => return,
                Ok(n) => conn.outbuf.extend_from_slice(&payload[n..]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    conn.outbuf.extend_from_slice(payload);
                }
                Err(_) => {
                    self.close_portfwd_conn(conn_id);
                    return;
                }
            }
        } else {
            conn.outbuf.extend_from_slice(payload);
        }
        // OOM guard: too much unread data -> drop the connection.
        if conn.outbuf.len() > MAX_PORTFWD_OUTBUF {
            self.close_portfwd_conn(conn_id);
            return;
        }
        self.register_portfwd_write(conn_id, true);
    }

    /// Close a local client connection: clean the session's stream mappings
    /// and signal EOF to the target so the relay exits.
    pub fn close_portfwd_conn(&mut self, conn_id: u64) {
        let existing = self.portfwd_conns.remove(&conn_id);
        // C6: clean the stream mapping in EVERY session - the conn may
        // already be gone (EOF raced a close), leaving stderr entries.
        for sid in self.sessions.keys().copied().collect::<Vec<u32>>() {
            self.with_session(sid, |_, session| {
                session
                    .portfwd_streams
                    .retain(|_, (cid, _, _)| *cid != conn_id);
            });
        }
        if let Some(mut conn) = existing {
            let _ = self.poll.registry().deregister(&mut conn.socket);
            self.tokens
                .retain(|_, k| !matches!(k, TokenKind::PortFwdConn(id) if *id == conn_id));
            let session_id = conn.session_id;
            let stdin_id = conn.stdin_id;
            let eof_sent = conn.eof_sent;
            drop(conn);
            self.with_session(session_id, |_, session| {
                session
                    .portfwd_streams
                    .retain(|_, (cid, _, _)| *cid != conn_id);
                // P4: send EOF only when the session has not already sent it.
                if !eof_sent {
                    if let Ok(frame) = crate::pty::messenger::stream_frame(stdin_id, &[]) {
                        session.send_tlv_frame(&frame);
                    }
                }
            });
        }
    }

    /// Handle readability/writability of a local client connection.
    fn portfwd_event(&mut self, conn_id: u64, readable: bool, writable: bool) {
        let fwd_info = self
            .portfwd_conns
            .get(&conn_id)
            .map(|c| (c.fwd_id, c.session_id, c.stdin_id));
        let Some((fwd_id, session_id, stdin_id)) = fwd_info else {
            return;
        };
        // 2.3: edge-triggered readiness — read in a loop until WouldBlock/EOF
        // or the tunnel backpressure cap, or data is left unread forever.
        if readable {
            use std::io::Read as _;
            loop {
                let mut buf = vec![0u8; self.options.network_buffer_size];
                let outcome = match self.portfwd_conns.get_mut(&conn_id) {
                    Some(conn) => conn.socket.read(&mut buf).map(|n| (n, buf)),
                    None => return,
                };
                match outcome {
                    Ok((0, _data)) => {
                        // Client closed: EOF is sent by close_portfwd_conn
                        // (single EOF site, R9).
                        self.close_portfwd_conn(conn_id);
                        return;
                    }
                    Ok((n, data)) => {
                        // R1: forward ONLY the bytes actually read; the tail
                        // of buf is stale/zero padding.
                        let data = &data[..n];
                        self.with_session(session_id, |_, session| {
                            if let Ok(frame) = crate::pty::messenger::stream_frame(stdin_id, data) {
                                session.send_tlv_frame(&frame);
                            }
                        });
                        // Backpressure: session outbuf too large -> drop
                        // READABLE until it drains (R3: keep WRITABLE so
                        // target->client data still flows out and re-arm in
                        // dispatch_session when the session drains).
                        let congested = self
                            .sessions
                            .get(&session_id)
                            .map(|s| s.outbuf.len() > MAX_PORTFWD_BACKPRESSURE)
                            .unwrap_or(false);
                        if congested {
                            self.throttle_portfwd(conn_id);
                            return;
                        }
                        // Single-shot non-blocking reads also end when the
                        // socket would block; loop detects that via WouldBlock.
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        self.close_portfwd_conn(conn_id);
                        return;
                    }
                }
                if !self.portfwd_conns.contains_key(&conn_id) {
                    return;
                }
            }
        }
        // 2.4: writable loop until drained/WouldBlock; on EOF wait for the
        // outbuf to drain before closing (half-close support).
        if writable {
            use std::io::Write as _;
            let mut finished = false;
            let mut closed = false;
            if let Some(conn) = self.portfwd_conns.get_mut(&conn_id) {
                while !conn.outbuf.is_empty() {
                    match conn.socket.write(&conn.outbuf) {
                        // C5: WriteZero with pending data is fatal; leaving
                        // WRITABLE registered would spin.
                        Ok(0) => {
                            closed = true;
                            break;
                        }
                        Ok(n) => {
                            conn.outbuf.drain(..n);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(_) => {
                            closed = true;
                            break;
                        }
                    }
                }
                finished = conn.outbuf.is_empty();
            }
            self.register_portfwd_write(conn_id, !finished);
            if closed {
                self.close_portfwd_conn(conn_id);
            } else if finished {
                // Half-close: pending remote EOF flushes, then close.
                let remote_done = self
                    .portfwd_conns
                    .get(&conn_id)
                    .map(|c| c.remote_closed)
                    .unwrap_or(false);
                if remote_done {
                    self.close_portfwd_conn(conn_id);
                }
            }
        }
        let _ = fwd_id;
    }

    /// Toggle WRITABLE interest for a local client connection.
    fn register_portfwd_write(&mut self, conn_id: u64, enable: bool) {
        let Some(conn) = self.portfwd_conns.get_mut(&conn_id) else {
            return;
        };
        if conn.write_interest == enable && !conn.throttled {
            return;
        }
        // N2: while throttled, only register WRITABLE when there is pending
        // local data to flush; an empty outbuf would busy-loop.
        let interest = if conn.throttled && conn.outbuf.is_empty() {
            Interest::READABLE
        } else if enable {
            Interest::READABLE | Interest::WRITABLE
        } else {
            Interest::READABLE
        };
        let clear_throttle = interest == Interest::READABLE;
        self.register_portfwd_any(conn_id, interest);
        if let Some(conn) = self.portfwd_conns.get_mut(&conn_id) {
            conn.write_interest = enable;
            if clear_throttle {
                conn.throttled = false;
            }
        }
    }

    /// Target relay sent EOF: honor half-close by keeping the connection
    /// until its outbuf drains (flushing remote data to the client).
    pub fn portfwd_remote_eof(&mut self, conn_id: u64) {
        // The session already sent the stdin EOF frame (N3/P4); mark it so
        // close_portfwd_conn does not duplicate it.
        let (eof_sent, remote_closed, should_close) = match self.portfwd_conns.get_mut(&conn_id) {
            Some(conn) => {
                // The session already sent the stdin EOF frame (N3/P4).
                conn.eof_sent = true;
                conn.remote_closed = true;
                let close = conn.outbuf.is_empty();
                (true, true, close)
            }
            None => (false, false, false),
        };
        if eof_sent && remote_closed && should_close {
            self.close_portfwd_conn(conn_id);
        }
    }

    /// Pause READABLE for a portfwd connection while the session drains.
    /// N2: with an empty local outbuf, WRITABLE fires instantly and spins —
    /// keep only READABLE-suppressed idle interest (none) until data needs
    /// flushing or the session re-arms us.
    fn throttle_portfwd(&mut self, conn_id: u64) {
        let Some(conn) = self.portfwd_conns.get_mut(&conn_id) else {
            return;
        };
        conn.throttled = true;
        conn.write_interest = false;
        let token = conn.token;
        if conn.outbuf.is_empty() {
            // Nothing to flush: deregister entirely (P3: mark it so later
            // re-arms use register(), not reregister()).
            let _ = self.poll.registry().deregister(&mut conn.socket);
            conn.deregistered = true;
        } else {
            let _ = self
                .poll
                .registry()
                .reregister(&mut conn.socket, token, Interest::WRITABLE);
        }
    }

    /// Re-register a possibly-deregistered portfwd socket (P3): EPOLL_CTL_MOD
    /// against a removed fd fails with ENOENT.
    fn register_portfwd_any(&mut self, conn_id: u64, interest: Interest) {
        let Some(conn) = self.portfwd_conns.get_mut(&conn_id) else {
            return;
        };
        let token = conn.token;
        let result = if conn.deregistered {
            self.poll
                .registry()
                .register(&mut conn.socket, token, interest)
        } else {
            self.poll
                .registry()
                .reregister(&mut conn.socket, token, interest)
        };
        if result.is_ok() {
            conn.deregistered = false;
        }
    }

    /// Re-arm READABLE for throttled portfwd connections of a session once
    /// its outbuf is below the backpressure threshold (R3).
    fn resume_portfwd_throttle(&mut self, session_id: u32) {
        let ok = self
            .sessions
            .get(&session_id)
            .map(|s| s.outbuf.len() < MAX_PORTFWD_BACKPRESSURE)
            .unwrap_or(false);
        if !ok {
            return;
        }
        let ids: Vec<u64> = self
            .portfwd_conns
            .iter()
            .filter(|(_, c)| c.session_id == session_id && c.throttled)
            .map(|(id, _)| *id)
            .collect();
        for conn_id in ids {
            let wants_write = match self.portfwd_conns.get_mut(&conn_id) {
                Some(conn) => {
                    // N2: keep write_interest consistent with reality.
                    let wants = !conn.outbuf.is_empty();
                    conn.throttled = false;
                    conn.write_interest = wants;
                    wants
                }
                None => continue,
            };
            let interest = if wants_write {
                Interest::READABLE | Interest::WRITABLE
            } else {
                Interest::READABLE
            };
            self.register_portfwd_any(conn_id, interest);
        }
    }

    /// Prompt the user on the terminal and read one line (blocking).
    ///
    /// Returns None when not interactive or interrupted. Used for command
    /// confirmations and interactive prompts, matching Python `ask()`.
    pub fn ask(&mut self, prompt: &str) -> Option<String> {
        if !self.interactive {
            return None;
        }
        let _ = write!(std::io::stdout(), "{}", prompt);
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        loop {
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                let fd = std::io::stdin().as_raw_fd();
                let mut pfd = [nix::poll::PollFd::new(
                    unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) },
                    nix::poll::PollFlags::POLLIN,
                )];
                match nix::poll::poll(&mut pfd, nix::poll::PollTimeout::NONE) {
                    Ok(_) => {}
                    // EINTR (e.g. SIGWINCH on resize): retry, never abandon
                    // an in-flight prompt.
                    Err(nix::errno::Errno::EINTR) => continue,
                    Err(_) => return None,
                }
                let mut byte = [0u8; 1];
                match nix::unistd::read(
                    unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) },
                    &mut byte,
                ) {
                    Ok(0) => return None,
                    Ok(_) => {}
                    Err(nix::errno::Errno::EINTR) => continue,
                    Err(_) => return None,
                }
                let b = byte[0];
                match b {
                    b'\r' | b'\n' => {
                        let _ = write!(std::io::stdout(), "\r\n");
                        let _ = std::io::stdout().flush();
                        return Some(line);
                    }
                    0x03 => {
                        let _ = write!(std::io::stdout(), "^C\r\n");
                        let _ = std::io::stdout().flush();
                        return None;
                    }
                    0x7f | 0x08 => {
                        if line.pop().is_some() {
                            let _ = write!(std::io::stdout(), "\x08 \x08");
                            let _ = std::io::stdout().flush();
                        }
                    }
                    0x20..=0x7e => {
                        line.push(b as char);
                        let _ = write!(std::io::stdout(), "{}", b as char);
                        let _ = std::io::stdout().flush();
                    }
                    _ => {}
                }
            }
            #[cfg(not(unix))]
            {
                let mut buf = [0u8; 1];
                use std::io::Read;
                match std::io::stdin().read(&mut buf) {
                    Ok(0) | Err(_) => return None,
                    Ok(_) => match buf[0] {
                        b'\r' | b'\n' => {
                            let _ = write!(std::io::stdout(), "\r\n");
                            let _ = std::io::stdout().flush();
                            return Some(line);
                        }
                        0x03 => return None,
                        0x7f | 0x08 => {
                            if line.pop().is_some() {
                                let _ = write!(std::io::stdout(), "\x08 \x08");
                                let _ = std::io::stdout().flush();
                            }
                        }
                        b if b >= 0x20 => {
                            line.push(b as char);
                            let _ = write!(std::io::stdout(), "{}", b as char);
                            let _ = std::io::stdout().flush();
                        }
                        _ => {}
                    },
                }
            }
        }
    }

    /// Complete an MCP exec request.
    pub fn mcp_complete_exec(
        &mut self,
        pending: &McpPending,
        result: std::result::Result<String, String>,
    ) {
        crate::mcp::complete_exec(self, pending, result);
    }

    /// Complete an MCP upload request.
    pub fn mcp_complete_upload(
        &mut self,
        pending: &McpPending,
        result: std::result::Result<Vec<String>, String>,
    ) {
        crate::mcp::complete_upload(self, pending, result);
    }

    /// Complete an MCP download request.
    pub fn mcp_complete_download(
        &mut self,
        pending: &McpPending,
        result: std::result::Result<Vec<String>, String>,
    ) {
        crate::mcp::complete_download(self, pending, result);
    }
}

/// Prepare archive members locally for module uploads.
fn prepare_archive_member(
    url: &str,
    member: Option<&str>,
    flatten: bool,
    options: &Options,
) -> Result<Vec<crate::session::UploadFile>> {
    use std::io::{Cursor, Read};
    let downloaded = crate::transfer::url::fetch_url(url, options)?;
    let data = downloaded.data;
    let wants_member = member.map(|m| m.to_string());
    let mut files = Vec::new();
    let member_match = |path: &str, want: &Option<String>| -> Option<String> {
        match want {
            None => Some(path.to_string()),
            Some(target) => {
                let base = path.rsplit('/').next().unwrap_or(path);
                if base == target || path == target {
                    Some(base.to_string())
                } else {
                    None
                }
            }
        }
    };
    if data.starts_with(b"PK\x03\x04") {
        let reader = Cursor::new(data);
        let mut archive = zip::ZipArchive::new(reader)
            .map_err(|e| Error::Module(format!("zip open failed: {e}")))?;
        for index in 0..archive.len() {
            let mut entry = archive
                .by_index(index)
                .map_err(|e| Error::Module(format!("zip entry failed: {e}")))?;
            if entry.is_dir() {
                continue;
            }
            let name = entry.name().to_string();
            let picked = member_match(&name, &wants_member);
            let Some(picked) = picked else {
                continue;
            };
            let filename = if flatten {
                picked.rsplit('/').next().unwrap_or(&picked).to_string()
            } else {
                picked
            };
            let mut buf = Vec::new();
            entry
                .read_to_end(&mut buf)
                .map_err(|e| Error::Module(format!("zip read failed: {e}")))?;
            files.push(crate::session::UploadFile {
                filename: sanitize_relative(&filename),
                data: buf,
                is_archive: false,
            });
        }
        return Ok(files);
    }
    if data.starts_with(&[0x1f, 0x8b]) {
        // Try tar.gz first, then a single gzip-compressed binary.
        let gz = flate2::read::GzDecoder::new(&data[..]);
        let mut archive = tar::Archive::new(gz);
        let mut tar_ok = false;
        if let Ok(entries) = archive.entries() {
            for entry in entries.flatten() {
                let mut entry = entry;
                if !entry.header().entry_type().is_file() {
                    continue;
                }
                let path = entry
                    .path()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                let Some(picked) = member_match(&path, &wants_member) else {
                    continue;
                };
                let mut buf = Vec::new();
                if entry.read_to_end(&mut buf).is_ok() {
                    tar_ok = true;
                    let filename = if flatten {
                        picked.rsplit('/').next().unwrap_or(&picked).to_string()
                    } else {
                        picked
                    };
                    files.push(crate::session::UploadFile {
                        filename: sanitize_relative(&filename),
                        data: buf,
                        is_archive: false,
                    });
                }
            }
        }
        if tar_ok {
            return Ok(files);
        }
        // Single gzip file.
        let mut decoder = flate2::read::GzDecoder::new(&data[..]);
        let mut buf = Vec::new();
        decoder
            .read_to_end(&mut buf)
            .map_err(|e| Error::Module(format!("gzip decode failed: {e}")))?;
        let filename =
            wants_member.unwrap_or_else(|| downloaded.filename.trim_end_matches(".gz").to_string());
        files.push(crate::session::UploadFile {
            filename: sanitize_relative(&filename),
            data: buf,
            is_archive: false,
        });
        return Ok(files);
    }
    Err(Error::Module(format!(
        "unsupported archive format for {}",
        downloaded.filename
    )))
}

/// Keep only normal relative path components (no traversal, no absolute paths).
pub(crate) fn sanitize_relative(path: &str) -> String {
    let mut parts = Vec::new();
    for part in path.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            continue;
        }
        parts.push(part.replace('\\', "_"));
    }
    if parts.is_empty() {
        "file".to_string()
    } else {
        parts.join("/")
    }
}

fn name_for_eof(app: &mut App, _args: &str) {
    if app.menu.selected.is_some() {
        app.menu.set_selected(None);
    } else {
        let _ = writeln!(std::io::stdout(), "exit");
        app.execute_line("exit");
    }
}

/// Logger extension trait-free helpers on Logger for command logging (shown
/// without file logging, matching Python `cmdlogger`).
impl Logger {
    /// Command warning (printed to stderr, informational log level).
    pub fn cmdlog_warning(&self, message: &str) {
        self.cmd(message);
    }

    /// Command error.
    pub fn cmdlog_error(&self, message: &str) {
        self.error(message);
    }
}
