//! Configuration state: options, defaults and validation.

pub mod rc;
pub mod set;

use std::path::PathBuf;

use crate::util::color;

/// Escape sequence and label used to detach from an attached session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscapeKey {
    /// Raw bytes matched on terminal input to detach.
    pub sequence: Vec<u8>,
    /// Human readable key name shown in messages.
    pub key: String,
}

impl Default for EscapeKey {
    fn default() -> Self {
        EscapeKey {
            sequence: b"\x1b[24~".to_vec(),
            key: "F12".to_string(),
        }
    }
}

/// All runtime options, mirroring the Python `Options` class.
#[derive(Debug, Clone)]
pub struct Options {
    /// Base directory for logs, history and session folders.
    pub basedir: PathBuf,
    /// Default reverse listener port.
    pub default_listener_port: u16,
    /// Default bind shell port.
    pub default_bindshell_port: u16,
    /// Default HTTP file server port.
    pub default_fileserver_port: u16,
    /// Default listen interface.
    pub default_interface: String,
    /// Print payloads when listeners start.
    pub payloads: bool,
    /// Disable session logs.
    pub no_log: bool,
    /// Keep all state in RAM/temp, nothing persistent.
    pub no_disk: bool,
    /// Optional passphrase for encrypted agent frames (-K/--key).
    pub key: Option<String>,
    /// Run reverse listeners as TLS (R3 reverse-TLS transport).
    pub tls: bool,
    /// Disable timestamps in logs.
    pub no_timestamps: bool,
    /// Disable colors in log timestamps.
    pub no_colored_timestamps: bool,
    /// Maximum value accepted for maintain.
    pub max_maintain: i64,
    /// Keep N sessions per target (1 disables).
    pub maintain: i64,
    /// Maximum active sessions per host (0 rejects all new).
    pub max_sessions: i64,
    /// Accommodate only the first created session.
    pub single_session: bool,
    /// Do not auto-attach on new sessions.
    pub no_attach: bool,
    /// Disable shell auto-upgrade.
    pub no_upgrade: bool,
    /// Keep target shell history (do not set HISTFILE=/dev/null).
    pub keep_history: bool,
    /// Do not strip bracketed paste markers from raw session input.
    pub keep_bracketed_paste: bool,
    /// Enable debug output.
    pub debug: bool,
    /// Enable developer mode.
    pub dev_mode: bool,
    /// Quiet mode (WARNING logging level).
    pub silent: bool,
    /// Latency window for exec continuation detection.
    pub latency: f64,
    /// History entries kept in the menu.
    pub histlength: usize,
    /// Short exec timeout in seconds.
    pub timeout_short: u64,
    /// Long timeout in seconds.
    pub timeout_long: u64,
    /// Maximum items the `open` command will open.
    pub max_open_files: usize,
    /// Verify TLS certificates.
    pub verify_ssl_cert: bool,
    /// Proxy URL applied to http_proxy/https_proxy.
    pub proxy: String,
    /// Upload chunk size in bytes.
    pub upload_chunk_size: usize,
    /// Download chunk size in bytes.
    pub download_chunk_size: usize,
    /// Network buffer size used for socket reads and agent frames.
    pub network_buffer_size: usize,
    /// zlib compression level (0-9).
    pub compression_level: u32,
    /// Default local folder for downloads.
    pub download_folder: String,
    /// Detach escape key.
    pub escape: EscapeKey,
    /// Log file name (relative to basedir).
    pub logfile: String,
    /// Debug log file name.
    pub debug_logfile: String,
    /// Menu history file name.
    pub cmd_histfile: String,
    /// Debug console history file name.
    pub debug_histfile: String,
    /// HTTP User-Agent used for URL transfers.
    pub useragent: String,
    /// Append a random suffix to uploaded file names.
    pub upload_random_suffix: bool,
    /// Number of session output lines replayed on attach.
    pub attach_lines: usize,
    /// Reserved for config compatibility; output is ASCII-only.
    pub emojis: bool,
    /// Follow symlinks when computing folder sizes.
    pub link_dereference: bool,
    /// MCP server enabled.
    pub mcp: bool,
    /// MCP bind host.
    pub mcp_host: String,
    /// MCP bind port (0 = random free port).
    pub mcp_port: u16,
    /// MCP bearer token (empty = load/generate).
    pub mcp_token: String,
    /// Simulate these binaries missing on the target.
    pub no_bins: Vec<String>,
    /// Ports supplied on the command line or rc file.
    pub ports: Vec<Option<u16>>,
    /// Positional arguments (file server items / ssh command).
    pub args: Vec<String>,
    /// Selected local interface name or IP.
    pub interface: Option<String>,
    /// Bind shell host.
    pub connect: Option<String>,
    /// Jump endpoints.
    pub jump: Vec<String>,
    /// Start in Main Menu.
    pub menu: bool,
    /// List interfaces and exit.
    pub interfaces: bool,
    /// Print version and exit.
    pub version: bool,
    /// Check hardcoded URLs and exit.
    pub check_urls: bool,
    /// Run HTTP file server mode.
    pub serve: bool,
    /// URL path prefix for the file server.
    pub url_prefix: Option<String>,
    /// Enable uploads on the file server.
    pub upload: bool,
    /// Upload destination directory.
    pub upload_dir: Option<String>,
    /// OSCP-safe mode.
    pub oscp_safe: bool,
    /// Ephemeral root created for `--no-disk` (removed on exit).
    pub ephemeral_root: Option<PathBuf>,
}

/// Resolve the real user home directory, honoring SUDO_USER on Unix.
pub fn home_dir() -> PathBuf {
    #[cfg(unix)]
    {
        if let Ok(sudo) = std::env::var("SUDO_USER") {
            if !sudo.is_empty() && sudo != "root" {
                if let Ok(Some(user)) = nix::unistd::User::from_name(&sudo) {
                    return user.dir;
                }
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            if !home.is_empty() {
                return PathBuf::from(home);
            }
        }
    }
    #[cfg(windows)]
    {
        if let Ok(profile) = std::env::var("USERPROFILE") {
            if !profile.is_empty() {
                return PathBuf::from(profile);
            }
        }
        if let (Ok(drive), Ok(path)) = (std::env::var("HOMEDRIVE"), std::env::var("HOMEPATH")) {
            return PathBuf::from(format!("{}{}", drive, path));
        }
    }
    std::env::temp_dir()
}

/// Create an ephemeral root for `--no-disk`.
fn create_ephemeral_root() -> std::io::Result<PathBuf> {
    let base = if cfg!(target_os = "linux") {
        let shm = PathBuf::from("/dev/shm");
        if shm.is_dir() {
            shm
        } else {
            std::env::temp_dir()
        }
    } else {
        std::env::temp_dir()
    };
    let name = format!(
        "penelope-{}",
        crate::util::rand_alpha(10).map_err(|e| std::io::Error::other(e.to_string()))?
    );
    let dir = base.join(name);
    // Owner-only: logs/history/token material live here.
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&dir)?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(&dir)?;
    }
    Ok(dir)
}

impl Options {
    /// Build options with defaults, preparing the base directory.
    ///
    /// `no_disk` must be known before parsing (as in the Python version) so
    /// that the base directory points at the ephemeral root.
    pub fn new(no_disk: bool) -> crate::error::Result<Self> {
        let (basedir, ephemeral_root) = if no_disk {
            let dir = create_ephemeral_root()?;
            (dir.clone(), Some(dir))
        } else {
            let dir = home_dir().join(".penelope");
            (dir, None)
        };
        if !no_disk {
            std::fs::create_dir_all(&basedir)?;
        }
        Ok(Options {
            basedir,
            default_listener_port: 4444,
            default_bindshell_port: 5555,
            default_fileserver_port: 8000,
            default_interface: "0.0.0.0".to_string(),
            payloads: false,
            no_log: false,
            no_disk,
            key: None,
            tls: false,
            no_timestamps: false,
            no_colored_timestamps: false,
            max_maintain: 5,
            maintain: 1,
            max_sessions: 5,
            single_session: false,
            no_attach: false,
            no_upgrade: false,
            keep_history: false,
            keep_bracketed_paste: false,
            debug: false,
            dev_mode: false,
            silent: false,
            latency: 0.01,
            histlength: 2000,
            timeout_short: 25,
            timeout_long: 60,
            max_open_files: 5,
            verify_ssl_cert: true,
            proxy: String::new(),
            upload_chunk_size: 1_048_576,
            download_chunk_size: 1_048_576,
            network_buffer_size: 32768,
            compression_level: 1,
            download_folder: String::new(),
            escape: EscapeKey::default(),
            logfile: "penelope.log".to_string(),
            debug_logfile: "debug.log".to_string(),
            cmd_histfile: "cmd_history".to_string(),
            debug_histfile: "cmd_debug_history".to_string(),
            useragent: "Wget/1.21.2".to_string(),
            upload_random_suffix: false,
            attach_lines: 20,
            emojis: true,
            link_dereference: true,
            mcp: false,
            mcp_host: String::new(),
            mcp_port: 0,
            mcp_token: String::new(),
            no_bins: Vec::new(),
            ports: vec![None],
            args: Vec::new(),
            interface: None,
            connect: None,
            jump: Vec::new(),
            menu: false,
            interfaces: false,
            version: false,
            check_urls: false,
            serve: false,
            url_prefix: None,
            upload: false,
            upload_dir: None,
            oscp_safe: false,
            ephemeral_root,
        })
    }

    /// Maximum TLV payload minus 1 type byte and three 2-byte stream IDs.
    pub fn max_agent_command(&self) -> usize {
        crate::pty::messenger::MAX_PAYLOAD - 1 - 3 * crate::pty::messenger::STREAM_BYTES
    }

    /// Resolved interface address to bind/listen on.
    pub fn bind_host(&self) -> String {
        match &self.interface {
            Some(value) if !value.is_empty() => value.clone(),
            _ => self.default_interface.clone(),
        }
    }

    /// Set maintain with the Python validation side effects.
    pub fn set_maintain(&mut self, mut value: i64) -> Vec<String> {
        let mut messages = Vec::new();
        if value > self.max_maintain {
            messages.push(format!(
                "Maintain value decreased to the max ({})",
                self.max_maintain
            ));
            value = self.max_maintain;
        }
        if value < 1 {
            value = 1;
        }
        if value > 1 && self.single_session {
            messages.push("Single Session mode disabled because Maintain is enabled".to_string());
            self.single_session = false;
        }
        if self.max_sessions > 0 && self.max_sessions < value {
            messages.push(format!(
                "Max sessions per host increased to {} to satisfy Maintain",
                value
            ));
            self.max_sessions = value;
        }
        self.maintain = value;
        messages
    }

    /// Set single_session, disabling when maintain is enabled.
    pub fn set_single_session(&mut self, value: bool) -> Vec<String> {
        let mut messages = Vec::new();
        if self.maintain > 1 && value {
            messages.push("Single Session mode disabled because Maintain is enabled".to_string());
            self.single_session = false;
        } else {
            self.single_session = value;
        }
        messages
    }

    /// Set max_sessions, normalizing relative to maintain.
    pub fn set_max_sessions(&mut self, mut value: i64) -> Vec<String> {
        let mut messages = Vec::new();
        if value < 0 {
            value = 0;
        }
        if value > 0 && value < self.maintain {
            messages.push(format!(
                "Max sessions per host increased to {} to satisfy Maintain",
                self.maintain
            ));
            value = self.maintain;
        }
        self.max_sessions = value;
        messages
    }

    /// Set compression_level clamped to 0..=9.
    pub fn set_compression_level(&mut self, mut value: i64) -> Vec<String> {
        let mut messages = Vec::new();
        if !(0..=9).contains(&value) {
            value = value.clamp(0, 9);
            messages.push(format!(
                "compression_level clamped to {} (valid range: 0-9)",
                value
            ));
        }
        self.compression_level = value as u32;
        messages
    }

    /// Set network_buffer_size capped by the TLV frame limit.
    pub fn set_network_buffer_size(&mut self, mut value: i64) -> Vec<String> {
        let mut messages = Vec::new();
        let max = crate::pty::messenger::MAX_PAYLOAD - 1;
        if value > max as i64 {
            messages.push(format!(
                "network_buffer_size capped to {} (TLV frame limit)",
                max
            ));
            value = max as i64;
        }
        if value < 1 {
            value = 1;
        }
        self.network_buffer_size = value as usize;
        messages
    }

    /// Parse a port list string (comma or any non-alphanumeric separator).
    pub fn parse_ports(spec: &str) -> crate::error::Result<Vec<Option<u16>>> {
        let mut ports = Vec::new();
        for token in spec.split(|c: char| !c.is_ascii_alphanumeric()) {
            if token.is_empty() {
                continue;
            }
            let port: u16 = token
                .parse()
                .map_err(|_| crate::error::Error::Args(format!("invalid port: '{token}'")))?;
            ports.push(Some(port));
        }
        if ports.is_empty() {
            ports.push(None);
        }
        Ok(ports)
    }

    /// Parse no-bins list (comma or non-alphanumeric separated).
    pub fn parse_bins(spec: &str) -> Vec<String> {
        spec.split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect()
    }

    /// Apply proxy to process environment (matching Python).
    /// No-op since 2.17: proxy is applied per-request explicitly (env
    /// mutation is UB on multithreaded processes).
    pub fn apply_proxy(&self) {}

    /// Remove the ephemeral root created for --no-disk.
    pub fn cleanup_ephemeral(&self) {
        if let Some(root) = &self.ephemeral_root {
            let _ = std::fs::remove_dir_all(root);
        }
    }

    /// Render the escape option for SET display.
    pub fn describe_escape(&self) -> String {
        format!(
            "{{'sequence': {:?}, 'key': '{}'}}",
            String::from_utf8_lossy(&self.escape.sequence),
            self.escape.key
        )
    }
}

/// Format an error message in red.
pub fn error_red(message: &str) -> String {
    crate::util::paint(message, color::RED)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maintain_validates_against_limits() {
        let mut opts = Options::new(false).expect("options");
        opts.single_session = true;
        let msgs = opts.set_maintain(9);
        assert_eq!(opts.maintain, 5);
        assert!(!opts.single_session);
        assert_eq!(opts.max_sessions, 5);
        assert!(!msgs.is_empty());
        let msgs = opts.set_maintain(0);
        assert_eq!(opts.maintain, 1);
        assert!(msgs.is_empty());
    }

    #[test]
    fn max_sessions_normalizes() {
        let mut opts = Options::new(false).expect("options");
        opts.maintain = 3;
        let msgs = opts.set_max_sessions(2);
        assert_eq!(opts.max_sessions, 3);
        assert!(!msgs.is_empty());
        opts.set_max_sessions(-1);
        assert_eq!(opts.max_sessions, 0);
    }

    #[test]
    fn compression_level_clamps() {
        let mut opts = Options::new(false).expect("options");
        opts.set_compression_level(42);
        assert_eq!(opts.compression_level, 9);
        opts.set_compression_level(-2);
        assert_eq!(opts.compression_level, 0);
    }

    #[test]
    fn network_buffer_capped() {
        let mut opts = Options::new(false).expect("options");
        opts.set_network_buffer_size(1_000_000);
        assert_eq!(
            opts.network_buffer_size,
            crate::pty::messenger::MAX_PAYLOAD - 1
        );
    }

    #[test]
    fn ports_parse_various_separators() {
        assert_eq!(
            Options::parse_ports("4444,5555").expect("ports"),
            vec![Some(4444), Some(5555)]
        );
        assert_eq!(Options::parse_ports("4444 5555").expect("ports").len(), 2);
        assert!(Options::parse_ports("abc").is_err());
        assert_eq!(Options::parse_ports("").expect("ports"), vec![None]);
    }
}
