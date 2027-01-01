//! Host platform abstraction: terminal modes, sizes, interfaces, process helpers.

use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::error::{Error, Result};
use crate::util::{color, paint, render_table};

/// Operating system name reported by the host.
pub fn os_name() -> &'static str {
    if cfg!(target_os = "linux") {
        "Linux"
    } else if cfg!(target_os = "macos") {
        "Darwin"
    } else if cfg!(windows) {
        "Windows"
    } else {
        std::env::consts::OS
    }
}

/// Whether stdin is attached to a terminal.
pub fn is_stdin_tty() -> bool {
    #[cfg(unix)]
    {
        use std::io::IsTerminal;
        std::io::stdin().is_terminal()
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Console::{GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE};
        let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        let mut mode = 0u32;
        unsafe { GetConsoleMode(handle, &mut mode) != 0 }
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

/// Current terminal size as `(columns, rows)`, falling back to `(80, 24)`.
pub fn terminal_size() -> (usize, usize) {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        #[allow(unused_unsafe)]
        unsafe {
            let mut ws = nix::libc::winsize {
                ws_row: 0,
                ws_col: 0,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            let fd = std::io::stdout().as_raw_fd();
            if nix::libc::ioctl(fd, nix::libc::TIOCGWINSZ, &mut ws) == 0 && ws.ws_col > 0 {
                return (ws.ws_col as usize, ws.ws_row as usize);
            }
        }
        (80, 24)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::System::Console::{
            GetConsoleScreenBufferInfo, GetStdHandle, CONSOLE_SCREEN_BUFFER_INFO, STD_OUTPUT_HANDLE,
        };
        let handle: HANDLE = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
        let mut info: CONSOLE_SCREEN_BUFFER_INFO = unsafe { std::mem::zeroed() };
        if unsafe { GetConsoleScreenBufferInfo(handle, &mut info) } != 0 {
            let cols = (info.srWindow.Right - info.srWindow.Left + 1).max(1) as usize;
            let rows = (info.srWindow.Bottom - info.srWindow.Top + 1).max(1) as usize;
            return (cols, rows);
        }
        (80, 24)
    }
    #[cfg(not(any(unix, windows)))]
    {
        (80, 24)
    }
}

#[cfg(unix)]
mod terminal_state {
    use std::sync::{Mutex, OnceLock};

    use nix::sys::termios::Termios;

    static ORIGINAL: OnceLock<Mutex<Option<Termios>>> = OnceLock::new();

    pub fn store(termios: Termios) {
        let mutex = ORIGINAL.get_or_init(|| Mutex::new(None));
        if let Ok(mut guard) = mutex.lock() {
            *guard = Some(termios);
        }
    }

    pub fn get() -> Option<Termios> {
        ORIGINAL
            .get()
            .and_then(|m| m.lock().ok())
            .and_then(|guard| guard.clone())
    }
}

#[cfg(windows)]
mod terminal_state {
    use std::sync::{Mutex, OnceLock};

    static ORIGINAL: OnceLock<Mutex<Option<(u32, u32)>>> = OnceLock::new();

    pub fn store(input_mode: u32, output_mode: u32) {
        let mutex = ORIGINAL.get_or_init(|| Mutex::new(None));
        if let Ok(mut guard) = mutex.lock() {
            *guard = Some((input_mode, output_mode));
        }
    }

    pub fn get() -> Option<(u32, u32)> {
        ORIGINAL
            .get()
            .and_then(|m| m.lock().ok())
            .and_then(|guard| *guard)
    }
}

/// Restore terminal state from a panic hook or signal path.
///
/// This is the only process-global mutable state in the crate: the original
/// terminal modes must be reachable when unwinding is unavailable
/// (`panic = "abort"`).
pub fn restore_terminal_static() {
    #[cfg(unix)]
    {
        use nix::sys::termios::{tcsetattr, SetArg};
        if let Some(original) = terminal_state::get() {
            let stdin = std::io::stdin();
            let _ = tcsetattr(&stdin, SetArg::TCSADRAIN, &original);
            let _ = std::io::Write::write_all(&mut std::io::stdout(), b"\x1b[?25h\r\n");
        }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Console::{
            GetStdHandle, SetConsoleMode, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
        };
        if let Some((input_mode, output_mode)) = terminal_state::get() {
            unsafe {
                let in_handle = GetStdHandle(STD_INPUT_HANDLE);
                let out_handle = GetStdHandle(STD_OUTPUT_HANDLE);
                SetConsoleMode(in_handle, input_mode);
                SetConsoleMode(out_handle, output_mode);
            }
        }
    }
}

/// Install a panic hook that restores the terminal before the default hook.
pub fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_terminal_static();
        previous(info);
    }));
}

/// RAII guard holding the terminal in raw mode.
pub struct TerminalGuard {
    active: bool,
}

impl TerminalGuard {
    /// Switch stdin/stdout to raw mode (line editing and byte input).
    pub fn enter_raw() -> Result<Self> {
        #[cfg(unix)]
        {
            use nix::sys::termios::{
                tcgetattr, tcsetattr, InputFlags, LocalFlags, SetArg, SpecialCharacterIndices,
            };
            let stdin = std::io::stdin();
            let original = tcgetattr(&stdin)
                .map_err(|e| Error::Other(format!("cannot read terminal mode: {e}")))?;
            terminal_state::store(original.clone());
            let mut raw = original.clone();
            raw.local_flags.remove(
                LocalFlags::ICANON | LocalFlags::ECHO | LocalFlags::ISIG | LocalFlags::IEXTEN,
            );
            raw.input_flags.remove(
                InputFlags::IXON
                    | InputFlags::ICRNL
                    | InputFlags::BRKINT
                    | InputFlags::INPCK
                    | InputFlags::ISTRIP,
            );
            raw.control_chars[SpecialCharacterIndices::VMIN as usize] = 1;
            raw.control_chars[SpecialCharacterIndices::VTIME as usize] = 0;
            tcsetattr(&stdin, SetArg::TCSANOW, &raw)
                .map_err(|e| Error::Other(format!("cannot set raw mode: {e}")))?;
            Ok(TerminalGuard { active: true })
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Console::{
                GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT,
                ENABLE_EXTENDED_FLAGS, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT,
                ENABLE_PROCESSED_OUTPUT, ENABLE_VIRTUAL_TERMINAL_INPUT,
                ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
            };
            unsafe {
                let in_handle = GetStdHandle(STD_INPUT_HANDLE);
                let out_handle = GetStdHandle(STD_OUTPUT_HANDLE);
                let mut input_mode = 0u32;
                let mut output_mode = 0u32;
                if GetConsoleMode(in_handle, &mut input_mode) == 0
                    || GetConsoleMode(out_handle, &mut output_mode) == 0
                {
                    return Err(Error::Other(
                        "stdin/stdout is not a Windows console; interactive mode requires a console"
                            .to_string(),
                    ));
                }
                terminal_state::store(input_mode, output_mode);
                let new_input = (input_mode
                    & !(ENABLE_LINE_INPUT
                        | ENABLE_ECHO_INPUT
                        | ENABLE_PROCESSED_INPUT
                        | ENABLE_EXTENDED_FLAGS))
                    | ENABLE_VIRTUAL_TERMINAL_INPUT
                    | ENABLE_EXTENDED_FLAGS;
                let new_output =
                    output_mode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
                if SetConsoleMode(in_handle, new_input) == 0
                    || SetConsoleMode(out_handle, new_output) == 0
                {
                    return Err(Error::Other("cannot set Windows console mode".to_string()));
                }
                Ok(TerminalGuard { active: true })
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            Ok(TerminalGuard { active: true })
        }
    }

    /// Explicitly restore the terminal.
    pub fn restore(&mut self) {
        if self.active {
            restore_terminal_static();
            self.active = false;
        }
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

/// Locate an executable on PATH (Windows also honors PATHEXT basics).
pub fn which(binary: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let mut exts: Vec<String> = vec![String::new()];
    if cfg!(windows) {
        // 18: honor PATHEXT when the target defines it, else the default
        // executable extension list.
        exts = std::env::var("PATHEXT")
            .ok()
            .map(|value| {
                let mut list: Vec<String> = value
                    .split(';')
                    .filter(|e| !e.is_empty())
                    .map(|e| e.to_string())
                    .collect();
                list.push(String::new());
                list
            })
            .unwrap_or_else(|| {
                vec![
                    ".exe".to_string(),
                    ".cmd".to_string(),
                    ".bat".to_string(),
                    ".com".to_string(),
                    String::new(),
                ]
            });
    }
    for dir in std::env::split_paths(&path) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        for ext in &exts {
            let candidate = if ext.is_empty() {
                dir.join(binary)
            } else {
                dir.join(format!("{}{}", binary, ext))
            };
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Whether a binary exists anywhere on PATH.
pub fn has_binary(binary: &str) -> bool {
    which(binary).is_some()
}

/// Run a command and return its stdout as lossy text, or None on failure.
pub fn run_output(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program)
        .args(args)
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Discovered network interfaces (name and IPv4 address pairs).
#[derive(Debug, Clone, Default)]
pub struct Interfaces {
    /// `(interface, ip)` pairs.
    pub pairs: Vec<(String, String)>,
}

impl Interfaces {
    /// Query the host for interfaces using `ip`, `ifconfig`, `busybox`, or `ipconfig`.
    pub fn discover() -> Self {
        if cfg!(windows) {
            return Interfaces {
                pairs: parse_ipconfig(&run_output("ipconfig", &[]).unwrap_or_default()),
            };
        }
        if has_binary("ip") {
            if let Some(out) = run_output("ip", &["addr"]) {
                return Interfaces {
                    pairs: parse_ip_addr(&out),
                };
            }
        }
        if has_binary("ifconfig") {
            if let Some(out) = run_output("ifconfig", &[]) {
                return Interfaces {
                    pairs: parse_ifconfig(&out),
                };
            }
        }
        if has_binary("busybox") {
            if let Some(out) = run_output("busybox", &["ip", "addr"]) {
                return Interfaces {
                    pairs: parse_ip_addr(&out),
                };
            }
        }
        Interfaces::default()
    }

    /// First IP per interface name.
    pub fn list(&self) -> Vec<(String, String)> {
        let mut result: Vec<(String, String)> = Vec::new();
        for (name, ip) in &self.pairs {
            if !result.iter().any(|(n, _)| n == name) {
                result.push((name.clone(), ip.clone()));
            }
        }
        result
    }

    /// Unique IPs in discovery order.
    pub fn ips(&self) -> Vec<String> {
        let mut result: Vec<String> = Vec::new();
        for (_, ip) in &self.pairs {
            if !result.contains(ip) {
                result.push(ip.clone());
            }
        }
        result
    }

    /// Interface names and IPs in one list (for completion).
    pub fn list_all(&self) -> Vec<String> {
        let mut result: Vec<String> = Vec::new();
        for (name, ip) in &self.pairs {
            for item in [name, ip] {
                if !result.contains(item) {
                    result.push(item.clone());
                }
            }
        }
        result
    }

    /// Translate an interface name to an address (any/all -> 0.0.0.0).
    pub fn translate(&self, value: &str) -> String {
        if let Some((_, ip)) = self.list().into_iter().find(|(n, _)| n == value) {
            return ip;
        }
        if value == "any" || value == "all" {
            return "0.0.0.0".to_string();
        }
        value.to_string()
    }

    /// Render the interface table like the Python `Interfaces.__str__`.
    pub fn render(&self) -> String {
        let header = vec![
            paint("Interface", color::MAGENTA),
            paint("IP Address", color::MAGENTA),
        ];
        let mut rows = Vec::new();
        for (name, _ip) in self.list() {
            let ips: Vec<String> = self
                .pairs
                .iter()
                .filter(|(n, _)| *n == name)
                .map(|(_, i)| i.clone())
                .collect();
            rows.push(vec![
                paint(&name, color::CYAN),
                paint(&ips.join(", "), color::YELLOW),
            ]);
        }
        render_table(&header, &rows, " : ")
    }
}

/// Parse `ip addr` output.
pub fn parse_ip_addr(output: &str) -> Vec<(String, String)> {
    let mut result = Vec::new();
    let mut current: Option<String> = None;
    let iface_re = regex::Regex::new(r"^\d+:\s+(.+?)(?:@\w+)?:").ok();
    let ip_re = regex::Regex::new(r"\binet (\d+\.\d+\.\d+\.\d+)").ok();
    for line in output.lines() {
        if let Some(re) = &iface_re {
            if let Some(caps) = re.captures(line) {
                current = caps.get(1).map(|m| m.as_str().to_string());
                continue;
            }
        }
        if let (Some(name), Some(re)) = (&current, &ip_re) {
            if let Some(caps) = re.captures(line) {
                if let Some(ip) = caps.get(1) {
                    result.push((name.clone(), ip.as_str().to_string()));
                }
            }
        }
    }
    result
}

/// Parse Unix `ifconfig` output.
pub fn parse_ifconfig(output: &str) -> Vec<(String, String)> {
    let mut result = Vec::new();
    let mut current: Option<String> = None;
    let header_re = regex::Regex::new(r"^(\S+?):?\s").ok();
    let ip_re = regex::Regex::new(r"\binet (?:addr:)?(\d+\.\d+\.\d+\.\d+)").ok();
    for line in output.lines() {
        if !line.is_empty() && !line.starts_with(char::is_whitespace) {
            current = header_re
                .as_ref()
                .and_then(|re| re.captures(line))
                .and_then(|c| c.get(1).map(|m| m.as_str().to_string()));
        } else if let (Some(name), Some(re)) = (&current, &ip_re) {
            if let Some(caps) = re.captures(line) {
                if let Some(ip) = caps.get(1) {
                    result.push((name.clone(), ip.as_str().to_string()));
                }
            }
        }
    }
    result
}

/// Parse Windows `ipconfig` output.
pub fn parse_ipconfig(output: &str) -> Vec<(String, String)> {
    let mut result = Vec::new();
    let mut current: Option<String> = None;
    let adapter_re =
        regex::Regex::new(r"^(?:Ethernet|Wireless|PPP|Tunnel)?\s*adapter\s+(.+?):").ok();
    let ip_re = regex::Regex::new(r"IPv4[^:]*:\s*(\d+\.\d+\.\d+\.\d+)").ok();
    let header_re = regex::Regex::new(r"^[^\s].*:$").ok();
    for line in output.lines() {
        if let Some(re) = &adapter_re {
            if let Some(caps) = re.captures(line.trim()) {
                current = caps.get(1).map(|m| m.as_str().trim().to_string());
                continue;
            }
        }
        if current.is_none() {
            if let Some(re) = &header_re {
                if re.is_match(line.trim()) {
                    current = Some(line.trim().trim_end_matches(':').to_string());
                    continue;
                }
            }
        }
        if let (Some(name), Some(re)) = (&current, &ip_re) {
            if let Some(caps) = re.captures(line) {
                if let Some(ip) = caps.get(1) {
                    result.push((name.clone(), ip.as_str().to_string()));
                }
            }
        }
    }
    result
}

/// Whether a graphical display is available on this host.
pub fn display_available() -> bool {
    if cfg!(windows) || cfg!(target_os = "macos") {
        true
    } else {
        std::env::var("DISPLAY")
            .map(|v| !v.is_empty())
            .unwrap_or(false)
    }
}

/// Pick a host terminal emulator for `open -t`.
pub fn terminal_emulator() -> Option<String> {
    const TERMINALS: [&str; 16] = [
        "gnome-terminal",
        "mate-terminal",
        "qterminal",
        "terminator",
        "alacritty",
        "kitty",
        "tilix",
        "konsole",
        "xfce4-terminal",
        "lxterminal",
        "urxvt",
        "st",
        "xterm",
        "eterm",
        "x-terminal-emulator",
        "xdg-terminal-exec",
    ];
    if cfg!(windows) {
        return Some("cmd".to_string());
    }
    if let Ok(terminal) = std::env::var("TERMINAL") {
        if !terminal.is_empty() && which(&terminal).is_some() {
            return Some(terminal);
        }
    }
    for candidate in TERMINALS {
        if which(candidate).is_some() {
            return Some(candidate.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ip_addr_output() {
        let sample = "1: lo: <LOOPBACK,UP>\n    inet 127.0.0.1/8 scope host lo\n2: eth0@if5: <BROADCAST>\n    inet 10.0.0.5/24 brd 10.0.0.255\n";
        let pairs = parse_ip_addr(sample);
        assert_eq!(
            pairs,
            vec![
                ("lo".to_string(), "127.0.0.1".to_string()),
                ("eth0".to_string(), "10.0.0.5".to_string())
            ]
        );
    }

    #[test]
    fn parses_ifconfig_output() {
        let sample = "eth0: flags=4163<UP>\n        inet 192.168.1.2  netmask 255.255.255.0\n        inet6 fe80::1\n";
        let pairs = parse_ifconfig(sample);
        assert_eq!(pairs, vec![("eth0".to_string(), "192.168.1.2".to_string())]);
    }

    #[test]
    fn parses_windows_ipconfig() {
        let sample = "Windows IP Configuration\n\nEthernet adapter Ethernet0:\n\n   IPv4 Address. . . . . . . . . . . : 10.1.2.3\n   Subnet Mask . . . . . . . . . . . : 255.255.255.0\n";
        let pairs = parse_ipconfig(sample);
        assert!(pairs.contains(&("Ethernet0".to_string(), "10.1.2.3".to_string())));
    }

    #[test]
    fn translate_any_and_names() {
        let ifaces = Interfaces {
            pairs: vec![("eth0".to_string(), "10.0.0.5".to_string())],
        };
        assert_eq!(ifaces.translate("eth0"), "10.0.0.5");
        assert_eq!(ifaces.translate("any"), "0.0.0.0");
        assert_eq!(ifaces.translate("all"), "0.0.0.0");
        assert_eq!(ifaces.translate("10.9.9.9"), "10.9.9.9");
    }

    #[test]
    fn renders_table_with_headers() {
        let ifaces = Interfaces {
            pairs: vec![("eth0".to_string(), "10.0.0.5".to_string())],
        };
        let text = ifaces.render();
        assert!(text.contains("Interface"));
        assert!(text.contains("eth0"));
        assert!(text.contains("10.0.0.5"));
    }
}
