//! Host logging, session logs and the streaming escape-sequence sanitizer.

use std::cell::RefCell;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::config::Options;
use crate::util::{color, filename_timestamp, paint, sanitize_meta, timestamp_prefix};

/// Host-level logger writing to stderr and the configured log files.
pub struct Logger {
    debug_enabled: bool,
    silent: bool,
    file: RefCell<Option<File>>,
    debug_file: RefCell<Option<File>>,
}

impl Logger {
    /// Create a logger from options, opening the log files best-effort.
    pub fn new(options: &Options) -> Self {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(options.basedir.join(&options.logfile))
            .ok();
        let debug_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(options.basedir.join(&options.debug_logfile))
            .ok();
        Logger {
            debug_enabled: options.debug,
            silent: options.silent,
            file: RefCell::new(file),
            debug_file: RefCell::new(debug_file),
        }
    }

    /// Create a stderr-only logger (used by library callers and tests).
    pub fn stderr_only(debug_enabled: bool, silent: bool) -> Self {
        Logger {
            debug_enabled,
            silent,
            file: RefCell::new(None),
            debug_file: RefCell::new(None),
        }
    }

    /// Whether debug logging is enabled.
    pub fn debug_enabled(&self) -> bool {
        self.debug_enabled
    }

    fn write_files(&self, level: &str, message: &str) {
        let line = format!(
            "{} {} {}\n",
            local_time_short(),
            level,
            sanitize_meta(message)
        );
        if let Some(file) = self.file.borrow_mut().as_mut() {
            let _ = file.write_all(line.as_bytes());
            let _ = file.flush();
        }
        if level == "DEBUG" {
            if let Some(file) = self.debug_file.borrow_mut().as_mut() {
                let _ = file.write_all(line.as_bytes());
                let _ = file.flush();
            }
        }
    }

    fn emit(&self, prefix: &str, ansi: &str, message: &str, _force: bool) {
        // 8a: messages can embed remote output; strip escape sequences so
        // the stderr console cannot be attacked by terminal control codes.
        let safe = crate::util::strip_ansi(message);
        let rendered = paint(&format!("{} {}", prefix, safe), ansi);
        eprintln!("{}", rendered);
        self.write_files(prefix, message);
    }

    /// Informational message.
    pub fn info(&self, message: &str) {
        if !self.silent {
            self.emit("[+]", color::GREEN, message, true);
        } else {
            self.write_files("INFO", message);
        }
    }

    /// Informational message always printed (command output wrapper).
    pub fn cmd(&self, message: &str) {
        self.emit("[+]", color::GREEN, message, true);
    }

    /// Warning message.
    pub fn warn(&self, message: &str) {
        self.emit("[!]", color::YELLOW, message, true);
    }

    /// Error message.
    pub fn error(&self, message: &str) {
        self.emit("[-]", color::RED, message, true);
    }

    /// Critical message.
    pub fn critical(&self, message: &str) {
        self.emit("[!!!]", color::RED, message, true);
    }

    /// Trace message.
    pub fn trace(&self, message: &str) {
        if !self.silent {
            self.emit("[*]", color::CYAN, message, true);
        }
    }

    /// Debug message, only shown when `-d` is active.
    pub fn debug(&self, message: &str) {
        if self.debug_enabled {
            self.emit("[DEBUG]", color::MAGENTA, message, true);
        } else {
            if let Some(file) = self.debug_file.borrow_mut().as_mut() {
                let line = format!(
                    "{} {} {}\n",
                    local_time_short(),
                    "DEBUG",
                    sanitize_meta(message)
                );
                let _ = file.write_all(line.as_bytes());
            }
        }
    }
}

fn local_time_short() -> String {
    let ts = timestamp_prefix();
    ts.trim_end_matches(": ").to_string()
}

/// Streaming sanitizer that removes terminal escape sequences from log data.
///
/// CSI, OSC, DCS/SOS/PM/APC sequences and two-byte escapes are stripped even
/// when split across reads. Printable text and line breaks are preserved.
#[derive(Debug, Default)]
pub struct EscapeSanitizer {
    state: SanitizeState,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum SanitizeState {
    #[default]
    Ground,
    Escape,
    Csi,
    Osc,
    OscEscape,
    String,
    StringEscape,
}

impl EscapeSanitizer {
    /// Create a sanitizer at the ground state.
    pub fn new() -> Self {
        EscapeSanitizer::default()
    }

    /// Process a chunk and emit sanitized bytes.
    pub fn feed(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        for &b in data {
            match self.state {
                SanitizeState::Ground => {
                    if b == 0x1b {
                        self.state = SanitizeState::Escape;
                    } else {
                        out.push(b);
                    }
                }
                SanitizeState::Escape => match b {
                    b'[' => self.state = SanitizeState::Csi,
                    b']' => self.state = SanitizeState::Osc,
                    b'P' | b'X' | b'^' | b'_' => self.state = SanitizeState::String,
                    0x1b => {}
                    b if (0x20..=0x2f).contains(&b) => {}
                    _ => self.state = SanitizeState::Ground,
                },
                SanitizeState::Csi => match b {
                    0x40..=0x7e => self.state = SanitizeState::Ground,
                    0x1b => self.state = SanitizeState::Escape,
                    _ => {}
                },
                SanitizeState::Osc => match b {
                    0x07 => self.state = SanitizeState::Ground,
                    0x1b => self.state = SanitizeState::OscEscape,
                    _ => {}
                },
                SanitizeState::OscEscape => {
                    if b == b'\\' {
                        self.state = SanitizeState::Ground;
                    } else if b == 0x1b {
                        // stay waiting for backslash
                    } else {
                        self.state = SanitizeState::Osc;
                    }
                }
                SanitizeState::String => {
                    if b == 0x1b {
                        self.state = SanitizeState::StringEscape;
                    }
                }
                SanitizeState::StringEscape => {
                    if b == b'\\' {
                        self.state = SanitizeState::Ground;
                    } else if b == 0x1b {
                        // stay
                    } else {
                        self.state = SanitizeState::String;
                    }
                }
            }
        }
        out
    }
}

/// Per-session log writer with timestamps and input highlighting.
pub struct SessionLog {
    file: Option<File>,
    path: Option<PathBuf>,
    no_timestamps: bool,
    color_timestamps: bool,
    sanitizer: EscapeSanitizer,
    pending: Option<Vec<u8>>,
}

impl SessionLog {
    /// Create a buffered session log before the session name is known.
    ///
    /// Bytes are sanitized/timestamped and held in memory (bounded) until
    /// `activate` opens the real file.
    pub fn buffered(options: &Options) -> Self {
        SessionLog {
            file: None,
            path: None,
            no_timestamps: options.no_timestamps,
            color_timestamps: !options.no_colored_timestamps,
            sanitizer: EscapeSanitizer::new(),
            pending: if options.no_log {
                None
            } else {
                Some(Vec::new())
            },
        }
    }

    /// Activate the log file in `directory`, flushing buffered boot output.
    pub fn activate(
        &mut self,
        directory: &Path,
        user: &str,
        options: &Options,
    ) -> std::io::Result<()> {
        std::fs::create_dir_all(directory)?;
        if options.no_log {
            self.file = None;
            self.path = None;
            self.pending = None;
            return Ok(());
        }
        let log_user = user
            .replace(['\\', '/', '<', '>', ':', '"', '|', '?', '*'], "_")
            .replace('(', "_")
            .replace(')', "");
        let filename = format!("{}-{}.log", filename_timestamp(), log_user);
        let path = directory.join(filename);
        let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
        if !options.no_timestamps {
            let ts = timestamp_prefix();
            let rendered = if options.no_colored_timestamps {
                ts
            } else {
                paint(&ts, color::MAGENTA)
            };
            file.write_all(rendered.as_bytes())?;
        }
        if let Some(pending) = self.pending.take() {
            file.write_all(&pending)?;
            file.flush()?;
        }
        self.file = Some(file);
        self.path = Some(path);
        Ok(())
    }

    /// Create a session log in `directory` using the Python naming scheme.
    pub fn create(directory: &Path, user: &str, options: &Options) -> std::io::Result<Self> {
        std::fs::create_dir_all(directory)?;
        if options.no_log {
            return Ok(SessionLog {
                file: None,
                path: None,
                no_timestamps: options.no_timestamps,
                color_timestamps: !options.no_colored_timestamps,
                sanitizer: EscapeSanitizer::new(),
                pending: None,
            });
        }
        let log_user = user
            .replace(['\\', '/', '<', '>', ':', '"', '|', '?', '*'], "_")
            .replace('(', "_")
            .replace(')', "");
        let filename = format!("{}-{}.log", filename_timestamp(), log_user);
        let path = directory.join(filename);
        let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
        if !options.no_timestamps {
            let ts = timestamp_prefix();
            let rendered = if options.no_colored_timestamps {
                ts
            } else {
                paint(&ts, color::MAGENTA)
            };
            file.write_all(rendered.as_bytes())?;
        }
        Ok(SessionLog {
            file: Some(file),
            path: Some(path),
            no_timestamps: options.no_timestamps,
            color_timestamps: !options.no_colored_timestamps,
            sanitizer: EscapeSanitizer::new(),
            pending: None,
        })
    }

    /// Path of the created log file, if logging is enabled.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Record session bytes (output or input).
    pub fn record(&mut self, data: &[u8], is_input: bool) {
        let sanitized = self.sanitizer.feed(data);
        let mut processed = sanitized;
        if is_input {
            processed = highlight_input(&processed);
        }
        if !self.no_timestamps {
            processed = insert_timestamps(&processed, &timestamp_prefix(), self.color_timestamps);
        }
        if let Some(file) = self.file.as_mut() {
            if file.write_all(&processed).is_ok() {
                let _ = file.flush();
            }
        } else if let Some(pending) = self.pending.as_mut() {
            /// Boot phase buffer cap (1 MiB).
            const PENDING_CAP: usize = 1024 * 1024;
            if pending.len() + processed.len() <= PENDING_CAP {
                pending.extend_from_slice(&processed);
            }
        }
    }
}

/// Wrap input segments (non-newline runs) with green/white like Python.
fn highlight_input(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 32);
    let mut start = 0usize;
    for (idx, &b) in data.iter().enumerate() {
        if b == b'\r' || b == b'\n' {
            if idx > start {
                out.extend_from_slice(b"\x1b[38;5;2m\x1b[38;5;15m");
                out.extend_from_slice(&data[start..idx]);
                out.extend_from_slice(b"\x1b[0m");
            }
            out.push(b);
            start = idx + 1;
        }
    }
    if start < data.len() {
        out.extend_from_slice(b"\x1b[38;5;2m\x1b[38;5;15m");
        out.extend_from_slice(&data[start..]);
        out.extend_from_slice(b"\x1b[0m");
    }
    out
}

/// Insert the timestamp after every line break, mirroring Python `re.sub`.
fn insert_timestamps(data: &[u8], timestamp: &str, colored: bool) -> Vec<u8> {
    let stamp = if colored {
        paint(timestamp, color::MAGENTA)
    } else {
        timestamp.to_string()
    };
    let mut out = Vec::with_capacity(data.len() + 64);
    for &b in data {
        out.push(b);
        if matches!(b, b'\r' | b'\n' | 0x0b | 0x0c) {
            out.extend_from_slice(stamp.as_bytes());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizer_strips_csi_and_keeps_text() {
        let mut s = EscapeSanitizer::new();
        let out = s.feed(b"\x1b[38;5;1mred\x1b[0m\r\n");
        assert_eq!(out, b"red\r\n");
    }

    #[test]
    fn sanitizer_strips_alternate_buffer_sequences() {
        let mut s = EscapeSanitizer::new();
        let out = s.feed(b"\x1b[?1049hhello\x1b[?1049l");
        assert_eq!(out, b"hello");
    }

    #[test]
    fn sanitizer_handles_split_escape_sequences() {
        let mut s = EscapeSanitizer::new();
        let mut out = s.feed(b"a\x1b[3");
        out.extend(s.feed(b"1mB\x1b]0;tit"));
        out.extend(s.feed(b"le\x07C"));
        assert_eq!(out, b"aBC");
    }

    #[test]
    fn sanitizer_strips_osc_with_st_terminator() {
        let mut s = EscapeSanitizer::new();
        let out = s.feed(b"\x1b]8;;http://x\x1b\\link\x1b]8;;\x1b\\");
        assert_eq!(out, b"link");
    }

    #[test]
    fn insert_timestamps_after_each_newline() {
        let out = insert_timestamps(b"a\r\nb", "TS ", false);
        assert_eq!(out, b"a\rTS \nTS b");
        let out = insert_timestamps(b"x\n", "TS ", false);
        assert_eq!(out, b"x\nTS ");
    }

    #[test]
    fn input_is_highlighted_and_sanitized() {
        let out = highlight_input(b"ls -la\n");
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("ls -la"));
        assert!(text.contains("\x1b[38;5;2m"));
        assert!(text.ends_with('\n'));
    }
}
