//! Small shared helpers: terminal colors, quoting, formatting, randomness.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{Error, Result};

/// ANSI escape codes used by the Python implementation.
pub mod color {
    pub const RESET: &str = "\x1b[0m";
    pub const RED: &str = "\x1b[38;5;1m";
    pub const GREEN: &str = "\x1b[38;5;2m";
    pub const YELLOW: &str = "\x1b[38;5;3m";
    pub const BLUE: &str = "\x1b[38;5;4m";
    pub const MAGENTA: &str = "\x1b[38;5;5m";
    pub const CYAN: &str = "\x1b[38;5;6m";
    pub const ORANGE: &str = "\x1b[38;5;208m";
    pub const WHITE: &str = "\x1b[38;5;15m";
    pub const DARKGREY: &str = "\x1b[38;5;242m";
}

/// Wrap `text` in an ANSI color and reset.
pub fn paint(text: &str, code: &str) -> String {
    format!("{}{}{}", code, text, color::RESET)
}

/// Return a string padded to `width` with spaces.
pub fn pad_right(text: &str, width: usize) -> String {
    let visible = strip_ansi(text).chars().count();
    if visible >= width {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len() + width - visible);
    out.push_str(text);
    out.extend(std::iter::repeat_n(' ', width - visible));
    out
}

/// Render a simple column table (mirrors the Python `Table` output closely).
pub fn render_table(header: &[String], rows: &[Vec<String>], join: &str) -> String {
    let mut widths: Vec<usize> = header
        .iter()
        .map(|h| strip_ansi(h).chars().count())
        .collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            let len = strip_ansi(cell).chars().count();
            if i >= widths.len() {
                widths.push(len);
            } else if len > widths[i] {
                widths[i] = len;
            }
        }
    }
    let mut lines = Vec::new();
    if !header.is_empty() {
        let mut line = String::new();
        for (i, cell) in header.iter().enumerate() {
            if i > 0 {
                line.push_str(join);
            }
            line.push_str(&pad_right(cell, widths[i]));
        }
        lines.push(line.trim_end().to_string());
    }
    for row in rows {
        let mut line = String::new();
        for (i, cell) in row.iter().enumerate() {
            if i > 0 {
                line.push_str(join);
            }
            line.push_str(&pad_right(cell, widths.get(i).copied().unwrap_or(0)));
        }
        lines.push(line.trim_end().to_string());
    }
    lines.join("\n")
}

/// Remove ANSI CSI/OSC sequences from a string for display length calculations.
pub fn strip_ansi(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != 0x1b {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i >= bytes.len() {
            break;
        }
        match bytes[i] {
            b'[' => {
                i += 1;
                while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
            }
            b']' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
            }
            _ => {
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
/// Keep only printable characters, as Python `sanitize_meta`.
pub fn sanitize_meta(input: &str) -> String {
    input.chars().filter(|c| !c.is_control()).collect()
}

/// Human readable byte size using the Python unit table.
pub fn size_str(bytes: u64) -> String {
    const UNITS: [&str; 9] = ["", "K", "M", "G", "T", "P", "E", "Z", "Y"];
    let mut value = bytes as f64;
    let mut index = 0;
    while value >= 1024.0 && index < UNITS.len() - 1 {
        value /= 1024.0;
        index += 1;
    }
    format!("{:.1} {}B", value, UNITS[index])
}

/// POSIX shell single-quote quoting (equivalent to `shlex.quote`).
pub fn shell_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".to_string();
    }
    let safe = s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "@%+=:,./-_".contains(c));
    if safe {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

/// Escape shell metacharacters (equivalent to Python `shell_escape`).
pub fn shell_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if " '\"\\;&(|<>=:$`!~*?[]{#\n\r\t".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Remove backslash escapes (equivalent to Python `shell_unescape`).
pub fn shell_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut escape = false;
    for c in s.chars() {
        if escape {
            out.push(c);
            escape = false;
        } else if c == '\\' {
            escape = true;
        } else {
            out.push(c);
        }
    }
    out
}

/// Generate a random alphabetic string of `len` characters using the OS RNG.
pub fn rand_alpha(len: usize) -> Result<String> {
    const ALPHABET: &[u8; 52] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    // 256 = 4*52 + 48: rejection sampling keeps the distribution uniform.
    let mut out = String::with_capacity(len);
    while out.len() < len {
        let mut buf = [0u8; 32];
        fill_random(&mut buf)?;
        for b in buf {
            if (b as usize) < ALPHABET.len() {
                out.push(ALPHABET[b as usize] as char);
                if out.len() == len {
                    break;
                }
            }
        }
    }
    Ok(out)
}

/// Fill a buffer with OS randomness.
pub fn fill_random(buf: &mut [u8]) -> Result<()> {
    getrandom::getrandom(buf).map_err(|e| Error::Other(format!("OS random failed: {e}")))
}

/// Generate a URL-safe random token of `len` bytes (Base64URL without padding).
pub fn random_token(bytes: usize) -> Result<String> {
    use base64::Engine;
    let mut buf = vec![0u8; bytes];
    fill_random(&mut buf)?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf))
}

/// Current local date/time components from the OS clock.
/// Cached local UTC offset. `now_local()` is indeterminate on multithreaded
/// Linux processes, so capture it once before the worker pool spawns.
static LOCAL_OFFSET: std::sync::OnceLock<Option<time::UtcOffset>> = std::sync::OnceLock::new();

/// Capture the local UTC offset ONCE, before any worker threads spawn
/// (`current_local_offset` is indeterminate on multithreaded Linux).
/// Called from main() at startup.
pub fn init_local_offset() {
    let _ = LOCAL_OFFSET.get_or_init(|| time::UtcOffset::current_local_offset().ok());
}

fn local_offset() -> time::UtcOffset {
    LOCAL_OFFSET
        .get_or_init(|| time::UtcOffset::current_local_offset().ok())
        .unwrap_or(time::UtcOffset::UTC)
}

fn local_now_parts() -> (i32, u8, u8, u8, u8, u8, u32) {
    match time::OffsetDateTime::now_local().or_else(|_| {
        Ok::<_, time::error::IndeterminateOffset>(
            time::OffsetDateTime::now_utc().to_offset(local_offset()),
        )
    }) {
        Ok(t) => (
            t.year(),
            u8::from(t.month()),
            t.day(),
            t.hour(),
            t.minute(),
            t.second(),
            t.nanosecond(),
        ),
        Err(_) => {
            let t = time::OffsetDateTime::now_utc();
            (
                t.year(),
                u8::from(t.month()),
                t.day(),
                t.hour(),
                t.minute(),
                t.second(),
                t.nanosecond(),
            )
        }
    }
}

/// Format a log timestamp: `YYYY-MM-DD HH:MM:SS: `.
pub fn timestamp_prefix() -> String {
    let (y, mo, d, h, mi, s, _) = local_now_parts();
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}: ", y, mo, d, h, mi, s)
}

/// Format a file-safe timestamp: `YYYY_MM_DD-HH_MM_SS-mmm`.
pub fn filename_timestamp() -> String {
    let (y, mo, d, h, mi, s, ns) = local_now_parts();
    format!(
        "{:04}_{:02}_{:02}-{:02}_{:02}_{:02}-{:03}",
        y,
        mo,
        d,
        h,
        mi,
        s,
        ns / 1_000_000
    )
}

/// Seconds since the Unix epoch.
pub fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Decode bytes with replacement, matching Python `decode(errors="replace")`.
pub fn decode_lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Map RTT/jitter/loss to a signal quality level (mirrors Python `signal_level`).
pub fn signal_level(rtt_ms: Option<f64>, loss: bool, jitter_ms: Option<f64>) -> i8 {
    let Some(rtt) = rtt_ms else {
        return -1;
    };
    let lvl: i8 = if rtt < 30.0 {
        4
    } else if rtt < 80.0 {
        3
    } else if rtt < 150.0 {
        2
    } else {
        1
    };
    let unstable = loss || (jitter_ms.unwrap_or(0.0) > 30.0);
    (lvl - if unstable { 1 } else { 0 }).max(1)
}

/// Render signal bars for the sessions table (mirrors Python `signal_bars`).
pub fn signal_bars(level: i8) -> String {
    let glyphs = ['▁', '▃', '▅', '▇'];
    if level < 0 {
        return paint(" ···", color::DARKGREY);
    }
    let colors = [
        color::DARKGREY,
        color::RED,
        color::ORANGE,
        color::YELLOW,
        color::GREEN,
    ];
    let idx = (level as usize).min(colors.len() - 1);
    let active = colors[idx];
    glyphs
        .iter()
        .enumerate()
        .map(|(i, g)| {
            if i < level as usize {
                paint(&g.to_string(), active)
            } else {
                paint(&g.to_string(), color::DARKGREY)
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_handles_shell_specials() {
        assert_eq!(shell_quote("simple"), "simple");
        assert_eq!(shell_quote(""), "''");
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
    }

    #[test]
    fn size_formats_units() {
        assert_eq!(size_str(500), "500.0 B");
        assert_eq!(size_str(2048), "2.0 KB");
    }

    #[test]
    fn strip_ansi_removes_csi_and_osc() {
        assert_eq!(strip_ansi("\x1b[38;5;1mred\x1b[0m"), "red");
        assert_eq!(
            strip_ansi("\x1b]8;;file:///tmp\x07link\x1b]8;;\x07"),
            "link"
        );
    }

    #[test]
    fn random_token_is_non_empty_and_unique() {
        let a = random_token(16).expect("token");
        let b = random_token(16).expect("token");
        assert_eq!(a.len(), 22);
        assert_ne!(a, b);
    }

    #[test]
    fn signal_levels_match_python() {
        assert_eq!(signal_level(None, false, None), -1);
        assert_eq!(signal_level(Some(10.0), false, None), 4);
        assert_eq!(signal_level(Some(10.0), true, None), 3);
        assert_eq!(signal_level(Some(50.0), false, None), 3);
        assert_eq!(signal_level(Some(100.0), false, Some(40.0)), 1);
        assert_eq!(signal_level(Some(200.0), false, None), 1);
        assert_eq!(signal_bars(-1), paint(" ···", color::DARKGREY));
        assert_eq!(signal_bars(4).matches(color::GREEN).count(), 4);
        assert_eq!(signal_bars(2).matches(color::DARKGREY).count(), 2);
    }
}
