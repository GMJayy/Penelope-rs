//! URL download helpers (HTTP/HTTPS via ureq+rustls, minimal FTP client).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use percent_encoding::percent_decode_str;
use regex::Regex;

use crate::config::Options;
use crate::error::{Error, Result};

/// Maximum bytes accepted for a single URL download (256 MiB).
pub const MAX_DOWNLOAD: usize = 256 * 1024 * 1024;

/// Downloaded resource.
#[derive(Debug, Clone)]
pub struct Downloaded {
    /// Sanitized file name.
    pub filename: String,
    /// Raw bytes.
    pub data: Vec<u8>,
}

/// Rewrite URLs with special treatment (Exploit-DB).
pub fn preprocess_url(url: &str) -> String {
    url.replace(
        "https://www.exploit-db.com/exploits/",
        "https://www.exploit-db.com/download/",
    )
}

/// Sanitize a remote-supplied filename: basename only, no traversal.
pub fn sanitize_filename(name: &str, fallback_tag: &str) -> String {
    let base = name.replace('\\', "/");
    let mut file = base
        .rsplit('/')
        .next()
        .unwrap_or("")
        .trim_matches('"')
        .to_string();
    if file.is_empty() || file == "." || file == ".." {
        file = format!("download_{}", crate::util::unix_seconds());
    }
    let file: String = file
        .chars()
        .map(|c| {
            if c == '\0' || c == '/' || c == '\\' {
                '_'
            } else {
                c
            }
        })
        .collect();
    if file.is_empty() {
        fallback_tag.to_string()
    } else {
        file
    }
}

fn filename_from_url(url: &str) -> String {
    let without_scheme = url.split("://").nth(1).unwrap_or(url);
    let path = without_scheme.split(['?', '#']).next().unwrap_or("");
    let path = match path.find('/') {
        Some(idx) => &path[idx..],
        None => "",
    };
    let last = path.rsplit('/').find(|s| !s.is_empty()).unwrap_or("");
    let decoded = percent_decode_str(last).decode_utf8_lossy().into_owned();
    sanitize_filename(&decoded, "download")
}

/// Build a ureq agent with the user agent, timeout and an explicit proxy
/// from `options.proxy` — never mutating the process environment (set_var
/// on a multithreaded process is UB in Rust 2024).
fn build_agent(options: &Options, timeout: Duration) -> Result<ureq::Agent> {
    let builder = ureq::AgentBuilder::new()
        .user_agent(&options.useragent)
        .timeout(timeout);
    if options.proxy.is_empty() {
        Ok(builder.build())
    } else {
        // C2: a malformed proxy must FAIL loudly, not silently leak traffic
        // around the configured proxy.
        let proxy = ureq::Proxy::new(&options.proxy)
            .map_err(|e| Error::Http(format!("invalid proxy '{}': {}", options.proxy, e)))?;
        Ok(builder.proxy(proxy).build())
    }
}

/// Download a HTTP(S) or FTP URL into memory on the calling thread.
///
/// Callers must run this off the event loop (worker pool).
pub fn fetch_url(url: &str, options: &Options) -> Result<Downloaded> {
    let processed = preprocess_url(url);
    let lower = processed.to_ascii_lowercase();
    if lower.starts_with("ftp://") {
        let (filename, data) = ftp_download(&processed)?;
        return Ok(Downloaded { filename, data });
    }
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        return Err(Error::Http(format!("unsupported URL scheme: {url}")));
    }
    let agent = build_agent(options, Duration::from_secs(options.timeout_short.max(1)))?;
    let response = agent
        .get(&processed)
        .call()
        .map_err(|e| Error::Http(format!("download failed: {e}")))?;
    let header_filename = response
        .header("Content-Disposition")
        .and_then(extract_disposition_filename);
    let filename = header_filename
        .map(|name| sanitize_filename(&name, "download"))
        .unwrap_or_else(|| filename_from_url(&processed));

    let mut reader = response.into_reader();
    let mut data = Vec::new();
    let mut chunk = [0u8; 32768];
    loop {
        let read = reader
            .read(&mut chunk)
            .map_err(|e| Error::Http(format!("download read failed: {e}")))?;
        if read == 0 {
            break;
        }
        if data.len() + read > MAX_DOWNLOAD {
            return Err(Error::Http(format!(
                "download exceeds limit of {} bytes",
                MAX_DOWNLOAD
            )));
        }
        data.extend_from_slice(&chunk[..read]);
    }
    Ok(Downloaded { filename, data })
}

fn extract_disposition_filename(value: &str) -> Option<String> {
    let re = Regex::new(r#"filename\*?=(?:UTF-8''|")?([^";\r\n]+)"#).ok()?;
    let caps = re.captures(value)?;
    let raw = caps.get(1)?.as_str().trim().trim_matches('"');
    Some(percent_decode_str(raw).decode_utf8_lossy().into_owned())
}

/// Minimal FTP client supporting RETR over PASV.
fn ftp_download(url: &str) -> Result<(String, Vec<u8>)> {
    // Case-insensitive scheme (FTP:// used to fail).
    let rest = url
        .get(6..)
        .ok_or_else(|| Error::Http("invalid FTP URL".to_string()))?;
    let (auth, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx + 1..]),
        None => (rest, ""),
    };
    let (user, password, hostport) = if let Some((userinfo, hp)) = auth.rsplit_once('@') {
        let (u, p) = userinfo.split_once(':').unwrap_or((userinfo, "anonymous@"));
        (u.to_string(), p.to_string(), hp.to_string())
    } else {
        (
            "anonymous".to_string(),
            "anonymous@".to_string(),
            auth.to_string(),
        )
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port) => (h.to_string(), port),
            Err(_) => (hostport.clone(), 21),
        },
        _ => (hostport.clone(), 21),
    };
    let mut conn = TcpStream::connect((host.as_str(), port))
        .map_err(|e| Error::Http(format!("FTP connect failed: {e}")))?;
    let _ = conn.set_read_timeout(Some(Duration::from_secs(15)));
    let mut reader = BufReader::new(
        conn.try_clone()
            .map_err(|e| Error::Http(format!("FTP clone failed: {e}")))?,
    );
    let mut read_reply = |code: &str| -> Result<String> {
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader
                .read_line(&mut line)
                .map_err(|e| Error::Http(format!("FTP read failed: {e}")))?;
            if n == 0 {
                return Err(Error::Http("FTP connection closed".to_string()));
            }
            if line.len() >= 4 && line.as_bytes()[3] == b' ' {
                if !line.starts_with(code) {
                    return Err(Error::Http(format!("FTP error: {}", line.trim())));
                }
                return Ok(line.trim().to_string());
            }
        }
    };
    read_reply("220")?;
    if user.contains('\r') || user.contains('\n') {
        return Err(Error::Http("FTP user contains CR/LF".to_string()));
    }
    if password.contains('\r') || password.contains('\n') {
        return Err(Error::Http("FTP password contains CR/LF".to_string()));
    }
    if path.contains('\r') || path.contains('\n') {
        return Err(Error::Http("FTP path contains CR/LF".to_string()));
    }
    conn.write_all(format!("USER {}\r\n", user).as_bytes())
        .map_err(|e| Error::Http(e.to_string()))?;
    let user_reply = read_reply("2").or_else(|_| read_reply("3"))?;
    if user_reply.starts_with("331") {
        conn.write_all(format!("PASS {}\r\n", password).as_bytes())
            .map_err(|e| Error::Http(e.to_string()))?;
        read_reply("2")?;
    }
    conn.write_all(b"TYPE I\r\n")
        .map_err(|e| Error::Http(e.to_string()))?;
    read_reply("2")?;
    conn.write_all(b"PASV\r\n")
        .map_err(|e| Error::Http(e.to_string()))?;
    let pasv = read_reply("227")?;
    let re = Regex::new(r"(\d+),(\d+),(\d+),(\d+),(\d+),(\d+)").ok();
    let caps = re
        .as_ref()
        .and_then(|re| re.captures(&pasv))
        .ok_or_else(|| Error::Http("cannot parse PASV response".to_string()))?;
    let nums: Vec<u16> = (1..=6)
        .map(|i| {
            caps.get(i)
                .and_then(|m| m.as_str().parse::<u16>().ok())
                .unwrap_or(0)
        })
        .collect();
    if nums.len() != 6 {
        return Err(Error::Http("invalid PASV response".to_string()));
    }
    let data_addr = format!(
        "{}.{}.{}.{}:{}",
        nums[0],
        nums[1],
        nums[2],
        nums[3],
        nums[4] * 256 + nums[5]
    );
    let data_addr: std::net::SocketAddr = data_addr
        .parse()
        .map_err(|e| Error::Http(format!("FTP PASV parse failed: {e}")))?;
    let mut data_conn = TcpStream::connect_timeout(&data_addr, std::time::Duration::from_secs(30))
        .map_err(|e| Error::Http(format!("FTP data connect failed: {e}")))?;
    data_conn
        .set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .map_err(|e| Error::Http(format!("FTP data timeout failed: {e}")))?;
    conn.write_all(format!("RETR {}\r\n", path).as_bytes())
        .map_err(|e| Error::Http(e.to_string()))?;
    read_reply("1")?;
    let mut data = Vec::new();
    let mut chunk = [0u8; 32768];
    loop {
        let n = data_conn
            .read(&mut chunk)
            .map_err(|e| Error::Http(format!("FTP data read failed: {e}")))?;
        if n == 0 {
            break;
        }
        if data.len() + n > MAX_DOWNLOAD {
            return Err(Error::Http("FTP download exceeds limit".to_string()));
        }
        data.extend_from_slice(&chunk[..n]);
    }
    read_reply("2")?;
    let _ = conn.write_all(b"QUIT\r\n");
    let filename = sanitize_filename(path.rsplit('/').next().unwrap_or(""), "download");
    Ok((filename, data))
}

/// Check a URL health with a HEAD request (used by `--check-urls`).
pub fn probe_url(url: &str, options: &Options) -> std::result::Result<u16, String> {
    let processed = preprocess_url(url);
    let agent = build_agent(options, Duration::from_secs(8)).map_err(|e| e.to_string())?;
    match agent.head(&processed).call() {
        Ok(resp) => Ok(resp.status()),
        Err(ureq::Error::Status(code, _)) => Ok(code),
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exploit_db_urls_are_rewritten() {
        assert_eq!(
            preprocess_url("https://www.exploit-db.com/exploits/40611"),
            "https://www.exploit-db.com/download/40611"
        );
    }

    #[test]
    fn filename_is_sanitized_against_traversal() {
        assert_eq!(sanitize_filename("../../etc/passwd", "x"), "passwd");
        assert_eq!(
            sanitize_filename("..\\\\..\\\\windows\\\\a.exe", "x"),
            "a.exe"
        );
        assert!(sanitize_filename("..", "x").starts_with("download_"));
        assert!(sanitize_filename("", "x").starts_with("download_"));
        assert!(sanitize_filename("dir/", "x").starts_with("download_"));
    }

    #[test]
    fn filename_extracted_from_url() {
        assert_eq!(
            filename_from_url("https://example.com/path/linpeas.sh?x=1"),
            "linpeas.sh"
        );
        assert_eq!(
            filename_from_url("https://example.com/a%20b.txt"),
            "a b.txt"
        );
    }

    #[test]
    fn disposition_filename_parsed() {
        assert_eq!(
            extract_disposition_filename("attachment; filename=\"evil.sh\""),
            Some("evil.sh".to_string())
        );
        assert_eq!(
            extract_disposition_filename("attachment; filename*=UTF-8''hello%20world.bin"),
            Some("hello world.bin".to_string())
        );
    }
}
