//! Command line parsing with the exact Penelope option names and semantics.

use lexopt::prelude::*;

use crate::config::Options;
use crate::payloads::TargetOs;

/// Result of parsing: notices to log after the logger exists, or an exit.
#[derive(Debug)]
pub enum CliError {
    /// `-h/--help` was requested.
    Help,
    /// Invalid arguments.
    Message(String),
}

/// Pre-scan arguments for `--no-disk` (needed before options are created).
pub fn wants_no_disk(args: &[String]) -> bool {
    // Stop at "--": everything after it belongs to the SSH command.
    for arg in args {
        if arg == "--" {
            break;
        }
        if arg == "--no-disk" {
            return true;
        }
    }
    false
}

/// Normalize multi-character single-dash options to their long forms so the
/// option parser can handle them.
fn normalize_args(args: &[String]) -> Vec<String> {
    // Options that take a value: the NEXT argument is data, never a flag to
    // translate (e.g. `penelope -K -dd` passes "-dd" as the passphrase).
    const VALUE_FLAGS: &[&str] = &[
        "-p",
        "-i",
        "-c",
        "-j",
        "-m",
        "-ms",
        "-N",
        "-s",
        "-prefix",
        "-u",
        "--ports",
        "--interface",
        "--connect",
        "--jump",
        "--maintain",
        "--max-sessions",
        "--no-bins",
        "--serve",
        "--url-prefix",
        "--upload",
        "--upload-dir",
        "--mcp-host",
        "--mcp-port",
        "--mcp-token",
        "--key",
    ];
    let mut out = Vec::with_capacity(args.len());
    let mut passthrough = false;
    let mut expect_value = false;
    for arg in args {
        if passthrough {
            out.push(arg.clone());
            continue;
        }
        if arg == "--" {
            passthrough = true;
            out.push(arg.clone());
            continue;
        }
        if expect_value {
            out.push(arg.clone());
            expect_value = false;
            continue;
        }
        let mapped = match arg.as_str() {
            "-CT" => "--no-colored-timestamps",
            "-ms" => "--max-sessions",
            "-prefix" => "--url-prefix",
            "-ud" => "--upload-dir",
            "-cu" => "--check-urls",
            "-dd" => "--dev-mode",
            other => other,
        };
        if VALUE_FLAGS.contains(&mapped) {
            expect_value = true;
        }
        out.push(mapped.to_string());
    }
    out
}

fn value_string(parser: &mut lexopt::Parser) -> Result<String, CliError> {
    parser
        .value()
        .map(|v| v.to_string_lossy().into_owned())
        .map_err(|e| CliError::Message(e.to_string()))
}

fn parse_i64(parser: &mut lexopt::Parser, name: &str) -> Result<i64, CliError> {
    let text = value_string(parser)?;
    text.parse::<i64>()
        .map_err(|_| CliError::Message(format!("invalid int value for {name}: '{text}'")))
}

fn parse_u16(parser: &mut lexopt::Parser, name: &str) -> Result<u16, CliError> {
    let text = value_string(parser)?;
    text.parse::<u16>()
        .map_err(|_| CliError::Message(format!("invalid port value for {name}: '{text}'")))
}

/// Parse CLI arguments into `options`, returning validation notices.
pub fn parse_into(options: &mut Options, args: &[String]) -> Result<Vec<String>, CliError> {
    let mut notices = Vec::new();
    let normalized = normalize_args(args);
    let mut parser = lexopt::Parser::from_args(normalized);
    while let Some(arg) = parser
        .next()
        .map_err(|e| CliError::Message(e.to_string()))?
    {
        match arg {
            Short('p') | Long("ports") => {
                let value = value_string(&mut parser)?;
                options.ports =
                    Options::parse_ports(&value).map_err(|e| CliError::Message(e.to_string()))?;
            }
            Short('i') | Long("interface") => {
                options.interface = Some(value_string(&mut parser)?);
            }
            Short('c') | Long("connect") => {
                options.connect = Some(value_string(&mut parser)?);
            }
            Short('j') | Long("jump") => {
                options.jump.push(value_string(&mut parser)?);
            }
            Short('a') | Long("payloads") => options.payloads = true,
            Short('l') | Long("interfaces") => options.interfaces = true,
            Short('h') | Long("help") => return Err(CliError::Help),
            Short('L') | Long("no-log") => options.no_log = true,
            Short('T') | Long("no-timestamps") => options.no_timestamps = true,
            Long("no-colored-timestamps") => options.no_colored_timestamps = true,
            Short('M') | Long("menu") => options.menu = true,
            Short('m') | Long("maintain") => {
                let value = parse_i64(&mut parser, "--maintain")?;
                notices.extend(options.set_maintain(value));
            }
            Short('S') | Long("single-session") => {
                notices.extend(options.set_single_session(true));
            }
            Long("max-sessions") => {
                let value = parse_i64(&mut parser, "--max-sessions")?;
                notices.extend(options.set_max_sessions(value));
            }
            Short('C') | Long("no-attach") => options.no_attach = true,
            Short('U') | Long("no-upgrade") => options.no_upgrade = true,
            Long("keep-bracketed-paste") => options.keep_bracketed_paste = true,
            Short('H') | Long("keep-history") => options.keep_history = true,
            Short('O') | Long("oscp-safe") => options.oscp_safe = true,
            Short('K') | Long("key") => options.key = Some(value_string(&mut parser)?),
            Long("tls") => options.tls = true,
            Long("no-disk") => options.no_disk = true,
            Short('s') | Long("serve") => options.serve = true,
            Long("url-prefix") => options.url_prefix = Some(value_string(&mut parser)?),
            Short('u') | Long("upload") => options.upload = true,
            Long("upload-dir") => options.upload_dir = Some(value_string(&mut parser)?),
            Long("mcp") => options.mcp = true,
            Long("mcp-host") => options.mcp_host = value_string(&mut parser)?,
            Long("mcp-port") => options.mcp_port = parse_u16(&mut parser, "--mcp-port")?,
            Long("mcp-token") => options.mcp_token = value_string(&mut parser)?,
            Short('N') | Long("no-bins") => {
                let value = value_string(&mut parser)?;
                options.no_bins = Options::parse_bins(&value);
            }
            Short('v') | Long("version") => options.version = true,
            Short('d') | Long("debug") => options.debug = true,
            Long("dev-mode") => options.dev_mode = true,
            Long("check-urls") => options.check_urls = true,
            Value(value) => options.args.push(value.to_string_lossy().into_owned()),
            other => {
                return Err(CliError::Message(format!(
                    "unrecognized argument: {}",
                    other.unexpected()
                )));
            }
        }
    }
    Ok(notices)
}

/// Full help text mirroring the Python option groups.
pub fn help_text() -> String {
    let mut text = String::new();
    text.push_str("usage: penelope [-h] [-p PORTS] [-i INTERFACE] [-c CONNECT] [-j JUMP]\n");
    text.push_str("                [-a] [-l] [-L] [-T] [-CT] [-M] [-m MAINTAIN] [-S]\n");
    text.push_str("                [-ms MAX_SESSIONS] [-C] [-U] [-H] [-O] [--no-disk]\n");
    text.push_str("                [--mcp] [--mcp-host HOST] [--mcp-port PORT]\n");
    text.push_str("                [--mcp-token TOKEN] [-s] [-prefix PREFIX] [-u]\n");
    text.push_str("                [-ud DIR] [-N NO_BINS] [-v] [-d] [-dd] [-cu]\n");
    text.push_str("                [args ...]\n\n");
    text.push_str("Penelope Shell Handler\n\n");
    text.push_str("positional arguments:\n");
    text.push_str(
        "  args                          Arguments for -s/--serve and SSH reverse shell modes\n\n",
    );
    text.push_str("options:\n");
    text.push_str(
        "  -p, --ports                   Ports (comma separated) to listen/connect/serve\n",
    );
    text.push_str("                                (Default: 4444/5555/8000)\n");
    text.push_str("\nReverse or Bind shell?:\n");
    text.push_str(
        "  -i, --interface               Local interface/IP to listen. (Default: 0.0.0.0)\n",
    );
    text.push_str("  -c, --connect                 Bind shell Host\n");
    text.push_str("  -j, --jump                    Reverse shell jump endpoints\n");
    text.push_str("\nHints:\n");
    text.push_str(
        "  -a, --payloads                Show sample reverse shell payloads for active Listeners\n",
    );
    text.push_str("  -l, --interfaces              List available network interfaces\n");
    text.push_str("  -h, --help                    show this help message and exit\n");
    text.push_str("\nSession Logging:\n");
    text.push_str("  -L, --no-log                  Disable session log files\n");
    text.push_str("  -T, --no-timestamps           Disable timestamps in logs\n");
    text.push_str("  -CT, --no-colored-timestamps  Disable colored timestamps in logs\n");
    text.push_str("\nMisc:\n");
    text.push_str("  -M, --menu                    Start in the Main Menu\n");
    text.push_str("  -m, --maintain                Keep N sessions per target\n");
    text.push_str("  -S, --single-session          Accommodate only the first created session\n");
    text.push_str("  -ms, --max-sessions           Max active sessions per host (default 5, 0 = reject all new)\n");
    text.push_str("  -C, --no-attach               Do not auto-attach on new sessions\n");
    text.push_str("  -U, --no-upgrade              Disable shell auto-upgrade\n");
    text.push_str(
        "  --keep-bracketed-paste        Do not strip bracketed paste markers in Raw sessions\n",
    );
    text.push_str("  -H, --keep-history            Keep target shell history (do not set HISTFILE=/dev/null)\n");
    text.push_str("  -O, --oscp-safe               Enable OSCP-safe mode\n");
    text.push_str(
        "  -K, --key <passphrase>        Encrypt agent TLV frames (plain shells still accepted)\n",
    );
    text.push_str(
        "  --no-disk                     Keep all state in RAM (tmpfs); nothing persists to disk\n",
    );
    text.push_str("\nMCP:\n");
    text.push_str("  --mcp                         Enable the MCP server over local HTTP\n");
    text.push_str("  --mcp-host                    Host/IP to bind (default: 127.0.0.1)\n");
    text.push_str("  --mcp-port                    Port to bind (default: saved port, else a random free port)\n");
    text.push_str("  --mcp-token                   Bearer token (default: saved token, else auto-generated)\n");
    text.push_str("\nFile server:\n");
    text.push_str("  -s, --serve                   Run HTTP file server mode\n");
    text.push_str("  -prefix, --url-prefix         URL path prefix\n");
    text.push_str("  -u, --upload                  Enable file upload (PUT/POST) to the server\n");
    text.push_str("  -ud, --upload-dir             Directory to store uploads (default: CWD)\n");
    text.push_str("\nDebug:\n");
    text.push_str(
        "  -N, --no-bins                 Simulate missing binaries on target (comma-separated)\n",
    );
    text.push_str("  -v, --version                 Print version and exit\n");
    text.push_str("  -d, --debug                   Enable debug output\n");
    text.push_str("  -dd, --dev-mode               Enable developer mode\n");
    text.push_str("  -cu, --check-urls             Check hardcoded URLs health and exit\n");
    text.push_str(
        "\n  Note: -CT, -ms, -prefix, -ud, -cu and -dd are multi-character single-dash options.\n",
    );
    text
}

/// Parse the `listeners add` style port/interface arguments (used by tests).
pub fn default_target_os() -> TargetOs {
    TargetOs::Both
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<(Options, Vec<String>), CliError> {
        let mut options = Options::new(false).map_err(|e| CliError::Message(e.to_string()))?;
        let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let notices = parse_into(&mut options, &owned)?;
        Ok((options, notices))
    }

    #[test]
    fn parses_basic_listener_options() {
        let (opts, _) = parse(&["-p", "4444,5555", "-i", "eth0", "-a", "-M"]).expect("parse");
        assert_eq!(opts.ports, vec![Some(4444), Some(5555)]);
        assert_eq!(opts.interface.as_deref(), Some("eth0"));
        assert!(opts.payloads);
        assert!(opts.menu);
    }

    #[test]
    fn parses_multi_character_single_dash_options() {
        let (opts, _) = parse(&[
            "-CT",
            "-ms",
            "3",
            "-prefix",
            "xk9",
            "-ud",
            "/tmp/loot",
            "-cu",
            "-dd",
        ])
        .expect("parse");
        assert!(opts.no_colored_timestamps);
        assert_eq!(opts.max_sessions, 3);
        assert_eq!(opts.url_prefix.as_deref(), Some("xk9"));
        assert_eq!(opts.upload_dir.as_deref(), Some("/tmp/loot"));
        assert!(opts.check_urls);
        assert!(opts.dev_mode);
    }

    #[test]
    fn parses_logging_and_upgrade_flags() {
        let (opts, _) = parse(&[
            "-L",
            "-T",
            "-U",
            "-H",
            "-C",
            "-O",
            "--no-disk",
            "-N",
            "python,python3",
        ])
        .expect("parse");
        assert!(opts.no_log);
        assert!(opts.no_timestamps);
        assert!(opts.no_upgrade);
        assert!(opts.keep_history);
        assert!(opts.no_attach);
        assert!(opts.oscp_safe);
        assert!(opts.no_disk);
        assert_eq!(
            opts.no_bins,
            vec!["python".to_string(), "python3".to_string()]
        );
    }

    #[test]
    fn parses_mcp_options() {
        let (opts, _) = parse(&[
            "--mcp",
            "--mcp-host",
            "127.0.0.1",
            "--mcp-port",
            "9000",
            "--mcp-token",
            "tok",
        ])
        .expect("parse");
        assert!(opts.mcp);
        assert_eq!(opts.mcp_host, "127.0.0.1");
        assert_eq!(opts.mcp_port, 9000);
        assert_eq!(opts.mcp_token, "tok");
    }

    #[test]
    fn parses_file_server_and_positional() {
        let (opts, _) = parse(&["-s", "a.sh", "b.elf", "-u", "-p", "8080"]).expect("parse");
        assert!(opts.serve);
        assert!(opts.upload);
        assert_eq!(opts.args, vec!["a.sh".to_string(), "b.elf".to_string()]);
        assert_eq!(opts.ports, vec![Some(8080)]);
    }

    #[test]
    fn ssh_passthrough_keeps_switches() {
        let (opts, _) = parse(&[
            "-p", "5555", "--", "ssh", "-l", "user", "-p", "2222", "target",
        ])
        .expect("parse");
        assert_eq!(
            opts.args,
            vec![
                "ssh".to_string(),
                "-l".to_string(),
                "user".to_string(),
                "-p".to_string(),
                "2222".to_string(),
                "target".to_string()
            ]
        );
    }

    #[test]
    fn maintain_clamps_and_warns() {
        let (opts, notices) = parse(&["-m", "99"]).expect("parse");
        assert_eq!(opts.maintain, 5);
        assert!(!notices.is_empty());
    }

    #[test]
    fn invalid_ports_and_numbers_fail() {
        assert!(parse(&["-p", "abc"]).is_err());
        assert!(parse(&["-m", "abc"]).is_err());
        assert!(parse(&["--unknown-flag"]).is_err());
    }

    #[test]
    fn help_is_requested() {
        assert!(matches!(parse(&["-h"]), Err(CliError::Help)));
        assert!(matches!(parse(&["--help"]), Err(CliError::Help)));
    }

    #[test]
    fn detects_no_disk_pre_scan() {
        assert!(wants_no_disk(&["--no-disk".to_string()]));
        assert!(!wants_no_disk(&["-p".to_string(), "4444".to_string()]));
    }
}
