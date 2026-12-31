//! Session operation commands: run, upload, download, open, maintain, spawn,
//! upgrade, exec, script, portfwd.

use std::path::PathBuf;

use std::path::Path;
use std::time::Instant;

use crate::command::{parse_transfer_args, require_selected, split_args};
use crate::core::App;
use crate::session::Task;
use crate::util::{color, paint, render_table};

/// `run <module> [args]`.
pub fn cmd_run(app: &mut App, args: &str) -> bool {
    let trimmed = args.trim();
    if trimmed.is_empty() {
        show_modules(app);
        return false;
    }
    let (name, rest) = match trimmed.split_once(' ') {
        Some((n, r)) => (n, r),
        None => (trimmed, ""),
    };
    let Some(session_id) = require_selected(app) else {
        return false;
    };
    let modules = std::mem::take(&mut app.modules);
    let result = match modules.get(name) {
        Some(module) => {
            if module.enabled() {
                module.run(app, session_id, rest)
            } else {
                app.logger
                    .cmdlog_warning(&format!("Module '{}' is disabled", name));
                Ok(())
            }
        }
        None => {
            app.logger
                .cmdlog_warning(&format!("Module '{}' does not exist", name));
            Ok(())
        }
    };
    app.modules = modules;
    if let Err(e) = result {
        app.logger.error(&format!("module error: {e}"));
    }
    // Kick the session so queued module tasks start promptly.
    app.with_session(session_id, |app, session| {
        let _ = session.tick(app);
    });
    false
}

/// Show modules grouped by category.
pub fn show_modules(app: &App) {
    println!();
    for (category, modules) in app.modules.grouped() {
        println!("  {}", paint(&category, color::BLUE));
        let rows: Vec<Vec<String>> = modules
            .into_iter()
            .map(|(name, description)| vec![paint(&name, color::RED), description])
            .collect();
        println!("  {}\n", render_table(&[], &rows, " | "));
    }
}

/// `upload <path|glob|URL>... [-o folder]`.
pub fn cmd_upload(app: &mut App, args: &str) -> bool {
    let Some(session_id) = require_selected(app) else {
        return false;
    };
    let (items, remote) = parse_transfer_args(args);
    if items.is_empty() {
        app.logger
            .cmdlog_warning("No files or directories specified");
        return false;
    }
    app.session_push_upload(session_id, items, remote);
    false
}

/// `download <remote path|glob>... [-o folder]`.
pub fn cmd_download(app: &mut App, args: &str) -> bool {
    let Some(session_id) = require_selected(app) else {
        return false;
    };
    let (items, dest) = parse_transfer_args(args);
    if items.is_empty() {
        app.logger
            .cmdlog_warning("No files or directories specified");
        return false;
    }
    app.with_session(session_id, |_, session| {
        session.push_download(items, dest, false);
    });
    false
}

/// `open <remote path|glob>...`.
pub fn cmd_open(app: &mut App, args: &str) -> bool {
    let Some(session_id) = require_selected(app) else {
        return false;
    };
    let (items, _) = parse_transfer_args(args);
    if items.is_empty() {
        app.logger
            .cmdlog_warning("No files or directories specified");
        return false;
    }
    app.with_session(session_id, |_, session| {
        session.push_download(items, None, true);
    });
    false
}

/// `maintain [NUM]`.
pub fn cmd_maintain(app: &mut App, args: &str) -> bool {
    let trimmed = args.trim();
    if trimmed.is_empty() {
        let status = if app.options.maintain >= 2 {
            paint("Enabled", color::GREEN)
        } else {
            paint("Disabled", color::RED)
        };
        app.logger.info(&format!(
            "Maintain value set to {} {}",
            paint(&app.options.maintain.to_string(), color::YELLOW),
            status
        ));
        return false;
    }
    match trimmed.parse::<i64>() {
        Ok(num) => {
            let messages = app.options.set_maintain(num);
            for message in messages {
                app.logger.error(&message);
            }
            // Refresh targets that are below the new maintain value.
            let mut spawn_ids = Vec::new();
            {
                let mut seen_hosts: Vec<String> = Vec::new();
                for session in app.sessions.values() {
                    if !session.ready() {
                        continue;
                    }
                    if seen_hosts.contains(&session.name) {
                        continue;
                    }
                    seen_hosts.push(session.name.clone());
                    let count = app
                        .sessions
                        .values()
                        .filter(|s| s.name == session.name && s.ready())
                        .count() as i64;
                    if count < app.options.maintain {
                        spawn_ids.push(session.id);
                    }
                }
            }
            for id in spawn_ids {
                app.with_session(id, |_, session| session.push_spawn(None, None));
            }
        }
        Err(_) => app.logger.error("Invalid number"),
    }
    false
}

/// `spawn [Port] [Host]`.
pub fn cmd_spawn(app: &mut App, args: &str) -> bool {
    let Some(session_id) = require_selected(app) else {
        return false;
    };
    let tokens: Vec<&str> = args.split_whitespace().collect();
    let mut port = None;
    let mut host = None;
    match tokens.len() {
        0 => {}
        1 => match tokens[0].parse::<u16>() {
            Ok(p) => port = Some(p),
            Err(_) => {
                app.logger.error("Port number should be numeric");
                return false;
            }
        },
        2 => {
            match tokens[0].parse::<u16>() {
                Ok(p) => port = Some(p),
                Err(_) => {
                    app.logger.error("Port number should be numeric");
                    return false;
                }
            }
            host = Some(tokens[1].to_string());
        }
        _ => {
            app.logger.error("Invalid PORT - HOST combination");
            return false;
        }
    }
    app.with_session(session_id, |_, session| session.push_spawn(port, host));
    false
}

/// `upgrade`.
pub fn cmd_upgrade(app: &mut App, _args: &str) -> bool {
    let Some(session_id) = require_selected(app) else {
        return false;
    };
    app.with_session(session_id, |app, session| session.force_upgrade(app));
    false
}

/// `exec <remote command>`.
pub fn cmd_exec(app: &mut App, args: &str) -> bool {
    if args.trim().is_empty() {
        app.logger.cmdlog_warning("No command to execute");
        return false;
    }
    let Some(session_id) = require_selected(app) else {
        return false;
    };
    app.session_push_exec_print(session_id, args.trim());
    false
}

/// `script <local_script|URL>`.
pub fn cmd_script(app: &mut App, args: &str) -> bool {
    let item = args.trim();
    if item.is_empty() {
        app.logger.cmdlog_warning("No script to execute");
        return false;
    }
    let Some(session_id) = require_selected(app) else {
        return false;
    };
    let lower = item.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("ftp://")
    {
        app.session_push_script_url(session_id, item.to_string());
        return false;
    }
    let expanded = crate::transfer::open::expand_local_path(item);
    match std::fs::read(Path::new(&expanded)) {
        Ok(content) => {
            app.with_session(session_id, |_, session| session.push_script(content));
        }
        Err(e) => app
            .logger
            .error(&format!("Cannot read script '{item}': {e}")),
    }
    false
}

/// `portfwd ...`.
pub fn cmd_portfwd(app: &mut App, args: &str) -> bool {
    let trimmed = args.trim();
    if trimmed.is_empty() {
        if app.forwardings.is_empty() {
            app.logger.cmdlog_warning("No active Port Forwards...");
        } else {
            let header = vec![
                paint("ID", color::ORANGE),
                paint("Session", color::ORANGE),
                paint("Type", color::ORANGE),
                paint("Local", color::ORANGE),
                paint("Remote", color::ORANGE),
            ];
            let rows: Vec<Vec<String>> = app
                .forwardings
                .values()
                .map(|fwd| {
                    vec![
                        fwd.id.to_string(),
                        fwd.session_id.to_string(),
                        "Local".to_string(),
                        format!("{}:{}", fwd.lhost, fwd.lport),
                        format!("{}:{}", fwd.rhost, fwd.rport),
                    ]
                })
                .collect();
            println!("\n{}\n", render_table(&header, &rows, " | "));
        }
        return false;
    }
    let tokens = split_args(trimmed);
    if tokens.first().map(|s| s.as_str()) == Some("stop") {
        if tokens.len() < 2 {
            app.logger
                .cmdlog_warning("Specify a Port Forward ID (or *) to stop");
            return false;
        }
        if tokens[1] == "*" {
            if app.forwardings.is_empty() {
                app.logger.cmdlog_warning("No Port Forwards to stop...");
            } else {
                let ids: Vec<u32> = app.forwardings.keys().copied().collect();
                for id in ids {
                    app.stop_portfwd(id);
                }
                app.logger.info("Stopped all Port Forwards");
            }
        } else {
            match tokens[1].parse::<u32>() {
                Ok(id) if app.forwardings.contains_key(&id) => {
                    app.stop_portfwd(id);
                }
                _ => app.logger.cmdlog_warning("Invalid Port Forward ID"),
            }
        }
        return false;
    }
    let Some(session_id) = require_selected(app) else {
        return false;
    };
    let (left, arrow, right) = if let Some((l, r)) = trimmed.split_once("->") {
        (l.trim().to_string(), "->", r.trim().to_string())
    } else if let Some((l, r)) = trimmed.split_once("<-") {
        (l.trim().to_string(), "<-", r.trim().to_string())
    } else {
        app.logger.cmdlog_warning("Invalid syntax");
        return false;
    };
    if arrow == "<-" {
        app.logger
            .cmdlog_warning("Reverse (<-) port forwarding is not implemented yet");
        return false;
    }
    let (mut lhost, mut lport) = ("127.0.0.1".to_string(), String::new());
    let mut rhost = "127.0.0.1".to_string();
    let mut rport = String::new();
    if let Some((host, port)) = right.rsplit_once(':') {
        rhost = host.to_string();
        rport = port.to_string();
        lport = port.to_string();
    }
    if rport.is_empty() {
        app.logger
            .cmdlog_warning("At least remote port is required");
        return false;
    }
    if !left.is_empty() {
        if let Some((host, port)) = left.rsplit_once(':') {
            lhost = if host.is_empty() {
                "127.0.0.1".to_string()
            } else {
                host.to_string()
            };
            lport = port.to_string();
        } else {
            lport = left.clone();
        }
    }
    for (label, port) in [("remote", &rport), ("local", &lport)] {
        if port.is_empty()
            || !port.chars().all(|c| c.is_ascii_digit())
            || port
                .parse::<u32>()
                .map(|p| p == 0 || p > 65535)
                .unwrap_or(true)
        {
            app.logger.cmdlog_warning(&format!(
                "Invalid {} port: '{}'. Valid numbers: 1-65535",
                label, port
            ));
            return false;
        }
    }
    let lport_num: u16 = lport.parse().unwrap_or(0);
    let rport_num: u16 = rport.parse().unwrap_or(0);
    app.with_session(session_id, |_, session| {
        session.push_task(Task::PortFwd {
            lhost: lhost.clone(),
            lport: lport_num,
            rhost: rhost.clone(),
            rport: rport_num,
        });
    });
    let _ = Instant::now();
    false
}

/// `deploy-agent [path]`: stage the native agent binary onto the selected
/// session's host via the HTTP file server and run it as a background
/// process connecting back to this listener.
pub fn cmd_deploy_agent(app: &mut App, args: &str) -> bool {
    let Some(session_id) = require_selected(app) else {
        return false;
    };
    // Locate the agent binary.
    let candidates: Vec<PathBuf> = if args.trim().is_empty() {
        let basedir_agent = app.options.basedir.join("agent").join("penelope-agent");
        vec![
            basedir_agent,
            PathBuf::from("target/release/penelope-agent"),
            PathBuf::from("target/debug/penelope-agent"),
            PathBuf::from("penelope-agent"),
        ]
    } else {
        vec![PathBuf::from(args.trim())]
    };
    let bin_path = match candidates.iter().find(|p| p.is_file()) {
        Some(p) => p.clone(),
        None => {
            app.logger.error(
                "agent binary not found; build it with: cargo build --release -p penelope-agent",
            );
            return false;
        }
    };
    let mut meta_os = None;
    let mut meta_host = String::new();
    let mut meta_port = 0u16;
    {
        let os_slot = &mut meta_os;
        let host_slot = &mut meta_host;
        let port_slot = &mut meta_port;
        app.with_session(session_id, |_, session| {
            *os_slot = session.os;
            *host_slot = session.local_host.clone();
            *port_slot = session.local_port;
        });
    }
    let session_os = meta_os;
    let host = meta_host;
    let port = meta_port;
    if session_os == Some(crate::session::Os::Windows) {
        app.logger
            .error("native agent deployment is Unix-only for now");
        return false;
    }
    let salt = crate::util::rand_alpha(8).unwrap_or_default();
    let salt_hex: String = {
        // rand_alpha is alphanumeric; derive 16 hex chars from two tokens.
        let t2 = crate::util::rand_alpha(8).unwrap_or_default();
        let hex_from = |s: &str| {
            s.bytes()
                .map(|b| format!("{:02x}", b % 16))
                .collect::<String>()
        };
        format!("{}{}", hex_from(&salt), hex_from(&t2))
    };
    let key_arg = match app.options.key.as_ref() {
        Some(k) => format!(" {}", crate::util::shell_quote(k)),
        None => String::new(),
    };
    let salt_arg = if app.options.key.is_some() {
        format!(" {}", salt_hex)
    } else {
        String::new()
    };
    let temp = format!(
        "/tmp/.pa_{}",
        crate::util::rand_alpha(6).unwrap_or_default()
    );
    let tls_arg = if app.options.tls { " --tls" } else { "" };
    let cmd = format!(
        "(curl -s -o {temp} $URL || wget -q -O {temp} $URL) && chmod +x {temp} && (setsid {temp} {host} {port}{tls_arg}{key_arg}{salt_arg} >/dev/null 2>&1 &) && rm -f {temp}",
    );
    // Serve the binary; rewrite $URL with the real location.
    let mut served: Option<(String, u32)> = None;
    {
        let slot = &mut served;
        app.with_session(session_id, |app, session| {
            *slot = session.serve_helper(app, &bin_path);
        });
    }
    let Some((url, server_id)) = served else {
        app.logger.error("file server failed to start");
        return false;
    };
    let cmd = cmd.replace("$URL", &url);
    app.logger.info(&format!(
        "Staging native agent {} to {}:{} ({} key)",
        bin_path.display(),
        host,
        port,
        if app.options.key.is_some() {
            "encrypted"
        } else {
            "plain"
        }
    ));
    app.with_session(session_id, |_, session| {
        session.push_task(crate::session::Task::ExecPrint(cmd));
    });
    // Stop the file server after the fetch window.
    app.stop_file_server_after(server_id, 30);
    false
}
