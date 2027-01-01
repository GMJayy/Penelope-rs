//! Session management commands: sessions, use, interact, kill, dir.

use std::collections::BTreeMap;

use crate::command::require_selected;
use crate::core::App;
use crate::util::{color, paint, render_table, size_str};

/// `sessions [SessionID]`.
pub fn cmd_sessions(app: &mut App, args: &str) -> bool {
    let id = args.trim();
    if !id.is_empty() {
        return attach_by_arg(app, id);
    }
    if app.sessions.is_empty() {
        println!();
        app.logger.cmdlog_warning("No sessions yet");
        println!();
        return false;
    }
    let mut hosts: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    for session in app.sessions.values() {
        hosts
            .entry(session.name.clone())
            .or_default()
            .push(session.id);
    }
    for (host, ids) in hosts {
        println!("\n->  {}", paint(&host, color::WHITE));
        let header = vec![
            paint("ID", color::CYAN),
            paint("Shell", color::CYAN),
            paint("User", color::CYAN),
            paint("Source", color::CYAN),
            paint("Recv", color::CYAN),
            paint("Sent", color::CYAN),
            paint("Signal", color::CYAN),
        ];
        let mut rows = Vec::new();
        for id in ids {
            let Some(session) = app.sessions.get(&id) else {
                continue;
            };
            let id_text = if app.menu.selected == Some(id) {
                paint(&format!("[{id}]"), color::RED)
            } else {
                paint(&format!(" {id}"), color::YELLOW)
            };
            let source = match session.listener_id {
                Some(_) => "Listener".to_string(),
                None => format!("Connect({}:{})", session.peer_ip, session.peer_port),
            };
            rows.push(vec![
                id_text,
                if session.session_type == crate::session::SessionType::Pty {
                    paint(session.type_label(), color::CYAN)
                } else {
                    session.type_label().to_string()
                },
                if session.user.is_empty() {
                    "N/A".to_string()
                } else {
                    session.user.clone()
                },
                source,
                size_str(session.bytes_received),
                size_str(session.bytes_sent),
                {
                    let mut sig = crate::util::signal_bars(session.signal);
                    if let Some(rtt) = session.rtt_ms {
                        let jit = session
                            .jitter_ms
                            .filter(|j| *j > 0.0)
                            .map(|j| format!("±{j:.0}"))
                            .unwrap_or_default();
                        sig.push(' ');
                        sig.push_str(&paint(&format!("{rtt:.0}{jit}ms"), color::DARKGREY));
                    }
                    sig
                },
            ]);
        }
        println!("\n{}\n", render_table(&header, &rows, " | "));
    }
    false
}

/// `use [SessionID|none]`.
pub fn cmd_use(app: &mut App, args: &str) -> bool {
    let token = args.trim();
    if token.is_empty() {
        app.logger.cmdlog_warning("Invalid session ID");
        return false;
    }
    if token == "none" {
        app.menu.set_selected(None);
        return false;
    }
    match token.parse::<u32>() {
        Ok(id) if app.sessions.contains_key(&id) => app.menu.set_selected(Some(id)),
        _ => app.logger.cmdlog_warning("Invalid session ID"),
    }
    false
}

/// `interact [SessionID]`.
pub fn cmd_interact(app: &mut App, args: &str) -> bool {
    let token = args.trim();
    let id = if token.is_empty() {
        match require_selected(app) {
            Some(id) => id,
            None => return false,
        }
    } else {
        match token.parse::<u32>() {
            Ok(id) if app.sessions.contains_key(&id) => id,
            _ => {
                app.logger.cmdlog_warning("Invalid session ID");
                return false;
            }
        }
    };
    app.attach_session(id);
    false
}

fn attach_by_arg(app: &mut App, token: &str) -> bool {
    let id = match token.parse::<u32>() {
        Ok(id) if app.sessions.contains_key(&id) => id,
        _ => {
            app.logger.cmdlog_warning("Invalid session ID");
            return false;
        }
    };
    app.attach_session(id);
    false
}

/// `kill [SessionID|*]`.
pub fn cmd_kill(app: &mut App, args: &str) -> bool {
    let token = args.trim();
    if token == "*" {
        if app.sessions.is_empty() {
            app.logger.cmdlog_warning("No sessions to kill");
            return false;
        }
        let answer = app
            .ask(&format!(
                "Kill all sessions ({} active) (y/N): ",
                app.sessions.len()
            ))
            .unwrap_or_default();
        if answer.trim().eq_ignore_ascii_case("y") {
            if app.options.maintain > 1 {
                app.options.set_maintain(1);
            }
            let ids: Vec<u32> = app.sessions.keys().copied().collect();
            for id in ids {
                app.kill_session_by_id(id);
            }
        } else {
            return false;
        }
    } else {
        let id = if token.is_empty() {
            match require_selected(app) {
                Some(id) => id,
                None => return false,
            }
        } else {
            match token.parse::<u32>() {
                Ok(id) if app.sessions.contains_key(&id) => id,
                _ => {
                    app.logger.cmdlog_warning("Invalid session ID");
                    return false;
                }
            }
        };
        app.kill_session_by_id(id);
    }
    if app.options.single_session && app.sessions.is_empty() {
        app.request_stop();
        app.logger
            .info("Penelope exited due to Single Session mode");
        return true;
    }
    false
}

/// `dir [SessionID]`.
pub fn cmd_dir(app: &mut App, args: &str) -> bool {
    // Explicit [SessionID] argument wins over the selected session.
    let id = match args.trim().parse::<u32>() {
        Ok(id) if app.sessions.contains_key(&id) => Some(id),
        Ok(_) => {
            app.logger.cmdlog_warning("Invalid SessionID");
            return false;
        }
        Err(_) => app.menu.selected,
    };
    let folder = id
        .and_then(|id| app.sessions.get(&id))
        .map(|s| s.directory.clone())
        .unwrap_or_else(|| app.options.basedir.clone());
    println!("{}", folder.display());
    if let Err(e) = crate::transfer::open::open_item(&folder, false) {
        app.logger.error(&format!("{e}"));
    }
    false
}
