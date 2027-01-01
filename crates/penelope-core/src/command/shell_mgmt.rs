//! Shell management commands: listeners, payloads, connect, Interfaces.

use std::collections::BTreeMap;

use crate::command::split_args;
use crate::core::App;
use crate::payloads::TargetOs;
use crate::util::{color, paint, render_table};

/// `listeners [add ... | stop <id|*>]`.
pub fn cmd_listeners(app: &mut App, args: &str) -> bool {
    let trimmed = args.trim();
    if trimmed.is_empty() {
        if app.listeners.is_empty() {
            app.logger.cmdlog_warning("No active Listeners...");
        } else {
            let header = vec![
                paint("ID", color::ORANGE),
                paint("Type", color::ORANGE),
                paint("Host", color::ORANGE),
                paint("Port", color::ORANGE),
            ];
            let rows: Vec<Vec<String>> = app
                .listeners
                .values()
                .map(|l| {
                    vec![
                        l.id.to_string(),
                        if l.tls {
                            "TLSListener".to_string()
                        } else {
                            "TCPListener".to_string()
                        },
                        l.host.clone(),
                        l.port.to_string(),
                    ]
                })
                .collect();
            println!("\n{}\n", render_table(&header, &rows, " | "));
        }
        return false;
    }
    let tokens = split_args(trimmed);
    match tokens.first().map(|s| s.as_str()) {
        Some("add") => {
            let mut interface = "any".to_string();
            let mut ports = format!("{}", app.options.default_listener_port);
            let mut listener_type = "tcp".to_string();
            let mut jumps: Vec<String> = Vec::new();
            let mut tls = false;
            let mut index = 1;
            while index < tokens.len() {
                match tokens[index].as_str() {
                    "--tls" => {
                        tls = true;
                        index += 1;
                        continue;
                    }
                    "-i" | "--interface" => {
                        if let Some(value) = tokens.get(index + 1) {
                            interface = value.clone();
                            index += 2;
                            continue;
                        }
                    }
                    "-p" | "--ports" => {
                        if let Some(value) = tokens.get(index + 1) {
                            ports = value.clone();
                            index += 2;
                            continue;
                        }
                    }
                    "-t" | "--type" => {
                        if let Some(value) = tokens.get(index + 1) {
                            listener_type = value.clone();
                            index += 2;
                            continue;
                        }
                    }
                    "-j" | "--jump" => {
                        if let Some(value) = tokens.get(index + 1) {
                            jumps.push(value.clone());
                            index += 2;
                            continue;
                        }
                    }
                    _ => {}
                }
                index += 1;
            }
            if listener_type != "tcp" {
                app.logger
                    .error(&format!("Unsupported listener type: {listener_type}"));
                return false;
            }
            let parsed_ports = match crate::config::Options::parse_ports(&ports) {
                Ok(p) => p,
                Err(e) => {
                    app.logger.error(&format!("{e}"));
                    return false;
                }
            };
            for port in parsed_ports {
                match app.add_listener_tls(&interface, port, jumps.clone(), tls) {
                    Ok(_) => {}
                    Err(e) => app.logger.error(&format!("{e}")),
                }
            }
        }
        Some("stop") => {
            let target = tokens.get(1).map(|s| s.as_str()).unwrap_or("");
            if target == "*" {
                let ids: Vec<u32> = app.listeners.keys().copied().collect();
                if ids.is_empty() {
                    app.logger.cmdlog_warning("No listeners to stop...");
                } else {
                    for id in ids {
                        app.stop_listener(id);
                    }
                }
            } else {
                match target.parse::<u32>() {
                    Ok(id) if app.listeners.contains_key(&id) => app.stop_listener(id),
                    _ => app.logger.error("Invalid Listener ID"),
                }
            }
        }
        _ => {
            app.logger.cmdlog_warning("Invalid listeners subcommand");
        }
    }
    false
}

/// Prompt for a listener selection (or default to all when non-interactive).
fn ask_listener(app: &mut App) -> Vec<u32> {
    if app.listeners.is_empty() {
        return Vec::new();
    }
    let header = vec![
        paint("ID", color::ORANGE),
        paint("Type", color::ORANGE),
        paint("Host", color::ORANGE),
        paint("Port", color::ORANGE),
    ];
    let rows: Vec<Vec<String>> = app
        .listeners
        .values()
        .map(|l| {
            vec![
                l.id.to_string(),
                "TCPListener".to_string(),
                l.host.clone(),
                l.port.to_string(),
            ]
        })
        .collect();
    println!("\n{}\n", render_table(&header, &rows, " | "));
    let answer = match app.ask("Listener ID (* for all): ") {
        Some(a) => a,
        None => {
            if app.interactive {
                return Vec::new();
            }
            "*".to_string()
        }
    };
    let answer = answer.trim();
    if answer == "*" || answer.is_empty() {
        let mut ids: Vec<u32> = app.listeners.keys().copied().collect();
        ids.sort();
        return ids;
    }
    match answer.parse::<u32>() {
        Ok(id) if app.listeners.contains_key(&id) => vec![id],
        _ => {
            app.logger.cmdlog_warning("Invalid Listener ID");
            Vec::new()
        }
    }
}

/// Prompt for the target OS selection.
fn ask_target_os(app: &mut App) -> Option<TargetOs> {
    match app.ask("Target OS [linux/windows/both] (both): ") {
        Some(answer) => {
            let trimmed = answer.trim();
            if trimmed.is_empty() {
                Some(TargetOs::Both)
            } else {
                match TargetOs::parse(trimmed) {
                    Some(os) => Some(os),
                    None => {
                        app.logger
                            .cmdlog_warning("Invalid target OS (use linux, windows or both)");
                        None
                    }
                }
            }
        }
        None => {
            if app.interactive {
                None
            } else {
                Some(TargetOs::Both)
            }
        }
    }
}

/// `payloads [interface_name]`.
pub fn cmd_payloads(app: &mut App, args: &str) -> bool {
    if app.listeners.is_empty() {
        app.logger.cmdlog_warning("No Listeners to show payloads");
        return false;
    }
    let lines_tokens = split_args(args.trim());
    // 13: the three parameter kinds were mixed positionally (a Listener ID
    // in slot 1 made `payloads 1 linux` treat "linux" as the interface
    // filter). Classify each token: numeric = Listener ID, a known OS name
    // = target OS, anything else = interface filter.
    let os_names = ["windows", "linux", "unix", "both"];
    let mut listener_ids: Vec<u32> = Vec::new();
    let mut filter: Option<String> = None;
    let mut os_arg: Option<TargetOs> = None;
    let mut explicit_ids = false;
    for token in &lines_tokens {
        if let Ok(id) = token.parse::<u32>() {
            if !app.listeners.contains_key(&id) {
                app.logger.cmdlog_warning("Invalid Listener ID");
                return false;
            }
            listener_ids.push(id);
            explicit_ids = true;
        } else if os_names.contains(&token.to_lowercase().as_str()) {
            os_arg = Some(TargetOs::parse(token).unwrap_or(TargetOs::Both));
        } else if filter.is_none() {
            filter = Some(token.clone());
        }
    }
    let listener_ids = if explicit_ids {
        listener_ids
    } else {
        let ids = ask_listener(app);
        if ids.is_empty() {
            return false;
        }
        ids
    };
    let target_os = match os_arg {
        Some(os) => os,
        None => match ask_target_os(app) {
            Some(os) => os,
            None => return false,
        },
    };
    let interfaces = app.interfaces();
    let mut outputs: BTreeMap<u32, String> = BTreeMap::new();
    for id in listener_ids {
        if let Some(listener) = app.listeners.get(&id) {
            outputs.insert(
                id,
                listener.payloads(filter.as_deref(), target_os, &interfaces),
            );
        }
    }
    println!();
    for text in outputs.values() {
        println!("{}", text);
    }
    false
}

/// `connect <Host> <Port>`.
pub fn cmd_connect(app: &mut App, args: &str) -> bool {
    let trimmed = args.trim();
    if trimmed.is_empty() {
        app.logger.cmdlog_warning("No target specified");
        return false;
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() != 2 {
        app.logger.error("Invalid Host-Port combination");
        return false;
    }
    let port: u16 = match parts[1].parse() {
        Ok(p) => p,
        Err(_) => {
            app.logger.error("Invalid Host-Port combination");
            return false;
        }
    };
    match app.connect_bind_shell(parts[0], Some(port)) {
        Ok(_) => {}
        Err(e) => app.logger.error(&format!("{e}")),
    }
    false
}

/// `Interfaces`.
pub fn cmd_interfaces(app: &mut App, _args: &str) -> bool {
    let interfaces = app.interfaces();
    println!("{}", interfaces.render());
    false
}
