//! Built-in menu commands and the command registry.

pub mod misc;
pub mod session_mgmt;
pub mod session_ops;
pub mod shell_mgmt;

use crate::core::App;
use crate::menu::complete as comp;
use crate::menu::registry::{CommandRegistry, CommandSpec};

/// Split a command line into shell-like arguments (quotes and backslashes).
pub fn split_args(line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escape = false;
    let mut has_token = false;
    for c in line.chars() {
        if escape {
            current.push(c);
            escape = false;
            has_token = true;
            continue;
        }
        if c == '\\' && quote != Some('\'') {
            escape = true;
            has_token = true;
            continue;
        }
        if let Some(q) = quote {
            if c == q {
                quote = None;
            } else {
                current.push(c);
            }
            has_token = true;
            continue;
        }
        if c == '\'' || c == '"' {
            quote = Some(c);
            has_token = true;
            continue;
        }
        if c.is_whitespace() {
            if has_token {
                args.push(std::mem::take(&mut current));
                has_token = false;
            }
        } else {
            current.push(c);
            has_token = true;
        }
    }
    if has_token {
        args.push(current);
    }
    args
}

/// Parse transfer arguments supporting `-o/--output <folder>`.
pub fn parse_transfer_args(line: &str) -> (Vec<String>, Option<String>) {
    let tokens = split_args(line);
    let mut items = Vec::new();
    let mut output = None;
    let mut index = 0;
    while index < tokens.len() {
        let token = &tokens[index];
        if token == "-o" || token == "--output" {
            if let Some(value) = tokens.get(index + 1) {
                output = Some(value.clone());
                index += 2;
                continue;
            }
        }
        items.push(token.clone());
        index += 1;
    }
    (items, output)
}

/// Return the selected session id or log the Python-compatible warning.
pub fn require_selected(app: &mut App) -> Option<u32> {
    if let Some(id) = app.menu.selected {
        if app.sessions.contains_key(&id) {
            return Some(id);
        }
        app.logger
            .cmdlog_warning(&format!("Session {} is no longer active", id));
        app.menu.set_selected(None);
        return None;
    }
    if app.sessions.is_empty() {
        app.logger
            .cmdlog_warning("No available sessions to perform this action");
    } else {
        app.logger
            .cmdlog_warning("No session ID selected. Select one with \"use [ID]\"");
    }
    None
}

/// Resolve a session argument (explicit id or the selected session).
pub fn resolve_session_arg(app: &mut App, args: &str) -> Option<u32> {
    let token = args.trim();
    if token.is_empty() {
        return require_selected(app);
    }
    match token.parse::<u32>() {
        Ok(id) if app.sessions.contains_key(&id) => Some(id),
        _ => {
            app.logger.cmdlog_warning("Invalid session ID");
            None
        }
    }
}

/// Build the built-in command registry.
pub fn builtin_registry() -> CommandRegistry {
    let mut registry = CommandRegistry::new();
    let base = |name: &'static str,
                short: &'static str,
                group: &'static str,
                summary: &'static str,
                usage: &'static str,
                handler: crate::menu::registry::Handler,
                completer: Option<crate::menu::registry::Completer>| CommandSpec {
        name,
        short,
        group,
        summary,
        usage,
        handler,
        completer,
        aliases: &[],
    };

    registry.register(base(
        "run",
        "",
        "Session Operations",
        "Run a module",
        "run <module> [args]",
        session_ops::cmd_run,
        Some(comp::complete_run),
    ));
    registry.register(base(
        "upload",
        "",
        "Session Operations",
        "Upload local files, folders, or HTTP(S)/FTP URLs to the target",
        "upload <path|glob|URL>... [-o|--output <remote folder>]",
        session_ops::cmd_upload,
        Some(comp::complete_local_path),
    ));
    registry.register(base(
        "download",
        "",
        "Session Operations",
        "Download files and folders from the target",
        "download <remote path|glob>... [-o|--output <local folder>]",
        session_ops::cmd_download,
        Some(comp::complete_local_path),
    ));
    registry.register(base(
        "open",
        "",
        "Session Operations",
        "Download a remote file or folder and open it with your local default application",
        "open <remote path|glob>...",
        session_ops::cmd_open,
        None,
    ));
    registry.register(base(
        "maintain",
        "",
        "Session Operations",
        "Keep N active shells per target, respawning them when they die",
        "maintain [NUM]",
        session_ops::cmd_maintain,
        None,
    ));
    registry.register(base(
        "spawn",
        "",
        "Session Operations",
        "Spawn another shell from the selected target",
        "spawn [Port] [Host]",
        session_ops::cmd_spawn,
        None,
    ));
    registry.register(base(
        "upgrade",
        "",
        "Session Operations",
        "Upgrade the session's shell to PTY (automatic by default, disable with -U)",
        "upgrade",
        session_ops::cmd_upgrade,
        None,
    ));
    registry.register(base(
        "exec",
        "",
        "Session Operations",
        "Execute a command on the target and print its output",
        "exec <remote command>",
        session_ops::cmd_exec,
        None,
    ));
    registry.register(base(
        "script",
        "",
        "Session Operations",
        "Run a local or remote script in memory and download its output in real time",
        "script <local_script|URL>",
        session_ops::cmd_script,
        Some(comp::complete_local_path),
    ));
    registry.register(base(
        "portfwd",
        "",
        "Session Operations",
        "Forward a local port through the session to a host the target can reach",
        "portfwd [<local host:port> -> <remote host:port> | stop <id|*>]",
        session_ops::cmd_portfwd,
        Some(comp::complete_portfwd),
    ));
    registry.register(base(
        "sessions",
        "",
        "Session Management",
        "List active sessions or interact with one",
        "sessions [SessionID]",
        session_mgmt::cmd_sessions,
        Some(comp::complete_sessions),
    ));
    registry.register(base(
        "use",
        "",
        "Session Management",
        "Select a session",
        "use [SessionID|none]",
        session_mgmt::cmd_use,
        Some(comp::complete_use),
    ));
    registry.register(base(
        "interact",
        "i",
        "Session Management",
        "Interact with a session",
        "interact [SessionID]",
        session_mgmt::cmd_interact,
        Some(comp::complete_sessions),
    ));
    registry.register(base(
        "kill",
        "",
        "Session Management",
        "Kill a session",
        "kill [SessionID|*]",
        session_mgmt::cmd_kill,
        Some(comp::complete_kill),
    ));
    let mut dir_spec = base(
        "dir",
        ".",
        "Session Management",
        "Open the session's local folder, or Penelope's base folder if no session is selected",
        "dir [SessionID]",
        session_mgmt::cmd_dir,
        None,
    );
    dir_spec.aliases = &["."];
    registry.register(dir_spec);
    registry.register(base(
        "listeners",
        "",
        "Shell Management",
        "Add, stop, or view Listeners",
        "listeners [add [-i <interface>] [-p <ports>] [-j <host:port>] | stop <id|*>]",
        shell_mgmt::cmd_listeners,
        Some(comp::complete_listeners),
    ));
    registry.register(base(
        "deploy-agent",
        "",
        "Session Operations",
        "Stage and run the native agent on the target host",
        "deploy-agent [path-to-agent-binary]",
        session_ops::cmd_deploy_agent,
        None,
    ));
    registry.register(base(
        "payloads",
        "",
        "Shell Management",
        "Show reverse shell commands for the active Listeners",
        "payloads [interface_name]",
        shell_mgmt::cmd_payloads,
        Some(comp::complete_payloads),
    ));
    registry.register(base(
        "connect",
        "",
        "Shell Management",
        "Connect to a bind shell",
        "connect <Host> <Port>",
        shell_mgmt::cmd_connect,
        None,
    ));
    let mut interfaces_spec = base(
        "Interfaces",
        "",
        "Shell Management",
        "Show the local network interfaces",
        "Interfaces",
        shell_mgmt::cmd_interfaces,
        None,
    );
    interfaces_spec.aliases = &["interfaces"];
    registry.register(interfaces_spec);
    registry.register(base(
        "help",
        "",
        "Miscellaneous",
        "Main Menu help, or help for one command",
        "help [command | -a]",
        misc::cmd_help,
        Some(comp::complete_help),
    ));
    registry.register(base(
        "modules",
        "",
        "Miscellaneous",
        "Show the available modules",
        "modules",
        misc::cmd_modules,
        None,
    ));
    registry.register(base(
        "history",
        "",
        "Miscellaneous",
        "Show Main Menu history",
        "history",
        misc::cmd_history,
        None,
    ));
    registry.register(base(
        "cd",
        "",
        "Miscellaneous",
        "Show or change the session's remote working directory (the one used for transfers)",
        "cd [remote path]",
        misc::cmd_cd,
        None,
    ));
    registry.register(base(
        "lcd",
        "",
        "Miscellaneous",
        "Show or change Penelope's local working directory",
        "lcd [local path]",
        misc::cmd_lcd,
        Some(comp::complete_local_path),
    ));
    registry.register(base(
        "reset",
        "",
        "Miscellaneous",
        "Reset the local terminal",
        "reset",
        misc::cmd_reset,
        None,
    ));
    registry.register(base(
        "reload",
        "",
        "Miscellaneous",
        "Reload the rc file",
        "reload",
        misc::cmd_reload,
        None,
    ));
    let mut set_spec = base(
        "SET",
        "",
        "Miscellaneous",
        "Show or set option values",
        "SET [option, [value]]",
        misc::cmd_set,
        Some(comp::complete_set),
    );
    set_spec.aliases = &["set"];
    registry.register(set_spec);
    registry.register(base(
        "DEBUG",
        "",
        "Miscellaneous",
        "Open the debug console",
        "DEBUG",
        misc::cmd_debug,
        None,
    ));
    let mut exit_spec = base(
        "exit",
        "q",
        "Miscellaneous",
        "Exit Penelope",
        "exit",
        misc::cmd_exit,
        None,
    );
    exit_spec.aliases = &["quit", "q"];
    registry.register(exit_spec);
    registry
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_args_handles_quotes_and_escapes() {
        assert_eq!(
            split_args("one 'two three' \"four five\" six\\ seven"),
            vec![
                "one".to_string(),
                "two three".to_string(),
                "four five".to_string(),
                "six seven".to_string()
            ]
        );
    }

    #[test]
    fn parse_transfer_args_extracts_output_folder() {
        let (items, output) = parse_transfer_args("/etc/passwd /etc/issue -o /tmp/out");
        assert_eq!(
            items,
            vec!["/etc/passwd".to_string(), "/etc/issue".to_string()]
        );
        assert_eq!(output.as_deref(), Some("/tmp/out"));
        let (items, output) = parse_transfer_args("--output /tmp/out file");
        assert_eq!(items, vec!["file".to_string()]);
        assert_eq!(output.as_deref(), Some("/tmp/out"));
    }
}
