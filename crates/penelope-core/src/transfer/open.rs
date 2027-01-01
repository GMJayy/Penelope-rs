//! Opening downloaded items with the host default application.

use std::path::Path;
use std::process::{Command, Stdio};

use crate::error::{Error, Result};
use crate::platform;

/// Expand `~`, `$VAR`, and `${VAR}` in a local path.
pub fn expand_local_path(path: &str) -> String {
    let mut expanded = if let Some(rest) = path.strip_prefix("~/") {
        format!("{}/{}", crate::config::home_dir().display(), rest)
    } else if path == "~" {
        crate::config::home_dir().display().to_string()
    } else {
        path.to_string()
    };
    if let Ok(re) = regex::Regex::new(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?") {
        expanded = re
            .replace_all(&expanded, |caps: &regex::Captures| {
                caps.get(1)
                    .and_then(|m| std::env::var(m.as_str()).ok())
                    .unwrap_or_default()
            })
            .into_owned();
    }
    expanded
}

/// Open a local path with the host's default application.
pub fn open_item(item: &Path, terminal: bool) -> Result<()> {
    if !platform::display_available() {
        return Err(Error::Unsupported("No available $DISPLAY".to_string()));
    }
    let text = item.display().to_string();
    if cfg!(windows) {
        // 14a: no cmd.exe string concat (metacharacters in the path used to
        // be interpretable); spawn the shell built-in with argument list form
        // so the path never passes through a command parser.
        let status = Command::new("cmd")
            .args(["/C", "start", "", &text])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| Error::Other(format!("could not open '{text}': {e}")));
        return match status {
            Ok(s) if s.success() => Ok(()),
            Ok(_) => Err(Error::Other(format!("could not open '{text}'"))),
            Err(e) => Err(e),
        };
    }
    let program = if cfg!(target_os = "macos") {
        "open".to_string()
    } else if terminal {
        platform::terminal_emulator()
            .ok_or_else(|| Error::Unsupported("No available terminal emulator".to_string()))?
    } else {
        "xdg-open".to_string()
    };
    if !platform::has_binary(&program) {
        return Err(Error::Other(format!(
            "Cannot open window: '{program}' binary does not exist"
        )));
    }
    let mut command = Command::new(&program);
    if terminal {
        match program.as_str() {
            "gnome-terminal" | "mate-terminal" => {
                command.arg("--").arg(&text);
            }
            "terminator" => {
                command.args(["-x", &text]);
            }
            "xfce4-terminal" => {
                command.arg(format!("--command={text}"));
            }
            "xdg-terminal-exec" => {
                command.arg(&text);
            }
            _ => {
                command.args(["-e", &text]);
            }
        }
    } else {
        command.arg(&text);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| Error::Other(format!("could not open '{text}': {e}")))
}

/// Open a shell command in a new terminal window (used by the meterpreter module).
pub fn open_command_in_terminal(command: &str) -> Result<()> {
    let path = std::env::temp_dir().join(format!(
        "penelope-{}.sh",
        crate::util::rand_alpha(8).unwrap_or_else(|_| "cmd".to_string())
    ));
    std::fs::write(&path, format!("#!/bin/sh\n{}\n", command))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700));
    }
    let result = open_item(&path, true);
    // 14b: the temp script may contain captured credentials; never leave
    // it behind, even when the terminal spawn fails.
    let _ = std::fs::remove_file(&path);
    result
}
