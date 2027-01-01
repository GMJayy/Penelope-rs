//! TAB completion for the Main Menu.

use crate::core::App;
use crate::menu::lineedit::Completion;
use crate::menu::registry::Resolution;
use crate::modules::urls;
use crate::platform::Interfaces;

/// Compute the char index where the current completion token starts.
pub fn token_start(line: &str) -> usize {
    let chars: Vec<char> = line.chars().collect();
    let mut index = chars.len();
    while index > 0 && !chars[index - 1].is_whitespace() {
        index -= 1;
    }
    index
}

fn current_token(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let start = token_start(line);
    chars[start..].iter().collect()
}

/// Filter candidates by prefix and return a Completion.
fn filtered(line: &str, candidates: Vec<String>) -> Completion {
    let start = token_start(line);
    let token = current_token(line);
    let matches: Vec<String> = candidates
        .into_iter()
        .filter(|c| c.starts_with(&token))
        .collect();
    Completion {
        start,
        candidates: matches,
    }
}

/// Complete the main line (commands, options, sessions, modules, paths).
pub fn complete_line(app: &App, line: &str) -> Completion {
    let start = token_start(line);
    let prefix: String = line.chars().take(start).collect();
    let trimmed = prefix.trim();
    if trimmed.is_empty() {
        let mut candidates: Vec<String> = app
            .registry
            .names()
            .into_iter()
            .map(|s| s.to_string())
            .collect();
        candidates.sort();
        return filtered(line, candidates);
    }
    let command_word = trimmed.split_whitespace().next().unwrap_or("");
    let spec = match app.registry.resolve(command_word) {
        Resolution::Found(name) => app.registry.find(name),
        _ => None,
    };
    let Some(spec) = spec else {
        return Completion {
            start,
            candidates: Vec::new(),
        };
    };
    match spec.completer {
        Some(completer) => completer(app, line),
        None => Completion {
            start,
            candidates: Vec::new(),
        },
    }
}

/// Complete session ids (with optional extras such as `*` or `none`).
pub fn complete_sessions_with(app: &App, line: &str, extras: &[&str]) -> Completion {
    let mut candidates: Vec<String> = app.sessions.keys().map(|id| id.to_string()).collect();
    for extra in extras {
        candidates.push((*extra).to_string());
    }
    candidates.sort();
    filtered(line, candidates)
}

/// Completion for `use`.
pub fn complete_use(app: &App, line: &str) -> Completion {
    complete_sessions_with(app, line, &["none"])
}

/// Completion for `sessions`, `interact`.
pub fn complete_sessions(app: &App, line: &str) -> Completion {
    complete_sessions_with(app, line, &[])
}

/// Completion for `kill`.
pub fn complete_kill(app: &App, line: &str) -> Completion {
    complete_sessions_with(app, line, &["*"])
}

/// Completion for `SET`.
pub fn complete_set(_app: &App, line: &str) -> Completion {
    let candidates = crate::config::set::option_names()
        .into_iter()
        .map(|s| s.to_string())
        .collect();
    filtered(line, candidates)
}

/// Completion for `run`.
pub fn complete_run(app: &App, line: &str) -> Completion {
    let candidates = app
        .modules
        .all()
        .iter()
        .filter(|m| m.enabled())
        .map(|m| m.name().to_string())
        .collect();
    filtered(line, candidates)
}

/// Completion for `help`.
pub fn complete_help(app: &App, line: &str) -> Completion {
    let candidates = app
        .registry
        .names()
        .into_iter()
        .map(|s| s.to_string())
        .collect();
    filtered(line, candidates)
}

/// Completion for `payloads`.
pub fn complete_payloads(_app: &App, line: &str) -> Completion {
    let interfaces = Interfaces::discover();
    let candidates = interfaces
        .list()
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    filtered(line, candidates)
}

/// Completion for `listeners`.
pub fn complete_listeners(app: &App, line: &str) -> Completion {
    let chars: Vec<char> = line.chars().collect();
    let start = token_start(line);
    let tokens: Vec<String> = chars[..start]
        .iter()
        .collect::<String>()
        .split_whitespace()
        .map(|s| s.to_string())
        .collect();
    let previous = tokens.last().map(|s| s.as_str()).unwrap_or("");
    let candidates: Vec<String> = match previous {
        "listeners" => vec!["add".to_string(), "stop".to_string()],
        "add" => vec![
            "-i".to_string(),
            "--interface".to_string(),
            "-p".to_string(),
            "--ports".to_string(),
            "-t".to_string(),
            "--type".to_string(),
            "-j".to_string(),
            "--jump".to_string(),
        ],
        "stop" => {
            let mut ids: Vec<String> = app.listeners.keys().map(|id| id.to_string()).collect();
            ids.push("*".to_string());
            ids
        }
        "-i" | "--interface" => {
            let mut list = Interfaces::discover().list_all();
            list.push("any".to_string());
            list.push("0.0.0.0".to_string());
            list
        }
        "-t" | "--type" => vec!["tcp".to_string()],
        _ => Vec::new(),
    };
    filtered(line, candidates)
}

/// Completion for `portfwd`.
pub fn complete_portfwd(app: &App, line: &str) -> Completion {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.last() == Some(&"portfwd") {
        return filtered(line, vec!["stop".to_string()]);
    }
    if tokens.last() == Some(&"stop") {
        let mut ids: Vec<String> = app.forwardings.keys().map(|id| id.to_string()).collect();
        ids.push("*".to_string());
        return filtered(line, ids);
    }
    Completion {
        start: token_start(line),
        candidates: Vec::new(),
    }
}

/// Completion for local paths (lcd, script, upload local tokens, download local tokens).
pub fn complete_local_path(_app: &App, line: &str) -> Completion {
    let start = token_start(line);
    let token = current_token(line);
    let expanded = if token.starts_with('~') {
        let home = crate::config::home_dir();
        let rest = token.trim_start_matches('~');
        format!("{}{}", home.display(), rest)
    } else {
        token.clone()
    };
    let mut candidates = Vec::new();
    // Escape glob metacharacters in the literal prefix so a directory named
    // "foo[1]" does not act as a character class; the trailing * stays live.
    let escaped_prefix = expanded
        .chars()
        .map(|c| match c {
            '*' | '?' | '[' | ']' => format!("\\{}", c),
            c => c.to_string(),
        })
        .collect::<String>();
    let pattern = format!("{}*", escaped_prefix);
    if let Ok(entries) = glob::glob(&pattern) {
        for entry in entries.flatten() {
            let mut rendered = entry.display().to_string();
            if entry.is_dir() {
                rendered.push('/');
            }
            candidates.push(rendered);
        }
    }
    Completion { start, candidates }
}

/// Completion for `cd` remote directory paths (currently only `/` suggestions).
pub fn complete_remote_cd(_app: &App, line: &str) -> Completion {
    let start = token_start(line);
    let token = current_token(line);
    let base = if token.is_empty() {
        "/"
    } else {
        token.as_str()
    };
    let candidates = vec![base.to_string()];
    Completion { start, candidates }
}

/// Completion helper mapping `urls` keys (used in tests).
pub fn url_keys() -> Vec<String> {
    urls::map().keys().map(|k| k.to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_start_finds_last_argument() {
        assert_eq!(token_start(""), 0);
        assert_eq!(token_start("inter"), 0);
        assert_eq!(token_start("interact 1"), 9);
        assert_eq!(token_start("interact "), 9);
    }
}
