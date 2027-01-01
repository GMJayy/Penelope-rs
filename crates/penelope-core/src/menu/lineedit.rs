//! Non-blocking line editor used by the Main Menu.

use std::io::Write;
use std::path::Path;

use crate::terminal::Key;
use crate::util::strip_ansi;

/// Result of a completion request: replacement start (char index) and matches.
#[derive(Debug, Clone)]
pub struct Completion {
    /// Char index in the buffer where the completion token starts.
    pub start: usize,
    /// Candidate strings (full token replacements).
    pub candidates: Vec<String>,
}

/// Action produced by the line editor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineAction {
    /// Keep editing.
    Continue,
    /// Submit the entered line.
    Submit(String),
    /// Ctrl-C pressed.
    Interrupt,
    /// Ctrl-D pressed on an empty line.
    Eof,
}

/// Line editing state driven by decoded key events.
pub struct LineEditor {
    prompt: String,
    buffer: Vec<char>,
    cursor: usize,
    history: Vec<String>,
    history_pos: usize,
    draft: String,
}

impl LineEditor {
    /// Create an editor with an empty buffer.
    pub fn new() -> Self {
        LineEditor {
            prompt: String::new(),
            buffer: Vec::new(),
            cursor: 0,
            history: Vec::new(),
            history_pos: 0,
            draft: String::new(),
        }
    }

    /// Set the prompt drawn before the buffer.
    pub fn set_prompt(&mut self, prompt: &str) {
        self.prompt = prompt.to_string();
    }

    /// Current prompt.
    pub fn prompt(&self) -> &str {
        &self.prompt
    }

    /// Current buffer text.
    pub fn text(&self) -> String {
        self.buffer.iter().collect()
    }

    /// Load history lines from a file (bounded by `max`).
    pub fn load_history(&mut self, path: &Path, max: usize) {
        if let Ok(content) = std::fs::read_to_string(path) {
            let lines: Vec<String> = content.lines().map(|l| l.to_string()).collect();
            let start = lines.len().saturating_sub(max);
            self.history = lines[start..].to_vec();
            self.history_pos = self.history.len();
        }
    }

    /// Persist history to a file (bounded by `max`). Owner-only: history can
    /// contain sensitive commands.
    pub fn save_history(&self, path: &Path, max: usize) {
        let start = self.history.len().saturating_sub(max);
        let content = self.history[start..].join("\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(path)
                .and_then(|mut f| f.write_all(content.as_bytes()));
        }
        #[cfg(not(unix))]
        {
            let _ = std::fs::write(path, content);
        }
    }

    /// All history entries.
    pub fn history(&self) -> &[String] {
        &self.history
    }

    /// Push a submitted line onto the in-memory history. Capped so a long
    /// session cannot grow the buffer without bound.
    pub fn push_history(&mut self, line: &str) {
        const MAX_IN_MEMORY: usize = 2000;
        if line.is_empty() {
            return;
        }
        if self.history.last().map(|h| h.as_str()) != Some(line) {
            self.history.push(line.to_string());
            if self.history.len() > MAX_IN_MEMORY {
                let drop = self.history.len() - MAX_IN_MEMORY;
                self.history.drain(..drop);
            }
        }
        self.history_pos = self.history.len();
        self.draft.clear();
    }

    /// Print the prompt and current buffer, placing the cursor correctly.
    pub fn redraw(&self) {
        let mut out = std::io::stdout();
        let prompt_width = strip_ansi(&self.prompt).chars().count();
        let _ = write!(
            out,
            "\r\x1b[2K{}{}",
            self.prompt,
            self.buffer.iter().collect::<String>()
        );
        let back = self.buffer.len().saturating_sub(self.cursor);
        if back > 0 {
            let _ = write!(out, "\x1b[{}D", back);
        }
        let _ = prompt_width;
        let _ = out.flush();
    }

    /// Clear the prompt line from the terminal.
    pub fn clear_line(&self) {
        let mut out = std::io::stdout();
        let _ = write!(out, "\r\x1b[2K");
        let _ = out.flush();
    }

    /// Handle one key. `completer` receives text before the cursor.
    pub fn handle_key(
        &mut self,
        key: Key,
        completer: &mut dyn FnMut(&str) -> Completion,
    ) -> LineAction {
        match key {
            Key::Char(c) => {
                self.buffer.insert(self.cursor, c);
                self.cursor += 1;
                self.redraw();
                LineAction::Continue
            }
            Key::Enter => {
                let line = self.text();
                self.clear_line();
                self.buffer.clear();
                self.cursor = 0;
                self.history_pos = self.history.len();
                self.draft.clear();
                LineAction::Submit(line)
            }
            Key::Backspace => {
                if self.cursor > 0 {
                    self.cursor -= 1;
                    self.buffer.remove(self.cursor);
                    self.redraw();
                }
                LineAction::Continue
            }
            Key::Delete => {
                if self.cursor < self.buffer.len() {
                    self.buffer.remove(self.cursor);
                    self.redraw();
                }
                LineAction::Continue
            }
            Key::Left => {
                if self.cursor > 0 {
                    self.cursor -= 1;
                    self.redraw();
                }
                LineAction::Continue
            }
            Key::Right => {
                if self.cursor < self.buffer.len() {
                    self.cursor += 1;
                    self.redraw();
                }
                LineAction::Continue
            }
            Key::Home | Key::CtrlA => {
                self.cursor = 0;
                self.redraw();
                LineAction::Continue
            }
            Key::End | Key::CtrlE => {
                self.cursor = self.buffer.len();
                self.redraw();
                LineAction::Continue
            }
            Key::CtrlU => {
                self.buffer.drain(..self.cursor);
                self.cursor = 0;
                self.redraw();
                LineAction::Continue
            }
            Key::CtrlK => {
                self.buffer.truncate(self.cursor);
                self.redraw();
                LineAction::Continue
            }
            Key::CtrlW => {
                while self.cursor > 0 && self.buffer[self.cursor - 1].is_whitespace() {
                    self.cursor -= 1;
                    self.buffer.remove(self.cursor);
                }
                while self.cursor > 0 && !self.buffer[self.cursor - 1].is_whitespace() {
                    self.cursor -= 1;
                    self.buffer.remove(self.cursor);
                }
                self.redraw();
                LineAction::Continue
            }
            Key::Up => {
                if self.history_pos > 0 {
                    if self.history_pos == self.history.len() {
                        self.draft = self.text();
                    }
                    self.history_pos -= 1;
                    self.buffer = self.history[self.history_pos].chars().collect();
                    self.cursor = self.buffer.len();
                    self.redraw();
                }
                LineAction::Continue
            }
            Key::Down => {
                if self.history_pos < self.history.len() {
                    self.history_pos += 1;
                    let text = if self.history_pos == self.history.len() {
                        self.draft.clone()
                    } else {
                        self.history[self.history_pos].clone()
                    };
                    self.buffer = text.chars().collect();
                    self.cursor = self.buffer.len();
                    self.redraw();
                }
                LineAction::Continue
            }
            Key::Tab => {
                self.apply_completion(completer);
                LineAction::Continue
            }
            Key::CtrlC => {
                self.clear_line();
                self.buffer.clear();
                self.cursor = 0;
                LineAction::Interrupt
            }
            Key::CtrlD => {
                if self.buffer.is_empty() {
                    self.clear_line();
                    LineAction::Eof
                } else {
                    if self.cursor < self.buffer.len() {
                        self.buffer.remove(self.cursor);
                        self.redraw();
                    }
                    LineAction::Continue
                }
            }
            Key::CtrlL => {
                let mut out = std::io::stdout();
                let _ = write!(out, "\x1b[2J\x1b[H");
                let _ = out.flush();
                self.redraw();
                LineAction::Continue
            }
            Key::Escape | Key::Unknown(_) | Key::F12 => LineAction::Continue,
        }
    }

    fn apply_completion(&mut self, completer: &mut dyn FnMut(&str) -> Completion) {
        let prefix_text: String = self.buffer[..self.cursor].iter().collect();
        let completion = completer(&prefix_text);
        if completion.candidates.is_empty() {
            return;
        }
        if completion.candidates.len() == 1 {
            let candidate = &completion.candidates[0];
            let tail: Vec<char> = self.buffer[self.cursor..].to_vec();
            self.buffer
                .truncate(completion.start.min(self.buffer.len()));
            self.buffer.extend(candidate.chars());
            let inserted = self.buffer.len();
            self.buffer.extend(tail);
            self.cursor = inserted;
            self.redraw();
            return;
        }
        let common = longest_common_prefix(&completion.candidates);
        let current: String = self.buffer[completion.start.min(self.buffer.len())..self.cursor]
            .iter()
            .collect();
        if common.chars().count() > current.chars().count() {
            let tail: Vec<char> = self.buffer[self.cursor..].to_vec();
            self.buffer
                .truncate(completion.start.min(self.buffer.len()));
            self.buffer.extend(common.chars());
            let inserted = self.buffer.len();
            self.buffer.extend(tail);
            self.cursor = inserted;
            self.redraw();
            return;
        }
        // Show candidates below the prompt and redraw.
        self.clear_line();
        let mut out = std::io::stdout();
        let _ = writeln!(out, "{}", completion.candidates.join("  "));
        let _ = out.flush();
        self.redraw();
    }
}

impl Default for LineEditor {
    fn default() -> Self {
        LineEditor::new()
    }
}

fn longest_common_prefix(candidates: &[String]) -> String {
    let first = match candidates.first() {
        Some(f) => f.chars().collect::<Vec<char>>(),
        None => return String::new(),
    };
    let mut len = first.len();
    for candidate in candidates.iter().skip(1) {
        let chars: Vec<char> = candidate.chars().collect();
        len = len.min(chars.len());
        for i in 0..len {
            if first[i] != chars[i] {
                len = i;
                break;
            }
        }
    }
    first[..len].iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_completion(_: &str) -> Completion {
        Completion {
            start: 0,
            candidates: Vec::new(),
        }
    }

    #[test]
    fn typing_and_submitting() {
        let mut ed = LineEditor::new();
        for c in "use 1".chars() {
            ed.handle_key(Key::Char(c), &mut no_completion);
        }
        assert_eq!(
            ed.handle_key(Key::Enter, &mut no_completion),
            LineAction::Submit("use 1".to_string())
        );
    }

    #[test]
    fn editing_keys_work() {
        let mut ed = LineEditor::new();
        for c in "abc".chars() {
            ed.handle_key(Key::Char(c), &mut no_completion);
        }
        ed.handle_key(Key::Left, &mut no_completion);
        ed.handle_key(Key::Backspace, &mut no_completion);
        assert_eq!(ed.text(), "ac");
        ed.handle_key(Key::Home, &mut no_completion);
        ed.handle_key(Key::Char('x'), &mut no_completion);
        assert_eq!(ed.text(), "xac");
        ed.handle_key(Key::CtrlE, &mut no_completion);
        ed.handle_key(Key::Delete, &mut no_completion);
        assert_eq!(ed.text(), "xac");
        ed.handle_key(Key::CtrlU, &mut no_completion);
        assert_eq!(ed.text(), "");
    }

    #[test]
    fn history_navigation() {
        let mut ed = LineEditor::new();
        ed.push_history("one");
        ed.push_history("two");
        ed.handle_key(Key::Up, &mut no_completion);
        assert_eq!(ed.text(), "two");
        ed.handle_key(Key::Up, &mut no_completion);
        assert_eq!(ed.text(), "one");
        ed.handle_key(Key::Down, &mut no_completion);
        assert_eq!(ed.text(), "two");
        ed.handle_key(Key::Down, &mut no_completion);
        assert_eq!(ed.text(), "");
    }

    #[test]
    fn tab_completion_replaces_token() {
        let mut ed = LineEditor::new();
        for c in "int".chars() {
            ed.handle_key(Key::Char(c), &mut no_completion);
        }
        let mut completer = |text: &str| Completion {
            start: 0,
            candidates: vec![format!("{text}eract"), format!("{text}erfaces")],
        };
        ed.handle_key(Key::Tab, &mut completer);
        assert_eq!(ed.text(), "inter");
        let mut single = |_text: &str| Completion {
            start: 0,
            candidates: vec!["interact".to_string()],
        };
        ed.handle_key(Key::Tab, &mut single);
        assert_eq!(ed.text(), "interact");
    }

    #[test]
    fn ctrl_c_and_ctrl_d() {
        let mut ed = LineEditor::new();
        assert_eq!(
            ed.handle_key(Key::CtrlD, &mut no_completion),
            LineAction::Eof
        );
        ed.handle_key(Key::Char('a'), &mut no_completion);
        assert_eq!(
            ed.handle_key(Key::CtrlC, &mut no_completion),
            LineAction::Interrupt
        );
        assert_eq!(ed.text(), "");
    }

    #[test]
    fn common_prefix_helper() {
        assert_eq!(
            longest_common_prefix(&["interact".to_string(), "interfaces".to_string()]),
            "inter"
        );
    }
}
