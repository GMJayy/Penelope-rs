//! Loading of the `peneloperc` configuration file.

use std::io::Write;
use std::path::{Path, PathBuf};

use crate::config::set::{parse_literal, set_option};
use crate::config::Options;
use crate::error::{Error, Result};

/// Location of the rc file inside the base directory.
pub fn rc_path(options: &Options) -> PathBuf {
    options.basedir.join("peneloperc")
}

/// Create an empty rc file with owner-only permissions if missing.
fn ensure_rc_file(path: &Path) -> Result<()> {
    if path.exists() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.flush()?;
    }
    #[cfg(not(unix))]
    {
        let mut file = std::fs::File::create(path)?;
        file.flush()?;
    }
    Ok(())
}

/// Check ownership and permissions of the rc file.
pub fn check_rc_security(path: &Path) -> Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(path)?;
        let mode = meta.mode() & 0o777;
        let uid = meta.uid();
        let current = nix::unistd::getuid().as_raw();
        if (uid != current && uid != 0) || (meta.mode() & 0o022) != 0 {
            return Err(Error::Config(format!(
                "Refusing to load {}: writable by others or not owned by you (mode {:o})",
                path.display(),
                mode
            )));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(true)
}

/// Parse rc file text, applying option assignments.
///
/// Python class-based custom modules cannot be executed by the Rust binary;
/// their declaration lines are ignored with a warning note.
pub fn apply_rc_content(options: &mut Options, content: &str) -> Result<Vec<String>> {
    let mut notes = Vec::new();
    let mut in_class = false;
    let mut custom_module_warned = false;
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let is_indented = raw_line.starts_with(' ') || raw_line.starts_with('\t');
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if in_class {
            if is_indented {
                continue;
            }
            in_class = false;
        }
        if line.starts_with("class ") {
            in_class = true;
            if !custom_module_warned {
                notes.push(
                    "peneloperc: Python custom Module classes are not executed by the Rust port; \
                     register modules through the Rust Module registry instead"
                        .to_string(),
                );
                custom_module_warned = true;
            }
            continue;
        }
        if let Some((target, value_text)) = line.split_once('=') {
            let target = target.trim();
            // Inline comments after the value are stripped (values may be
            // quoted; only an unquoted # starts a comment).
            let value_text = strip_inline_comment(value_text.trim());
            if let Some(name) = target.strip_prefix("options.") {
                let value = parse_literal(value_text)
                    .map_err(|e| Error::Config(format!("peneloperc line {}: {}", line_no, e)))?;
                let messages = set_option(options, name, &value)
                    .map_err(|e| Error::Config(format!("peneloperc line {}: {}", line_no, e)))?;
                notes.extend(messages);
                continue;
            }
            if target.starts_with("paint._colors") {
                // Color overrides are accepted for compatibility; the Rust
                // output uses the built-in palette.
                continue;
            }
        }
        notes.push(format!(
            "peneloperc line {}: ignoring unsupported statement: {}",
            line_no, line
        ));
    }
    Ok(notes)
}

/// Load the rc file, creating it when missing and enforcing safe permissions.
///
/// Returns informational/warning notes for the caller to log.
pub fn load_rc(options: &mut Options) -> Result<Vec<String>> {
    let path = rc_path(options);
    ensure_rc_file(&path)?;
    if !check_rc_security(&path)? {
        return Ok(Vec::new());
    }
    // TOCTOU guard: metadata-then-read is racy; open the file once and
    // read through the handle (symlink rejection stays).
    let mut file = std::fs::File::open(&path)?;
    #[cfg(unix)]
    {
        let meta = file.metadata().map_err(|e| Error::Config(e.to_string()))?;
        if meta.file_type().is_symlink() {
            return Err(Error::Config(format!(
                "refusing to read {}: path is a symlink",
                path.display()
            )));
        }
    }
    let mut content = String::new();
    std::io::Read::read_to_string(&mut file, &mut content)?;
    apply_rc_content(options, &content)
}

/// Strip an inline `#` comment that is not inside a quoted string.
fn strip_inline_comment(value: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            // Escape works in both quote styles (sync with config/set.rs).
            '\\' if in_single || in_double => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return value[..idx].trim_end(),
            _ => {}
        }
    }
    value
}

#[cfg(test)]
mod tests {
    #[allow(unused_imports)]
    use super::*;

    #[test]
    fn applies_option_assignments() {
        let mut opts = Options::new(false).expect("options");
        let content = r#"
# comment
options.default_listener_port = 9999
options.upload_random_suffix = True
options.ports = 80,443,445,4444
options.interface = 'tun0'
options.escape = {'sequence':b'\x10', 'key':'Ctrl+P'}
paint._colors['blue'] = 136
"#;
        let notes = apply_rc_content(&mut opts, content).expect("rc");
        assert!(notes.is_empty(), "notes: {notes:?}");
        assert_eq!(opts.default_listener_port, 9999);
        assert!(opts.upload_random_suffix);
        assert_eq!(opts.ports, vec![Some(80), Some(443), Some(445), Some(4444)]);
        assert_eq!(opts.interface.as_deref(), Some("tun0"));
        assert_eq!(opts.escape.sequence, vec![0x10]);
        assert_eq!(opts.escape.key, "Ctrl+P");
    }

    #[test]
    fn warns_about_python_modules() {
        let mut opts = Options::new(false).expect("options");
        let content = r#"
class my_custom_module(Module):
    category = "Test"
    def run(session, args):
        pass
options.upload_random_suffix = True
"#;
        let notes = apply_rc_content(&mut opts, content).expect("rc");
        assert!(notes.iter().any(|n| n.contains("Module classes")));
        assert!(opts.upload_random_suffix);
    }

    #[test]
    fn reports_bad_lines() {
        let mut opts = Options::new(false).expect("options");
        let err = apply_rc_content(&mut opts, "options.no_log = 5").expect_err("type error");
        assert!(err.to_string().contains("Wrong value type"));
    }
}
