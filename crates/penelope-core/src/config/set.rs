//! Python-literal subset parser and option get/set used by SET and rc files.

use std::fmt;

use crate::config::Options;
use crate::error::{Error, Result};

/// A parsed Python literal value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// `None`.
    None,
    /// Boolean.
    Bool(bool),
    /// Integer.
    Int(i64),
    /// Float.
    Float(f64),
    /// Text string.
    Str(String),
    /// Bytes literal.
    Bytes(Vec<u8>),
    /// List literal.
    List(Vec<Value>),
    /// Tuple literal.
    Tuple(Vec<Value>),
    /// Dict literal (ordered key/value pairs).
    Dict(Vec<(Value, Value)>),
}

impl Value {
    /// Python-style type name for diagnostics.
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::None => "NoneType",
            Value::Bool(_) => "bool",
            Value::Int(_) => "int",
            Value::Float(_) => "float",
            Value::Str(_) => "str",
            Value::Bytes(_) => "bytes",
            Value::List(_) => "list",
            Value::Tuple(_) => "tuple",
            Value::Dict(_) => "dict",
        }
    }

    /// Render similar to Python `repr`.
    pub fn repr(&self) -> String {
        match self {
            Value::None => "None".to_string(),
            Value::Bool(v) => {
                if *v {
                    "True".to_string()
                } else {
                    "False".to_string()
                }
            }
            Value::Int(v) => v.to_string(),
            Value::Float(v) => format!("{v}"),
            Value::Str(v) => format!("'{}'", v.replace('\\', "\\\\").replace('\'', "\\'")),
            Value::Bytes(v) => format!("{:?}", v),
            Value::List(items) => {
                let inner: Vec<String> = items.iter().map(|i| i.repr()).collect();
                format!("[{}]", inner.join(", "))
            }
            Value::Tuple(items) => {
                let inner: Vec<String> = items.iter().map(|i| i.repr()).collect();
                if items.len() == 1 {
                    format!("({},)", inner.join(", "))
                } else {
                    format!("({})", inner.join(", "))
                }
            }
            Value::Dict(items) => {
                let inner: Vec<String> = items
                    .iter()
                    .map(|(k, v)| format!("{}: {}", k.repr(), v.repr()))
                    .collect();
                format!("{{{}}}", inner.join(", "))
            }
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            Value::Bool(b) => Some(*b as i64),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.repr())
    }
}

struct Parser<'a> {
    /// Nesting depth guard (stack overflow on deeply nested literals).
    depth: usize,
    src: &'a str,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Parser {
            src,
            pos: 0,
            depth: 0,
        }
    }

    fn rest(&self) -> &'a str {
        self.src.get(self.pos..).unwrap_or("")
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.rest().chars().next() {
            if c.is_whitespace() {
                self.pos += c.len_utf8();
            } else {
                break;
            }
        }
    }

    fn peek(&mut self) -> Option<char> {
        self.rest().chars().next()
    }

    fn parse_value(&mut self) -> Result<Value> {
        self.skip_ws();
        let c = self
            .peek()
            .ok_or_else(|| Error::Args("unexpected end of value".to_string()))?;
        if c == '[' {
            return self.parse_sequence(']', false);
        }
        if c == '(' {
            return self.parse_sequence(')', true);
        }
        if c == '{' {
            return self.parse_dict();
        }
        if c == '\'' || c == '"' {
            let s = self.parse_string_quoted(c, false)?;
            return Ok(Value::Str(s));
        }
        if c == 'b' || c == 'B' {
            let rest = self.rest();
            if rest.len() >= 2 {
                let quote = rest.as_bytes()[1] as char;
                if quote == '\'' || quote == '"' {
                    self.pos += 1;
                    let bytes = self.parse_bytes_quoted(quote)?;
                    return Ok(Value::Bytes(bytes));
                }
            }
        }
        if c.is_ascii_digit() || c == '-' || c == '+' {
            return self.parse_number();
        }
        if self.rest().starts_with("True") {
            self.pos += 4;
            return Ok(Value::Bool(true));
        }
        if self.rest().starts_with("False") {
            self.pos += 5;
            return Ok(Value::Bool(false));
        }
        if self.rest().starts_with("None") {
            self.pos += 4;
            return Ok(Value::None);
        }
        Err(Error::Args(format!(
            "invalid literal near '{}'",
            self.rest().chars().take(20).collect::<String>()
        )))
    }

    fn parse_number(&mut self) -> Result<Value> {
        let start = self.pos;
        let mut seen_dot = false;
        let mut seen_exp = false;
        // peek()/advance so pos changes are visible to the next iteration
        // (iterating rest() once breaks on signed exponents like 1e-3).
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() || (self.pos == start && (c == '-' || c == '+')) {
                self.pos += c.len_utf8();
            } else if c == '.' && !seen_dot && !seen_exp {
                seen_dot = true;
                self.pos += 1;
            } else if (c == 'e' || c == 'E') && !seen_exp {
                seen_exp = true;
                self.pos += 1;
                if let Some(sign) = self.peek() {
                    if sign == '+' || sign == '-' {
                        self.pos += 1;
                    }
                }
            } else {
                break;
            }
        }
        let text = self.src.get(start..self.pos).unwrap_or("");
        if seen_dot || seen_exp {
            text.parse::<f64>()
                .map(Value::Float)
                .map_err(|_| Error::Args(format!("invalid number: '{text}'")))
        } else {
            text.parse::<i64>()
                .map(Value::Int)
                .map_err(|_| Error::Args(format!("invalid number: '{text}'")))
        }
    }

    fn parse_string_quoted(&mut self, quote: char, bytes: bool) -> Result<String> {
        let out = self.parse_raw_quoted(quote)?;
        if bytes {
            return Ok(out);
        }
        Ok(out)
    }

    fn parse_raw_quoted(&mut self, quote: char) -> Result<String> {
        if self.peek() != Some(quote) {
            return Err(Error::Args("expected quote".to_string()));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(c) = self.peek() {
            self.pos += c.len_utf8();
            if c == quote {
                return Ok(out);
            }
            if c == '\\' {
                let escaped = self.parse_escape()?;
                out.push_str(&escaped);
            } else {
                out.push(c);
            }
        }
        Err(Error::Args("unterminated string literal".to_string()))
    }

    fn parse_bytes_quoted(&mut self, quote: char) -> Result<Vec<u8>> {
        if self.peek() != Some(quote) {
            return Err(Error::Args("expected quote".to_string()));
        }
        self.pos += 1;
        let mut out = Vec::new();
        while let Some(c) = self.peek() {
            self.pos += c.len_utf8();
            if c == quote {
                return Ok(out);
            }
            if c == '\\' {
                match self.parse_escape_bytes()? {
                    EscapeOutcome::Byte(b) => out.push(b),
                    EscapeOutcome::Bytes(mut bytes) => out.append(&mut bytes),
                }
            } else {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
        Err(Error::Args("unterminated bytes literal".to_string()))
    }

    fn parse_escape(&mut self) -> Result<String> {
        let c = self
            .peek()
            .ok_or_else(|| Error::Args("unterminated escape".to_string()))?;
        self.pos += c.len_utf8();
        let value = match c {
            'n' => "\n".to_string(),
            'r' => "\r".to_string(),
            't' => "\t".to_string(),
            '0' => "\0".to_string(),
            '\\' => "\\".to_string(),
            '\'' => "'".to_string(),
            '"' => "\"".to_string(),
            'x' => {
                let hex = self.take_hex(2)?;
                char::from_u32(hex).unwrap_or('\u{fffd}').to_string()
            }
            other => other.to_string(),
        };
        Ok(value)
    }

    fn parse_escape_bytes(&mut self) -> Result<EscapeOutcome> {
        let c = self
            .peek()
            .ok_or_else(|| Error::Args("unterminated escape".to_string()))?;
        self.pos += c.len_utf8();
        match c {
            'n' => Ok(EscapeOutcome::Byte(b'\n')),
            'r' => Ok(EscapeOutcome::Byte(b'\r')),
            't' => Ok(EscapeOutcome::Byte(b'\t')),
            '0' => Ok(EscapeOutcome::Byte(0)),
            '\\' => Ok(EscapeOutcome::Byte(b'\\')),
            '\'' => Ok(EscapeOutcome::Byte(b'\'')),
            '"' => Ok(EscapeOutcome::Byte(b'"')),
            'x' => {
                let hex = self.take_hex(2)?;
                Ok(EscapeOutcome::Byte((hex & 0xff) as u8))
            }
            other => {
                let mut buf = [0u8; 4];
                Ok(EscapeOutcome::Bytes(
                    other.encode_utf8(&mut buf).as_bytes().to_vec(),
                ))
            }
        }
    }

    fn take_hex(&mut self, digits: usize) -> Result<u32> {
        let start = self.pos;
        let end = start + digits;
        let slice = self.src.get(start..end).unwrap_or("");
        if slice.len() != digits {
            return Err(Error::Args("truncated hex escape".to_string()));
        }
        let value = u32::from_str_radix(slice, 16)
            .map_err(|_| Error::Args(format!("invalid hex escape: '\\x{slice}'")))?;
        self.pos = end;
        Ok(value)
    }

    fn parse_sequence(&mut self, close: char, is_tuple: bool) -> Result<Value> {
        self.depth += 1;
        if self.depth > 64 {
            return Err(Error::Args("literal nesting too deep (max 64)".to_string()));
        }
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(close) {
                self.pos += 1;
                break;
            }
            items.push(self.parse_value()?);
            self.skip_ws();
            if self.peek() == Some(',') {
                self.pos += 1;
                continue;
            }
            if self.peek() == Some(close) {
                self.pos += 1;
                break;
            }
            return Err(Error::Args("malformed sequence literal".to_string()));
        }
        self.depth -= 1;
        if is_tuple {
            Ok(Value::Tuple(items))
        } else {
            Ok(Value::List(items))
        }
    }

    fn parse_dict(&mut self) -> Result<Value> {
        self.depth += 1;
        if self.depth > 64 {
            return Err(Error::Args("literal nesting too deep (max 64)".to_string()));
        }
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some('}') {
                self.pos += 1;
                break;
            }
            let key = self.parse_value()?;
            self.skip_ws();
            if self.peek() != Some(':') {
                return Err(Error::Args("expected ':' in dict literal".to_string()));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            items.push((key, value));
            self.skip_ws();
            match self.peek() {
                Some(',') => self.pos += 1,
                Some('}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(Error::Args("malformed dict literal".to_string())),
            }
        }
        self.depth -= 1;
        Ok(Value::Dict(items))
    }
}

enum EscapeOutcome {
    Byte(u8),
    Bytes(Vec<u8>),
}

/// Parse a Python literal subset (`True`, numbers, strings, bytes, lists, tuples, dicts).
pub fn parse_literal(text: &str) -> Result<Value> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(Error::Args("no value".to_string()));
    }
    let mut parser = Parser::new(trimmed);
    let first = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos == 0 || parser.pos < trimmed.len() {
        // Top-level bare tuple such as 80,443,445,4444.
        if trimmed.contains(',') {
            parser = Parser::new(trimmed);
            let mut items = Vec::new();
            loop {
                items.push(parser.parse_value()?);
                parser.skip_ws();
                if parser.peek() == Some(',') {
                    parser.pos += 1;
                    continue;
                }
                break;
            }
            parser.skip_ws();
            if parser.pos == trimmed.len() && items.len() > 1 {
                return Ok(Value::Tuple(items));
            }
        }
        return Err(Error::Args(format!(
            "invalid literal: '{}'",
            trimmed.chars().take(40).collect::<String>()
        )));
    }
    Ok(first)
}

fn type_error(name: &str, expected: &str, got: &Value) -> Error {
    Error::Config(format!(
        "Wrong value type for '{}': Expect <{}>, not <{}>",
        name,
        expected,
        got.type_name()
    ))
}

fn expect_bool(name: &str, value: &Value) -> Result<bool> {
    value
        .as_bool()
        .ok_or_else(|| type_error(name, "bool", value))
}

fn expect_int(name: &str, value: &Value) -> Result<i64> {
    value.as_int().ok_or_else(|| type_error(name, "int", value))
}

fn expect_str(name: &str, value: &Value) -> Result<String> {
    value
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| type_error(name, "str", value))
}

/// Names accepted by `SET` and completion.
pub fn option_names() -> Vec<&'static str> {
    vec![
        "basedir",
        "default_listener_port",
        "default_bindshell_port",
        "default_fileserver_port",
        "default_interface",
        "payloads",
        "no_log",
        "no_disk",
        "no_timestamps",
        "no_colored_timestamps",
        "max_maintain",
        "maintain",
        "max_sessions",
        "single_session",
        "no_attach",
        "no_upgrade",
        "keep_history",
        "keep_bracketed_paste",
        "debug",
        "dev_mode",
        "silent",
        "latency",
        "histlength",
        "timeout_short",
        "timeout_long",
        "max_open_files",
        "verify_ssl_cert",
        "proxy",
        "upload_chunk_size",
        "download_chunk_size",
        "network_buffer_size",
        "compression_level",
        "download_folder",
        "escape",
        "logfile",
        "debug_logfile",
        "cmd_histfile",
        "debug_histfile",
        "useragent",
        "upload_random_suffix",
        "attach_lines",
        "emojis",
        "link_dereference",
        "mcp",
        "mcp_host",
        "mcp_port",
        "mcp_token",
        "no_bins",
        "ports",
        "interface",
        "connect",
        "jump",
        "oscp_safe",
    ]
}

/// Get an option value rendered as a string for SET display.
pub fn get_option(options: &Options, name: &str) -> Result<String> {
    let rendered = match name {
        "basedir" => format!("{:?}", options.basedir),
        "default_listener_port" => options.default_listener_port.to_string(),
        "default_bindshell_port" => options.default_bindshell_port.to_string(),
        "default_fileserver_port" => options.default_fileserver_port.to_string(),
        "default_interface" => format!("'{}'", options.default_interface),
        "payloads" => bool_repr(options.payloads),
        "no_log" => bool_repr(options.no_log),
        "no_disk" => bool_repr(options.no_disk),
        "no_timestamps" => bool_repr(options.no_timestamps),
        "no_colored_timestamps" => bool_repr(options.no_colored_timestamps),
        "max_maintain" => options.max_maintain.to_string(),
        "maintain" => options.maintain.to_string(),
        "max_sessions" => options.max_sessions.to_string(),
        "single_session" => bool_repr(options.single_session),
        "no_attach" => bool_repr(options.no_attach),
        "no_upgrade" => bool_repr(options.no_upgrade),
        "keep_history" => bool_repr(options.keep_history),
        "keep_bracketed_paste" => bool_repr(options.keep_bracketed_paste),
        "debug" => bool_repr(options.debug),
        "dev_mode" => bool_repr(options.dev_mode),
        "silent" => bool_repr(options.silent),
        "latency" => format!("{}", options.latency),
        "histlength" => options.histlength.to_string(),
        "timeout_short" => options.timeout_short.to_string(),
        "timeout_long" => options.timeout_long.to_string(),
        "max_open_files" => options.max_open_files.to_string(),
        "verify_ssl_cert" => bool_repr(options.verify_ssl_cert),
        "proxy" => format!("'{}'", options.proxy),
        "upload_chunk_size" => options.upload_chunk_size.to_string(),
        "download_chunk_size" => options.download_chunk_size.to_string(),
        "network_buffer_size" => options.network_buffer_size.to_string(),
        "compression_level" => options.compression_level.to_string(),
        "download_folder" => format!("'{}'", options.download_folder),
        "escape" => options.describe_escape(),
        "logfile" => format!("{:?}", options.basedir.join(&options.logfile)),
        "debug_logfile" => format!("{:?}", options.basedir.join(&options.debug_logfile)),
        "cmd_histfile" => format!("{:?}", options.basedir.join(&options.cmd_histfile)),
        "debug_histfile" => format!("{:?}", options.basedir.join(&options.debug_histfile)),
        "useragent" => format!("'{}'", options.useragent),
        "upload_random_suffix" => bool_repr(options.upload_random_suffix),
        "attach_lines" => options.attach_lines.to_string(),
        "emojis" => bool_repr(options.emojis),
        "link_dereference" => bool_repr(options.link_dereference),
        "mcp" => bool_repr(options.mcp),
        "mcp_host" => format!("'{}'", options.mcp_host),
        "mcp_port" => options.mcp_port.to_string(),
        "mcp_token" => format!("'{}'", options.mcp_token),
        "no_bins" => format!("{:?}", options.no_bins),
        "ports" => format!("{:?}", options.ports),
        "interface" => match &options.interface {
            Some(v) => format!("'{v}'"),
            None => "None".to_string(),
        },
        "connect" => match &options.connect {
            Some(v) => format!("'{v}'"),
            None => "None".to_string(),
        },
        "jump" => format!("{:?}", options.jump),
        "oscp_safe" => bool_repr(options.oscp_safe),
        _ => return Err(Error::Config("No such option".to_string())),
    };
    Ok(rendered)
}

fn bool_repr(v: bool) -> String {
    if v {
        "True".to_string()
    } else {
        "False".to_string()
    }
}

/// Set an option from a parsed literal, applying the same validation rules as
/// the Python `Options.__setattr__`. Returns human-readable side-effect notes.
pub fn set_option(options: &mut Options, name: &str, value: &Value) -> Result<Vec<String>> {
    let mut messages = Vec::new();
    match name {
        "default_listener_port" => {
            let v = expect_int(name, value)?;
            if !(0..=65535).contains(&v) {
                return Err(Error::Config(format!("invalid port: {v}")));
            }
            options.default_listener_port = v as u16;
        }
        "default_bindshell_port" => {
            let v = expect_int(name, value)?;
            if !(0..=65535).contains(&v) {
                return Err(Error::Config(format!("invalid port: {v}")));
            }
            options.default_bindshell_port = v as u16;
        }
        "default_fileserver_port" => {
            let v = expect_int(name, value)?;
            if !(0..=65535).contains(&v) {
                return Err(Error::Config(format!("invalid port: {v}")));
            }
            options.default_fileserver_port = v as u16;
        }
        "default_interface" => options.default_interface = expect_str(name, value)?,
        "payloads" => options.payloads = expect_bool(name, value)?,
        "no_log" => options.no_log = expect_bool(name, value)?,
        "no_disk" => options.no_disk = expect_bool(name, value)?,
        "no_timestamps" => options.no_timestamps = expect_bool(name, value)?,
        "no_colored_timestamps" => options.no_colored_timestamps = expect_bool(name, value)?,
        "basedir" => {
            // Guarded path: changing the base dir mid-run only affects
            // newly created files (sessions resolve dirs at boot).
            let v = expect_str(name, value)?;
            options.basedir = std::path::PathBuf::from(v);
        }
        "max_maintain" => {
            let v = expect_int(name, value)?;
            if v <= 0 {
                return Err(Error::Args(format!("{} must be >= 1", name)));
            }
            options.max_maintain = v;
        }
        "maintain" => {
            let v = expect_int(name, value)?;
            messages.extend(options.set_maintain(v));
        }
        "max_sessions" => {
            let v = expect_int(name, value)?;
            messages.extend(options.set_max_sessions(v));
        }
        "single_session" => {
            let v = expect_bool(name, value)?;
            messages.extend(options.set_single_session(v));
        }
        "no_attach" => options.no_attach = expect_bool(name, value)?,
        "no_upgrade" => options.no_upgrade = expect_bool(name, value)?,
        "keep_history" => options.keep_history = expect_bool(name, value)?,
        "keep_bracketed_paste" => options.keep_bracketed_paste = expect_bool(name, value)?,
        "debug" => options.debug = expect_bool(name, value)?,
        "dev_mode" => options.dev_mode = expect_bool(name, value)?,
        "silent" => options.silent = expect_bool(name, value)?,
        "latency" => match value {
            Value::Float(f) => {
                if !f.is_finite() || *f < 0.0 {
                    return Err(Error::Args(format!("{} must be a finite value >= 0", name)));
                }
                options.latency = *f;
            }
            Value::Int(i) => {
                if *i < 0 {
                    return Err(Error::Args(format!("{} must be a finite value >= 0", name)));
                }
                options.latency = *i as f64;
            }
            other => return Err(type_error(name, "float", other)),
        },
        "histlength" => {
            let v = expect_int(name, value)?;
            options.histlength = v.max(0) as usize;
        }
        "timeout_short" => {
            let v = expect_int(name, value)?;
            options.timeout_short = v.max(0) as u64;
        }
        "timeout_long" => {
            let v = expect_int(name, value)?;
            options.timeout_long = v.max(0) as u64;
        }
        "max_open_files" => {
            let v = expect_int(name, value)?;
            options.max_open_files = v.max(0) as usize;
        }
        "verify_ssl_cert" => options.verify_ssl_cert = expect_bool(name, value)?,
        "proxy" => options.proxy = expect_str(name, value)?,
        "upload_chunk_size" => {
            let v = expect_int(name, value)?;
            options.upload_chunk_size = v.max(1) as usize;
        }
        "download_chunk_size" => {
            let v = expect_int(name, value)?;
            options.download_chunk_size = v.max(1) as usize;
        }
        "network_buffer_size" => {
            let v = expect_int(name, value)?;
            messages.extend(options.set_network_buffer_size(v));
        }
        "compression_level" => {
            let v = expect_int(name, value)?;
            messages.extend(options.set_compression_level(v));
        }
        "download_folder" => options.download_folder = expect_str(name, value)?,
        "escape" => {
            let Value::Dict(items) = value else {
                return Err(type_error(name, "dict", value));
            };
            let mut sequence = options.escape.sequence.clone();
            let mut key = options.escape.key.clone();
            for (k, v) in items {
                if let Some(key_name) = k.as_str() {
                    match key_name {
                        "sequence" => match v {
                            Value::Bytes(bytes) => sequence = bytes.clone(),
                            Value::Str(s) => sequence = s.as_bytes().to_vec(),
                            other => return Err(type_error("sequence", "bytes", other)),
                        },
                        "key" => key = expect_str("key", v)?,
                        _ => {}
                    }
                }
            }
            options.escape = crate::config::EscapeKey { sequence, key };
        }
        "logfile" => options.logfile = expect_str(name, value)?,
        "debug_logfile" => options.debug_logfile = expect_str(name, value)?,
        "cmd_histfile" => options.cmd_histfile = expect_str(name, value)?,
        "debug_histfile" => options.debug_histfile = expect_str(name, value)?,
        "useragent" => options.useragent = expect_str(name, value)?,
        "upload_random_suffix" => options.upload_random_suffix = expect_bool(name, value)?,
        "attach_lines" => {
            let v = expect_int(name, value)?;
            options.attach_lines = v.max(0) as usize;
        }
        "emojis" => options.emojis = expect_bool(name, value)?,
        "link_dereference" => options.link_dereference = expect_bool(name, value)?,
        "mcp" => options.mcp = expect_bool(name, value)?,
        "mcp_host" => options.mcp_host = expect_str(name, value)?,
        "mcp_port" => {
            let v = expect_int(name, value)?;
            if !(0..=65535).contains(&v) {
                return Err(Error::Config(format!("invalid port: {v}")));
            }
            options.mcp_port = v as u16;
        }
        "mcp_token" => options.mcp_token = expect_str(name, value)?,
        "no_bins" => match value {
            Value::Str(s) => options.no_bins = Options::parse_bins(s),
            Value::List(items) | Value::Tuple(items) => {
                let mut bins = Vec::new();
                for item in items {
                    bins.extend(Options::parse_bins(&expect_str(name, item)?));
                }
                options.no_bins = bins;
            }
            Value::None => options.no_bins = Vec::new(),
            other => return Err(type_error(name, "str", other)),
        },
        "ports" => {
            let mut ports = Vec::new();
            let collect = |value: &Value, ports: &mut Vec<Option<u16>>| -> Result<()> {
                match value {
                    Value::None => ports.push(None),
                    Value::Int(i) if (0..=65535).contains(i) => ports.push(Some(*i as u16)),
                    Value::Str(s) => ports.extend(Options::parse_ports(s)?),
                    Value::List(items) | Value::Tuple(items) => {
                        for item in items {
                            match item {
                                Value::Int(i) if (0..=65535).contains(i) => {
                                    ports.push(Some(*i as u16))
                                }
                                Value::Str(s) => ports.extend(Options::parse_ports(s)?),
                                other => return Err(type_error(name, "int", other)),
                            }
                        }
                    }
                    other => return Err(type_error(name, "str", other)),
                }
                Ok(())
            };
            collect(value, &mut ports)?;
            if ports.is_empty() {
                ports.push(None);
            }
            options.ports = ports;
        }
        "interface" => match value {
            Value::None => options.interface = None,
            Value::Str(s) => options.interface = Some(s.clone()),
            other => return Err(type_error(name, "str", other)),
        },
        "connect" => match value {
            Value::None => options.connect = None,
            Value::Str(s) => options.connect = Some(s.clone()),
            other => return Err(type_error(name, "str", other)),
        },
        "jump" => match value {
            Value::List(items) | Value::Tuple(items) => {
                let mut jumps = Vec::new();
                for item in items {
                    jumps.push(expect_str(name, item)?);
                }
                options.jump = jumps;
            }
            Value::Str(s) => options.jump = vec![s.clone()],
            other => return Err(type_error(name, "list", other)),
        },
        "oscp_safe" => options.oscp_safe = expect_bool(name, value)?,
        _ => return Err(Error::Config("No such option".to_string())),
    }
    Ok(messages)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_scalars() {
        assert_eq!(parse_literal("True").expect("v"), Value::Bool(true));
        assert_eq!(parse_literal("None").expect("v"), Value::None);
        assert_eq!(parse_literal("9999").expect("v"), Value::Int(9999));
        assert_eq!(
            parse_literal("'tun0'").expect("v"),
            Value::Str("tun0".to_string())
        );
        assert_eq!(parse_literal("1.5").expect("v"), Value::Float(1.5));
    }

    #[test]
    fn parses_tuple_without_parens() {
        assert_eq!(
            parse_literal("80,443,445,4444").expect("v"),
            Value::Tuple(vec![
                Value::Int(80),
                Value::Int(443),
                Value::Int(445),
                Value::Int(4444)
            ])
        );
    }

    #[test]
    fn parses_escape_dict() {
        let value = parse_literal("{'sequence':b'\\x10', 'key':'Ctrl+P'}").expect("v");
        let Value::Dict(items) = value else {
            panic!("expected dict");
        };
        assert_eq!(items[0].1, Value::Bytes(vec![0x10]));
        assert_eq!(items[1].1, Value::Str("Ctrl+P".to_string()));
    }

    #[test]
    fn sets_and_validates_options() {
        let mut opts = Options::new(false).expect("options");
        let msgs = set_option(&mut opts, "maintain", &Value::Int(9)).expect("set");
        assert!(!msgs.is_empty());
        assert_eq!(opts.maintain, 5);
        let msgs = set_option(&mut opts, "compression_level", &Value::Int(20)).expect("set");
        assert!(!msgs.is_empty());
        assert_eq!(opts.compression_level, 9);
        assert!(set_option(&mut opts, "unknown_thing", &Value::Int(1)).is_err());
        assert!(set_option(&mut opts, "no_log", &Value::Str("x".to_string())).is_err());
    }

    #[test]
    fn get_option_formats_values() {
        let opts = Options::new(false).expect("options");
        assert_eq!(get_option(&opts, "maintain").expect("get"), "1");
        assert_eq!(get_option(&opts, "no_log").expect("get"), "False");
        assert!(get_option(&opts, "nope").is_err());
    }
}
