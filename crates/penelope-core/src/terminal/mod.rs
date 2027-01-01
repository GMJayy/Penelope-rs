//! Terminal input decoding and key handling.

/// Decoded key events for the menu and line editor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Key {
    /// Printable character.
    Char(char),
    /// Enter / Return.
    Enter,
    /// Backspace (DEL or BS).
    Backspace,
    /// Tab (completion).
    Tab,
    /// Delete key.
    Delete,
    /// Escape.
    Escape,
    /// Arrow up.
    Up,
    /// Arrow down.
    Down,
    /// Arrow left.
    Left,
    /// Arrow right.
    Right,
    /// Home.
    Home,
    /// End.
    End,
    /// Ctrl-C.
    CtrlC,
    /// Ctrl-D.
    CtrlD,
    /// Ctrl-L (clear screen).
    CtrlL,
    /// Ctrl-U (clear line).
    CtrlU,
    /// Ctrl-W (delete word).
    CtrlW,
    /// Ctrl-A.
    CtrlA,
    /// Ctrl-E.
    CtrlE,
    /// Ctrl-K.
    CtrlK,
    /// F12 (default detach key).
    F12,
    /// Unrecognized escape sequence.
    Unknown(Vec<u8>),
}

/// Incremental key decoder supporting UTF-8 and common ANSI sequences.
#[derive(Debug, Default)]
pub struct KeyDecoder {
    buffer: Vec<u8>,
}

impl KeyDecoder {
    /// Create an empty decoder.
    pub fn new() -> Self {
        KeyDecoder::default()
    }

    /// Feed bytes and obtain all complete keys.
    pub fn feed(&mut self, data: &[u8]) -> Vec<Key> {
        /// Bound the pending sequence buffer; escape sequences are short.
        const MAX_SEQUENCE: usize = 64;
        self.buffer.extend_from_slice(data);
        let mut keys = Vec::new();
        loop {
            if self.buffer.is_empty() {
                break;
            }
            match self.decode_one() {
                DecodeResult::Key(key) => keys.push(key),
                DecodeResult::Incomplete => break,
                DecodeResult::Invalid => {
                    // Drop a single byte and continue.
                    self.buffer.remove(0);
                }
            }
            if self.buffer.len() > MAX_SEQUENCE {
                self.buffer.drain(..1);
            }
        }
        keys
    }

    /// Clear pending bytes.
    pub fn reset(&mut self) {
        self.buffer.clear();
    }

    fn decode_one(&mut self) -> DecodeResult {
        let first = self.buffer[0];
        match first {
            0x03 => self.take_key(1, Key::CtrlC),
            0x04 => self.take_key(1, Key::CtrlD),
            0x0c => self.take_key(1, Key::CtrlL),
            0x15 => self.take_key(1, Key::CtrlU),
            0x17 => self.take_key(1, Key::CtrlW),
            0x01 => self.take_key(1, Key::CtrlA),
            0x05 => self.take_key(1, Key::CtrlE),
            0x0b => self.take_key(1, Key::CtrlK),
            0x7f | 0x08 => self.take_key(1, Key::Backspace),
            b'\r' | b'\n' => self.take_key(1, Key::Enter),
            b'\t' => self.take_key(1, Key::Tab),
            0x1b => self.decode_escape(),
            b if b < 0x20 => {
                // Other C0 controls are ignored; the byte must still be
                // consumed or the decode loop spins forever (Ctrl-Z/R/B/P).
                self.take_key(1, Key::Unknown(vec![b]))
            }
            b if b < 0x80 => self.take_key(1, Key::Char(b as char)),
            _ => {
                let rest = &self.buffer[..];
                let expected = if first & 0xe0 == 0xc0 {
                    2
                } else if first & 0xf0 == 0xe0 {
                    3
                } else if first & 0xf8 == 0xf0 {
                    4
                } else {
                    return DecodeResult::Invalid;
                };
                if rest.len() < expected {
                    return DecodeResult::Incomplete;
                }
                match std::str::from_utf8(&rest[..expected]) {
                    Ok(s) => {
                        if let Some(c) = s.chars().next() {
                            self.buffer.drain(..expected);
                            DecodeResult::Key(Key::Char(c))
                        } else {
                            DecodeResult::Invalid
                        }
                    }
                    Err(_) => DecodeResult::Invalid,
                }
            }
        }
    }

    fn take_key(&mut self, count: usize, key: Key) -> DecodeResult {
        self.buffer.drain(..count);
        DecodeResult::Key(key)
    }

    fn decode_escape(&mut self) -> DecodeResult {
        if self.buffer.len() == 1 {
            return DecodeResult::Incomplete;
        }
        let second = self.buffer[1];
        match second {
            b'[' => self.decode_csi(),
            b'O' => {
                if self.buffer.len() < 3 {
                    return DecodeResult::Incomplete;
                }
                let third = self.buffer[2];
                let key = match third {
                    b'A' => Key::Up,
                    b'B' => Key::Down,
                    b'C' => Key::Right,
                    b'D' => Key::Left,
                    b'H' => Key::Home,
                    b'F' => Key::End,
                    _ => Key::Unknown(vec![0x1b, b'O', third]),
                };
                self.buffer.drain(..3);
                DecodeResult::Key(key)
            }
            _ => {
                // Alt+key or lone ESC: treat as Escape and keep the rest.
                self.buffer.drain(..1);
                DecodeResult::Key(Key::Escape)
            }
        }
    }

    fn decode_csi(&mut self) -> DecodeResult {
        // Find final byte 0x40..=0x7e. The cap is generous (mouse reports
        // with long parameters) and an over-cap sequence is dropped whole
        // instead of injecting its tail as typed text.
        const CSI_MAX: usize = 64;
        let mut end: Option<usize> = None;
        for (i, &b) in self.buffer.iter().enumerate().skip(2) {
            if (0x40..=0x7e).contains(&b) {
                end = Some(i);
                break;
            }
            if i > CSI_MAX {
                break;
            }
        }
        let Some(end) = end else {
            if self.buffer.len() > CSI_MAX {
                self.buffer.clear();
                return DecodeResult::Invalid;
            }
            return DecodeResult::Incomplete;
        };
        let seq = self.buffer[..=end].to_vec();
        let params = &self.buffer[2..end];
        let final_byte = self.buffer[end];
        let key = match (final_byte, params) {
            (b'A', _) => Key::Up,
            (b'B', _) => Key::Down,
            (b'C', _) => Key::Right,
            (b'D', _) => Key::Left,
            (b'H', _) | (b'~', b"1") | (b'~', b"7") => Key::Home,
            (b'F', _) | (b'~', b"4") | (b'~', b"8") => Key::End,
            (b'~', b"3") => Key::Delete,
            (b'~', b"24") => Key::F12,
            _ => Key::Unknown(seq),
        };
        self.buffer.drain(..=end);
        DecodeResult::Key(key)
    }
}

enum DecodeResult {
    Key(Key),
    Incomplete,
    Invalid,
}

#[cfg(test)]
mod tests {

    #[test]
    fn c0_controls_do_not_spin() {
        let mut dec = KeyDecoder::new();
        // Ctrl-Z Ctrl-R Ctrl-B Ctrl-P: every byte must be consumed.
        let keys = dec.feed(&[0x1a, 0x12, 0x02, 0x10, b'a']);
        assert_eq!(keys.len(), 5, "every control byte must yield one event");
        assert!(matches!(keys[0], Key::Unknown(_)));
        assert!(matches!(keys[4], Key::Char('a')));
        assert!(dec.buffer.is_empty(), "decoder buffer must be empty");
    }
    use super::*;

    #[test]
    fn decodes_printable_and_utf8() {
        let mut d = KeyDecoder::new();
        let keys = d.feed("a\u{00e9}".as_bytes());
        assert_eq!(keys, vec![Key::Char('a'), Key::Char('\u{00e9}')]);
    }

    #[test]
    fn decodes_utf8_split_across_feeds() {
        let mut d = KeyDecoder::new();
        let bytes = "\u{4e2d}".as_bytes();
        assert!(d.feed(&bytes[..2]).is_empty());
        assert_eq!(d.feed(&bytes[2..]), vec![Key::Char('\u{4e2d}')]);
    }

    #[test]
    fn decodes_control_keys() {
        let mut d = KeyDecoder::new();
        let keys = d.feed(&[0x03, 0x04, 0x7f, b'\r', b'\t']);
        assert_eq!(
            keys,
            vec![Key::CtrlC, Key::CtrlD, Key::Backspace, Key::Enter, Key::Tab]
        );
    }

    #[test]
    fn decodes_arrows_and_f12() {
        let mut d = KeyDecoder::new();
        assert_eq!(d.feed(b"\x1b[A"), vec![Key::Up]);
        assert_eq!(d.feed(b"\x1b[B"), vec![Key::Down]);
        assert_eq!(d.feed(b"\x1b[24~"), vec![Key::F12]);
        assert_eq!(d.feed(b"\x1b[3~"), vec![Key::Delete]);
    }

    #[test]
    fn handles_split_escape_sequence() {
        let mut d = KeyDecoder::new();
        assert!(d.feed(b"\x1b[").is_empty());
        assert_eq!(d.feed(b"A"), vec![Key::Up]);
    }

    #[test]
    fn alt_sequence_emits_escape_then_key() {
        let mut d = KeyDecoder::new();
        assert_eq!(d.feed(b"\x1bx"), vec![Key::Escape, Key::Char('x')]);
    }
}
