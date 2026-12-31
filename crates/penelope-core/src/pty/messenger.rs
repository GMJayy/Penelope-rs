//! Wire protocol used between the Rust host and the Python target agent.
//!
//! Frame layout (all integers big-endian):
//! `u16 length` (includes the 1-byte type), `u8 type`, payload.
//! Stream identifiers are 2-byte values (`!H`).

use crate::error::{Error, Result};

/// Frame type: PTY shell data.
pub const SHELL: u8 = 1;
/// Frame type: terminal resize (`u16 rows, u16 cols`).
pub const RESIZE: u8 = 2;
/// Frame type: execute command with three stream ids.
pub const EXEC: u8 = 3;
/// Frame type: stream data (`2-byte stream id + payload`).
pub const STREAM: u8 = 4;

/// Size of a stream identifier in bytes.
pub const STREAM_BYTES: usize = 2;

/// Maximum frame payload.
pub const MAX_PAYLOAD: usize = (1 << 16) - 2;

/// Maximum complete frame size including the 2-byte length prefix.
pub const MAX_FRAME: usize = MAX_PAYLOAD + 3;

/// Streaming frame decoder.
#[derive(Debug, Default)]
pub struct Messenger {
    buffer: Vec<u8>,
}

/// One decoded frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Frame type constant.
    pub kind: u8,
    /// Frame payload.
    pub data: Vec<u8>,
}

/// Encode one frame.
pub fn encode(kind: u8, data: &[u8]) -> Result<Vec<u8>> {
    if data.len() > MAX_PAYLOAD {
        return Err(Error::Protocol(format!(
            "Messenger frame payload too large: {} > {} bytes",
            data.len(),
            MAX_PAYLOAD
        )));
    }
    let len = (data.len() + 1) as u16;
    let mut out = Vec::with_capacity(data.len() + 3);
    out.extend_from_slice(&len.to_be_bytes());
    out.push(kind);
    out.extend_from_slice(data);
    Ok(out)
}

/// Encode a shell data frame.
pub fn shell_frame(data: &[u8]) -> Result<Vec<u8>> {
    encode(SHELL, data)
}

/// Encode a resize frame.
pub fn resize_frame(rows: u16, cols: u16) -> Result<Vec<u8>> {
    let mut data = Vec::with_capacity(4);
    data.extend_from_slice(&rows.to_be_bytes());
    data.extend_from_slice(&cols.to_be_bytes());
    encode(RESIZE, &data)
}

/// Encode an EXEC frame. `kind` is `b'S'` (shell) or `b'P'` (python).
pub fn exec_frame(
    kind: u8,
    stdin_id: [u8; STREAM_BYTES],
    stdout_id: [u8; STREAM_BYTES],
    stderr_id: [u8; STREAM_BYTES],
    cmd: &[u8],
) -> Result<Vec<u8>> {
    let mut data = Vec::with_capacity(1 + 3 * STREAM_BYTES + cmd.len());
    data.push(kind);
    data.extend_from_slice(&stdin_id);
    data.extend_from_slice(&stdout_id);
    data.extend_from_slice(&stderr_id);
    data.extend_from_slice(cmd);
    encode(EXEC, &data)
}

/// Encode a STREAM frame.
pub fn stream_frame(id: [u8; STREAM_BYTES], data: &[u8]) -> Result<Vec<u8>> {
    let mut payload = Vec::with_capacity(STREAM_BYTES + data.len());
    payload.extend_from_slice(&id);
    payload.extend_from_slice(data);
    encode(STREAM, &payload)
}

/// Format a stream id as big-endian bytes.
pub fn stream_id_bytes(id: u16) -> [u8; STREAM_BYTES] {
    id.to_be_bytes()
}

impl Messenger {
    /// Create an empty decoder.
    pub fn new() -> Self {
        Messenger { buffer: Vec::new() }
    }

    /// Feed bytes and obtain all complete frames.
    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<Frame>> {
        /// Never allow the partial buffer to grow beyond a few frames.
        const BUFFER_CAP: usize = MAX_FRAME * 4;
        if self.buffer.len().saturating_add(data.len()) > BUFFER_CAP {
            return Err(Error::Protocol(
                "TLV input buffer limit exceeded".to_string(),
            ));
        }
        self.buffer.extend_from_slice(data);
        let mut frames = Vec::new();
        loop {
            if self.buffer.len() < 2 {
                break;
            }
            let len = u16::from_be_bytes([self.buffer[0], self.buffer[1]]) as usize;
            if len == 0 {
                return Err(Error::Protocol("invalid TLV frame length 0".to_string()));
            }
            let total = 2 + len;
            if self.buffer.len() < total {
                break;
            }
            let kind = self.buffer[2];
            let data = self.buffer[3..total].to_vec();
            frames.push(Frame { kind, data });
            self.buffer.drain(..total);
        }
        Ok(frames)
    }

    /// Remove all pending bytes (used when switching protocol modes).
    pub fn reset(&mut self) {
        self.buffer.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_decodes_frames() {
        let frame = shell_frame(b"hello").expect("frame");
        assert_eq!(&frame[0..2], &[0x00, 0x06]);
        assert_eq!(frame[2], SHELL);
        let mut decoder = Messenger::new();
        let frames = decoder.feed(&frame).expect("decode");
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].kind, SHELL);
        assert_eq!(frames[0].data, b"hello");
    }

    #[test]
    fn handles_partial_feeds() {
        let frame = shell_frame(b"abcdef").expect("frame");
        let mut decoder = Messenger::new();
        assert!(decoder.feed(&frame[..2]).expect("decode").is_empty());
        assert!(decoder.feed(&frame[2..5]).expect("decode").is_empty());
        let frames = decoder.feed(&frame[5..]).expect("decode");
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].data, b"abcdef");
    }

    #[test]
    fn decodes_multiple_frames_in_one_feed() {
        let mut bytes = shell_frame(b"one").expect("frame");
        bytes.extend_from_slice(&resize_frame(24, 80).expect("frame"));
        bytes.extend_from_slice(&stream_frame([0, 7], b"out").expect("frame"));
        let mut decoder = Messenger::new();
        let frames = decoder.feed(&bytes).expect("decode");
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[1].kind, RESIZE);
        assert_eq!(frames[1].data, vec![0, 24, 0, 80]);
        assert_eq!(frames[2].kind, STREAM);
        assert_eq!(frames[2].data, b"\x00\x07out");
    }

    #[test]
    fn exec_frame_layout_matches_python() {
        let frame = exec_frame(b'S', [0, 1], [0, 2], [0, 3], b"id").expect("frame");
        let len = u16::from_be_bytes([frame[0], frame[1]]) as usize;
        assert_eq!(len, frame.len() - 2);
        assert_eq!(frame[2], EXEC);
        assert_eq!(&frame[3..12], b"S\x00\x01\x00\x02\x00\x03id");
    }

    #[test]
    fn rejects_oversized_payload() {
        let data = vec![0u8; MAX_PAYLOAD + 1];
        assert!(encode(SHELL, &data).is_err());
    }

    #[test]
    fn bounds_partial_buffer() {
        let mut decoder = Messenger::new();
        let mut err = false;
        for _ in 0..10 {
            if decoder.feed(&vec![0u8; MAX_FRAME]).is_err() {
                err = true;
                break;
            }
        }
        assert!(err);
    }

    #[test]
    fn rejects_zero_length_frame() {
        let mut decoder = Messenger::new();
        assert!(decoder.feed(&[0, 0, 1]).is_err());
    }
}
