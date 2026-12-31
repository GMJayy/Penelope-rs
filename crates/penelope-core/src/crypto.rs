//! Optional in-band encryption for the agent channel (TLV frames).
//!
//! Cipher: a SHA-256 based stream cipher (counter-mode PRF keystream) with a
//! truncated SHA-256 MAC. It only needs `hashlib` on the target (C speed, no
//! third-party packages), which is why it is not a standard AEAD construction.
//! Frame wire format: `u32 BE total | nonce (16) | ciphertext | tag (16)`
//! where `total = 16 + ct.len() + 16`.
//!
//! Scope: when `-K/--key` is set, every TLV frame between the host and the
//! embedded Python agent is encrypted once the agent deploys. Plain shell
//! sessions and plain (keyless) connections keep working unchanged; the boot
//! probes before agent deployment remain plaintext by necessity (they travel
//! through the victim's shell), and the deploy command itself carries the key
//! material in band.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Nonce size per frame.
pub const NONCE_SIZE: usize = 16;
/// MAC tag size per frame.
pub const TAG_SIZE: usize = 16;
/// Magic marker used by encrypted frames.
pub const FRAME_MAGIC: &[u8; 4] = b"PEN1";

/// One-directional cipher context derived from a passphrase and salt.
#[derive(Clone)]
pub struct Cipher {
    enc_key: [u8; 32],
    mac_key: [u8; 32],
}

impl Cipher {
    /// Derive the encryption and MAC keys from a passphrase and salt.
    pub fn new(passphrase: &str, salt: &[u8]) -> Self {
        let mut h = Sha256::new();
        h.update(b"penelope-enc-v1");
        h.update(salt);
        h.update(passphrase.as_bytes());
        let enc_key: [u8; 32] = h.finalize().into();
        let mut h = Sha256::new();
        h.update(b"penelope-mac-v1");
        h.update(salt);
        h.update(passphrase.as_bytes());
        let mac_key: [u8; 32] = h.finalize().into();
        Self { enc_key, mac_key }
    }

    /// XOR `data` with the SHA-256 counter-mode keystream for `nonce`.
    fn crypt(&self, nonce: &[u8], data: &mut [u8]) {
        let mut counter: u64 = 0;
        let mut block = [0u8; 32];
        for (i, byte) in data.iter_mut().enumerate() {
            let off = i % 32;
            if off == 0 {
                let mut h = Sha256::new();
                h.update(self.enc_key);
                h.update(nonce);
                h.update(counter.to_be_bytes());
                block = h.finalize().into();
                counter += 1;
            }
            *byte ^= block[off];
        }
    }

    /// Encrypt one TLV frame into a framed wire record.
    pub fn encrypt_frame(&self, frame: &[u8], nonce: &[u8; NONCE_SIZE]) -> Vec<u8> {
        let mut ct = frame.to_vec();
        self.crypt(nonce, &mut ct);
        let mut h = Sha256::new();
        h.update(self.mac_key);
        h.update(nonce);
        h.update(&ct);
        let tag = h.finalize();
        let total = (NONCE_SIZE + ct.len() + TAG_SIZE) as u32;
        let mut out = Vec::with_capacity(4 + total as usize);
        out.extend_from_slice(&total.to_be_bytes());
        out.extend_from_slice(nonce);
        out.extend_from_slice(&ct);
        out.extend_from_slice(&tag[..TAG_SIZE]);
        out
    }

    /// Decrypt one framed wire record back into a TLV frame.
    pub fn decrypt_frame(&self, record: &[u8]) -> Option<Vec<u8>> {
        if record.len() < 4 + NONCE_SIZE + TAG_SIZE {
            return None;
        }
        let nonce = &record[4..4 + NONCE_SIZE];
        let ct = &record[4 + NONCE_SIZE..record.len() - TAG_SIZE];
        let tag = &record[record.len() - TAG_SIZE..];
        let mut h = Sha256::new();
        h.update(self.mac_key);
        h.update(nonce);
        h.update(ct);
        let expect = h.finalize();
        if !bool::from(expect[..TAG_SIZE].ct_eq(tag)) {
            return None;
        }
        let mut plain = ct.to_vec();
        let mut nonce_arr = [0u8; NONCE_SIZE];
        nonce_arr.copy_from_slice(nonce);
        self.crypt(&nonce_arr, &mut plain);
        Some(plain)
    }
}

/// Streaming decoder for framed encrypted records from the wire.
#[derive(Default)]
pub struct FrameDecoder {
    buf: Vec<u8>,
}

impl FrameDecoder {
    /// Feed raw socket bytes; returns fully decrypted frames in order.
    pub fn feed(&mut self, cipher: &Cipher, data: &[u8]) -> Vec<Vec<u8>> {
        self.buf.extend_from_slice(data);
        let mut frames = Vec::new();
        loop {
            if self.buf.len() < 4 {
                break;
            }
            let total =
                u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
            if !(NONCE_SIZE + TAG_SIZE..=4 * 1024 * 1024).contains(&total) {
                // Desynchronized or hostile stream; drop everything.
                self.buf.clear();
                break;
            }
            if self.buf.len() < 4 + total {
                break;
            }
            let record: Vec<u8> = self.buf.drain(..4 + total).collect();
            if let Some(frame) = cipher.decrypt_frame(&record) {
                frames.push(frame);
            } else {
                // MAC failure: drop the frame; the session will desync and the
                // operator can see it.
                break;
            }
        }
        frames
    }
}

/// Build the Python cipher snippet embedded in the agent when a key is set.
pub fn python_cipher_src() -> &'static str {
    r#"
import hmac

def _sha(data):
    return hashlib.sha256(data).digest()

def _prf(enc_key, nonce, counter):
    return bytearray(_sha(enc_key + nonce + struct.pack('!Q', counter)))

def _crypt(enc_key, nonce, data):
    out = bytearray(data)
    counter = 0
    block = bytearray()
    for i in range(len(out)):
        off = i % 32
        if off == 0:
            block = _prf(enc_key, nonce, counter)
            counter += 1
        out[i] ^= block[off]
    return bytes(out)

def enc_frame(frame):
    nonce = os.urandom(16)
    ct = _crypt(ENC_KEY, nonce, frame)
    tag = _sha(MAC_KEY + nonce + ct)[:16]
    total = len(nonce) + len(ct) + len(tag)
    return struct.pack('!I', total) + nonce + ct + tag

def dec_frame(record):
    if len(record) < 32:
        return None
    nonce = record[:16]
    ct = record[16:-16]
    tag = record[-16:]
    if not hmac.compare_digest(_sha(MAC_KEY + nonce + ct)[:16], tag):
        return None
    return _crypt(ENC_KEY, nonce, ct)

class _EncReader:
    def __init__(self, sock):
        self.sock = sock
        self.buf = b''
    def read_frame(self):
        while len(self.buf) < 4:
            chunk = self.sock.recv(4096)
            if not chunk:
                return None
            self.buf += chunk
        total = struct.unpack('!I', self.buf[:4])[0]
        while len(self.buf) < 4 + total:
            chunk = self.sock.recv(4096)
            if not chunk:
                return None
            self.buf += chunk
        record = self.buf[4:4 + total]
        self.buf = self.buf[4 + total:]
        return dec_frame(record)
"#
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_frame() {
        let c = Cipher::new("secret", b"salt-salt-salt-s");
        let frame = b"\x01\x00\x05hello";
        let wire = c.encrypt_frame(frame, &[7u8; 16]);
        assert_eq!(wire.len(), 4 + 16 + frame.len() + 16);
        let plain = c.decrypt_frame(&wire).expect("decrypt");
        assert_eq!(plain, frame);
    }

    #[test]
    fn wrong_key_fails_mac() {
        let c = Cipher::new("secret", b"salt");
        let other = Cipher::new("wrong", b"salt");
        let wire = c.encrypt_frame(b"data", &[1u8; 16]);
        assert!(other.decrypt_frame(&wire).is_none());
    }

    #[test]
    fn decoder_reassembles_split_records() {
        let c = Cipher::new("pw", b"salt");
        let mut d = FrameDecoder::default();
        let w1 = c.encrypt_frame(b"AAA", &[1u8; 16]);
        let w2 = c.encrypt_frame(b"BBBB", &[2u8; 16]);
        let mut wire = Vec::new();
        wire.extend_from_slice(&w1);
        wire.extend_from_slice(&w2);
        let mut frames = Vec::new();
        frames.extend(d.feed(&c, &wire[..10]));
        assert!(frames.is_empty());
        frames.extend(d.feed(&c, &wire[10..]));
        assert_eq!(frames, vec![b"AAA".to_vec(), b"BBBB".to_vec()]);
    }

    #[test]
    fn python_snippet_compiles_shapes() {
        let src = python_cipher_src();
        assert!(src.contains("def enc_frame"));
        assert!(src.contains("def dec_frame"));
    }

    #[test]
    fn rust_python_cipher_roundtrip() {
        use std::process::Command;
        if Command::new("python3").arg("--version").output().is_err() {
            return;
        }
        let pass = "p@ss'phrase\"\\123";
        let salt = [
            0x01u8, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0, 1, 2, 3, 4, 5, 6, 7,
        ];
        let cipher = Cipher::new(pass, &salt);
        let msg = b"\x01\x00\x05hello";
        let wire = cipher.encrypt_frame(msg, &[9u8; NONCE_SIZE]);
        let wire_hex: String = wire.iter().map(|b| format!("{:02x}", b)).collect();
        let salt_hex: String = salt.iter().map(|b| format!("{:02x}", b)).collect();
        let pass_hex: String = pass
            .as_bytes()
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect();
        let script = format!(
            "import hashlib, os, struct\n{}\nSALT = bytes.fromhex('{}')\nPASS = bytes.fromhex('{}')\nENC_KEY = _sha(b'penelope-enc-v1' + SALT + PASS)\nMAC_KEY = _sha(b'penelope-mac-v1' + SALT + PASS)\nwire = bytes.fromhex('{}')\ntotal = struct.unpack('!I', wire[:4])[0]\nplain = dec_frame(wire[4:4 + total])\nassert plain == b'\\x01\\x00\\x05hello', repr(plain)\nprint(enc_frame(plain).hex())\n",
            python_cipher_src(),
            salt_hex,
            pass_hex,
            wire_hex,
        );
        let out = Command::new("python3")
            .arg("-c")
            .arg(&script)
            .output()
            .expect("python3");
        assert!(
            out.status.success(),
            "python3 failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let py_hex = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let py_wire: Vec<u8> = (0..py_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&py_hex[i..i + 2], 16).expect("hex"))
            .collect();
        let mut decoder = FrameDecoder::default();
        let decoded = decoder.feed(&cipher, &py_wire);
        assert_eq!(decoded, vec![msg.to_vec()]);
    }
}
