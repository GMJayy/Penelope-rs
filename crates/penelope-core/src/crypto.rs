//! Optional in-band encryption for the agent channel (TLV frames).
//!
//! Two cipher modes, negotiated automatically from the target's capabilities:
//!
//! - **AEAD (preferred)**: ChaCha20-Poly1305 (RFC 8439) when the target has
//!   `pycryptodome` or `cryptography` installed. Wire format:
//!   `u32 BE total | nonce (12) | ciphertext || tag (16)`.
//! - **Fallback**: SHA-256 counter-mode stream cipher with a truncated
//!   SHA-256 MAC (constant-time compared). Only needs `hashlib`, which ships
//!   with Python. Wire format: `u32 BE total | nonce (16) | ciphertext | tag`.
//!
//! Keys derive from PBKDF2-HMAC-SHA256(passphrase, salt, 100k) so a reused
//! passphrase does not expose raw key material and offline guessing of the
//! in-band passphrase is expensive. The host detects the agent's mode from
//! the first incoming record (tag validation) and locks it for both
//! directions.
//!
//! Scope: when `-K/--key` is set, every TLV frame between the host and the
//! embedded Python agent is encrypted once the agent deploys. Plain shell
//! sessions and plain (keyless) connections keep working unchanged; the boot
//! probes before agent deployment remain plaintext by necessity (they travel
//! through the victim's shell), and the deploy command itself carries the
//! key material in band (inherent to any in-band agent).

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use pbkdf2::pbkdf2_hmac;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// AEAD nonce size (ChaCha20-Poly1305).
pub const AEAD_NONCE_SIZE: usize = 12;
/// Fallback nonce size.
pub const NONCE_SIZE: usize = 16;
/// Fallback MAC tag size.
pub const TAG_SIZE: usize = 16;
/// AEAD tag size (Poly1305).
pub const AEAD_TAG_SIZE: usize = 16;
/// PBKDF2 iterations (target-side hashlib is C-fast; one-time cost).
pub const PBKDF2_ROUNDS: u32 = 100_000;
/// Magic marker used by encrypted frames.
pub const FRAME_MAGIC: &[u8; 4] = b"PEN1";

/// Negotiated cipher mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// ChaCha20-Poly1305 AEAD (target has a crypto library).
    Aead,
    /// SHA-256 stream + MAC (stdlib only).
    Fallback,
}

/// Key material derived from a passphrase and salt.
#[derive(Clone)]
pub struct KeySet {
    enc_key: [u8; 32],
    mac_key: [u8; 32],
}

impl KeySet {
    /// Derive keys with PBKDF2-HMAC-SHA256 (64 output bytes: enc || mac).
    pub fn new(passphrase: &str, salt: &[u8]) -> Self {
        let mut out = [0u8; 64];
        pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), salt, PBKDF2_ROUNDS, &mut out);
        let mut enc_key = [0u8; 32];
        let mut mac_key = [0u8; 32];
        enc_key.copy_from_slice(&out[..32]);
        mac_key.copy_from_slice(&out[32..]);
        Self { enc_key, mac_key }
    }

    /// Hex of `enc_key || mac_key`, for parity tests against a python oracle.
    pub fn aead_hex(&self) -> String {
        let mut all = [0u8; 64];
        all[..32].copy_from_slice(&self.enc_key);
        all[32..].copy_from_slice(&self.mac_key);
        all.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Build a one-direction cipher in `mode`.
    pub fn cipher(&self, mode: Mode) -> Cipher {
        Cipher {
            mode,
            enc_key: self.enc_key,
            mac_key: self.mac_key,
        }
    }
}

/// One-directional cipher in a negotiated mode.
#[derive(Clone)]
pub struct Cipher {
    pub mode: Mode,
    enc_key: [u8; 32],
    mac_key: [u8; 32],
}

impl Cipher {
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

    /// AEAD seal: ciphertext with the 16-byte Poly1305 tag appended. Never
    /// returns plaintext on failure (fail-closed).
    fn aead_seal(&self, nonce: &[u8; AEAD_NONCE_SIZE], frame: &[u8]) -> Option<Vec<u8>> {
        let aead = ChaCha20Poly1305::new((&self.enc_key).into());
        aead.encrypt(nonce.into(), frame).ok()
    }

    /// AEAD open: verify the Poly1305 tag and return the plaintext.
    fn aead_open(&self, nonce: &[u8; AEAD_NONCE_SIZE], ct: &[u8]) -> Option<Vec<u8>> {
        let aead = ChaCha20Poly1305::new((&self.enc_key).into());
        aead.decrypt(nonce.into(), ct).ok()
    }

    /// Encrypt one TLV frame into a framed wire record (nonce generated
    /// internally from the OS CSPRNG).
    pub fn encrypt_frame(&self, frame: &[u8]) -> Vec<u8> {
        match self.mode {
            Mode::Aead => {
                let mut nonce = [0u8; AEAD_NONCE_SIZE];
                if crate::util::fill_random(&mut nonce).is_err() {
                    return Vec::new();
                }
                let Some(ct) = self.aead_seal(&nonce, frame) else {
                    return Vec::new();
                };
                let total = (AEAD_NONCE_SIZE + ct.len()) as u32;
                let mut out = Vec::with_capacity(4 + total as usize);
                out.extend_from_slice(&total.to_be_bytes());
                out.extend_from_slice(&nonce);
                out.extend_from_slice(&ct);
                out
            }
            Mode::Fallback => {
                let mut nonce = [0u8; NONCE_SIZE];
                if crate::util::fill_random(&mut nonce).is_err() {
                    return Vec::new();
                }
                let mut ct = frame.to_vec();
                self.crypt(&nonce, &mut ct);
                let mut h = Sha256::new();
                h.update(self.mac_key);
                h.update(nonce);
                h.update(&ct);
                let tag = h.finalize();
                let total = (NONCE_SIZE + ct.len() + TAG_SIZE) as u32;
                let mut out = Vec::with_capacity(4 + total as usize);
                out.extend_from_slice(&total.to_be_bytes());
                out.extend_from_slice(&nonce);
                out.extend_from_slice(&ct);
                out.extend_from_slice(&tag[..TAG_SIZE]);
                out
            }
        }
    }

    /// Decrypt one framed wire record (without the 4-byte length prefix)
    /// back into a TLV frame.
    pub fn decrypt_frame(&self, record: &[u8]) -> Option<Vec<u8>> {
        match self.mode {
            Mode::Aead => {
                if record.len() < AEAD_NONCE_SIZE + AEAD_TAG_SIZE {
                    return None;
                }
                let nonce = &record[..AEAD_NONCE_SIZE];
                let ct = &record[AEAD_NONCE_SIZE..];
                let mut nonce_arr = [0u8; AEAD_NONCE_SIZE];
                nonce_arr.copy_from_slice(nonce);
                self.aead_open(&nonce_arr, ct)
            }
            Mode::Fallback => {
                if record.len() < NONCE_SIZE + TAG_SIZE {
                    return None;
                }
                let nonce = &record[..NONCE_SIZE];
                let ct = &record[NONCE_SIZE..record.len() - TAG_SIZE];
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
    }
}

/// Streaming decoder for framed encrypted records from the wire. The mode is
/// negotiated from the first record (AEAD tried first) and locked.
#[derive(Default)]
pub struct FrameDecoder {
    buf: Vec<u8>,
    /// Negotiated mode (None until the first record authenticates).
    pub mode: Option<Mode>,
}

impl FrameDecoder {
    /// Feed raw socket bytes; returns fully decrypted frames in order.
    pub fn feed(&mut self, keys: &KeySet, data: &[u8]) -> Vec<Vec<u8>> {
        self.buf.extend_from_slice(data);
        let mut frames = Vec::new();
        loop {
            if self.buf.len() < 4 {
                break;
            }
            let total =
                u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
            // AEAD minimum (nonce+tag = 28) bounds both modes' records.
            if !(AEAD_NONCE_SIZE + AEAD_TAG_SIZE..=4 * 1024 * 1024).contains(&total) {
                // Desynchronized or hostile stream; drop everything.
                self.buf.clear();
                break;
            }
            if self.buf.len() < 4 + total {
                break;
            }
            let record: Vec<u8> = self.buf.drain(..4 + total).collect();
            let frame = match self.mode {
                Some(mode) => keys.cipher(mode).decrypt_frame(&record[4..]),
                None => {
                    // Negotiate: AEAD first, fallback second.
                    let aead = keys.cipher(Mode::Aead).decrypt_frame(&record[4..]);
                    if let Some(f) = aead {
                        self.mode = Some(Mode::Aead);
                        Some(f)
                    } else {
                        let fb = keys.cipher(Mode::Fallback).decrypt_frame(&record[4..]);
                        if fb.is_some() {
                            self.mode = Some(Mode::Fallback);
                        }
                        fb
                    }
                }
            };
            if let Some(frame) = frame {
                frames.push(frame);
            } else if self.mode.is_some() {
                // MAC failure on an established mode: desync. Dropping the
                // buffer cannot un-corrupt the stream, but it prevents the
                // session from wedging until timeout (and writing .noagent).
                self.buf.clear();
                break;
            } else {
                // Neither mode authenticated; drop and continue scanning.
                self.buf.clear();
                break;
            }
        }
        frames
    }
}

/// Build the Python cipher snippet embedded in the agent when a key is set.
/// `salt_literal` / `pass_literal` are Python bytes literals (e.g. `b'..'`)
/// emitted by the host; they are defined FIRST so the PBKDF2 derivation works
/// and the keys match the host `KeySet` exactly.
/// The agent prefers a real AEAD library (cryptography / pycryptodome) and
/// falls back to the stdlib-only cipher; the host auto-detects the mode.
pub fn python_cipher_src(salt_literal: &str, pass_literal: &str) -> String {
    format!(
        r#"
import hmac

def _sha(data):
    return hashlib.sha256(data).digest()

# PBKDF2-HMAC-SHA256, 64 output bytes: ENC_KEY || MAC_KEY (must match host).
# PASS and SALT are bytes already (no .encode()).
# C7: pbkdf2_hmac needs Python 2.7.8+/3.4+; fail loudly on older runtimes.
if not hasattr(hashlib, 'pbkdf2_hmac'):
    sys.stderr.write('penelope agent encryption requires Python 2.7.8+ or 3.4+\n')
    os._exit(3)
SALT = {salt_literal}
PASS = {pass_literal}
_derived = hashlib.pbkdf2_hmac('sha256', PASS, SALT, 100000, 64)
ENC_KEY = _derived[:32]
MAC_KEY = _derived[32:]
"#
    ) + r#"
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

def _fb_enc(frame):
    nonce = os.urandom(16)
    ct = _crypt(ENC_KEY, nonce, frame)
    tag = _sha(MAC_KEY + nonce + ct)[:16]
    total = len(nonce) + len(ct) + len(tag)
    return struct.pack('!I', total) + nonce + ct + tag

def _fb_dec(record):
    if len(record) < 32:
        return None
    nonce = record[:16]
    ct = record[16:-16]
    tag = record[-16:]
    if not hmac.compare_digest(_sha(MAC_KEY + nonce + ct)[:16], tag):
        return None
    return _crypt(ENC_KEY, nonce, ct)

# Prefer a real AEAD library; fall back to the stdlib cipher.
try:
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305 as _CC
    _aead = _CC(ENC_KEY)
    def enc_frame(frame):
        nonce = os.urandom(12)
        ct = _aead.encrypt(nonce, frame, None)
        total = len(nonce) + len(ct)
        return struct.pack('!I', total) + nonce + ct
    def dec_frame(record):
        if len(record) < 12 + 16:
            return None
        try:
            return _aead.decrypt(record[:12], record[12:], None)
        except Exception:
            return None
except Exception:
    try:
        from Crypto.Cipher import ChaCha20_Poly1305 as _CC
        def enc_frame(frame):
            nonce = os.urandom(12)
            c = _CC.new(key=ENC_KEY, nonce=nonce)
            ct, _tag = c.encrypt_and_digest(frame)
            total = len(nonce) + len(ct) + len(_tag)
            return struct.pack('!I', total) + nonce + ct + _tag
        def dec_frame(record):
            if len(record) < 12 + 16:
                return None
            try:
                c = _CC.new(key=ENC_KEY, nonce=record[:12])
                return c.decrypt_and_verify(record[12:-16], record[-16:])
            except Exception:
                return None
    except Exception:
        enc_frame = _fb_enc
        dec_frame = _fb_dec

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
        if total < 28 or total > 4194304:
            return None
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
    fn aead_roundtrip_frame() {
        let keys = KeySet::new("secret", b"salt-salt-salt-s");
        let c = keys.cipher(Mode::Aead);
        let frame = b"\x01\x00\x05hello";
        let wire = c.encrypt_frame(frame);
        assert_eq!(wire.len(), 4 + 12 + frame.len() + 16);
        assert_eq!(
            c.decrypt_frame(&wire[4..]).as_deref(),
            Some(frame.as_slice())
        );
        // Fallback mode keys authenticate a different record set.
        let fb = keys.cipher(Mode::Fallback);
        assert!(fb.decrypt_frame(&wire[4..]).is_none());
    }

    #[test]
    fn fallback_roundtrip_frame() {
        let keys = KeySet::new("secret", b"salt-salt-salt-s");
        let c = keys.cipher(Mode::Fallback);
        let frame = b"\x01\x00\x05hello";
        let wire = c.encrypt_frame(frame);
        assert_eq!(wire.len(), 4 + 16 + frame.len() + 16);
        assert_eq!(
            c.decrypt_frame(&wire[4..]).as_deref(),
            Some(frame.as_slice())
        );
    }

    #[test]
    fn decoder_negotiates_mode_from_first_record() {
        let keys = KeySet::new("pw", b"salt");
        let mut d = FrameDecoder::default();
        let aead_wire = keys.cipher(Mode::Aead).encrypt_frame(b"AAA");
        let frames = d.feed(&keys, &aead_wire);
        assert_eq!(frames, vec![b"AAA".to_vec()]);
        assert_eq!(d.mode, Some(Mode::Aead));
        // Subsequent records use the locked mode.
        let next = d.feed(&keys, &keys.cipher(Mode::Aead).encrypt_frame(b"B"));
        assert_eq!(next, vec![b"B".to_vec()]);
    }

    #[test]
    fn decoder_negotiates_fallback_mode() {
        let keys = KeySet::new("pw", b"salt");
        let mut d = FrameDecoder::default();
        let wire = keys.cipher(Mode::Fallback).encrypt_frame(b"AAA");
        let frames = d.feed(&keys, &wire);
        assert_eq!(frames, vec![b"AAA".to_vec()]);
        assert_eq!(d.mode, Some(Mode::Fallback));
    }

    #[test]
    fn wrong_key_fails_mac() {
        let keys = KeySet::new("secret", b"salt");
        let other = KeySet::new("wrong", b"salt");
        let wire = keys.cipher(Mode::Aead).encrypt_frame(b"data");
        assert!(other.cipher(Mode::Aead).decrypt_frame(&wire[4..]).is_none());
        let fb_wire = keys.cipher(Mode::Fallback).encrypt_frame(b"data");
        assert!(other
            .cipher(Mode::Fallback)
            .decrypt_frame(&fb_wire[4..])
            .is_none());
    }

    #[test]
    fn pbkdf2_deterministic_and_slow() {
        let a = KeySet::new("same", b"same");
        let b = KeySet::new("same", b"same");
        assert_eq!(a.cipher(Mode::Aead).enc_key, b.cipher(Mode::Aead).enc_key);
        let wire = a.cipher(Mode::Fallback).encrypt_frame(b"x");
        assert!(b.cipher(Mode::Fallback).decrypt_frame(&wire[4..]).is_some());
    }

    #[test]
    fn decoder_reassembles_split_records() {
        let keys = KeySet::new("pw", b"salt");
        let mut d = FrameDecoder::default();
        let w1 = keys.cipher(Mode::Aead).encrypt_frame(b"AAA");
        let w2 = keys.cipher(Mode::Aead).encrypt_frame(b"BBBB");
        let mut wire = Vec::new();
        wire.extend_from_slice(&w1);
        wire.extend_from_slice(&w2);
        let mut frames = Vec::new();
        frames.extend(d.feed(&keys, &wire[..10]));
        assert!(frames.is_empty());
        frames.extend(d.feed(&keys, &wire[10..]));
        assert_eq!(frames, vec![b"AAA".to_vec(), b"BBBB".to_vec()]);
    }

    #[test]
    fn python_kdf_matches_host_keyset() {
        // The real parity guard: python's pbkdf2_hmac output must equal the
        // host KeySet keys, and the emitted header must exec cleanly.
        let Ok(output) = std::process::Command::new("python3")
            .arg("-c")
            .arg(
                "import hashlib;\
print(hashlib.pbkdf2_hmac('sha256', b'pw', b'salt-salt-16b!!', 100000, 64).hex())",
            )
            .output()
        else {
            return;
        };
        if !output.status.success() {
            return;
        }
        let hex = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let keys = KeySet::new("pw", b"salt-salt-16b!!");
        assert_eq!(keys.aead_hex(), hex, "host KeySet must equal python KDF");
        // The cipher header must exec without NameError/AttributeError.
        let header = python_cipher_src("b'salt-salt-16b!!'", "b'pw'");
        let script = format!(
            "import hashlib, hmac, os, struct\n{header}\nprint('OK' if len(ENC_KEY) == 32 and len(MAC_KEY) == 32 else 'BAD')"
        );
        let exec = std::process::Command::new("python3")
            .arg("-c")
            .arg(&script)
            .output()
            .expect("spawn python");
        assert!(
            exec.status.success() && String::from_utf8_lossy(&exec.stdout).trim() == "OK",
            "cipher header exec failed: {} {}",
            String::from_utf8_lossy(&exec.stdout),
            String::from_utf8_lossy(&exec.stderr)
        );
    }

    #[test]
    fn python_snippet_has_aead_and_fallback() {
        let src = python_cipher_src("b'salt'", "b'pass'");
        assert!(src.contains("ChaCha20Poly1305"));
        assert!(src.contains("pbkdf2_hmac"));
        assert!(src.contains("def enc_frame"));
        assert!(src.contains("def dec_frame"));
        // SALT/PASS are defined BEFORE the derivation that uses them.
        let salt_pos = src.find("SALT = b'salt'").expect("salt def");
        let pass_pos = src.find("PASS = b'pass'").expect("pass def");
        let kdf_pos = src.find("_derived = hashlib.pbkdf2_hmac").expect("kdf");
        assert!(
            salt_pos < kdf_pos && pass_pos < kdf_pos,
            "SALT/PASS must precede the KDF"
        );
        // PASS is used as raw bytes (no .encode()).
        assert!(!src.contains("PASS.encode()"));
    }
}
