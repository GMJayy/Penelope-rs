# HANDOFF — Penelope-RS working context

This file is the handoff note for any AI agent or developer continuing this
repository. Read it fully before making changes; it records state, decisions,
and traps that caused real bugs before. Do not delete or rewrite it without
preserving its facts.

## State at handoff (all pushed, main == origin/main)

Verified green: `cargo fmt --check`, `clippy -D warnings` (0 warnings),
`cargo test --workspace` (124 unit + 6 integration + doctests pass),
`cargo build --workspace --release`. Commits of record (newest first):

1. `eab247f` feat(R3): TLS transport for staged agents
2. `dcdda63` docs: R1 in COMPARISON roadmap, R3 scope
3. `185610a` feat(R1): native staged agent with PENAGENT1 adoption
4. `db54474` fix: 13 runtime bugs found during live testing
5. `f493888` feat: AEAD encryption, readline line editing, streaming downloads,
   chunked uploads; COMPARISON.md (Meterpreter comparison + R1-R8 roadmap)

CI: `.github/workflows/ci.yml` runs fmt/clippy/test on ubuntu, macos, windows
(maintained by the repo owner). `release.yml` builds releases.

## Architecture essentials

- Workspace: `crates/penelope-core` (library, all logic), `crates/penelope-cli`
  (thin `penelope` binary), `crates/penelope-agent` (native staged agent,
  Unix-only). AGENTS.md documents module responsibilities and conventions
  (ASCII output, no emoji, no unwrap outside tests, cfg-gate Unix/Windows).
- Event loop: single-threaded mio (`core.rs`). Sessions are taken out of the
  `sessions` map while processing (`take_session`/`put_session`). Anything that
  must run "after boot" is deferred via `Session::pending_ready` and fired in
  `put_session` — do NOT call `App::on_session_ready` directly from a session;
  it is a no-op while the session is out of the map (this was bug #4).
- `App::run()` delegates to `App::step()`; all per-loop work (signals, stdin
  poll, signal sampling, stale-escape flush, deferred server stops) lives in
  `step()`. Never add per-loop work to only one of them.
- Stdin (Unix) is poll(2)-driven with a blocking fd. Do NOT set O_NONBLOCK on
  fd 0 — it leaks to stdout through the shared open file description and
  silently truncates output (bug #5).
- Session socket type is `net::tls::Transport` (plain or rustls). The TLS
  handshake is driven manually inside `Transport::read/write`; mio registration
  uses `Transport::register/reregister/deregister` (via `SourceFd` on the
  inner socket). Do not `try_clone` mio streams; use `net::tls::to_std_stream`
  (dup + drop original).
- Agent channel encryption (`-K/--key`): ChaCha20-Poly1305 AEAD preferred
  (host: `crypto.rs` KeySet/FrameDecoder with mode negotiation from the first
  authenticated record; Python agent: `python_cipher_src()` with
  cryptography/pycryptodome, stdlib fallback), keys from PBKDF2-HMAC-SHA256
  (100k) over passphrase + per-session salt. Wire record:
  `u32 BE total | nonce(12) | ct||tag(16)` for AEAD,
  `u32 | nonce(16) | ct | tag(16)` for the fallback. `decrypt_frame` receives
  the record WITHOUT the 4-byte length prefix (host and agent must agree).
- Native agent protocol: plaintext banner `PENAGENT1` (9 bytes), then TLV
  frames (AEAD-wrapped when deployed with `-K`). Host adoption happens in
  `Session::process_incoming` pending branch -> `adopt_native_agent`, which
  skips all boot probes. TLV: `u16 BE len (includes type byte) | type | data`,
  types SHELL=1 RESIZE=2 EXEC=3 STREAM=4, max payload 65534. Frame scanners
  (host `try_finish_deploy`, agent `Messenger::feed`) MUST scan past
  incomplete header-shaped candidates; breaking out of the scan on an
  incomplete candidate caused deploy hangs twice (bugs #7/#12 class).
- TLS transport is for STAGED agents only. The in-band Python agent cannot be
  TLS (its channel is the victim's own shell; plaintext from byte zero).
  Do not "fix" the Python agent to use TLS.

## Traps that already bit us

1. UTF-8 BOM in `pty/assets/*.py` made `include_str!` payloads fail with
   Python `SyntaxError: U+FEFF` on every Unix target, which also wrote
   `.noagent` markers that poisoned later sessions. Guards: `agent_source`
   strips a leading BOM; tests `agent_source_has_no_bom` and
   `agent_source_compiles_with_python` (runs real python3) must keep passing.
   The repo owner must delete `~/.penelope/sessions/<host>/.noagent` after
   any such fix, or agent deploy stays disabled for that host.
2. `try_finish_deploy` must handle `-K`: with a pending cipher, incoming bytes
   are decrypted through `frame_decoder` BEFORE the plaintext SHELL scan.
3. `kill_session_now` / `on_session_closed` must call `session.fail_pending_mcp`
   (MCP clients hang forever otherwise) and `stop_forwardings_for_session`.
4. Per-connection state carries its own `token` (portfwd `PortFwdConn.token`,
   HTTP/MCP conns use conn.token). Never synthesize `Token(conn_id)`; and
   always remove token entries on close (`tokens.retain`) — leaks grew before.
5. Frame sends to a session go through `send_tlv_frame` (encrypts when the
   cipher is active); raw `send_bytes` is plaintext shell I/O only. Mixing
   them corrupts `-K` sessions.
6. rustls 0.23 `ServerConfig::builder()`/`ClientConfig::builder()` are
   deprecated but intentional (ring provider via default features); the
   `#[allow(deprecated)]`s exist on purpose. The test/agent cert verifiers
   accept all certs by design (self-signed handler cert) and must list
   ECDSA_NISTP256_SHA256 + ED25519 in `supported_verify_schemes` because rcgen
   generates ECDSA P-256 keys — missing schemes caused `HandshakeFailure`.
7. Non-agent uploads larger than ~24 MiB are rejected (base64 capture bound);
   agent uploads stream with 1 MiB flow control (`UPLOAD_STREAM_CHUNK`);
   agent downloads stream binary tar and spool to disk (`DOWNLOAD_CAPTURE`).
   Do not reintroduce single-shot base64 for large payloads.
8. `listeners add --tls` / global `--tls` flag -> TLS reverse listeners; only
   `deploy-agent` callbacks work against them (`deploy-agent` passes `--tls`
   to the native agent). Plain shells and Python agents need plaintext
   listeners.

## Roadmap state (see COMPARISON.md for the full matrix)

Done: R1 (native staged agent + `deploy-agent` command), R3 (TLS transport
for staged agents). Next, in the agreed order:

- R4 — structured FS + process APIs over the native agent channel (`ls -l`
  metadata, `ps` with pid/user/arch, `kill pid`): add new TLV/exec JSON-style
  calls in penelope-agent and host-side command handlers.
- R2 — generalize TLV streams into numbered channels (prerequisite for R5/R7).
- R5 — zlib per-frame compression + keepalive/linger/auto-reconnect.
- R6 — SQLite loot/creds store. R7 — remote portfwd + SOCKS (needs R2).
- R8 — in-memory script exec (partially exists: EXEC type 'P' runs Python
  inside the embedded agent; the native agent treats 'P' as a shell command —
  keep that fallback).

## Testing rules

- Integration tests live in `crates/penelope-core/tests/integration.rs` and
  drive `App::step` directly (no terminal). Unix-only code behind `#[cfg(unix)]`.
- The Python-agent compile test skips gracefully when python3 is missing.
- Run the full matrix before pushing: fmt, clippy (`-D warnings`), test,
  release build. CI runs the same on three OSes.
- Live-runtime testing is NOT covered here: PTY upgrade, Windows transfers,
  ConPtyShell, standalone Python, TLS with a real native agent on a real
  target all need manual verification on Unix/Windows hosts.
