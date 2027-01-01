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


## Second audit round (Jan 2026) - status

An external audit found 48 runtime bugs at commit 6335c19. Fixed and pushed:

- ALL 11 criticals (d052ade): the -K python agent chain (SALT/PASS ordering,
  PASS bytes, PBKDF2 override - now guarded by python-oracle parity tests),
  agent CString fork panic, agent --tls deadlock, TYPE_SHELL echo-back,
  portfwd one-way registration (stdout/stderr both routed), Transport write
  duplication on WouldBlock, TLS WRITABLE interest, Windows compile,
  Windows zip_dest=directory, DownloadStream stderr OOM, MCP Content-Length
  overflow panic (unauthenticated DoS).
- High: 2.1 2.2 2.3 2.4 2.5 2.7 2.8 2.9 2.10 2.12 2.13 2.16 (0c3f038,
  8b7a7ff). Note 2.7: the agent TLV scanner WAITS on valid-but-incomplete
  headers (split-frame correctness beats resync; the agent only receives
  host data which is always valid).
- Medium/low: 3.1 3.3(utf8) 3.4 3.5 3.7 3.10 3.11 3.12 3.14 4.1 4.2 4.5
  (d5192cb, 7cc4a73).

STILL OPEN (verify against the audit list before working on them):
2.6 (HTTP server: header cap enforcement, streaming uploads, timeouts),
2.11 residue (pre-negotiation noise resync in FrameDecoder),
2.14 (upload amplification copies, spool loaded to RAM in
finish_download_stream, WinFetch cleanup on failure), 2.15 (FTP client),
2.17 residue (remove the no-op apply_proxy call sites entirely), 3.2
(App::ask blocking, HTTP disk I/O on the loop), 3.6 (agent SIG_IGN
inheritance, POLLHUP busy-spin, short writes), 3.8 (log/MCP/local security
details), 3.9 (misc functional bugs listed there), 3.13 (peneloperc
TOCTOU), 4.3 4.4 4.5-residue, and the perf items in section 5 of the audit
(regex LazyLock, O(n^2) marker scan, scratch buffers, stdin thread+waker).
The WorkerPool Drop must NOT join worker threads (hang reproduced);
catch_unwind must stay on the job call.


## Re-audit at af86ba4 (Jan 2026) - status

A follow-up audit found 9 regressions from the fix batch + 9 new conditional
bugs + 33 open/partial legacy items. Fixed and pushed (3491702):

- ALL 9 regressions (R1-R9): portfwd data[..n] corruption (critical), MCP
  closing/100% CPU spin (critical), portfwd backpressure re-arm, agent
  feed buffer cap, timezone init before threads, MCP 500 phrase, rc quote
  escapes, cfg(test), single EOF site + token leaks.
- ALL 9 conditionals (C1-C9): MCP adaptive shrink for JSON escaping,
  loud proxy failures, agent exec-pipe EOF frames, TLS read-during-full-
  send-buffer, WriteZero fatal, cross-session stream cleanup, Python
  version guard for -K, [::1] bracket parsing, idempotent close_stdin.
- Partial legacy wins: worker-panic-safe DNS accounting, portfwd
  remote_closed half-close wired end to end, utf8 error_len consumption,
  multipart boundary/filename case-insensitive, download limits aligned.

STILL OPEN: the untouched list in section 3.3 of the re-audit doc
(http_server hardening, mcp token/atomic write, session injection & spool
RAM, FTP client, agent signal/write details, App::ask blocking, portfwd
AF_INET, python agent details, log sanitizer, py_string_literal escapes,
rc TOCTOU, basedir setter, terminal CSI, completions, cmd_payloads/dir,
open.rs, low items) plus section 3.2 residues and perf section 5. The
re-audit document (upload Bugs.md, re-audit at af86ba4) has exact locations.


## Third audit round at 2cfbaf4 (Jan 2026) - status

Found 6 new findings/regressions + 2 still-open conditionals + 30 open legacy.
Fixed and pushed (4e07b73):

- N1/3.1 CRITICAL: rustls 0.23 reader().read returns Err(WouldBlock) on an
  EMPTY plaintext buffer (not Ok(0)) - host Transport::read AND agent
  TlsClient::read now treat that as "pull more wire data". The integration
  test passed only because the session died before the second read.
- N2: throttle_portfwd deregisters while idle (WRITABLE with empty outbuf =
  100% CPU spin); write_interest synced in throttle/resume; conn_data
  re-registers a deregistered conn.
- N3: portfwd EOF cleanup + stdin EOF run on the session itself (it is
  taken out of the map during dispatch); stdin_id rides in
  portfwd_streams (now a 3-tuple).
- N4/N5/N6: download newline margin, flush_outbuf skipped for dead TLS
  sessions, init_local_offset in App::new too.
- C1 final: inner tool text capped at MAX_OUTPUT/8 BEFORE escaping.
- C8 + quick lows: [::1] brackets, py_string_literal \n/\r/\0, http
  checked_add, ConPtyShell artifact, ask() EINTR retry, rand_alpha
  rejection sampling, Windows download items[1..], _EncReader bound.

STILL OPEN (unchanged from the second audit doc, exact locations there):
HTTP server hardening (2.6), FrameDecoder pre-negotiation noise (2.11
residue), session injection/spool RAM (2.14), FTP client (2.15), agent
signal/write details (3.3.5), App::ask now fixed; the remaining untouched
list is unchanged except the quick lows above are done.

CRITICAL RULE learned: rustls 0.23.x signals "empty plaintext" as
Err(WouldBlock) from reader().read() - BOTH the host Transport and the
agent TlsClient must translate that into read_tls. Any new TLS read path
must follow this pattern; the existing tests do not exercise a second
read after handshake completion.


## Fourth audit round at 918eef6 (Jan 2026) - status

6 regressions from the TLS/portfwd patch batch - ALL fixed and pushed
(49b23a0):

- P1 CRITICAL: agent --tls handshake must run on a BLOCKING socket
  (handshake + banner), non-blocking only after; read_tls on a
  non-blocking socket fails instantly before the server answers.
- P2: agent TlsClient::write mirrors the host Transport: Ok(n) once
  rustls accepts the plaintext, flush every loop iteration.
- P3: PortFwdConn.deregistered flag - re-arms must use register() after a
  throttle deregister (reregister -> ENOENT silently kills the socket).
- P4: stderr EOF drops only its stream entry; stdout EOF runs cleanup on
  the session; PortFwdConn.eof_sent prevents duplicate EOF frames.
- P5: Windows multi-file download zips via Compress-Archive.
- P6: init_local_offset before WorkerPool::new in App::new.
- Plus: listener-only mode exits the loop when all listeners die
  (set_listener_mode + check in step()).

CRITICAL RULE learned (4): every patch batch MUST be re-audited before
push - four rounds in a row produced regressions (N1-N2 were mine, P1-P4
were mine). The audit-find-fix-audit loop is the working process here.

STILL OPEN: the untouched list is unchanged (HTTP server hardening, mcp
atomic write, session injection/spool, FTP, agent signal/write details,
App::ask blocking redesign, portfwd AF_INET, python agent details, log
sanitizer, py_string done, rc TOCTOU, basedir setter, terminal CSI,
completions, cmd_payloads/dir, open.rs, low items, perf section).


## Untouched-list burn-down (single fix per chat, no batching)

Process change agreed with the owner: each remaining untouched item is fixed
in its OWN chat session with a re-audit before the next (batching produced
regressions four rounds in a row).

Done:
- Item 1 of 5 high (HTTP server hardening, d1589e7) + post-hardening
  audit fixes (d4b09fd): header cap 400 (INCLUDING unterminated header
  floods - the terminator-only check let 512 MiB inbufs through),
  chunked 501, idle reaper 60s, 64-conn cap 503, half-close safe
  writing, stop_file_server connection cleanup, body move instead of
  copy, listener_mode exit requires sessions.is_empty() (stopping the
  last listener used to kill live sessions), GUID-based Windows zip
  temp name.

Remaining order (audit doc "Belum Tersentuh" + partials):
1. mcp/mod.rs: token leak in mcp_send_jsonrpc close path, parse_session_id
   u32 truncation, mcp.json atomic write + symlink check
2. session/mod.rs: run_standalone_extract injection, upload amplification,
   DownloadStream spool streaming (no fs::read/leak), WinFetch cleanup,
   finalize error reporting
3. transfer/url.rs: FTP scheme case, CRLF injection, data timeout
4. penelope-agent: SIG_IGN inheritance, POLLHUP/POLLERR/POLLOUT, short
   writes, MAX_PAYLOAD cast validation, pipe_pair/openpty fd leaks,
   ExecProc EAGAIN residue
5. medium items 6-14 (portfwd AF_INET, python agent details, log
   sanitizer, rc TOCTOU, basedir setter, terminal CSI, completions,
   cmd_payloads/dir, open.rs)
6. low items 15-18 + partials 2.1 list


## Burn-down completion (Jan 2026)

Items 2-14 and 16-18 of the untouched list are now FIXED (commits 13fe994,
next commit; one commit per area):
- Item 2 (mcp): token leak on close, session_id truncation, atomic
  0600 config write with symlink rejection
- Item 3 (session): standalone-extract quoting, streaming spool extract
  (no RAM copy, no leak), WinFetch cleanup on all failure paths
- Item 4 (FTP): scheme case, CR/LF injection rejected, 30s data timeout
- Item 5 (agent): encode() MAX_PAYLOAD assert, POLLOUT/POLLERR/POLLHUP
  handling, PTY short-write loops, EXEC child SIG_DFL reset, pipe_pair
  fd leak cleanup
- Items 6-14 + 16-18: dual-stack portfwd relay, stderr ANSI strip +
  Windows-forbidden log chars, rc read-through-handle, basedir setter,
  CSI cap 64 whole-drop, glob escaping in completion + history 0600/
  cap, payloads token classification, open.rs parser avoidance,
  wants_no_disk/normalize_args, shell_escape full set, PATHEXT.

REMAINING (intentionally not patched - architectural or verified non-issues):
- App::ask blocking redesign (event loop refactor, needs its own session)
- stdin 200ms poll latency (same refactor)
- FrameDecoder pre-negotiation noise residue (needs a resync protocol
  change - documented trade-off, host always sends valid streams)
- extract_download double RAM residue (streaming decode rewrite)
- ctx: Python 2.7.0-2.7.7 -K support (documented minimum 2.7.8+)
All items above have exact locations in the audit docs (Bugs.md uploads).
The codebase at HEAD should now compile clean on Linux/macOS/Windows,
pass clippy -D warnings, 128 unit + 6 integration tests.

## Testing rules

- Integration tests live in `crates/penelope-core/tests/integration.rs` and
  drive `App::step` directly (no terminal). Unix-only code behind `#[cfg(unix)]`.
- The Python-agent compile test skips gracefully when python3 is missing.
- Run the full matrix before pushing: fmt, clippy (`-D warnings`), test,
  release build. CI runs the same on three OSes.
- Live-runtime testing is NOT covered here: PTY upgrade, Windows transfers,
  ConPtyShell, standalone Python, TLS with a real native agent on a real
  target all need manual verification on Unix/Windows hosts.
