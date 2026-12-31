# Penelope-RS vs Meterpreter — Architecture and Feature Comparison

This document maps Penelope-RS against Metasploit Meterpreter as the reference
architecture, and sets the roadmap for turning Penelope-RS into a practical
Meterpreter alternative. Motivation: Meterpreter is feature-rich but the
framework around it (Ruby Metasploit) is slow and heavy; a Rust handler with a
Python in-band agent can be faster and lighter while converging on the same
capabilities.

Status markers: `[=]` parity reached, `[~]` partial, `[ ]` gap.

## 1. Transport and channel model

| Capability | Meterpreter | Penelope-RS today | Status |
|---|---|---|---|
| Wire protocol | TLV packets, zlib-compressed, AES-256 encrypted | TLV frames, optional ChaCha20-Poly1305 AEAD (or stdlib fallback), no compression on frames | `[~]` add zlib frame compression |
| Cipher | AES-256-GCM-ish TLV encryption keyed by staging | ChaCha20-Poly1305 AEAD with PBKDF2 (100k) session keys, stdlib-only fallback cipher | `[=]` |
| Staged vs stageless | metsrv stage loaded then extensions | single-shot Python agent deploy in band | `[~]` staged deploy would shrink in-band command |
| Transports | reverse_tcp, reverse_https, reverse_http, bind_tcp, reverse named pipe, reverse IPv6, transport switching at runtime | reverse_tcp, bind_tcp, jump chains; no HTTPS/DNS/named-pipe, no transport switching | `[ ]` |
| Channel system | generic multiplexed channels (any stdio/socket/process as a channel with IDs) | TLV streams multiplexed for exec/upload/download/portfwd only | `[~]` generalize streams into first-class channels |
| Keepalive / dead session detection | Linger/timeout, session expiry, auto-reconnect | timeout_long deadlines per job | `[ ]` |

## 2. Post-exploitation core (stdapi equivalent)

| Capability | Meterpreter | Penelope-RS today | Status |
|---|---|---|---|
| Interactive PTY shell | full PTY channel | embedded Python agent PTY with resize | `[=]` |
| FS: ls/cwd/rm/mv/mkdir/cat/edit | full | via plain shell commands + cwd cache | `[~]` no structured FS commands with metadata |
| Upload/download with progress | chunks + progress bar | chunked non-agent upload (upload_chunk_size), flow-controlled agent upload, spooled streaming download | `[=]` |
| Download/upload recursion | stdapi recursive | folder tar.gz/zip both directions | `[=]` |
| Process list + kill | structured (pid/ppid/user/arch) | plain `ps` output | `[ ]` |
| Execute with tokens/impersonation | Windows token store | none | `[ ]` |
| Process migration | inject metsrv into another process | impossible in-band from Python agent | `[ ]` (see roadmap: staged binary agent) |
| Hashdump / creds | msviv/hashcat formats | helper modules (mimikatz, LaZagne upload-and-run) | `[~]` |
| Screenshot / webcam / mic | extensions | none | `[ ]` |
| Keylogging | extension | none | `[ ]` |

## 3. Networking (pivot equivalent)

| Capability | Meterpreter | Penelope-RS today | Status |
|---|---|---|---|
| Local portfwd | portfwd add/flush/list | full local portfwd with multiplexed streams + target relay | `[=]` |
| Remote portfwd | portfwd add -R | not implemented (also missing upstream Penelope) | `[ ]` |
| Pivoting / route add | autoroute + route table in framework | none (use ligolo/chisel modules) | `[~]` via helper modules |
| SOCKS proxy | socks5 via pivoting | none | `[ ]` |
| Reverse HTTPS proxy-aware comms | WinHTTP transport | none | `[ ]` |

## 4. Command, control and automation

| Capability | Meterpreter | Penelope-RS today | Status |
|---|---|---|---|
| Multi-session handler UI | msfconsole | Main Menu with TAB completion, maintain, auto-attach | `[=]` |
| Scripting/automation | Meterpreter scripts, RC, Resource files | rc file, SET options, module hooks (start/attach/end) | `[=]` |
| API for tooling | msgrpc / framework RPC | built-in MCP server (JSON-RPC, bearer auth, localhost origin) — modern equivalent, works with LLM clients | `[=]` and arguably ahead |
| File serving | handled by framework | built-in HTTP file server with GET/PUT | `[=]` |
| Signal bars / session health | host alive/dead only | RTT/jitter sampling via TCP_INFO | `[=]` ahead of upstream |
| Privilege escalation | getsystem | UAC-bypass/privesc helper modules (upload-and-run) | `[~]` |

## 5. Where Penelope-RS is already stronger

- **Speed and footprint**: single Rust binary (~6 MB, ms startup) vs Ruby framework + msfvenom; per-job latency dominated only by the network.
- **MCP interface**: native JSON-RPC tool interface for AI/automation clients; Meterpreter needs msgrpc plus an adapter.
- **TTY quality**: real PTY upgrade with resize and signal bars out of the box; Meterpreter shell channels are notoriously awkward.
- **Simplicity**: one agent file (Python) deployable in-band with no staging server.

## 6. Where Meterpreter is structurally ahead

1. **Native extensions**: compiled DLL/SO loaded into a resident process
   (stdapi, priv, sniffer, extapi). A Python agent cannot do process
   migration, token impersonation, or memory inspection. Closing this gap
   requires a **staged native agent** (Rust cross-compiled, dropped and
   executed) — see roadmap R1.
2. **Framework session management**: databases (workspace/loot), creds store,
   pivot routing, multi-handler federation. Penelope-RS can cover most of it
   locally with SQLite + loot directories without Ruby.
3. **Transport agility**: runtime transport switching and HTTPS/DNS
   transports for egress-restricted networks.
4. **Evasion depth**: sleep timers with jitter, watchdog, process spoofing.
   Applicable to the future native agent more than the Python one.

## 7. Roadmap (priority order, meterpreter-informed)

- **R1 — Native staged agent (Rust)**: implemented as `crates/penelope-agent`
  (Unix): `deploy-agent` stages the binary via the HTTP file server and the
  listener adopts it through the `PENAGENT1` handshake; same TLV/AEAD
  protocol as the Python agent. Structured FS/process APIs over the native
  channel are the follow-up (R4).
- **R2 — Channel generalization**: promote TLV streams to generic numbered
  channels (interactive processes, sockets, files) like Meterpreter's channel
  system; `portfwd` and future SOCKS/remote-portfwd reuse them.
- **R3 — Transport diversity (NEXT)**: reverse_https transport. Plan: a
  `Transport` abstraction over the session socket (plain mio stream or
  rustls-driven TLS with manual `read_tls`/`process_new_packets` so mio
  readiness still works), a self-signed cert generated at startup (rcgen),
  a `--tls` listener flag, and an `ssl.wrap_socket` branch in the Python
  agent deploy. reverse_tcp stays the default; TLS is opt-in per listener.
- **R4 — Structured FS + process APIs**: `ls -l` metadata, `download/upload`
  progress bars, `ps` with pid/user/arch, `kill pid` through standardized
  agent calls instead of parsing shell output.
- **R5 — Compression + keepalive**: zlib per TLV frame, ping/pong keepalive
  with configurable linger/expiry, auto-reconnect for spawned sessions.
- **R6 — Session persistence**: SQLite loot/creds store, `creds add`, session
  notes — replaces Metasploit's database without Ruby.
- **R7 — Remote portfwd and SOCKS proxy** on the generalized channel layer
  (R2).
- **R8 — In-memory script execution**: send Python via the existing `P` exec
  stream for tool-less post-exploitation (already partially used by portfwd).

## 8. Verdict

Penelope-RS already matches or beats Meterpreter on transport quality of life
(PTY, MCP, signal health, transfers) and the Rust host is far faster than the
Ruby framework. The decisive gap is the **native extension model** (R1) —
without it, process/memory/impersonation features stay out of reach. With R1
plus R2/R3, Penelope-RS becomes a credible lightweight Meterpreter
alternative for the 80% of post-exploitation work that does not require
kernel-level trickery.
