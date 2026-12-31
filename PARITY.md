# PENELOPE Rust Port - Parity Checklist

Reference: `penelope/penelope.py` at git HEAD (version 0.21.13), plus `penelope/README.md`, `penelope/pyproject.toml`, `penelope/extras/`, `penelope/.github/`.

Legend: `[x]` implemented and verified (unit/integration test or manual check where practical), `[ ]` not implemented or partial (reason inline).

## CLI options

- [x] `-p/--ports` (comma separated, default per mode) - unit tested
- [x] `-i/--interface` (default 0.0.0.0, interface name lookup, any/all) - unit tested
- [x] `-c/--connect` (bind shell host) - parser test, integration bind test
- [x] `-j/--jump` (repeatable reverse-shell jump endpoints) - parser test, payload endpoints
- [x] `-a/--payloads` (print payloads when listeners start)
- [x] `-l/--interfaces` (list available interfaces) - manual check
- [x] `-h/--help` (help text, exit) - manual check
- [x] `-L/--no-log`
- [x] `-T/--no-timestamps`
- [x] `-CT/--no-colored-timestamps`
- [x] `-M/--menu` (start in Main Menu)
- [x] `-m/--maintain` (clamp to max_maintain) - unit tested
- [x] `-S/--single-session`
- [x] `-ms/--max-sessions` (default 5, 0 = reject all new) - unit tested normalization
- [x] `-C/--no-attach`
- [x] `-U/--no-upgrade`
- [x] `--keep-bracketed-paste`
- [x] `-H/--keep-history`
- [x] `-O/--oscp-safe` - unit tested module gating
- [x] `-K/--key <passphrase>` - encrypted agent TLV frames (host+agent cipher round-trip unit tested); plain connections unaffected
- [x] `--no-disk` (ephemeral state, cleanup on exit)
- [x] `-s/--serve` (HTTP file server mode) - integration + manual check
- [x] `-prefix/--url-prefix` - integration test
- [x] `-u/--upload` (PUT/POST uploads) - integration + manual check
- [x] `-ud/--upload-dir` - integration test
- [x] `--mcp`, `--mcp-host`, `--mcp-port`, `--mcp-token` - parser + integration tests
- [x] `-N/--no-bins` (simulate missing target binaries) - applied in binary discovery
- [x] `-v/--version` - manual check prints 0.21.13
- [x] `-d/--debug`
- [x] `-dd/--dev-mode`
- [x] `-cu/--check-urls` - manual run: 49/49 URLs HTTP 200
- [x] positional `args` for `-s` and SSH reverse shell modes - parser tests
- [x] `--` passthrough for SSH mode - parser test

## Shell modes

- [x] Reverse listeners (resizable list, bind errors) - integration test uses live listener
- [x] Bind shell connect (`-c`) - integration test boots mock bind target
- [x] Bind shell command in Main Menu (`connect host port`)
- [x] Jump endpoints (`-j host[:port]`, payloads, listener display)
- [x] `penelope ssh user@target` reverse shell via system ssh (implemented; not automated, needs `ssh` binary)
- [x] SSH port selection via `-p` and `-i`
- [x] SSH `--` argument passthrough

## Automatic PTY upgrade and fallbacks

- [x] OS/shell detection probe (randomized markers, cmd/PowerShell/Unix, prompt, interactive, echoing) - exercised by integration mock Unix target; Windows patterns ported from source
- [x] `HISTFILE=/dev/null HISTCONTROL=ignorespace` unless `-H`
- [x] Target binary discovery (Unix and Windows command set)
- [x] Shell/system info (shell PID, user, tty, hostname, system, arch, cwd)
- [x] Python agent deployment (`python3`/`python`, py2/py3 syntax) - agent build/deploy command unit tested
- [x] Embedded Python target agent (PTY wrapper, TLV protocol) - embedded source assembled and decompressed in unit tests
- [x] TLV Messenger framing (SHELL=1, RESIZE=2, EXEC=3, STREAM=4, limits) - unit tested
- [x] Stream multiplexing for exec/transfers - implemented in Session agent jobs (not exercised end-to-end with a real Unix target in automated tests)
- [x] Standalone Python download fallback - implemented (libc detection, python-build-standalone archive upload/extract, agent redeploy; verified by unit tests of the URL table and relay pieces; live target check pending a Unix host)
- [x] `.noagent` marker and standalone Python reuse - implemented (marker written on unresponsive deploy, checked before deploy; `standalone_python` reuse file written and reused)
- [x] Readline fallback - implemented as local line-based mode
- [x] Raw fallback
- [x] Windows targets: cmd/PowerShell readline/raw handling - detection and readline upgrade ported; not exercised against a real Windows target
- [x] Windows `upgrade` command uploads ConPtyShell and invokes it - implemented (upload then `Invoke-ConPtyShell` invocation with the local listener host/port; live Windows check pending)
- [x] Detach keys: F12 (PTY, configurable), Ctrl-D (Readline), Ctrl-C (Raw)
- [x] Bracketed paste stripping for raw sessions

## Terminal

- [x] Raw mode switch/restore on exit, panic and signals - cfg backends implemented; Unix restore via panic hook/signal flags, Windows console mode restore
- [x] Real-time terminal resize propagation (SIGWINCH / console) - agent resize frames implemented; live resize needs a Unix host/CI
- [x] Host cross-platform backends (Unix termios, Windows console)
- [x] Ctrl-C / SIGTERM / SIGHUP shutdown handling (Unix signal flags; Windows console input Ctrl-C byte)
- [x] `reset` command
- [x] Terminal size-based rendering (sizes used for resize and confirmations)

## Session features

- [x] Session identity (name, id, counters, hosts grouping)
- [x] Session log files per session with timestamps and colors - integration test checks log file creation/content
- [x] `-L`, `-T`, `-CT` - unit tested formatting
- [x] `-H` vs default target history suppression
- [x] In-memory log sanitizer for alternate-buffer escape sequences - unit tested (CSI/OSC/alt buffer/split sequences)
- [x] Download remote files (Unix)
- [x] Download remote folders (Unix, tar.gz+base64; safe extraction tested)
- [x] Download Unix targets
- [x] Download Windows targets - implemented (PowerShell zip script served via the HTTP file server, fetched with certutil/curl/WebClient fallbacks, base64 zip extracted locally; single-file path retained)
- [x] Upload local files (Unix; agent stream or base64 command)
- [x] Upload local folders (tar.gz pack locally, extract on target)
- [x] Upload HTTP(S) URLs (worker download then upload)
- [x] Upload FTP URLs (minimal FTP client; not covered by automated tests)
- [x] Upload Unix targets
- [x] Upload Windows targets - implemented (zip + batch script served via the HTTP file server; tar.exe / Expand-Archive extraction with DOWNLOAD OK / UNZIP OK verification)
- [x] Upload random suffix option - applied to uploaded names (`stem-{rand8}{suffix}`, folder archives `{name}-{rand8}.tar.gz`); unit tested
- [x] `open` command (download and open with host default application)
- [x] `script` command (in-memory local/URL execution; output streams live on agent sessions, captured then printed on plain shells)
- [x] `exec` command (print remote output)
- [x] `spawn` command (new reverse callback shell; bind-session spawn difference documented)
- [x] `maintain` command and auto-maintain - respawn on session death wired (`maintain_after_death` mirrors Python `kill` -> `maintain`)
- [x] `upgrade` command (Unix agent path)
- [x] `portfwd` local port forwarding - implemented for agent sessions (local mio listener, three multiplexed streams per connection, Python relay on the target; `portfwd stop N|*` stops listeners and connections)
- [x] `cd` remote working directory command
- [x] `lcd` local working directory command
- [x] `dir` / `.` open local session/base folder
- [x] `kill` session (`kill`, `kill N`, `kill *` with confirmation) - integration test kills session
- [x] `use` select session (`use N`, `use none`)
- [x] `interact` with session
- [x] `sessions` list / interact
- [x] `--single-session` behavior
- [x] `--max-sessions` per-host behavior (0 = reject all)
- [x] `--no-attach`
- [x] `--maintain` clamp/policy interactions - unit tested

## Shell management

- [x] `listeners` view
- [x] `listeners add -i/-p/-t/-j` (with TAB completion)
- [x] `listeners stop <id|*>`
- [x] `payloads` filtered by listener and Linux/Windows/both
- [x] `connect` command
- [x] `Interfaces` command and interface table

## Main Menu

- [x] TAB completion (commands, sessions, options, modules, listeners, payloads, local paths; remote path completion minimal)
- [x] Short command aliases and prefix resolution (`i 1`, `q`, `.`, ambiguous error)
- [x] `help`, `help <command>`, `help -a`
- [x] `history` (with `!N` recall)
- [x] `SET` (show all, show one, set with literal values, type validation) - unit tested parser/validation
- [x] `reload` (reload rc file)
- [x] `reset`
- [x] `DEBUG` console - fixed state-inspection console (options/sessions/listeners/modules); not a Python interpreter
- [x] `modules`
- [x] `run <module>`
- [x] `exit` / `quit` / `q` / Ctrl-D with confirmation
- [x] Prompt shows selected session
- [x] Non-blocking menu input while sessions are active

## rc file

- [x] Default path `~/.penelope/peneloperc` created 0600 if missing
- [x] Refuse rc owned by others or group/world writable - implemented in `config/rc.rs` (Unix metadata check)
- [x] `options.<name> = <literal>` assignments - unit tested
- [x] `options.escape = {'sequence': ..., 'key': ...}` - unit tested
- [x] `options.ports = 80,443,445,4444` - unit tested
- [x] `options.interface`, `download_folder`, `upload_random_suffix`, `default_listener_port` - parsed
- [x] `paint._colors['name'] = n` - accepted for compatibility; built-in palette retained
- [ ] Custom Python `Module` classes in rc - infeasible without an embedded Python interpreter; loader warns and the Rust `Module` registry is the extension path

## Payloads

- [x] Bash TCP (base64 oneliner) - unit tested
- [x] Netcat with named pipe (base64 oneliner)
- [x] Python3 (base64 oneliner)
- [x] Perl (base64 oneliner with escaped brace handling) - unit tested
- [x] PHP (base64 oneliner)
- [x] Ruby (base64 oneliner)
- [x] Msfvenom ELF (raw) - unit tested
- [x] PowerShell (UTF-16LE base64, `-nop -w hidden`) - unit tested
- [x] Msfvenom EXE (raw)
- [x] Metasploit generic/shell_reverse_tcp settings
- [x] Interface/IP selection, jump endpoints, target OS filtering - unit tested

## HTTP file server

- [x] Single file serve - integration + manual check
- [x] Folder serve (listing and file download)
- [x] Multiple items served at once
- [x] Name collision suffixing in URL map
- [x] URL prefix (`-prefix`) - integration + manual check
- [x] Upload mode (`-u`) GET upload form - integration test checks form
- [x] PUT upload - integration + manual curl check
- [x] POST upload (raw and multipart) - integration test
- [x] Custom upload directory (`-ud`) - integration test
- [x] Collision-safe upload filenames, path sanitization - integration + unit tests
- [x] Printed links per interface and upload hints
- [x] Request logging
- [x] Multiple ports (`-p` loop)

## Modules

- [x] Module base trait, category, enabled, lifecycle hooks - `on_session_start`, `on_first_attach` and `on_session_end` dispatch wired (`on_session_end` runs on kill paths, matching Python)
- [x] `upload_privesc_scripts`
- [x] `peass_ng`
- [x] `lse`
- [x] `linuxexploitsuggester`
- [x] `traitor`
- [x] `upload_local_exploits`
- [x] `upload_potato`
- [x] `upload_credump_scripts`
- [x] `upload_ad_scripts`
- [x] `ligolo`
- [x] `chisel`
- [x] `ngrok` (arguments replace interactive prompts)
- [x] `uac`
- [x] `linux_procmemdump` (PID argument replaces prompt)
- [x] `panix`
- [x] `meterpreter` (msfvenom runs synchronously)
- [x] `cleanup`
- [x] Upstream URLs fetched on operator machine at run time (nothing bundled) - 49/49 URLs verified HTTP 200
- [x] OSCP-safe disables `meterpreter`, `traitor`, `ngrok` - unit tested
- [x] Archive extraction safety (basename/relative sanitization, zip/tar/gzip)
- [x] Uploaded path tracking for cleanup

## MCP server

- [x] Local HTTP server on `--mcp` - manual + integration
- [x] Bearer token auth (constant-time), missing/wrong token rejected 401 - unit + integration + manual
- [x] Origin restricted to localhost - unit test
- [x] GET returns 405 - integration test
- [x] JSON-RPC 2.0 initialize with protocol versions `2025-06-18`, `2025-03-26`, `2024-11-05` - integration test
- [x] `tools/list` with exact tool schemas - integration test
- [x] `list_sessions` - integration test
- [x] `get_session_info` - integration error path tested; success path implemented
- [x] `exec_in_session` - async task queued on session; completed when exec ends
- [x] `kill_session`
- [x] `upload_to_session`
- [x] `download_from_session`
- [x] Notifications return no body (202)
- [x] Parse error handling (-32700), invalid request (-32600), method not found (-32601), invalid params (-32602) - parse error and invalid params covered
- [x] Request body cap 10 MiB, output truncation at 10 MiB - truncation unit tested
- [x] Config persistence `~/.penelope/mcp.json` mode 0600, port/token persistence - unit test checks 0600 on Unix + integration checks file contents
- [x] `PENELOPE_MCP_TOKEN` env support
- [x] Non-loopback bind warning
- [x] Registration hint printed

## Misc features

- [x] `--oscp-safe`
- [x] `--no-disk`
- [x] `-N/--no-bins`
- [x] `-cu/--check-urls` - manual run all 200
- [x] `-d/--debug` output and debug log file
- [x] `-dd/--dev-mode` banner
- [x] `-M/--menu` starts menu mode
- [x] `-a/--payloads` on listener start
- [x] `-l/--interfaces`
- [x] `-v/--version`
- [x] Signal sampling / session signal indicator (RTT/jitter estimation) - implemented (Linux TCP_INFO sampled every 2 s, EWMA smoothing, signal bars + RTT/jitter column in `sessions`)
- [x] Rc file defaults and `reload`
- [x] `options.upload_random_suffix` behavior - applied to upload names
- [x] `options.download_folder`
- [x] `options.proxy` env propagation

## Library API and exploit integration

- [x] Library crate `penelope-core`
- [x] `Listener` entry point
- [x] `Connect(host, port)` entry point
- [x] Adopt existing connected socket (`Session`)
- [x] `start()` blocking interactive menu equivalent
- [x] Rust examples for reverse, bind, socket reuse
- [x] Library API documentation (crate docs, README, AGENTS)

## Known issue and future work

- [x] Known issue: alternate-buffer escape sequences in logs - decision: fixed with a streaming sanitizer in `log/mod.rs`
- [x] Future work extension points documented (encryption, remote port forwarding, socks/http proxy, team server, HTTPS/DNS agents); not implemented

## Quality and docs

- [x] Cargo workspace layout with library + CLI crates
- [x] `cargo fmt --check` clean
- [x] `cargo clippy --all-targets -- -D warnings` clean
- [x] `cargo test` passing - 105 unit tests + 4 integration tests + doc tests (on Windows)
- [x] Release profile (opt-level 3, lto thin, codegen-units 1, panic abort, strip) - release binary 4,255,232 bytes
- [x] No `unwrap()`/`expect()` outside tests (doc example uses expect; proven invariants commented) - scanned
- [x] Public items documented
- [x] No emoji in source/docs/output - ASCII-only scan passed
- [x] `AGENTS.md` architecture, build/test/lint, standards, extension guides, dependency justifications, references
- [x] `README.md` install, usage, detach keys, logs, library API, measurements, limitations, license, disclaimer, attribution
- [x] `LICENSE` GPL-3.0 at root (copied from `penelope/LICENSE`)
- [ ] CI matrix (ubuntu, macos, windows) workflow added; local Windows run verified, remote CI run pending push - CI/CD not available for now
- [ ] Resource measurements vs Python - Rust numbers recorded in README; Python baseline requires a Unix host (no WSL/Unix host available on this Windows machine)
- [ ] Manual verification checks - Windows-relevant checks done (HTTP server GET/PUT, MCP auth, version/interfaces/check-urls, signal-independent paths); Linux/macOS PTY upgrade, resize and terminal restore checks deferred to a Unix host/CI
- [x] `penelope/` folder untouched
