//! Integration tests: session relay/logging, HTTP file server and MCP auth.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use penelope_core::config::Options;
use penelope_core::core::App;

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.local_addr().expect("addr").port()
}

fn test_options() -> Options {
    let mut options = Options::new(true).expect("options");
    options.no_timestamps = true;
    options.no_attach = true;
    options.no_upgrade = true;
    options
}

fn step_until<F: FnMut(&mut App) -> bool>(app: &mut App, mut predicate: F, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        app.step(Duration::from_millis(10));
        if predicate(app) {
            return;
        }
        if Instant::now() >= deadline {
            panic!("condition not reached within {:?}", timeout);
        }
    }
}

/// Minimal shell target speaking the probe/marker protocol used by sessions.
fn spawn_mock_target(port: u16, received: mpsc::Sender<String>) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let Ok(stream) = TcpStream::connect(("127.0.0.1", port)) else {
            return;
        };
        mock_loop(stream, received);
    })
}

/// Speak the mock shell protocol on an already-connected socket.
fn mock_loop(stream: TcpStream, received: mpsc::Sender<String>) {
    {
        let mut writer = stream.try_clone().expect("clone");
        let reader = BufReader::new(stream);
        let probe_re =
            regex::Regex::new(r"^ (\w+)=(\w+) (\w+)=(\w+); echo \$(\w+)\$(\w+)$").expect("re");
        let marker_re = regex::Regex::new(
            r"^ (\w+)=(\w+) (\w+)=(\w+);printf \$\w+\$\w+;(.*);printf \$\w+\$\w+$",
        )
        .expect("re");
        for line in reader.lines() {
            let Ok(line) = line else {
                break;
            };
            let line = line.trim_end_matches('\r').to_string();
            let _ = received.send(line.clone());
            let response = if let Some(caps) = probe_re.captures(&line) {
                let v1 = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                let v2 = caps.get(4).map(|m| m.as_str()).unwrap_or("");
                format!("{}{}\n", v1, v2)
            } else if let Some(caps) = marker_re.captures(&line) {
                let v1 = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                let v2 = caps.get(4).map(|m| m.as_str()).unwrap_or("");
                let cmd = caps.get(5).map(|m| m.as_str()).unwrap_or("");
                let output = mock_command_output(cmd);
                format!("{}{}{}{}{}\n", v1, v2, output, v2, v1)
            } else if let Some(rest) = line.strip_prefix("echo ") {
                format!("{}\n", rest)
            } else {
                String::new()
            };
            if writer.write_all(response.as_bytes()).is_err() {
                break;
            }
            let _ = writer.flush();
        }
    }
}

fn mock_command_output(cmd: &str) -> String {
    if cmd.starts_with("export HISTFILE") || cmd.starts_with("for i in ") {
        String::new()
    } else if cmd.starts_with("printf \"$(uname") {
        "host\tLinux\tx86_64".to_string()
    } else if cmd == "echo $$" {
        "4242".to_string()
    } else if cmd.starts_with("echo \"$(id -un)") {
        "user(1000)".to_string()
    } else if cmd == "tty" {
        "not a tty".to_string()
    } else if cmd.starts_with("readlink /proc") {
        "/home/user".to_string()
    } else {
        String::new()
    }
}

#[test]
fn listener_relay_logging_and_kill() {
    let mut app = App::new(test_options()).expect("app");
    let port = free_port();
    let listener_id = app
        .add_listener("127.0.0.1", Some(port), Vec::new())
        .expect("listener");
    assert!(app.listeners.contains_key(&listener_id));

    let (received_tx, received_rx) = mpsc::channel::<String>();
    let target = spawn_mock_target(port, received_tx);

    // Wait for the session to finish its boot sequence.
    step_until(
        &mut app,
        |app| app.sessions.values().any(|s| s.ready()),
        Duration::from_secs(8),
    );
    let (session_id, log_path) = {
        let (id, session) = app.sessions.iter().next().expect("session");
        (*id, session.log.path().map(|p| p.to_path_buf()))
    };
    assert_eq!(session_id, 1);
    let log_path = log_path.expect("session log path");
    assert!(log_path.exists(), "log file should exist after boot");
    {
        let session = app.sessions.get(&session_id).expect("session");
        assert_eq!(
            session.session_type,
            penelope_core::session::SessionType::Raw
        );
        assert_eq!(session.user, "user(1000)");
        assert_eq!(session.cwd_cache.as_deref(), Some("/home/user"));
        assert_eq!(session.hostname, "host");
    }

    // Send a command through the raw shell relay and check the echoed reply.
    app.with_session(session_id, |app, session| {
        session.send_terminal_input(app, b"echo hello\n", true);
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        app.step(Duration::from_millis(10));
        if let Ok(content) = std::fs::read_to_string(&log_path) {
            if content.contains("hello") && content.contains("echo hello") {
                break;
            }
        }
        assert!(Instant::now() < deadline, "relay output was not logged");
    }
    // Target saw the command.
    let mut seen_command = false;
    while let Ok(line) = received_rx.try_recv() {
        if line == "echo hello" {
            seen_command = true;
        }
    }
    assert!(seen_command, "target did not receive the command");

    // Kill the session.
    app.kill_session_by_id(session_id);
    step_until(
        &mut app,
        |app| app.sessions.is_empty(),
        Duration::from_secs(3),
    );
    let _ = target.join();
    app.shutdown();
    app.options.cleanup_ephemeral();
}

fn http_exchange(app: &mut App, port: u16, request: &[u8]) -> String {
    let request = request.to_vec();
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        stream.write_all(&request).expect("write");
        let mut data = Vec::new();
        let _ = stream.read_to_end(&mut data);
        let _ = tx.send(String::from_utf8_lossy(&data).into_owned());
    });
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        app.step(Duration::from_millis(10));
        if let Ok(response) = rx.try_recv() {
            return response;
        }
        assert!(Instant::now() < deadline, "HTTP response timeout");
    }
}

#[test]
fn http_file_server_serves_and_accepts_uploads() {
    let mut app = App::new(test_options()).expect("app");
    let serve_dir = tempfile::tempdir().expect("tempdir");
    let upload_dir = tempfile::tempdir().expect("tempdir");
    let file_path = serve_dir.path().join("secret.txt");
    std::fs::write(&file_path, b"secret-bytes").expect("write");
    let port = free_port();
    let server = app
        .start_file_server(
            &[file_path.display().to_string()],
            "127.0.0.1",
            Some(port),
            Some("xk9"),
            true,
            Some(&upload_dir.path().display().to_string()),
        )
        .expect("server");
    assert!(server.is_some());

    let get = http_exchange(
        &mut app,
        port,
        b"GET /xk9/secret.txt HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    assert!(get.starts_with("HTTP/1.1 200"), "GET response: {get}");
    assert!(get.contains("secret-bytes"));

    let missing = http_exchange(
        &mut app,
        port,
        b"GET /xk9/nope.txt HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    assert!(
        missing.starts_with("HTTP/1.1 404"),
        "404 response: {missing}"
    );

    let index = http_exchange(
        &mut app,
        port,
        b"GET /xk9/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    assert!(index.contains("/xk9/secret.txt"));
    assert!(index.contains("multipart/form-data"));

    let put_body = "uploaded-by-put";
    let put_request = format!(
        "PUT /xk9/up.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
        put_body.len(),
        put_body
    );
    let put = http_exchange(&mut app, port, put_request.as_bytes());
    assert!(put.starts_with("HTTP/1.1 201"), "PUT response: {put}");
    let saved = std::fs::read_to_string(upload_dir.path().join("up.txt")).expect("upload file");
    assert_eq!(saved, put_body);

    // Path traversal in upload names must be stripped to a basename.
    let evil = "evil";
    let evil_request = format!(
        "PUT /xk9/..%2F..%2Fescape.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
        evil.len(),
        evil
    );
    let response = http_exchange(&mut app, port, evil_request.as_bytes());
    assert!(
        response.starts_with("HTTP/1.1 201"),
        "traversal PUT: {response}"
    );
    assert!(upload_dir.path().join("escape.txt").exists());
    assert!(!serve_dir
        .path()
        .parent()
        .unwrap_or(serve_dir.path())
        .join("escape.txt")
        .exists());

    // Multipart POST upload.
    let boundary = "BOUNDARY";
    let multipart = format!(
        "--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"multi.txt\"\r\n\r\nhello-multi\r\n--{b}--\r\n",
        b = boundary
    );
    let post_request = format!(
        "POST /xk9/ HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: multipart/form-data; boundary={b}\r\nContent-Length: {len}\r\n\r\n{body}",
        b = boundary,
        len = multipart.len(),
        body = multipart
    );
    let post = http_exchange(&mut app, port, post_request.as_bytes());
    assert!(post.starts_with("HTTP/1.1 303"), "POST response: {post}");
    let saved_multi = std::fs::read_to_string(upload_dir.path().join("multi.txt")).expect("multi");
    assert_eq!(saved_multi, "hello-multi");

    app.shutdown();
    app.options.cleanup_ephemeral();
}

fn mcp_request(app: &mut App, port: u16, auth: Option<&str>, body: &str) -> String {
    let mut request = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(token) = auth {
        request.push_str(&format!("Authorization: Bearer {}\r\n", token));
    }
    request.push_str("\r\n");
    request.push_str(body);
    http_exchange(app, port, request.as_bytes())
}

#[test]
fn mcp_rejects_missing_and_wrong_tokens() {
    let mut options = test_options();
    let port = free_port();
    options.mcp = true;
    options.mcp_host = "127.0.0.1".to_string();
    options.mcp_port = port;
    options.mcp_token = "secret-test-token".to_string();
    let mut app = App::new(options).expect("app");
    app.start_mcp().expect("mcp start");

    let initialize = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#;

    let missing = mcp_request(&mut app, port, None, initialize);
    assert!(
        missing.starts_with("HTTP/1.1 401"),
        "missing token: {missing}"
    );

    let wrong = mcp_request(&mut app, port, Some("wrong-token"), initialize);
    assert!(wrong.starts_with("HTTP/1.1 401"), "wrong token: {wrong}");

    let ok = mcp_request(&mut app, port, Some("secret-test-token"), initialize);
    assert!(ok.starts_with("HTTP/1.1 200"), "valid token: {ok}");
    assert!(ok.contains("\"protocolVersion\":\"2025-06-18\""));

    let tools = mcp_request(
        &mut app,
        port,
        Some("secret-test-token"),
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
    );
    assert!(tools.contains("exec_in_session"));
    assert!(tools.contains("download_from_session"));

    let list = mcp_request(
        &mut app,
        port,
        Some("secret-test-token"),
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_sessions","arguments":{}}}"#,
    );
    assert!(list.starts_with("HTTP/1.1 200"), "tools/call: {list}");
    assert!(list.contains("sessions"));

    let bad_session = mcp_request(
        &mut app,
        port,
        Some("secret-test-token"),
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_session_info","arguments":{"session_id":99}}}"#,
    );
    assert!(
        bad_session.contains("-32602"),
        "error response: {bad_session}"
    );

    // GET is rejected with 405.
    let get = http_exchange(
        &mut app,
        port,
        b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer secret-test-token\r\n\r\n",
    );
    assert!(get.starts_with("HTTP/1.1 405"), "GET response: {get}");

    // Config persisted with the token.
    let cfg = std::fs::read_to_string(app.options.basedir.join("mcp.json")).expect("mcp.json");
    assert!(cfg.contains("secret-test-token"));
    assert!(cfg.contains(&format!("\"port\":{}", port)));

    app.shutdown();
    app.options.cleanup_ephemeral();
}

#[test]
fn bind_shell_connect_boots() {
    let mut app = App::new(test_options()).expect("app");
    let port = free_port();
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).expect("bind");
    let (received_tx, _received_rx) = mpsc::channel::<String>();
    let target = std::thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            mock_loop(stream, received_tx);
        }
    });
    // connect is async now; the returned id is a placeholder.
    let _ = app
        .connect_bind_shell("127.0.0.1", Some(port))
        .expect("connect");
    step_until(
        &mut app,
        |app| {
            app.sessions
                .values()
                .any(|s| s.ready() && s.source == "bind")
        },
        Duration::from_secs(8),
    );
    let session_id = app
        .sessions
        .values()
        .find(|s| s.ready() && s.source == "bind")
        .map(|s| s.id)
        .expect("bind session");
    let session = app.sessions.get(&session_id).expect("session");
    assert_eq!(session.source, "bind");
    assert_eq!(session.user, "user(1000)");
    app.kill_session_by_id(session_id);
    step_until(
        &mut app,
        |app| app.sessions.is_empty(),
        Duration::from_secs(3),
    );
    let _ = target.join();
    app.shutdown();
    app.options.cleanup_ephemeral();
}

/// A native staged agent (banner + TLV) is adopted without boot probes.
#[test]
fn native_agent_adopts_without_probes() {
    let mut app = App::new(test_options()).expect("app");
    let port = free_port();
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).expect("bind");
    let t = std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let mut out = Vec::new();
        out.extend_from_slice(b"PENAGENT1");
        out.extend_from_slice(
            &penelope_core::pty::messenger::shell_frame(b"agent$ ").expect("frame"),
        );
        let _ = stream.write_all(&out);
        let _ = stream.flush();
        // Ignore whatever the host sends (e.g. in-flight boot probes).
        let mut buf = [0u8; 512];
        std::thread::sleep(Duration::from_millis(200));
        let _ = stream.read(&mut buf);
        let _ = stream;
    });
    let _ = app
        .connect_bind_shell("127.0.0.1", Some(port))
        .expect("connect");
    step_until(
        &mut app,
        |app| {
            app.sessions.values().any(|s| {
                s.ready() && s.agent && s.session_type == penelope_core::session::SessionType::Pty
            })
        },
        Duration::from_secs(8),
    );
    let session = app
        .sessions
        .values()
        .find(|s| s.agent && s.ready())
        .expect("adopted session");
    assert_eq!(
        session.prompt, b"agent$ ",
        "prompt must come from the agent's SHELL frame"
    );
    assert!(
        session.prompt == b"agent$ ",
        "native agent session must carry the agent prompt"
    );
    let id = session.id;
    app.kill_session_by_id(id);
    step_until(
        &mut app,
        |app| app.sessions.is_empty(),
        Duration::from_secs(5),
    );
    drop(t);
}

/// A --tls reverse listener completes the rustls handshake with a native
/// agent client and adopts it through the PENAGENT1 banner.
#[test]
fn tls_listener_adopts_native_agent() {
    let mut app = App::new(test_options()).expect("app");
    let port = free_port();
    app.add_listener_tls("127.0.0.1", Some(port), vec![], true)
        .expect("tls listener");

    let t = std::thread::spawn(move || {
        let sock = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
        // Minimal rustls client accepting the self-signed server cert.
        #[derive(Debug)]
        struct NoVerify;
        impl rustls::client::danger::ServerCertVerifier for NoVerify {
            fn verify_server_cert(
                &self,
                _end_entity: &rustls::pki_types::CertificateDer,
                _intermediates: &[rustls::pki_types::CertificateDer],
                _server_name: &rustls::pki_types::ServerName,
                _ocsp_response: &[u8],
                _now: rustls::pki_types::UnixTime,
            ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _m: &[u8],
                _c: &rustls::pki_types::CertificateDer,
                _d: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _m: &[u8],
                _c: &rustls::pki_types::CertificateDer,
                _d: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                vec![
                    rustls::SignatureScheme::RSA_PKCS1_SHA256,
                    rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                    rustls::SignatureScheme::ED25519,
                ]
            }
        }
        #[allow(deprecated)]
        let config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(NoVerify))
            .with_no_client_auth();
        let server_name =
            "penelope.local"
                .try_into()
                .unwrap_or(rustls::pki_types::ServerName::IpAddress(
                    rustls::pki_types::IpAddr::from(std::net::IpAddr::V4(
                        std::net::Ipv4Addr::LOCALHOST,
                    )),
                ));
        let mut conn = rustls::ClientConnection::new(std::sync::Arc::new(config), server_name)
            .expect("client conn");
        let mut sock = sock;
        // Handshake (blocking; the server drives it from the event loop).
        let deadline = Instant::now() + Duration::from_secs(8);
        while conn.is_handshaking() {
            if Instant::now() > deadline {
                panic!("tls handshake timeout");
            }
            if conn.wants_write() {
                conn.write_tls(&mut sock).expect("write_tls");
                continue;
            }
            if conn.wants_read() {
                match conn.read_tls(&mut sock) {
                    Ok(0) => panic!("tls handshake eof"),
                    Ok(_) => {
                        conn.process_new_packets().expect("process");
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(e) => panic!("read_tls: {e}"),
                }
            }
        }
        // Send the native agent handshake over TLS.
        let mut out = Vec::new();
        out.extend_from_slice(b"PENAGENT1");
        out.extend_from_slice(
            &penelope_core::pty::messenger::shell_frame(b"tls-agent$ ").expect("frame"),
        );
        conn.writer().write_all(&out).expect("app write");
        while conn.wants_write() {
            conn.write_tls(&mut sock).expect("flush");
        }
        let mut buf = [0u8; 256];
        let _ = sock.read(&mut buf);
    });

    step_until(
        &mut app,
        |app| {
            app.sessions
                .values()
                .any(|s| s.ready() && s.agent && s.native_agent)
        },
        Duration::from_secs(8),
    );
    let session = app
        .sessions
        .values()
        .find(|s| s.native_agent && s.ready())
        .expect("adopted tls session");
    assert_eq!(session.prompt, b"tls-agent$ ");
    let id = session.id;
    app.kill_session_by_id(id);
    step_until(
        &mut app,
        |app| app.sessions.is_empty(),
        Duration::from_secs(5),
    );
    drop(t);
}
