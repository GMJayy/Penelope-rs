//! Thin CLI entry point for the Penelope Rust port.

use std::process::ExitCode;

use penelope_core::cli::{self, CliError};
use penelope_core::config::Options;
use penelope_core::core::App;
use penelope_core::modules::urls;
use penelope_core::util::{color, paint};
use penelope_core::{net, platform, VERSION};

fn main() -> ExitCode {
    platform::install_panic_hook();
    // R5: capture the local timezone before any threads exist.
    penelope_core::util::init_local_offset();
    #[cfg(unix)]
    unsafe {
        nix::libc::umask(0o007);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let no_disk = cli::wants_no_disk(&args);
    let mut options = match Options::new(no_disk) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("penelope: {e}");
            return ExitCode::from(1);
        }
    };
    let mut notes: Vec<String> = Vec::new();
    match penelope_core::config::rc::load_rc(&mut options) {
        Ok(n) => notes.extend(n),
        Err(e) => notes.push(format!("{e}")),
    }
    match cli::parse_into(&mut options, &args) {
        Ok(n) => notes.extend(n),
        Err(CliError::Help) => {
            print!("{}", cli::help_text());
            return ExitCode::SUCCESS;
        }
        Err(CliError::Message(message)) => {
            eprintln!("penelope: error: {message}");
            return ExitCode::from(2);
        }
    }
    if options.no_disk && cfg!(not(target_os = "linux")) {
        eprintln!(
            "[!] --no-disk: no tmpfs (/dev/shm) on this platform; state lives in a temp dir wiped on exit, but NOT true RAM"
        );
    }
    let mut app = match App::new(options) {
        Ok(app) => app,
        Err(e) => {
            eprintln!("penelope: {e}");
            return ExitCode::from(1);
        }
    };
    for note in notes {
        app.logger.warn(&note);
    }
    let code = run_app(&mut app);
    app.shutdown();
    app.options.cleanup_ephemeral();
    ExitCode::from(code)
}

fn run_app(app: &mut App) -> u8 {
    if app.options.mcp {
        if let Err(e) = app.start_mcp() {
            app.logger.error(&format!("{e}"));
            return 1;
        }
    }
    if app.options.version {
        app.set_noninteractive();
        println!("{}", VERSION);
        return 0;
    }
    if app.options.interfaces {
        app.set_noninteractive();
        let interfaces = platform::Interfaces::discover();
        println!("{}", interfaces.render());
        return 0;
    }
    if app.options.check_urls {
        app.set_noninteractive();
        return if check_urls(app) { 0 } else { 1 };
    }
    if app.options.menu {
        return run_menu(app);
    }
    if app.options.serve {
        app.set_noninteractive();
        return run_file_server(app);
    }
    if app.options.args.first().map(|s| s.as_str()) == Some("ssh") {
        return run_ssh_mode(app);
    }
    if app.options.connect.is_some() {
        return run_bind_mode(app);
    }
    run_listener_mode(app)
}

fn run_menu(app: &mut App) -> u8 {
    report_run(app);
    0
}

fn report_run(app: &mut App) -> u8 {
    match app.run() {
        Ok(()) => 0,
        Err(e) => {
            app.logger.error(&format!("{e}"));
            1
        }
    }
}

fn run_file_server(app: &mut App) -> u8 {
    let mut items = app.options.args.clone();
    if items.is_empty() && !app.options.upload {
        items = vec![".".to_string()];
    }
    let host = app.options.bind_host();
    let ports = app.options.ports.clone();
    let url_prefix = app.options.url_prefix.clone();
    let upload = app.options.upload;
    let upload_dir = app.options.upload_dir.clone();
    let mut started = false;
    for port in ports {
        let port = port.unwrap_or(app.options.default_fileserver_port);
        match app.start_file_server(
            &items,
            &host,
            Some(port),
            url_prefix.as_deref(),
            upload,
            upload_dir.as_deref(),
        ) {
            Ok(Some(_)) => started = true,
            Ok(None) => app.logger.error("No files to serve"),
            Err(e) => app.logger.error(&format!("{e}")),
        }
    }
    if !started {
        return 1;
    }
    report_run(app)
}

fn run_ssh_mode(app: &mut App) -> u8 {
    let mut ssh_args = app.options.args.clone();
    if ssh_args.len() > 1 {
        let ports = app.options.ports.clone();
        let jump = app.options.jump.clone();
        let host = app.options.bind_host();
        for port in ports {
            let p = port.unwrap_or(app.options.default_listener_port);
            match app.add_listener(&host, Some(p), jump.clone()) {
                Ok(_) => {}
                Err(e) => app.logger.error(&format!("{e}")),
            }
            ssh_args.push(net::ssh_callback_command(p));
        }
    }
    match net::run_ssh(&ssh_args) {
        Ok(true) => {
            app.logger.info("SSH command executed!");
            report_run(app)
        }
        Ok(false) => {
            app.shutdown();
            1
        }
        Err(e) => {
            app.logger.error(&format!("{e}"));
            app.shutdown();
            1
        }
    }
}

fn run_bind_mode(app: &mut App) -> u8 {
    let Some(host) = app.options.connect.clone() else {
        return 1;
    };
    let ports = app.options.ports.clone();
    let mut success = false;
    for port in ports {
        let port = port.unwrap_or(app.options.default_bindshell_port);
        match app.connect_bind_shell(&host, Some(port)) {
            Ok(_) => success = true,
            Err(e) => app.logger.error(&format!("{e}")),
        }
    }
    if !success {
        return 1;
    }
    report_run(app)
}

fn run_listener_mode(app: &mut App) -> u8 {
    let host = app.options.bind_host();
    let ports = app.options.ports.clone();
    let jump = app.options.jump.clone();
    for port in ports {
        let port = port.unwrap_or(app.options.default_listener_port);
        match app.add_listener(&host, Some(port), jump.clone()) {
            Ok(_) => {}
            Err(e) => app.logger.error(&format!("{e}")),
        }
    }
    // 2.1: hostname listeners resolve async on the worker pool — wait for
    // them instead of exiting when the map is still empty. The event loop
    // exits itself when every listener dies (App::set_listener_mode).
    if app.listeners.is_empty() && app.pending_listeners() == 0 {
        return 1;
    }
    app.set_listener_mode();
    report_run(app)
}

fn check_urls(app: &mut App) -> bool {
    // Runs outside the event loop in the exit-only `--check-urls` mode.
    let options = app.options.clone();
    let entries: Vec<(String, String)> = urls::map()
        .into_iter()
        .map(|(k, u)| (k.to_string(), u.to_string()))
        .collect();
    let width = entries.iter().map(|(_, u)| u.len()).max().unwrap_or(0);
    let (tx, rx) = std::sync::mpsc::channel::<(String, std::result::Result<u16, String>)>();
    let worker_count = 10;
    let chunk = entries.len().div_ceil(worker_count).max(1);
    let mut all_ok = true;
    std::thread::scope(|scope| {
        for slice in entries.chunks(chunk) {
            let tx = tx.clone();
            let options = options.clone();
            scope.spawn(move || {
                for (_, url) in slice {
                    let result = penelope_core::transfer::url::probe_url(url, &options);
                    if tx.send((url.clone(), result)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(tx);
        for (url, result) in rx {
            match result {
                Ok(code) => {
                    let ok = code < 400;
                    if !ok {
                        all_ok = false;
                    }
                    let dotted = format!("{}{}", url, ".".repeat(width.saturating_sub(url.len())));
                    if ok {
                        println!(
                            "{} => {}",
                            paint(&dotted, color::CYAN),
                            paint(&code.to_string(), color::GREEN)
                        );
                    } else {
                        println!(
                            "{} => {}",
                            paint(&dotted, color::CYAN),
                            paint(&code.to_string(), color::RED)
                        );
                    }
                }
                Err(err) => {
                    all_ok = false;
                    let dotted = format!("{}{}", url, ".".repeat(width.saturating_sub(url.len())));
                    println!(
                        "{} => {}",
                        paint(&dotted, color::CYAN),
                        paint(&err, color::RED)
                    );
                }
            }
        }
    });
    all_ok
}
