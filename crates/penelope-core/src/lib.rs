//! Penelope Rust port: library crate.
//!
//! The library exposes the same core features as the CLI: reverse listeners,
//! bind shell connections, session handling and the interactive Main Menu.
//! Exploit code can link against this crate and call:
//!
//! ```no_run
//! use penelope_core::{Options, Penelope};
//! let options = Options::new(false).expect("options");
//! let mut penelope = Penelope::new(options).expect("app");
//! penelope.listener("0.0.0.0", Some(4444)).expect("listener");
//! penelope.start().expect("menu");
//! ```

pub mod cli;
pub mod command;
pub mod config;
pub mod core;
pub mod crypto;
pub mod error;
pub mod http_server;
pub mod log;
pub mod mcp;
pub mod menu;
pub mod modules;
pub mod net;
pub mod payloads;
pub mod platform;
pub mod portfwd;
pub mod pty;
pub mod session;
pub mod terminal;
pub mod transfer;
pub mod util;
pub mod worker;

/// Program name.
pub const PROGRAM: &str = "penelope";
/// Version reported by `--version` (matches the upstream Python version).
pub const VERSION: &str = "0.21.13";

pub use config::Options;
pub use core::App;
pub use error::{Error, Result};

/// High-level library facade for exploit code.
pub struct Penelope {
    /// Application context.
    pub app: App,
}

impl Penelope {
    /// Create a new Penelope runtime from options.
    pub fn new(options: Options) -> Result<Self> {
        Ok(Penelope {
            app: App::new(options)?,
        })
    }

    /// Add a reverse-shell listener (equivalent to Python `penelope.Listener()`).
    pub fn listener(&mut self, host: &str, port: Option<u16>) -> Result<u32> {
        self.app.add_listener(host, port, Vec::new())
    }

    /// Connect to a bind shell (equivalent to Python `penelope.Connect(host, port)`).
    pub fn connect(&mut self, host: &str, port: u16) -> Result<u32> {
        self.app.connect_bind_shell(host, Some(port))
    }

    /// Adopt an already-connected socket (equivalent to `penelope.Session(sock, ip, port)`).
    pub fn adopt_stream(
        &mut self,
        stream: std::net::TcpStream,
        peer_ip: &str,
        peer_port: u16,
    ) -> Result<u32> {
        self.app.adopt_stream(stream, peer_ip, peer_port)
    }

    /// Run the interactive Main Menu (blocking), then clean up.
    pub fn start(mut self) -> Result<()> {
        let result = self.app.run();
        self.app.shutdown();
        self.app.options.cleanup_ephemeral();
        result
    }

    /// Access the underlying application context.
    pub fn app(&mut self) -> &mut App {
        &mut self.app
    }
}
