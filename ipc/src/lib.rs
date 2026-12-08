//! Local IPC between the BTA service and the desktop app.
//!
//! Messages are newline-delimited UTF-8 JSON in both directions over the named pipe
//! [`PIPE_NAME`]. The service runs a [`PipeServer`]; the desktop app runs a [`PipeClient`], which
//! reconnects on its own. [`launch_elevated`] and [`run_elevated`] start a program through the
//! UAC prompt, for example `bta-service install`.

#![cfg(windows)]

mod client;
mod connection;
mod elevate;
mod frame;
mod pipe;
mod security;
mod server;
mod win;

pub use client::{ClientEvent, ClientOptions, PipeClient};
pub use connection::DisconnectReason;
pub use elevate::{launch_elevated, run_elevated};
pub use security::{PIPE_SDDL, ServerTrust};
pub use server::{ClientId, Handler, PipeServer, ServerHandle, ServerOptions};

pub const PIPE_NAME: &str = r"\\.\pipe\bta-service";

/// Largest message accepted or sent, newline excluded. A peer that exceeds it is disconnected.
pub const MAX_MESSAGE_LEN: usize = 4 * 1024 * 1024;
