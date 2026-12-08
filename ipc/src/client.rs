use std::ffi::OsStr;
use std::io;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_PIPE_BUSY};

use crate::PIPE_NAME;
use crate::connection::{Connection, DisconnectReason, Outbox};
use crate::frame;
use crate::pipe::{self, OverlappedPipe};
use crate::security::{self, ServerTrust};
use crate::win::{self, Event, lock, to_wide};

/// All instances were busy for a moment, typically while the server sets up the next one.
const BUSY_RETRY: Duration = Duration::from_millis(20);
const MIN_RETRY: Duration = Duration::from_millis(10);

pub struct ClientOptions {
    /// Full pipe path, `\\.\pipe\...`.
    pub pipe_name: String,
    pub trust: ServerTrust,
    /// Delay before the first retry; it doubles after every failed attempt up to `retry_max`.
    pub retry_min: Duration,
    pub retry_max: Duration,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            pipe_name: PIPE_NAME.to_owned(),
            trust: ServerTrust::default(),
            retry_min: Duration::from_millis(100),
            retry_max: Duration::from_secs(2),
        }
    }
}

#[derive(Debug)]
pub enum ClientEvent {
    /// Connected to a server that passed the trust check; `send` works from now on.
    Connected,
    Message(Value),
    /// The connection ended. Unless the client is being stopped, it reconnects by itself.
    Disconnected(DisconnectReason),
    /// A pipe with the name exists but was refused, because it failed the [`ServerTrust`] check
    /// or denied us access. Retried like any failed attempt.
    Rejected(io::Error),
}

/// Client end of the service pipe. Connects in the background, reconnects whenever the
/// connection drops, and reports everything through one callback.
pub struct PipeClient {
    shared: Arc<ClientShared>,
    worker: Option<JoinHandle<()>>,
}

struct ClientShared {
    stop: Event,
    outbox: Mutex<Option<Arc<Outbox>>>,
}

impl PipeClient {
    /// Starts connecting. `on_event` runs on the client's own thread, one event at a time, and
    /// no messages are read while it runs.
    pub fn start<F>(options: ClientOptions, on_event: F) -> io::Result<Self>
    where
        F: FnMut(ClientEvent) + Send + 'static,
    {
        let name = to_wide(OsStr::new(&options.pipe_name))?;
        let shared = Arc::new(ClientShared { stop: Event::manual()?, outbox: Mutex::new(None) });
        let worker = thread::Builder::new().name("bta-ipc-client".to_owned()).spawn({
            let shared = Arc::clone(&shared);
            move || run(&shared, &name, &options, on_event)
        })?;
        Ok(Self { shared, worker: Some(worker) })
    }

    /// Queues `message` for the server. Fails with [`io::ErrorKind::NotConnected`] while
    /// disconnected: nothing is kept for later.
    pub fn send<T: Serialize + ?Sized>(&self, message: &T) -> io::Result<()> {
        let frame = frame::encode(message)?;
        let outbox = lock(&self.shared.outbox)
            .clone()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "not connected to the BTA service"))?;
        outbox.push(frame)
    }

    pub fn is_connected(&self) -> bool {
        lock(&self.shared.outbox).as_ref().is_some_and(|outbox| outbox.is_open())
    }

    /// Disconnects after writing what is already queued (up to a second) and waits for the
    /// client thread, unless called from `on_event` itself.
    pub fn stop(mut self) {
        self.halt();
    }

    fn halt(&mut self) {
        self.shared.stop.set();
        if let Some(worker) = self.worker.take()
            && worker.thread().id() != thread::current().id()
        {
            let _ = worker.join();
        }
    }
}

impl Drop for PipeClient {
    fn drop(&mut self) {
        self.halt();
    }
}

enum Attempt {
    Busy,
    Unavailable,
    Rejected(io::Error),
}

fn run(shared: &ClientShared, name: &[u16], options: &ClientOptions, mut on_event: impl FnMut(ClientEvent)) {
    let mut backoff = Backoff::new(options.retry_min, options.retry_max);
    while !shared.stop.is_set() {
        let wait = match connect(name, options.trust) {
            Ok(mut connection) => {
                *lock(&shared.outbox) = Some(Arc::clone(connection.outbox()));
                on_event(ClientEvent::Connected);
                let connected_at = Instant::now();
                let reason = connection.run(&shared.stop, |message| {
                    on_event(ClientEvent::Message(message));
                    Ok(())
                });
                *lock(&shared.outbox) = None;
                drop(connection);
                let stopped = matches!(reason, DisconnectReason::Stopped);
                on_event(ClientEvent::Disconnected(reason));
                if stopped {
                    return;
                }
                // A connection that lasted counts as healthy; one dropped right away keeps backing off.
                if connected_at.elapsed() >= backoff.max {
                    backoff.reset();
                }
                backoff.next()
            }
            Err(Attempt::Busy) => BUSY_RETRY,
            Err(Attempt::Rejected(error)) => {
                on_event(ClientEvent::Rejected(error));
                backoff.next()
            }
            Err(Attempt::Unavailable) => backoff.next(),
        };
        if shared.stop.wait(wait) {
            return;
        }
    }
}

struct Backoff {
    delay: Duration,
    min: Duration,
    max: Duration,
}

impl Backoff {
    fn new(min: Duration, max: Duration) -> Self {
        let min = min.max(MIN_RETRY);
        Self { delay: min, min, max: max.max(min) }
    }

    fn reset(&mut self) {
        self.delay = self.min;
    }

    fn next(&mut self) -> Duration {
        let current = self.delay;
        self.delay = self.delay.saturating_mul(2).min(self.max);
        current
    }
}

fn connect(name: &[u16], trust: ServerTrust) -> Result<Connection, Attempt> {
    let handle = pipe::open_client(name).map_err(|error| match error.raw_os_error().map(|code| code as u32) {
        Some(ERROR_PIPE_BUSY) => Attempt::Busy,
        Some(ERROR_ACCESS_DENIED) => Attempt::Rejected(error),
        _ => Attempt::Unavailable,
    })?;
    security::verify_server(win::raw(&handle), trust).map_err(Attempt::Rejected)?;
    OverlappedPipe::new(handle).and_then(Connection::new).map_err(|_| Attempt::Unavailable)
}
