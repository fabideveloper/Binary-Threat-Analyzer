use std::collections::HashMap;
use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_NO_DATA};

use crate::PIPE_NAME;
use crate::connection::{Connection, DisconnectReason, Outbox};
use crate::frame;
use crate::pipe::{self, OverlappedPipe};
use crate::security::{PIPE_SDDL, SecurityDescriptor};
use crate::win::{Event, lock, to_wide, wait_any};

const RETRY_DELAY: Duration = Duration::from_millis(250);

pub struct ServerOptions {
    /// Full pipe path, `\\.\pipe\...`.
    pub pipe_name: String,
    /// Connections beyond this many are closed as soon as they connect.
    pub max_clients: usize,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self { pipe_name: PIPE_NAME.to_owned(), max_clients: 16 }
    }
}

/// Identifies one client connection. Never reused while the server runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ClientId(u64);

impl fmt::Display for ClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Server callbacks. Every client is served on its own thread: calls for one client arrive in
/// order, calls for different clients can overlap. While a callback runs, its client's messages
/// are neither read nor written, so hand long work to another thread and answer later through
/// [`ServerHandle::send_to`].
pub trait Handler: Send + Sync + 'static {
    /// A message from `client`. The returned value, if any, goes back to that client only.
    fn on_message(&self, client: ClientId, message: Value) -> Option<Value>;

    /// `client` connected and is already included in broadcasts. The returned value, if any,
    /// is queued for it, for example a snapshot of the current state.
    fn on_connect(&self, _client: ClientId) -> Option<Value> {
        None
    }

    /// `client` is gone and no longer included in broadcasts.
    fn on_disconnect(&self, _client: ClientId, _reason: &DisconnectReason) {}
}

impl<F> Handler for F
where
    F: Fn(ClientId, Value) -> Option<Value> + Send + Sync + 'static,
{
    fn on_message(&self, client: ClientId, message: Value) -> Option<Value> {
        self(client, message)
    }
}

struct Shared {
    stop: Event,
    clients: Mutex<HashMap<ClientId, Arc<Outbox>>>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    next_id: AtomicU64,
    max_clients: usize,
}

/// Sends through a running [`PipeServer`] from any thread. After shutdown it reaches no one.
#[derive(Clone)]
pub struct ServerHandle {
    shared: Arc<Shared>,
}

impl ServerHandle {
    /// Queues `message` for every connected client; returns how many it was queued for.
    pub fn broadcast<T: Serialize + ?Sized>(&self, message: &T) -> io::Result<usize> {
        let frame = frame::encode(message)?;
        let clients = lock(&self.shared.clients);
        Ok(clients.values().filter(|outbox| outbox.push(Arc::clone(&frame)).is_ok()).count())
    }

    /// Queues `message` for one client.
    pub fn send_to<T: Serialize + ?Sized>(&self, client: ClientId, message: &T) -> io::Result<()> {
        let frame = frame::encode(message)?;
        self.outbox(client)?.push(frame)
    }

    /// Closes the connection to `client` after writing what is already queued for it. Returns
    /// false if it was not connected.
    pub fn disconnect(&self, client: ClientId) -> bool {
        self.outbox(client).map(|outbox| outbox.close()).is_ok()
    }

    pub fn clients(&self) -> Vec<ClientId> {
        let mut clients: Vec<ClientId> = lock(&self.shared.clients).keys().copied().collect();
        clients.sort_unstable();
        clients
    }

    pub fn client_count(&self) -> usize {
        lock(&self.shared.clients).len()
    }

    fn outbox(&self, client: ClientId) -> io::Result<Arc<Outbox>> {
        lock(&self.shared.clients)
            .get(&client)
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, format!("client {client} is not connected")))
    }
}

/// Named-pipe server speaking newline-delimited JSON. Stops on [`PipeServer::shutdown`] or drop.
pub struct PipeServer {
    handle: ServerHandle,
    accept: Option<JoinHandle<()>>,
}

impl PipeServer {
    /// Claims the pipe name and accepts clients in the background. Fails with
    /// [`io::ErrorKind::AddrInUse`] if any other process or server already holds the name.
    pub fn start(options: ServerOptions, handler: impl Handler) -> io::Result<Self> {
        let name = to_wide(OsStr::new(&options.pipe_name))?;
        let security = SecurityDescriptor::from_sddl(PIPE_SDDL)?;
        let first = pipe::create_instance(&name, &security, true).map_err(|error| claim_error(error, &options))?;
        let listener = OverlappedPipe::new(first)?;
        let shared = Arc::new(Shared {
            stop: Event::manual()?,
            clients: Mutex::default(),
            threads: Mutex::default(),
            next_id: AtomicU64::new(1),
            max_clients: options.max_clients,
        });
        let handler: Arc<dyn Handler> = Arc::new(handler);
        let accept = thread::Builder::new().name("bta-ipc-accept".to_owned()).spawn({
            let shared = Arc::clone(&shared);
            move || accept_loop(&shared, &handler, &name, &security, listener)
        })?;
        Ok(Self { handle: ServerHandle { shared }, accept: Some(accept) })
    }

    pub fn handle(&self) -> &ServerHandle {
        &self.handle
    }

    /// Stops accepting, writes what is already queued (up to a second), closes every connection
    /// and waits for the server's threads. Callbacks still running are waited for too.
    pub fn shutdown(mut self) {
        self.stop();
    }

    fn stop(&mut self) {
        let shared = &self.handle.shared;
        shared.stop.set();
        if let Some(accept) = self.accept.take() {
            let _ = accept.join();
        }
        let current = thread::current().id();
        for thread in std::mem::take(&mut *lock(&shared.threads)) {
            if thread.thread().id() != current {
                let _ = thread.join();
            }
        }
    }
}

impl Drop for PipeServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn claim_error(error: io::Error, options: &ServerOptions) -> io::Error {
    if error.raw_os_error() != Some(ERROR_ACCESS_DENIED as i32) {
        return error;
    }
    io::Error::new(
        io::ErrorKind::AddrInUse,
        format!(
            "{} is already in use: another BTA service is running or another process has claimed the name",
            options.pipe_name
        ),
    )
}

enum Accept {
    Connected,
    Failed,
    Stopped,
}

fn accept_loop(
    shared: &Arc<Shared>,
    handler: &Arc<dyn Handler>,
    name: &[u16],
    security: &SecurityDescriptor,
    mut listener: OverlappedPipe,
) {
    loop {
        let connected = match wait_for_client(&mut listener, &shared.stop) {
            Accept::Connected => true,
            Accept::Failed => false,
            Accept::Stopped => return,
        };
        // The next instance exists before this one is handed off or closed, so the name is never
        // released and no other process can claim it in between.
        let Some(next) = next_listener(name, security, &shared.stop) else {
            return;
        };
        let current = std::mem::replace(&mut listener, next);
        if connected {
            admit(shared, handler, current);
        } else {
            drop(current);
            if shared.stop.wait(RETRY_DELAY) {
                return;
            }
        }
    }
}

fn wait_for_client(listener: &mut OverlappedPipe, stop: &Event) -> Accept {
    loop {
        if stop.is_set() {
            return Accept::Stopped;
        }
        match listener.start_connect() {
            Ok(true) => return Accept::Connected,
            Ok(false) => break,
            // A client connected and left before we got here; reset the instance and listen again.
            Err(error) if error.raw_os_error() == Some(ERROR_NO_DATA as i32) => {
                if listener.disconnect().is_err() {
                    return Accept::Failed;
                }
            }
            Err(_) => return Accept::Failed,
        }
    }
    match wait_any(&[stop.raw(), listener.read_event()], None) {
        Ok(Some(0)) => Accept::Stopped,
        Ok(Some(_)) if listener.finish_connect().is_ok() => Accept::Connected,
        _ => Accept::Failed,
    }
}

fn next_listener(name: &[u16], security: &SecurityDescriptor, stop: &Event) -> Option<OverlappedPipe> {
    loop {
        match pipe::create_instance(name, security, false).and_then(OverlappedPipe::new) {
            Ok(listener) => return Some(listener),
            Err(_) if stop.wait(RETRY_DELAY) => return None,
            Err(_) => {}
        }
    }
}

fn admit(shared: &Arc<Shared>, handler: &Arc<dyn Handler>, pipe: OverlappedPipe) {
    if lock(&shared.clients).len() >= shared.max_clients {
        return;
    }
    let Ok(connection) = Connection::new(pipe) else {
        return;
    };
    let id = ClientId(shared.next_id.fetch_add(1, Ordering::Relaxed));
    lock(&shared.clients).insert(id, Arc::clone(connection.outbox()));
    let spawned = thread::Builder::new().name(format!("bta-ipc-conn-{id}")).spawn({
        let shared = Arc::clone(shared);
        let handler = Arc::clone(handler);
        move || serve(&shared, handler.as_ref(), id, connection)
    });
    match spawned {
        Ok(thread) => {
            let mut threads = lock(&shared.threads);
            threads.retain(|thread| !thread.is_finished());
            threads.push(thread);
        }
        Err(_) => {
            lock(&shared.clients).remove(&id);
        }
    }
}

fn serve(shared: &Shared, handler: &dyn Handler, id: ClientId, mut connection: Connection) {
    let registration = Registration { shared, id };
    let outbox = Arc::clone(connection.outbox());
    let reason = match handler.on_connect(id).map(|greeting| frame::encode(&greeting)).transpose() {
        Err(error) => DisconnectReason::Io(error),
        Ok(greeting) => {
            if let Some(greeting) = greeting {
                let _ = outbox.push(greeting);
            }
            connection.run(&shared.stop, |message| {
                if let Some(reply) = handler.on_message(id, message) {
                    // A full outbox ends the connection on the loop's next turn.
                    let _ = outbox.push(frame::encode(&reply)?);
                }
                Ok(())
            })
        }
    };
    drop(connection);
    drop(registration);
    handler.on_disconnect(id, &reason);
}

/// Takes a client off the broadcast list when its thread ends, even if a callback panicked.
struct Registration<'a> {
    shared: &'a Shared,
    id: ClientId,
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        lock(&self.shared.clients).remove(&self.id);
    }
}
