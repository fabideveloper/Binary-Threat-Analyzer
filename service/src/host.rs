//! The running service: the pipe the app connects to, the monitor, and the event sources.

use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bta_ipc::{ClientId, Handler, PipeServer, ServerHandle, ServerOptions};
use bta_protocol::{ClientMessage, LiveEvent, ServerMessage};
use serde_json::Value;

use crate::monitor::{self, Monitor, Publish};
use crate::protection::{self, Protection};
use crate::regwatch::{self, Nudge};
use crate::renames;
use crate::shield::{self, Shield};
use crate::sources::{Sources, Tap};
use crate::win;

/// Events kept for an app that connects later, so it can show what just happened.
const RECENT: usize = 300;
const STATUS_EVERY: Duration = Duration::from_secs(2);
const CHECK_SOURCES_EVERY: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Console,
    Service,
}

pub struct Options {
    /// BTA's data folder: settings.json, and threat data in its `data` subfolder.
    pub data: PathBuf,
    /// Writes every raw event and everything sent to the app here, for troubleshooting.
    pub log: Option<PathBuf>,
}

struct Shared {
    recent: Mutex<VecDeque<LiveEvent>>,
    server: OnceLock<ServerHandle>,
    monitor: OnceLock<Arc<monitor::Shared>>,
    shield: OnceLock<Arc<Shield>>,
    protection: OnceLock<Arc<Protection>>,
    /// Alerts for the next app that connects, such as about the service's own last run.
    notices: Mutex<Vec<LiveEvent>>,
    hello: ServerMessage,
    log: Option<Mutex<File>>,
}

impl Shared {
    fn status(&self) -> ServerMessage {
        let get = |pick: fn(&monitor::Stats) -> u64| self.monitor.get().map_or(0, |m| pick(&m.stats));
        ServerMessage::Status {
            checked: get(|s| s.checked.load(Ordering::Relaxed)),
            found: get(|s| s.found.load(Ordering::Relaxed)),
            events: get(|s| s.events.load(Ordering::Relaxed)),
            dropped: get(|s| s.dropped.load(Ordering::Relaxed)),
        }
    }

    fn shield(&self) -> Option<ServerMessage> {
        self.shield.get().map(|s| ServerMessage::Shield { shield: s.status() })
    }

    fn protection(&self) -> Option<ServerMessage> {
        self.protection.get().map(|p| {
            let s = p.get();
            ServerMessage::Protection { developer_mode: s.developer_mode, shield: s.shield }
        })
    }

    fn log(&self, line: &str) {
        if let Some(file) = &self.log {
            let mut f = file.lock().unwrap_or_else(|e| e.into_inner());
            let _ = writeln!(f, "{} {line}", win::now_ms());
        }
    }

    fn publish(&self, event: LiveEvent) {
        if self.log.is_some() {
            self.log(&format!("EVENT {}", serde_json::to_string(&event).unwrap_or_default()));
        }
        {
            let mut recent = self.recent.lock().unwrap_or_else(|e| e.into_inner());
            if recent.len() >= RECENT {
                recent.pop_front();
            }
            recent.push_back(event.clone());
        }
        if let Some(server) = self.server.get() {
            let _ = server.broadcast(&ServerMessage::Event { event });
        }
    }
}

struct Clients(Arc<Shared>);

impl Handler for Clients {
    fn on_message(&self, _client: ClientId, message: Value) -> Option<Value> {
        match serde_json::from_value::<ClientMessage>(message) {
            Ok(ClientMessage::Status) => serde_json::to_value(self.0.status()).ok(),
            Ok(ClientMessage::Settings) => {
                if let Some(s) = self.0.shield.get() {
                    s.poke();
                }
                None
            }
            _ => None,
        }
    }

    fn on_connect(&self, client: ClientId) -> Option<Value> {
        let server = self.0.server.get()?;
        let _ = server.send_to(client, &self.0.hello);
        let events: Vec<LiveEvent> = self.0.recent.lock().unwrap_or_else(|e| e.into_inner()).iter().cloned().collect();
        let _ = server.send_to(client, &ServerMessage::Recent { events });
        let _ = server.send_to(client, &self.0.status());
        if let Some(shield) = self.0.shield() {
            let _ = server.send_to(client, &shield);
        }
        if let Some(protection) = self.0.protection() {
            let _ = server.send_to(client, &protection);
        }
        for event in std::mem::take(&mut *self.0.notices.lock().unwrap_or_else(|e| e.into_inner())) {
            let _ = server.send_to(client, &ServerMessage::Event { event });
        }
        None
    }
}

/// Notes that the service is running. If the note from its last run is still there and that
/// run started after Windows did, it didn't shut down cleanly: it was ended or crashed.
fn mark_running(store: Option<&Path>) -> Option<LiveEvent> {
    use windows_sys::Win32::System::SystemInformation::GetTickCount64;
    let file = store?.join("running.json");
    // SAFETY: plain call.
    let booted = win::now_ms().saturating_sub(unsafe { GetTickCount64() });
    let last: Option<Value> = fs::read(&file).ok().and_then(|b| serde_json::from_slice(&b).ok());
    let notice = last.and_then(|v| v["started"].as_u64()).filter(|started| *started >= booted).map(|_| {
        LiveEvent::stopped_by_force("BTA's service didn't shut down properly the last time it ran: it was ended by force or it crashed. It is running again now.")
    });
    let _ = fs::write(&file, format!("{{\"pid\":{},\"started\":{}}}", std::process::id(), win::now_ms()));
    notice
}

pub struct Host {
    server: PipeServer,
    store: Option<PathBuf>,
    monitor: Option<Monitor>,
    journal_stop: Arc<AtomicBool>,
    journal: Vec<JoinHandle<()>>,
    ticker: Option<(Sender<()>, JoinHandle<()>)>,
}

impl Host {
    pub fn start(mode: Mode, options: Options) -> Result<Self, String> {
        let log = match &options.log {
            Some(path) => Some(Mutex::new(File::create(path).map_err(|e| format!("can't write the log {}: {e}", path.display()))?)),
            None => None,
        };
        let hello = ServerMessage::Hello {
            version: env!("CARGO_PKG_VERSION").into(),
            elevated: mode == Mode::Service || win::is_elevated(),
            since: win::now_ms(),
            data_dir: options.data.display().to_string(),
        };
        let shared = Arc::new(Shared {
            recent: Mutex::new(VecDeque::new()),
            server: OnceLock::new(),
            monitor: OnceLock::new(),
            shield: OnceLock::new(),
            protection: OnceLock::new(),
            notices: Mutex::new(Vec::new()),
            hello,
            log,
        });

        let server = PipeServer::start(ServerOptions::default(), Clients(shared.clone())).map_err(|e| match e.kind() {
            ErrorKind::AddrInUse => "BTA's service is already running.".to_owned(),
            _ => format!("can't open the pipe for the app: {e}"),
        })?;
        let _ = shared.server.set(server.handle().clone());

        let publish: Publish = {
            let shared = shared.clone();
            Arc::new(move |e: LiveEvent| shared.publish(e))
        };
        let nudge = Nudge::new();
        let store = protection::store();
        shared.notices.lock().unwrap_or_else(|e| e.into_inner()).extend(mark_running(store.as_deref()));
        let protection = Arc::new(Protection::load(store.as_deref(), &options.data));
        let shield = Shield::new(options.data.clone(), store.clone(), protection.clone());
        let _ = shared.shield.set(shield.clone());
        let _ = shared.protection.set(protection.clone());
        let monitor = Monitor::start(options.data, publish, nudge.clone(), shield.clone(), protection);
        let _ = shared.monitor.set(monitor.shared.clone());

        let tap: Option<Tap> = shared.log.is_some().then(|| {
            let shared = shared.clone();
            Arc::new(move |e: &crate::etw::EtwEvent| shared.log(&format!("ETW {e:?}"))) as Tap
        });
        let mut sources = Sources::new(monitor.feed.clone(), tap);
        if let Err(e) = sources.ensure() {
            sources.stop();
            monitor.stop();
            server.shutdown();
            return Err(e);
        }

        let journal_stop = Arc::new(AtomicBool::new(false));
        let mut journal = renames::follow(monitor.feed.clone(), journal_stop.clone(), shield.clone());
        journal.push(shield::run(shield, monitor.feed.clone(), journal_stop.clone()));
        if let Some(nudge) = nudge {
            journal.push(regwatch::follow(monitor.feed.clone(), nudge, journal_stop.clone()));
        }

        let (tx, rx) = mpsc::channel::<()>();
        let ticker = thread::spawn(move || {
            let mut checked = Instant::now();
            let (mut shown, mut enforced) = (None, None);
            while let Err(RecvTimeoutError::Timeout) = rx.recv_timeout(STATUS_EVERY) {
                if let Some(server) = shared.server.get() {
                    let _ = server.broadcast(&shared.status());
                    let now = shared.shield.get().map(|s| s.status());
                    if now != shown {
                        if let Some(message) = shared.shield() {
                            let _ = server.broadcast(&message);
                        }
                        shown = now;
                    }
                    let now = shared.protection.get().map(|p| p.get());
                    if now != enforced {
                        if let Some(message) = shared.protection() {
                            let _ = server.broadcast(&message);
                        }
                        enforced = now;
                    }
                }
                if checked.elapsed() >= CHECK_SOURCES_EVERY {
                    checked = Instant::now();
                    if let Err(e) = sources.ensure() {
                        shared.log(&format!("ERROR restarting event tracing: {e}"));
                    }
                }
            }
            sources.stop();
        });

        Ok(Self { server, store, monitor: Some(monitor), journal_stop, journal, ticker: Some((tx, ticker)) })
    }

    pub fn stop(mut self) {
        let _ = self.server.handle().broadcast(&ServerMessage::Stopping);
        if let Some((tx, ticker)) = self.ticker.take() {
            drop(tx);
            let _ = ticker.join();
        }
        self.journal_stop.store(true, Ordering::Relaxed);
        for t in self.journal.drain(..) {
            let _ = t.join();
        }
        if let Some(monitor) = self.monitor.take() {
            monitor.stop();
        }
        self.server.shutdown();
        if let Some(store) = &self.store {
            let _ = fs::remove_file(store.join("running.json"));
        }
    }
}
