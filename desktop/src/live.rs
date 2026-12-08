use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bta_protocol::{LiveEvent, ProcessInfo};
use notify::event::{CreateKind, ModifyKind, RenameMode};
use notify::{EventKind, RecursiveMode, Watcher};
use serde::Serialize;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind, Users};
use tauri::{AppHandle, Emitter, Manager};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::UI::Shell::{FOLDERID_Desktop, FOLDERID_Downloads, SHGetKnownFolderPath};

use crate::scan::Scans;
use crate::store::{Store, data_dir, now};
use crate::util::{VersionInfo, from_wide, version_info};

/// How long a file must stay unchanged before it is scanned, so downloads and installers
/// are checked once they're complete rather than on every write.
const SETTLE: Duration = Duration::from_millis(1500);
const MAX_PENDING: usize = 5000;
/// File and folder events allowed per second before the rest are condensed into one
/// "N more changes" line, so a burst in Temp can't drown everything else.
const FILE_EVENTS_PER_SECOND: u32 = 40;
const POLL: Duration = Duration::from_millis(500);

#[derive(Serialize, Clone)]
pub struct LiveStatus {
    enabled: bool,
    watching: Vec<String>,
    checked: u64,
    found: u64,
    since: u64,
    service: bool,
}

pub struct Live {
    enabled: AtomicBool,
    service: AtomicBool,
    checked: AtomicU64,
    service_checked: AtomicU64,
    found: AtomicU64,
    since: AtomicU64,
    next_id: AtomicU64,
    watching: Mutex<Vec<String>>,
    watcher: Mutex<Option<notify::RecommendedWatcher>>,
}

impl Live {
    /// Built before any window can ask for the status, so the UI never sees a half-started
    /// Live watch.
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled: AtomicBool::new(enabled),
            service: AtomicBool::new(false),
            checked: AtomicU64::new(0),
            service_checked: AtomicU64::new(0),
            found: AtomicU64::new(0),
            since: AtomicU64::new(now()),
            next_id: AtomicU64::new(1),
            watching: Mutex::new(folders().iter().map(|p| p.display().to_string()).collect()),
            watcher: Mutex::new(None),
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// While BTA's service is connected it reports everything system-wide, so the app's
    /// own watchers stay quiet to avoid showing each change twice.
    pub fn set_service(&self, connected: bool) {
        self.service.store(connected, Ordering::Relaxed);
    }

    pub fn service(&self) -> bool {
        self.service.load(Ordering::Relaxed)
    }

    pub fn set_service_checked(&self, n: u64) {
        self.service_checked.store(n, Ordering::Relaxed);
    }

    /// The app numbers every event it shows, including the service's, so they never clash.
    pub fn take_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }
}

#[derive(Clone)]
struct Snapshot {
    name: String,
    path: Option<PathBuf>,
    ppid: u32,
    cmd: String,
    user: String,
    started: u64,
}

enum Job {
    File { path: PathBuf, action: &'static str, from: Option<PathBuf> },
    Folder { path: PathBuf, action: &'static str, from: Option<PathBuf> },
    Removed { path: PathBuf },
    Started { pid: u32, snap: Snapshot, parent: String },
    Exited { pid: u32, snap: Snapshot },
    Startup { action: &'static str, name: String, location: String, cmd: String },
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

fn known_folder(id: &windows_sys::core::GUID) -> Option<PathBuf> {
    let mut out: *mut u16 = std::ptr::null_mut();
    let ok = unsafe { SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut out) } == 0;
    let path = ok.then(|| PathBuf::from(unsafe { from_wide(out) }));
    unsafe { CoTaskMemFree(out as *const c_void) };
    path
}

/// Where downloads, desktop drops, temporary files and per-user startup items land.
fn folders() -> Vec<PathBuf> {
    let mut list: Vec<PathBuf> = [known_folder(&FOLDERID_Downloads), known_folder(&FOLDERID_Desktop)].into_iter().flatten().collect();
    list.extend(std::env::var("TEMP").ok().map(PathBuf::from));
    list.extend(std::env::var("APPDATA").ok().map(|a| PathBuf::from(a).join("Microsoft\\Windows\\Start Menu\\Programs\\Startup")));
    let mut seen = HashSet::new();
    list.retain(|p| p.is_dir() && seen.insert(p.to_string_lossy().to_lowercase()));
    list
}

fn name_of(path: &Path) -> String {
    path.file_name().map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned())
}

fn folder_of(path: &Path) -> String {
    path.parent().map(|p| p.display().to_string()).unwrap_or_default()
}

fn snapshot(sys: &mut System, users: Option<&Users>) -> HashMap<u32, Snapshot> {
    let kind = ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet).with_cmd(UpdateKind::OnlyIfNotSet).with_user(UpdateKind::OnlyIfNotSet);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    sys.processes()
        .iter()
        .map(|(pid, p)| {
            let snap = Snapshot {
                name: p.name().to_string_lossy().into_owned(),
                path: p.exe().map(PathBuf::from),
                ppid: p.parent().map_or(0, Pid::as_u32),
                cmd: p.cmd().iter().map(|a| a.to_string_lossy()).collect::<Vec<_>>().join(" "),
                user: p.user_id().map(|u| crate::processes::account_name(u, users)).unwrap_or_default(),
                started: p.start_time(),
            };
            (pid.as_u32(), snap)
        })
        .collect()
}

/// Upper-cases the drive letter, since Windows may report the same folder as `c:\…` and
/// `C:\…`.
fn normalize(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    let mut chars = s.chars();
    match (chars.next(), chars.next()) {
        (Some(d), Some(':')) if d.is_ascii_lowercase() => PathBuf::from(format!("{}{}", d.to_ascii_uppercase(), &s[1..])),
        _ => path.to_path_buf(),
    }
}

fn watch_files(app: &AppHandle, tx: mpsc::Sender<Job>) {
    let own = data_dir().to_string_lossy().to_lowercase();
    let mut rename_from: Option<PathBuf> = None;
    let mut recent: HashMap<(String, String), Instant> = HashMap::new();
    let watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
        let Ok(event) = res else { return };
        let Some(path) = event.paths.first().map(|p| normalize(p)) else { return };
        let lower = path.to_string_lossy().to_lowercase();
        if lower.starts_with(&own) {
            return;
        }
        let key = (lower, format!("{:?}", event.kind));
        let now = Instant::now();
        if recent.get(&key).is_some_and(|t| now.duration_since(*t) < Duration::from_millis(400)) {
            return;
        }
        recent.insert(key, now);
        if recent.len() > 512 {
            recent.retain(|_, t| now.duration_since(*t) < Duration::from_secs(2));
        }
        let job = match event.kind {
            EventKind::Create(CreateKind::Folder) => Job::Folder { path, action: "created", from: None },
            EventKind::Create(_) if path.is_dir() => Job::Folder { path, action: "created", from: None },
            EventKind::Create(_) => Job::File { path, action: "created", from: None },
            EventKind::Modify(ModifyKind::Name(RenameMode::From)) => {
                rename_from = Some(path);
                return;
            }
            EventKind::Modify(ModifyKind::Name(RenameMode::To)) => {
                let from = rename_from.take();
                if path.is_dir() { Job::Folder { path, action: "renamed", from } } else { Job::File { path, action: "renamed", from } }
            }
            EventKind::Modify(ModifyKind::Name(RenameMode::Both)) => {
                let to = event.paths.get(1).map(|p| normalize(p)).unwrap_or_else(|| path.clone());
                if to.is_dir() { Job::Folder { path: to, action: "renamed", from: Some(path) } } else { Job::File { path: to, action: "renamed", from: Some(path) } }
            }
            EventKind::Modify(_) if path.is_file() => Job::File { path, action: "changed", from: None },
            EventKind::Remove(_) => Job::Removed { path },
            _ => return,
        };
        let _ = tx.send(job);
    });
    let live = app.state::<Live>();
    if let Ok(mut w) = watcher {
        for folder in folders() {
            let _ = w.watch(&folder, RecursiveMode::Recursive);
        }
        *live.watcher.lock().unwrap_or_else(|e| e.into_inner()) = Some(w);
    }
}

fn watch_processes(tx: mpsc::Sender<Job>) {
    std::thread::spawn(move || {
        let Ok(mut sys) = System::new() else { return };
        let mut users = Users::new_with_refreshed_list().ok();
        let mut known = snapshot(&mut sys, users.as_ref());
        let mut ticks = 0u32;
        loop {
            std::thread::sleep(POLL);
            ticks += 1;
            if ticks % 120 == 0 {
                users = Users::new_with_refreshed_list().ok().or(users);
            }
            let current = snapshot(&mut sys, users.as_ref());
            for (pid, snap) in &current {
                if !known.contains_key(pid) {
                    let parent = current.get(&snap.ppid).or_else(|| known.get(&snap.ppid)).map(|p| p.name.clone()).unwrap_or_default();
                    let _ = tx.send(Job::Started { pid: *pid, snap: snap.clone(), parent });
                }
            }
            for (pid, snap) in &known {
                if !current.contains_key(pid) {
                    let _ = tx.send(Job::Exited { pid: *pid, snap: snap.clone() });
                }
            }
            known = current;
        }
    });
}

fn watch_startup(tx: mpsc::Sender<Job>) {
    std::thread::spawn(move || {
        let index = |list: Vec<crate::autostart::Autostart>| -> HashMap<String, crate::autostart::Autostart> {
            list.into_iter().map(|a| (format!("{}|{}", a.location(), a.name()), a)).collect()
        };
        let mut known = index(crate::autostart::entries());
        loop {
            std::thread::sleep(Duration::from_secs(5));
            let current = index(crate::autostart::entries());
            for (key, a) in &current {
                if !known.contains_key(key) {
                    let _ = tx.send(Job::Startup { action: "added", name: a.name().into(), location: a.location().into(), cmd: a.cmd.clone() });
                }
            }
            for (key, a) in &known {
                if !current.contains_key(key) {
                    let _ = tx.send(Job::Startup { action: "removed", name: a.name().into(), location: a.location().into(), cmd: a.cmd.clone() });
                }
            }
            known = current;
        }
    });
}

/// Starts watching. Live watch only reads files; it reports what it finds and never
/// changes anything.
pub fn start(app: &AppHandle) {
    let (tx, rx) = mpsc::channel::<Job>();
    watch_files(app, tx.clone());
    watch_processes(tx.clone());
    watch_startup(tx);
    let app = app.clone();
    std::thread::spawn(move || Worker::new(app).run(rx));
}

struct Pending {
    due: Instant,
    action: &'static str,
    from: Option<PathBuf>,
}

struct Worker {
    app: AppHandle,
    pending: HashMap<PathBuf, Pending>,
    versions: HashMap<PathBuf, VersionInfo>,
    window: Instant,
    shown: u32,
    held: HashMap<String, u32>,
    roots: Vec<String>,
}

impl Worker {
    fn new(app: AppHandle) -> Self {
        let roots = folders().iter().map(|p| p.display().to_string()).collect();
        Self { app, pending: HashMap::new(), versions: HashMap::new(), window: Instant::now(), shown: 0, held: HashMap::new(), roots }
    }

    fn run(mut self, rx: mpsc::Receiver<Job>) {
        loop {
            let wait = self.pending.values().map(|p| p.due.saturating_duration_since(Instant::now())).min().unwrap_or(Duration::from_secs(1)).min(Duration::from_secs(1));
            match rx.recv_timeout(wait) {
                Ok(Job::File { path, action, from }) => {
                    let due = Instant::now() + SETTLE;
                    if let Some(p) = self.pending.get_mut(&path) {
                        p.due = due;
                        if from.is_some() {
                            p.from = from;
                            p.action = action;
                        }
                    } else if self.pending.len() < MAX_PENDING {
                        self.pending.insert(path, Pending { due, action, from });
                    }
                }
                Ok(job) => self.handle(job),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
            }
            let now = Instant::now();
            let ready: Vec<PathBuf> = self.pending.iter().filter(|(_, p)| p.due <= now).map(|(path, _)| path.clone()).collect();
            for path in ready {
                if let Some(p) = self.pending.remove(&path) {
                    if path.is_file() {
                        self.handle(Job::File { path, action: p.action, from: p.from });
                    }
                }
            }
            self.flush_held();
        }
    }

    fn root_of(&self, path: &Path) -> String {
        let p = path.to_string_lossy().to_lowercase();
        self.roots.iter().find(|r| p.starts_with(&r.to_lowercase())).cloned().unwrap_or_else(|| folder_of(path))
    }

    /// True if another file or folder event may be shown this second; otherwise the event
    /// is counted towards a summary line for its watched folder.
    fn admit(&mut self, path: &Path) -> bool {
        if self.window.elapsed() >= Duration::from_secs(1) {
            self.flush_held();
            self.window = Instant::now();
            self.shown = 0;
        }
        if self.shown < FILE_EVENTS_PER_SECOND {
            self.shown += 1;
            return true;
        }
        *self.held.entry(self.root_of(path)).or_default() += 1;
        false
    }

    fn flush_held(&mut self) {
        if self.window.elapsed() < Duration::from_secs(1) || self.held.is_empty() {
            return;
        }
        for (root, n) in std::mem::take(&mut self.held) {
            let mut e = self.event("summary", "condensed", format!("{n} more changes"), &PathBuf::from(&root));
            e.folder = root;
            publish(&self.app, e);
        }
    }

    fn event(&self, kind: &str, action: &str, name: String, path: &Path) -> LiveEvent {
        LiveEvent {
            id: self.app.state::<Live>().next_id.fetch_add(1, Ordering::Relaxed),
            time: now_ms(),
            kind: kind.into(),
            action: action.into(),
            name,
            path: path.display().to_string(),
            folder: folder_of(path),
            verdict: "noted".into(),
            source: "app".into(),
            ..Default::default()
        }
    }

    fn version(&mut self, path: &Path) -> VersionInfo {
        self.versions.entry(path.to_path_buf()).or_insert_with(|| version_info(&path.display().to_string())).clone()
    }

    fn scan_into(&self, e: &mut LiveEvent, path: &Path) {
        let result = self.app.state::<Scans>().engine().scan_file(path);
        let live = self.app.state::<Live>();
        live.checked.fetch_add(1, Ordering::Relaxed);
        e.verdict = result.verdict.status.clone();
        if result.verdict.detected() {
            e.detail = result
                .verdict
                .matches
                .iter()
                .filter(|m| m.severity != "info")
                .map(|m| if m.inside.is_empty() { m.title.clone() } else { format!("{} (in {})", m.title, m.inside) })
                .collect::<Vec<_>>()
                .join(", ");
        } else if result.verdict.status == "skipped" {
            e.detail = result.verdict.note.clone();
        }
    }

    fn handle(&mut self, job: Job) {
        let live = self.app.state::<Live>();
        if !live.enabled() || live.service.load(Ordering::Relaxed) {
            return;
        }
        let event = match job {
            Job::File { path, action, from } => {
                if !self.admit(&path) {
                    return;
                }
                let mut e = self.event("file", action, name_of(&path), &path);
                e.from = from.map(|f| f.display().to_string()).unwrap_or_default();
                e.size = std::fs::metadata(&path).ok().map(|m| m.len());
                self.scan_into(&mut e, &path);
                e
            }
            Job::Folder { path, action, from } => {
                if !self.admit(&path) {
                    return;
                }
                let mut e = self.event("folder", action, name_of(&path), &path);
                e.from = from.map(|f| f.display().to_string()).unwrap_or_default();
                e
            }
            Job::Removed { path } => {
                if self.pending.remove(&path).is_some() {
                    return;
                }
                if !self.admit(&path) {
                    return;
                }
                self.event("item", "deleted", name_of(&path), &path)
            }
            Job::Started { pid, snap, parent } => {
                let path = snap.path.clone().unwrap_or_default();
                let mut e = self.event("process", "started", snap.name.clone(), &path);
                let info = if snap.path.is_some() { self.version(&path) } else { VersionInfo::default() };
                let signer = if snap.path.is_some() { self.app.state::<Scans>().engine().signature(&path.display().to_string()).detail } else { String::new() };
                e.process = Some(ProcessInfo { pid, ppid: snap.ppid, parent, cmd: snap.cmd.clone(), user: snap.user.clone(), desc: info.desc, company: info.company, signer, runtime: None, ..Default::default() });
                if snap.path.is_some() {
                    self.scan_into(&mut e, &path);
                }
                e
            }
            Job::Exited { pid, snap } => {
                let path = snap.path.clone().unwrap_or_default();
                let mut e = self.event("process", "exited", snap.name.clone(), &path);
                let runtime = (snap.started > 0).then(|| now().saturating_sub(snap.started));
                e.process = Some(ProcessInfo { pid, ppid: snap.ppid, parent: String::new(), cmd: snap.cmd, user: snap.user, desc: String::new(), company: String::new(), signer: String::new(), runtime, ..Default::default() });
                e
            }
            Job::Startup { action, name, location, cmd } => {
                let exe = crate::scan::exe_of(&cmd);
                let mut e = self.event("startup", action, name, exe.as_deref().unwrap_or(Path::new("")));
                e.folder = location;
                e.from = cmd;
                if let (Some(exe), "added") = (&exe, action) {
                    self.scan_into(&mut e, exe);
                }
                e
            }
        };
        publish(&self.app, event);
    }
}

/// Shows an event in the app; detections and behaviour alerts also go to History and a
/// Windows notification. Used for the app's own events and for those the service sends.
pub fn publish(app: &AppHandle, e: LiveEvent) {
    if e.is_alert() {
        app.state::<Live>().found.fetch_add(1, Ordering::Relaxed);
        let (what, title, tone) = match &e.rule {
            Some(r) => (r.title.clone(), format!("{}: {}", r.title, e.name), if r.severity == "malicious" { "danger" } else { "warn" }),
            None => (e.detail.clone(), format!("Live watch found {} in {}", e.detail, e.name), "danger"),
        };
        app.state::<Store>().record("live", title, e.path.clone(), tone, false, None);
        crate::toast::detection(app, &what, &e.name, &e.path);
        let _ = app.emit("live-detection", &e);
    }
    let _ = app.emit("live-event", &e);
}

fn status(app: &AppHandle) -> LiveStatus {
    let live = app.state::<Live>();
    LiveStatus {
        enabled: live.enabled(),
        watching: live.watching.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        checked: live.checked.load(Ordering::Relaxed) + live.service_checked.load(Ordering::Relaxed),
        found: live.found.load(Ordering::Relaxed),
        since: live.since.load(Ordering::Relaxed),
        service: live.service.load(Ordering::Relaxed),
    }
}

pub fn emit_status(app: &AppHandle) {
    let _ = app.emit("live-status", status(app));
}

pub fn set_enabled(app: &AppHandle, on: bool) {
    app.state::<Live>().enabled.store(on, Ordering::Relaxed);
    let store = app.state::<Store>();
    store.set_live_watch(on);
    let (title, detail) = if on {
        ("Live watch turned on", "New programs, startup entries and changes in Downloads, Desktop and Temp are checked as they happen.")
    } else {
        ("Live watch turned off", "BTA only checks files when you scan them.")
    };
    store.record("settings", title.into(), detail.into(), "info", false, None);
    crate::tray::refresh(app);
    let _ = app.emit("live-status", status(app));
}

#[tauri::command]
pub fn live_status(app: AppHandle) -> LiveStatus {
    status(&app)
}

#[tauri::command]
pub fn set_live_watch(on: bool, app: AppHandle) -> LiveStatus {
    set_enabled(&app, on);
    status(&app)
}
