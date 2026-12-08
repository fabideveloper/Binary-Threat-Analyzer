//! Turns the raw event stream into what the app shows: every change with the program that
//! made it, new programs with what they are, scanner verdicts and behaviour alerts.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use bta_engine::Engine;
use bta_protocol::{Actor, LiveEvent, ProcessInfo, RuleHit};
use windows_sys::Win32::System::Ioctl::{USN_REASON_ENCRYPTION_CHANGE, USN_REASON_FILE_DELETE};

use crate::bait::State as Content;
use crate::context;
use crate::places::{self, Tier};
use crate::procs::{Birth, Proc, Procs};
use crate::protection::Protection;
use crate::registry::{self, Area};
use crate::regwatch::{self, Nudge};
use crate::rules::{self, Alert, Ctx, FileOp, Rules, Touch, Trusts};
use crate::shield::{self, Decoy, Look, Outcome, Shield};
use crate::win::{self, file_name, now_ms, parent_folder};

const QUEUE: usize = 65_536;
const SCAN_QUEUE: usize = 2_048;
const SCANNERS: usize = 2;
/// How long a new file must stay the same size before it is scanned.
const SETTLE: Duration = Duration::from_millis(1500);
const MAX_SETTLE_CHECKS: u8 = 20;
const MAX_PENDING: usize = 4_096;
/// How long to wait for a second event about a new program before showing it anyway.
const HOLD: Duration = Duration::from_millis(700);
const TICK: Duration = Duration::from_millis(100);
const SUMMARY_EVERY: Duration = Duration::from_secs(2);
/// Shown changes per program per second, and the burst it may use up first.
const PER_PROGRAM: (f64, f64) = (8.0, 30.0);
const OVERALL: (f64, f64) = (40.0, 120.0);
const SYSTEM_PID: u32 = 4;
/// Stands for a program that is not known, such as for renames only the journal saw.
const UNKNOWN_PID: u32 = u32::MAX;
/// How long a rename from one source waits for the same rename from the other.
const JOIN: Duration = Duration::from_secs(2);
const MAX_UNJOINED: usize = 2_048;
/// How long to wait for ETW to name the program that touched bait. It delivers events in
/// batches, up to about a second late.
const BAIT_WAIT: Duration = Duration::from_millis(2500);
/// When to read bait again after the journal saw a write that its contents didn't show yet.
const BAIT_RECHECKS: [u64; 4] = [150, 400, 1000, 2500];
/// Windows programs that run scripts or other programs for whoever starts them. Like any
/// program, they are paused when they belong to an attack.
const PAUSABLE_TOOLS: &[&str] = &[
    "cmd", "powershell", "pwsh", "powershell_ise", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "conhost", "certutil", "bitsadmin", "msbuild",
    "installutil", "regasm", "regsvcs", "cmstp", "forfiles", "hh", "wmic", "curl", "finger", "schtasks", "reg", "sc", "net", "net1", "vssadmin",
    "wbadmin", "bcdedit", "wevtutil", "fsutil", "taskkill",
];
/// Programs that open every file for good reasons, so having bait open says nothing.
const READERS: &[&str] = &[
    "searchprotocolhost.exe", "searchindexer.exe", "searchfilterhost.exe", "msmpeng.exe", "nissrv.exe", "mssense.exe", "explorer.exe", "prevhost.exe",
    "dllhost.exe", "bta.exe", "bta-service.exe",
];

/// What the event sources report, with paths already in normal `C:\...` form.
#[derive(Debug)]
pub enum Seen {
    /// A program started. When two sources report it, the second fills in what the first lacked.
    Started(Birth),
    /// A program that was already running when tracing began.
    Running(Birth),
    Exited { pid: u32 },
    Created { pid: u32, path: String, folder: Option<bool> },
    Deleted { pid: u32, path: String },
    /// From ETW: who renamed something, with one of its two names.
    Renamed { pid: u32, from: Option<String>, to: String },
    /// From the NTFS change journal: both names of a rename, without who did it.
    RenamePair { from: String, to: String },
    /// From ETW: who set a registry value. The key is often empty.
    RegistrySet { pid: u32, key: String, value: String },
    /// From ETW: who deleted a registry value.
    RegistryDeleted { pid: u32, value: String },
    /// From BTA's own watch on startup and protection keys: what changed, without who.
    RegistryChange { key: String, value: String, data: String, removed: bool },
    /// From the change journal or the shield's own check: a bait file changed. `reason`
    /// holds the journal's USN_REASON bits.
    BaitChanged { drive: char, id: u64, reason: u32 },
}

/// Bait someone touched, waiting for ETW to name the program or for a write to show.
struct BaitWait {
    decoy: Decoy,
    /// `None` while only waiting to read the file again.
    touch: Option<Touch>,
    due: Instant,
    until: Instant,
    checks: u8,
}

/// A file change in a folder with bait, for working out who touched the bait.
struct Activity {
    at: Instant,
    pid: u32,
    folder: String,
    name: String,
}

/// A folder as the shield keys it: lower case, without a trailing backslash.
fn folder_of(path: &str) -> String {
    parent_folder(path).trim_end_matches('\\').to_lowercase()
}

struct RegistryChange {
    at: Instant,
    key: String,
    value: String,
    data: String,
    removed: bool,
}

struct JournalRename {
    at: Instant,
    from: String,
    to: String,
    keys: (String, String),
}

struct EtwRename {
    at: Instant,
    pid: u32,
    path: String,
    key: String,
}

enum Input {
    Seen(Seen),
    Scanned(Box<Scanned>),
}

#[derive(Default)]
pub struct Stats {
    pub checked: AtomicU64,
    pub found: AtomicU64,
    pub events: AtomicU64,
    pub dropped: AtomicU64,
}

pub struct Shared {
    pub stats: Stats,
    pub stop: AtomicBool,
    engine: RwLock<Option<Arc<Engine>>>,
}

impl Shared {
    fn engine(&self) -> Option<Arc<Engine>> {
        self.engine.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// Where event sources hand over what they saw. Never blocks: when the service falls
/// behind, events are counted as dropped instead.
#[derive(Clone)]
pub struct Feed {
    tx: SyncSender<Input>,
    shared: Arc<Shared>,
}

impl Feed {
    pub fn push(&self, seen: Seen) {
        if self.tx.try_send(Input::Seen(seen)).is_err() {
            self.shared.stats.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub type Publish = Arc<dyn Fn(LiveEvent) + Send + Sync>;

#[derive(Clone, Copy, Debug)]
enum Purpose {
    Program { pid: u32, show: bool },
    NewFile { pid: u32, show: bool },
    Autostart,
}

struct ScanJob {
    event: LiveEvent,
    path: String,
    purpose: Purpose,
    /// Shown right after `event`, such as the exit of a program that ended before its start
    /// could be shown.
    then: Option<LiveEvent>,
}

struct Scanned {
    event: LiveEvent,
    path: String,
    purpose: Purpose,
    malicious: bool,
    then: Option<LiveEvent>,
}

struct Pending {
    due: Instant,
    checks: u8,
    size: Option<u64>,
    pid: u32,
    path: String,
    action: &'static str,
    from: String,
    show: bool,
}

struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn full(burst: f64) -> Self {
        Self { tokens: burst, at: Instant::now() }
    }

    fn take(&mut self, (rate, burst): (f64, f64)) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens + now.duration_since(self.at).as_secs_f64() * rate).min(burst);
        self.at = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Default)]
struct Held {
    count: u32,
    folders: HashMap<String, u32>,
}

pub struct Monitor {
    pub feed: Feed,
    pub shared: Arc<Shared>,
    threads: Vec<thread::JoinHandle<()>>,
}

impl Monitor {
    /// Starts the worker, the scanners and the rule loading. `data` is BTA's data folder
    /// (the one holding settings.json); threat data is read from its `data` subfolder.
    pub fn start(data: PathBuf, publish: Publish, nudge: Option<Nudge>, shield: Arc<Shield>, protection: Arc<Protection>) -> Self {
        let shared = Arc::new(Shared { stats: Stats::default(), stop: AtomicBool::new(false), engine: RwLock::new(None) });
        let (tx, rx) = mpsc::sync_channel(QUEUE);
        let (scan_tx, scan_rx) = mpsc::sync_channel::<ScanJob>(SCAN_QUEUE);
        let scan_rx = Arc::new(Mutex::new(scan_rx));
        let mut threads = Vec::new();

        let loader = shared.clone();
        let rules_dir = data.join("data");
        threads.push(thread::spawn(move || {
            let engine = Arc::new(Engine::load(&rules_dir, false));
            *loader.engine.write().unwrap_or_else(|e| e.into_inner()) = Some(engine);
        }));
        for _ in 0..SCANNERS {
            let (shared, jobs, back) = (shared.clone(), scan_rx.clone(), tx.clone());
            threads.push(thread::spawn(move || scanner(&shared, &jobs, &back)));
        }
        let worker = Worker::new(shared.clone(), publish, scan_tx, data, nudge, shield, protection);
        threads.push(thread::spawn(move || worker.run(rx)));
        Self { feed: Feed { tx, shared: shared.clone() }, shared, threads }
    }

    pub fn stop(self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        drop(self.feed);
        for t in self.threads {
            let _ = t.join();
        }
    }
}

fn scanner(shared: &Shared, jobs: &Mutex<Receiver<ScanJob>>, back: &SyncSender<Input>) {
    loop {
        let next = jobs.lock().unwrap_or_else(|e| e.into_inner()).recv_timeout(Duration::from_millis(500));
        let job = match next {
            Ok(job) => job,
            Err(RecvTimeoutError::Timeout) if !shared.stop.load(Ordering::Relaxed) => continue,
            Err(_) => return,
        };
        let engine = loop {
            if let Some(e) = shared.engine() {
                break e;
            }
            if shared.stop.load(Ordering::Relaxed) {
                return;
            }
            thread::sleep(Duration::from_millis(200));
        };
        let ScanJob { mut event, path, purpose, then } = job;
        if let (Purpose::Program { .. }, Some(p)) = (purpose, event.process.as_mut()) {
            let info = bta_engine::fileinfo::version_info(&path);
            p.desc = info.desc;
            p.company = info.company;
            p.signer = engine.signature(&path).detail;
        }
        let result = engine.scan_file(Path::new(&path));
        shared.stats.checked.fetch_add(1, Ordering::Relaxed);
        let verdict = result.verdict;
        event.verdict = verdict.status.clone();
        let malicious = verdict.detected() && verdict.matches.iter().any(|m| m.severity == "malicious");
        if verdict.detected() {
            let found: Vec<String> = verdict
                .matches
                .iter()
                .filter(|m| m.severity != "info")
                .map(|m| if m.inside.is_empty() { m.title.clone() } else { format!("{} (in {})", m.title, m.inside) })
                .collect();
            event.detail = found.join(", ");
        } else if verdict.status == "skipped" && event.detail.is_empty() {
            event.detail = verdict.note;
        }
        if back.send(Input::Scanned(Box::new(Scanned { event, path, purpose, malicious, then }))).is_err() {
            return;
        }
    }
}

struct Worker {
    shared: Arc<Shared>,
    publish: Publish,
    scans: SyncSender<ScanJob>,
    procs: Procs,
    rules: Rules,
    trusts: Trusts,
    engine_ready: bool,
    starting: HashMap<u32, Instant>,
    held_exits: HashMap<u32, LiveEvent>,
    pending: HashMap<String, Pending>,
    buckets: HashMap<u32, Bucket>,
    overall: Bucket,
    held: HashMap<u32, Held>,
    next_id: u64,
    own_pid: u32,
    own_dir: String,
    data_lower: String,
    test_lower: String,
    shield: Arc<Shield>,
    protection: Arc<Protection>,
    settings_key: String,
    /// Programs BTA stopped and everything they started. Whatever they start next is paused
    /// as it starts.
    contained: HashSet<u32>,
    bait_waits: Vec<BaitWait>,
    activity: VecDeque<Activity>,
    profiles: HashMap<String, Option<String>>,
    journal_active: bool,
    journal_renames: VecDeque<JournalRename>,
    etw_renames: VecDeque<EtwRename>,
    registry_writers: VecDeque<(Instant, u32, String)>,
    registry_changes: VecDeque<RegistryChange>,
    nudge: Option<Nudge>,
}

fn key_of(path: &str) -> String {
    path.to_lowercase()
}

impl Worker {
    #[allow(clippy::too_many_arguments)]
    fn new(shared: Arc<Shared>, publish: Publish, scans: SyncSender<ScanJob>, data: PathBuf, nudge: Option<Nudge>, shield: Arc<Shield>, protection: Arc<Protection>) -> Self {
        let settings_key = key_of(&data.join("settings.json").display().to_string());
        let data_lower = format!("{}\\", data.display().to_string().trim_end_matches('\\').to_lowercase());
        let test_lower = format!("{data_lower}test\\");
        Self {
            shared,
            publish,
            scans,
            procs: Procs::new(),
            rules: Rules::new(),
            trusts: Trusts::default(),
            engine_ready: false,
            starting: HashMap::new(),
            held_exits: HashMap::new(),
            pending: HashMap::new(),
            buckets: HashMap::new(),
            overall: Bucket::full(OVERALL.1),
            held: HashMap::new(),
            next_id: 0,
            own_pid: std::process::id(),
            own_dir: std::env::current_exe().ok().and_then(|p| p.parent().map(|d| format!("{}\\", d.display().to_string().to_lowercase()))).unwrap_or_default(),
            data_lower,
            test_lower,
            shield,
            protection,
            settings_key,
            contained: HashSet::new(),
            bait_waits: Vec::new(),
            activity: VecDeque::new(),
            profiles: HashMap::new(),
            journal_active: false,
            journal_renames: VecDeque::new(),
            etw_renames: VecDeque::new(),
            registry_writers: VecDeque::new(),
            registry_changes: VecDeque::new(),
            nudge,
        }
    }

    fn run(mut self, rx: Receiver<Input>) {
        self.procs.seed();
        let (mut next_tick, mut next_summary) = (Instant::now() + TICK, Instant::now() + SUMMARY_EVERY);
        while !self.shared.stop.load(Ordering::Relaxed) {
            match rx.recv_timeout(next_tick.saturating_duration_since(Instant::now())) {
                Ok(Input::Seen(seen)) => {
                    self.shared.stats.events.fetch_add(1, Ordering::Relaxed);
                    self.seen(seen);
                }
                Ok(Input::Scanned(done)) => self.scanned(*done),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            let now = Instant::now();
            if now >= next_tick {
                self.tick(now);
                next_tick = now + TICK;
            }
            if now >= next_summary {
                self.flush_held();
                self.rules.tick();
                next_summary = now + SUMMARY_EVERY;
            }
        }
    }

    fn emit(&self, e: LiveEvent) {
        (self.publish)(e);
    }

    fn event(&mut self, kind: &str, action: &str, path: &str) -> LiveEvent {
        self.next_id += 1;
        LiveEvent {
            id: self.next_id,
            time: now_ms(),
            kind: kind.into(),
            action: action.into(),
            name: file_name(path).to_owned(),
            path: path.to_owned(),
            folder: parent_folder(path).to_owned(),
            verdict: "noted".into(),
            source: "service".into(),
            ..Default::default()
        }
    }

    fn name_of(&self, pid: u32) -> String {
        match pid {
            0 => "System Idle Process".into(),
            SYSTEM_PID => "System".into(),
            UNKNOWN_PID => "Unknown program".into(),
            _ => self.procs.get(pid).map(|p| p.name.clone()).filter(|n| !n.is_empty()).unwrap_or_else(|| format!("PID {pid}")),
        }
    }

    fn actor(&self, pid: u32) -> Option<Actor> {
        if pid == UNKNOWN_PID {
            return None;
        }
        Some(Actor { pid, name: self.name_of(pid), path: self.procs.get(pid).map(|p| p.path.clone()).unwrap_or_default() })
    }

    fn info(&self, p: &Proc) -> ProcessInfo {
        let parent = if p.parent.is_empty() { self.procs.get(p.ppid).map(|x| x.name.clone()).unwrap_or_default() } else { file_name(&p.parent).to_owned() };
        ProcessInfo { pid: p.pid, ppid: p.ppid, parent, cmd: p.cmd.clone(), user: p.user.clone(), rights: p.rights().into(), ..Default::default() }
    }

    /// The service itself and BTA's own data folder never show up, apart from the test
    /// folder, where the shield test runs.
    fn is_own(&self, pid: u32, path: &str) -> bool {
        let key = key_of(path);
        pid == self.own_pid || (key.starts_with(&self.data_lower) && !key.starts_with(&self.test_lower))
    }

    fn admit(&mut self, pid: u32, path: &str) -> bool {
        let bucket = self.buckets.entry(pid).or_insert_with(|| Bucket::full(PER_PROGRAM.1));
        if bucket.take(PER_PROGRAM) && self.overall.take(OVERALL) {
            return true;
        }
        let held = self.held.entry(pid).or_default();
        held.count += 1;
        if held.folders.len() < 64 || held.folders.contains_key(parent_folder(path)) {
            *held.folders.entry(parent_folder(path).to_owned()).or_default() += 1;
        }
        false
    }

    fn flush_held(&mut self) {
        for (pid, held) in std::mem::take(&mut self.held) {
            let folder = held.folders.iter().max_by_key(|(_, n)| **n).map(|(f, _)| f.clone()).unwrap_or_default();
            let mut e = self.event("summary", "condensed", &folder);
            e.name = if held.count == 1 { "1 more change".into() } else { format!("{} more changes", held.count) };
            e.folder = folder;
            e.actor = self.actor(pid);
            self.emit(e);
        }
        let procs = &self.procs;
        self.buckets.retain(|pid, _| procs.get(*pid).is_some());
    }

    fn seen(&mut self, seen: Seen) {
        match seen {
            Seen::Started(b) => self.started(b, true),
            Seen::Running(b) => self.started(b, false),
            Seen::Exited { pid } => self.exited(pid),
            Seen::Created { pid, path, folder } => self.created(pid, path, folder),
            Seen::Deleted { pid, path } => self.deleted(pid, path),
            Seen::Renamed { pid, from: None, to } => self.etw_rename(pid, to),
            Seen::Renamed { pid, from, to } => self.renamed(pid, from, to),
            Seen::RenamePair { from, to } => self.journal_rename(from, to),
            Seen::RegistrySet { pid, key, value } if key.is_empty() => self.registry_writer(pid, value),
            Seen::RegistrySet { pid, key, value } => self.registry_set(pid, key, value),
            Seen::RegistryDeleted { pid, value } => self.registry_writer(pid, value),
            Seen::RegistryChange { key, value, data, removed } => self.registry_change(key, value, data, removed),
            Seen::BaitChanged { drive, id, reason } => self.bait_changed(drive, id, reason),
        }
    }

    fn started(&mut self, b: Birth, new: bool) {
        let (pid, parents) = (b.pid, [b.ppid, b.creator]);
        let first = self.procs.merge(b);
        if !new {
            return;
        }
        if first {
            self.starting.insert(pid, Instant::now() + HOLD);
            if let Some(parent) = parents.into_iter().find(|p| *p != 0 && self.contained.contains(p)) {
                self.contain_child(pid, parent);
            }
        }
        if self.starting.contains_key(&pid) && self.procs.get(pid).is_some_and(|p| !p.path.is_empty() && !p.cmd.is_empty()) {
            self.release(pid);
        }
    }

    /// Shows a new program once what it is and how it was started are known.
    fn release(&mut self, pid: u32) {
        self.starting.remove(&pid);
        let then = self.held_exits.remove(&pid);
        let Some(p) = self.procs.get(pid).cloned() else { return };
        if self.is_own(pid, "") {
            return;
        }
        let alerts = self.rules.started(&p, &mut Ctx { procs: &self.procs, trusts: &mut self.trusts });
        for a in alerts {
            self.alert(a);
        }
        let show = self.admit(p.ppid, &p.path);
        let mut e = self.event("process", "started", &p.path);
        if e.name.is_empty() {
            e.name = p.name.clone();
        }
        e.process = Some(self.info(&p));
        let parent = e.process.as_ref().map(|i| i.parent.clone()).unwrap_or_default();
        e.detail = context::describe(&p.name, &p.cmd, &parent, &|other| self.procs.get(other).map(|x| x.name.clone()));
        if !p.path.is_empty() {
            self.scan_then(e, p.path.clone(), Purpose::Program { pid, show }, then);
        } else if show {
            self.emit(e);
            if let Some(exit) = then {
                self.emit(exit);
            }
        }
    }

    fn exited(&mut self, pid: u32) {
        self.contained.remove(&pid);
        let Some(p) = self.procs.exited(pid) else {
            self.starting.remove(&pid);
            return;
        };
        self.rules.exited(pid);
        if self.is_own(pid, "") {
            self.starting.remove(&pid);
            return;
        }
        let mut e = self.event("process", "exited", &p.path);
        if e.name.is_empty() {
            e.name = p.name.clone();
        }
        let mut info = self.info(&p);
        info.runtime = (p.started > 0).then(|| now_ms().saturating_sub(p.started));
        e.process = Some(info);
        if self.starting.contains_key(&pid) {
            self.held_exits.insert(pid, e);
        } else {
            self.emit(e);
        }
    }

    fn file_rules(&mut self, op: FileOp, pid: u32, path: &str, from: Option<&str>) {
        let alerts = self.rules.file(op, pid, path, from, &mut Ctx { procs: &self.procs, trusts: &mut self.trusts });
        for a in alerts {
            self.alert(a);
        }
    }

    fn created(&mut self, pid: u32, path: String, folder: Option<bool>) {
        if key_of(&path) == self.settings_key {
            self.settings_written(pid);
        }
        let tier = places::tier(&path);
        if tier == Tier::Ignore || self.is_own(pid, &path) {
            return;
        }
        self.note_activity(pid, &path);
        self.file_rules(FileOp::Created, pid, &path, None);
        if folder.unwrap_or_else(|| Path::new(&path).is_dir()) {
            if tier == Tier::Show && self.admit(pid, &path) {
                let mut e = self.event("folder", "created", &path);
                e.actor = self.actor(pid);
                self.emit(e);
            }
            return;
        }
        let show = tier == Tier::Show || places::is_risky(&path);
        if show {
            self.hold_for_scan(pid, path, "created", String::new(), true, SETTLE);
        }
    }

    fn hold_for_scan(&mut self, pid: u32, path: String, action: &'static str, from: String, show: bool, settle: Duration) {
        if self.pending.len() >= MAX_PENDING {
            if show && self.admit(pid, &path) {
                let mut e = self.event("file", action, &path);
                e.from = from;
                e.actor = self.actor(pid);
                e.verdict = "skipped".into();
                e.detail = "Not scanned: too many new files at once.".into();
                self.emit(e);
            }
            return;
        }
        let key = key_of(&path);
        self.pending.insert(key, Pending { due: Instant::now() + settle, checks: 0, size: None, pid, path, action, from, show });
    }

    fn deleted(&mut self, pid: u32, path: String) {
        let tier = places::tier(&path);
        if tier == Tier::Ignore || self.is_own(pid, &path) {
            return;
        }
        self.file_rules(FileOp::Deleted, pid, &path, None);
        if self.bait_deleted(pid, &path) {
            return;
        }
        if self.pending.remove(&key_of(&path)).is_some() {
            return;
        }
        if tier == Tier::Show && self.admit(pid, &path) {
            let mut e = self.event("item", "deleted", &path);
            e.actor = self.actor(pid);
            self.emit(e);
        }
    }

    fn etw_rename(&mut self, pid: u32, path: String) {
        self.note_activity(pid, &path);
        let key = key_of(&path);
        if let Some(i) = self.journal_renames.iter().position(|j| j.keys.0 == key || j.keys.1 == key) {
            if let Some(j) = self.journal_renames.remove(i) {
                self.renamed(pid, Some(j.from), j.to);
            }
            return;
        }
        if !self.journal_active {
            self.renamed(pid, None, path);
            return;
        }
        if self.etw_renames.len() >= MAX_UNJOINED {
            if let Some(old) = self.etw_renames.pop_front() {
                self.renamed(old.pid, None, old.path);
            }
        }
        self.etw_renames.push_back(EtwRename { at: Instant::now(), pid, path, key });
    }

    fn journal_rename(&mut self, from: String, to: String) {
        self.journal_active = true;
        let keys = (key_of(&from), key_of(&to));
        if let Some(i) = self.etw_renames.iter().position(|e| e.key == keys.0 || e.key == keys.1) {
            if let Some(e) = self.etw_renames.remove(i) {
                self.renamed(e.pid, Some(from), to);
            }
            return;
        }
        if self.journal_renames.len() >= MAX_UNJOINED {
            if let Some(old) = self.journal_renames.pop_front() {
                self.renamed(UNKNOWN_PID, Some(old.from), old.to);
            }
        }
        self.journal_renames.push_back(JournalRename { at: Instant::now(), from, to, keys });
    }

    /// Shows renames whose other half never came: ETW's with one name, the journal's
    /// without who did it.
    fn expire_renames(&mut self, now: Instant) {
        while self.etw_renames.front().is_some_and(|e| now.duration_since(e.at) >= JOIN) {
            if let Some(e) = self.etw_renames.pop_front() {
                self.renamed(e.pid, None, e.path);
            }
        }
        while self.journal_renames.front().is_some_and(|j| now.duration_since(j.at) >= JOIN * 2) {
            if let Some(j) = self.journal_renames.pop_front() {
                self.renamed(UNKNOWN_PID, Some(j.from), j.to);
            }
        }
    }

    fn renamed(&mut self, pid: u32, from: Option<String>, to: String) {
        if key_of(&to) == self.settings_key {
            self.settings_written(pid);
        }
        let from = from.unwrap_or_default();
        let (tier_from, tier_to) = (if from.is_empty() { Tier::Ignore } else { places::tier(&from) }, places::tier(&to));
        if (tier_from == Tier::Ignore && tier_to == Tier::Ignore) || self.is_own(pid, &to) {
            return;
        }
        self.file_rules(FileOp::Renamed, pid, &to, Some(&from).filter(|f| !f.is_empty()).map(|f| f.as_str()));
        self.note_activity(pid, &to);
        if !from.is_empty() && self.bait_renamed(pid, &from, &to) {
            return;
        }

        if places::in_recycle_bin(&to) && !places::in_recycle_bin(&from) {
            self.pending.remove(&key_of(&from));
            if tier_from == Tier::Show && self.admit(pid, &from) {
                let mut e = self.event("item", "deleted", &from);
                e.detail = "Moved to the Recycle Bin".into();
                e.actor = self.actor(pid);
                self.emit(e);
            }
            return;
        }
        if let Some(mut p) = self.pending.remove(&key_of(&from)) {
            p.path = to.clone();
            p.due = Instant::now() + SETTLE / 3;
            p.show = p.show || tier_to == Tier::Show || places::is_risky(&to);
            self.pending.insert(key_of(&to), p);
            return;
        }
        let restored = places::in_recycle_bin(&from) && !places::in_recycle_bin(&to);
        let shown_from = if restored { String::new() } else { from };
        if Path::new(&to).is_dir() {
            if tier_to == Tier::Show && self.admit(pid, &to) {
                let mut e = self.event("folder", "renamed", &to);
                e.from = shown_from;
                e.actor = self.actor(pid);
                if restored {
                    e.detail = "Restored from the Recycle Bin".into();
                }
                self.emit(e);
            }
            return;
        }
        if tier_to == Tier::Show || places::is_risky(&to) {
            self.hold_for_scan(pid, to, "renamed", shown_from, true, SETTLE / 3);
        }
    }

    fn profile_for_key(&mut self, key: &str) -> Option<String> {
        let rest = key.get(..4).filter(|h| h.eq_ignore_ascii_case(r"hku\")).map(|_| &key[4..])?;
        let sid = rest.split('\\').next()?.trim_end_matches("_Classes").to_owned();
        self.profiles.entry(sid.clone()).or_insert_with(|| context::profile_of(&sid)).clone()
    }

    /// Remembers who wrote a value, for the watcher's report of which key it was.
    fn registry_writer(&mut self, pid: u32, value: String) {
        let lower = value.to_lowercase();
        if regwatch::is_service_value(&lower) {
            if let Some(nudge) = &self.nudge {
                nudge.poke();
            }
        }
        if let Some(i) = self.registry_changes.iter().position(|c| c.value.to_lowercase() == lower) {
            if let Some(c) = self.registry_changes.remove(i) {
                self.registry_written(pid, c.key, c.value, c.data, c.removed);
            }
            return;
        }
        if self.registry_writers.len() >= 4_096 {
            self.registry_writers.pop_front();
        }
        self.registry_writers.push_back((Instant::now(), pid, lower));
    }

    fn registry_change(&mut self, key: String, value: String, data: String, removed: bool) {
        let lower = value.to_lowercase();
        if let Some(i) = self.registry_writers.iter().rposition(|(_, _, v)| *v == lower) {
            let pid = self.registry_writers[i].1;
            self.registry_writers.remove(i);
            self.registry_written(pid, key, value, data, removed);
            return;
        }
        self.registry_changes.push_back(RegistryChange { at: Instant::now(), key, value, data, removed });
    }

    fn expire_registry(&mut self, now: Instant) {
        while self.registry_writers.front().is_some_and(|(t, _, _)| now.duration_since(*t) > Duration::from_secs(10)) {
            self.registry_writers.pop_front();
        }
        while self.registry_changes.front().is_some_and(|c| now.duration_since(c.at) >= JOIN) {
            if let Some(c) = self.registry_changes.pop_front() {
                self.registry_written(UNKNOWN_PID, c.key, c.value, c.data, c.removed);
            }
        }
    }

    fn registry_set(&mut self, pid: u32, key: String, value: String) {
        let data = registry::read_text(&key, &value).unwrap_or_default();
        self.registry_written(pid, key, value, data, false);
    }

    fn registry_written(&mut self, pid: u32, key: String, value: String, data: String, removed: bool) {
        let spot = registry::watched(&key, &value);
        if (spot.is_none() && !registry::for_rules(&key)) || self.is_own(pid, "") {
            return;
        }
        if removed {
            if let Some(spot) = spot.filter(|s| s.area == Area::Autostart) {
                let mut e = self.event("registry", "removed", "");
                e.name = if value.is_empty() { "(Default)".into() } else { value };
                e.folder = key;
                e.from = data;
                e.detail = format!("{}: removed", spot.label);
                e.actor = self.actor(pid);
                self.emit(e);
            }
            return;
        }
        let alerts = self.rules.registry(pid, &key, &value, &data, &mut Ctx { procs: &self.procs, trusts: &mut self.trusts });
        for a in alerts {
            self.alert(a);
        }
        let Some(spot) = spot else { return };
        let profile = self.profile_for_key(&key);
        let target = if spot.area == Area::Autostart { context::program_of(&data, profile.as_deref()) } else { None };
        let mut e = self.event("registry", "set", target.as_deref().unwrap_or(""));
        e.name = if value.is_empty() { "(Default)".into() } else { value };
        e.folder = key;
        e.from = data;
        e.detail = format!("{}: {}", spot.label, spot.meaning);
        e.actor = self.actor(pid);
        match target {
            Some(path) => self.scan(e, path, Purpose::Autostart),
            None => self.emit(e),
        }
    }

    fn scan(&mut self, event: LiveEvent, path: String, purpose: Purpose) {
        self.scan_then(event, path, purpose, None);
    }

    fn scan_then(&mut self, event: LiveEvent, path: String, purpose: Purpose, then: Option<LiveEvent>) {
        if let Err(TrySendError::Full(job) | TrySendError::Disconnected(job)) = self.scans.try_send(ScanJob { event, path, purpose, then }) {
            let mut e = job.event;
            e.verdict = "skipped".into();
            e.detail = "Not scanned: BTA had too much to check at once.".into();
            self.emit(e);
            if let Some(exit) = job.then {
                self.emit(exit);
            }
        }
    }

    fn scanned(&mut self, done: Scanned) {
        let Scanned { mut event, path, purpose, malicious, then } = done;
        let detected = event.verdict == "detected";
        if detected {
            self.rules.flagged(&path, &mut Ctx { procs: &self.procs, trusts: &mut self.trusts });
        }
        match purpose {
            Purpose::Program { pid, .. } if malicious => {
                let name = event.name.clone();
                self.respond(pid, &name, &mut event);
            }
            Purpose::Program { show: false, .. } if !detected => return,
            Purpose::NewFile { pid, show } if !detected && !(show && self.admit(pid, &path)) => return,
            _ => {}
        }
        self.emit(event);
        if let Some(exit) = then {
            self.emit(exit);
        }
    }

    fn tick(&mut self, now: Instant) {
        if !self.engine_ready {
            if let Some(engine) = self.shared.engine() {
                self.trusts.set_engine(engine);
                self.engine_ready = true;
            }
        }
        self.expire_renames(now);
        self.expire_registry(now);
        self.bait_tick(now);
        let due: Vec<u32> = self.starting.iter().filter(|(_, at)| **at <= now).map(|(pid, _)| *pid).collect();
        for pid in due {
            self.release(pid);
        }
        let ready: Vec<String> = self.pending.iter().filter(|(_, p)| p.due <= now).map(|(k, _)| k.clone()).collect();
        for key in ready {
            let Some(mut p) = self.pending.remove(&key) else { continue };
            let Ok(meta) = std::fs::metadata(&p.path) else { continue };
            let size = meta.len();
            if p.size != Some(size) && p.checks < MAX_SETTLE_CHECKS {
                p.size = Some(size);
                p.checks += 1;
                p.due = now + if p.checks == 1 { Duration::from_millis(300) } else { SETTLE };
                self.pending.insert(key, p);
                continue;
            }
            let mut e = self.event("file", p.action, &p.path);
            e.from = std::mem::take(&mut p.from);
            e.size = Some(size);
            e.actor = self.actor(p.pid);
            self.scan(e, p.path, Purpose::NewFile { pid: p.pid, show: p.show });
        }
    }

    fn developer_mode(&self) -> bool {
        self.protection.developer_mode()
    }

    /// Programs BTA never pauses: Windows itself, the desktop, and BTA.
    fn must_keep_running(&mut self, pid: u32) -> bool {
        const NEVER: &[&str] = &[
            "system", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "svchost.exe", "explorer.exe", "dwm.exe",
            "fontdrvhost.exe", "bta.exe", "bta-service.exe",
        ];
        let Some(p) = self.procs.get(pid).cloned() else { return true };
        let lower = p.path.to_lowercase();
        let own = !self.own_dir.is_empty() && lower.starts_with(&self.own_dir) && !p.name.eq_ignore_ascii_case("bta-sim.exe");
        let windows = lower.contains(r"\windows\") && self.trusts.of(&p.path).microsoft && !PAUSABLE_TOOLS.contains(&self.trusts.tool(&p.path).as_str());
        pid <= SYSTEM_PID || pid == self.own_pid || own || NEVER.contains(&p.name.to_lowercase().as_str()) || windows
    }

    /// A program started by one BTA stopped: paused as it starts, before it can act.
    fn contain_child(&mut self, pid: u32, parent: u32) {
        self.contained.insert(pid);
        if self.must_keep_running(pid) {
            return;
        }
        let Some(p) = self.procs.get(pid).cloned() else { return };
        let by = self.name_of(parent);
        let simulated = self.developer_mode();
        let mut e = self.event("process", if simulated { "contained" } else { "paused" }, &p.path);
        if e.name.is_empty() {
            e.name = p.name.clone();
        }
        e.detail = if simulated {
            format!("BTA would have paused it as it started, because {by}, which started it, was stopped. Developer mode is on, so nothing was changed.")
        } else if win::suspend(pid) {
            format!("Paused as it started, because {by}, which started it, was stopped by BTA.")
        } else {
            format!("BTA couldn't pause it, though {by}, which started it, was stopped by BTA.")
        };
        e.process = Some(self.info(&p));
        e.actor = self.actor(parent);
        if self.admit(parent, &p.path) {
            self.emit(e);
        }
    }

    /// Someone other than the BTA app rewrote the app's settings file.
    fn settings_written(&mut self, pid: u32) {
        if pid == UNKNOWN_PID || pid == self.own_pid {
            return;
        }
        let Some(p) = self.procs.get(pid).cloned() else { return };
        let ours = !self.own_dir.is_empty() && p.path.to_lowercase().starts_with(&self.own_dir) && matches!(p.name.to_lowercase().as_str(), "bta.exe" | "bta-service.exe");
        if ours {
            return;
        }
        let alerts = self.rules.settings_tampered(pid, &mut Ctx { procs: &self.procs, trusts: &mut self.trusts });
        for a in alerts {
            self.alert(a);
        }
    }

    /// Pauses a program a rule or the scanner is sure about, with everything it started.
    /// Pausing can be undone, unlike ending it. In developer mode nothing is changed; the
    /// event says what would have happened instead.
    fn respond(&mut self, pid: u32, name: &str, e: &mut LiveEvent) {
        if self.must_keep_running(pid) {
            return;
        }
        let family: Vec<u32> = std::iter::once(pid).chain(self.procs.descendants(pid)).collect();
        self.contained.extend(family.iter().copied());
        let others = family.len() - 1;
        let and = match others {
            0 => String::new(),
            1 => " and the program it started".into(),
            n => format!(" and the {n} programs it started"),
        };
        let what = if self.developer_mode() {
            format!("BTA would have paused {name}{and}, but developer mode is on, so nothing was changed.")
        } else {
            let paused = family.into_iter().filter(|p| !self.must_keep_running(*p)).filter(|p| win::suspend(*p)).count();
            if paused > 0 { format!("BTA paused {name}{and} so it can't do more harm.") } else { format!("BTA couldn't pause {name}.") }
        };
        e.detail = if e.detail.is_empty() { what } else { format!("{} {what}", e.detail) };
    }

    fn alert(&mut self, a: Alert) {
        self.shared.stats.found.fetch_add(1, Ordering::Relaxed);
        let mut e = self.event("alert", "matched", &a.path);
        if e.name.is_empty() {
            e.name = self.name_of(a.pid);
        }
        e.rule = Some(RuleHit { id: a.id.into(), title: a.title.into(), description: a.description.into(), severity: a.severity.into(), mitre: a.mitre.into() });
        e.detail = a.evidence.clone();
        e.actor = self.actor(a.pid);
        e.process = self.procs.get(a.pid).cloned().map(|p| self.info(&p));
        if a.stop {
            let root = if a.climb { self.attack_root(a.pid) } else { a.pid };
            let name = self.name_of(root);
            self.respond(root, &name, &mut e);
        }
        self.emit(e);
    }

    /// The program to pause for an attack: the attacker, or the untrusted program above it
    /// that started it. Windows, Explorer, BTA and signed programs are never climbed past.
    fn attack_root(&mut self, pid: u32) -> u32 {
        let mut root = pid;
        for _ in 0..8 {
            let Some(p) = self.procs.get(root).cloned() else { break };
            let up = if p.creator != 0 && p.creator != p.ppid { p.creator } else { p.ppid };
            let Some(parent) = self.procs.get(up).cloned() else { break };
            let older = parent.started == 0 || p.started == 0 || parent.started <= p.started;
            if up == root || !older || self.must_keep_running(up) || !self.trusts.untrusted(&parent.path) {
                break;
            }
            root = up;
        }
        root
    }

    fn note_activity(&mut self, pid: u32, path: &str) {
        let folder = folder_of(path);
        if !self.shield.in_bait_folder(&folder) {
            return;
        }
        if self.activity.len() >= 4096 {
            self.activity.pop_front();
        }
        self.activity.push_back(Activity { at: Instant::now(), pid, folder, name: file_name(path).to_lowercase() });
    }

    fn bait_changed(&mut self, drive: char, id: u64, reason: u32) {
        if !self.shield.watching() {
            return;
        }
        let Some(d) = self.shield.by_id(drive, id) else { return };
        if reason & USN_REASON_ENCRYPTION_CHANGE != 0 {
            self.bait_touched(d, Touch::Encrypted);
        } else if reason & USN_REASON_FILE_DELETE != 0 {
            self.bait_wait(d, Some(Touch::Deleted), Instant::now() + BAIT_WAIT, 0);
        } else {
            self.bait_check(d, 0);
        }
    }

    /// Reads bait whose contents changed and judges what is left of it.
    fn bait_check(&mut self, d: Decoy, checks: u8) {
        match shield::look(&d) {
            Look::Content(Content::Scrambled) => self.bait_touched(d, Touch::Scrambled),
            Look::Encrypted => self.bait_touched(d, Touch::Encrypted),
            Look::Content(Content::Edited) => {
                self.drop_wait(&d);
                self.shield.settle(&d, Outcome::Forget { by_user: false });
            }
            Look::Gone => self.bait_wait(d, Some(Touch::Deleted), Instant::now() + BAIT_WAIT, 0),
            Look::Content(Content::Same) | Look::Busy => {
                if let Some(ms) = BAIT_RECHECKS.get(usize::from(checks)) {
                    self.bait_wait(d, None, Instant::now() + Duration::from_millis(*ms), checks + 1);
                }
            }
        }
    }

    fn bait_touched(&mut self, d: Decoy, touch: Touch) {
        self.drop_wait(&d);
        match self.bait_culprit(&d) {
            Some(pid) => self.bait_verdict(d, touch, pid),
            None => self.bait_wait(d, Some(touch), Instant::now() + Duration::from_millis(150), 0),
        }
    }

    fn bait_wait(&mut self, d: Decoy, touch: Option<Touch>, due: Instant, checks: u8) {
        if let Some(w) = self.bait_waits.iter_mut().find(|w| w.decoy.key() == d.key()) {
            if touch.is_some() {
                w.touch = touch;
                w.due = due;
                w.until = Instant::now() + BAIT_WAIT;
            }
            return;
        }
        self.bait_waits.push(BaitWait { decoy: d, touch, due, until: Instant::now() + BAIT_WAIT, checks });
    }

    fn drop_wait(&mut self, d: &Decoy) {
        self.bait_waits.retain(|w| w.decoy.key() != d.key());
    }

    /// Programs that could have attacked bait: not BTA, not Windows' own readers.
    fn could_be_culprit(&self, pid: u32) -> bool {
        pid != self.own_pid && pid > SYSTEM_PID && pid != UNKNOWN_PID && self.procs.get(pid).is_none_or(|p| !READERS.contains(&p.name.to_lowercase().as_str()))
    }

    /// The program that most likely changed a bait file: the one holding it open, or the one
    /// busy in its folder. `None` unless one program stands out.
    fn bait_culprit(&self, d: &Decoy) -> Option<u32> {
        let folder = folder_of(&d.path);
        let mut score: HashMap<u32, u32> = HashMap::new();
        for pid in shield::users(d).into_iter().filter(|p| self.could_be_culprit(*p)) {
            *score.entry(pid).or_default() += 3;
        }
        for a in self.activity.iter().rev().take_while(|a| a.at.elapsed() < Duration::from_secs(8)) {
            if a.folder == folder && self.could_be_culprit(a.pid) {
                *score.entry(a.pid).or_default() += 1;
            }
        }
        let best = *score.values().max()?;
        let mut top = score.into_iter().filter(|(_, s)| *s == best).map(|(p, _)| p);
        let first = top.next()?;
        top.next().is_none().then_some(first)
    }

    /// True when ETW's delete was of bait. Bait paths never show in Live watch.
    fn bait_deleted(&mut self, pid: u32, path: &str) -> bool {
        let Some(d) = self.shield.by_path(path) else { return false };
        self.drop_wait(&d);
        if self.shield.watching() {
            let (folder, name) = (folder_of(path), file_name(path).to_lowercase());
            let stem = format!("{}.", name.rsplit_once('.').map_or(name.as_str(), |(s, _)| s));
            let replaced = self.activity.iter().any(|a| a.pid == pid && a.folder == folder && a.name != name && a.name.starts_with(&stem) && a.at.elapsed() < Duration::from_secs(10));
            self.bait_verdict(d, if replaced { Touch::Replaced } else { Touch::Deleted }, pid);
        }
        true
    }

    fn bait_renamed(&mut self, pid: u32, from: &str, to: &str) -> bool {
        let Some(d) = self.shield.by_path(from) else { return false };
        self.drop_wait(&d);
        if self.shield.watching() {
            let touch = if places::in_recycle_bin(to) {
                Touch::Deleted
            } else if rules::qualifies_as_encryption(from, to) {
                Touch::Marked(to.to_owned())
            } else {
                Touch::Moved(to.to_owned())
            };
            self.bait_verdict(d, touch, pid);
        }
        true
    }

    fn bait_verdict(&mut self, d: Decoy, touch: Touch, pid: u32) {
        let call = self.rules.bait(&touch, pid, d.kind.label(), d.test, &mut Ctx { procs: &self.procs, trusts: &mut self.trusts });
        let outcome = match &touch {
            _ if call.attack => Outcome::Attacked,
            Touch::Moved(to) | Touch::Marked(to) if folder_of(to) == folder_of(&d.path) => Outcome::Renamed(to.clone()),
            _ => Outcome::Forget { by_user: call.by_user },
        };
        self.shield.settle(&d, outcome);
        if let Some(a) = call.alert {
            self.alert(a);
        }
    }

    fn bait_tick(&mut self, now: Instant) {
        while self.activity.front().is_some_and(|a| now.duration_since(a.at) > Duration::from_secs(15)) {
            self.activity.pop_front();
        }
        if self.bait_waits.is_empty() {
            return;
        }
        let (due, rest): (Vec<BaitWait>, Vec<BaitWait>) = std::mem::take(&mut self.bait_waits).into_iter().partition(|w| w.due <= now);
        self.bait_waits = rest;
        for mut w in due {
            match w.touch.take() {
                None => self.bait_check(w.decoy, w.checks),
                Some(Touch::Deleted) if now >= w.until => {
                    let (folder, name) = (folder_of(&w.decoy.path), file_name(&w.decoy.path).to_lowercase());
                    let saved_over = self.activity.iter().any(|a| a.folder == folder && a.name == name);
                    self.shield.settle(&w.decoy, Outcome::Forget { by_user: saved_over });
                }
                Some(Touch::Deleted) => {
                    w.touch = Some(Touch::Deleted);
                    w.due = now + Duration::from_millis(150);
                    self.bait_waits.push(w);
                }
                Some(touch) => match self.bait_culprit(&w.decoy) {
                    Some(pid) => self.bait_verdict(w.decoy, touch, pid),
                    None if now >= w.until => self.bait_verdict(w.decoy, touch, UNKNOWN_PID),
                    None => {
                        w.touch = Some(touch);
                        w.due = now + Duration::from_millis(150);
                        self.bait_waits.push(w);
                    }
                },
            }
        }
    }
}
