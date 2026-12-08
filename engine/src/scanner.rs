use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, mpsc};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use sha2::{Digest, Sha256};

use crate::data::{self, Stats};
use crate::identity::{self, FileKey};
use crate::signature::{self, Signature};
use crate::unpack::{self, Format, Limits};

const KNOWN_SEVERITIES: [&str; 4] = ["test", "malicious", "suspicious", "info"];
const SMALL: u64 = 1 << 20;
const LIMIT: u64 = 64 << 20;
const RISKY: &[&str] = &[
    "exe", "dll", "sys", "scr", "com", "cpl", "ocx", "drv", "efi", "msi", "ps1", "psm1", "js", "jse", "vbs", "vbe", "wsf", "hta", "bat",
    "cmd", "lnk", "jar", "docm", "xlsm", "pptm", "doc", "xls", "iso", "img", "zip", "docx", "xlsx", "pptx", "dotm", "xltm", "xlam", "potm",
    "ppsm", "ppam", "xlsb", "ppt", "one",
];
/// How deep the scanner looks into archives inside archives.
const ARCHIVE_DEPTH: u32 = 3;
/// Matches kept per file, so an archive full of copies of one sample stays readable.
const MAX_MATCHES: usize = 25;

fn archive_limits() -> Limits {
    Limits { max_depth: ARCHIVE_DEPTH, max_entries: 2_000, max_member_bytes: 32 << 20, max_total_bytes: 96 << 20, max_ratio: 100 }
}

fn within(prefix: &str, name: &str) -> String {
    if prefix.is_empty() { name.to_owned() } else { format!("{prefix} › {name}") }
}
const REPARSE: u32 = 0x400;
const OFFLINE: u32 = 0x1000;
const RECALL_ON_OPEN: u32 = 0x4_0000;
const RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Match {
    pub rule: String,
    pub title: String,
    pub severity: String,
    pub description: String,
    /// Where in the file it was found, such as an archive member or a macro module.
    /// Empty when it is the file itself.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub inside: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Verdict {
    pub status: String,
    pub matches: Vec<Match>,
    pub note: String,
}

impl Verdict {
    fn new(status: &str, matches: Vec<Match>, note: impl Into<String>) -> Self {
        Self { status: status.into(), matches, note: note.into() }
    }

    pub fn detected(&self) -> bool {
        self.status == "detected"
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct FileResult {
    pub path: String,
    pub verdict: Verdict,
    pub cached: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Detection {
    pub path: String,
    pub rule: String,
    pub title: String,
    pub severity: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub inside: String,
}

#[derive(Serialize, Clone, Default, Debug)]
pub struct Progress {
    pub scanned: u64,
    pub skipped: u64,
    pub errors: u64,
    pub cached: u64,
    pub detections: u64,
    pub current: String,
}

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
pub struct Summary {
    pub scanned: u64,
    pub skipped: u64,
    pub errors: u64,
    pub cached: u64,
    pub cancelled: bool,
    pub seconds: f64,
    pub detections: Vec<Detection>,
}

/// Files Windows keeps only in the cloud (OneDrive and similar). Reading one would
/// download it, so the scanner leaves them alone.
fn cloud_only(attributes: u32) -> bool {
    attributes & (OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS) != 0
}

pub struct Engine {
    rules: yara_x::Rules,
    hashes: Vec<[u8; 32]>,
    disabled: HashSet<String>,
    stats: Stats,
    verdicts: Mutex<HashMap<FileKey, Verdict>>,
    signatures: Mutex<HashMap<FileKey, Signature>>,
}

fn to_match(rule: &yara_x::Rule<'_, '_>) -> Match {
    let (mut title, mut severity, mut description, mut score) = (None, None, String::new(), None);
    for (key, value) in rule.metadata() {
        match (key, value) {
            ("title", yara_x::MetaValue::String(s)) => title = Some(s.to_owned()),
            ("severity", yara_x::MetaValue::String(s)) if KNOWN_SEVERITIES.contains(&s) => severity = Some(s.to_owned()),
            ("description", yara_x::MetaValue::String(s)) => description = s.to_owned(),
            ("score", yara_x::MetaValue::Integer(n)) => score = Some(n),
            _ => {}
        }
    }
    let severity = severity.unwrap_or_else(|| {
        match score {
            Some(n) if n >= 80 => "malicious",
            Some(n) if n >= 65 => "suspicious",
            Some(_) => "info",
            None => "suspicious",
        }
        .to_owned()
    });
    Match { rule: rule.identifier().to_owned(), title: title.unwrap_or_else(|| rule.identifier().to_owned()), severity, description, inside: String::new() }
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

impl Engine {
    /// Only the built-in rules, without any downloaded threat data.
    pub fn new() -> Self {
        Self::from_data(data::load(None), false)
    }

    /// Built-in rules plus everything in `dir`. With `include_disabled`, rules the
    /// false-positive check switched off still report, which is what that check needs.
    pub fn load(dir: &Path, include_disabled: bool) -> Self {
        Self::from_data(data::load(Some(dir)), include_disabled)
    }

    pub(crate) fn from_data(d: data::Data, include_disabled: bool) -> Self {
        Self {
            rules: d.rules,
            hashes: d.hashes,
            disabled: if include_disabled { HashSet::new() } else { d.disabled },
            stats: d.stats,
            verdicts: Mutex::new(HashMap::new()),
            signatures: Mutex::new(HashMap::new()),
        }
    }

    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    pub fn clear_cache(&self) {
        self.verdicts.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.signatures.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    fn scanner(&self) -> yara_x::Scanner<'_> {
        let mut scanner = yara_x::Scanner::new(&self.rules);
        scanner.set_timeout(Duration::from_secs(10));
        scanner
    }

    pub fn scan_bytes(&self, data: &[u8]) -> Verdict {
        self.judge(&mut self.scanner(), data)
    }

    /// Rule and hash matches for one piece of content. `inside` says where in the file it was.
    fn matches_of(&self, scanner: &mut yara_x::Scanner<'_>, data: &[u8], inside: &str) -> Result<Vec<Match>, String> {
        let results = scanner.scan(data).map_err(|e| e.to_string())?;
        let mut matches: Vec<Match> = results.matching_rules().filter(|r| !self.disabled.contains(r.identifier())).map(|r| to_match(&r)).collect();
        if !self.hashes.is_empty() {
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&Sha256::digest(data));
            if self.hashes.binary_search(&hash).is_ok() {
                matches.insert(0, Match {
                    rule: "Known_Malware_Hash".into(),
                    title: "Known malware".into(),
                    severity: "malicious".into(),
                    description: "This exact file is on a list of known malware samples.".into(),
                    inside: String::new(),
                });
            }
        }
        for m in &mut matches {
            m.inside = inside.to_owned();
        }
        Ok(matches)
    }

    fn judge(&self, scanner: &mut yara_x::Scanner<'_>, data: &[u8]) -> Verdict {
        let mut matches = match self.matches_of(scanner, data, "") {
            Ok(m) => m,
            Err(e) => return Verdict::new("error", Vec::new(), format!("The rules couldn't finish: {e}")),
        };
        let mut unchecked = Vec::new();
        match unpack::detect(data) {
            Format::Zip => self.archive(scanner, data, "", 0, &mut archive_limits(), &mut matches, &mut unchecked),
            Format::Ole => self.macros(scanner, data, "", &mut matches, &mut unchecked),
            Format::Other => {}
        }
        matches.truncate(MAX_MATCHES);
        let status = if matches.iter().any(|m| m.severity != "info") { "detected" } else { "clean" };
        let note = match unchecked.len() {
            0 => String::new(),
            1 => format!("Couldn't check {}.", unchecked[0]),
            n => format!("Couldn't check {n} items inside, such as {}.", unchecked[0]),
        };
        Verdict::new(status, matches, note)
    }

    /// Scans every member of a zip, and the macros of any Office document it is or holds,
    /// sharing one budget across nested archives so a bomb can't multiply the work.
    #[allow(clippy::too_many_arguments)]
    fn archive(&self, scanner: &mut yara_x::Scanner<'_>, data: &[u8], prefix: &str, depth: u32, limits: &mut Limits, matches: &mut Vec<Match>, unchecked: &mut Vec<String>) {
        self.macros(scanner, data, prefix, matches, unchecked);
        let Ok(members) = unpack::zip_members(data, limits) else { return };
        limits.spend(&members);
        for m in &members {
            if matches.len() >= MAX_MATCHES {
                return;
            }
            let inside = within(prefix, if m.name.is_empty() { "a hidden duplicate" } else { &m.name });
            if let Some(reason) = &m.skipped {
                unchecked.push(format!("{inside} ({reason})"));
            }
            if m.data.is_empty() {
                continue;
            }
            if let Ok(found) = self.matches_of(scanner, &m.data, &inside) {
                matches.extend(found);
            }
            if depth + 1 < limits.max_depth && unpack::detect(&m.data) == Format::Zip {
                self.archive(scanner, &m.data, &inside, depth + 1, limits, matches, unchecked);
            }
        }
    }

    fn macros(&self, scanner: &mut yara_x::Scanner<'_>, data: &[u8], prefix: &str, matches: &mut Vec<Match>, unchecked: &mut Vec<String>) {
        let modules = match unpack::vba_macros(data) {
            Ok(m) => m,
            Err(e) => {
                unchecked.push(format!("{} ({e})", within(prefix, "the macros")));
                return;
            }
        };
        if modules.is_empty() {
            return;
        }
        for m in &modules {
            if let Some(problem) = &m.problem {
                unchecked.push(format!("{} ({problem})", within(prefix, &format!("macro {}", m.name))));
            }
            if let Ok(found) = self.matches_of(scanner, m.code.as_bytes(), &within(prefix, &format!("macro {}", m.name))) {
                matches.extend(found);
            }
        }
        let sources: Vec<(&str, &str)> = modules.iter().map(|m| (m.name.as_str(), m.code.as_str())).collect();
        for mut finding in crate::macros::assess(&sources) {
            finding.inside = within(prefix, "macros");
            matches.push(finding);
        }
    }

    pub fn scan_file(&self, path: &Path) -> FileResult {
        let (verdict, cached) = self.check(&mut self.scanner(), path);
        FileResult { path: path.display().to_string(), verdict, cached }
    }

    fn check(&self, scanner: &mut yara_x::Scanner<'_>, path: &Path) -> (Verdict, bool) {
        let mut file = match File::open(path) {
            Ok(f) => f,
            Err(e) => return (Verdict::new("error", Vec::new(), e.to_string()), false),
        };
        let meta = file.metadata().ok();
        if meta.as_ref().is_some_and(|m| cloud_only(m.file_attributes())) {
            return (Verdict::new("skipped", Vec::new(), "Stored in the cloud only. BTA doesn't download it to scan it."), false);
        }
        let key = identity::key(&file);
        if let Some(v) = key.and_then(|k| self.verdicts.lock().unwrap_or_else(|e| e.into_inner()).get(&k).cloned()) {
            return (v, true);
        }
        let size = meta.map_or(0, |m| m.len());
        let verdict = self.examine(scanner, &mut file, path, size);
        if let Some(k) = key.filter(|_| verdict.status != "error") {
            self.verdicts.lock().unwrap_or_else(|e| e.into_inner()).insert(k, verdict.clone());
        }
        (verdict, false)
    }

    fn examine(&self, scanner: &mut yara_x::Scanner<'_>, file: &mut File, path: &Path, size: u64) -> Verdict {
        if size > LIMIT {
            return Verdict::new("skipped", Vec::new(), "Larger than 64 MB. Big files are skipped in this version.");
        }
        let ext = path.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
        let mut data = Vec::with_capacity(size as usize);
        if let Err(e) = file.by_ref().take(2).read_to_end(&mut data) {
            return Verdict::new("error", Vec::new(), e.to_string());
        }
        if size > SMALL && !RISKY.contains(&ext.as_str()) && !matches!(data.as_slice(), b"MZ" | b"PK" | [0xD0, 0xCF]) {
            return Verdict::new("skipped", Vec::new(), "A large file of a type that can't run code.");
        }
        if let Err(e) = file.take(LIMIT).read_to_end(&mut data) {
            return Verdict::new("error", Vec::new(), e.to_string());
        }
        self.judge(scanner, &data)
    }

    pub fn signature(&self, path: &str) -> Signature {
        let key = File::open(path).ok().and_then(|f| identity::key(&f));
        if let Some(s) = key.and_then(|k| self.signatures.lock().unwrap_or_else(|e| e.into_inner()).get(&k).cloned()) {
            return s;
        }
        let sig = signature::check(path);
        if let Some(k) = key {
            self.signatures.lock().unwrap_or_else(|e| e.into_inner()).insert(k, sig.clone());
        }
        sig
    }

    /// Walks `roots` (files or folders) and scans every file, skipping the folders in
    /// `skip`, links (so junction loops can't trap it) and cloud-only files. Calls
    /// `progress` a few times a second from the calling thread.
    pub fn scan(&self, roots: &[PathBuf], skip: &[PathBuf], cancel: &AtomicBool, progress: &(dyn Fn(&Progress) + Sync)) -> Summary {
        let start = Instant::now();
        let workers = std::thread::available_parallelism().map_or(2, |n| n.get() / 2).clamp(1, 6);
        let skip: Vec<String> = skip.iter().map(|p| p.to_string_lossy().to_lowercase()).collect();
        let (tx, rx) = mpsc::sync_channel::<PathBuf>(4096);
        let rx = Mutex::new(rx);
        let (scanned, skipped, errors, cached) = (AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0));
        let detections = Mutex::new(Vec::<Detection>::new());
        let current = Mutex::new(String::new());

        let snapshot = || Progress {
            scanned: scanned.load(Ordering::Relaxed),
            skipped: skipped.load(Ordering::Relaxed),
            errors: errors.load(Ordering::Relaxed),
            cached: cached.load(Ordering::Relaxed),
            detections: detections.lock().unwrap_or_else(|e| e.into_inner()).len() as u64,
            current: current.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        };

        std::thread::scope(|s| {
            let walker_errors = &errors;
            let skip = &skip;
            s.spawn(move || walk(roots, skip, cancel, &tx, walker_errors));
            let handles: Vec<_> = (0..workers)
                .map(|_| {
                    s.spawn(|| {
                        let mut scanner = self.scanner();
                        loop {
                            let next = rx.lock().unwrap_or_else(|e| e.into_inner()).recv();
                            let Ok(path) = next else { break };
                            if cancel.load(Ordering::Relaxed) {
                                continue;
                            }
                            let (verdict, hit) = self.check(&mut scanner, &path);
                            let counter = match verdict.status.as_str() {
                                "skipped" => &skipped,
                                "error" => &errors,
                                _ => &scanned,
                            };
                            counter.fetch_add(1, Ordering::Relaxed);
                            if hit {
                                cached.fetch_add(1, Ordering::Relaxed);
                            }
                            let shown = path.display().to_string();
                            if verdict.detected() {
                                let mut list = detections.lock().unwrap_or_else(|e| e.into_inner());
                                for m in verdict.matches.iter().filter(|m| m.severity != "info") {
                                    list.push(Detection {
                                        path: shown.clone(),
                                        rule: m.rule.clone(),
                                        title: m.title.clone(),
                                        severity: m.severity.clone(),
                                        description: m.description.clone(),
                                        inside: m.inside.clone(),
                                    });
                                }
                            }
                            *current.lock().unwrap_or_else(|e| e.into_inner()) = shown;
                        }
                    })
                })
                .collect();
            while !handles.iter().all(|h| h.is_finished()) {
                std::thread::sleep(Duration::from_millis(200));
                progress(&snapshot());
            }
        });

        progress(&snapshot());
        Summary {
            scanned: scanned.into_inner(),
            skipped: skipped.into_inner(),
            errors: errors.into_inner(),
            cached: cached.into_inner(),
            cancelled: cancel.load(Ordering::Relaxed),
            seconds: start.elapsed().as_secs_f64(),
            detections: detections.into_inner().unwrap_or_else(|e| e.into_inner()),
        }
    }
}

fn walk(roots: &[PathBuf], skip: &[String], cancel: &AtomicBool, tx: &mpsc::SyncSender<PathBuf>, errors: &AtomicU64) {
    let skipped = |p: &Path| {
        let p = p.to_string_lossy().to_lowercase();
        skip.iter().any(|s| p.starts_with(s.as_str()))
    };
    let mut stack = Vec::new();
    for root in roots {
        match std::fs::metadata(root) {
            Ok(m) if m.is_dir() => stack.push(root.clone()),
            Ok(m) if !cloud_only(m.file_attributes()) => {
                if tx.send(root.clone()).is_err() {
                    return;
                }
            }
            Ok(_) => {}
            Err(_) => {
                errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    while let Some(dir) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        if skipped(&dir) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else { continue };
            let attributes = meta.file_attributes();
            if attributes & REPARSE != 0 || cloud_only(attributes) {
                continue;
            }
            if meta.is_dir() {
                stack.push(entry.path());
            } else if tx.send(entry.path()).is_err() {
                return;
            }
        }
    }
}
