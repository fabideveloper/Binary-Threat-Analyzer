//! The ransomware shield: bait files planted among the user's own and watched by NTFS file
//! ID, so renaming or moving one doesn't shake it off. Nothing but ransomware has a reason to
//! scramble them, which makes an attack on one the strongest early sign BTA has.
//!
//! Where the bait is stays inside this service. The list lives in a folder only SYSTEM and
//! administrators can open, and nothing sent to the app names a bait file.

use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bta_protocol::ShieldStatus;
use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::GENERIC_READ;
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ATTRIBUTE_ENCRYPTED, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};
use windows_sys::Win32::System::Ioctl::USN_REASON_DATA_OVERWRITE;

use crate::bait::{self, Kind, State as Content};
use crate::context;
use crate::monitor::{Feed, Seen};
use crate::protection::Protection;
use crate::registry;
use crate::renames;
use crate::win::{self, now_ms};

const PASS_EVERY: Duration = Duration::from_secs(20);
const VERIFY_EVERY: Duration = Duration::from_secs(60);
const TEST_SLOTS: u32 = 3;
/// New real folders get their first bait within this long, so it isn't all made in one moment.
const FIRST_SPREAD: u64 = 10 * 60 * 1000;
/// Bait goes into a folder one file at a time, at least this far apart, plus up to the same
/// again chosen from the seed.
const PLANT_GAP: u64 = 45 * 60 * 1000;
/// After someone deletes or moves bait by hand, BTA waits this long before planting there again.
const AFTER_USER: u64 = 12 * 3600 * 1000;
/// Folders where people removed bait this often are left alone for good.
const MAX_USER_REMOVALS: u32 = 2;
/// Bait is swapped for new bait after this long, plus up to the same again from the seed.
const ROTATE: u64 = 30 * 86_400_000;

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Decoy {
    pub path: String,
    pub drive: char,
    pub id: u64,
    pub sha256: String,
    pub kind: Kind,
    pub slot: u32,
    pub planted: u64,
    /// In BTA's own test folder rather than among the user's files.
    pub test: bool,
}

impl Decoy {
    pub fn key(&self) -> (char, u64) {
        (self.drive, self.id)
    }

    fn folder(&self) -> String {
        folder_key(win::parent_folder(&self.path))
    }
}

fn folder_key(dir: &str) -> String {
    dir.trim_end_matches('\\').to_lowercase()
}

/// What the monitor decided about a bait file someone touched.
#[derive(Debug)]
pub enum Outcome {
    /// Renamed in its folder and still bait: keep watching it under the new name.
    Renamed(String),
    /// Deleted, moved away or edited: stop watching it and plant again later. People who
    /// remove bait by hand twice in one folder don't get it there again.
    Forget { by_user: bool },
    /// Attacked: remove what is left of it and plant fresh bait soon.
    Attacked,
}

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(rename_all = "camelCase", default)]
struct Folder {
    generation: u32,
    removed: u32,
    not_before: u64,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct Saved {
    seed: String,
    decoys: Vec<Decoy>,
    folders: HashMap<String, Folder>,
}

#[derive(Default)]
struct Index {
    by_id: HashMap<(char, u64), Decoy>,
    by_path: HashMap<String, (char, u64)>,
    folders: HashSet<String>,
    drives: HashSet<char>,
}

struct Target {
    dir: PathBuf,
    key: String,
    slots: u32,
    hidden: bool,
    pictures: bool,
    test: bool,
}

/// What the shield's own reads found in a bait file.
pub enum Look {
    Content(Content),
    Encrypted,
    /// Open by a program that lets no one else read it.
    Busy,
    Gone,
}

pub struct Shield {
    data: PathBuf,
    protection: Arc<Protection>,
    test_dir: PathBuf,
    /// Where the list of bait is kept; `None` when that folder couldn't be locked down, and
    /// then only BTA's own test folder gets bait.
    store: Option<PathBuf>,
    saved: Mutex<Saved>,
    index: RwLock<Index>,
    todo: Mutex<Vec<((char, u64), Outcome)>>,
    wake: (Mutex<bool>, Condvar),
    watching: AtomicBool,
    status: Mutex<ShieldStatus>,
    hits: AtomicU32,
    last_hit: AtomicU64,
    user: Mutex<Option<(PathBuf, String)>>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn random_seed() -> String {
    use windows_sys::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};
    let mut buf = [0u8; 32];
    // SAFETY: `buf` holds the length passed.
    unsafe { BCryptGenRandom(std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    hex(&buf)
}

fn drive_of(path: &str) -> char {
    path.chars().next().unwrap_or('C').to_ascii_uppercase()
}

impl Shield {
    /// `data` is BTA's data folder (settings.json, the test folder); `store` the protected
    /// folder for the list of bait.
    pub fn new(data: PathBuf, store: Option<PathBuf>, protection: Arc<Protection>) -> Arc<Self> {
        let mut saved: Saved = store.as_ref().and_then(|s| fs::read(s.join("shield.json")).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        if saved.seed.len() != 64 {
            saved.seed = random_seed();
        }
        let test_dir = data.join("Test").join("Shield");
        if store.is_none() {
            clear_folder(&test_dir);
        }
        let shield = Self {
            data,
            protection,
            test_dir,
            store,
            saved: Mutex::new(Saved::default()),
            index: RwLock::new(Index::default()),
            todo: Mutex::new(Vec::new()),
            wake: (Mutex::new(false), Condvar::new()),
            watching: AtomicBool::new(false),
            status: Mutex::new(ShieldStatus::default()),
            hits: AtomicU32::new(0),
            last_hit: AtomicU64::new(0),
            user: Mutex::new(None),
        };
        shield.watching.store(shield.protection.shield(), Ordering::Relaxed);
        shield.reindex(&saved);
        *shield.saved.lock().unwrap_or_else(|e| e.into_inner()) = saved;
        Arc::new(shield)
    }

    pub fn watching(&self) -> bool {
        self.watching.load(Ordering::Relaxed)
    }

    pub fn by_id(&self, drive: char, id: u64) -> Option<Decoy> {
        self.index.read().unwrap_or_else(|e| e.into_inner()).by_id.get(&(drive, id)).cloned()
    }

    pub fn is_bait(&self, drive: char, id: u64) -> bool {
        self.index.read().unwrap_or_else(|e| e.into_inner()).by_id.contains_key(&(drive, id))
    }

    pub fn by_path(&self, path: &str) -> Option<Decoy> {
        let ix = self.index.read().unwrap_or_else(|e| e.into_inner());
        ix.by_path.get(&path.to_lowercase()).and_then(|k| ix.by_id.get(k)).cloned()
    }

    /// Whether a folder (lower case, no trailing backslash) holds bait.
    pub fn in_bait_folder(&self, folder: &str) -> bool {
        self.index.read().unwrap_or_else(|e| e.into_inner()).folders.contains(folder)
    }

    pub fn watches_drive(&self, drive: char) -> bool {
        self.watching() && self.index.read().unwrap_or_else(|e| e.into_inner()).drives.contains(&drive)
    }

    /// Takes the monitor's decision. The bait stops counting as bait at once, so what the
    /// same program does to it next doesn't raise a second alarm.
    pub fn settle(&self, d: &Decoy, outcome: Outcome) {
        {
            let mut ix = self.index.write().unwrap_or_else(|e| e.into_inner());
            ix.by_path.remove(&d.path.to_lowercase());
            match &outcome {
                Outcome::Renamed(to) => {
                    if let Some(x) = ix.by_id.get_mut(&d.key()) {
                        x.path = to.clone();
                    }
                    ix.by_path.insert(to.to_lowercase(), d.key());
                }
                _ => {
                    ix.by_id.remove(&d.key());
                }
            }
        }
        if matches!(outcome, Outcome::Attacked) {
            self.hits.fetch_add(1, Ordering::Relaxed);
            self.last_hit.store(now_ms(), Ordering::Relaxed);
            let mut s = self.status.lock().unwrap_or_else(|e| e.into_inner());
            s.hits = self.hits.load(Ordering::Relaxed);
            s.last_hit = self.last_hit.load(Ordering::Relaxed);
        }
        self.todo.lock().unwrap_or_else(|e| e.into_inner()).push((d.key(), outcome));
        self.poke();
    }

    /// Makes the shield look at its settings and its list now instead of at the next pass.
    pub fn poke(&self) {
        let (lock, cv) = &self.wake;
        *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
        cv.notify_all();
    }

    pub fn status(&self) -> ShieldStatus {
        self.status.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn sleep(&self, stop: &AtomicBool) {
        let (lock, cv) = &self.wake;
        let until = Instant::now() + PASS_EVERY;
        let mut poked = lock.lock().unwrap_or_else(|e| e.into_inner());
        while !*poked && !stop.load(Ordering::Relaxed) && Instant::now() < until {
            poked = cv.wait_timeout(poked, Duration::from_millis(250)).unwrap_or_else(|e| e.into_inner()).0;
        }
        *poked = false;
    }

    fn reindex(&self, saved: &Saved) {
        let pending: HashSet<(char, u64)> = self.todo.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|(k, _)| *k).collect();
        let mut ix = Index::default();
        for d in saved.decoys.iter().filter(|d| !pending.contains(&d.key())) {
            ix.by_path.insert(d.path.to_lowercase(), d.key());
            ix.folders.insert(d.folder());
            ix.drives.insert(d.drive);
            ix.by_id.insert(d.key(), d.clone());
        }
        *self.index.write().unwrap_or_else(|e| e.into_inner()) = ix;
    }

    fn save(&self, saved: &Saved) {
        let Some(store) = &self.store else { return };
        let (file, tmp) = (store.join("shield.json"), store.join("shield.json.tmp"));
        if serde_json::to_vec(saved).ok().is_some_and(|bytes| fs::write(&tmp, bytes).is_ok()) {
            let _ = fs::rename(&tmp, &file);
        }
    }

    /// The signed-in user's profile folder and SID, from the data folder inside the profile.
    fn user(&self) -> Option<(PathBuf, String)> {
        let mut cached = self.user.lock().unwrap_or_else(|e| e.into_inner());
        if cached.is_none() {
            *cached = user_of(&self.data);
        }
        cached.clone()
    }

    fn targets(&self, real: bool) -> Vec<Target> {
        let mut out = vec![Target { key: folder_key(&self.test_dir.display().to_string()), dir: self.test_dir.clone(), slots: TEST_SLOTS, hidden: false, pictures: false, test: true }];
        let Some((profile, sid)) = self.user().filter(|_| real && self.store.is_some()) else { return out };
        let shell = format!(r"HKU\{sid}\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders");
        let profile_text = profile.display().to_string();
        let mut wanted: Vec<(PathBuf, u32, bool, bool)> = vec![(profile.clone(), 2, false, false)];
        for (value, slots, pictures) in [("Personal", 3, false), ("My Pictures", 2, true), ("My Music", 2, false), ("My Video", 2, false)] {
            if let Some(dir) = registry::read_text(&shell, value).map(|raw| context::expand(&raw, Some(&profile_text))) {
                wanted.push((PathBuf::from(dir), slots, true, pictures));
            }
        }
        for letter in renames::fixed_ntfs_drives() {
            wanted.push((PathBuf::from(format!(r"{letter}:\")), 2, false, false));
        }
        let synced = sync_roots(&sid);
        let mut seen = HashSet::new();
        for (dir, slots, hidden, pictures) in wanted {
            let key = folder_key(&dir.display().to_string());
            if seen.insert(key.clone()) && suitable(&dir, &key, &synced) {
                out.push(Target { dir, key, slots, hidden, pictures, test: false });
            }
        }
        out
    }

    fn pass(&self, feed: &Feed, verify: bool) {
        self.protection.refresh();
        let settings = self.protection.get();
        self.watching.store(settings.shield, Ordering::Relaxed);
        let real = !settings.developer_mode;
        let targets = if settings.shield { self.targets(real) } else { Vec::new() };
        let mut saved = self.saved.lock().unwrap_or_else(|e| e.into_inner());
        let mut changed = false;
        let todo = std::mem::take(&mut *self.todo.lock().unwrap_or_else(|e| e.into_inner()));
        for (key, outcome) in todo {
            changed |= self.apply(&mut saved, key, outcome, real);
        }
        changed |= self.retire(&mut saved, &targets, real);
        if verify && settings.shield {
            changed |= self.verify(&mut saved, feed);
        }
        changed |= self.rotate(&mut saved, real);
        changed |= self.plant(&mut saved, &targets);
        if changed {
            self.save(&saved);
        }
        self.reindex(&saved);
        let waiting = targets
            .iter()
            .filter(|t| saved.folders.get(&t.key).is_none_or(|f| f.removed < MAX_USER_REMOVALS))
            .map(|t| t.slots.saturating_sub(saved.decoys.iter().filter(|d| d.folder() == t.key).count() as u32))
            .sum();
        let real_bait: Vec<&Decoy> = saved.decoys.iter().filter(|d| !d.test).collect();
        *self.status.lock().unwrap_or_else(|e| e.into_inner()) = ShieldStatus {
            enabled: settings.shield,
            real,
            decoys: real_bait.len() as u32,
            folders: real_bait.iter().map(|d| d.folder()).collect::<HashSet<_>>().len() as u32,
            test: saved.decoys.iter().filter(|d| d.test).count() as u32,
            waiting,
            hits: self.hits.load(Ordering::Relaxed),
            last_hit: self.last_hit.load(Ordering::Relaxed),
        };
    }

    fn apply(&self, saved: &mut Saved, key: (char, u64), outcome: Outcome, real: bool) -> bool {
        let Some(at) = saved.decoys.iter().position(|d| d.key() == key) else { return false };
        let now = now_ms();
        if let Outcome::Renamed(to) = outcome {
            saved.decoys[at].path = to;
            return true;
        }
        let d = saved.decoys.remove(at);
        let folder = saved.folders.entry(d.folder()).or_default();
        match outcome {
            Outcome::Attacked => {
                if d.test || real {
                    remove_file(&d, true);
                }
                folder.not_before = if d.test { now } else { now + 2 * 60 * 1000 };
            }
            Outcome::Forget { by_user } => {
                folder.removed += u32::from(by_user && !d.test);
                folder.not_before = now + if d.test { 0 } else { AFTER_USER };
            }
            Outcome::Renamed(_) => {}
        }
        true
    }

    /// Takes bait out of folders that shouldn't have it any more. Real folders are only
    /// changed with developer mode off; bait someone changed is left where it is.
    fn retire(&self, saved: &mut Saved, targets: &[Target], real: bool) -> bool {
        let keep: HashSet<&str> = targets.iter().map(|t| t.key.as_str()).collect();
        let before = saved.decoys.len();
        saved.decoys.retain(|d| keep.contains(d.folder().as_str()) || !(d.test || real) || {
            remove_file(d, false);
            false
        });
        saved.decoys.len() != before
    }

    /// Looks at every bait file directly, for changes made while BTA wasn't watching or that
    /// the change journal can't see, such as on a drive without one.
    fn verify(&self, saved: &mut Saved, feed: &Feed) -> bool {
        let mut changed = false;
        let mut gone = Vec::new();
        for d in saved.decoys.iter_mut() {
            let Some(h) = win::open_by_id(d.drive, d.id, FILE_READ_ATTRIBUTES) else {
                if Path::new(&format!(r"{}:\", d.drive)).exists() {
                    gone.push(d.key());
                }
                continue;
            };
            if let Some(path) = win::final_path(h.0).filter(|p| !p.eq_ignore_ascii_case(&d.path)) {
                if crate::places::in_recycle_bin(&path) || folder_key(win::parent_folder(&path)) != d.folder() {
                    gone.push(d.key());
                    continue;
                }
                d.path = path;
                changed = true;
            }
            if !matches!(look(d), Look::Content(Content::Same)) {
                feed.push(Seen::BaitChanged { drive: d.drive, id: d.id, reason: USN_REASON_DATA_OVERWRITE });
            }
        }
        let now = now_ms();
        for key in gone {
            if let Some(at) = saved.decoys.iter().position(|d| d.key() == key) {
                let d = saved.decoys.remove(at);
                saved.folders.entry(d.folder()).or_default().not_before = now + if d.test { 0 } else { AFTER_USER };
                changed = true;
            }
        }
        changed
    }

    /// Swaps one old bait file for a new one, so the bait in a folder doesn't stay the same
    /// for ever.
    fn rotate(&self, saved: &mut Saved, real: bool) -> bool {
        let now = now_ms();
        let seed = saved.seed.clone();
        let Some(at) = saved.decoys.iter().position(|d| !d.test && real && now > d.planted + ROTATE + bait::spread(seed.as_bytes(), &d.path, ROTATE)) else { return false };
        let d = saved.decoys.remove(at);
        remove_file(&d, false);
        saved.folders.entry(d.folder()).or_default().not_before = now;
        true
    }

    fn plant(&self, saved: &mut Saved, targets: &[Target]) -> bool {
        let now = now_ms();
        let author = self.user().and_then(|(p, _)| p.file_name().map(|n| n.to_string_lossy().into_owned())).unwrap_or_default();
        let sid = self.user().map(|(_, s)| s);
        let mut changed = false;
        for t in targets {
            let seed = saved.seed.clone();
            let fresh = !saved.folders.contains_key(&t.key);
            let folder = saved.folders.entry(t.key.clone()).or_default();
            if fresh && !t.test {
                folder.not_before = now + bait::spread(seed.as_bytes(), &t.key, FIRST_SPREAD);
                changed = true;
            }
            if folder.removed >= MAX_USER_REMOVALS || now < folder.not_before {
                continue;
            }
            let taken: HashSet<u32> = saved.decoys.iter().filter(|d| d.folder() == t.key).map(|d| d.slot).collect();
            let missing: Vec<u32> = (0..t.slots).filter(|s| !taken.contains(s)).collect();
            if missing.is_empty() {
                continue;
            }
            if t.test {
                let _ = fs::create_dir_all(&t.dir);
            }
            let folder = saved.folders.entry(t.key.clone()).or_default();
            let count = if t.test { missing.len() } else { 1 };
            let mut made = Vec::new();
            for slot in missing.into_iter().take(count) {
                for _ in 0..5 {
                    folder.generation += 1;
                    if let Some(d) = plant_one(seed.as_bytes(), t, slot, folder.generation, &author, sid.as_deref()) {
                        made.push(d);
                        break;
                    }
                }
            }
            if !t.test {
                folder.not_before = now + PLANT_GAP + bait::spread(seed.as_bytes(), &format!("{}#{}", t.key, folder.generation), PLANT_GAP);
            }
            changed = true;
            saved.decoys.extend(made);
        }
        changed
    }
}

fn plant_one(seed: &[u8], t: &Target, slot: u32, generation: u32, author: &str, sid: Option<&str>) -> Option<Decoy> {
    let b = bait::make(seed, &t.key, slot, generation, t.pictures, author, now_ms());
    let path = t.dir.join(&b.name);
    if fs::symlink_metadata(&path).is_ok() {
        return None;
    }
    let mut file = OpenOptions::new().write(true).create_new(true).attributes(if t.hidden { FILE_ATTRIBUTE_HIDDEN } else { 0 }).open(&path).ok()?;
    if file.write_all(&b.bytes).is_err() {
        drop(file);
        let _ = fs::remove_file(&path);
        return None;
    }
    let Some((id, _)) = win::file_info(file.as_raw_handle()) else {
        drop(file);
        let _ = fs::remove_file(&path);
        return None;
    };
    drop(file);
    if let Some(sid) = sid {
        win::set_owner(&path, sid);
    }
    let text = path.display().to_string();
    Some(Decoy { drive: drive_of(&text), path: text, id, sha256: bait::sha256_hex(&b.bytes), kind: b.kind, slot, planted: now_ms(), test: t.test })
}

/// Deletes a bait file, found by its file ID. Unless it was attacked, only while it is
/// exactly as BTA made it: changed bait may hold someone's edits.
fn remove_file(d: &Decoy, attacked: bool) {
    let Some(h) = win::open_by_id(d.drive, d.id, GENERIC_READ) else { return };
    let Some(path) = win::final_path(h.0) else { return };
    let mut file = h.into_file();
    let mut bytes = Vec::new();
    if !attacked && (Read::by_ref(&mut file).take(bait::MAX_SIZE + 1).read_to_end(&mut bytes).is_err() || bait::sha256_hex(&bytes) != d.sha256) {
        return;
    }
    drop(file);
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let Ok(target) = OpenOptions::new().access_mode(DELETE | FILE_READ_ATTRIBUTES).share_mode(share).open(&path) else { return };
    if win::file_info(target.as_raw_handle()).is_some_and(|(id, _)| id == d.id) {
        win::delete_open(target.as_raw_handle());
    }
}

/// Reads a bait file as it is now, by file ID, so a rename doesn't hide it.
pub fn look(d: &Decoy) -> Look {
    let Some(h) = win::open_by_id(d.drive, d.id, GENERIC_READ) else {
        return if win::open_by_id(d.drive, d.id, FILE_READ_ATTRIBUTES).is_some() { Look::Busy } else { Look::Gone };
    };
    if win::file_info(h.0).is_some_and(|(_, attrs)| attrs & FILE_ATTRIBUTE_ENCRYPTED != 0) {
        return Look::Encrypted;
    }
    let mut bytes = Vec::new();
    match h.into_file().take(bait::MAX_SIZE + 1).read_to_end(&mut bytes) {
        Ok(_) => Look::Content(bait::judge(d.kind, &d.sha256, &bytes)),
        Err(_) => Look::Busy,
    }
}

/// Programs that have a bait file open right now.
pub fn users(d: &Decoy) -> Vec<u32> {
    win::open_by_id(d.drive, d.id, FILE_READ_ATTRIBUTES).map(|h| win::processes_using(h.0)).unwrap_or_default()
}

/// The profile folder and SID of the account whose data folder this is.
fn user_of(data: &Path) -> Option<(PathBuf, String)> {
    let profile = data.ancestors().nth(3)?.to_path_buf();
    let wanted = profile.display().to_string().to_lowercase();
    let list = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    registry::subkeys(list).into_iter().filter(|sid| sid.starts_with("S-1-5-21-")).find_map(|sid| {
        let path = registry::read_text(&format!(r"{list}\{sid}"), "ProfileImagePath")?;
        let expanded = context::expand(&path, None).to_lowercase();
        (expanded.trim_end_matches('\\') == wanted.trim_end_matches('\\')).then(|| (profile.clone(), sid))
    })
}

/// Folders cloud storage keeps in sync, lower case. Bait there would be copied to the cloud
/// and to the user's other devices.
fn sync_roots(sid: &str) -> Vec<String> {
    let accounts = format!(r"HKU\{sid}\Software\Microsoft\OneDrive\Accounts");
    registry::subkeys(&accounts)
        .into_iter()
        .filter_map(|a| registry::read_text(&format!(r"{accounts}\{a}"), "UserFolder"))
        .filter(|f| !f.trim().is_empty())
        .map(|f| folder_key(&f))
        .collect()
}

fn suitable(dir: &Path, key: &str, synced: &[String]) -> bool {
    const CLOUD: &[&str] = &["dropbox", "google drive", "my drive", "icloud drive", "iclouddrive", "box", "mega", "pcloud drive", "nextcloud", "owncloud"];
    let Ok(meta) = fs::symlink_metadata(dir) else { return false };
    let reparse = std::os::windows::fs::MetadataExt::file_attributes(&meta) & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    let cloud = key.split('\\').any(|part| part.starts_with("onedrive") || CLOUD.contains(&part));
    let in_synced = synced.iter().any(|root| key == root || key.starts_with(&format!("{root}\\")));
    let excluded = [r"\appdata", r"\program files", r"\windows", r"\programdata"].iter().any(|p| key.contains(p));
    meta.is_dir() && !reparse && !cloud && !in_synced && !excluded && !dir.join(".git").exists()
}

/// Empties BTA's test folder of files left from a run whose list of bait was lost.
fn clear_folder(dir: &Path) {
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            if e.file_type().is_ok_and(|t| t.is_file()) {
                let _ = fs::remove_file(e.path());
            }
        }
    }
}

/// Keeps the bait planted and the list up to date until `stop` is set.
pub fn run(shield: Arc<Shield>, feed: Feed, stop: Arc<AtomicBool>) -> JoinHandle<()> {
    thread::spawn(move || {
        win::enable_privilege("SeRestorePrivilege");
        let mut verified: Option<Instant> = None;
        while !stop.load(Ordering::Relaxed) {
            let verify = verified.is_none_or(|t| t.elapsed() >= VERIFY_EVERY);
            shield.pass(&feed, verify);
            if verify {
                verified = Some(Instant::now());
            }
            shield.sleep(&stop);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_out_of_synced_program_and_code_folders() {
        let root = std::env::temp_dir().join(format!("bta-shield-{}", std::process::id()));
        let (plain, repo) = (root.join("Documents"), root.join("Code"));
        fs::create_dir_all(&plain).unwrap();
        fs::create_dir_all(repo.join(".git")).unwrap();
        let key = |p: &Path| folder_key(&p.display().to_string());
        assert!(suitable(&plain, &key(&plain), &[]));
        assert!(!suitable(&repo, &key(&repo), &[]));
        assert!(!suitable(&plain, &key(&plain), &[key(&root)]));
        assert!(!suitable(&root.join("missing"), &key(&root.join("missing")), &[]));
        assert!(!suitable(&plain, r"c:\users\ann\onedrive - contoso\documents", &[]));
        assert!(!suitable(&plain, r"c:\users\ann\appdata\roaming\x", &[]));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn plants_valid_bait_and_removes_only_untouched_bait() {
        let dir = std::env::temp_dir().join(format!("bta-plant-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let t = Target { key: folder_key(&dir.display().to_string()), dir: dir.clone(), slots: 2, hidden: false, pictures: false, test: true };
        let a = plant_one(b"seed", &t, 0, 1, "Ann", None).expect("planted");
        let b = plant_one(b"seed", &t, 1, 2, "Ann", None).expect("planted");
        assert!(matches!(look(&a), Look::Content(Content::Same)));
        assert_eq!(by_name(&dir).len(), 2);
        fs::write(&b.path, b"changed by someone").unwrap();
        remove_file(&a, false);
        remove_file(&b, false);
        assert_eq!(by_name(&dir), vec![win::file_name(&b.path).to_owned()]);
        remove_file(&b, true);
        assert!(by_name(&dir).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    fn by_name(dir: &Path) -> Vec<String> {
        fs::read_dir(dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()
    }
}
