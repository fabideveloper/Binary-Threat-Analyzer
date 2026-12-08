//! The registry places that start programs or change how Windows protects itself, watched
//! directly. Windows' registry events name the program and the value but not the key, so the
//! monitor matches every change seen here with the event that says who made it.

use std::collections::{BTreeSet, HashMap};
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_NOTIFY, KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME,
    REG_QWORD, REG_SZ, RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegNotifyChangeKeyValue, RegOpenKeyExW, RegQueryInfoKeyW,
};
use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, WaitForMultipleObjects};

use crate::monitor::{Feed, Seen};
use crate::win::{self, Handle};

const DEBOUNCE: Duration = Duration::from_millis(150);
const POLL: Duration = Duration::from_secs(2);
const NEW_USERS: Duration = Duration::from_secs(30);
const MAX_KEYS_PER_SPOT: usize = 20_000;
const MAX_WAIT_HANDLES: usize = 64;

/// A key below a hive, how many levels of subkeys matter, and which values (lower case; none
/// listed means all). Busy trees aren't watched by Windows notification but re-read when the
/// monitor sees a relevant value being written.
struct Spot {
    sub: &'static str,
    depth: u8,
    values: &'static [&'static str],
    notify: bool,
}

const fn spot(sub: &'static str, depth: u8, values: &'static [&'static str]) -> Spot {
    Spot { sub, depth, values, notify: true }
}

const MACHINE: &[Spot] = &[
    spot(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", 0, &[]),
    spot(r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", 0, &[]),
    spot(r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx", 1, &[]),
    spot(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", 0, &[]),
    spot(r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", 0, &[]),
    spot(r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", 0, &[]),
    spot(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", 0, &["shell", "userinit", "taskman", "appsetup"]),
    spot(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify", 1, &[]),
    spot(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options", 1, &["debugger", "globalflag", "verifierdlls"]),
    spot(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit", 1, &["monitorprocess", "reportingmode"]),
    spot(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", 0, &["appinit_dlls", "loadappinit_dlls", "load", "run"]),
    spot(r"SYSTEM\CurrentControlSet\Control\Session Manager", 0, &["bootexecute"]),
    spot(r"SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls", 0, &[]),
    spot(r"SYSTEM\CurrentControlSet\Control\Lsa", 0, &["security packages", "authentication packages", "notification packages"]),
    spot(r"SYSTEM\CurrentControlSet\Control\Lsa\OSConfig", 0, &["security packages"]),
    spot(r"SYSTEM\CurrentControlSet\Control\NetworkProvider\Order", 0, &["providerorder"]),
    spot(r"SYSTEM\CurrentControlSet\Control\Print\Monitors", 1, &["driver"]),
    spot(r"SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal", 1, &[]),
    spot(r"SYSTEM\CurrentControlSet\Control\SafeBoot\Network", 1, &[]),
    spot(r"SOFTWARE\Microsoft\Active Setup\Installed Components", 1, &["stubpath"]),
    spot(r"SOFTWARE\Policies\Microsoft\Windows Defender", 3, &[]),
    spot(r"SOFTWARE\Microsoft\Windows Defender\Exclusions", 1, &[]),
    spot(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", 0, &["enablelua", "consentpromptbehavioradmin", "promptonsecuredesktop"]),
    spot(r"SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore", 0, &["disablesr", "disableconfig"]),
    spot(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree", 4, &["id"]),
    spot(r"SOFTWARE\Microsoft\Command Processor", 0, &["autorun"]),
    spot(r"SOFTWARE\Microsoft\NetSh", 0, &[]),
    spot(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders", 0, &["common startup"]),
    spot(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders", 0, &["common startup"]),
    Spot { sub: r"SYSTEM\CurrentControlSet\Services", depth: 2, values: &["imagepath", "servicedll", "failurecommand", "start"], notify: false },
];

const USER: &[Spot] = &[
    spot(r"Software\Microsoft\Windows\CurrentVersion\Run", 0, &[]),
    spot(r"Software\Microsoft\Windows\CurrentVersion\RunOnce", 0, &[]),
    spot(r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", 0, &[]),
    spot(r"Software\Microsoft\Windows NT\CurrentVersion\Windows", 0, &["load", "run"]),
    spot(r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", 0, &["shell"]),
    spot(r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders", 0, &["startup"]),
    spot(r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders", 0, &["startup"]),
    spot(r"Environment", 0, &["userinitmprlogonscript"]),
    spot(r"Software\Microsoft\Command Processor", 0, &["autorun"]),
];

const OFFICE_VERSIONS: &[&str] = &["16.0", "15.0", "14.0"];
const OFFICE_APPS: &[&str] = &["Word", "Excel", "PowerPoint", "Outlook", "Access", "Publisher"];
/// File types whose "open" command is hijacked to get past the UAC prompt.
const HIJACKED_TYPES: &[&str] = &["ms-settings", "mscfile", "exefile", "Folder", "lnkfile", "htmlfile", "ms-officecmd"];

type Snapshot = HashMap<(String, String), String>;

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the key came from a successful RegOpenKeyExW and is closed only here.
        unsafe { RegCloseKey(self.0) };
    }
}

fn open(root: HKEY, sub: &str, access: u32) -> Option<Key> {
    let w = win::wide(sub);
    let mut key: HKEY = null_mut();
    // SAFETY: `w` is NUL-terminated; on success `key` is closed by `Key`.
    (unsafe { RegOpenKeyExW(root, w.as_ptr(), 0, access, &mut key) } == 0).then_some(Key(key))
}

fn format_data(kind: u32, data: &[u8]) -> String {
    let utf16 = |bytes: &[u8]| bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<u16>>();
    match kind {
        REG_SZ | REG_EXPAND_SZ => win::from_buf(&utf16(data)),
        REG_MULTI_SZ => utf16(data).split(|&c| c == 0).filter(|s| !s.is_empty()).map(String::from_utf16_lossy).collect::<Vec<_>>().join("; "),
        REG_DWORD if data.len() >= 4 => u32::from_le_bytes([data[0], data[1], data[2], data[3]]).to_string(),
        REG_QWORD if data.len() >= 8 => u64::from_le_bytes(data[..8].try_into().unwrap_or([0; 8])).to_string(),
        _ => format!("({} bytes of data)", data.len()),
    }
}

fn read_into(root: HKEY, sub: &str, shown: &str, depth: u8, values: &[&str], out: &mut Snapshot, keys: &mut usize) {
    *keys += 1;
    if *keys > MAX_KEYS_PER_SPOT {
        return;
    }
    let Some(key) = open(root, sub, KEY_READ) else { return };
    let (mut subkeys, mut max_subkey, mut count, mut max_name, mut max_data) = (0u32, 0u32, 0u32, 0u32, 0u32);
    // SAFETY: every out-pointer is a valid u32; the rest are optional and passed as null.
    let ok = unsafe {
        RegQueryInfoKeyW(key.0, null_mut(), null_mut(), null(), &mut subkeys, &mut max_subkey, null_mut(), &mut count, &mut max_name, &mut max_data, null_mut(), null_mut())
    };
    if ok != 0 {
        return;
    }
    let mut name = vec![0u16; max_name as usize + 2];
    let mut data = vec![0u8; (max_data as usize).min(1 << 20) + 2];
    for i in 0..count {
        let (mut name_len, mut data_len, mut kind) = (name.len() as u32, data.len() as u32, 0u32);
        // SAFETY: both buffers are as long as the lengths passed.
        if unsafe { RegEnumValueW(key.0, i, name.as_mut_ptr(), &mut name_len, null(), &mut kind, data.as_mut_ptr(), &mut data_len) } != 0 {
            continue;
        }
        let value = String::from_utf16_lossy(&name[..name_len as usize]);
        if values.is_empty() || values.contains(&value.to_lowercase().as_str()) {
            out.insert((shown.to_owned(), value), format_data(kind, &data[..(data_len as usize).min(data.len())]));
        }
    }
    if depth == 0 {
        return;
    }
    let mut child = vec![0u16; max_subkey as usize + 2];
    for i in 0..subkeys {
        let mut len = child.len() as u32;
        // SAFETY: `child` is as long as the length passed; the class and time are not wanted.
        if unsafe { RegEnumKeyExW(key.0, i, child.as_mut_ptr(), &mut len, null(), null_mut(), null_mut(), null_mut()) } != 0 {
            continue;
        }
        let name = String::from_utf16_lossy(&child[..len as usize]);
        read_into(root, &format!(r"{sub}\{name}"), &format!(r"{shown}\{name}"), depth - 1, values, out, keys);
    }
}

struct Watch {
    root: HKEY,
    shown: String,
    sub: String,
    depth: u8,
    values: &'static [&'static str],
    notify: bool,
    key: Option<Key>,
    event: Option<Handle>,
    seen: Snapshot,
}

// SAFETY: HKEY and event handles are process-wide kernel handles that may be used from any
// thread; the watcher only ever uses them from its own thread.
unsafe impl Send for Watch {}

impl Watch {
    /// `sub` is the path below `root`; `shown` is how the key is named in events.
    fn new(root: HKEY, sub: String, shown: String, depth: u8, values: &'static [&'static str], notify: bool) -> Self {
        Self { root, shown, sub, depth, values, notify, key: None, event: None, seen: Snapshot::new() }
    }

    /// Reads the key again and asks Windows to signal the next change. Returns what changed
    /// since the last read.
    fn changes(&mut self) -> Vec<Seen> {
        let mut now = Snapshot::new();
        let mut keys = 0;
        read_into(self.root, &self.sub, &self.shown, self.depth, self.values, &mut now, &mut keys);
        let mut out = Vec::new();
        for ((key, value), data) in &now {
            if self.seen.get(&(key.clone(), value.clone())) != Some(data) {
                out.push(Seen::RegistryChange { key: key.clone(), value: value.clone(), data: data.clone(), removed: false });
            }
        }
        for ((key, value), data) in &self.seen {
            if !now.contains_key(&(key.clone(), value.clone())) {
                out.push(Seen::RegistryChange { key: key.clone(), value: value.clone(), data: data.clone(), removed: true });
            }
        }
        self.seen = now;
        if self.notify {
            self.arm();
        }
        out
    }

    /// Reads the key again; reports what changed when `report` is set.
    fn refresh(&mut self, report: bool, feed: &Feed) {
        let changes = self.changes();
        if report {
            for change in changes {
                feed.push(change);
            }
        }
    }

    fn arm(&mut self) {
        if self.key.is_none() {
            self.key = open(self.root, &self.sub, KEY_NOTIFY | KEY_READ);
        }
        let Some(key) = &self.key else { return };
        if self.event.is_none() {
            // SAFETY: an unnamed auto-reset event, closed by `Handle`.
            let e = unsafe { CreateEventW(null(), 0, 0, null()) };
            if e.is_null() {
                return;
            }
            self.event = Some(Handle(e));
        }
        let Some(event) = &self.event else { return };
        let filter = REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET;
        // SAFETY: the key and the event stay open for as long as this watch exists.
        if unsafe { RegNotifyChangeKeyValue(key.0, i32::from(self.depth > 0), filter, event.0, 1) } != 0 {
            self.key = None;
        }
    }

    fn armed(&self) -> Option<HANDLE> {
        self.key.as_ref().and(self.event.as_ref()).map(|e| e.0)
    }
}

fn user_hives() -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut name = vec![0u16; 256];
    for i in 0.. {
        let mut len = name.len() as u32;
        // SAFETY: `name` is as long as the length passed.
        if unsafe { RegEnumKeyExW(HKEY_USERS, i, name.as_mut_ptr(), &mut len, null(), null_mut(), null_mut(), null_mut()) } != 0 {
            break;
        }
        let sid = String::from_utf16_lossy(&name[..len as usize]);
        if sid.starts_with("S-1-5-21-") && !sid.ends_with("_Classes") {
            out.insert(sid);
        }
    }
    out
}

fn watches_for_user(sid: &str) -> Vec<Watch> {
    let user = |sub: &str, depth, values, notify| Watch::new(HKEY_USERS, format!(r"{sid}\{sub}"), format!(r"HKU\{sid}\{sub}"), depth, values, notify);
    let mut out: Vec<Watch> = USER.iter().map(|s| user(s.sub, s.depth, s.values, s.notify)).collect();
    for version in OFFICE_VERSIONS {
        for app in OFFICE_APPS {
            out.push(user(&format!(r"Software\Microsoft\Office\{version}\{app}\Security"), 0, &["vbawarnings", "accessvbom"], true));
        }
    }
    for kind in HIJACKED_TYPES {
        let sub = format!(r"{sid}_Classes\{kind}\shell\open\command");
        out.push(Watch::new(HKEY_USERS, sub.clone(), format!(r"HKU\{sub}"), 0, &["", "delegateexecute"], true));
    }
    out
}

/// Asks the watcher to re-read the trees it doesn't get Windows notifications for, after the
/// monitor saw a value with a telling name being written there.
#[derive(Clone)]
pub struct Nudge(Arc<Handle>);

// SAFETY: an event handle may be signalled from any thread.
unsafe impl Send for Nudge {}
// SAFETY: as above; SetEvent is thread-safe.
unsafe impl Sync for Nudge {}

impl Nudge {
    pub fn new() -> Option<Self> {
        // SAFETY: an unnamed auto-reset event, closed by `Handle`.
        let e = unsafe { CreateEventW(null(), 0, 0, null()) };
        (!e.is_null()).then(|| Self(Arc::new(Handle(e))))
    }

    fn handle(&self) -> HANDLE {
        self.0.0
    }

    pub fn poke(&self) {
        // SAFETY: the event stays open while any Nudge exists.
        unsafe { SetEvent(self.0.0) };
    }
}

/// Value names that mean a service is being set up or changed.
pub fn is_service_value(value: &str) -> bool {
    matches!(value.to_lowercase().as_str(), "imagepath" | "servicedll" | "failurecommand" | "start")
}

/// Watches until `stop` is set. The first read of every place is only remembered; changes
/// after it are reported to `feed`.
pub fn follow(feed: Feed, nudge: Nudge, stop: Arc<AtomicBool>) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut watches: Vec<Watch> = MACHINE.iter().map(|s| Watch::new(HKEY_LOCAL_MACHINE, s.sub.to_owned(), format!(r"HKLM\{}", s.sub), s.depth, s.values, s.notify)).collect();
        let mut users = user_hives();
        for sid in &users {
            watches.extend(watches_for_user(sid));
        }
        for w in &mut watches {
            w.refresh(false, &feed);
        }
        let (mut polled, mut checked_users) = (Instant::now(), Instant::now());
        while !stop.load(Ordering::Relaxed) {
            let mut handles = vec![nudge.handle()];
            let mut owners = vec![usize::MAX];
            for (i, w) in watches.iter().enumerate() {
                if let Some(h) = w.armed().filter(|_| handles.len() < MAX_WAIT_HANDLES) {
                    handles.push(h);
                    owners.push(i);
                }
            }
            // SAFETY: every handle in the list is an open event.
            let result = unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, 1000) };
            let signalled = result.wrapping_sub(WAIT_OBJECT_0) as usize;
            if signalled < handles.len() {
                thread::sleep(DEBOUNCE);
                match owners[signalled] {
                    usize::MAX => watches.iter_mut().filter(|w| !w.notify).for_each(|w| w.refresh(true, &feed)),
                    i => watches[i].refresh(true, &feed),
                }
            }
            if polled.elapsed() >= POLL {
                polled = Instant::now();
                for w in watches.iter_mut().filter(|w| w.notify && w.armed().is_none()) {
                    w.refresh(true, &feed);
                }
            }
            if checked_users.elapsed() >= NEW_USERS {
                checked_users = Instant::now();
                let now = user_hives();
                for sid in now.difference(&users) {
                    let mut added = watches_for_user(sid);
                    for w in &mut added {
                        w.refresh(false, &feed);
                    }
                    watches.extend(added);
                }
                users = now;
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_registry_data() {
        let text: Vec<u8> = "C:\\a.exe\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(format_data(REG_SZ, &text), r"C:\a.exe");
        let multi: Vec<u8> = "a\0b\0\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(format_data(REG_MULTI_SZ, &multi), "a; b");
        assert_eq!(format_data(REG_DWORD, &1u32.to_le_bytes()), "1");
        assert_eq!(format_data(3, &[1, 2, 3]), "(3 bytes of data)");
    }

    #[test]
    fn notices_values_being_set_changed_and_removed() {
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, KEY_ALL_ACCESS, REG_OPTION_VOLATILE, RegCreateKeyExW, RegDeleteKeyW, RegDeleteValueW, RegSetValueExW};
        use windows_sys::Win32::System::Threading::WaitForSingleObject;

        let sub = format!(r"Software\BTA-WatchTest-{}", std::process::id());
        let wide_sub = win::wide(&sub);
        let mut key: HKEY = null_mut();
        // SAFETY: test-only registry calls on a volatile key that is deleted at the end.
        unsafe {
            assert_eq!(RegCreateKeyExW(HKEY_CURRENT_USER, wide_sub.as_ptr(), 0, null(), REG_OPTION_VOLATILE, KEY_ALL_ACCESS, null(), &mut key, null_mut()), 0);
        }
        let key = Key(key);
        let set = |value: &str, data: &str| {
            let (name, text) = (win::wide(value), win::wide(data));
            // SAFETY: both buffers are NUL-terminated UTF-16 of the lengths passed.
            unsafe { RegSetValueExW(key.0, name.as_ptr(), 0, REG_SZ, text.as_ptr().cast(), (text.len() * 2) as u32) };
        };
        set("Updater", r"C:\a.exe");
        let mut watch = Watch::new(HKEY_CURRENT_USER, sub.clone(), format!(r"HKCU\{sub}"), 0, &[], true);
        assert!(watch.changes().is_empty() || !watch.seen.is_empty());
        let event = watch.armed().expect("notifications armed");

        set("Updater", r"C:\b.exe");
        set("Helper", r"C:\c.exe");
        // SAFETY: `event` is open for as long as `watch` lives.
        assert_eq!(unsafe { WaitForSingleObject(event, 5_000) }, WAIT_OBJECT_0);
        let mut changed: Vec<String> = watch
            .changes()
            .into_iter()
            .filter_map(|c| match c {
                Seen::RegistryChange { value, data, removed: false, .. } => Some(format!("{value}={data}")),
                _ => None,
            })
            .collect();
        changed.sort();
        assert_eq!(changed, [r"Helper=C:\c.exe", r"Updater=C:\b.exe"]);

        let helper = win::wide("Helper");
        // SAFETY: deletes the value created above.
        unsafe { RegDeleteValueW(key.0, helper.as_ptr()) };
        assert_eq!(unsafe { WaitForSingleObject(event, 5_000) }, WAIT_OBJECT_0);
        let removed: Vec<String> = watch.changes().into_iter().filter_map(|c| match c {
            Seen::RegistryChange { value, removed: true, .. } => Some(value),
            _ => None,
        }).collect();
        assert_eq!(removed, ["Helper"]);

        drop(watch);
        drop(key);
        // SAFETY: removes the test key.
        unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, wide_sub.as_ptr()) };
    }

    #[test]
    fn reads_real_keys() {
        let mut snapshot = Snapshot::new();
        let mut keys = 0;
        read_into(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion", 0, &["systemroot"], &mut snapshot, &mut keys);
        let root = snapshot.get(&(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion".to_owned(), "SystemRoot".to_owned())).expect("SystemRoot");
        assert!(root.to_lowercase().contains("windows"));
        assert!(!user_hives().is_empty());
    }
}
