//! What the service knows about each program: where it runs from, who started it, with
//! which command line, as which user, and at which integrity level.

use std::collections::{HashMap, VecDeque};
use std::mem::size_of;
use std::ptr::null_mut;
use std::time::{Duration, Instant};

use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessCommandLineInformation};
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, TOKEN_ELEVATION, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER, TokenElevation,
    TokenIntegrityLevel, TokenUser,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS};
use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::Threading::{GetProcessTimes, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW};

use crate::win::{self, Handle};

/// How long an exited program stays known, so events Windows delivers late can still be
/// put down to it.
const KEEP_EXITED: Duration = Duration::from_secs(120);
const MAX_EXITED: usize = 4096;

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Integrity {
    #[default]
    Unknown,
    Untrusted,
    Low,
    Medium,
    High,
    System,
}

#[derive(Clone, Default, Debug)]
pub struct Proc {
    pub pid: u32,
    pub ppid: u32,
    /// The process that actually created this one. It differs from `ppid` when a parent was
    /// assigned at creation, as UAC elevation does and parent-PID spoofing does.
    pub creator: u32,
    pub path: String,
    pub name: String,
    pub cmd: String,
    pub sid: String,
    pub user: String,
    pub integrity: Integrity,
    pub elevated: bool,
    /// Unix milliseconds; 0 when unknown.
    pub started: u64,
    /// The parent's program path when this one started. Empty if the parent was unknown.
    pub parent: String,
}

impl Proc {
    /// The rights the program runs with, in words people know.
    pub fn rights(&self) -> &'static str {
        match self.integrity {
            Integrity::System => "System",
            Integrity::High => "Administrator",
            Integrity::Medium if self.elevated => "Administrator",
            Integrity::Medium => "Standard",
            Integrity::Low | Integrity::Untrusted => "Low",
            Integrity::Unknown => "",
        }
    }
}

/// What the event stream reported about a new program. Anything it didn't carry is empty
/// and gets read from the running process instead.
#[derive(Default, Debug)]
pub struct Birth {
    pub pid: u32,
    pub ppid: u32,
    pub creator: u32,
    pub path: String,
    pub cmd: String,
    pub sid: String,
    pub time: u64,
}

pub struct Procs {
    running: HashMap<u32, Proc>,
    exited: VecDeque<(Instant, Proc)>,
    accounts: HashMap<String, String>,
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

fn open(pid: u32) -> Option<Handle> {
    // SAFETY: plain call; a null result means the process is gone or off limits.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    (!h.is_null()).then_some(Handle(h))
}

fn image_path(h: HANDLE) -> Option<String> {
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` holds `len` UTF-16 units.
    let ok = unsafe { QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) };
    (ok != 0).then(|| String::from_utf16_lossy(&buf[..len as usize]))
}

fn command_line(h: HANDLE) -> Option<String> {
    let mut buf = vec![0u64; 128];
    for _ in 0..2 {
        let size = (buf.len() * 8) as u32;
        let mut needed = 0u32;
        // SAFETY: `buf` is `size` bytes and 8-byte aligned, enough for the UNICODE_STRING header.
        let status = unsafe { NtQueryInformationProcess(h, ProcessCommandLineInformation, buf.as_mut_ptr().cast(), size, &mut needed) };
        if status >= 0 {
            // SAFETY: on success the buffer starts with a UNICODE_STRING.
            let us = unsafe { &*(buf.as_ptr() as *const UnicodeString) };
            let start = buf.as_ptr() as usize;
            let text = us.buffer as usize;
            let bytes = us.length as usize;
            if us.buffer.is_null() || bytes == 0 {
                return Some(String::new());
            }
            if text < start + size_of::<UnicodeString>() || text + bytes > start + size as usize {
                return None;
            }
            // SAFETY: checked above that the text lies inside `buf`.
            let units = unsafe { std::slice::from_raw_parts(us.buffer, bytes / 2) };
            return Some(String::from_utf16_lossy(units));
        }
        if needed as usize <= buf.len() * 8 || needed > 1 << 20 {
            return None;
        }
        buf = vec![0u64; (needed as usize).div_ceil(8)];
    }
    None
}

struct TokenFacts {
    sid: String,
    integrity: Integrity,
    elevated: bool,
}

fn token_facts(h: HANDLE) -> Option<TokenFacts> {
    let mut token = null_mut();
    // SAFETY: `h` is a live process handle with query access.
    if unsafe { OpenProcessToken(h, TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    let token = Handle(token);
    // SAFETY: each buffer comes from token_info for the class it is read as.
    unsafe {
        let sid = win::token_info(token.0, TokenUser).map(|b| win::sid_string((*(b.as_ptr() as *const TOKEN_USER)).User.Sid)).unwrap_or_default();
        let elevated = win::token_info(token.0, TokenElevation).is_some_and(|b| (*(b.as_ptr() as *const TOKEN_ELEVATION)).TokenIsElevated != 0);
        let integrity = win::token_info(token.0, TokenIntegrityLevel).map_or(Integrity::Unknown, |b| {
            let label = (*(b.as_ptr() as *const TOKEN_MANDATORY_LABEL)).Label.Sid;
            let count = *GetSidSubAuthorityCount(label);
            if count == 0 {
                return Integrity::Unknown;
            }
            match *GetSidSubAuthority(label, u32::from(count) - 1) {
                0..0x1000 => Integrity::Untrusted,
                0x1000..0x2000 => Integrity::Low,
                0x2000..0x3000 => Integrity::Medium,
                0x3000..0x4000 => Integrity::High,
                _ => Integrity::System,
            }
        });
        Some(TokenFacts { sid, integrity, elevated })
    }
}

/// When the process started, in Unix milliseconds.
fn start_time(h: HANDLE) -> Option<u64> {
    let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    // SAFETY: all four out-pointers are valid FILETIMEs.
    if unsafe { GetProcessTimes(h, &mut created, &mut exited, &mut kernel, &mut user) } == 0 {
        return None;
    }
    let ticks = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
    (ticks / 10_000).checked_sub(11_644_473_600_000)
}

fn fill(p: &mut Proc, b: Birth, user: String) {
    if p.path.is_empty() && !b.path.is_empty() {
        p.name = win::file_name(&b.path).to_owned();
        p.path = b.path;
    }
    if p.cmd.is_empty() {
        p.cmd = b.cmd;
    }
    if p.sid.is_empty() && !b.sid.is_empty() {
        p.sid = b.sid;
        p.user = user;
    }
    if p.ppid == 0 {
        p.ppid = b.ppid;
    }
    if p.creator == 0 {
        p.creator = b.creator;
    }
    if p.started == 0 {
        p.started = b.time;
    }
}

impl Procs {
    pub fn new() -> Self {
        Self { running: HashMap::new(), exited: VecDeque::new(), accounts: HashMap::new() }
    }

    /// Records the programs that were already running when the service started.
    pub fn seed(&mut self) {
        // SAFETY: the snapshot handle is closed by `Handle`; the entry is sized as required.
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE {
                return;
            }
            let snap = Handle(snap);
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
            let mut more = Process32FirstW(snap.0, &mut entry) != 0;
            let mut found = Vec::new();
            while more {
                found.push((entry.th32ProcessID, entry.th32ParentProcessID, win::from_buf(&entry.szExeFile)));
                more = Process32NextW(snap.0, &mut entry) != 0;
            }
            for (pid, ppid, exe) in found {
                let p = self.born(Birth { pid, ppid, ..Default::default() });
                if p.path.is_empty() {
                    p.name = exe;
                }
            }
        }
    }

    fn account(&mut self, sid: &str) -> String {
        if sid.is_empty() {
            return String::new();
        }
        if let Some(name) = self.accounts.get(sid) {
            return name.clone();
        }
        let name = win::account_name(sid).unwrap_or_else(|| sid.to_owned());
        self.accounts.insert(sid.to_owned(), name.clone());
        name
    }

    /// Adds a new program, filling in what the event lacked from the live process while
    /// it still runs.
    pub fn born(&mut self, b: Birth) -> &mut Proc {
        let live = open(b.pid);
        let path = if b.path.is_empty() { live.as_ref().and_then(|h| image_path(h.0)).unwrap_or_default() } else { b.path };
        let cmd = if b.cmd.is_empty() { live.as_ref().and_then(|h| command_line(h.0)).unwrap_or_default() } else { b.cmd };
        let token = live.as_ref().and_then(|h| token_facts(h.0));
        let sid = if b.sid.is_empty() { token.as_ref().map(|t| t.sid.clone()).unwrap_or_default() } else { b.sid };
        let user = self.account(&sid);
        let parent = self.get(b.ppid).filter(|p| b.time == 0 || p.started <= b.time).map(|p| p.path.clone()).unwrap_or_default();
        let proc = Proc {
            pid: b.pid,
            ppid: b.ppid,
            creator: b.creator,
            name: win::file_name(&path).to_owned(),
            path,
            cmd,
            sid,
            user,
            integrity: token.as_ref().map_or(Integrity::Unknown, |t| t.integrity),
            elevated: token.is_some_and(|t| t.elevated),
            started: if b.time == 0 { live.as_ref().and_then(|h| start_time(h.0)).unwrap_or(0) } else { b.time },
            parent,
        };
        if let Some(old) = self.running.remove(&b.pid) {
            self.keep_exited(old);
        }
        self.running.entry(b.pid).or_insert(proc)
    }

    /// Adds a program, or fills in what an earlier event about the same program lacked.
    /// True when the program is new.
    /// Adds a program, or fills in what an earlier event about the same program lacked. That
    /// includes programs that already exited: the kernel's details about a short-lived
    /// program often arrive after it is gone. True when the program is new.
    pub fn merge(&mut self, b: Birth) -> bool {
        let user = if b.sid.is_empty() { String::new() } else { self.account(&b.sid) };
        let (ppid, time) = (b.ppid, b.time);
        let same = |p: &Proc| (ppid == 0 || p.ppid == 0 || p.ppid == ppid) && (time == 0 || p.started == 0 || p.started.abs_diff(time) < 2_000);
        if let Some(p) = self.running.get_mut(&b.pid).filter(|p| same(p)) {
            fill(p, b, user);
            return false;
        }
        let recent = self.exited.iter_mut().rev().find(|(t, p)| p.pid == b.pid && t.elapsed() < Duration::from_secs(30));
        if let Some((_, p)) = recent.filter(|(_, p)| same(p)) {
            fill(p, b, user);
            return false;
        }
        self.born(b);
        true
    }

    pub fn exited(&mut self, pid: u32) -> Option<Proc> {
        let p = self.running.remove(&pid)?;
        self.keep_exited(p.clone());
        Some(p)
    }

    fn keep_exited(&mut self, p: Proc) {
        self.exited.push_back((Instant::now(), p));
        while self.exited.len() > MAX_EXITED || self.exited.front().is_some_and(|(t, _)| t.elapsed() > KEEP_EXITED) {
            self.exited.pop_front();
        }
    }

    /// The running program with this PID, or the most recent one that exited.
    pub fn get(&self, pid: u32) -> Option<&Proc> {
        self.running.get(&pid).or_else(|| self.exited.iter().rev().find(|(_, p)| p.pid == pid).map(|(_, p)| p))
    }

    /// Every running program this one started, directly or through others.
    pub fn descendants(&self, pid: u32) -> Vec<u32> {
        let mut found = Vec::new();
        let mut queue = vec![pid];
        while let Some(parent) = queue.pop() {
            let Some(started) = self.running.get(&parent).map(|p| p.started) else { continue };
            for child in self.running.values().filter(|c| c.ppid == parent && c.pid != pid && (started == 0 || c.started >= started)) {
                if !found.contains(&child.pid) && found.len() < 256 {
                    found.push(child.pid);
                    queue.push(child.pid);
                }
            }
        }
        found
    }

    #[cfg(test)]
    pub fn running(&self) -> usize {
        self.running.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_its_own_process() {
        let mut procs = Procs::new();
        procs.seed();
        let me = procs.get(std::process::id()).expect("own process is listed");
        assert!(me.path.to_lowercase().ends_with(".exe"), "{me:?}");
        assert!(!me.cmd.is_empty() && !me.user.is_empty() && me.integrity >= Integrity::Medium, "{me:?}");
        assert!(procs.running() > 10);
    }

    #[test]
    fn late_details_complete_an_exited_program_instead_of_adding_a_ghost() {
        let mut procs = Procs::new();
        assert!(procs.merge(Birth { pid: 999_999_992, ppid: 7, path: r"C:\Tools\mv.exe".into(), time: 5_000, ..Default::default() }));
        procs.exited(999_999_992);
        assert!(!procs.merge(Birth { pid: 999_999_992, ppid: 7, cmd: "mv a b".into(), ..Default::default() }));
        assert_eq!(procs.running(), 0);
        let p = procs.get(999_999_992).expect("still known");
        assert_eq!((p.name.as_str(), p.cmd.as_str()), ("mv.exe", "mv a b"));
    }

    #[test]
    fn keeps_exited_programs_for_late_events() {
        let mut procs = Procs::new();
        procs.born(Birth { pid: 999_999_996, ppid: 4, path: r"C:\Tools\a.exe".into(), cmd: "a.exe /x".into(), time: 1, ..Default::default() });
        assert!(procs.exited(999_999_996).is_some());
        assert_eq!(procs.get(999_999_996).map(|p| p.cmd.as_str()), Some("a.exe /x"));
        assert_eq!(procs.running(), 0);
    }
}
