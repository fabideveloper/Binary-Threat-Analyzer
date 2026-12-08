use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::sync::Mutex;

use serde::Serialize;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, Uid, UpdateKind, Users};
use windows_sys::Win32::Foundation::{HWND, LPARAM, TRUE};
use windows_sys::Win32::Graphics::Dwm::{DWMWA_CLOAKED, DwmGetWindowAttribute};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GW_OWNER, GetWindow, GetWindowTextLengthW, GetWindowThreadProcessId, IsWindowVisible,
};
use windows_sys::core::BOOL;

use crate::util::{VersionInfo, version_info};

const KERNEL: [(&str, &str); 5] = [
    ("System Idle Process", "Idle time on each processor"),
    ("System", "The Windows kernel and its threads"),
    ("Registry", "Registry data kept in memory"),
    ("Secure System", "Isolated kernel for virtualization-based security"),
    ("Memory Compression", "Compressed memory pages"),
];

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Process {
    pid: u32,
    ppid: u32,
    name: String,
    path: String,
    cmd: String,
    desc: String,
    company: String,
    version: String,
    category: &'static str,
    trust: &'static str,
    cpu: f32,
    mem: u64,
    user: String,
    you: bool,
    started_at: u64,
}

pub struct Monitor {
    pub(crate) sys: Mutex<Option<System>>,
    users: Mutex<Option<Users>>,
    versions: Mutex<HashMap<String, VersionInfo>>,
}

impl Monitor {
    pub fn new() -> Self {
        let mut sys = System::new().ok();
        if let Some(sys) = sys.as_mut() {
            refresh(sys);
        }
        Self { sys: Mutex::new(sys), users: Mutex::new(Users::new_with_refreshed_list().ok()), versions: Mutex::new(HashMap::new()) }
    }
}

#[tauri::command]
pub async fn list_processes(monitor: tauri::State<'_, Monitor>) -> Result<Vec<Process>, String> {
    let mut sys = monitor.sys.lock().unwrap_or_else(|e| e.into_inner());
    let sys = sys.as_mut().ok_or("Windows didn't let BTA read the process list.")?;
    refresh(sys);
    let users = monitor.users.lock().unwrap_or_else(|e| e.into_inner());
    let mut versions = monitor.versions.lock().unwrap_or_else(|e| e.into_inner());
    Ok(snapshot(sys, users.as_ref(), &mut versions))
}

fn refresh(sys: &mut System) {
    let kind = ProcessRefreshKind::nothing()
        .with_cpu()
        .with_memory()
        .with_exe(UpdateKind::OnlyIfNotSet)
        .with_cmd(UpdateKind::OnlyIfNotSet)
        .with_user(UpdateKind::OnlyIfNotSet);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
}

fn snapshot(sys: &System, users: Option<&Users>, versions: &mut HashMap<String, VersionInfo>) -> Vec<Process> {
    let procs = sys.processes();
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get()) as f32;
    let me = std::process::id();
    let my_user = procs.get(&Pid::from_u32(me)).and_then(|p| p.user_id()).cloned();
    let windir = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into()).to_lowercase() + "\\";
    let windowed = window_owners();
    let names: HashMap<Pid, String> = procs.iter().map(|(pid, p)| (*pid, p.name().to_string_lossy().into_owned())).collect();

    // Child processes of a windowed app (browser tabs, renderers) share its exe name.
    let has_window = |pid: Pid| {
        let mut cur = pid;
        for _ in 0..64 {
            if windowed.contains(&cur.as_u32()) {
                return true;
            }
            match procs.get(&cur).and_then(|p| p.parent()) {
                Some(up) if up != cur && names.get(&up) == names.get(&pid) => cur = up,
                _ => return false,
            }
        }
        false
    };

    procs
        .iter()
        .map(|(pid, p)| {
            let pid_n = pid.as_u32();
            let ppid = p.parent().map_or(0, |x| x.as_u32());
            let name = if pid_n == 0 { "System Idle Process".to_owned() } else { names[pid].clone() };
            let path = p.exe().map(|e| e.to_string_lossy().into_owned()).unwrap_or_default();
            let in_windows = path.to_lowercase().starts_with(&windir);
            let kernel_desc = KERNEL.iter().find(|(n, _)| *n == name).map(|(_, d)| *d);
            let kernel = pid_n == 0 || pid_n == 4 || (ppid == 4 && path.is_empty() && kernel_desc.is_some());
            let parent_is_services = p.parent().and_then(|x| names.get(&x)).is_some_and(|n| n.eq_ignore_ascii_case("services.exe"));
            let you = my_user.is_some() && p.user_id() == my_user.as_ref();
            let category = if kernel {
                "kernel"
            } else if parent_is_services {
                "services"
            } else if has_window(*pid) {
                "apps"
            } else if in_windows || (path.is_empty() && !you) {
                "windows"
            } else {
                "background"
            };
            let trust = if pid_n == me {
                "self"
            } else if kernel || in_windows {
                "system"
            } else {
                "unchecked"
            };
            let info = versions.entry(path.clone()).or_insert_with(|| version_info(&path)).clone();
            Process {
                pid: pid_n,
                ppid,
                path,
                cmd: p.cmd().iter().map(|a| a.to_string_lossy()).collect::<Vec<_>>().join(" "),
                desc: kernel_desc.filter(|_| kernel).map_or(info.desc, str::to_owned),
                company: if kernel { "Microsoft Corporation".to_owned() } else { info.company },
                version: info.version,
                category,
                trust,
                cpu: p.cpu_usage() / cores,
                mem: p.memory(),
                user: p.user_id().map(|uid| account_name(uid, users)).unwrap_or_else(|| if kernel { "SYSTEM".to_owned() } else { String::new() }),
                you,
                started_at: p.start_time(),
                name,
            }
        })
        .collect()
}

pub(crate) fn account_name(uid: &Uid, users: Option<&Users>) -> String {
    if let Some(user) = users.and_then(|u| u.get_user_by_id(uid)) {
        return user.name().to_owned();
    }
    let sid = uid.to_string();
    match sid.as_str() {
        "S-1-5-18" => "SYSTEM".to_owned(),
        "S-1-5-19" => "LOCAL SERVICE".to_owned(),
        "S-1-5-20" => "NETWORK SERVICE".to_owned(),
        _ => sid,
    }
}

fn window_owners() -> HashSet<u32> {
    unsafe extern "system" fn visit(hwnd: HWND, lparam: LPARAM) -> BOOL {
        // SAFETY: lparam is the &mut HashSet passed to EnumWindows below, alive for the whole call.
        let owners = unsafe { &mut *(lparam as *mut HashSet<u32>) };
        unsafe {
            if IsWindowVisible(hwnd) != 0 && GetWindow(hwnd, GW_OWNER).is_null() && GetWindowTextLengthW(hwnd) > 0 {
                let mut cloaked = 0u32;
                DwmGetWindowAttribute(hwnd, DWMWA_CLOAKED as u32, &mut cloaked as *mut u32 as *mut c_void, 4);
                if cloaked == 0 {
                    let mut pid = 0u32;
                    GetWindowThreadProcessId(hwnd, &mut pid);
                    owners.insert(pid);
                }
            }
        }
        TRUE
    }
    let mut owners = HashSet::new();
    unsafe { EnumWindows(Some(visit), &mut owners as *mut HashSet<u32> as LPARAM) };
    owners
}

#[cfg(test)]
mod tests {
    #[test]
    fn lists_kernel_and_own_process() {
        let mut sys = sysinfo::System::new().unwrap();
        super::refresh(&mut sys);
        let users = sysinfo::Users::new_with_refreshed_list().ok();
        let list = super::snapshot(&sys, users.as_ref(), &mut Default::default());
        assert!(list.iter().any(|p| p.pid == 4 && p.category == "kernel" && p.name == "System"));
        assert!(list.iter().any(|p| p.pid == std::process::id() && p.trust == "self" && p.you));
    }
}
