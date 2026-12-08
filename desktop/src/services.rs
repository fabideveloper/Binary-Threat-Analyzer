use std::ptr::{null, null_mut};

use serde::Serialize;
use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, GetLastError};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW,
    QueryServiceConfigW, SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE,
    SERVICE_DRIVER, SERVICE_FILE_SYSTEM_DRIVER, SERVICE_QUERY_CONFIG, SERVICE_STATE_ALL, SERVICE_WIN32,
};

use crate::util::{driver_path, from_wide, human, version_info, wide};

struct Sc(SC_HANDLE);

impl Drop for Sc {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseServiceHandle(self.0) };
        }
    }
}

struct Entry {
    name: String,
    display: String,
    kind: u32,
    state: u32,
    pid: u32,
    start: u32,
    account: String,
    bin: String,
}

fn enumerate(kind: u32, state: u32) -> Vec<Entry> {
    let scm = Sc(unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE) });
    if scm.0.is_null() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut buf = vec![0u64; 16 * 1024];
    let mut resume = 0u32;
    loop {
        let (mut needed, mut count) = (0u32, 0u32);
        let ok = unsafe {
            EnumServicesStatusExW(
                scm.0,
                SC_ENUM_PROCESS_INFO,
                kind,
                state,
                buf.as_mut_ptr() as *mut u8,
                (buf.len() * 8) as u32,
                &mut needed,
                &mut count,
                &mut resume,
                null(),
            )
        };
        let more = ok == 0 && unsafe { GetLastError() } == ERROR_MORE_DATA;
        if ok == 0 && !more {
            break;
        }
        let items = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW, count as usize) };
        for it in items {
            let s = &it.ServiceStatusProcess;
            out.push(Entry {
                name: unsafe { from_wide(it.lpServiceName) },
                display: unsafe { from_wide(it.lpDisplayName) },
                kind: s.dwServiceType,
                state: s.dwCurrentState,
                pid: s.dwProcessId,
                start: 0,
                account: String::new(),
                bin: String::new(),
            });
        }
        if !more {
            break;
        }
        if count == 0 {
            buf.resize((needed as usize).div_ceil(8) + 1024, 0);
        }
    }
    for e in &mut out {
        let svc = Sc(unsafe { OpenServiceW(scm.0, wide(&e.name).as_ptr(), SERVICE_QUERY_CONFIG) });
        if svc.0.is_null() {
            continue;
        }
        let mut needed = 0u32;
        unsafe { QueryServiceConfigW(svc.0, null_mut(), 0, &mut needed) };
        let mut cfg = vec![0u64; (needed as usize).div_ceil(8).max(8)];
        if unsafe { QueryServiceConfigW(svc.0, cfg.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW, (cfg.len() * 8) as u32, &mut needed) } == 0 {
            continue;
        }
        let c = unsafe { &*(cfg.as_ptr() as *const QUERY_SERVICE_CONFIGW) };
        e.start = c.dwStartType;
        e.account = unsafe { from_wide(c.lpServiceStartName) };
        e.bin = unsafe { from_wide(c.lpBinaryPathName) };
    }
    out
}

fn start_name(start: u32, driver: bool) -> &'static str {
    match (start, driver) {
        (0, _) => "Boot",
        (1, _) => "System",
        (2, true) => "Auto",
        (2, false) => "Automatic",
        (3, _) => "Manual",
        (4, _) => "Disabled",
        _ => "Unknown",
    }
}

fn status_name(state: u32) -> &'static str {
    match state {
        1 => "Stopped",
        2 => "Starting",
        3 => "Stopping",
        4 => "Running",
        5 => "Resuming",
        6 => "Pausing",
        7 => "Paused",
        _ => "Unknown",
    }
}

fn account_name(raw: &str) -> String {
    match raw.to_ascii_lowercase().as_str() {
        "localsystem" => "SYSTEM".into(),
        "nt authority\\localservice" | "nt authority\\local service" => "LOCAL SERVICE".into(),
        "nt authority\\networkservice" | "nt authority\\network service" => "NETWORK SERVICE".into(),
        _ => raw.strip_prefix(".\\").unwrap_or(raw).to_owned(),
    }
}

#[derive(Serialize)]
pub struct Service {
    name: String,
    display: String,
    account: String,
    start: &'static str,
    status: &'static str,
    pid: Option<u32>,
    bin: String,
    /// The program `bin` runs, without its arguments.
    path: String,
}

#[derive(Serialize)]
pub struct Driver {
    name: String,
    service: String,
    display: String,
    path: String,
    desc: String,
    company: String,
    version: String,
    kind: &'static str,
    start: &'static str,
    size: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    bytes: Option<u64>,
}

#[tauri::command]
pub async fn list_services() -> Vec<Service> {
    enumerate(SERVICE_WIN32, SERVICE_STATE_ALL)
        .into_iter()
        .map(|e| Service {
            account: account_name(&e.account),
            start: start_name(e.start, false),
            status: status_name(e.state),
            pid: (e.state == 4 && e.pid != 0).then_some(e.pid),
            path: crate::scan::exe_of(&e.bin).map(|p| p.display().to_string()).unwrap_or_default(),
            name: e.name,
            display: e.display,
            bin: e.bin,
        })
        .collect()
}

/// Driver services Windows reports as running, i.e. the drivers loaded right now.
#[tauri::command]
pub async fn list_drivers() -> Vec<Driver> {
    let mut seen = std::collections::HashSet::new();
    enumerate(SERVICE_DRIVER, SERVICE_ACTIVE)
        .into_iter()
        .filter_map(|e| {
            let path = driver_path(&e.bin, &e.name);
            let file = path.rsplit('\\').next().unwrap_or(&e.name).to_owned();
            let name = if seen.insert(file.to_lowercase()) { file } else { format!("{} ({})", file, e.name) };
            let info = version_info(&path);
            let bytes = std::fs::metadata(&path).ok().map(|m| m.len());
            Some(Driver {
                size: bytes.map(human).unwrap_or_default(),
                bytes,
                kind: if e.kind & SERVICE_FILE_SYSTEM_DRIVER != 0 { "File system driver" } else { "Kernel driver" },
                start: start_name(e.start, true),
                desc: info.desc,
                company: info.company,
                version: info.version,
                service: e.name,
                display: e.display,
                path,
                name,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn services_and_drivers_name_their_files() {
        let services = tauri::async_runtime::block_on(super::list_services());
        let found = services.iter().filter(|s| std::path::Path::new(&s.path).is_file()).count();
        println!("{found} of {} services name an existing program", services.len());
        assert!(services.iter().any(|s| s.path.to_lowercase().ends_with(r"\system32\svchost.exe")));
        assert!(found * 10 >= services.len() * 9);
        let drivers = tauri::async_runtime::block_on(super::list_drivers());
        assert!(drivers.iter().all(|d| d.bytes.map_or(d.size.is_empty(), |b| d.size == crate::util::human(b))));
        println!("{} of {} drivers have a size", drivers.iter().filter(|d| d.bytes.is_some()).count(), drivers.len());
        assert!(drivers.iter().filter(|d| d.bytes.is_some()).count() * 10 >= drivers.len() * 9);
    }
}
