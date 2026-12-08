use std::ffi::c_void;
use std::ptr::{null, null_mut};

use serde::Serialize;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, UpdateKind};
use windows_sys::Win32::Foundation::{HMODULE, INVALID_HANDLE_VALUE, LUID};
use windows_sys::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, LookupPrivilegeDisplayNameW, LookupPrivilegeNameW, SE_PRIVILEGE_ENABLED,
    SE_PRIVILEGE_ENABLED_BY_DEFAULT, TOKEN_MANDATORY_LABEL, TOKEN_PRIVILEGES, TOKEN_QUERY, TokenIntegrityLevel, TokenPrivileges,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS};
use windows_sys::Win32::System::ProcessStatus::{EnumProcessModulesEx, GetModuleFileNameExW, GetModuleInformation, LIST_MODULES_ALL, MODULEINFO};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Threading::{
    GetProcessHandleCount, IsWow64Process2, OpenProcess, OpenProcessToken, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_VM_READ,
};

use crate::processes::Monitor;
use crate::util::{Handle, from_buf, human, token_elevated, token_info};

#[derive(Serialize)]
pub struct Module {
    name: String,
    base: String,
    size: String,
    path: String,
}

#[derive(Serialize)]
pub struct Privilege {
    name: String,
    desc: String,
    state: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Detail {
    opened: bool,
    cwd: String,
    integrity: String,
    elevated: Option<bool>,
    session: Option<u32>,
    arch: String,
    threads: Option<u32>,
    handles: Option<u32>,
    modules: Option<Vec<Module>>,
    privileges: Option<Vec<Privilege>>,
}

fn threads(pid: u32) -> Option<u32> {
    let snap = Handle(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) });
    if snap.0 == INVALID_HANDLE_VALUE {
        std::mem::forget(snap);
        return None;
    }
    let mut e: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
    let mut ok = unsafe { Process32FirstW(snap.0, &mut e) };
    while ok != 0 {
        if e.th32ProcessID == pid {
            return Some(e.cntThreads);
        }
        ok = unsafe { Process32NextW(snap.0, &mut e) };
    }
    None
}

fn integrity_name(rid: u32) -> &'static str {
    match rid {
        0..0x1000 => "Untrusted",
        0x1000..0x2000 => "Low",
        0x2000..0x2100 => "Medium",
        0x2100..0x3000 => "Medium Plus",
        0x3000..0x4000 => "High",
        0x4000..0x5000 => "System",
        _ => "Protected",
    }
}

unsafe fn privilege_list(token: *mut c_void) -> Option<Vec<Privilege>> {
    let buf = unsafe { token_info(token, TokenPrivileges)? };
    let tp = buf.as_ptr() as *const TOKEN_PRIVILEGES;
    let items = unsafe { std::slice::from_raw_parts((*tp).Privileges.as_ptr(), (*tp).PrivilegeCount as usize) };
    Some(
        items
            .iter()
            .map(|p| {
                let luid: LUID = p.Luid;
                let mut name = [0u16; 128];
                let mut len = name.len() as u32;
                unsafe { LookupPrivilegeNameW(null(), &luid, name.as_mut_ptr(), &mut len) };
                let mut desc = [0u16; 256];
                let mut dlen = desc.len() as u32;
                let mut lang = 0u32;
                unsafe { LookupPrivilegeDisplayNameW(null(), name.as_ptr(), desc.as_mut_ptr(), &mut dlen, &mut lang) };
                let on = p.Attributes & SE_PRIVILEGE_ENABLED != 0;
                Privilege {
                    name: from_buf(&name),
                    desc: from_buf(&desc),
                    state: match (on, p.Attributes & SE_PRIVILEGE_ENABLED_BY_DEFAULT != 0) {
                        (true, true) => "default",
                        (true, false) => "on",
                        _ => "off",
                    },
                }
            })
            .collect(),
    )
}

fn modules(pid: u32) -> Option<Vec<Module>> {
    let h = Handle(unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) });
    if h.0.is_null() {
        return None;
    }
    let mut mods: Vec<HMODULE> = vec![null_mut(); 1024];
    let mut needed = 0u32;
    let ok = unsafe { EnumProcessModulesEx(h.0, mods.as_mut_ptr(), (mods.len() * size_of::<HMODULE>()) as u32, &mut needed, LIST_MODULES_ALL) };
    if ok == 0 {
        return None;
    }
    mods.truncate((needed as usize / size_of::<HMODULE>()).min(mods.len()));
    Some(
        mods.iter()
            .map(|&m| {
                let mut path = [0u16; 1024];
                let n = unsafe { GetModuleFileNameExW(h.0, m, path.as_mut_ptr(), path.len() as u32) } as usize;
                let path = String::from_utf16_lossy(&path[..n]);
                let mut info: MODULEINFO = unsafe { std::mem::zeroed() };
                unsafe { GetModuleInformation(h.0, m, &mut info, size_of::<MODULEINFO>() as u32) };
                Module {
                    name: path.rsplit('\\').next().unwrap_or(&path).to_owned(),
                    base: format!("0x{:X}", info.lpBaseOfDll as usize),
                    size: human(info.SizeOfImage as u64),
                    path,
                }
            })
            .collect(),
    )
}

fn read(pid: u32, cwd: String) -> Detail {
    let mut session = 0u32;
    let mut d = Detail {
        opened: false,
        cwd,
        integrity: String::new(),
        elevated: None,
        session: (unsafe { ProcessIdToSessionId(pid, &mut session) } != 0).then_some(session),
        arch: String::new(),
        threads: threads(pid),
        handles: None,
        modules: modules(pid),
        privileges: None,
    };
    let h = Handle(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) });
    if h.0.is_null() {
        return d;
    }
    d.opened = true;
    let mut count = 0u32;
    if unsafe { GetProcessHandleCount(h.0, &mut count) } != 0 {
        d.handles = Some(count);
    }
    let (mut process_machine, mut native_machine) = (0u16, 0u16);
    if unsafe { IsWow64Process2(h.0, &mut process_machine, &mut native_machine) } != 0 {
        let machine = if process_machine == 0 { native_machine } else { process_machine };
        d.arch = match machine {
            0x8664 => "x64",
            0x14c => "x86 (32-bit)",
            0xaa64 => "ARM64",
            _ => "Other",
        }
        .into();
    }
    let mut token = null_mut();
    if unsafe { OpenProcessToken(h.0, TOKEN_QUERY, &mut token) } != 0 {
        let token = Handle(token);
        d.elevated = unsafe { token_elevated(token.0) };
        d.privileges = unsafe { privilege_list(token.0) };
        if let Some(buf) = unsafe { token_info(token.0, TokenIntegrityLevel) } {
            let sid = unsafe { (*(buf.as_ptr() as *const TOKEN_MANDATORY_LABEL)).Label.Sid };
            let n = unsafe { *GetSidSubAuthorityCount(sid) };
            if n > 0 {
                d.integrity = integrity_name(unsafe { *GetSidSubAuthority(sid, n as u32 - 1) }).into();
            }
        }
    }
    d
}

#[tauri::command]
pub async fn process_detail(pid: u32, monitor: tauri::State<'_, Monitor>) -> Result<Detail, String> {
    let cwd = {
        let mut sys = monitor.sys.lock().unwrap_or_else(|e| e.into_inner());
        sys.as_mut()
            .and_then(|sys| {
                let id = Pid::from_u32(pid);
                sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[id]), false, ProcessRefreshKind::nothing().with_cwd(UpdateKind::Always));
                sys.process(id).and_then(|p| p.cwd()).map(|c| c.to_string_lossy().into_owned())
            })
            .unwrap_or_default()
    };
    Ok(read(pid, cwd))
}
