use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    GetTokenInformation, LookupAccountNameW, PSID, TOKEN_ELEVATION, TOKEN_INFORMATION_CLASS, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// # Safety
/// `p` must be null or point to a NUL-terminated UTF-16 string.
pub unsafe fn from_wide(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) })
}

pub fn from_buf(buf: &[u16]) -> String {
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..n])
}

pub struct Handle(pub HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// # Safety
/// `sid` must point to a valid SID.
pub unsafe fn sid_string(sid: PSID) -> String {
    let mut out: *mut u16 = null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut out) } == 0 {
        return String::new();
    }
    let s = unsafe { from_wide(out) };
    unsafe { LocalFree(out as *mut c_void) };
    s
}

pub fn account_sid(name: &str) -> String {
    let wname = wide(name);
    let mut sid = vec![0u64; 32];
    let mut sid_len = (sid.len() * 8) as u32;
    let mut domain = vec![0u16; 256];
    let mut domain_len = domain.len() as u32;
    let mut kind = 0;
    let ok = unsafe {
        LookupAccountNameW(null(), wname.as_ptr(), sid.as_mut_ptr() as PSID, &mut sid_len, domain.as_mut_ptr(), &mut domain_len, &mut kind)
    };
    if ok == 0 { String::new() } else { unsafe { sid_string(sid.as_mut_ptr() as PSID) } }
}

/// Reads a token information class into an 8-byte aligned buffer.
///
/// # Safety
/// `token` must be a token handle opened with TOKEN_QUERY.
pub unsafe fn token_info(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Option<Vec<u64>> {
    let mut len = 0;
    unsafe { GetTokenInformation(token, class, null_mut(), 0, &mut len) };
    if len == 0 {
        return None;
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    let ok = unsafe { GetTokenInformation(token, class, buf.as_mut_ptr() as *mut c_void, len, &mut len) };
    (ok != 0).then_some(buf)
}

/// # Safety
/// `token` must be a token handle opened with TOKEN_QUERY.
pub unsafe fn token_elevated(token: HANDLE) -> Option<bool> {
    let buf = unsafe { token_info(token, TokenElevation)? };
    Some(unsafe { (*(buf.as_ptr() as *const TOKEN_ELEVATION)).TokenIsElevated } != 0)
}

pub fn is_elevated() -> bool {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    let token = Handle(token);
    unsafe { token_elevated(token.0) }.unwrap_or(false)
}

pub use bta_engine::fileinfo::{VersionInfo, version_info};

pub fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["KB", "MB", "GB", "TB", "PB"];
    if bytes < 1024 {
        return format!("{bytes} bytes");
    }
    let mut v = bytes as f64 / 1024.0;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 || v >= 100.0 { format!("{v:.0} {}", UNITS[u]) } else { format!("{v:.1} {}", UNITS[u]) }
}

pub fn system_root() -> String {
    std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into())
}

fn strip_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    s.get(..prefix.len()).filter(|head| head.eq_ignore_ascii_case(prefix)).map(|_| &s[prefix.len()..])
}

/// Turns a driver ImagePath from the registry (NT-style or relative) into a normal path.
pub fn driver_path(image: &str, service: &str) -> String {
    let root = system_root();
    let p = image.trim().trim_matches('"');
    if p.is_empty() {
        return format!("{root}\\System32\\drivers\\{service}.sys");
    }
    if let Some(rest) = strip_ci(p, "\\SystemRoot\\") {
        return format!("{root}\\{rest}");
    }
    if let Some(rest) = strip_ci(p, "\\??\\") {
        return rest.to_owned();
    }
    if let Some(rest) = strip_ci(p, "System32\\") {
        return format!("{root}\\System32\\{rest}");
    }
    if strip_ci(p, "\\Windows\\").is_some() {
        return format!("{}{p}", &root[..2]);
    }
    p.to_owned()
}
