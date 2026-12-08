//! What a program says about itself in its version resource.

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;

use windows_sys::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};

fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn from_buf(buf: &[u16]) -> String {
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..n])
}

#[derive(Default, Clone)]
pub struct VersionInfo {
    pub desc: String,
    pub company: String,
    pub version: String,
    /// The name the file was built with, which stays the same when a copy is renamed.
    pub original: String,
}

pub fn version_info(path: &str) -> VersionInfo {
    if path.is_empty() {
        return VersionInfo::default();
    }
    let wpath = wide(path);
    let mut ignored = 0;
    let size = unsafe { GetFileVersionInfoSizeW(wpath.as_ptr(), &mut ignored) };
    if size == 0 {
        return VersionInfo::default();
    }
    let mut data = vec![0u64; (size as usize).div_ceil(8)];
    if unsafe { GetFileVersionInfoW(wpath.as_ptr(), 0, size, data.as_mut_ptr() as *mut c_void) } == 0 {
        return VersionInfo::default();
    }
    let query = |sub: &str| -> Option<(*mut c_void, u32)> {
        let w = wide(sub);
        let mut p = null_mut();
        let mut len = 0u32;
        let ok = unsafe { VerQueryValueW(data.as_ptr() as *const c_void, w.as_ptr(), &mut p, &mut len) };
        (ok != 0 && !p.is_null() && len > 0).then_some((p, len))
    };
    let mut langs = Vec::new();
    if let Some((p, len)) = query("\\VarFileInfo\\Translation") {
        let pairs = unsafe { std::slice::from_raw_parts(p as *const u16, (len / 2) as usize) };
        langs.extend(pairs.chunks_exact(2).map(|c| format!("{:04x}{:04x}", c[0], c[1])));
    }
    langs.extend(["040904b0", "040904e4", "000004b0"].map(String::from));
    let text = |key: &str| {
        langs
            .iter()
            .filter_map(|l| query(&format!("\\StringFileInfo\\{l}\\{key}")))
            .map(|(p, len)| from_buf(unsafe { std::slice::from_raw_parts(p as *const u16, len as usize) }).trim().to_owned())
            .find(|s| !s.is_empty())
            .unwrap_or_default()
    };
    let version = text("FileVersion");
    VersionInfo {
        desc: text("FileDescription"),
        company: text("CompanyName"),
        version: if version.is_empty() { text("ProductVersion") } else { version },
        original: text("OriginalFilename"),
    }
}
