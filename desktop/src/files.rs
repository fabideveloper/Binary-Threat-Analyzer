use std::borrow::Cow;
use std::ffi::c_void;
use std::ptr::{null, null_mut};

use serde::Serialize;
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, FILETIME, GetLastError, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    FIND_FIRST_EX_LARGE_FETCH, FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW, GetDiskFreeSpaceExW,
    GetDriveTypeW, GetFileAttributesExW, GetFileExInfoStandard, GetLogicalDrives, GetVolumeInformationW, WIN32_FILE_ATTRIBUTE_DATA,
    WIN32_FIND_DATAW,
};

use crate::util::{from_buf, human, wide};

const READONLY: u32 = 0x1;
const HIDDEN: u32 = 0x2;
const SYSTEM: u32 = 0x4;
const DIRECTORY: u32 = 0x10;
const REPARSE: u32 = 0x400;
const OFFLINE: u32 = 0x1000;
const RECALL_ON_OPEN: u32 = 0x4_0000;
const RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;
/// Set in the reparse tag of junctions, symbolic links and mount points. Cloud placeholders
/// (OneDrive), deduplicated and compressed system files are reparse points without it and
/// hold their own content, so they are not links.
const NAME_SURROGATE: u32 = 0x2000_0000;

#[derive(Serialize, Clone)]
pub struct Node {
    pub(crate) name: String,
    pub(crate) path: String,
    pub(crate) kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) size: Option<String>,
    pub(crate) attr: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) r#type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) bytes: Option<u64>,
    #[serde(skip_serializing_if = "is_zero")]
    pub(crate) modified: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub(crate) created: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub(crate) accessed: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) free: Option<u64>,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// What one directory listing says about an entry. Times are Unix milliseconds, 0 = unknown.
#[derive(Clone, Copy, Default, Debug)]
pub(crate) struct Meta {
    pub attrs: u32,
    pub tag: u32,
    pub bytes: u64,
    pub created: u64,
    pub accessed: u64,
    pub modified: u64,
}

/// The attribute letters of section 5 of the search spec, without allocating.
pub(crate) struct Letters {
    buf: [u8; 5],
    len: usize,
}

impl Letters {
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or_default()
    }
}

fn unix_ms(t: FILETIME) -> u64 {
    let ticks = (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime);
    ticks.saturating_sub(116_444_736_000_000_000) / 10_000
}

impl Meta {
    fn from_find(d: &WIN32_FIND_DATAW) -> Self {
        Self {
            attrs: d.dwFileAttributes,
            tag: if d.dwFileAttributes & REPARSE != 0 { d.dwReserved0 } else { 0 },
            bytes: (u64::from(d.nFileSizeHigh) << 32) | u64::from(d.nFileSizeLow),
            created: unix_ms(d.ftCreationTime),
            accessed: unix_ms(d.ftLastAccessTime),
            modified: unix_ms(d.ftLastWriteTime),
        }
    }

    pub fn is_dir(&self) -> bool {
        self.attrs & DIRECTORY != 0
    }

    pub fn is_link(&self) -> bool {
        self.attrs & REPARSE != 0 && self.tag & NAME_SURROGATE != 0
    }

    /// Kept only in the cloud: reading it, or listing it for a folder, would download it.
    pub fn is_cloud(&self) -> bool {
        self.attrs & (OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS) != 0
    }

    pub fn letters(&self) -> Letters {
        let mut out = Letters { buf: [0; 5], len: 0 };
        let flags = [
            (self.attrs & HIDDEN != 0, b'H'),
            (self.attrs & SYSTEM != 0, b'S'),
            (self.attrs & READONLY != 0, b'R'),
            (self.is_link(), b'L'),
            (self.is_cloud(), b'C'),
        ];
        for (on, letter) in flags {
            if on {
                out.buf[out.len] = letter;
                out.len += 1;
            }
        }
        out
    }

    /// The `list_dir` node for this entry. `folder_bytes` is a folder's total size when known.
    pub fn node(&self, name: String, path: String, folder_bytes: Option<u64>) -> Node {
        let dir = self.is_dir();
        let bytes = if dir { folder_bytes } else { Some(self.bytes) };
        Node {
            kind: if dir { "dir" } else { "file" },
            size: bytes.map(human),
            bytes,
            attr: self.letters().as_str().to_owned(),
            r#type: None,
            note: self.is_link().then(|| if dir { "Link to another folder" } else { "Link to another file" }.to_owned()),
            modified: self.modified,
            created: self.created,
            accessed: self.accessed,
            total: None,
            free: None,
            name,
            path,
        }
    }
}

/// Windows only accepts paths past MAX_PATH with the `\\?\` prefix.
fn long_path(path: &str) -> Cow<'_, str> {
    if path.len() < 240 || path.starts_with(r"\\?\") {
        return Cow::Borrowed(path);
    }
    match path.strip_prefix(r"\\") {
        Some(unc) => Cow::Owned(format!(r"\\?\UNC\{unc}")),
        None => Cow::Owned(format!(r"\\?\{path}")),
    }
}

struct Find(*mut c_void);

impl Drop for Find {
    fn drop(&mut self) {
        unsafe { FindClose(self.0) };
    }
}

fn name_of(d: &WIN32_FIND_DATAW, out: &mut String) {
    let n = d.cFileName.iter().position(|&c| c == 0).unwrap_or(d.cFileName.len());
    out.clear();
    out.extend(char::decode_utf16(d.cFileName[..n].iter().copied()).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)));
}

/// Lists one folder. FindFirstFileExW hands over names, sizes, times and attributes for a
/// whole batch of entries per system call. `visit` gets each entry's name and returns false
/// to stop early. Fails with the Win32 error code when the folder can't be listed at all.
pub(crate) fn enumerate(dir: &str, mut visit: impl FnMut(&str, &Meta) -> bool) -> Result<(), u32> {
    let pattern = wide(&long_path(&format!("{}\\*", dir.trim_end_matches('\\'))));
    let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
    let handle = unsafe {
        FindFirstFileExW(pattern.as_ptr(), FindExInfoBasic, &mut data as *mut _ as *mut c_void, FindExSearchNameMatch, null(), FIND_FIRST_EX_LARGE_FETCH)
    };
    if handle == INVALID_HANDLE_VALUE {
        let code = unsafe { GetLastError() };
        return if code == ERROR_FILE_NOT_FOUND { Ok(()) } else { Err(code) };
    }
    let _find = Find(handle);
    let mut name = String::new();
    loop {
        name_of(&data, &mut name);
        if name != "." && name != ".." && !visit(&name, &Meta::from_find(&data)) {
            return Ok(());
        }
        if unsafe { FindNextFileW(handle, &mut data) } == 0 {
            return Ok(());
        }
    }
}

/// The drive letter when `path` is a drive root such as `C:` or `C:\`.
pub(crate) fn drive_root(path: &str) -> Option<char> {
    let b = path.trim_end_matches('\\').as_bytes();
    (b.len() == 2 && b[1] == b':' && b[0].is_ascii_alphabetic()).then(|| b[0].to_ascii_uppercase() as char)
}

/// The entry for one path: its real name and metadata, or None when it doesn't exist.
pub(crate) fn stat(path: &str) -> Option<(String, Meta)> {
    let path = path.trim_end_matches('\\');
    if path.is_empty() || path.contains(['*', '?']) {
        return None;
    }
    let root = drive_root(path).is_some();
    if !root {
        let w = wide(&long_path(path));
        let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
        let handle = unsafe { FindFirstFileExW(w.as_ptr(), FindExInfoBasic, &mut data as *mut _ as *mut c_void, FindExSearchNameMatch, null(), 0) };
        if handle != INVALID_HANDLE_VALUE {
            drop(Find(handle));
            let mut name = String::new();
            name_of(&data, &mut name);
            return Some((name, Meta::from_find(&data)));
        }
    }
    // Drive and share roots have no entry of their own, and neither does a folder whose parent
    // can't be listed. The reparse tag isn't known here, so a reparse point counts as a link.
    let target = if root { format!("{path}\\") } else { long_path(path).into_owned() };
    let mut info: WIN32_FILE_ATTRIBUTE_DATA = unsafe { std::mem::zeroed() };
    if unsafe { GetFileAttributesExW(wide(&target).as_ptr(), GetFileExInfoStandard, &mut info as *mut _ as *mut c_void) } == 0 {
        return None;
    }
    let meta = Meta {
        attrs: info.dwFileAttributes,
        tag: if info.dwFileAttributes & REPARSE != 0 { NAME_SURROGATE } else { 0 },
        bytes: (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow),
        created: unix_ms(info.ftCreationTime),
        accessed: unix_ms(info.ftLastAccessTime),
        modified: unix_ms(info.ftLastWriteTime),
    };
    Some((path.rsplit('\\').next().unwrap_or(path).to_owned(), meta))
}

pub(crate) fn drive(letter: char) -> Node {
    let root = wide(&format!("{letter}:\\"));
    let (kind, default) = match unsafe { GetDriveTypeW(root.as_ptr()) } {
        2 => ("USB drive", "USB Drive"),
        4 => ("Network drive", "Network Drive"),
        5 => ("CD drive", "CD Drive"),
        6 => ("RAM disk", "RAM Disk"),
        _ => ("Local disk", "Local Disk"),
    };
    let mut label = [0u16; 261];
    let mut fs = [0u16; 261];
    let ok = unsafe { GetVolumeInformationW(root.as_ptr(), label.as_mut_ptr(), 261, null_mut(), null_mut(), null_mut(), fs.as_mut_ptr(), 261) } != 0;
    let label = if ok { from_buf(&label) } else { String::new() };
    let (mut free, mut total) = (0u64, 0u64);
    let sized = unsafe { GetDiskFreeSpaceExW(root.as_ptr(), &mut free, &mut total, null_mut()) } != 0;
    let fs = from_buf(&fs);
    Node {
        name: format!("{} ({letter}:)", if label.is_empty() { default } else { &label }),
        path: format!("{letter}:"),
        kind: "drive",
        size: None,
        attr: String::new(),
        r#type: Some(kind.into()),
        note: sized.then(|| format!("{} free of {}{}", human(free), human(total), if fs.is_empty() { String::new() } else { format!(" · {fs}") })),
        bytes: None,
        modified: 0,
        created: 0,
        accessed: 0,
        total: sized.then_some(total),
        free: sized.then_some(free),
    }
}

fn drives() -> Vec<Node> {
    let mask = unsafe { GetLogicalDrives() };
    (0..26u8).filter(|i| mask & (1 << i) != 0).map(|i| drive((b'A' + i) as char)).collect()
}

#[tauri::command]
pub async fn list_dir(path: String) -> Result<Vec<Node>, String> {
    if path == "PC" {
        return Ok(drives());
    }
    let dir = path.trim_end_matches('\\');
    let mut out = Vec::new();
    enumerate(dir, |name, meta| {
        out.push(meta.node(name.to_owned(), format!("{dir}\\{name}"), None));
        true
    })
    .map_err(|code| if code == ERROR_ACCESS_DENIED { "denied".to_owned() } else { std::io::Error::from_raw_os_error(code as i32).to_string() })?;
    out.sort_by(|a, b| (a.kind == "file").cmp(&(b.kind == "file")).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    Ok(out)
}
