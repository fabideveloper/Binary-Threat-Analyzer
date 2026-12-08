use std::ffi::c_void;
use std::fs::File;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
use windows_sys::Win32::Security::{GetTokenInformation, LookupAccountSidW, PSID, TOKEN_INFORMATION_CLASS};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FileIdType, GetFinalPathNameByHandleW, OPEN_EXISTING, OpenFileById, VOLUME_NAME_DOS,
};

pub fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

pub fn from_buf(buf: &[u16]) -> String {
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..n])
}

pub struct Handle(pub HANDLE);

impl Handle {
    pub fn into_file(self) -> File {
        let raw = self.0;
        std::mem::forget(self);
        // SAFETY: the handle is open and owned here; the `File` takes over closing it.
        unsafe { File::from_raw_handle(raw) }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the handle came from a successful Windows call and is closed only here.
            unsafe { CloseHandle(self.0) };
        }
    }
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
/// `sid` must point to a valid SID.
pub unsafe fn sid_string(sid: PSID) -> String {
    let mut out: *mut u16 = null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut out) } == 0 {
        return String::new();
    }
    let len = (0..).take_while(|&i| unsafe { *out.add(i) } != 0).count();
    let s = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(out, len) });
    unsafe { LocalFree(out as *mut c_void) };
    s
}

/// `DOMAIN\name` for a SID such as `S-1-5-18`, or `None` if Windows doesn't know it.
pub fn account_name(sid: &str) -> Option<String> {
    let text = wide(sid);
    let mut psid: PSID = null_mut();
    // SAFETY: `text` is NUL-terminated; on success Windows allocates `psid`, freed below.
    if unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut psid) } == 0 {
        return None;
    }
    let (mut name, mut domain) = (vec![0u16; 256], vec![0u16; 256]);
    let (mut name_len, mut domain_len, mut kind) = (name.len() as u32, domain.len() as u32, 0);
    // SAFETY: both buffers are as long as the lengths passed, and `psid` is a valid SID.
    let ok = unsafe { LookupAccountSidW(null(), psid, name.as_mut_ptr(), &mut name_len, domain.as_mut_ptr(), &mut domain_len, &mut kind) };
    unsafe { LocalFree(psid as *mut c_void) };
    if ok == 0 {
        return None;
    }
    let (name, domain) = (from_buf(&name), from_buf(&domain));
    Some(if domain.is_empty() { name } else { format!("{domain}\\{name}") })
}

pub fn is_elevated() -> bool {
    use windows_sys::Win32::Security::{TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut token = null_mut();
    // SAFETY: the pseudo handle needs no closing; the token is closed by `Handle`.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    let token = Handle(token);
    // SAFETY: the buffer comes from token_info for TokenElevation.
    unsafe { token_info(token.0, TokenElevation).is_some_and(|b| (*(b.as_ptr() as *const TOKEN_ELEVATION)).TokenIsElevated != 0) }
}

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtSuspendProcess(process: HANDLE) -> i32;
    fn NtQueryInformationFile(file: HANDLE, status: *mut [usize; 2], info: *mut c_void, length: u32, class: u32) -> i32;
}

const FILE_PROCESS_IDS_USING_FILE_INFORMATION: u32 = 47;
const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

/// Opens a file by its NTFS file ID, wherever it was moved or renamed to on its drive.
pub fn open_by_id(drive: char, id: u64, access: u32) -> Option<Handle> {
    let root = wide(&format!(r"{drive}:\"));
    // SAFETY: `root` is NUL-terminated; the handle is closed by `Handle`.
    let hint = unsafe { CreateFileW(root.as_ptr(), FILE_READ_ATTRIBUTES, SHARE_ALL, null(), OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, null_mut()) };
    if hint == INVALID_HANDLE_VALUE {
        return None;
    }
    let hint = Handle(hint);
    let desc = FILE_ID_DESCRIPTOR { dwSize: size_of::<FILE_ID_DESCRIPTOR>() as u32, Type: FileIdType, Anonymous: FILE_ID_DESCRIPTOR_0 { FileId: id as i64 } };
    // SAFETY: `desc` is a valid descriptor and `hint` is an open handle on the same volume.
    let h = unsafe { OpenFileById(hint.0, &desc, access, SHARE_ALL, null(), 0) };
    (h != INVALID_HANDLE_VALUE).then_some(Handle(h))
}

/// The full `C:\...` path of an open file or folder.
pub fn final_path(h: HANDLE) -> Option<String> {
    let mut buf = vec![0u16; 1024];
    // SAFETY: `buf` holds the length passed.
    let n = unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS) } as usize;
    if n == 0 || n >= buf.len() {
        return None;
    }
    let full = String::from_utf16_lossy(&buf[..n]);
    Some(full.strip_prefix(r"\\?\").unwrap_or(&full).to_owned())
}

/// The NTFS file ID of an open file, as the change journal names it, and its attributes.
pub fn file_info(h: HANDLE) -> Option<(u64, u32)> {
    use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle};
    // SAFETY: plain data, zero is a valid starting value.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `h` is an open file handle and `info` is the right size.
    (unsafe { GetFileInformationByHandle(h, &mut info) } != 0).then(|| ((u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow), info.dwFileAttributes))
}

/// Programs that have the file open right now, from NTFS's own list. Empty when Windows
/// doesn't say.
pub fn processes_using(h: HANDLE) -> Vec<u32> {
    let mut buf = vec![0usize; 257];
    let mut status = [0usize; 2];
    // SAFETY: `buf` holds the byte length passed.
    let r = unsafe { NtQueryInformationFile(h, &mut status, buf.as_mut_ptr().cast(), (buf.len() * size_of::<usize>()) as u32, FILE_PROCESS_IDS_USING_FILE_INFORMATION) };
    if r < 0 {
        return Vec::new();
    }
    let n = (buf[0] as u32 as usize).min(buf.len() - 1);
    buf[1..=n].iter().map(|&p| p as u32).collect()
}

/// Marks an open file for deletion. The handle needs DELETE access.
pub fn delete_open(h: HANDLE) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle};
    let info = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    // SAFETY: `info` is the structure the class expects, of the size passed.
    unsafe { SetFileInformationByHandle(h, FileDispositionInfo, (&raw const info).cast(), size_of::<FILE_DISPOSITION_INFO>() as u32) != 0 }
}

/// Makes the account with this SID the owner of a file, as if it had made the file itself.
pub fn set_owner(path: &Path, sid: &str) -> bool {
    use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetNamedSecurityInfoW};
    use windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION;
    let text = wide(sid);
    let mut psid: PSID = null_mut();
    // SAFETY: `text` is NUL-terminated; on success Windows allocates `psid`, freed below.
    if unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut psid) } == 0 {
        return false;
    }
    let p = wide(&path.display().to_string());
    // SAFETY: `p` is NUL-terminated and `psid` is a valid SID.
    let status = unsafe { SetNamedSecurityInfoW(p.as_ptr(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, psid, null_mut(), null(), null()) };
    unsafe { LocalFree(psid as *mut c_void) };
    status == 0
}

/// Switches on a privilege this process holds but has off, such as SeRestorePrivilege.
pub fn enable_privilege(name: &str) -> bool {
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, GetLastError, LUID};
    use windows_sys::Win32::Security::{AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut token = null_mut();
    // SAFETY: the pseudo handle needs no closing; the token is closed by `Handle`.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    let token = Handle(token);
    let mut luid = LUID { LowPart: 0, HighPart: 0 };
    let n = wide(name);
    // SAFETY: `n` is NUL-terminated.
    if unsafe { LookupPrivilegeValueW(null(), n.as_ptr(), &mut luid) } == 0 {
        return false;
    }
    let tp = TOKEN_PRIVILEGES { PrivilegeCount: 1, Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }] };
    // SAFETY: `tp` holds the one privilege it says it does.
    unsafe { AdjustTokenPrivileges(token.0, 0, &tp, 0, null_mut(), null_mut()) != 0 && GetLastError() == ERROR_SUCCESS }
}

/// Creates a folder only SYSTEM and administrators can open, or locks down the one there.
pub fn protected_dir(path: &Path) -> bool {
    use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, SECURITY_ATTRIBUTES, SetFileSecurityW};
    use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
    let sddl = wide("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    let mut sd = null_mut();
    // SAFETY: `sddl` is NUL-terminated; on success Windows allocates `sd`, freed below.
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) } == 0 {
        return false;
    }
    let p = wide(&path.display().to_string());
    let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
    // SAFETY: `p` is NUL-terminated and `sd` is a valid security descriptor.
    let ok = unsafe { CreateDirectoryW(p.as_ptr(), &sa) != 0 || SetFileSecurityW(p.as_ptr(), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd) != 0 };
    unsafe { LocalFree(sd) };
    ok
}

/// Pauses every thread of a process. Unlike ending it, this can be undone if BTA was wrong.
/// False if the process is gone or Windows refuses.
pub fn suspend(pid: u32) -> bool {
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SUSPEND_RESUME};
    // SAFETY: plain call; the handle is closed by `Handle`.
    let h = unsafe { OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid) };
    if h.is_null() {
        return false;
    }
    let h = Handle(h);
    // SAFETY: `h` is a live process handle with suspend rights.
    unsafe { NtSuspendProcess(h.0) >= 0 }
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

pub fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

pub fn parent_folder(path: &str) -> &str {
    match path.rfind(['\\', '/']) {
        Some(i) if path[..i].ends_with(':') => &path[..=i],
        Some(i) => &path[..i],
        None => "",
    }
}
