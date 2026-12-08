use std::ffi::c_void;
use std::fs::File;
use std::os::windows::io::AsRawHandle;
use std::ptr::null_mut;

use windows_sys::Win32::Storage::FileSystem::{FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{FSCTL_READ_FILE_USN_DATA, READ_FILE_USN_DATA};

/// Identifies one version of a file's content: the volume, the file ID and the file's
/// change-journal number (USN). The USN moves on every write while the volume keeps a
/// change journal, so a cached verdict can never outlive a change. Timestamps are never
/// used because anyone who can write a file can also reset them.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileKey {
    volume: u64,
    id: [u8; 16],
    usn: i64,
}

/// Returns no key on volumes without a change journal (FAT, exFAT, most network drives),
/// so their files are never cached.
pub fn key(file: &File) -> Option<FileKey> {
    let handle = file.as_raw_handle();
    let mut info: FILE_ID_INFO = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandleEx(handle, FileIdInfo, &mut info as *mut FILE_ID_INFO as *mut c_void, size_of::<FILE_ID_INFO>() as u32) };
    if ok == 0 {
        return None;
    }
    let input = READ_FILE_USN_DATA { MinMajorVersion: 2, MaxMajorVersion: 3 };
    let mut out = [0u64; 64];
    let mut got = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_READ_FILE_USN_DATA,
            &input as *const READ_FILE_USN_DATA as *const c_void,
            size_of::<READ_FILE_USN_DATA>() as u32,
            out.as_mut_ptr() as *mut c_void,
            size_of_val(&out) as u32,
            &mut got,
            null_mut(),
        )
    };
    if ok == 0 || got < 8 {
        return None;
    }
    let bytes = unsafe { std::slice::from_raw_parts(out.as_ptr() as *const u8, got as usize) };
    let at = match u16::from_le_bytes([bytes[4], bytes[5]]) {
        2 => 24,
        3 => 40,
        _ => return None,
    };
    let usn = i64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?);
    (usn > 0).then_some(FileKey { volume: info.VolumeSerialNumber, id: info.FileId.Identifier, usn })
}
