//! Both names of every renamed file and folder, read from the NTFS change journal. ETW says
//! who renamed something but names only one side of the rename; the journal names both, and
//! the monitor joins the two.

use std::collections::HashMap;
use std::mem::size_of;
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use windows_sys::Win32::Foundation::{GENERIC_READ, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FileIdType, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW, OPEN_EXISTING, OpenFileById,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_USN_JOURNAL, READ_USN_JOURNAL_DATA_V0, USN_JOURNAL_DATA_V0, USN_REASON_DATA_EXTEND, USN_REASON_DATA_OVERWRITE,
    USN_REASON_DATA_TRUNCATION, USN_REASON_ENCRYPTION_CHANGE, USN_REASON_FILE_DELETE, USN_REASON_RENAME_NEW_NAME, USN_REASON_RENAME_OLD_NAME,
};

use crate::monitor::{Feed, Seen};
use crate::shield::Shield;
use crate::win::{self, Handle};

/// Changes to a bait file's contents or its existence, which the shield looks into.
pub const BAIT_REASONS: u32 = USN_REASON_DATA_OVERWRITE | USN_REASON_DATA_EXTEND | USN_REASON_DATA_TRUNCATION | USN_REASON_ENCRYPTION_CHANGE | USN_REASON_FILE_DELETE;
const RENAMES: u32 = USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME;

const POLL: Duration = Duration::from_millis(250);
const RETRY: Duration = Duration::from_secs(30);
const DRIVE_FIXED: u32 = 3;
const DIRECTORY: u32 = 0x10;
const READ_BUFFER: usize = 64 * 1024;
const MAX_OPEN_RENAMES: usize = 4096;
const MAX_CACHED_FOLDERS: usize = 8192;

#[derive(Debug, PartialEq, Eq)]
struct Record {
    file: u64,
    parent: u64,
    reason: u32,
    attributes: u32,
    name: String,
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// Splits the output of FSCTL_READ_USN_JOURNAL into the next USN and its version 2 records.
fn parse(bytes: &[u8]) -> (Option<i64>, Vec<Record>) {
    let next = u64_at(bytes, 0).map(|n| n as i64);
    let mut records = Vec::new();
    let mut at = 8;
    while let Some(len) = u32_at(bytes, at).map(|l| l as usize) {
        let Some(record) = bytes.get(at..at + len).filter(|_| len >= 60) else { break };
        if u16_at(record, 4) == Some(2) {
            let parsed = (|| {
                let reason = u32_at(record, 40)?;
                let name = if reason & RENAMES != 0 {
                    let (name_len, name_at) = (usize::from(u16_at(record, 56)?), usize::from(u16_at(record, 58)?));
                    let units: Vec<u16> = record.get(name_at..name_at + name_len)?.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                    String::from_utf16_lossy(&units)
                } else {
                    String::new()
                };
                Some(Record { file: u64_at(record, 8)?, parent: u64_at(record, 16)?, reason, attributes: u32_at(record, 52)?, name })
            })();
            records.extend(parsed);
        }
        at += len;
    }
    (next, records)
}

fn join(folder: &str, name: &str) -> String {
    if folder.ends_with('\\') { format!("{folder}{name}") } else { format!("{folder}\\{name}") }
}

struct Volume {
    letter: char,
    handle: Handle,
    journal: u64,
    next: i64,
    folders: HashMap<u64, String>,
    old_names: HashMap<u64, (u64, String)>,
    shield: Arc<Shield>,
}

impl Volume {
    fn open(letter: char, shield: Arc<Shield>) -> Option<Self> {
        let path = win::wide(&format!(r"\\.\{letter}:"));
        // SAFETY: `path` is NUL-terminated; the handle is closed by `Handle`.
        let h = unsafe { CreateFileW(path.as_ptr(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, null(), OPEN_EXISTING, 0, null_mut()) };
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        let handle = Handle(h);
        // SAFETY: plain data, zero is a valid starting value.
        let mut data: USN_JOURNAL_DATA_V0 = unsafe { std::mem::zeroed() };
        let mut got = 0;
        // SAFETY: the output buffer is a USN_JOURNAL_DATA_V0 of the size passed.
        let ok = unsafe {
            DeviceIoControl(handle.0, FSCTL_QUERY_USN_JOURNAL, null(), 0, (&raw mut data).cast(), size_of::<USN_JOURNAL_DATA_V0>() as u32, &mut got, null_mut())
        };
        (ok != 0).then(|| Self { letter, handle, journal: data.UsnJournalID, next: data.NextUsn, folders: HashMap::new(), old_names: HashMap::new(), shield })
    }

    /// Reads what the journal recorded since the last call. `None` when the journal can't be
    /// read any more, for example because it was deleted or wrapped past our position.
    fn read(&mut self, feed: &Feed) -> Option<bool> {
        let request = READ_USN_JOURNAL_DATA_V0 {
            StartUsn: self.next,
            ReasonMask: RENAMES | if self.shield.watches_drive(self.letter) { BAIT_REASONS } else { 0 },
            ReturnOnlyOnClose: 0,
            Timeout: 0,
            BytesToWaitFor: 0,
            UsnJournalID: self.journal,
        };
        let mut buf = vec![0u64; READ_BUFFER / 8];
        let mut got = 0u32;
        // SAFETY: input and output buffers are valid for the sizes passed.
        let ok = unsafe {
            DeviceIoControl(
                self.handle.0,
                FSCTL_READ_USN_JOURNAL,
                (&raw const request).cast(),
                size_of::<READ_USN_JOURNAL_DATA_V0>() as u32,
                buf.as_mut_ptr().cast(),
                READ_BUFFER as u32,
                &mut got,
                null_mut(),
            )
        };
        if ok == 0 {
            return None;
        }
        // SAFETY: Windows wrote `got` bytes into `buf`.
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), (got as usize).min(READ_BUFFER)) };
        let (next, records) = parse(bytes);
        let more = !records.is_empty() && got as usize > READ_BUFFER / 2;
        if let Some(n) = next {
            self.next = n;
        }
        for r in records {
            self.take(r, feed);
        }
        Some(more)
    }

    fn take(&mut self, r: Record, feed: &Feed) {
        if r.reason & BAIT_REASONS != 0 && self.shield.is_bait(self.letter, r.file) {
            feed.push(Seen::BaitChanged { drive: self.letter, id: r.file, reason: r.reason });
        }
        if r.reason & USN_REASON_RENAME_NEW_NAME != 0 {
            let Some((old_parent, old_name)) = self.old_names.remove(&r.file) else { return };
            let folder = r.attributes & DIRECTORY != 0;
            let (Some(from_dir), Some(to_dir)) = (self.folder(old_parent), self.folder(r.parent)) else { return };
            if folder {
                self.folders.clear();
            }
            feed.push(Seen::RenamePair { from: join(&from_dir, &old_name), to: join(&to_dir, &r.name) });
        } else if r.reason & USN_REASON_RENAME_OLD_NAME != 0 {
            if self.old_names.len() >= MAX_OPEN_RENAMES {
                self.old_names.clear();
            }
            self.old_names.insert(r.file, (r.parent, r.name));
        }
    }

    fn folder(&mut self, id: u64) -> Option<String> {
        if let Some(p) = self.folders.get(&id) {
            return Some(p.clone());
        }
        let desc = FILE_ID_DESCRIPTOR { dwSize: size_of::<FILE_ID_DESCRIPTOR>() as u32, Type: FileIdType, Anonymous: FILE_ID_DESCRIPTOR_0 { FileId: id as i64 } };
        // SAFETY: `desc` is a valid descriptor and the volume handle is open.
        let h = unsafe { OpenFileById(self.handle.0, &desc, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, null(), FILE_FLAG_BACKUP_SEMANTICS) };
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        let h = Handle(h);
        let path = win::final_path(h.0)?;
        if self.folders.len() >= MAX_CACHED_FOLDERS {
            self.folders.clear();
        }
        self.folders.insert(id, path.clone());
        Some(path)
    }
}

pub fn fixed_ntfs_drives() -> Vec<char> {
    // SAFETY: plain call.
    let mask = unsafe { GetLogicalDrives() };
    (0..26u8)
        .filter(|i| mask & (1 << i) != 0)
        .map(|i| char::from(b'A' + i))
        .filter(|letter| {
            let root = win::wide(&format!(r"{letter}:\"));
            let mut fs = [0u16; 32];
            // SAFETY: `root` is NUL-terminated and `fs` holds the length passed.
            let fixed = unsafe { GetDriveTypeW(root.as_ptr()) } == DRIVE_FIXED;
            let named = fixed && unsafe { GetVolumeInformationW(root.as_ptr(), null_mut(), 0, null_mut(), null_mut(), null_mut(), fs.as_mut_ptr(), fs.len() as u32) } != 0;
            named && win::from_buf(&fs) == "NTFS"
        })
        .collect()
}

fn pause(stop: &AtomicBool, total: Duration) {
    let mut left = total;
    while !left.is_zero() && !stop.load(Ordering::Relaxed) {
        let step = left.min(POLL);
        thread::sleep(step);
        left -= step;
    }
}

/// Follows the change journal of every fixed NTFS drive until `stop` is set. Drives without
/// an active journal are retried now and then; BTA never creates a journal itself.
pub fn follow(feed: Feed, stop: Arc<AtomicBool>, shield: Arc<Shield>) -> Vec<JoinHandle<()>> {
    fixed_ntfs_drives()
        .into_iter()
        .map(|letter| {
            let (feed, stop, shield) = (feed.clone(), stop.clone(), shield.clone());
            thread::spawn(move || {
                let mut volume: Option<Volume> = None;
                while !stop.load(Ordering::Relaxed) {
                    let Some(v) = volume.as_mut() else {
                        volume = Volume::open(letter, shield.clone());
                        if volume.is_none() {
                            pause(&stop, RETRY);
                        }
                        continue;
                    };
                    match v.read(&feed) {
                        Some(true) => {}
                        Some(false) => pause(&stop, POLL),
                        None => volume = None,
                    }
                }
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(file: u64, parent: u64, reason: u32, attributes: u32, name: &str) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let len = (60 + units.len() * 2).next_multiple_of(8);
        let mut r = vec![0u8; len];
        r[0..4].copy_from_slice(&(len as u32).to_le_bytes());
        r[4..6].copy_from_slice(&2u16.to_le_bytes());
        r[8..16].copy_from_slice(&file.to_le_bytes());
        r[16..24].copy_from_slice(&parent.to_le_bytes());
        r[40..44].copy_from_slice(&reason.to_le_bytes());
        r[52..56].copy_from_slice(&attributes.to_le_bytes());
        r[56..58].copy_from_slice(&((units.len() * 2) as u16).to_le_bytes());
        r[58..60].copy_from_slice(&60u16.to_le_bytes());
        for (i, u) in units.iter().enumerate() {
            r[60 + i * 2..62 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        r
    }

    #[test]
    fn parses_journal_records() {
        let mut out = 77i64.to_le_bytes().to_vec();
        out.extend(record(10, 5, USN_REASON_RENAME_OLD_NAME, 0, "report.docx.crdownload"));
        out.extend(record(10, 5, USN_REASON_RENAME_NEW_NAME, 0x20, "report.docx"));
        let (next, records) = parse(&out);
        assert_eq!(next, Some(77));
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].name, "report.docx.crdownload");
        assert_eq!((records[1].file, records[1].parent, records[1].reason, records[1].name.as_str()), (10, 5, USN_REASON_RENAME_NEW_NAME, "report.docx"));
    }

    #[test]
    fn survives_truncated_or_odd_output() {
        assert_eq!(parse(&[]), (None, Vec::new()));
        let mut out = 1i64.to_le_bytes().to_vec();
        let mut r = record(1, 2, USN_REASON_RENAME_NEW_NAME, 0, "a.txt");
        r[0..4].copy_from_slice(&5000u32.to_le_bytes());
        out.extend(r);
        assert_eq!(parse(&out).1, Vec::new());
        let mut v3 = 1i64.to_le_bytes().to_vec();
        let mut r = record(1, 2, USN_REASON_RENAME_NEW_NAME, 0, "a.txt");
        r[4..6].copy_from_slice(&3u16.to_le_bytes());
        v3.extend(r);
        assert_eq!(parse(&v3).1, Vec::new());
    }

    #[test]
    fn joins_paths() {
        assert_eq!(join(r"C:\", "a.txt"), r"C:\a.txt");
        assert_eq!(join(r"C:\Users\Ann", "a.txt"), r"C:\Users\Ann\a.txt");
    }
}
