use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::Storage::FileSystem::{GetLogicalDrives, QueryDosDeviceW};
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW};

/// A path on an unknown `\Device\` may belong to a volume mounted since the last refresh, so a miss
/// can rebuild the drive table, but not more often than this.
const MISS_REFRESH_INTERVAL: Duration = Duration::from_secs(2);
/// Drive letters can be reassigned without causing any miss, so the table also expires.
const MAX_TABLE_AGE: Duration = Duration::from_secs(60);
const DEVICE_TARGET_CAPACITY: u32 = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
struct DriveMapping {
    device: String,
    letter: String,
}

/// Converts NT device paths (`\Device\HarddiskVolume3\...`) to drive-letter paths, caching the drive
/// table that `QueryDosDeviceW` reports.
pub(super) struct DevicePaths {
    drives: Vec<DriveMapping>,
    refreshed_at: Instant,
}

impl DevicePaths {
    pub(super) fn new() -> Self {
        Self {
            drives: query_drive_mappings(),
            refreshed_at: Instant::now(),
        }
    }

    /// The Win32 form of `nt_path`, or `nt_path` unchanged when it has none (for example a volume
    /// without a drive letter, or a named pipe).
    pub(super) fn win32_path(&mut self, nt_path: &str) -> String {
        if self.refreshed_at.elapsed() >= MAX_TABLE_AGE {
            self.refresh();
        }
        if let Some(path) = translate(nt_path, &self.drives) {
            return path;
        }
        if strip_prefix_ignore_case(nt_path, r"\Device\").is_some()
            && self.refreshed_at.elapsed() >= MISS_REFRESH_INTERVAL
        {
            self.refresh();
            if let Some(path) = translate(nt_path, &self.drives) {
                return path;
            }
        }
        nt_path.to_owned()
    }

    fn refresh(&mut self) {
        self.drives = query_drive_mappings();
        self.refreshed_at = Instant::now();
    }
}

fn translate(nt_path: &str, drives: &[DriveMapping]) -> Option<String> {
    if let Some(rest) = strip_prefix_ignore_case(nt_path, r"\??\") {
        return Some(if let Some(share) = strip_prefix_ignore_case(rest, r"UNC\") {
            format!(r"\\{share}")
        } else if is_drive_path(rest) {
            rest.to_owned()
        } else {
            format!(r"\\?\{rest}")
        });
    }
    if let Some(mut share) = strip_prefix_ignore_case(nt_path, r"\Device\Mup\") {
        // Redirector components such as `;LanmanRedirector\;Z:000000000001a2b3` precede the server.
        while let Some((_, tail)) = share.strip_prefix(';').and_then(|rest| rest.split_once('\\')) {
            share = tail;
        }
        return Some(format!(r"\\{share}"));
    }
    drives.iter().find_map(|drive| {
        let rest = strip_component_prefix(nt_path, &drive.device)?;
        Some(format!("{}{rest}", drive.letter))
    })
}

fn is_drive_path(path: &str) -> bool {
    matches!(path.as_bytes(), [letter, b':', ..] if letter.is_ascii_alphabetic())
}

fn query_drive_mappings() -> Vec<DriveMapping> {
    // SAFETY: GetLogicalDrives takes no arguments and only returns a bitmask.
    let present = unsafe { GetLogicalDrives() };
    (b'A'..=b'Z')
        .zip(0u32..)
        .filter(|&(_, bit)| present & (1 << bit) != 0)
        .filter_map(|(letter, _)| {
            let letter = format!("{}:", char::from(letter));
            let device = query_dos_device(&letter)?;
            Some(DriveMapping { device, letter })
        })
        .collect()
}

/// The current target of a DOS device name such as `C:`, when it is an NT device path.
fn query_dos_device(name: &str) -> Option<String> {
    let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let mut target = [0u16; DEVICE_TARGET_CAPACITY as usize];
    // SAFETY: `name` is NUL-terminated and the capacity passed is `target`'s length in u16s.
    let written =
        unsafe { QueryDosDeviceW(name.as_ptr(), target.as_mut_ptr(), DEVICE_TARGET_CAPACITY) };
    let first = target.get(..written as usize)?.split(|&unit| unit == 0).next()?;
    let device = String::from_utf16(first).ok()?;
    strip_prefix_ignore_case(&device, r"\Device\").is_some().then_some(device)
}

/// Rewrites a kernel registry path with the HKLM and HKU roots that Win32 tools show, and names the
/// current control set `CurrentControlSet`. Other paths come back unchanged.
pub(super) fn readable_registry_path(kernel_path: &str, current_control_set: Option<u32>) -> String {
    let readable = if let Some(rest) = strip_component_prefix(kernel_path, r"\REGISTRY\MACHINE") {
        format!("HKLM{rest}")
    } else if let Some(rest) = strip_component_prefix(kernel_path, r"\REGISTRY\USER") {
        format!("HKU{rest}")
    } else {
        return kernel_path.to_owned();
    };
    let Some(set) = current_control_set else {
        return readable;
    };
    match strip_component_prefix(&readable, &format!(r"HKLM\SYSTEM\ControlSet{set:03}")) {
        Some(rest) => format!(r"HKLM\SYSTEM\CurrentControlSet{rest}"),
        None => readable,
    }
}

/// The control set number `CurrentControlSet` links to, from `HKLM\SYSTEM\Select\Current`.
pub(super) fn current_control_set() -> Option<u32> {
    let subkey: Vec<u16> = r"SYSTEM\Select".encode_utf16().chain([0]).collect();
    let value_name: Vec<u16> = "Current".encode_utf16().chain([0]).collect();
    let mut value = 0u32;
    let mut size = size_of::<u32>() as u32;
    // SAFETY: both names are NUL-terminated; `value` is a writable u32 and `size` holds its size in
    // bytes, which is what RRF_RT_REG_DWORD writes.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            value_name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&raw mut value).cast(),
            &raw mut size,
        )
    };
    (status == ERROR_SUCCESS).then_some(value)
}

/// Strips `prefix` only when it ends at a path separator or at the end of `path`.
fn strip_component_prefix<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = strip_prefix_ignore_case(path, prefix)?;
    (rest.is_empty() || rest.starts_with('\\')).then_some(rest)
}

fn strip_prefix_ignore_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let (head, rest) = text.split_at_checked(prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then_some(rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drives() -> Vec<DriveMapping> {
        [(r"\Device\HarddiskVolume3", "C:"), (r"\Device\HarddiskVolume12", "E:")]
            .into_iter()
            .map(|(device, letter)| DriveMapping {
                device: device.to_owned(),
                letter: letter.to_owned(),
            })
            .collect()
    }

    #[test]
    fn maps_volumes_to_drive_letters() {
        let drives = drives();
        let cases = [
            (r"\Device\HarddiskVolume3\Windows\notepad.exe", r"C:\Windows\notepad.exe"),
            (r"\device\harddiskvolume3\x.txt", r"C:\x.txt"),
            (r"\Device\HarddiskVolume12\dir\", r"E:\dir\"),
            (r"\Device\HarddiskVolume3\", r"C:\"),
        ];
        for (nt, win32) in cases {
            assert_eq!(translate(nt, &drives).as_deref(), Some(win32), "{nt}");
        }
    }

    #[test]
    fn needs_a_whole_device_name() {
        let drives = drives();
        assert_eq!(translate(r"\Device\HarddiskVolume30\x", &drives), None);
        assert_eq!(translate(r"\Device\HarddiskVolume1\x", &drives), None);
        assert_eq!(translate(r"\Device\NamedPipe\pipe", &drives), None);
    }

    #[test]
    fn maps_network_and_dos_namespace_paths() {
        let cases = [
            (r"\Device\Mup\server\share\f.txt", r"\\server\share\f.txt"),
            (
                r"\Device\Mup\;LanmanRedirector\;Z:000000000001a2b3\server\share\f.txt",
                r"\\server\share\f.txt",
            ),
            (r"\??\C:\Windows\x.dll", r"C:\Windows\x.dll"),
            (r"\??\UNC\server\share\f", r"\\server\share\f"),
            (r"\??\Volume{1b2c}\f", r"\\?\Volume{1b2c}\f"),
        ];
        for (nt, win32) in cases {
            assert_eq!(translate(nt, &[]).as_deref(), Some(win32), "{nt}");
        }
    }

    #[test]
    fn reads_this_machines_system_drive() {
        let system_drive = std::env::var("SystemDrive").expect("SystemDrive is set on Windows");
        let mapping = query_drive_mappings()
            .into_iter()
            .find(|mapping| mapping.letter.eq_ignore_ascii_case(&system_drive))
            .expect("the system drive has a DOS device mapping");
        assert!(mapping.device.starts_with(r"\Device\"), "{}", mapping.device);

        let mut paths = DevicePaths::new();
        let nt = format!(r"{}\Windows\System32\notepad.exe", mapping.device);
        assert_eq!(paths.win32_path(&nt), format!(r"{system_drive}\Windows\System32\notepad.exe"));
        assert_eq!(paths.win32_path(r"\Device\NoSuchDevice\x"), r"\Device\NoSuchDevice\x");
    }

    #[test]
    fn rewrites_registry_roots() {
        let cases = [
            (
                r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            ),
            (
                r"\REGISTRY\USER\S-1-5-21-1-2-3-1001\Software\Microsoft",
                r"HKU\S-1-5-21-1-2-3-1001\Software\Microsoft",
            ),
            (r"\Registry\User\S-1-5-18_Classes\x", r"HKU\S-1-5-18_Classes\x"),
            (r"\REGISTRY\MACHINE", "HKLM"),
            (r"\REGISTRY\MACHINEX\x", r"\REGISTRY\MACHINEX\x"),
            (r"\REGISTRY\A\{4a1b}\x", r"\REGISTRY\A\{4a1b}\x"),
        ];
        for (kernel, readable) in cases {
            assert_eq!(readable_registry_path(kernel, None), readable, "{kernel}");
        }
    }

    #[test]
    fn names_only_the_current_control_set() {
        let services = r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Evil";
        assert_eq!(
            readable_registry_path(services, Some(1)),
            r"HKLM\SYSTEM\CurrentControlSet\Services\Evil"
        );
        assert_eq!(
            readable_registry_path(services, Some(2)),
            r"HKLM\SYSTEM\ControlSet001\Services\Evil"
        );
        assert_eq!(
            readable_registry_path(r"\REGISTRY\MACHINE\SYSTEM\ControlSet0012", Some(1)),
            r"HKLM\SYSTEM\ControlSet0012"
        );
        assert_eq!(
            readable_registry_path(services, None),
            r"HKLM\SYSTEM\ControlSet001\Services\Evil"
        );
    }

    #[test]
    fn reads_this_machines_current_control_set() {
        let set = current_control_set().expect("HKLM\\SYSTEM\\Select\\Current is readable");
        assert!(set >= 1, "{set}");
    }
}
