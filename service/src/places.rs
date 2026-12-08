//! Which file system changes deserve a person's attention, and which places matter to the
//! behaviour rules.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tier {
    /// Windows bookkeeping nobody needs to see: logs, prefetch, registry hives, indexes.
    Ignore,
    /// Busy places such as caches and temp folders: only files that can run code are
    /// shown, and the rules still see everything.
    Quiet,
    Show,
}

const IGNORE: &[&str] = &[
    r"\system volume information\",
    r"\windows\prefetch\",
    r"\windows\logs\",
    r"\windows\debug\",
    r"\windows\appcompat\",
    r"\windows\servicing\",
    r"\windows\winsxs\",
    r"\windows\softwaredistribution\",
    r"\windows\serviceprofiles\",
    r"\windows\inf\setupapi",
    r"\windows\system32\winevt\",
    r"\windows\system32\config\",
    r"\windows\system32\sru\",
    r"\windows\system32\wdi\",
    r"\windows\system32\logfiles\",
    r"\windows\system32\catroot2\",
    r"\windows\system32\sleepstudy\",
    r"\windows\system32\spool\printers\",
    r"\windows\system32\wbem\repository\",
    r"\windows\system32\wbem\logs\",
    r"\windows\system32\driverstore\temp\",
    r"\programdata\microsoft\windows defender\",
    r"\programdata\microsoft\windows\wer\",
    r"\programdata\microsoft\diagnosis\",
    r"\programdata\microsoft\search\",
    r"\programdata\microsoft\windows\apprepository\",
    r"\programdata\microsoft\network\downloader\",
    r"\appdata\local\microsoft\windows\webcache\",
    r"\appdata\local\microsoft\windows\explorer\",
    r"\appdata\local\microsoft\windows\caches\",
    r"\appdata\local\microsoft\windows\notifications\",
    r"\appdata\local\microsoft\windows\history\",
    r"\appdata\local\microsoft\windows\inetcookies\",
    r"\appdata\local\connecteddevicesplatform\",
    r"\appdata\roaming\microsoft\windows\recent\",
];

const QUIET: &[&str] = &[
    r"\appdata\local\temp\",
    r"\windows\temp\",
    r"\appdata\local\packages\",
    r"\appdata\locallow\",
    r"\appdata\local\microsoft\windows\inetcache\",
    r"\appdata\local\microsoft\onedrive\",
    r"\appdata\local\microsoft\windows\powershell\",
    r"\appdata\roaming\code\",
    r"\programdata\packages\",
    r"\programdata\microsoft\edgeupdate\",
    r"\windows\installer\",
    r"\steamapps\",
    r"\cache\",
    r"\cache2\",
    r"\code cache\",
    r"\gpucache\",
    r"\shadercache\",
    r"\dawncache\",
    r"\grshadercache\",
    r"\dxcache\",
    r"\glcache\",
    r"\nv_cache\",
    r"\d3dscache\",
    r"\crashpad\",
    r"\crashdumps\",
    r"\logs\",
    r"\node_modules\",
    r"\.git\",
    r"\__pycache__\",
    r"\.vs\",
    r"\target\debug\",
    r"\target\release\",
];

/// Browser profiles change constantly; only their extension folders are worth showing.
const BROWSER_PROFILES: &[&str] = &[r"\user data\", r"\mozilla\firefox\profiles\"];

/// File types that can run code or carry it (scripts, programs, installers, macro documents
/// and the archives they arrive in).
const RISKY: &[&str] = &[
    "exe", "dll", "sys", "scr", "com", "cpl", "ocx", "drv", "efi", "msi", "msp", "msix", "appx", "ps1", "psm1", "psd1", "js", "jse",
    "vbs", "vbe", "wsf", "wsh", "hta", "bat", "cmd", "lnk", "url", "jar", "docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm",
    "ppam", "ppsm", "doc", "xls", "ppt", "iso", "img", "vhd", "vhdx", "zip", "7z", "rar", "chm", "one", "reg", "inf", "sct",
];

pub fn tier(path: &str) -> Tier {
    let p = path.to_lowercase();
    if !is_disk_path(&p) || IGNORE.iter().any(|s| p.contains(s)) || is_volume_internal(&p) {
        return Tier::Ignore;
    }
    if BROWSER_PROFILES.iter().any(|s| p.contains(s)) && !p.contains(r"\extensions\") {
        return Tier::Quiet;
    }
    if QUIET.iter().any(|s| p.contains(s)) || p.ends_with(".log") || p.ends_with(".etl") || p.ends_with(".tmp") {
        return Tier::Quiet;
    }
    Tier::Show
}

fn is_disk_path(lower: &str) -> bool {
    let b = lower.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
}

/// NTFS metadata and the page, swap and hibernation files at the root of a drive.
fn is_volume_internal(lower: &str) -> bool {
    let rest = &lower[3..];
    let first = rest.split('\\').next().unwrap_or("");
    (first.starts_with('$') && first != "$recycle.bin")
        || matches!(rest, "pagefile.sys" | "swapfile.sys" | "hiberfil.sys" | "dumpstack.log.tmp" | "dumpstack.log")
}

pub fn is_risky(path: &str) -> bool {
    let name = crate::win::file_name(path);
    name.rsplit_once('.').is_some_and(|(_, ext)| RISKY.iter().any(|r| r.eq_ignore_ascii_case(ext)))
}

/// `C:\$Recycle.Bin\<SID>\...`: where Explorer moves deleted items.
pub fn in_recycle_bin(path: &str) -> bool {
    path.get(2..15).is_some_and(|s| s.eq_ignore_ascii_case(r"\$recycle.bin")) && path.get(15..16).is_none_or(|c| c == "\\")
}

/// The per-user and all-users Startup folders.
pub fn is_startup_folder(path: &str) -> bool {
    path.to_lowercase().contains(r"\microsoft\windows\start menu\programs\startup\")
}

/// Where Windows keeps the definition of each scheduled task.
pub fn is_task_folder(path: &str) -> bool {
    let p = path.to_lowercase();
    p.contains(r"\windows\system32\tasks\") || p.contains(r"\windows\syswow64\tasks\")
}

fn drive_type(lower: &str) -> u32 {
    let root = crate::win::wide(&format!("{}\\", &lower[..2]));
    // SAFETY: `root` is NUL-terminated.
    unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(root.as_ptr()) }
}

/// Where downloads, temporary files and per-user data land, plus removable, disc-image and
/// network locations. Programs a document or script starts from here are suspect.
pub fn is_risky_dir(path: &str) -> bool {
    const RISKY: &[&str] = &[
        r"\appdata\local\temp\", r"\windows\temp\", r"\downloads\", r"\appdata\roaming\", r"\appdata\local\", r"\inetcache\",
        r"\content.outlook\", r"\users\public\", r"\$recycle.bin\",
    ];
    let p = path.to_lowercase();
    if p.starts_with(r"\\") {
        return true;
    }
    if !is_disk_path(&p) {
        return false;
    }
    let top_of_programdata = p[3..].strip_prefix(r"programdata\").is_some_and(|rest| !rest.contains('\\'));
    RISKY.iter().any(|s| p.contains(s)) || top_of_programdata || matches!(drive_type(&p), 2 | 5)
}

/// The person's own files: the profile outside AppData, and data folders on other drives.
pub fn is_user_content(path: &str) -> bool {
    let p = path.to_lowercase();
    if !is_disk_path(&p) {
        return false;
    }
    if p.contains(r"\users\") {
        return !p.contains(r"\appdata\");
    }
    let system = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into()).to_lowercase();
    !p.starts_with(&system)
        && ![r"\program files", r"\windows\", r"\programdata\", r"\$recycle.bin\", r"\system volume information\"].iter().any(|s| p.contains(s))
}

/// Program, game and developer folders, where renaming many files at once is routine.
pub fn is_bulk_rename_zone(path: &str) -> bool {
    const ZONES: &[&str] = &[
        r"\windows\", r"\program files", r"\programdata\", r"\appdata\", r"\windowsapps\", r"\steamapps\", r"\epic games\", r"\riot games\",
        r"\battle.net\", r"\gog galaxy\", r"\ea games\", r"\ubisoft\", r"\xboxgames\", r"\.git\", r"\node_modules\", r"\target\", r"\obj\",
        r"\bin\", r"\build\", r"\dist\", r"\.venv\", r"\__pycache__\",
    ];
    let p = path.to_lowercase();
    ZONES.iter().any(|z| p.contains(z))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorts_places() {
        assert_eq!(tier(r"C:\Windows\Prefetch\CMD.EXE-0BD30981.pf"), Tier::Ignore);
        assert_eq!(tier(r"C:\$Extend\$UsnJrnl"), Tier::Ignore);
        assert_eq!(tier(r"\\?\pipe\x"), Tier::Ignore);
        assert_eq!(tier(r"C:\Users\Ann\AppData\Local\Google\Chrome\User Data\Default\Cache\Cache_Data\f_000123"), Tier::Quiet);
        assert_eq!(tier(r"C:\Users\Ann\AppData\Local\Google\Chrome\User Data\Default\Extensions\abc\1.0\manifest.json"), Tier::Show);
        assert_eq!(tier(r"C:\Users\Ann\AppData\Local\Temp\setup.log"), Tier::Quiet);
        assert_eq!(tier(r"C:\Users\Ann\Desktop\New folder"), Tier::Show);
        assert_eq!(tier(r"C:\$Recycle.Bin\S-1-5-21-1\$RABC.txt"), Tier::Show);
    }

    #[test]
    fn knows_risky_files_and_special_folders() {
        assert!(is_risky(r"C:\x\Invoice.PDF.exe") && is_risky("a.ps1") && !is_risky(r"C:\x\notes.txt") && !is_risky(r"C:\x\exe"));
        assert!(in_recycle_bin(r"C:\$Recycle.Bin\S-1-5-21-1\$R1.txt") && !in_recycle_bin(r"C:\Users\x"));
        assert!(is_startup_folder(r"C:\Users\Ann\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\x.lnk"));
        assert!(is_task_folder(r"C:\Windows\System32\Tasks\Updater"));
        assert!(is_risky_dir(r"C:\Users\Ann\Downloads\a.exe") && is_risky_dir(r"C:\ProgramData\a.exe") && is_risky_dir(r"\\host\share\a.exe"));
        assert!(!is_risky_dir(r"C:\Program Files\App\a.exe") && !is_risky_dir(r"C:\ProgramData\Vendor\a.exe") && !is_risky_dir(r"C:\Users\Ann\Documents\a.exe"));
        assert!(is_user_content(r"C:\Users\Ann\Documents\a.docx") && !is_user_content(r"C:\Users\Ann\AppData\Local\x"));
        assert!(is_bulk_rename_zone(r"C:\Users\Ann\src\app\target\debug\a.d") && !is_bulk_rename_zone(r"C:\Users\Ann\Pictures\a.jpg"));
    }
}
