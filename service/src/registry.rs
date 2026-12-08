//! Registry places that decide what runs at startup or how Windows protects itself.

use std::ptr::{null, null_mut};

use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_MULTI_SZ, RRF_RT_REG_SZ, RegCloseKey,
    RRF_RT_REG_DWORD, RegEnumKeyExW, RegGetValueW, RegLoadMUIStringW, RegOpenKeyExW,
};

use crate::win;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Area {
    /// Makes something run at sign-in, at boot or alongside another program.
    Autostart,
    /// Changes how Windows or Office protects the PC.
    Protection,
}

#[derive(Clone, Copy, Debug)]
pub struct Watched {
    pub area: Area,
    pub label: &'static str,
    pub meaning: &'static str,
}

struct Spot {
    /// Key below its hive, lower case. `*` stands for exactly one key name.
    key: &'static str,
    /// Value names that matter, lower case. Empty means any value.
    values: &'static [&'static str],
    watched: Watched,
}

const fn spot(key: &'static str, values: &'static [&'static str], area: Area, label: &'static str, meaning: &'static str) -> Spot {
    Spot { key, values, watched: Watched { area, label, meaning } }
}

const RUN: &str = "Starts a program every time someone signs in.";
const SPOTS: &[Spot] = &[
    spot(r"software\microsoft\windows\currentversion\run", &[], Area::Autostart, "Run key", RUN),
    spot(r"software\microsoft\windows\currentversion\runonce", &[], Area::Autostart, "RunOnce key", "Starts a program once, at the next sign-in."),
    spot(r"software\microsoft\windows\currentversion\runonceex\*", &[], Area::Autostart, "RunOnceEx key", "Starts a program once, at the next sign-in."),
    spot(r"software\microsoft\windows\currentversion\policies\explorer\run", &[], Area::Autostart, "Policy Run key", RUN),
    spot(r"software\wow6432node\microsoft\windows\currentversion\run", &[], Area::Autostart, "Run key (32-bit)", RUN),
    spot(r"software\wow6432node\microsoft\windows\currentversion\runonce", &[], Area::Autostart, "RunOnce key (32-bit)", "Starts a program once, at the next sign-in."),
    spot(r"software\microsoft\windows nt\currentversion\winlogon", &["shell", "userinit", "taskman", "appsetup"], Area::Autostart, "Winlogon", "Changes which programs Windows starts as you sign in."),
    spot(r"software\microsoft\windows nt\currentversion\winlogon\notify\*", &[], Area::Autostart, "Winlogon notify", "Loads a program into the sign-in process."),
    spot(r"software\microsoft\windows nt\currentversion\image file execution options\*", &["debugger", "globalflag"], Area::Autostart, "Image File Execution Options", "Makes Windows start another program whenever this program runs."),
    spot(r"software\microsoft\windows nt\currentversion\silentprocessexit\*", &["monitorprocess"], Area::Autostart, "Silent process exit", "Starts another program whenever this program closes."),
    spot(r"software\microsoft\windows nt\currentversion\windows", &["appinit_dlls", "loadappinit_dlls", "load", "run"], Area::Autostart, "AppInit / Load", "Loads code into programs or starts a program at sign-in."),
    spot(r"system\currentcontrolset\services\*", &["imagepath"], Area::Autostart, "Service", "Sets the program a Windows service runs."),
    spot(r"system\currentcontrolset\services\*\parameters", &["servicedll"], Area::Autostart, "Service DLL", "Sets the code a shared Windows service loads."),
    spot(r"system\currentcontrolset\control\session manager", &["bootexecute"], Area::Autostart, "Boot execute", "Runs a program while Windows is still starting."),
    spot(r"system\currentcontrolset\control\lsa", &["security packages", "authentication packages", "notification packages"], Area::Autostart, "LSA package", "Loads code into the process that handles passwords."),
    spot(r"system\currentcontrolset\control\networkprovider\order", &["providerorder"], Area::Autostart, "Network provider", "Lets a program see passwords as people sign in."),
    spot(r"system\currentcontrolset\control\print\monitors\*", &["driver"], Area::Autostart, "Print monitor", "Loads code into the print spooler, which runs as SYSTEM."),
    spot(r"software\microsoft\active setup\installed components\*", &["stubpath"], Area::Autostart, "Active Setup", "Runs a program the first time each person signs in."),
    spot(r"environment", &["userinitmprlogonscript"], Area::Autostart, "Logon script", "Runs a script every time someone signs in."),
    spot(r"software\microsoft\windows\currentversion\explorer\user shell folders", &["startup", "common startup"], Area::Autostart, "Startup folder location", "Moves the Startup folder somewhere else."),
    spot(r"software\microsoft\windows\currentversion\explorer\shell folders", &["startup", "common startup"], Area::Autostart, "Startup folder location", "Moves the Startup folder somewhere else."),
    spot(r"software\classes\*\shell\open\command", &["", "delegateexecute"], Area::Autostart, "File association", "Changes which program opens a type of file or link."),
    spot(r"software\classes\*\shell\runas\command", &["", "delegateexecute"], Area::Autostart, "File association", "Changes which program runs when something is opened as administrator."),
    spot(r"software\policies\microsoft\windows defender", &[], Area::Protection, "Microsoft Defender policy", "Changes how Microsoft Defender protects this PC."),
    spot(r"software\policies\microsoft\windows defender\*", &[], Area::Protection, "Microsoft Defender policy", "Changes how Microsoft Defender protects this PC."),
    spot(r"software\microsoft\windows defender\exclusions\*", &[], Area::Protection, "Microsoft Defender exclusion", "Tells Microsoft Defender to skip a file, folder or program."),
    spot(r"software\microsoft\windows\currentversion\policies\system", &["enablelua", "consentpromptbehavioradmin", "promptonsecuredesktop"], Area::Protection, "User Account Control", "Changes when Windows asks before admin changes."),
    spot(r"software\microsoft\office\*\*\security", &["vbawarnings", "accessvbom"], Area::Protection, "Office macro security", "Changes whether Office blocks macros."),
];

/// The hive-relative key in lower case, with control sets and per-user class hives written
/// the same way as their usual names.
pub(crate) fn relative(key: &str) -> Option<String> {
    let lower = key.to_lowercase();
    let rest = if let Some(r) = lower.strip_prefix(r"hklm\") {
        r.to_owned()
    } else if let Some(r) = lower.strip_prefix(r"hkcu\") {
        r.to_owned()
    } else if let Some(r) = lower.strip_prefix(r"hku\") {
        let (hive, tail) = r.split_once('\\').unwrap_or((r, ""));
        if hive.ends_with("_classes") { format!(r"software\classes\{tail}") } else { tail.to_owned() }
    } else {
        return None;
    };
    let rest = rest.trim_end_matches('\\');
    let rest = match rest.strip_prefix(r"system\controlset00") {
        Some(t) => t.get(1..).map(|tail| format!(r"system\currentcontrolset{tail}"))?,
        None => rest.to_owned(),
    };
    Some(rest)
}

fn matches(pattern: &str, key: &str) -> bool {
    let (mut p, mut k) = (pattern.split('\\'), key.split('\\'));
    loop {
        match (p.next(), k.next()) {
            (None, None) => return true,
            (Some("*"), Some(_)) => {}
            (Some(a), Some(b)) if a == b => {}
            _ => return false,
        }
    }
}

pub fn watched(key: &str, value: &str) -> Option<Watched> {
    let rel = relative(key)?;
    let value = value.to_lowercase();
    SPOTS.iter().find(|s| matches(s.key, &rel) && (s.values.is_empty() || s.values.contains(&value.as_str()))).map(|s| s.watched)
}

/// Reads a text value as it is now, for showing what was written. `None` for other types
/// or keys that are gone.
fn split_root(key: &str) -> Option<(HKEY, &str)> {
    if let Some(r) = key.get(..5).filter(|h| h.eq_ignore_ascii_case(r"hklm\")).map(|_| &key[5..]) {
        Some((HKEY_LOCAL_MACHINE, r))
    } else {
        key.get(..4).filter(|h| h.eq_ignore_ascii_case(r"hku\")).map(|_| (HKEY_USERS, &key[4..]))
    }
}

/// Like [`read_text`], but resolves names stored as `@file.dll,-123` resource references
/// into the text Windows shows.
pub fn read_display(key: &str, value: &str) -> Option<String> {
    let (root, sub) = split_root(key)?;
    let (wsub, wvalue) = (win::wide(sub), win::wide(value));
    let mut hkey: HKEY = null_mut();
    // SAFETY: `wsub` is NUL-terminated; the key is closed below.
    if unsafe { RegOpenKeyExW(root, wsub.as_ptr(), 0, KEY_READ, &mut hkey) } != 0 {
        return None;
    }
    let mut buf = vec![0u16; 512];
    let mut used = 0u32;
    // SAFETY: `buf` holds the byte count passed; `hkey` is open.
    let status = unsafe { RegLoadMUIStringW(hkey, wvalue.as_ptr(), buf.as_mut_ptr(), (buf.len() * 2) as u32, &mut used, 0, null()) };
    unsafe { RegCloseKey(hkey) };
    if status == 0 {
        return Some(win::from_buf(&buf));
    }
    read_text(key, value).filter(|t| !t.starts_with('@'))
}

/// Subtrees the behaviour rules look at, including ones that aren't shown as events. A cheap
/// first check, because Windows sets registry values thousands of times a second.
pub fn for_rules(key: &str) -> bool {
    const PARTS: &[&str] = &[
        r"\currentversion\run", r"\winlogon", r"image file execution options", r"silentprocessexit", r"\currentversion\windows",
        r"\session manager", r"\control\lsa", r"\services\", r"\safeboot\", r"\systemrestore", r"\windows defender", r"\policies\system",
        r"shell folders", r"\active setup\", r"\command processor", r"\microsoft\netsh", r"\schedule\taskcache\",
    ];
    let lower = key.to_lowercase();
    PARTS.iter().any(|p| lower.contains(p))
}

/// The names of a key's subkeys; empty if the key can't be opened.
pub fn subkeys(key: &str) -> Vec<String> {
    let Some((root, sub)) = split_root(key) else { return Vec::new() };
    let wsub = win::wide(sub);
    let mut hkey: HKEY = null_mut();
    // SAFETY: `wsub` is NUL-terminated; the key is closed below.
    if unsafe { RegOpenKeyExW(root, wsub.as_ptr(), 0, KEY_READ, &mut hkey) } != 0 {
        return Vec::new();
    }
    let mut names = Vec::new();
    for i in 0.. {
        let mut buf = [0u16; 256];
        let mut len = buf.len() as u32;
        // SAFETY: `buf` holds `len` characters; `hkey` is open.
        let status = unsafe { RegEnumKeyExW(hkey, i, buf.as_mut_ptr(), &mut len, null(), null_mut(), null_mut(), null_mut()) };
        if status != 0 {
            break;
        }
        names.push(String::from_utf16_lossy(&buf[..len as usize]));
    }
    unsafe { RegCloseKey(hkey) };
    names
}

pub fn read_dword(key: &str, value: &str) -> Option<u32> {
    let (root, sub) = split_root(key)?;
    let (wsub, wvalue) = (win::wide(sub), win::wide(value));
    let (mut data, mut bytes, mut kind) = (0u32, 4u32, 0u32);
    // SAFETY: both names are NUL-terminated and `data` holds the 4 bytes passed.
    let status = unsafe { RegGetValueW(root, wsub.as_ptr(), wvalue.as_ptr(), RRF_RT_REG_DWORD, &mut kind, (&raw mut data).cast(), &mut bytes) };
    (status == 0).then_some(data)
}

pub fn read_text(key: &str, value: &str) -> Option<String> {
    let (root, sub) = split_root(key)?;
    let (wsub, wvalue) = (win::wide(sub), win::wide(value));
    let mut buf = vec![0u16; 2048];
    let mut bytes = (buf.len() * 2) as u32;
    let mut kind = 0;
    let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_RT_REG_MULTI_SZ | RRF_NOEXPAND;
    // SAFETY: both names are NUL-terminated and `buf` holds `bytes` bytes.
    let status = unsafe { RegGetValueW(root, wsub.as_ptr(), wvalue.as_ptr(), flags, &mut kind, buf.as_mut_ptr().cast(), &mut bytes) };
    if status != 0 {
        return None;
    }
    let units = &buf[..(bytes as usize / 2).min(buf.len())];
    let parts: Vec<String> = units.split(|&c| c == 0).filter(|s| !s.is_empty()).map(String::from_utf16_lossy).collect();
    Some(parts.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_startup_and_protection_settings() {
        let run = watched(r"HKU\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\Run", "Updater").expect("run key");
        assert_eq!((run.area, run.label), (Area::Autostart, "Run key"));
        assert!(watched(r"HKLM\SYSTEM\ControlSet001\Services\EvilSvc", "ImagePath").is_some());
        assert!(watched(r"HKLM\SYSTEM\ControlSet001\Services\EvilSvc", "Start").is_none());
        assert!(watched(r"HKU\S-1-5-21-1-2-3-1001_Classes\ms-settings\Shell\Open\command", "DelegateExecute").is_some());
        assert!(watched(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe", "Debugger").is_some());
        assert_eq!(watched(r"HKU\S-1\Software\Microsoft\Office\16.0\Word\Security", "VBAWarnings").map(|w| w.area), Some(Area::Protection));
        assert!(watched(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Extra", "x").is_none());
        assert!(watched(r"HKLM\SOFTWARE\Contoso\Settings", "Run").is_none());
    }

    #[test]
    fn reads_a_value() {
        let root = read_text(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "SystemRoot").expect("SystemRoot");
        assert!(root.to_lowercase().contains("windows"), "{root}");
        assert!(read_text(r"HKLM\SOFTWARE\Does\Not\Exist", "x").is_none());
    }
}
