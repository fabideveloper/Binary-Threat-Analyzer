use std::collections::HashSet;

use serde::Serialize;
use winreg::RegKey;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

const APPROVED: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\";

#[derive(Serialize)]
pub struct Autostart {
    name: String,
    location: String,
    pub(crate) cmd: String,
    enabled: bool,
    /// The program `cmd` runs.
    target: String,
}

impl Autostart {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn location(&self) -> &str {
        &self.location
    }
}

/// Task Manager keeps its on/off switch per entry here; the low bit set means "turned off".
fn approved(root: &RegKey, list: &str, name: &str) -> bool {
    root.open_subkey(format!("{APPROVED}{list}"))
        .and_then(|k| k.get_raw_value(name))
        .map_or(true, |v| v.bytes.first().is_none_or(|b| b & 1 == 0))
}

fn target_of(cmd: &str) -> String {
    crate::scan::exe_of(cmd).map(|p| p.display().to_string()).unwrap_or_default()
}

#[tauri::command]
pub async fn list_autostart() -> Vec<Autostart> {
    entries()
}

pub fn entries() -> Vec<Autostart> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let run = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    let run_once = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce";
    let run32 = "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run";
    let keys: [(&RegKey, &str, &str, Option<&str>); 5] = [
        (&hkcu, run, "Run key (this user)", Some("Run")),
        (&hkcu, run_once, "RunOnce key (this user)", None),
        (&hklm, run, "Run key (all users)", Some("Run")),
        (&hklm, run32, "Run key (all users, 32-bit)", Some("Run32")),
        (&hklm, run_once, "RunOnce key (all users)", None),
    ];
    let mut out = Vec::new();
    for (root, path, location, list) in keys {
        let Ok(key) = root.open_subkey(path) else { continue };
        for name in key.enum_values().filter_map(Result::ok).map(|(n, _)| n) {
            let Ok(cmd) = key.get_value::<String, _>(&name) else { continue };
            let enabled = list.is_none_or(|l| approved(root, l, &name));
            out.push(Autostart { name, location: location.into(), target: target_of(&cmd), cmd, enabled });
        }
    }
    let folders = [
        (std::env::var("APPDATA").ok(), "Startup folder (this user)", &hkcu),
        (std::env::var("ProgramData").ok(), "Startup folder (all users)", &hklm),
    ];
    for (base, location, root) in folders {
        let Some(base) = base else { continue };
        let Ok(dir) = std::fs::read_dir(format!("{base}\\Microsoft\\Windows\\Start Menu\\Programs\\Startup")) else { continue };
        for entry in dir.filter_map(Result::ok) {
            let file = entry.file_name().to_string_lossy().into_owned();
            if file.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let name = file.rsplit_once('.').map_or(file.as_str(), |(stem, _)| stem).to_owned();
            let cmd = entry.path().to_string_lossy().into_owned();
            out.push(Autostart {
                enabled: approved(root, "StartupFolder", &file),
                target: cmd.clone(),
                cmd,
                location: location.into(),
                name,
            });
        }
    }
    let mut seen = HashSet::new();
    for a in &mut out {
        if !seen.insert(a.name.to_lowercase()) {
            a.name = format!("{} ({})", a.name, a.location);
            seen.insert(a.name.to_lowercase());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn entries_name_the_program_they_start() {
        let entries = super::entries();
        for a in &entries {
            assert!(!a.target.is_empty() || a.cmd.trim().is_empty(), "{:?}", a.cmd);
        }
        let found = entries.iter().filter(|a| std::path::Path::new(&a.target).is_file()).count();
        println!("{found} of {} startup entries name an existing program", entries.len());
    }
}
