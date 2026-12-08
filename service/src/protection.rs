//! The protection settings the service enforces: whether the ransomware shield is on, and
//! whether developer mode makes BTA only say what it would do. The service keeps its own copy
//! in BTA's protected folder, because the app's settings.json can be rewritten by any program
//! the user runs.
//!
//! Stronger protection may still come from settings.json: the service follows it there when
//! it turns the shield on or developer mode off. Weaker protection takes `bta-service protect`,
//! run as administrator, which Windows confirms with its UAC prompt.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::win;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub developer_mode: bool,
    pub shield: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self { developer_mode: true, shield: true }
    }
}

impl Settings {
    /// These settings, with every switch the other ones turn towards more protection.
    fn strengthened_by(self, other: Settings) -> Settings {
        Settings { developer_mode: self.developer_mode && other.developer_mode, shield: self.shield || other.shield }
    }
}

fn read(path: &Path) -> Option<Settings> {
    serde_json::from_slice(&fs::read(path).ok()?).ok()
}

fn write_atomically(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(tmp, path)
}

/// `%ProgramData%\BTA`, which only SYSTEM and administrators can open. `None` if it can't be
/// made so.
pub fn store() -> Option<PathBuf> {
    let dir = PathBuf::from(std::env::var("ProgramData").ok()?).join("BTA");
    win::protected_dir(&dir).then_some(dir)
}

pub struct Protection {
    /// protection.json in the protected folder; `None` when there is no such folder.
    file: Option<PathBuf>,
    /// The app's settings.json.
    app: PathBuf,
    now: Mutex<Settings>,
}

impl Protection {
    /// `store` is the protected folder, `data` BTA's data folder with the app's settings.json.
    /// The first time, the service starts from what the app had.
    pub fn load(store: Option<&Path>, data: &Path) -> Self {
        let file = store.map(|s| s.join("protection.json"));
        let app = data.join("settings.json");
        let start = file.as_deref().and_then(read).unwrap_or_else(|| read(&app).unwrap_or_default());
        let protection = Self { file, app, now: Mutex::new(start) };
        protection.save(start);
        protection.refresh();
        protection
    }

    pub fn get(&self) -> Settings {
        *self.now.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn developer_mode(&self) -> bool {
        self.get().developer_mode
    }

    pub fn shield(&self) -> bool {
        self.get().shield
    }

    /// Reads the protected copy, then the app's settings for anything that strengthens it.
    /// True when what the service enforces changed.
    pub fn refresh(&self) -> bool {
        let mut next = self.file.as_deref().and_then(read).unwrap_or_else(|| self.get());
        if let Some(app) = read(&self.app) {
            next = next.strengthened_by(app);
        }
        let mut now = self.now.lock().unwrap_or_else(|e| e.into_inner());
        if *now == next {
            return false;
        }
        *now = next;
        drop(now);
        self.save(next);
        true
    }

    fn save(&self, s: Settings) {
        if let Some(file) = &self.file {
            if read(file) != Some(s) {
                let _ = serde_json::to_vec(&s).map(|bytes| write_atomically(file, &bytes));
            }
        }
    }
}

/// Sets the two protection switches in the app's settings.json too, keeping everything else.
fn update_app_settings(path: &Path, s: Settings) -> std::io::Result<()> {
    let mut value: Value = fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_else(|| Value::Object(Default::default()));
    if !value.is_object() {
        value = Value::Object(Default::default());
    }
    value["developerMode"] = Value::Bool(s.developer_mode);
    value["shield"] = Value::Bool(s.shield);
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    write_atomically(path, &serde_json::to_vec_pretty(&value)?)
}

pub const USAGE: &str = "\
usage: bta-service protect [--data <folder>] developer-mode|shield on|off

  Changes a protection setting the service enforces. Needs administrator rights, so that
  no program can quietly switch BTA's protection off.";

/// `bta-service protect`: changes a protection setting as administrator.
pub fn protect(args: &[String]) -> ExitCode {
    let (mut data, mut rest) = (None, Vec::new());
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if arg == "--data" {
            data = it.next().map(PathBuf::from);
        } else {
            rest.push(arg.as_str());
        }
    }
    let data = data.unwrap_or_else(|| PathBuf::from(std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".into())).join("BTA"));
    let (name, on) = match rest.as_slice() {
        [name, "on"] => (*name, true),
        [name, "off"] => (*name, false),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let Some(store) = store() else {
        eprintln!("bta-service: changing protection settings needs administrator rights.");
        return ExitCode::from(5);
    };
    let file = store.join("protection.json");
    let app = data.join("settings.json");
    let mut s = read(&file).or_else(|| read(&app)).unwrap_or_default();
    match name {
        "developer-mode" => s.developer_mode = on,
        "shield" => s.shield = on,
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    }
    // The app's file first: the service reads the protected copy first, so it never sees the
    // new protected copy next to the old app file, which would undo the change.
    let written = update_app_settings(&app, s).and_then(|()| serde_json::to_vec(&s).map_err(std::io::Error::other).and_then(|bytes| write_atomically(&file, &bytes)));
    match written {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("bta-service: can't save the protection settings: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("bta-protection-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn set(path: &Path, developer_mode: bool, shield: bool) {
        update_app_settings(path, Settings { developer_mode, shield }).unwrap();
    }

    #[test]
    fn the_app_file_can_only_strengthen_protection() {
        let (store, data) = (dir("store"), dir("data"));
        set(&data.join("settings.json"), false, true);
        let p = Protection::load(Some(&store), &data);
        assert_eq!(p.get(), Settings { developer_mode: false, shield: true });
        set(&data.join("settings.json"), true, false);
        assert!(!p.refresh(), "weakening through settings.json must be ignored");
        assert_eq!(p.get(), Settings { developer_mode: false, shield: true });
        fs::write(store.join("protection.json"), br#"{"developerMode":true,"shield":false}"#).unwrap();
        assert!(p.refresh());
        assert_eq!(p.get(), Settings { developer_mode: true, shield: false });
        set(&data.join("settings.json"), false, true);
        assert!(p.refresh());
        assert_eq!(p.get(), Settings { developer_mode: false, shield: true });
        let _ = fs::remove_dir_all(store);
        let _ = fs::remove_dir_all(data);
    }

    #[test]
    fn keeps_the_apps_other_settings() {
        let data = dir("other");
        let path = data.join("settings.json");
        fs::write(&path, br#"{"keepRunning":false,"abuseKey":"k","developerMode":false}"#).unwrap();
        set(&path, true, false);
        let v: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!((v["keepRunning"].as_bool(), v["abuseKey"].as_str(), v["developerMode"].as_bool(), v["shield"].as_bool()), (Some(false), Some("k"), Some(true), Some(false)));
        let _ = fs::remove_dir_all(data);
    }
}
