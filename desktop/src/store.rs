use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use bta_engine::Summary;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use windows_sys::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};

const HISTORY_CAP: usize = 500;

/// BTA's own folder (%LOCALAPPDATA%\BTA). It is the only place this app writes to,
/// apart from real quarantine and restore actions with developer mode off.
pub fn data_dir() -> PathBuf {
    PathBuf::from(std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".into())).join("BTA")
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    unsafe { BCryptGenRandom(std::ptr::null_mut(), buf.as_mut_ptr(), n as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    buf
}

pub fn random_id() -> String {
    random_bytes(8).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn read_json<T: DeserializeOwned>(path: &PathBuf) -> Option<T> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

pub fn write_json<T: Serialize>(path: &PathBuf, value: &T) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(value)?)?;
    std::fs::rename(tmp, path)
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub developer_mode: bool,
    pub abuse_key: String,
    pub live_watch: bool,
    pub keep_running: bool,
    pub notifications: bool,
    pub tray_hint_shown: bool,
    /// The service's ransomware shield, with its bait files.
    pub shield: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self { developer_mode: true, abuse_key: String::new(), live_watch: true, keep_running: true, notifications: true, tray_hint_shown: false, shield: true }
    }
}

/// What the UI may see of the settings. The abuse.ch key stays on the Rust side.
#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct SettingsView {
    developer_mode: bool,
    has_abuse_key: bool,
    keep_running: bool,
    notifications: bool,
    shield: bool,
}

impl From<Settings> for SettingsView {
    fn from(s: Settings) -> Self {
        Self { developer_mode: s.developer_mode, has_abuse_key: !s.abuse_key.is_empty(), keep_running: s.keep_running, notifications: s.notifications, shield: s.shield }
    }
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ScanRecord {
    pub kind: String,
    pub roots: Vec<String>,
    pub summary: Summary,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    pub id: String,
    pub time: u64,
    pub kind: String,
    pub title: String,
    pub detail: String,
    pub tone: String,
    pub simulated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan: Option<ScanRecord>,
}

pub struct Store {
    settings: Mutex<Settings>,
    history: Mutex<Vec<Entry>>,
}

impl Store {
    pub fn load() -> Self {
        let dir = data_dir();
        Self {
            settings: Mutex::new(read_json(&dir.join("settings.json")).unwrap_or_default()),
            history: Mutex::new(read_json(&dir.join("history.json")).unwrap_or_default()),
        }
    }

    pub fn settings(&self) -> Settings {
        self.settings.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn developer_mode(&self) -> bool {
        self.settings().developer_mode
    }

    fn change(&self, edit: impl FnOnce(&mut Settings)) -> Settings {
        let mut s = self.settings.lock().unwrap_or_else(|e| e.into_inner());
        edit(&mut s);
        let _ = write_json(&data_dir().join("settings.json"), &*s);
        s.clone()
    }

    pub fn set_developer_mode(&self, on: bool) -> Settings {
        self.change(|s| s.developer_mode = on)
    }

    pub fn set_live_watch(&self, on: bool) -> Settings {
        self.change(|s| s.live_watch = on)
    }

    pub fn set_tray_hint_shown(&self) {
        self.change(|s| s.tray_hint_shown = true);
    }

    pub fn record(&self, kind: &str, title: String, detail: String, tone: &str, simulated: bool, scan: Option<ScanRecord>) -> Entry {
        let entry = Entry { id: random_id(), time: now(), kind: kind.into(), title, detail, tone: tone.into(), simulated, scan };
        let mut list = self.history.lock().unwrap_or_else(|e| e.into_inner());
        list.insert(0, entry.clone());
        list.truncate(HISTORY_CAP);
        let _ = write_json(&data_dir().join("history.json"), &*list);
        entry
    }

    pub fn history(&self) -> Vec<Entry> {
        self.history.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

#[derive(Serialize)]
pub struct Outcome {
    pub simulated: bool,
    pub message: String,
}

#[tauri::command]
pub fn get_settings(store: tauri::State<'_, Store>) -> SettingsView {
    store.settings().into()
}

/// Weakens a protection setting through `bta-service protect`, run as administrator. Windows
/// shows its permission prompt for that, which no program can click for the user, so malware
/// driving this window can't switch protection off either.
fn weaken(setting: &str, value: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?.with_file_name("bta-service.exe");
    if !exe.is_file() {
        return Err(format!("{} is missing. Build it with: cargo build --release -p bta-service", exe.display()));
    }
    let args = format!("protect --data \"{}\" {setting} {value}", data_dir().display());
    match bta_ipc::run_elevated(&exe, &args, std::time::Duration::from_secs(120))? {
        0 => Ok(()),
        code => Err(format!("BTA's service couldn't save the setting (exit code {code}).")),
    }
}

/// The protection settings BTA's service enforces. They win over this app's file, which any
/// program can rewrite; finding that file weaker than the service means something did.
pub fn enforced(app: &tauri::AppHandle, developer_mode: bool, shield: bool) {
    use tauri::{Emitter, Manager};
    let store = app.state::<Store>();
    let mine = store.settings();
    if mine.developer_mode == developer_mode && mine.shield == shield {
        return;
    }
    let weaker = (mine.developer_mode && !developer_mode) || (!mine.shield && shield);
    let view: SettingsView = store.change(|s| (s.developer_mode, s.shield) = (developer_mode, shield)).into();
    if weaker {
        let detail = "BTA's settings file had protection switched off, but not through BTA. The service ignores such changes, and this window now shows what it enforces.";
        store.record("settings", "Protection settings put back".into(), detail.into(), "warn", false, None);
    }
    let _ = app.emit("settings-changed", view);
}

/// Switches for how BTA behaves in the background: "keepRunning" (stay in the tray when
/// the window closes), "notifications" (Windows notifications) and "shield" (the service's
/// ransomware shield). Turning the shield off asks for administrator approval.
#[tauri::command]
pub async fn set_preference(name: String, on: bool, app: tauri::AppHandle) -> Result<SettingsView, String> {
    use tauri::Manager;
    tauri::async_runtime::spawn_blocking(move || {
        let store = app.state::<Store>();
        match name.as_str() {
            "keepRunning" => Ok(store.change(|s| s.keep_running = on).into()),
            "notifications" => Ok(store.change(|s| s.notifications = on).into()),
            "shield" => {
                if !on {
                    weaken("shield", "off")?;
                }
                let settings = store.change(|s| s.shield = on);
                let (title, detail) = if on {
                    ("Ransomware shield turned on", "The service plants bait files and stops any program that scrambles one.")
                } else {
                    ("Ransomware shield turned off", "The service removes its bait files and stops watching for attacks on them.")
                };
                store.record("settings", title.into(), detail.into(), "info", false, None);
                crate::service::settings_changed(&app);
                Ok(settings.into())
            }
            _ => Err("Unknown setting.".into()),
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub fn set_abuse_key(key: String, store: tauri::State<'_, Store>) -> Result<SettingsView, String> {
    let key = key.trim().to_owned();
    if !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err("That doesn't look like an abuse.ch Auth-Key.".into());
    }
    Ok(store.change(|s| s.abuse_key = key).into())
}

/// Turning developer mode on stops BTA from acting on threats, so it asks for administrator
/// approval like switching the shield off.
#[tauri::command]
pub async fn set_developer_mode(on: bool, app: tauri::AppHandle) -> Result<SettingsView, String> {
    use tauri::Manager;
    tauri::async_runtime::spawn_blocking(move || {
        if on {
            weaken("developer-mode", "on")?;
        }
        let store = app.state::<Store>();
        let settings = store.set_developer_mode(on);
        crate::service::settings_changed(&app);
        let (title, detail) = if on {
            ("Developer mode turned on", "Changes are simulated from now on. Nothing on this PC is changed.")
        } else {
            ("Developer mode turned off", "Quarantine and restore now change real files.")
        };
        store.record("settings", title.into(), detail.into(), "info", false, None);
        Ok(settings.into())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub fn list_history(store: tauri::State<'_, Store>) -> Vec<Entry> {
    store.history()
}

/// Writes BTA's harmless test file into BTA's own folder, for testing detections.
#[tauri::command]
pub fn create_test_file(store: tauri::State<'_, Store>) -> Result<String, String> {
    if !store.developer_mode() {
        return Err("Developer tools are only available in developer mode.".into());
    }
    let path = data_dir().join("Test").join("bta-test-file.txt");
    std::fs::create_dir_all(path.parent().unwrap_or(&path)).map_err(|e| e.to_string())?;
    std::fs::write(&path, bta_engine::test_file_contents()).map_err(|e| e.to_string())?;
    Ok(path.display().to_string())
}
