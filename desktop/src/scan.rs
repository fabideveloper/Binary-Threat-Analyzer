use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use bta_engine::{Engine, FileResult, Signature, Stats, Summary};
use tauri::{AppHandle, Emitter, Manager};

use crate::processes::Monitor;
use crate::store::{ScanRecord, Store};

#[derive(Default)]
pub struct Scans {
    engine: RwLock<Option<Arc<Engine>>>,
    running: Mutex<Option<Arc<AtomicBool>>>,
}

impl Scans {
    /// The engine with all downloaded threat data, loaded on first use.
    pub fn engine(&self) -> Arc<Engine> {
        if let Some(e) = self.engine.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
            return e.clone();
        }
        let mut slot = self.engine.write().unwrap_or_else(|e| e.into_inner());
        slot.get_or_insert_with(|| Arc::new(Engine::load(&bta_engine::data::default_dir(), false))).clone()
    }

    fn reload(&self) -> Arc<Engine> {
        let engine = Arc::new(Engine::load(&bta_engine::data::default_dir(), false));
        *self.engine.write().unwrap_or_else(|e| e.into_inner()) = Some(engine.clone());
        engine
    }
}

const RUNNABLE: &[&str] = &[".exe", ".com", ".bat", ".cmd", ".lnk", ".scr", ".pif", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".dll", ".cpl"];

/// Expands `%Name%` variables; unknown ones stay as written.
fn expand(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('%') else {
            out.push_str(&rest[start..]);
            return out;
        };
        match std::env::var(&after[..end]).ok().filter(|_| end > 0) {
            Some(value) => {
                out.push_str(&value);
                rest = &after[end + 1..];
            }
            None => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// A program named in a command line as a full path; bare names such as `rundll32.exe` are
/// looked up in System32 the way Windows would find them.
fn locate(candidate: &str) -> Option<String> {
    let c = candidate.trim().trim_matches('"');
    if c.is_empty() {
        return None;
    }
    if c.contains('\\') {
        return Some(crate::util::driver_path(c, ""));
    }
    let base = format!(r"{}\System32\{c}", crate::util::system_root());
    Some([base.clone(), format!("{base}.exe")].into_iter().find(|p| std::path::Path::new(p).is_file()).unwrap_or_else(|| c.to_owned()))
}

/// The file a command line runs, quoted or not, with `%Variables%` expanded. For rundll32
/// and regsvr32 it is the DLL they load, because the host itself is a trusted Windows program.
pub fn exe_of(cmd: &str) -> Option<PathBuf> {
    let cmd = expand(cmd.trim());
    let (program, args) = match cmd.strip_prefix('"') {
        Some(rest) => rest.split_once('"').map_or((rest, ""), |(p, a)| (p, a.trim_start())),
        None => {
            let lower = cmd.to_ascii_lowercase();
            let end = RUNNABLE
                .iter()
                .filter_map(|ext| lower.match_indices(ext).map(|(i, _)| i + ext.len()).find(|&e| lower[e..].chars().next().is_none_or(|c| c.is_whitespace() || c == ',')))
                .min()
                .or_else(|| cmd.find(char::is_whitespace))
                .unwrap_or(cmd.len());
            (&cmd[..end], cmd[end..].trim_start())
        }
    };
    let program = locate(program)?;
    let host = program.rsplit('\\').next().unwrap_or(&program).to_ascii_lowercase();
    let library = match host.as_str() {
        "rundll32.exe" | "rundll32" => args.split(',').next(),
        "regsvr32.exe" | "regsvr32" => args.split_whitespace().rev().find(|a| !a.starts_with(['/', '-'])),
        _ => None,
    };
    let library = library.and_then(locate).filter(|l| std::path::Path::new(l).is_file());
    Some(PathBuf::from(library.unwrap_or(program)))
}

/// The places malware usually starts from: running programs, startup entries, and the
/// folders downloads and temporary files land in.
fn quick_roots(monitor: &Monitor) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Some(sys) = monitor.sys.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        roots.extend(sys.processes().values().filter_map(|p| p.exe().map(PathBuf::from)));
    }
    roots.extend(crate::autostart::entries().iter().filter_map(|a| exe_of(&a.cmd)));
    let env = |k: &str| std::env::var(k).ok().map(PathBuf::from);
    if let Some(home) = env("USERPROFILE") {
        roots.push(home.join("Downloads"));
        roots.push(home.join("Desktop"));
    }
    roots.extend(env("TEMP"));
    if let Some(appdata) = env("APPDATA") {
        roots.push(appdata.join("Microsoft\\Windows\\Start Menu\\Programs\\Startup"));
    }
    if let Some(data) = env("ProgramData") {
        roots.push(data.join("Microsoft\\Windows\\Start Menu\\Programs\\StartUp"));
    }
    let mut seen = HashSet::new();
    roots.retain(|p| seen.insert(p.to_string_lossy().to_lowercase()));
    roots
}

pub(crate) fn fixed_drives() -> Vec<PathBuf> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    let mask = unsafe { GetLogicalDrives() };
    (0..26u8)
        .filter(|i| mask & (1 << i) != 0)
        .map(|i| format!("{}:\\", (b'A' + i) as char))
        .filter(|root| unsafe { GetDriveTypeW(crate::util::wide(root).as_ptr()) } == 3)
        .map(PathBuf::from)
        .collect()
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn describe(label: &str, s: &Summary) -> (String, String, &'static str) {
    let found = s.detections.len() as u64;
    let title = if s.cancelled {
        format!("{label} stopped")
    } else if found > 0 {
        format!("{label} found {}", plural(found, "threat", "threats"))
    } else {
        format!("{label} found nothing")
    };
    let secs = s.seconds.round() as u64;
    let time = if secs >= 60 { format!("{} min {} s", secs / 60, secs % 60) } else { format!("{secs} s") };
    let detail = format!("{} checked, {} skipped, in {time}", plural(s.scanned, "file", "files"), s.skipped);
    (title, detail, if found > 0 { "danger" } else if s.cancelled { "warn" } else { "ok" })
}

#[tauri::command]
pub fn scan_start(kind: String, path: Option<String>, app: AppHandle, scans: tauri::State<'_, Scans>, monitor: tauri::State<'_, Monitor>) -> Result<(), String> {
    let (label, roots) = match kind.as_str() {
        "quick" => ("Quick scan".to_owned(), quick_roots(&monitor)),
        "full" => ("Full scan".to_owned(), fixed_drives()),
        "custom" => {
            let path = path.filter(|p| !p.is_empty()).ok_or("Pick a file or folder to scan.")?;
            let name = path.rsplit('\\').find(|s| !s.is_empty()).unwrap_or(&path).to_owned();
            (format!("Scan of {name}"), vec![PathBuf::from(path)])
        }
        _ => return Err("Unknown scan kind.".into()),
    };
    let cancel = Arc::new(AtomicBool::new(false));
    {
        let mut running = scans.running.lock().unwrap_or_else(|e| e.into_inner());
        if running.is_some() {
            return Err("A scan is already running.".into());
        }
        *running = Some(cancel.clone());
    }
    let engine = scans.engine();
    std::thread::spawn(move || {
        let summary = engine.scan(&roots, &crate::quarantine::skip_dirs(), &cancel, &|p| {
            let _ = app.emit("scan-progress", p);
        });
        let (title, detail, tone) = describe(&label, &summary);
        let record = ScanRecord { kind, roots: roots.iter().map(|r| r.display().to_string()).collect(), summary };
        let entry = app.state::<Store>().record("scan", title, detail, tone, false, Some(record));
        *app.state::<Scans>().running.lock().unwrap_or_else(|e| e.into_inner()) = None;
        let _ = app.emit("scan-done", &entry);
    });
    Ok(())
}

#[tauri::command]
pub fn scan_cancel(scans: tauri::State<'_, Scans>) {
    if let Some(flag) = scans.running.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        flag.store(true, Ordering::Relaxed);
    }
}

#[tauri::command]
pub async fn scan_file(path: String, scans: tauri::State<'_, Scans>) -> Result<FileResult, String> {
    let engine = scans.engine();
    tauri::async_runtime::spawn_blocking(move || engine.scan_file(std::path::Path::new(&path))).await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn file_signature(path: String, scans: tauri::State<'_, Scans>) -> Result<Signature, String> {
    let engine = scans.engine();
    tauri::async_runtime::spawn_blocking(move || engine.signature(&path)).await.map_err(|e| e.to_string())
}

#[tauri::command]
pub fn clear_scan_cache(scans: tauri::State<'_, Scans>) {
    scans.engine().clear_cache();
}

#[tauri::command]
pub fn engine_info() -> serde_json::Value {
    serde_json::json!({ "engine": bta_engine::VERSION, "rules": bta_engine::RULES_VERSION })
}

#[tauri::command]
pub async fn threat_data(app: AppHandle) -> Result<Stats, String> {
    tauri::async_runtime::spawn_blocking(move || app.state::<Scans>().engine().stats().clone()).await.map_err(|e| e.to_string())
}

/// Downloads fresh rules (and MalwareBazaar hashes when a key is saved), then reloads
/// the engine. Only BTA's own data folder is written.
#[tauri::command]
pub async fn update_threat_data(app: AppHandle) -> Result<Stats, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let dir = bta_engine::data::default_dir();
        let forge = bta_engine::update::yara_forge(&dir)?;
        let key = app.state::<Store>().settings().abuse_key;
        let hashes = if key.is_empty() { None } else { Some(bta_engine::update::malwarebazaar_recent(&dir, &key)) };
        let stats = app.state::<Scans>().reload().stats().clone();
        let mut detail = format!("{} rules from YARA Forge", forge.count);
        match hashes {
            Some(Ok(s)) => detail.push_str(&format!(", {} known-malware hashes from MalwareBazaar", s.count)),
            Some(Err(e)) => detail.push_str(&format!(". MalwareBazaar failed: {e}")),
            None => {}
        }
        app.state::<Store>().record("update", "Threat data updated".into(), detail, "ok", false, None);
        Ok(stats)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg(test)]
mod tests {
    use super::exe_of;

    #[test]
    fn finds_the_program_a_command_runs() {
        let windows = crate::util::system_root().to_lowercase();
        let program = |cmd: &str| exe_of(cmd).map(|p| p.display().to_string().to_lowercase());
        assert_eq!(program(r#""C:\Program Files\App\app.exe" --flag"#).as_deref(), Some(r"c:\program files\app\app.exe"));
        assert_eq!(program(r"C:\Program Files\My App\run.exe /quiet").as_deref(), Some(r"c:\program files\my app\run.exe"));
        assert_eq!(program(r"C:\my.executables\app.exe -a").as_deref(), Some(r"c:\my.executables\app.exe"));
        assert_eq!(program(r"%SystemRoot%\system32\svchost.exe -k netsvcs"), Some(format!(r"{windows}\system32\svchost.exe")));
        assert_eq!(program("rundll32.exe"), Some(format!(r"{windows}\system32\rundll32.exe")));
        assert_eq!(program(&format!(r"rundll32.exe {windows}\system32\shell32.dll,Control_RunDLL")), Some(format!(r"{windows}\system32\shell32.dll")));
        assert_eq!(program(r"rundll32.exe C:\no\such.dll,Run"), Some(format!(r"{windows}\system32\rundll32.exe")));
        assert_eq!(program("  "), None);
    }
}
