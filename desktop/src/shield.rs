//! The app's side of the ransomware shield: its status as the service reports it, in counts
//! only, and the shield test. The test lets bta-sim, BTA's ransomware stand-in, loose on
//! fake files in BTA's own test folder and measures how many it scrambles before the service
//! catches it.

use std::fs;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use bta_protocol::{LiveEvent, ShieldStatus};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};

use crate::live::Live;
use crate::store::{self, Store};

const MARKER: &str = "bta-sim-target.txt";
const MARK: &str = ".bta-sim";
const FILES: usize = 40;
/// Files per second. Real ransomware is much faster; at this pace the count shows how long
/// BTA takes to react.
const RATE: &str = "10";
const TIMEOUT: Duration = Duration::from_secs(40);
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Default)]
pub struct Shield {
    status: Mutex<Option<ShieldStatus>>,
    hits: Mutex<Vec<Hit>>,
    hit: Condvar,
    testing: AtomicBool,
}

struct Hit {
    pid: u32,
    test: bool,
}

impl Shield {
    pub fn set_status(&self, status: Option<ShieldStatus>) {
        *self.status.lock().unwrap_or_else(|e| e.into_inner()) = status;
    }

    pub fn status(&self) -> Option<ShieldStatus> {
        self.status.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Notes the service's bait alerts, for a shield test waiting on one.
    pub fn on_event(&self, e: &LiveEvent) {
        if !e.rule.as_ref().is_some_and(|r| r.id == "BTA-B01") {
            return;
        }
        let pid = e.actor.as_ref().map(|a| a.pid).unwrap_or_default();
        self.hits.lock().unwrap_or_else(|e| e.into_inner()).push(Hit { pid, test: e.detail.contains("shield test") });
        self.hit.notify_all();
    }
}

pub fn changed(app: &AppHandle, status: Option<ShieldStatus>) {
    app.state::<Shield>().set_status(status.clone());
    let _ = app.emit("shield-status", status);
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestResult {
    pub detected: bool,
    pub files: usize,
    pub changed: usize,
    pub ms: u64,
    pub simulated: bool,
    pub message: String,
}

#[tauri::command]
pub fn shield_status(app: AppHandle) -> Option<ShieldStatus> {
    app.state::<Shield>().status()
}

/// Runs bta-sim on fake files in BTA's test folder, where the shield keeps test bait, and
/// reports how far it got before the service caught it.
#[tauri::command]
pub async fn shield_test(app: AppHandle) -> Result<TestResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let shield = app.state::<Shield>();
        if !app.state::<Live>().service() {
            return Err("Start the BTA service first: it is what watches the bait files.".to_owned());
        }
        let status = shield.status().unwrap_or_default();
        if !status.enabled {
            return Err("Turn the shield on first.".to_owned());
        }
        if status.test == 0 {
            return Err("The shield is still planting bait in its test folder. Try again in a few seconds.".to_owned());
        }
        let exe = std::env::current_exe().map_err(|e| e.to_string())?.with_file_name("bta-sim.exe");
        if !exe.is_file() {
            return Err(format!("{} is missing. Build it with: cargo build --release -p bta-sim", exe.display()));
        }
        if shield.testing.swap(true, Ordering::SeqCst) {
            return Err("A shield test is already running.".to_owned());
        }
        let result = run(&shield, &exe, app.state::<Store>().developer_mode());
        shield.testing.store(false, Ordering::SeqCst);
        let result = result?;
        let tone = if result.detected { "ok" } else { "danger" };
        let title = if result.detected { format!("Shield test: caught after {} of {} files", result.changed, result.files) } else { "Shield test: not caught".to_owned() };
        app.state::<Store>().record("shield", title, result.message.clone(), tone, result.simulated, None);
        Ok(result)
    })
    .await
    .map_err(|e| e.to_string())?
}

fn run(shield: &Shield, exe: &Path, simulated: bool) -> Result<TestResult, String> {
    let dir = store::data_dir().join("Test").join("Shield");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let names = fake_files(&dir)?;
    let token = format!("{}{}", store::random_id(), store::random_id());
    fs::write(dir.join(MARKER), &token).map_err(|e| e.to_string())?;
    shield.hits.lock().unwrap_or_else(|e| e.into_inner()).clear();
    let started = Instant::now();
    let mut child = match Command::new(exe)
        .arg("--folder")
        .arg(&dir)
        .args(["--token", &token, "--rate", RATE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            clean_up(&dir, &names);
            return Err(format!("bta-sim didn't start: {e}"));
        }
    };
    let pid = child.id();
    let mut caught: Option<(Duration, usize)> = None;
    let mut ended: Option<Instant> = None;
    while caught.is_none() && started.elapsed() < TIMEOUT && ended.is_none_or(|t| t.elapsed() < Duration::from_secs(3)) {
        let hits = shield.hits.lock().unwrap_or_else(|e| e.into_inner());
        let hits = shield.hit.wait_timeout(hits, Duration::from_millis(100)).unwrap_or_else(|e| e.into_inner()).0;
        if hits.iter().any(|h| h.pid == pid || h.test) {
            caught = Some((started.elapsed(), scrambled(&dir, &names)));
        }
        drop(hits);
        if ended.is_none() && child.try_wait().ok().flatten().is_some() {
            ended = Some(Instant::now());
        }
    }
    let paused = caught.is_some() && !simulated && {
        std::thread::sleep(Duration::from_millis(800));
        caught.is_some_and(|(_, n)| scrambled(&dir, &names) == n)
    };
    let _ = child.kill();
    let _ = child.wait();
    let total = scrambled(&dir, &names);
    clean_up(&dir, &names);
    let secs = |d: Duration| format!("{:.1} s", d.as_secs_f64());
    let (detected, changed, ms, message) = match caught {
        Some((after, n)) => {
            let how = if simulated {
                "Developer mode is on, so BTA only said it would pause it, and the test stopped it instead."
            } else if paused {
                "BTA paused it there."
            } else {
                "BTA alerted, but bta-sim kept going until the test stopped it."
            };
            (true, n, after.as_millis() as u64, format!("BTA caught bta-sim {} into the attack, after it had scrambled {n} of {FILES} files. {how}", secs(after)))
        }
        None => (
            false,
            total,
            started.elapsed().as_millis() as u64,
            format!("BTA didn't catch bta-sim: it scrambled {total} of {FILES} files. Check that the service is running and the shield is on."),
        ),
    };
    Ok(TestResult { detected, files: FILES, changed, ms, simulated, message })
}

/// Fake documents for bta-sim to scramble. Their names can't be mistaken for bait.
fn fake_files(dir: &Path) -> Result<Vec<String>, String> {
    const KINDS: &[&str] = &["Notes", "Invoice", "Letter", "Report", "Budget", "Recipe", "Minutes", "Plan"];
    let mut names = Vec::with_capacity(FILES);
    for i in 0..FILES {
        let name = format!("Test file {:02} - {}.txt", i + 1, KINDS[i % KINDS.len()]);
        let line = format!("This is test file {} for BTA's shield test. It is deleted when the test ends.\r\n", i + 1);
        let path = dir.join(&name);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(dir.join(format!("{name}{MARK}")));
        fs::write(&path, line.repeat(24)).map_err(|e| e.to_string())?;
        names.push(name);
    }
    Ok(names)
}

fn scrambled(dir: &Path, names: &[String]) -> usize {
    names.iter().filter(|n| dir.join(format!("{n}{MARK}")).exists()).count()
}

fn clean_up(dir: &Path, names: &[String]) {
    for n in names {
        let _ = fs::remove_file(dir.join(n));
        let _ = fs::remove_file(dir.join(format!("{n}{MARK}")));
    }
    let _ = fs::remove_file(dir.join(MARKER));
}
