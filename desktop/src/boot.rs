use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};

/// The main window starts hidden while the splash window plays. The main window reports
/// progress and readiness here; the splash shows it once its intro is done.
#[derive(Default)]
pub struct Boot {
    ready: AtomicBool,
    status: Mutex<String>,
}

#[derive(Serialize)]
pub struct BootState {
    ready: bool,
    status: String,
}

fn show(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.set_focus();
    }
}

fn close(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("splash") {
        let _ = w.close();
    }
}

#[tauri::command]
pub fn splash_status(text: String, app: AppHandle, boot: tauri::State<'_, Boot>) {
    *boot.status.lock().unwrap_or_else(|e| e.into_inner()) = text.clone();
    let _ = app.emit_to("splash", "bta-status", text);
}

#[tauri::command]
pub fn app_ready(app: AppHandle, boot: tauri::State<'_, Boot>) {
    boot.ready.store(true, Ordering::Relaxed);
    if app.get_webview_window("splash").is_some() {
        let _ = app.emit_to("splash", "bta-ready", ());
    } else {
        show(&app);
    }
}

#[tauri::command]
pub fn boot_state(boot: tauri::State<'_, Boot>) -> BootState {
    BootState { ready: boot.ready.load(Ordering::Relaxed), status: boot.status.lock().unwrap_or_else(|e| e.into_inner()).clone() }
}

#[tauri::command]
pub fn show_main(app: AppHandle) {
    show(&app);
}

#[tauri::command]
pub fn close_splash(app: AppHandle) {
    close(&app);
}

/// Fits the splash's transparent window to the screen and lets clicks pass through it,
/// and makes sure the main window appears even if the splash never finishes.
pub fn start(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("splash") {
        if let Ok(Some(m)) = w.current_monitor() {
            let scale = m.scale_factor();
            let side = (m.size().width.min(m.size().height) as f64 / scale * 0.9).min(900.0);
            let _ = w.set_size(tauri::LogicalSize::new(side, side));
            let _ = w.center();
        }
        let _ = w.set_ignore_cursor_events(true);
    }
    let app = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(20));
        show(&app);
        close(&app);
    });
}
