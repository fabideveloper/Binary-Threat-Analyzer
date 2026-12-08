use std::sync::Mutex;

use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, Wry};

use crate::store::Store;

/// The tray icon and the menu item that mirrors Live watch, kept so both can follow
/// changes made from the main window.
#[derive(Default)]
pub struct Tray {
    icon: Mutex<Option<TrayIcon>>,
    live: Mutex<Option<CheckMenuItem<Wry>>>,
}

pub fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

fn tooltip(app: &AppHandle) -> String {
    let on = app.state::<crate::live::Live>().enabled();
    format!("Binary Threat Analyzer\nLive watch {}", if on { "on" } else { "off" })
}

pub fn create(app: &AppHandle) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "Open Binary Threat Analyzer", true, None::<&str>)?;
    let live = CheckMenuItem::with_id(app, "live", "Live watch", true, app.state::<crate::live::Live>().enabled(), None::<&str>)?;
    let quick = MenuItem::with_id(app, "quick", "Quick scan", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &PredefinedMenuItem::separator(app)?, &live, &quick, &PredefinedMenuItem::separator(app)?, &quit])?;
    let mut builder = TrayIconBuilder::with_id("bta").tooltip(tooltip(app)).menu(&menu).show_menu_on_left_click(false);
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    let icon = builder
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => show_main(app),
            "live" => crate::live::set_enabled(app, !app.state::<crate::live::Live>().enabled()),
            "quick" => {
                show_main(app);
                let _ = app.emit("notification-action", "scan:quick");
            }
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                show_main(tray.app_handle());
            }
        })
        .build(app)?;
    let tray = app.state::<Tray>();
    *tray.icon.lock().unwrap_or_else(|e| e.into_inner()) = Some(icon);
    *tray.live.lock().unwrap_or_else(|e| e.into_inner()) = Some(live);
    Ok(())
}

#[tauri::command]
pub fn quit_app(app: AppHandle) {
    app.exit(0);
}

/// Updates the check mark and tooltip after Live watch is switched on or off.
pub fn refresh(app: &AppHandle) {
    let tray = app.state::<Tray>();
    if let Some(item) = tray.live.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        let _ = item.set_checked(app.state::<crate::live::Live>().enabled());
    }
    if let Some(icon) = tray.icon.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        let _ = icon.set_tooltip(Some(tooltip(app)));
    }
}

/// Closing the main window hides it to the tray (when that setting is on); the first
/// time, a notification explains where BTA went.
pub fn on_close(window: &tauri::Window, api: &tauri::CloseRequestApi) {
    if window.label() != "main" {
        return;
    }
    let app = window.app_handle();
    let store = app.state::<Store>();
    if !store.settings().keep_running {
        return;
    }
    api.prevent_close();
    let _ = window.hide();
    if !store.settings().tray_hint_shown {
        store.set_tray_hint_shown();
        crate::toast::show(app, "Binary Threat Analyzer is still running", "Live watch keeps checking new programs and files. Open BTA or quit it from the tray icon.", "Tray", "go:home", &[]);
    }
}
