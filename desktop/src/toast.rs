use std::sync::Mutex;

use tauri::{AppHandle, Emitter, Manager};
use windows::Data::Xml::Dom::XmlDocument;
use windows::Foundation::TypedEventHandler;
use windows::UI::Notifications::{ToastActivatedEventArgs, ToastNotification, ToastNotificationManager};
use windows::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID;
use windows::core::{HSTRING, IInspectable, Interface};
use winreg::RegKey;
use winreg::enums::HKEY_CURRENT_USER;

use crate::store::{Store, data_dir};

const AUMID: &str = "BTA.BinaryThreatAnalyzer";
const ICON: &[u8] = include_bytes!("../../ui/assets/icon.png");

/// Recent toasts stay referenced so their click handlers stay registered.
static SHOWN: Mutex<Vec<ToastNotification>> = Mutex::new(Vec::new());

/// Gives this unpackaged app a notification identity (name and icon), the way Windows
/// expects for desktop apps without an installer: an AppUserModelID registered under
/// HKCU\Software\Classes\AppUserModelId.
pub fn register() {
    let icon = data_dir().join("app-icon.png");
    if std::fs::read(&icon).ok().as_deref() != Some(ICON) {
        let _ = std::fs::create_dir_all(data_dir());
        let _ = std::fs::write(&icon, ICON);
    }
    if let Ok((key, _)) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(format!("Software\\Classes\\AppUserModelId\\{AUMID}")) {
        let _ = key.set_value("DisplayName", &"Binary Threat Analyzer");
        let _ = key.set_value("IconUri", &icon.display().to_string());
    }
    let _ = unsafe { SetCurrentProcessExplicitAppUserModelID(&HSTRING::from(AUMID)) };
}

fn xml(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

/// Brings the main window forward and passes the clicked action (an "open:…" command)
/// to the UI.
fn activate(app: &AppHandle, args: &str) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
    if !args.is_empty() {
        let _ = app.emit("notification-action", args.to_owned());
    }
}

/// Shows a Windows notification. `launch` runs when the notification itself is clicked;
/// `buttons` are (label, command) pairs.
pub fn show(app: &AppHandle, title: &str, body: &str, attribution: &str, launch: &str, buttons: &[(&str, &str)]) {
    if !app.state::<Store>().settings().notifications {
        return;
    }
    let actions: String = buttons.iter().map(|(label, cmd)| format!(r#"<action content="{}" arguments="{}" activationType="foreground"/>"#, xml(label), xml(cmd))).collect();
    let doc = format!(
        r#"<toast launch="{}" activationType="foreground"><visual><binding template="ToastGeneric"><text>{}</text><text>{}</text><text placement="attribution">{}</text></binding></visual>{}</toast>"#,
        xml(launch),
        xml(title),
        xml(body),
        xml(attribution),
        if actions.is_empty() { String::new() } else { format!("<actions>{actions}</actions>") }
    );
    let shown = (|| -> windows::core::Result<ToastNotification> {
        let xml = XmlDocument::new()?;
        xml.LoadXml(&HSTRING::from(doc))?;
        let toast = ToastNotification::CreateToastNotification(&xml)?;
        let handle = app.clone();
        toast.Activated(&TypedEventHandler::<ToastNotification, IInspectable>::new(move |_, args| {
            let args = args.as_ref().and_then(|a| a.cast::<ToastActivatedEventArgs>().ok()).and_then(|a| a.Arguments().ok()).map(|a| a.to_string_lossy()).unwrap_or_default();
            activate(&handle, &args);
            Ok(())
        }))?;
        ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(AUMID))?.Show(&toast)?;
        Ok(toast)
    })();
    if let Ok(toast) = shown {
        let mut list = SHOWN.lock().unwrap_or_else(|e| e.into_inner());
        list.push(toast);
        if list.len() > 20 {
            list.remove(0);
        }
    }
}

pub fn detection(app: &AppHandle, what: &str, name: &str, path: &str) {
    if path.is_empty() {
        show(app, what, name, "Live watch", "go:live", &[("Open Live watch", "go:live")]);
        return;
    }
    let open = format!("open:file:{path}");
    show(app, &format!("Found: {what}"), &format!("{name}\n{path}"), "Live watch", &open, &[("Inspect", open.as_str()), ("Quarantine…", &format!("quarantine:{path}"))]);
}

#[tauri::command]
pub fn test_notification(app: AppHandle) {
    show(&app, "Notifications work", "This is how Binary Threat Analyzer alerts you when Live watch finds something.", "Test", "go:settings", &[("Open settings", "go:settings")]);
}
