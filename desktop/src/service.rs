//! The app's side of BTA's service: it connects whenever the service runs, shows what the
//! service reports in Live watch, and can start the service through the UAC prompt.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use bta_ipc::{ClientEvent, ClientOptions, PipeClient};
use bta_protocol::{ClientMessage, LiveEvent, ServerMessage};
use tauri::{AppHandle, Emitter, Manager};

use crate::live::{self, Live};

#[derive(Default)]
pub struct Service {
    client: Mutex<Option<PipeClient>>,
    /// The service said it is stopping, so losing it is no alarm.
    stopping: AtomicBool,
}

/// Starts looking for the service. The client keeps retrying in the background, so the
/// service can be started before or after the app.
pub fn start(app: &AppHandle) {
    let handle = app.clone();
    if let Ok(client) = PipeClient::start(ClientOptions::default(), move |event| on_event(&handle, event)) {
        *app.state::<Service>().client.lock().unwrap_or_else(|e| e.into_inner()) = Some(client);
    }
}

fn show(app: &AppHandle, live: &Live, mut event: LiveEvent, alert: bool) {
    if !live.enabled() {
        return;
    }
    event.id = live.take_id();
    if alert {
        live::publish(app, event);
    } else {
        let _ = app.emit("live-event", &event);
    }
}

fn on_event(app: &AppHandle, event: ClientEvent) {
    let live = app.state::<Live>();
    match event {
        ClientEvent::Message(value) => match serde_json::from_value::<ServerMessage>(value) {
            Ok(ServerMessage::Hello { .. }) => {
                app.state::<Service>().stopping.store(false, Ordering::SeqCst);
                live.set_service(true);
                live::emit_status(app);
            }
            Ok(ServerMessage::Event { event }) => {
                app.state::<crate::shield::Shield>().on_event(&event);
                show(app, &live, event, true);
            }
            Ok(ServerMessage::Recent { events }) => {
                for event in events {
                    show(app, &live, event, false);
                }
            }
            Ok(ServerMessage::Status { checked, .. }) => {
                live.set_service_checked(checked);
                live::emit_status(app);
            }
            Ok(ServerMessage::Shield { shield }) => crate::shield::changed(app, Some(shield)),
            Ok(ServerMessage::Protection { developer_mode, shield }) => crate::store::enforced(app, developer_mode, shield),
            Ok(ServerMessage::Stopping) => app.state::<Service>().stopping.store(true, Ordering::SeqCst),
            Err(_) => {}
        },
        ClientEvent::Disconnected(_) if live.service() => {
            live.set_service(false);
            live::emit_status(app);
            crate::shield::changed(app, None);
            if !app.state::<Service>().stopping.swap(false, Ordering::SeqCst) {
                let mut e = LiveEvent::stopped_by_force(
                    "BTA's service went away without saying it was stopping: it was ended by force or it crashed. Until it runs again, only this app's own watch protects the PC.",
                );
                e.id = live.take_id();
                e.source = "app".into();
                live::publish(app, e);
            }
        }
        _ => {}
    }
}

/// Tells the service settings.json changed, so the shield follows at once.
pub fn settings_changed(app: &AppHandle) {
    if let Some(client) = app.state::<Service>().client.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        let _ = client.send(&ClientMessage::Settings);
    }
}

/// Starts `bta-service.exe run` from next to BTA.exe as administrator. Windows shows the UAC
/// prompt; the service then connects by itself.
#[tauri::command]
pub fn start_service(app: AppHandle) -> Result<(), String> {
    if app.state::<Live>().service() {
        return Ok(());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?.with_file_name("bta-service.exe");
    if !exe.is_file() {
        return Err(format!("{} is missing. Build it with: cargo build --release -p bta-service", exe.display()));
    }
    let data = crate::store::data_dir();
    bta_ipc::launch_elevated(&exe, &format!("run --data \"{}\"", data.display()))
}
