#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod accounts;
mod autostart;
mod boot;
mod detail;
mod files;
mod inspect;
mod live;
mod processes;
mod quarantine;
mod scan;
mod search;
mod service;
mod services;
mod shield;
mod store;
mod system;
mod toast;
mod tray;
mod util;

fn main() {
    let store = store::Store::load();
    let live = live::Live::new(store.settings().live_watch);
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| tray::show_main(app)))
        .manage(processes::Monitor::new())
        .manage(store)
        .manage(scan::Scans::default())
        .manage(search::Searches::default())
        .manage(boot::Boot::default())
        .manage(live)
        .manage(tray::Tray::default())
        .manage(service::Service::default())
        .manage(shield::Shield::default())
        .setup(|app| {
            toast::register();
            boot::start(app.handle());
            live::start(app.handle());
            service::start(app.handle());
            tray::create(app.handle())?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                tray::on_close(window, api);
            }
        })
        .invoke_handler(tauri::generate_handler![
            system::system_info,
            boot::splash_status,
            boot::app_ready,
            boot::boot_state,
            boot::show_main,
            boot::close_splash,
            live::live_status,
            live::set_live_watch,
            toast::test_notification,
            tray::quit_app,
            service::start_service,
            shield::shield_status,
            shield::shield_test,
            store::set_preference,
            processes::list_processes,
            detail::process_detail,
            services::list_services,
            services::list_drivers,
            autostart::list_autostart,
            accounts::list_accounts,
            files::list_dir,
            search::search_files,
            search::cancel_search,
            search::folder_sizes,
            search::cancel_folder_sizes,
            search::signatures,
            search::known_folders,
            inspect::inspect_file,
            scan::scan_start,
            scan::scan_cancel,
            scan::scan_file,
            scan::file_signature,
            scan::clear_scan_cache,
            scan::engine_info,
            scan::threat_data,
            scan::update_threat_data,
            store::set_abuse_key,
            store::get_settings,
            store::set_developer_mode,
            store::list_history,
            store::create_test_file,
            quarantine::list_quarantine,
            quarantine::quarantine_file,
            quarantine::restore_quarantined,
            quarantine::delete_quarantined,
        ])
        .run(tauri::generate_context!())
        .expect("BTA failed to start");
}
