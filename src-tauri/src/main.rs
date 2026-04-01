#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod alerts;
mod analytics;
mod api;
mod capture;
mod discovery;
mod flows;
mod heuristics;
mod inventory;
mod models;
mod parsers;
mod security;
mod speedtest;
mod storage;
mod topology;

fn main() {
    if let Err(error) = security::initialize_advisory_rules() {
        eprintln!("PulseLAN advisory rules initialization warning: {error}");
    }

    tauri::Builder::default()
    .setup(|app| {
        flows::ntopng::start_background_poller(app.handle().clone());
        Ok(())
    })
    .invoke_handler(tauri::generate_handler![
        api::get_app_bootstrap,
        api::refresh_discovery,
        api::run_active_scan,
        api::reload_advisory_rules,
        api::validate_advisory_rules,
        api::save_scan_history,
        api::list_scan_history_entries,
        api::get_scan_history_entry_by_id,
        api::delete_scan_history_entry_by_id,
        api::test_ntopng_connection,
        api::list_ntopng_interfaces,
        api::save_ntopng_config,
        api::get_ntopng_status,
    ])
        .run(tauri::generate_context!())
        .expect("error while running PulseLAN");
}
