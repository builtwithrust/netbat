mod commands;
mod state;
mod updates;

use state::AppState;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Before the database opens: after an update the old version may still be closing.
    app_update::finish_update();
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .try_init();

    let app_state = AppState::new().expect("Failed to initialize NetBat storage & state");

    let jobs = app_state.jobs.clone();

    tauri::Builder::default()
        .manage(app_state)
        .setup(move |app| {
            updates::start(app.handle(), jobs);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::list_adapters,
            commands::start_scan,
            commands::stop_scan,
            commands::rescan_host,
            commands::start_port_scan,
            commands::stop_port_scan,
            commands::send_wol,
            commands::launch_tool,
            commands::open_url,
            commands::app_info,
            updates::update_hold,
            updates::update_status,
            updates::update_choose,
            updates::update_action,
            commands::lookup_oui,
            commands::list_favorites,
            commands::upsert_favorite,
            commands::delete_favorite,
            commands::check_favorites,
            commands::list_history,
            commands::get_snapshot_diff,
            commands::save_current_snapshot,
            commands::export_scan_data,
            commands::get_settings,
            commands::save_settings,
            commands::list_adapter_details,
            commands::list_arp_table,
            commands::list_route_table,
            commands::list_tcp_connections,
            commands::kill_process,
            commands::is_elevated,
            commands::close_tcp_connection,
            commands::reveal_process_path,
            commands::list_wifi_networks,
            commands::dns_lookup,
            commands::traceroute,
            commands::ping_host,
            commands::tls_check,
            commands::http_check,
            commands::whois_lookup,
        ])
        .run(tauri::generate_context!())
        .expect("error while running NetBat");
}
