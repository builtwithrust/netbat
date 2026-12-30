//! Updates from inside the app: the commands the window calls, and when NetBat must not restart.
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use netbat_core::Jobs;
use app_update::{Check, Host, Install, Status, Tool, Updater};
use tauri::{AppHandle, Emitter, Manager, State};

/// What only the window knows (see app.js).
#[derive(Default)]
pub struct Screen {
    /// The live route monitor runs: its numbers are only in the window.
    monitoring: AtomicBool,
    /// Hosts, ports or route numbers are shown, which a restart would clear.
    results: AtomicBool,
}

struct NetBat {
    app: AppHandle,
    jobs: Jobs,
    screen: Arc<Screen>,
}

impl Host for NetBat {
    fn changed(&self, status: &Status) {
        let _ = self.app.emit("update-status", status);
    }

    fn working(&self) -> bool {
        self.jobs.active() || self.screen.monitoring.load(Ordering::SeqCst)
    }

    fn unsaved(&self) -> bool {
        self.screen.results.load(Ordering::SeqCst)
    }

    fn close(&self) {
        self.app.exit(0);
    }
}

pub fn start(app: &AppHandle, jobs: Jobs) {
    // The version About and the file details show (tauri.conf.json).
    let version = app.package_info().version.to_string();
    let tool = Tool { id: "netbat", name: "NetBat", version: Box::leak(version.into_boxed_str()) };
    let screen = Arc::new(Screen::default());
    app.manage(screen.clone());
    app.manage(app_update::start(tool, NetBat { app: app.clone(), jobs, screen }));
    app_update::clean_up();
}

#[tauri::command]
pub fn update_hold(screen: State<Arc<Screen>>, monitoring: bool, results: bool) {
    screen.monitoring.store(monitoring, Ordering::SeqCst);
    screen.results.store(results, Ordering::SeqCst);
}

#[tauri::command]
pub fn update_status(updater: State<Updater>) -> Status {
    updater.status()
}

#[tauri::command]
pub fn update_choose(updater: State<Updater>, check: Check, install: Install) {
    updater.choose(check, install);
}

#[tauri::command]
pub fn update_action(updater: State<Updater>, action: &str) {
    match action {
        "check" => updater.check_now(),
        "install" => updater.install(),
        _ => {}
    }
}
