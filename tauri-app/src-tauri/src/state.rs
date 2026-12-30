use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use parking_lot::{Mutex, RwLock};
use netbat_core::{AppConfig, HostRecord, Jobs};
use netbat_storage::{ConfigStore, NetBatDatabase};

pub struct AppState {
    pub db: Arc<NetBatDatabase>,
    pub config: RwLock<AppConfig>,
    /// Running scans: an update waits for them.
    pub jobs: Jobs,
    pub active_scan_cancel: Mutex<Option<Arc<AtomicBool>>>,
    pub active_portscan_cancel: Mutex<Option<Arc<AtomicBool>>>,
    pub last_scan_hosts: RwLock<Vec<HostRecord>>,
    pub last_scan_target: RwLock<String>,
    pub last_scan_profile: RwLock<String>,
    pub last_scan_duration: RwLock<String>,
}

impl AppState {
    pub fn new() -> anyhow::Result<Self> {
        let db = Arc::new(NetBatDatabase::open_default()?);
        let config = ConfigStore::load();
        Ok(Self {
            db,
            config: RwLock::new(config),
            jobs: Jobs::default(),
            active_scan_cancel: Mutex::new(None),
            active_portscan_cancel: Mutex::new(None),
            last_scan_hosts: RwLock::new(Vec::new()),
            last_scan_target: RwLock::new(String::new()),
            last_scan_profile: RwLock::new("Standard LAN".into()),
            last_scan_duration: RwLock::new("0.0s".into()),
        })
    }

    pub fn cancel_active_scan(&self) {
        if let Some(flag) = self.active_scan_cancel.lock().take() {
            flag.store(true, Ordering::Relaxed);
        }
    }

    pub fn cancel_active_portscan(&self) {
        if let Some(flag) = self.active_portscan_cancel.lock().take() {
            flag.store(true, Ordering::Relaxed);
        }
    }
}
