use std::fs;
use std::path::PathBuf;

use anyhow::Result;
use netbat_core::AppConfig;

use crate::paths::NetBatPaths;

pub struct ConfigStore;

impl ConfigStore {
    pub fn config_path() -> PathBuf {
        NetBatPaths::get_config_path()
    }

    pub fn load() -> AppConfig {
        let path = Self::config_path();
        match fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str(&text).unwrap_or_default(),
            Err(_) => AppConfig::default(),
        }
    }

    pub fn save(cfg: &AppConfig) -> Result<()> {
        let path = Self::config_path();
        NetBatPaths::ensure_parent(&path);
        let json = serde_json::to_string_pretty(cfg)?;
        fs::write(&path, json)?;
        Ok(())
    }
}
