use std::path::Path;

use anyhow::Result;
use chrono::Local;
use parking_lot::Mutex;
use netbat_core::{
    FavoriteHost, HostRecord, HostStatus, PortResult, ScanSnapshot, ScanSnapshotMeta, ShareInfo,
};
use rusqlite::{params, Connection};

use crate::paths::NetBatPaths;

pub struct NetBatDatabase {
    conn: Mutex<Connection>,
}

impl NetBatDatabase {
    pub fn open_default() -> Result<Self> {
        let path = NetBatPaths::get_database_path();
        Self::open(&path)
    }

    pub fn open(path: &Path) -> Result<Self> {
        NetBatPaths::ensure_parent(path);
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        Self::init_schema(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn init_schema(conn: &Connection) -> Result<()> {
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS favorites (
                ip TEXT PRIMARY KEY,
                mac TEXT NOT NULL DEFAULT '—',
                hostname TEXT NOT NULL DEFAULT '—',
                vendor TEXT NOT NULL DEFAULT 'Unknown',
                os_hint TEXT NOT NULL DEFAULT '—',
                group_name TEXT NOT NULL DEFAULT 'Workstations',
                notes TEXT NOT NULL DEFAULT '',
                last_seen TEXT NOT NULL DEFAULT 'Never',
                status TEXT NOT NULL DEFAULT 'dead',
                latency REAL
            );

            CREATE TABLE IF NOT EXISTS scan_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                label TEXT NOT NULL,
                target TEXT NOT NULL,
                profile TEXT NOT NULL,
                alive_count INTEGER NOT NULL,
                ports_count INTEGER NOT NULL,
                duration TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS scan_hosts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id INTEGER NOT NULL REFERENCES scan_sessions(id) ON DELETE CASCADE,
                ip TEXT NOT NULL,
                hostname TEXT NOT NULL,
                status TEXT NOT NULL,
                latency REAL,
                ttl INTEGER,
                mac TEXT NOT NULL,
                vendor TEXT NOT NULL,
                os_hint TEXT NOT NULL,
                netbios TEXT NOT NULL,
                ports_json TEXT NOT NULL DEFAULT '[]',
                shares_json TEXT NOT NULL DEFAULT '[]'
            );

            CREATE INDEX IF NOT EXISTS idx_scan_hosts_session ON scan_hosts(session_id);
            ",
        )?;
        Ok(())
    }

    // ==================== FAVORITES ====================

    pub fn list_favorites(&self) -> Result<Vec<FavoriteHost>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT ip, mac, hostname, vendor, os_hint, group_name, notes, last_seen, status, latency
             FROM favorites ORDER BY ip ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let status_s: String = row.get(8)?;
            let status = match status_s.as_str() {
                "alive" => HostStatus::Alive,
                "warn" => HostStatus::Warn,
                _ => HostStatus::Dead,
            };
            Ok(FavoriteHost {
                ip: row.get(0)?,
                mac: row.get(1)?,
                hostname: row.get(2)?,
                vendor: row.get(3)?,
                os: row.get(4)?,
                group: row.get(5)?,
                notes: row.get(6)?,
                last_seen: row.get(7)?,
                status,
                latency: row.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn favorite_ips(&self) -> Result<std::collections::HashSet<String>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare("SELECT ip FROM favorites")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut set = std::collections::HashSet::new();
        for r in rows {
            set.insert(r?);
        }
        Ok(set)
    }

    pub fn upsert_favorite(&self, fav: &FavoriteHost) -> Result<()> {
        let conn = self.conn.lock();
        let status_s = match fav.status {
            HostStatus::Alive => "alive",
            HostStatus::Warn => "warn",
            HostStatus::Dead => "dead",
        };
        conn.execute(
            "INSERT INTO favorites (ip, mac, hostname, vendor, os_hint, group_name, notes, last_seen, status, latency)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(ip) DO UPDATE SET
               mac = excluded.mac,
               hostname = excluded.hostname,
               vendor = excluded.vendor,
               os_hint = excluded.os_hint,
               group_name = excluded.group_name,
               notes = excluded.notes,
               last_seen = excluded.last_seen,
               status = excluded.status,
               latency = excluded.latency",
            params![
                fav.ip,
                fav.mac,
                fav.hostname,
                fav.vendor,
                fav.os,
                fav.group,
                fav.notes,
                fav.last_seen,
                status_s,
                fav.latency
            ],
        )?;
        Ok(())
    }

    pub fn delete_favorite(&self, ip: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM favorites WHERE ip = ?1", params![ip])?;
        Ok(())
    }

    // ==================== HISTORY SNAPSHOTS ====================

    pub fn save_snapshot(
        &self,
        label: Option<&str>,
        target: &str,
        profile: &str,
        duration: &str,
        hosts: &[HostRecord],
        keep_limit: usize,
    ) -> Result<i64> {
        let now = Local::now();
        let created_at = now.to_rfc3339();
        let display_label = label
            .map(ToString::to_string)
            .unwrap_or_else(|| now.format("%b %d, %H:%M").to_string());

        let alive_hosts: Vec<&HostRecord> = hosts
            .iter()
            .filter(|h| h.status != HostStatus::Dead)
            .collect();
        let alive_count = alive_hosts.len();
        let ports_count: usize = alive_hosts.iter().map(|h| h.ports.len()).sum();

        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO scan_sessions (label, target, profile, alive_count, ports_count, duration, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                display_label,
                target,
                profile,
                alive_count as i64,
                ports_count as i64,
                duration,
                created_at
            ],
        )?;
        let session_id = tx.last_insert_rowid();

        {
            let mut stmt = tx.prepare(
                "INSERT INTO scan_hosts (session_id, ip, hostname, status, latency, ttl, mac, vendor, os_hint, netbios, ports_json, shares_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            )?;
            for h in &alive_hosts {
                let st = match h.status {
                    HostStatus::Alive => "alive",
                    HostStatus::Warn => "warn",
                    HostStatus::Dead => "dead",
                };
                let ports_json = serde_json::to_string(&h.ports).unwrap_or_else(|_| "[]".into());
                let shares_json = serde_json::to_string(&h.shares).unwrap_or_else(|_| "[]".into());
                stmt.execute(params![
                    session_id,
                    h.ip,
                    h.hostname,
                    st,
                    h.latency,
                    h.ttl.map(|t| t as i64),
                    h.mac,
                    h.vendor,
                    h.os,
                    h.netbios,
                    ports_json,
                    shares_json
                ])?;
            }
        }

        if keep_limit > 0 {
            tx.execute(
                "DELETE FROM scan_sessions WHERE id NOT IN (
                    SELECT id FROM scan_sessions ORDER BY id DESC LIMIT ?1
                 )",
                params![keep_limit as i64],
            )?;
        }

        tx.commit()?;
        Ok(session_id)
    }

    pub fn list_snapshots(&self) -> Result<Vec<ScanSnapshotMeta>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT id, label, target, profile, alive_count, ports_count, duration, created_at
             FROM scan_sessions ORDER BY id DESC LIMIT 100",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ScanSnapshotMeta {
                id: row.get(0)?,
                label: row.get(1)?,
                target: row.get(2)?,
                profile: row.get(3)?,
                alive: row.get::<_, i64>(4)? as usize,
                ports: row.get::<_, i64>(5)? as usize,
                duration: row.get(6)?,
                created_at: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn load_snapshot(&self, id: i64) -> Result<Option<ScanSnapshot>> {
        let conn = self.conn.lock();
        let meta = match conn.query_row(
            "SELECT id, label, target, profile, alive_count, ports_count, duration, created_at
             FROM scan_sessions WHERE id = ?1",
            params![id],
            |row| {
                Ok(ScanSnapshotMeta {
                    id: row.get(0)?,
                    label: row.get(1)?,
                    target: row.get(2)?,
                    profile: row.get(3)?,
                    alive: row.get::<_, i64>(4)? as usize,
                    ports: row.get::<_, i64>(5)? as usize,
                    duration: row.get(6)?,
                    created_at: row.get(7)?,
                })
            },
        ) {
            Ok(m) => m,
            Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(None),
            Err(e) => return Err(e.into()),
        };

        let mut stmt = conn.prepare(
            "SELECT ip, hostname, status, latency, ttl, mac, vendor, os_hint, netbios, ports_json, shares_json
             FROM scan_hosts WHERE session_id = ?1",
        )?;
        let rows = stmt.query_map(params![id], |row| {
            let st: String = row.get(2)?;
            let status = match st.as_str() {
                "alive" => HostStatus::Alive,
                "warn" => HostStatus::Warn,
                _ => HostStatus::Dead,
            };
            let ttl_i: Option<i64> = row.get(4)?;
            let ports_s: String = row.get(9)?;
            let shares_s: String = row.get(10)?;
            let ports: Vec<PortResult> = serde_json::from_str(&ports_s).unwrap_or_default();
            let shares: Vec<ShareInfo> = serde_json::from_str(&shares_s).unwrap_or_default();
            Ok(HostRecord {
                ip: row.get(0)?,
                hostname: row.get(1)?,
                status,
                latency: row.get(3)?,
                ttl: ttl_i.map(|v| v as u8),
                mac: row.get(5)?,
                vendor: row.get(6)?,
                os: row.get(7)?,
                netbios: row.get(8)?,
                group: "—".to_string(),
                favorite: false,
                is_new: false,
                last_seen: meta.label.clone(),
                notes: String::new(),
                ports,
                shares,
            })
        })?;
        let mut hosts = Vec::new();
        for r in rows {
            hosts.push(r?);
        }
        Ok(Some(ScanSnapshot { meta, hosts }))
    }

    pub fn previous_snapshot_for_target(
        &self,
        target: &str,
        before_id: Option<i64>,
    ) -> Result<Option<ScanSnapshot>> {
        let prev_id: Option<i64> = {
            let conn = self.conn.lock();
            if let Some(bid) = before_id {
                conn.query_row(
                    "SELECT id FROM scan_sessions WHERE target = ?1 AND id < ?2 ORDER BY id DESC LIMIT 1",
                    params![target, bid],
                    |row| row.get(0),
                )
                .ok()
            } else {
                conn.query_row(
                    "SELECT id FROM scan_sessions WHERE target = ?1 ORDER BY id DESC LIMIT 1",
                    params![target],
                    |row| row.get(0),
                )
                .ok()
            }
        };
        match prev_id {
            Some(id) => self.load_snapshot(id),
            None => Ok(None),
        }
    }
}
