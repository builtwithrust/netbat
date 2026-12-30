use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum HostStatus {
    Alive,
    Warn,
    Dead,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ScanProfile {
    Fast,
    Standard,
    Full,
}

impl ScanProfile {
    pub fn as_str(&self) -> &'static str {
        match self {
            ScanProfile::Fast => "Fast Discovery",
            ScanProfile::Standard => "Standard LAN",
            ScanProfile::Full => "Full Audit",
        }
    }

    pub fn ports(&self) -> Vec<u16> {
        match self {
            ScanProfile::Fast => vec![],
            ScanProfile::Standard => vec![
                21, 22, 23, 53, 80, 135, 139, 443, 445, 554, 631, 3389, 5000, 5001, 8006, 8080,
                8291, 8443, 9100,
            ],
            ScanProfile::Full => vec![
                21, 22, 23, 25, 53, 80, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465, 515, 548,
                554, 587, 631, 636, 873, 993, 995, 1433, 1521, 1883, 2049, 2181, 2375, 3000, 3128,
                3268, 3306, 3389, 4443, 5000, 5001, 5060, 5432, 5672, 5900, 5985, 5986, 6379, 6443,
                7001, 8000, 8006, 8008, 8080, 8081, 8291, 8443, 8888, 9000, 9090, 9100, 9200, 9443,
                10000, 11211, 27017,
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortResult {
    pub port: u16,
    pub proto: String,
    pub service: String,
    pub latency: f64,
    pub banner: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareInfo {
    pub kind: String,
    pub path: String,
    pub desc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostRecord {
    pub ip: String,
    pub hostname: String,
    pub status: HostStatus,
    pub latency: Option<f64>,
    pub ttl: Option<u8>,
    pub mac: String,
    pub vendor: String,
    pub os: String,
    pub netbios: String,
    pub group: String,
    pub favorite: bool,
    pub is_new: bool,
    pub last_seen: String,
    pub notes: String,
    pub ports: Vec<PortResult>,
    pub shares: Vec<ShareInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdapterInfo {
    pub name: String,
    pub description: String,
    pub ip: String,
    pub prefix_len: u8,
    pub cidr: String,
    pub broadcast: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanRequest {
    pub target: String,
    pub profile: ScanProfile,
    pub include_dead: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortScanRequest {
    pub target: String,
    pub port_spec: String,
    pub tcp: bool,
    pub udp: bool,
    pub grab_banners: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanProgressEvent {
    pub scan_id: String,
    pub scanned: usize,
    pub total: usize,
    pub alive: usize,
    pub open_ports: usize,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanCompleteEvent {
    pub scan_id: String,
    pub target: String,
    pub profile: String,
    pub total: usize,
    pub alive: usize,
    pub open_ports: usize,
    pub elapsed_ms: u64,
    pub aborted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortScanProgressEvent {
    pub scanned: usize,
    pub total: usize,
    pub open_count: usize,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortScanCompleteEvent {
    pub target: String,
    pub total_ports: usize,
    pub open_count: usize,
    pub elapsed_ms: u64,
    pub aborted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FavoriteHost {
    pub ip: String,
    pub mac: String,
    pub hostname: String,
    pub vendor: String,
    pub os: String,
    pub group: String,
    pub notes: String,
    pub last_seen: String,
    pub status: HostStatus,
    pub latency: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanSnapshotMeta {
    pub id: i64,
    pub label: String,
    pub target: String,
    pub profile: String,
    pub alive: usize,
    pub ports: usize,
    pub duration: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanSnapshot {
    pub meta: ScanSnapshotMeta,
    pub hosts: Vec<HostRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DiffKind {
    New,
    Missing,
    Mac,
    Port,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiffEntry {
    pub kind: DiffKind,
    pub ip: String,
    pub host: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppConfig {
    pub max_threads: usize,
    pub icmp_timeout_ms: u64,
    pub tcp_timeout_ms: u64,
    pub warn_latency_ms: f64,
    pub use_arp: bool,
    pub skip_dead_default: bool,
    pub auto_save_snapshot: bool,
    pub resolve_rdns: bool,
    pub resolve_netbios: bool,
    pub lookup_oui: bool,
    pub grab_banners: bool,
    pub enum_smb_shares: bool,
    pub ssh_template: String,
    pub rdp_template: String,
    pub smb_template: String,
    pub ping_template: String,
    pub ui_theme: String,
    pub default_layout: String,
    pub keep_snapshots: usize,
    pub auto_backup: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            max_threads: 64,
            icmp_timeout_ms: 600,
            tcp_timeout_ms: 450,
            warn_latency_ms: 40.0,
            use_arp: true,
            skip_dead_default: true,
            auto_save_snapshot: true,
            resolve_rdns: true,
            resolve_netbios: true,
            lookup_oui: true,
            grab_banners: true,
            enum_smb_shares: true,
            ssh_template: "wt.exe ssh {ip}".to_string(),
            rdp_template: "mstsc.exe /v:{ip}".to_string(),
            smb_template: "explorer.exe \\\\{ip}".to_string(),
            ping_template: "wt.exe ping -t {ip}".to_string(),
            ui_theme: "dark".to_string(),
            default_layout: "split".to_string(),
            keep_snapshots: 30,
            auto_backup: "Weekly".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsPayload {
    pub config: AppConfig,
    pub db_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OuiEntry {
    pub prefix: String,
    pub vendor: String,
}
