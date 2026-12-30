//! Result types for the network tools (adapters, ARP, routes, connections, Wi-Fi, DNS,
//! traceroute, TLS, HTTP, WHOIS). Shared between the scanner crate and the Tauri IPC layer.

use serde::{Deserialize, Serialize};

/// Local IPv4 adapter with gateway / DNS / DHCP details.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdapterDetail {
    pub name: String,
    pub description: String,
    pub if_index: u32,
    pub mac: String,
    /// Addresses in `ip/prefix` form.
    pub ipv4: Vec<String>,
    pub gateways: Vec<String>,
    pub dns_servers: Vec<String>,
    pub dhcp_enabled: bool,
    pub dhcp_server: Option<String>,
    pub lease_obtained: Option<String>,
    pub lease_expires: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArpEntry {
    pub ip: String,
    pub mac: String,
    pub interface: String,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteEntry {
    pub destination: String,
    pub prefix_len: u8,
    pub next_hop: String,
    pub interface: String,
    pub metric: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionEntry {
    pub protocol: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub local: String,
    pub remote: String,
    pub state: String,
    pub pid: u32,
    pub process: String,
    pub process_path: String,
    /// ISO 3166-1 alpha-2 country of the remote IPv4 address (empty if unknown or not applicable).
    pub remote_country: String,
    /// "local" (loopback), "lan" (private / link-local), or empty for public and unspecified addresses.
    pub remote_scope: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WifiNetwork {
    pub ssid: String,
    pub signal_percent: u32,
    pub secured: bool,
    pub connected: bool,
    pub interface: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsRecord {
    pub name: String,
    pub rtype: String,
    pub ttl: u32,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceHop {
    pub hop: u32,
    pub ip: Option<String>,
    pub rtt_ms: Option<f64>,
    pub status: String,
    pub reached: bool,
}

/// One ICMP echo sample for the live ping graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PingSample {
    pub ip: String,
    pub alive: bool,
    pub rtt_ms: Option<f64>,
    pub ttl: Option<u8>,
    /// ISO 3166-1 alpha-2 country of the resolved address (empty for local, LAN, or unknown).
    pub country: String,
    /// "local", "lan", or empty (see `netbat_core::remote_scope`).
    pub scope: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertInfo {
    pub host: String,
    pub port: u16,
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub not_before: String,
    pub not_after: String,
    pub days_left: i64,
    pub sans: Vec<String>,
    pub self_signed: bool,
    /// True when a normal, validated TLS handshake succeeded.
    pub trusted: bool,
    pub trust_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeaderPair {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpHop {
    pub url: String,
    pub status: u16,
    pub status_line: String,
    pub headers: Vec<HeaderPair>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WhoisResult {
    pub query: String,
    pub server: String,
    pub text: String,
}
