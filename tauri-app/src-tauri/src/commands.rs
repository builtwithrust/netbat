use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use chrono::Local;
use netbat_core::{
    diff_host_lists, search_oui, AdapterDetail, AdapterInfo, AppConfig, ArpEntry, CertInfo,
    ConnectionEntry, DiffEntry, DnsRecord, FavoriteHost, HostRecord, HostStatus, HttpHop,
    OuiEntry, PortScanRequest, RouteEntry, ScanProfile, ScanRequest, ScanSnapshotMeta,
    SettingsPayload, PingSample, TraceHop, WhoisResult, WifiNetwork,
};
use netbat_scanner::{
    list_local_adapters, run_deep_port_scan, run_subnet_scan, scan_single_host, send_magic_packet,
};
use netbat_storage::{export_hosts, ConfigStore, NetBatPaths};
use tauri::{AppHandle, Emitter, State};

use crate::state::AppState;

fn err_str(e: impl std::fmt::Display) -> String {
    e.to_string()
}

#[tauri::command]
pub fn list_adapters() -> Vec<AdapterInfo> {
    list_local_adapters()
}

#[tauri::command]
pub async fn start_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    request: ScanRequest,
) -> Result<String, String> {
    let _job = state.jobs.begin();
    state.cancel_active_scan();
    let cancel = Arc::new(AtomicBool::new(false));
    *state.active_scan_cancel.lock() = Some(cancel.clone());

    let scan_id = format!("scan-{}", Local::now().timestamp_millis());
    let cfg = state.config.read().clone();
    let fav_ips = state.db.favorite_ips().unwrap_or_default();
    let prev_ips: HashSet<String> = state
        .db
        .previous_snapshot_for_target(&request.target, None)
        .ok()
        .flatten()
        .map(|s| s.hosts.into_iter().map(|h| h.ip).collect())
        .unwrap_or_default();

    let db = state.db.clone();
    let sid = scan_id.clone();
    let target = request.target.clone();
    let profile = request.profile.clone();

    // Clone references we need to update after scan finishes
    let app_for_host = app.clone();
    let app_for_prog = app.clone();

    let (hosts, summary) = run_subnet_scan(
        sid,
        target.clone(),
        profile.clone(),
        cfg.clone(),
        fav_ips,
        prev_ips,
        cancel.clone(),
        move |host| {
            let _ = app_for_host.emit("scan:host", host);
        },
        move |prog| {
            let _ = app_for_prog.emit("scan:progress", prog);
        },
    )
    .await
    .map_err(err_str)?;

    let duration_s = format!("{:.1}s", summary.elapsed_ms as f64 / 1000.0);
    *state.last_scan_hosts.write() = hosts.clone();
    *state.last_scan_target.write() = target.clone();
    *state.last_scan_profile.write() = profile.as_str().to_string();
    *state.last_scan_duration.write() = duration_s.clone();

    if cfg.auto_save_snapshot && !summary.aborted && !hosts.is_empty() {
        let _ = db.save_snapshot(
            None,
            &target,
            profile.as_str(),
            &duration_s,
            &hosts,
            cfg.keep_snapshots,
        );
    }

    let _ = app.emit("scan:complete", summary);
    Ok(scan_id)
}

#[tauri::command]
pub fn stop_scan(state: State<'_, AppState>) {
    state.cancel_active_scan();
}

#[tauri::command]
pub async fn rescan_host(
    state: State<'_, AppState>,
    ip: String,
    profile: ScanProfile,
) -> Result<HostRecord, String> {
    let _job = state.jobs.begin();
    let v4: Ipv4Addr = ip.trim().parse().map_err(err_str)?;
    let cfg = state.config.read().clone();
    let fav_ips = state.db.favorite_ips().unwrap_or_default();
    let empty = HashSet::new();
    let rec = scan_single_host(v4, &profile, &cfg, &fav_ips, &empty).await;
    Ok(rec)
}

#[tauri::command]
pub async fn start_port_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    request: PortScanRequest,
) -> Result<(), String> {
    let _job = state.jobs.begin();
    state.cancel_active_portscan();
    let cancel = Arc::new(AtomicBool::new(false));
    *state.active_portscan_cancel.lock() = Some(cancel.clone());

    let cfg = state.config.read().clone();
    let app_for_res = app.clone();
    let app_for_prog = app.clone();
    let (_results, summary) = run_deep_port_scan(
        request,
        cfg,
        cancel,
        move |res| {
            let _ = app_for_res.emit("portscan:result", res);
        },
        move |prog| {
            let _ = app_for_prog.emit("portscan:progress", prog);
        },
    )
    .await
    .map_err(err_str)?;

    let _ = app.emit("portscan:complete", summary);
    Ok(())
}

#[tauri::command]
pub fn stop_port_scan(state: State<'_, AppState>) {
    state.cancel_active_portscan();
}

#[tauri::command]
pub fn send_wol(mac: String, broadcast: String, port: u16) -> Result<(), String> {
    send_magic_packet(&mac, &broadcast, port).map_err(err_str)
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfoDto {
    pub name: String,
    pub version: String,
    pub author: &'static str,
    pub repository: &'static str,
}

/// What can be opened from About. Nothing else leaves the program from there.
pub const AUTHOR: &str = env!("CARGO_PKG_AUTHORS");
pub const AUTHOR_LINK: &str = concat!("mailto:", env!("CARGO_PKG_AUTHORS"));
pub const REPOSITORY: &str = env!("CARGO_PKG_REPOSITORY");

/// For About in the title bar: name and version from the build (tauri.conf.json), author and GitHub from Cargo.toml, so they never drift.
#[tauri::command]
pub fn app_info(app: tauri::AppHandle) -> AppInfoDto {
    let info = app.package_info();
    AppInfoDto {
        name: info.name.clone(),
        version: info.version.to_string(),
        author: AUTHOR,
        repository: REPOSITORY,
    }
}

/// Hard allowlist: avoids turning a compromised webview into an open-redirect / handler abuse.
fn may_open(url: &str) -> bool {
    [AUTHOR_LINK, REPOSITORY].contains(&url)
}

/// Opens a link of About. Links to scanned hosts go through `launch_tool`, which has its own checks.
#[tauri::command]
pub fn open_url(url: String) -> Result<(), String> {
    let url = url.trim();
    if !may_open(url) {
        return Err("URL is not on the allowlist.".into());
    }
    open::that(url).map_err(err_str)
}

#[tauri::command]
pub fn launch_tool(state: State<'_, AppState>, action: String, target: String) -> Result<(), String> {
    let cfg = state.config.read().clone();
    let target = target.trim().to_string();
    match action.as_str() {
        "http" | "https" => {
            let url = if is_web_url(&target) {
                target
            } else if is_safe_host(&target) {
                format!("{action}://{}/", url_host(&target))
            } else {
                return Err("Invalid target host.".into());
            };
            open::that(url).map_err(err_str)?;
        }
        "open_path" => {
            if !is_web_url(&target) && !is_unc_host_path(&target) {
                return Err("Only \\\\host\\share paths and http(s) URLs can be opened.".into());
            }
            open::that(target).map_err(err_str)?;
        }
        "rdp" | "ssh" | "smb" | "ping" => {
            if !is_safe_host(&target) {
                return Err("Invalid target host.".into());
            }
            let template = match action.as_str() {
                "rdp" => &cfg.rdp_template,
                "ssh" => &cfg.ssh_template,
                "smb" => &cfg.smb_template,
                _ => &cfg.ping_template,
            };
            spawn_template(template, &target)?;
        }
        other => return Err(format!("Unknown tool action: {other}")),
    }
    Ok(())
}

/// IP address or DNS/NetBIOS name. Hostnames can come from untrusted reverse DNS / NetBIOS replies and
/// are substituted into command templates, so anything that could become an extra argument or option
/// (whitespace, quotes, leading `-` or `/`) is rejected.
fn is_safe_host(s: &str) -> bool {
    if s.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with(['-', '.'])
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

fn url_host(host: &str) -> String {
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(v6)) => format!("[{v6}]"),
        _ => host.to_string(),
    }
}

/// `http(s)://host[:port][/path]` with no whitespace, quotes, or control characters.
fn is_web_url(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("http://").or_else(|| s.strip_prefix("https://")) else {
        return false;
    };
    if s.len() > 2048 || s.chars().any(|c| c.is_control() || c.is_whitespace() || matches!(c, '"' | '<' | '>' | '\\' | '^' | '`')) {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return false;
    }
    let host = if let Some(v6) = authority.strip_prefix('[') {
        match v6.split_once(']') {
            Some((h, port)) if h.parse::<std::net::Ipv6Addr>().is_ok() => {
                return port.is_empty() || port.strip_prefix(':').is_some_and(|p| p.parse::<u16>().is_ok());
            }
            _ => return false,
        }
    } else {
        match authority.rsplit_once(':') {
            Some((h, port)) => {
                if port.parse::<u16>().is_err() {
                    return false;
                }
                h
            }
            None => authority,
        }
    };
    is_safe_host(host)
}

/// `\\host` or `\\host\share` with a plain share name (no further path, drive, or traversal).
fn is_unc_host_path(s: &str) -> bool {
    let Some(rest) = s.strip_prefix(r"\\") else {
        return false;
    };
    let mut parts = rest.splitn(2, '\\');
    let host = parts.next().unwrap_or("");
    if !is_safe_host(host) {
        return false;
    }
    match parts.next() {
        None => true,
        Some(share) => {
            let share = share.strip_suffix('\\').unwrap_or(share);
            !share.is_empty()
                && share.len() <= 80
                && share != "."
                && share != ".."
                && !share.chars().any(|c| c.is_control() || matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
        }
    }
}

#[cfg(test)]
mod launch_validation_tests {
    use super::*;

    #[test]
    fn about_names_the_author_and_the_repository() {
        assert_eq!(AUTHOR, "builtwithrust@gmail.com");
        assert_eq!(REPOSITORY, "https://github.com/builtwithrust/netbat");
    }

    #[test]
    fn only_the_links_of_about_leave_the_program_through_open_url() {
        assert!(may_open("mailto:builtwithrust@gmail.com") && may_open(REPOSITORY));
        assert!(!may_open("https://example.com/") && !may_open("file:///C:/Windows/") && !may_open(""));
        // A host's web page is a valid target for `launch_tool`, never for `open_url`.
        assert!(is_web_url("http://10.0.0.1/") && !may_open("http://10.0.0.1/"));
        assert!(open_url("https://example.com/".into()).is_err());
    }

    #[test]
    fn hosts() {
        assert!(is_safe_host("192.168.1.10"));
        assert!(is_safe_host("fe80::1"));
        assert!(is_safe_host("nas-01.lan"));
        assert!(!is_safe_host("-oProxyCommand=calc"));
        assert!(!is_safe_host("/c"));
        assert!(!is_safe_host("10.0.0.1 -oProxyCommand=calc"));
        assert!(!is_safe_host("a\"b"));
        assert!(!is_safe_host(""));
    }

    #[test]
    fn urls() {
        assert!(is_web_url("http://10.0.0.1/"));
        assert!(is_web_url("https://10.0.0.1:8443/"));
        assert!(is_web_url("http://[fe80::1]:8080/x"));
        assert!(!is_web_url("httpcalc.exe"));
        assert!(!is_web_url("file:///C:/Windows/System32/calc.exe"));
        assert!(!is_web_url("http://a b/"));
        assert!(!is_web_url("http://user@evil/"));
        assert!(!is_web_url("http://10.0.0.1:99999/"));
    }

    #[test]
    fn unc() {
        assert!(is_unc_host_path(r"\\10.0.0.5"));
        assert!(is_unc_host_path(r"\\nas\public"));
        assert!(!is_unc_host_path(r"C:\Windows\System32\calc.exe"));
        assert!(!is_unc_host_path(r"\\nas\share\..\..\x.exe"));
        assert!(!is_unc_host_path(r"\\-x\share"));
        assert!(!is_unc_host_path(r"\\?\C:\Windows"));
    }
}

fn spawn_template(template: &str, ip: &str) -> Result<(), String> {
    let expanded = template.replace("{ip}", ip.trim());
    let mut parts = expanded.split_whitespace();
    let Some(program) = parts.next() else {
        return Err("Empty command template".into());
    };
    let args: Vec<&str> = parts.collect();
    Command::new(program)
        .args(args)
        .spawn()
        .map_err(|e| format!("Failed to launch {program}: {e}"))?;
    Ok(())
}

#[tauri::command]
pub fn lookup_oui(query: String) -> Vec<OuiEntry> {
    search_oui(&query)
}

#[tauri::command]
pub fn list_favorites(state: State<'_, AppState>) -> Result<Vec<FavoriteHost>, String> {
    state.db.list_favorites().map_err(err_str)
}

#[tauri::command]
pub fn upsert_favorite(state: State<'_, AppState>, fav: FavoriteHost) -> Result<(), String> {
    state.db.upsert_favorite(&fav).map_err(err_str)
}

#[tauri::command]
pub fn delete_favorite(state: State<'_, AppState>, ip: String) -> Result<(), String> {
    state.db.delete_favorite(&ip).map_err(err_str)
}

#[tauri::command]
pub async fn check_favorites(state: State<'_, AppState>) -> Result<Vec<FavoriteHost>, String> {
    let _job = state.jobs.begin();
    let favs = state.db.list_favorites().map_err(err_str)?;
    let cfg = state.config.read().clone();
    let fav_ips: HashSet<String> = favs.iter().map(|f| f.ip.clone()).collect();
    let empty = HashSet::new();
    let mut updated = Vec::with_capacity(favs.len());

    for mut f in favs {
        if let Ok(v4) = f.ip.parse::<Ipv4Addr>() {
            let rec = scan_single_host(v4, &ScanProfile::Fast, &cfg, &fav_ips, &empty).await;
            f.status = rec.status;
            f.latency = rec.latency;
            if f.status != HostStatus::Dead {
                f.last_seen = rec.last_seen;
                if f.mac == "—" && rec.mac != "—" {
                    f.mac = rec.mac;
                }
            }
            let _ = state.db.upsert_favorite(&f);
        }
        updated.push(f);
    }
    Ok(updated)
}

#[tauri::command]
pub fn list_history(state: State<'_, AppState>) -> Result<Vec<ScanSnapshotMeta>, String> {
    state.db.list_snapshots().map_err(err_str)
}

#[tauri::command]
pub fn get_snapshot_diff(state: State<'_, AppState>, id: i64) -> Result<Vec<DiffEntry>, String> {
    let Some(curr) = state.db.load_snapshot(id).map_err(err_str)? else {
        return Ok(vec![]);
    };
    let prev = state
        .db
        .previous_snapshot_for_target(&curr.meta.target, Some(curr.meta.id))
        .map_err(err_str)?;
    match prev {
        Some(p) => Ok(diff_host_lists(&p.hosts, &curr.hosts)),
        None => Ok(vec![]),
    }
}

#[tauri::command]
pub fn save_current_snapshot(state: State<'_, AppState>) -> Result<i64, String> {
    let hosts = state.last_scan_hosts.read().clone();
    if hosts.is_empty() {
        return Err("No scan results to save yet.".into());
    }
    let target = state.last_scan_target.read().clone();
    let profile = state.last_scan_profile.read().clone();
    let duration = state.last_scan_duration.read().clone();
    let keep = state.config.read().keep_snapshots;
    let label = format!("{} (Manual)", Local::now().format("%b %d, %H:%M"));
    state
        .db
        .save_snapshot(Some(&label), &target, &profile, &duration, &hosts, keep)
        .map_err(err_str)
}

#[tauri::command]
pub fn export_scan_data(
    hosts: Vec<HostRecord>,
    format: String,
    include_ports: bool,
) -> Result<String, String> {
    export_hosts(&hosts, &format, include_ports).map_err(err_str)
}

#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> SettingsPayload {
    SettingsPayload {
        config: state.config.read().clone(),
        db_path: NetBatPaths::get_database_path().display().to_string(),
    }
}

#[tauri::command]
pub fn save_settings(state: State<'_, AppState>, config: AppConfig) -> Result<(), String> {
    ConfigStore::save(&config).map_err(err_str)?;
    *state.config.write() = config;
    Ok(())
}

// ==================== NETWORK TOOLS ====================

/// Runs blocking Windows / socket work off the async runtime and maps errors for the UI.
async fn run_blocking<T, F>(f: F) -> Result<T, String>
where
    F: FnOnce() -> anyhow::Result<T> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(err_str)?
        .map_err(err_str)
}

#[tauri::command]
pub async fn list_adapter_details() -> Result<Vec<AdapterDetail>, String> {
    Ok(tokio::task::spawn_blocking(netbat_scanner::netinfo::adapter_details)
        .await
        .map_err(err_str)?)
}

#[tauri::command]
pub async fn list_arp_table() -> Result<Vec<ArpEntry>, String> {
    Ok(tokio::task::spawn_blocking(netbat_scanner::netinfo::arp_table)
        .await
        .map_err(err_str)?)
}

#[tauri::command]
pub async fn list_route_table() -> Result<Vec<RouteEntry>, String> {
    Ok(tokio::task::spawn_blocking(netbat_scanner::netinfo::route_table)
        .await
        .map_err(err_str)?)
}

#[tauri::command]
pub async fn list_tcp_connections() -> Result<Vec<ConnectionEntry>, String> {
    let mut list = tokio::task::spawn_blocking(netbat_scanner::connections::tcp_connections)
        .await
        .map_err(err_str)?;
    for c in list.iter_mut() {
        if let Ok(ip) = c.remote_addr.parse::<std::net::IpAddr>() {
            let (scope, country) = netbat_core::classify_remote(ip);
            c.remote_scope = scope.to_string();
            c.remote_country = country.unwrap_or_default().to_string();
        }
    }
    Ok(list)
}

#[tauri::command]
pub async fn is_elevated() -> Result<bool, String> {
    Ok(netbat_scanner::connections::is_elevated())
}

#[tauri::command]
pub async fn kill_process(pid: u32) -> Result<(), String> {
    tokio::task::spawn_blocking(move || netbat_scanner::connections::kill_process(pid))
        .await
        .map_err(err_str)?
}

#[tauri::command]
pub async fn close_tcp_connection(
    local_addr: String,
    local_port: u16,
    remote_addr: String,
    remote_port: u16,
) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        netbat_scanner::connections::close_tcp_connection(
            &local_addr,
            local_port,
            &remote_addr,
            remote_port,
        )
    })
    .await
    .map_err(err_str)?
}

#[tauri::command]
pub async fn reveal_process_path(path: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || netbat_scanner::connections::reveal_process_path(&path))
        .await
        .map_err(err_str)?
}

#[tauri::command]
pub async fn list_wifi_networks() -> Result<Vec<WifiNetwork>, String> {
    run_blocking(netbat_scanner::wifi::scan_available_networks).await
}

#[tauri::command]
pub async fn dns_lookup(name: String, rtype: String) -> Result<Vec<DnsRecord>, String> {
    run_blocking(move || netbat_scanner::dns::lookup(&name, &rtype)).await
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceHopView {
    #[serde(flatten)]
    pub hop: TraceHop,
    /// ISO 3166-1 alpha-2 country of the hop address (empty for local, LAN, or unknown).
    pub country: String,
    /// "local", "lan", or empty.
    pub scope: String,
}

#[tauri::command]
pub async fn traceroute(target: String, max_hops: u32) -> Result<Vec<TraceHopView>, String> {
    let hops = run_blocking(move || netbat_scanner::traceroute::trace(&target, max_hops)).await?;
    Ok(hops
        .into_iter()
        .map(|hop| {
            let (scope, country) = hop
                .ip
                .as_deref()
                .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                .map(netbat_core::classify_remote)
                .unwrap_or(("", None));
            TraceHopView {
                hop,
                country: country.unwrap_or_default().to_string(),
                scope: scope.to_string(),
            }
        })
        .collect())
}

#[tauri::command]
pub async fn ping_host(target: String, timeout_ms: u32) -> Result<PingSample, String> {
    let ip = tokio::task::spawn_blocking(move || netbat_scanner::traceroute::resolve_v4(&target))
        .await
        .map_err(err_str)?
        .map_err(err_str)?;
    let timeout = std::time::Duration::from_millis(timeout_ms.clamp(100, 10_000) as u64);
    let reply = netbat_scanner::icmp::ping_ipv4(ip, timeout).await;
    let (scope, country) = netbat_core::classify_remote(std::net::IpAddr::V4(ip));
    Ok(PingSample {
        ip: ip.to_string(),
        alive: reply.alive,
        rtt_ms: reply.rtt_ms,
        ttl: reply.ttl,
        country: country.unwrap_or_default().to_string(),
        scope: scope.to_string(),
    })
}

#[tauri::command]
pub async fn tls_check(target: String) -> Result<CertInfo, String> {
    run_blocking(move || netbat_scanner::web::tls_certificate(&target)).await
}

#[tauri::command]
pub async fn http_check(url: String) -> Result<Vec<HttpHop>, String> {
    run_blocking(move || netbat_scanner::web::http_headers(&url)).await
}

#[tauri::command]
pub async fn whois_lookup(query: String) -> Result<WhoisResult, String> {
    run_blocking(move || netbat_scanner::whois::lookup(&query)).await
}
