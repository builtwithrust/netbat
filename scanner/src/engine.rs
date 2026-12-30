//! Concurrent IP & Port Scanner orchestrator with live streaming callbacks and cancellation.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Local;
use netbat_core::{
    lookup_vendor, parse_port_spec, parse_target_spec, AppConfig, HostRecord, HostStatus,
    PortResult, PortScanCompleteEvent, PortScanProgressEvent, PortScanRequest, ScanCompleteEvent,
    ScanProfile, ScanProgressEvent, ShareInfo,
};
use tokio::sync::Semaphore;

use crate::arp::send_arp;
use crate::icmp::ping_ipv4;
use crate::netbios::query_netbios;
use crate::ports::{probe_tcp_port, probe_udp_common};

/// Discover and enrich a single host IPv4 address.
pub async fn scan_single_host(
    ip: Ipv4Addr,
    profile: &ScanProfile,
    cfg: &AppConfig,
    favorite_ips: &HashSet<String>,
    known_prev_ips: &HashSet<String>,
) -> HostRecord {
    let ip_str = ip.to_string();
    let icmp_timeout = Duration::from_millis(cfg.icmp_timeout_ms.max(100));
    let tcp_timeout = Duration::from_millis(cfg.tcp_timeout_ms.max(100));

    // Run ARP + ICMP concurrently
    let (arp_mac, icmp) = tokio::join!(
        async {
            if cfg.use_arp {
                send_arp(ip).await
            } else {
                None
            }
        },
        ping_ipv4(ip, icmp_timeout)
    );

    let is_alive = icmp.alive || arp_mac.is_some();
    if !is_alive {
        return HostRecord {
            ip: ip_str.clone(),
            hostname: "—".into(),
            status: HostStatus::Dead,
            latency: None,
            ttl: None,
            mac: "—".into(),
            vendor: "—".into(),
            os: "—".into(),
            netbios: "—".into(),
            group: "—".into(),
            favorite: favorite_ips.contains(&ip_str),
            is_new: false,
            last_seen: "Never".into(),
            notes: String::new(),
            ports: vec![],
            shares: vec![],
        };
    }

    let mac = arp_mac.unwrap_or_else(|| "—".into());
    let vendor = if cfg.lookup_oui && mac != "—" {
        lookup_vendor(&mac)
    } else {
        "—".into()
    };

    // Enrich: Reverse DNS + NetBIOS + Profile Ports concurrently
    let ports_to_scan = profile.ports();
    let (rdns_name, nb_info, mut ports) = tokio::join!(
        async {
            if cfg.resolve_rdns {
                reverse_dns(ip).await
            } else {
                None
            }
        },
        async {
            if cfg.resolve_netbios {
                query_netbios(ip, Duration::from_millis(350)).await
            } else {
                None
            }
        },
        scan_host_ports(ip, &ports_to_scan, tcp_timeout, cfg.grab_banners)
    );

    ports.sort_by_key(|p| p.port);

    let netbios_str = match &nb_info {
        Some(nb) => match (&nb.computer_name, &nb.group_name) {
            (Some(c), Some(g)) => format!("{c} ({g})"),
            (Some(c), None) => c.clone(),
            (None, Some(g)) => g.clone(),
            _ => "—".into(),
        },
        None => "—".into(),
    };

    let hostname = rdns_name
        .or_else(|| nb_info.as_ref().and_then(|n| n.computer_name.clone()))
        .unwrap_or_else(|| "—".into());

    let os = infer_os(icmp.ttl, &ports, &vendor);
    let latency = icmp.rtt_ms.or(Some(0.5));
    let status = match latency {
        Some(ms) if ms >= cfg.warn_latency_ms => HostStatus::Warn,
        _ => HostStatus::Alive,
    };

    let mut shares = Vec::new();
    for p in &ports {
        if p.service == "http" {
            let url = if p.port == 80 {
                format!("http://{ip_str}/")
            } else {
                format!("http://{ip_str}:{}/", p.port)
            };
            shares.push(ShareInfo {
                kind: "Web UI".into(),
                path: url,
                desc: p.banner.clone(),
            });
        } else if p.service == "https" {
            let url = if p.port == 443 {
                format!("https://{ip_str}/")
            } else {
                format!("https://{ip_str}:{}/", p.port)
            };
            shares.push(ShareInfo {
                kind: "Web UI".into(),
                path: url,
                desc: p.banner.clone(),
            });
        } else if p.port == 445 {
            shares.push(ShareInfo {
                kind: "SMB".into(),
                path: format!("\\\\{ip_str}"),
                desc: "Browse Windows/Samba shares in Explorer".into(),
            });
        }
    }

    let is_new = !known_prev_ips.is_empty() && !known_prev_ips.contains(&ip_str);
    let last_seen = Local::now().format("%H:%M:%S").to_string();

    let group = infer_group(&ports, &vendor);

    HostRecord {
        ip: ip_str.clone(),
        hostname,
        status,
        latency,
        ttl: icmp.ttl,
        mac,
        vendor,
        os,
        netbios: netbios_str,
        group,
        favorite: favorite_ips.contains(&ip_str),
        is_new,
        last_seen,
        notes: String::new(),
        ports,
        shares,
    }
}

async fn scan_host_ports(
    ip: Ipv4Addr,
    ports: &[u16],
    timeout: Duration,
    grab_banners: bool,
) -> Vec<PortResult> {
    if ports.is_empty() {
        return vec![];
    }
    let sem = Arc::new(Semaphore::new(24));
    let mut handles = Vec::with_capacity(ports.len());
    for &port in ports {
        let sem = sem.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.ok()?;
            probe_tcp_port(ip, port, timeout, grab_banners).await
        }));
    }
    let mut out = Vec::new();
    for h in handles {
        if let Ok(Some(res)) = h.await {
            out.push(res);
        }
    }
    out
}

async fn reverse_dns(ip: Ipv4Addr) -> Option<String> {
    tokio::task::spawn_blocking(move || {
        // Use OS resolver via WinSock / libc getnameinfo if available; fallback cleanly.
        #[cfg(windows)]
        {
            win_rdns(ip)
        }
        #[cfg(not(windows))]
        {
            let _ = ip;
            None
        }
    })
    .await
    .ok()
    .flatten()
}

#[cfg(windows)]
fn win_rdns(ip: Ipv4Addr) -> Option<String> {
    use std::mem::size_of;
    use windows::Win32::Networking::WinSock::{
        getnameinfo, socklen_t, AF_INET, IN_ADDR, IN_ADDR_0, NI_NAMEREQD, SOCKADDR, SOCKADDR_IN,
    };

    let sa = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: 0,
        sin_addr: IN_ADDR {
            S_un: IN_ADDR_0 {
                S_addr: u32::from_ne_bytes(ip.octets()),
            },
        },
        sin_zero: [0; 8],
    };

    let mut host_buf = [0u8; 256];
    let ret = unsafe {
        getnameinfo(
            (&sa as *const SOCKADDR_IN) as *const SOCKADDR,
            socklen_t(size_of::<SOCKADDR_IN>() as i32),
            Some(&mut host_buf),
            None,
            NI_NAMEREQD as i32,
        )
    };
    if ret != 0 {
        return None;
    }
    let nul = host_buf
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(host_buf.len());
    let name = String::from_utf8_lossy(&host_buf[..nul]).trim().to_string();
    if name.is_empty() || name == ip.to_string() {
        None
    } else {
        Some(name)
    }
}

fn infer_os(ttl: Option<u8>, ports: &[PortResult], vendor: &str) -> String {
    let v_low = vendor.to_ascii_lowercase();
    if v_low.contains("mikrotik") || ports.iter().any(|p| p.port == 8291) {
        return "MikroTik RouterOS".into();
    }
    if v_low.contains("synology") || ports.iter().any(|p| p.port == 5000 || p.port == 5001) {
        return "Synology DSM".into();
    }
    if ports.iter().any(|p| p.port == 8006) {
        return "Proxmox VE (Linux)".into();
    }
    if v_low.contains("ubiquiti") {
        return "UniFi OS / Linux".into();
    }
    if v_low.contains("apple") {
        return "macOS / iOS".into();
    }
    if v_low.contains("hikvision") || v_low.contains("dahua") {
        return "Embedded Linux (NVR/Cam)".into();
    }
    if ports.iter().any(|p| p.port == 9100 || p.port == 631) {
        return "Network Printer".into();
    }
    if ports.iter().any(|p| p.port == 3389 || p.port == 135) {
        return "Windows".into();
    }
    match ttl {
        Some(t) if t > 128 => "Network Device / Router".into(),
        Some(t) if t > 64 => "Windows".into(),
        Some(_) => "Linux / Unix".into(),
        None => "Unknown".into(),
    }
}

fn infer_group(ports: &[PortResult], vendor: &str) -> String {
    let v = vendor.to_ascii_lowercase();
    if v.contains("mikrotik")
        || v.contains("ubiquiti")
        || v.contains("cisco")
        || v.contains("aruba")
        || v.contains("fortinet")
    {
        return "Core Network".into();
    }
    if v.contains("synology")
        || v.contains("qnap")
        || v.contains("super micro")
        || v.contains("vmware")
        || ports.iter().any(|p| p.port == 8006 || p.port == 5001)
    {
        return "Servers".into();
    }
    if v.contains("hikvision")
        || v.contains("hp inc")
        || v.contains("canon")
        || v.contains("brother")
        || ports.iter().any(|p| p.port == 9100 || p.port == 554)
    {
        return "Printers & IoT".into();
    }
    "Workstations".into()
}

/// Run a full subnet/range scan, invoking `on_host` and `on_progress` live as hosts respond.
pub async fn run_subnet_scan<FH, FP>(
    scan_id: String,
    target_spec: String,
    profile: ScanProfile,
    cfg: AppConfig,
    favorite_ips: HashSet<String>,
    known_prev_ips: HashSet<String>,
    cancel: Arc<AtomicBool>,
    on_host: FH,
    on_progress: FP,
) -> anyhow::Result<(Vec<HostRecord>, ScanCompleteEvent)>
where
    FH: Fn(HostRecord) + Send + Sync + 'static,
    FP: Fn(ScanProgressEvent) + Send + Sync + 'static,
{
    let targets = parse_target_spec(&target_spec)?;
    let total = targets.len();
    let concurrency = cfg.max_threads.clamp(8, 256);
    let sem = Arc::new(Semaphore::new(concurrency));
    let scanned = Arc::new(AtomicUsize::new(0));
    let alive = Arc::new(AtomicUsize::new(0));
    let open_ports = Arc::new(AtomicUsize::new(0));
    let started = Instant::now();

    let on_host = Arc::new(on_host);
    let on_progress = Arc::new(on_progress);
    let fav_arc = Arc::new(favorite_ips);
    let prev_arc = Arc::new(known_prev_ips);
    let cfg_arc = Arc::new(cfg);
    let prof_arc = Arc::new(profile.clone());

    let mut handles = Vec::with_capacity(total);

    for ip in targets {
        let sem = sem.clone();
        let cancel = cancel.clone();
        let scanned = scanned.clone();
        let alive = alive.clone();
        let open_ports = open_ports.clone();
        let on_host = on_host.clone();
        let on_progress = on_progress.clone();
        let fav_arc = fav_arc.clone();
        let prev_arc = prev_arc.clone();
        let cfg_arc = cfg_arc.clone();
        let prof_arc = prof_arc.clone();
        let sid = scan_id.clone();

        handles.push(tokio::spawn(async move {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }
            let Ok(_permit) = sem.acquire_owned().await else {
                return None;
            };
            if cancel.load(Ordering::Relaxed) {
                return None;
            }

            let record = scan_single_host(ip, &prof_arc, &cfg_arc, &fav_arc, &prev_arc).await;
            let s = scanned.fetch_add(1, Ordering::Relaxed) + 1;
            let is_alive = record.status != HostStatus::Dead;
            if is_alive {
                alive.fetch_add(1, Ordering::Relaxed);
                open_ports.fetch_add(record.ports.len(), Ordering::Relaxed);
                on_host(record.clone());
            }

            // Emit progress every 4 hosts or on completion to keep UI silky smooth
            if s % 4 == 0 || s == total || is_alive {
                on_progress(ScanProgressEvent {
                    scan_id: sid,
                    scanned: s,
                    total,
                    alive: alive.load(Ordering::Relaxed),
                    open_ports: open_ports.load(Ordering::Relaxed),
                    elapsed_ms: started.elapsed().as_millis() as u64,
                });
            }
            Some(record)
        }));
    }

    let mut collected = Vec::new();
    for h in handles {
        if let Ok(Some(rec)) = h.await {
            if rec.status != HostStatus::Dead {
                collected.push(rec);
            }
        }
    }

    let summary = ScanCompleteEvent {
        scan_id,
        target: target_spec,
        profile: profile.as_str().to_string(),
        total,
        alive: collected.len(),
        open_ports: open_ports.load(Ordering::Relaxed),
        elapsed_ms: started.elapsed().as_millis() as u64,
        aborted: cancel.load(Ordering::Relaxed),
    };

    Ok((collected, summary))
}

/// Run a dedicated deep TCP/UDP port scan against a single IPv4 host or hostname.
pub async fn run_deep_port_scan<FR, FP>(
    req: PortScanRequest,
    cfg: AppConfig,
    cancel: Arc<AtomicBool>,
    on_result: FR,
    on_progress: FP,
) -> anyhow::Result<(Vec<PortResult>, PortScanCompleteEvent)>
where
    FR: Fn(PortResult) + Send + Sync + 'static,
    FP: Fn(PortScanProgressEvent) + Send + Sync + 'static,
{
    let target_ip: Ipv4Addr = if let Ok(v4) = req.target.trim().parse::<Ipv4Addr>() {
        v4
    } else {
        let mut resolved = None;
        if let Ok(iter) = tokio::net::lookup_host((req.target.trim(), 0)).await {
            for sa in iter {
                if let IpAddr::V4(v4) = sa.ip() {
                    resolved = Some(v4);
                    break;
                }
            }
        }
        resolved.ok_or_else(|| anyhow::anyhow!("Could not resolve host: {}", req.target))?
    };

    let ports = parse_port_spec(&req.port_spec)?;
    let total_ports = ports.len();
    let started = Instant::now();
    let on_result = Arc::new(on_result);
    let on_progress = Arc::new(on_progress);
    let scanned = Arc::new(AtomicUsize::new(0));
    let open_count = Arc::new(AtomicUsize::new(0));
    let tcp_timeout = Duration::from_millis(cfg.tcp_timeout_ms.max(100));
    let mut results = Vec::new();

    if req.tcp {
        // Scale concurrency smoothly for large ranges (e.g. All Ports 1-65535)
        let concurrency = if total_ports > 4096 {
            cfg.max_threads.max(256).min(512)
        } else {
            cfg.max_threads.clamp(16, 256)
        };
        let progress_step = if total_ports > 4096 { 256 } else { 32 };
        let sem = Arc::new(Semaphore::new(concurrency));
        let mut handles = Vec::with_capacity(ports.len());
        for port in ports {
            let sem = sem.clone();
            let cancel = cancel.clone();
            let on_result = on_result.clone();
            let on_progress = on_progress.clone();
            let scanned = scanned.clone();
            let open_count = open_count.clone();
            let grab = req.grab_banners;
            handles.push(tokio::spawn(async move {
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                let Ok(_permit) = sem.acquire_owned().await else {
                    return None;
                };
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                let res = probe_tcp_port(target_ip, port, tcp_timeout, grab).await;
                let s = scanned.fetch_add(1, Ordering::Relaxed) + 1;
                let found = res.is_some();
                if let Some(ref r) = res {
                    open_count.fetch_add(1, Ordering::Relaxed);
                    on_result(r.clone());
                }
                if found || s % progress_step == 0 || s == total_ports {
                    on_progress(PortScanProgressEvent {
                        scanned: s,
                        total: total_ports,
                        open_count: open_count.load(Ordering::Relaxed),
                        elapsed_ms: started.elapsed().as_millis() as u64,
                    });
                }
                res
            }));
        }
        for h in handles {
            if let Ok(Some(r)) = h.await {
                results.push(r);
            }
        }
    }

    if req.udp && !cancel.load(Ordering::Relaxed) {
        let udp_res = probe_udp_common(target_ip, Duration::from_millis(350)).await;
        for r in udp_res {
            on_result(r.clone());
            results.push(r);
        }
    }

    results.sort_by_key(|r| r.port);
    let summary = PortScanCompleteEvent {
        target: req.target,
        total_ports,
        open_count: results.len(),
        elapsed_ms: started.elapsed().as_millis() as u64,
        aborted: cancel.load(Ordering::Relaxed),
    };
    Ok((results, summary))
}
