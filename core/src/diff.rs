use std::collections::{BTreeSet, HashMap};

use crate::models::{DiffEntry, DiffKind, HostRecord, HostStatus};

/// Compare `current` hosts against `previous` hosts and return structured change entries.
pub fn diff_host_lists(previous: &[HostRecord], current: &[HostRecord]) -> Vec<DiffEntry> {
    let prev_map: HashMap<&str, &HostRecord> = previous
        .iter()
        .filter(|h| h.status != HostStatus::Dead)
        .map(|h| (h.ip.as_str(), h))
        .collect();
    let curr_map: HashMap<&str, &HostRecord> = current
        .iter()
        .filter(|h| h.status != HostStatus::Dead)
        .map(|h| (h.ip.as_str(), h))
        .collect();

    let mut diffs = Vec::new();

    // 1. New hosts + MAC changes + Port changes
    for (ip, curr) in &curr_map {
        match prev_map.get(ip) {
            None => {
                let port_list: Vec<String> = curr.ports.iter().map(|p| p.port.to_string()).collect();
                let ports_str = if port_list.is_empty() {
                    "No open ports".to_string()
                } else {
                    format!("Open ports: {}", port_list.join(", "))
                };
                diffs.push(DiffEntry {
                    kind: DiffKind::New,
                    ip: (*ip).to_string(),
                    host: format!("{} ({})", curr.hostname, curr.vendor),
                    detail: format!("New host discovered · {ports_str}"),
                });
            }
            Some(prev) => {
                if prev.mac != "—"
                    && curr.mac != "—"
                    && !prev.mac.eq_ignore_ascii_case(&curr.mac)
                {
                    diffs.push(DiffEntry {
                        kind: DiffKind::Mac,
                        ip: (*ip).to_string(),
                        host: curr.hostname.clone(),
                        detail: format!("MAC changed {} → {}", prev.mac, curr.mac),
                    });
                }

                let prev_ports: BTreeSet<u16> = prev.ports.iter().map(|p| p.port).collect();
                let curr_ports: BTreeSet<u16> = curr.ports.iter().map(|p| p.port).collect();

                for p in curr_ports.difference(&prev_ports) {
                    let svc = curr
                        .ports
                        .iter()
                        .find(|x| x.port == *p)
                        .map(|x| format!("{}/{}", x.port, x.proto))
                        .unwrap_or_else(|| p.to_string());
                    diffs.push(DiffEntry {
                        kind: DiffKind::Port,
                        ip: (*ip).to_string(),
                        host: curr.hostname.clone(),
                        detail: format!("Port {svc} newly opened since previous scan"),
                    });
                }
                for p in prev_ports.difference(&curr_ports) {
                    diffs.push(DiffEntry {
                        kind: DiffKind::Port,
                        ip: (*ip).to_string(),
                        host: curr.hostname.clone(),
                        detail: format!("Port {p} closed since previous scan"),
                    });
                }
            }
        }
    }

    // 2. Missing / offline hosts
    for (ip, prev) in &prev_map {
        if !curr_map.contains_key(ip) {
            diffs.push(DiffEntry {
                kind: DiffKind::Missing,
                ip: (*ip).to_string(),
                host: prev.hostname.clone(),
                detail: format!("Host went offline (was {}, MAC {})", prev.vendor, prev.mac),
            });
        }
    }

    diffs.sort_by(|a, b| a.ip.cmp(&b.ip));
    diffs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::PortResult;

    fn sample(ip: &str, mac: &str, ports: &[u16]) -> HostRecord {
        HostRecord {
            ip: ip.to_string(),
            hostname: format!("h-{ip}"),
            status: HostStatus::Alive,
            latency: Some(1.0),
            ttl: Some(64),
            mac: mac.to_string(),
            vendor: "Test".to_string(),
            os: "Linux".to_string(),
            netbios: "—".to_string(),
            group: "—".to_string(),
            favorite: false,
            is_new: false,
            last_seen: "now".to_string(),
            notes: String::new(),
            ports: ports
                .iter()
                .map(|&p| PortResult {
                    port: p,
                    proto: "TCP".to_string(),
                    service: "tcp".to_string(),
                    latency: 1.0,
                    banner: String::new(),
                })
                .collect(),
            shares: vec![],
        }
    }

    #[test]
    fn detects_new_missing_mac_and_port_changes() {
        let prev = vec![
            sample("192.168.1.1", "AA:BB:CC:00:00:01", &[22]),
            sample("192.168.1.2", "AA:BB:CC:00:00:02", &[80]),
        ];
        let curr = vec![
            sample("192.168.1.1", "AA:BB:CC:00:00:99", &[22, 443]),
            sample("192.168.1.3", "AA:BB:CC:00:00:03", &[8080]),
        ];
        let d = diff_host_lists(&prev, &curr);
        assert!(d.iter().any(|x| x.kind == DiffKind::New && x.ip == "192.168.1.3"));
        assert!(d.iter().any(|x| x.kind == DiffKind::Missing && x.ip == "192.168.1.2"));
        assert!(d.iter().any(|x| x.kind == DiffKind::Mac && x.ip == "192.168.1.1"));
        assert!(d.iter().any(|x| x.kind == DiffKind::Port && x.ip == "192.168.1.1"));
    }
}
