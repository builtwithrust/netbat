//! Async TCP connect scanner, lightweight protocol banner grabber, and UDP service probes.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use netbat_core::PortResult;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

pub fn service_name_for_port(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        80 => "http",
        88 => "kerberos",
        110 => "pop3",
        111 => "rpcbind",
        123 => "ntp",
        135 => "msrpc",
        137 => "netbios-ns",
        139 => "netbios-ssn",
        143 => "imap",
        161 => "snmp",
        389 => "ldap",
        443 => "https",
        445 => "smb",
        465 => "smtps",
        515 => "printer",
        548 => "afp",
        554 => "rtsp",
        587 => "submission",
        631 => "ipp",
        636 => "ldaps",
        873 => "rsync",
        993 => "imaps",
        995 => "pop3s",
        1433 => "mssql",
        1521 => "oracle",
        1883 => "mqtt",
        2049 => "nfs",
        3000 => "http",
        3128 => "http-proxy",
        3268 => "ldap-gc",
        3306 => "mysql",
        3389 => "rdp",
        5000 => "http",
        5001 => "https",
        5060 => "sip",
        5432 => "postgresql",
        5900 => "vnc",
        5985 => "winrm",
        5986 => "winrm-ssl",
        6379 => "redis",
        6443 => "k8s-api",
        8000 => "http",
        8006 => "https",
        8080 => "http",
        8081 => "http",
        8291 => "winbox",
        8443 => "https",
        8888 => "http",
        9000 => "http",
        9090 => "http",
        9100 => "jetdirect",
        9200 => "elasticsearch",
        27017 => "mongodb",
        _ => "tcp",
    }
}

pub async fn probe_tcp_port(
    ip: Ipv4Addr,
    port: u16,
    connect_timeout: Duration,
    grab_banner: bool,
) -> Option<PortResult> {
    let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
    let started = Instant::now();
    let mut stream = timeout(connect_timeout, TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let latency = ((started.elapsed().as_secs_f64() * 1000.0).max(0.1) * 10.0).round() / 10.0;
    let service = service_name_for_port(port).to_string();

    let banner = if grab_banner {
        grab_tcp_banner(&mut stream, ip, port, &service)
            .await
            .unwrap_or_else(|| default_banner_hint(port, &service))
    } else {
        default_banner_hint(port, &service)
    };

    Some(PortResult {
        port,
        proto: "TCP".to_string(),
        service,
        latency,
        banner,
    })
}

fn default_banner_hint(port: u16, service: &str) -> String {
    match port {
        445 => "SMB / CIFS File Sharing".to_string(),
        3389 => "Microsoft Remote Desktop (RDP)".to_string(),
        135 => "Microsoft Windows RPC".to_string(),
        139 => "NetBIOS Session Service".to_string(),
        8291 => "MikroTik WinBox Management".to_string(),
        9100 => "HP JetDirect Raw Print".to_string(),
        443 | 5001 | 8006 | 8443 => format!("TLS / HTTPS Service (port {port})"),
        _ => format!("{} open (TCP/{})", service.to_uppercase(), port),
    }
}

async fn grab_tcp_banner(
    stream: &mut TcpStream,
    ip: Ipv4Addr,
    port: u16,
    service: &str,
) -> Option<String> {
    let read_wait = Duration::from_millis(320);

    // HTTP-like ports: send minimal HEAD/GET to extract status, Server header, and <title>
    if matches!(port, 80 | 3000 | 5000 | 8000 | 8080 | 8081 | 8888 | 9000 | 9090) {
        let req = format!(
            "GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: NetBat/0.1\r\nConnection: close\r\n\r\n"
        );
        let _ = stream.write_all(req.as_bytes()).await;
        let mut buf = vec![0u8; 2048];
        if let Ok(Ok(n)) = timeout(read_wait, stream.read(&mut buf)).await {
            if n > 0 {
                let text = String::from_utf8_lossy(&buf[..n]);
                return Some(summarize_http(&text));
            }
        }
        return None;
    }

    // Banner-first protocols (SSH, FTP, SMTP, POP3, IMAP, VNC, RTSP)
    if matches!(port, 21 | 22 | 25 | 110 | 143 | 587 | 5900) {
        let mut buf = [0u8; 256];
        if let Ok(Ok(n)) = timeout(read_wait, stream.read(&mut buf)).await {
            if n > 0 {
                let line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if !line.is_empty() {
                    return Some(line);
                }
            }
        }
        return None;
    }

    let _ = service;
    None
}

fn summarize_http(raw: &str) -> String {
    let status = raw
        .lines()
        .next()
        .unwrap_or("HTTP")
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");

    let server = raw.lines().find_map(|l| {
        let lower = l.to_ascii_lowercase();
        if lower.starts_with("server:") {
            Some(l[7..].trim().to_string())
        } else {
            None
        }
    });

    let title = extract_html_title(raw);

    match (title, server) {
        (Some(t), Some(s)) => format!("{status} · {t} ({s})"),
        (Some(t), None) => format!("{status} · {t}"),
        (None, Some(s)) => format!("{status} · {s}"),
        (None, None) => status,
    }
}

fn extract_html_title(raw: &str) -> Option<String> {
    let lower = raw.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let after_open = raw[start..].find('>')? + start + 1;
    let end = lower[after_open..].find("</title>")? + after_open;
    let title = raw[after_open..end]
        .replace(['\r', '\n', '\t'], " ")
        .trim()
        .to_string();
    if title.is_empty() {
        None
    } else {
        Some(title.chars().take(64).collect())
    }
}

/// Lightweight UDP service probes for DNS (53) and SNMP v2c (161).
pub async fn probe_udp_common(ip: Ipv4Addr, wait: Duration) -> Vec<PortResult> {
    let mut results = Vec::new();

    // 1. DNS (UDP 53) - minimal query for "."
    let dns_pkt: [u8; 17] = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x01,
    ];
    if let Some(rtt) = udp_probe(ip, 53, &dns_pkt, wait).await {
        results.push(PortResult {
            port: 53,
            proto: "UDP".into(),
            service: "dns".into(),
            latency: rtt,
            banner: "DNS Resolver responding".into(),
        });
    }

    // 2. SNMPv2c GET sysDescr (1.3.6.1.2.1.1.1.0) community "public"
    let snmp_pkt: [u8; 43] = [
        0x30, 0x29, 0x02, 0x01, 0x01, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xA0, 0x1C,
        0x02, 0x04, 0x11, 0x22, 0x33, 0x44, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0E, 0x30,
        0x0C, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00,
    ];
    if let Some(rtt) = udp_probe(ip, 161, &snmp_pkt, wait).await {
        results.push(PortResult {
            port: 161,
            proto: "UDP".into(),
            service: "snmp".into(),
            latency: rtt,
            banner: "SNMPv2c Agent responding (public)".into(),
        });
    }

    results
}

async fn udp_probe(ip: Ipv4Addr, port: u16, payload: &[u8], wait: Duration) -> Option<f64> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let target = SocketAddrV4::new(ip, port);
    let started = Instant::now();
    sock.send_to(payload, target).await.ok()?;
    let mut buf = [0u8; 512];
    let (n, _) = timeout(wait, sock.recv_from(&mut buf)).await.ok()?.ok()?;
    if n == 0 {
        return None;
    }
    let rtt = ((started.elapsed().as_secs_f64() * 1000.0).max(0.1) * 10.0).round() / 10.0;
    Some(rtt)
}
