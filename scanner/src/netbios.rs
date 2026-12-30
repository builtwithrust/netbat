//! Lightweight async UDP 137 NetBIOS Name Service (NBSTAT) query.
//! Extracts NetBIOS workstation name and workgroup/domain without spawning external tools.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::timeout_at;

#[derive(Debug, Clone)]
pub struct NetBiosInfo {
    pub computer_name: Option<String>,
    pub group_name: Option<String>,
}

/// Standard 50-byte NBSTAT wildcard `*` status query packet.
const NBSTAT_QUERY: [u8; 50] = [
    0xA2, 0x48, // Transaction ID
    0x00, 0x00, // Flags: query
    0x00, 0x01, // Questions: 1
    0x00, 0x00, // Answer RRs
    0x00, 0x00, // Authority RRs
    0x00, 0x00, // Additional RRs
    0x20, // Length 32
    // Encoded "*" padded with nulls: 'C','K' followed by 30 'A's
    0x43, 0x4B, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
    0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
    0x00, // Null terminator
    0x00, 0x21, // Type: NBSTAT (33)
    0x00, 0x01, // Class: IN (1)
];

pub async fn query_netbios(ip: Ipv4Addr, wait: Duration) -> Option<NetBiosInfo> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let target = SocketAddrV4::new(ip, 137);
    sock.send_to(&NBSTAT_QUERY, target).await.ok()?;

    let mut buf = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let (n, from) = timeout_at(deadline, sock.recv_from(&mut buf))
            .await
            .ok()?
            .ok()?;
        // Ignore datagrams from other hosts or for another transaction so a LAN peer cannot spoof names.
        if from.ip() == std::net::IpAddr::V4(ip) && buf[..n].starts_with(&NBSTAT_QUERY[..2]) {
            return parse_nbstat_reply(&buf[..n]);
        }
    }
}

fn parse_nbstat_reply(pkt: &[u8]) -> Option<NetBiosInfo> {
    // Minimal NBSTAT response header + name + type/class/ttl/rdlen/num_names is 57 bytes
    if pkt.len() < 57 {
        return None;
    }
    let num_names = pkt[56] as usize;
    let mut offset = 57usize;
    let mut computer_name: Option<String> = None;
    let mut group_name: Option<String> = None;

    for _ in 0..num_names {
        if offset + 18 > pkt.len() {
            break;
        }
        let raw_name = &pkt[offset..offset + 15];
        let suffix = pkt[offset + 15];
        let flags = u16::from_be_bytes([pkt[offset + 16], pkt[offset + 17]]);
        let is_group = (flags & 0x8000) != 0;
        let name: String = String::from_utf8_lossy(raw_name)
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>()
            .trim()
            .to_string();

        if !name.is_empty() && !name.starts_with('\0') {
            if suffix == 0x00 && !is_group && computer_name.is_none() {
                computer_name = Some(name);
            } else if suffix == 0x00 && is_group && group_name.is_none() {
                group_name = Some(name);
            }
        }
        offset += 18;
    }

    if computer_name.is_none() && group_name.is_none() {
        return None;
    }
    Some(NetBiosInfo {
        computer_name,
        group_name,
    })
}
