//! Wake-on-LAN (WoL) 102-byte magic packet sender over UDP broadcast.

use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};

use anyhow::{anyhow, bail, Result};

pub fn parse_mac(mac: &str) -> Result<[u8; 6]> {
    let cleaned = mac.trim().replace('-', ":");
    let parts: Vec<&str> = cleaned.split(':').collect();
    if parts.len() != 6 {
        bail!("Invalid MAC address format: {mac}");
    }
    let mut bytes = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        bytes[i] = u8::from_str_radix(p, 16).map_err(|_| anyhow!("Invalid hex byte in MAC: {p}"))?;
    }
    Ok(bytes)
}

pub fn send_magic_packet(mac_str: &str, broadcast_ip: &str, port: u16) -> Result<()> {
    let mac = parse_mac(mac_str)?;
    let bcast: Ipv4Addr = broadcast_ip
        .trim()
        .parse()
        .unwrap_or(Ipv4Addr::BROADCAST);

    let mut packet = [0u8; 102];
    packet[0..6].fill(0xFF);
    for i in 0..16 {
        let start = 6 + i * 6;
        packet[start..start + 6].copy_from_slice(&mac);
    }

    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_broadcast(true)?;
    sock.send_to(&packet, SocketAddrV4::new(bcast, port))?;
    Ok(())
}
