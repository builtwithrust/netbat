use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use anyhow::{anyhow, bail, Result};

/// Hard safety cap so an accidental `/8` does not exhaust memory.
pub const MAX_TARGETS: usize = 65_536;

/// Parse a flexible IPv4 target specification into a sorted, deduplicated list of IPs.
///
/// Supported forms (comma or whitespace separated):
/// - Single IP: `192.168.1.10`
/// - CIDR: `192.168.1.0/24` (excludes network & broadcast for `/0..=/30`)
/// - Dash range: `192.168.1.1-192.168.1.50` or shorthand `192.168.1.1-50`
/// - Exclusion: `!192.168.1.1`
pub fn parse_target_spec(spec: &str) -> Result<Vec<Ipv4Addr>> {
    let mut included = BTreeSet::<u32>::new();
    let mut excluded = BTreeSet::<u32>::new();

    for raw_token in spec.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        let token = raw_token.trim();
        if token.is_empty() {
            continue;
        }
        let (is_excl, body) = if let Some(rest) = token.strip_prefix('!') {
            (true, rest.trim())
        } else {
            (false, token)
        };
        if body.is_empty() {
            continue;
        }

        let ips = expand_single_token(body)?;
        let dst = if is_excl { &mut excluded } else { &mut included };
        for ip in ips {
            dst.insert(u32::from(ip));
            if !is_excl && dst.len() > MAX_TARGETS {
                bail!("Target range exceeds maximum limit of {MAX_TARGETS} hosts");
            }
        }
    }

    if included.is_empty() {
        bail!("No valid IPv4 targets found in specification");
    }

    let result: Vec<Ipv4Addr> = included
        .into_iter()
        .filter(|ip| !excluded.contains(ip))
        .map(Ipv4Addr::from)
        .collect();

    if result.is_empty() {
        bail!("All targets were excluded");
    }
    Ok(result)
}

fn expand_single_token(token: &str) -> Result<Vec<Ipv4Addr>> {
    // 1. CIDR: a.b.c.d/prefix
    if let Some((ip_part, prefix_part)) = token.split_once('/') {
        let ip: Ipv4Addr = ip_part
            .trim()
            .parse()
            .map_err(|_| anyhow!("Invalid IPv4 address in CIDR: {token}"))?;
        let prefix: u32 = prefix_part
            .trim()
            .parse()
            .map_err(|_| anyhow!("Invalid CIDR prefix: {token}"))?;
        if prefix > 32 {
            bail!("CIDR prefix must be 0..=32: {token}");
        }
        let host_bits = 32 - prefix;
        let count: u64 = 1u64 << host_bits;
        if count > MAX_TARGETS as u64 {
            bail!("CIDR {token} contains {count} addresses (max {MAX_TARGETS})");
        }
        let mask = if prefix == 0 {
            0u32
        } else {
            !0u32 << host_bits
        };
        let network = u32::from(ip) & mask;
        let broadcast = network | !mask;
        let (start, end) = if prefix >= 31 {
            (network, broadcast)
        } else {
            (network.saturating_add(1), broadcast.saturating_sub(1))
        };
        return Ok((start..=end).map(Ipv4Addr::from).collect());
    }

    // 2. Dash range: 192.168.1.1-192.168.1.50 or 192.168.1.1-50
    if let Some((left, right)) = token.split_once('-') {
        let start_ip: Ipv4Addr = left
            .trim()
            .parse()
            .map_err(|_| anyhow!("Invalid start IP in range: {token}"))?;
        let end_ip: Ipv4Addr = if let Ok(full) = right.trim().parse::<Ipv4Addr>() {
            full
        } else if let Ok(last_octet) = right.trim().parse::<u8>() {
            let o = start_ip.octets();
            Ipv4Addr::new(o[0], o[1], o[2], last_octet)
        } else {
            bail!("Invalid end IP in range: {token}");
        };
        let s = u32::from(start_ip);
        let e = u32::from(end_ip);
        if e < s {
            bail!("Range end is smaller than start: {token}");
        }
        let count = (e - s) as usize + 1;
        if count > MAX_TARGETS {
            bail!("Range {token} contains {count} addresses (max {MAX_TARGETS})");
        }
        return Ok((s..=e).map(Ipv4Addr::from).collect());
    }

    // 3. Single IPv4
    if let Ok(ip) = token.parse::<Ipv4Addr>() {
        return Ok(vec![ip]);
    }

    // 4. Hostname resolution fallback (sync DNS)
    use std::net::ToSocketAddrs;
    if let Ok(addrs) = (token, 0u16).to_socket_addrs() {
        let v4: Vec<Ipv4Addr> = addrs
            .filter_map(|sa| match sa.ip() {
                std::net::IpAddr::V4(v4) => Some(v4),
                _ => None,
            })
            .collect();
        if !v4.is_empty() {
            return Ok(vec![v4[0]]);
        }
    }

    bail!("Could not parse or resolve target: {token}")
}

/// Parse port specification like `22, 80, 443, 8000-8010`.
pub fn parse_port_spec(spec: &str) -> Result<Vec<u16>> {
    let mut ports = BTreeSet::<u16>::new();
    for raw in spec.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        let tok = raw.trim();
        if tok.is_empty() {
            continue;
        }
        if let Some((a, b)) = tok.split_once('-') {
            let start: u16 = a
                .trim()
                .parse()
                .map_err(|_| anyhow!("Invalid start port: {tok}"))?;
            let end: u16 = b
                .trim()
                .parse()
                .map_err(|_| anyhow!("Invalid end port: {tok}"))?;
            if start == 0 || end < start {
                bail!("Invalid port range: {tok}");
            }
            for p in start..=end {
                ports.insert(p);
            }
        } else {
            let p: u16 = tok
                .parse()
                .map_err(|_| anyhow!("Invalid port number: {tok}"))?;
            if p == 0 {
                bail!("Port 0 is not valid");
            }
            ports.insert(p);
        }
    }
    if ports.is_empty() {
        bail!("No valid ports specified");
    }
    Ok(ports.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cidr_24() {
        let ips = parse_target_spec("192.168.1.0/24").unwrap();
        assert_eq!(ips.len(), 254);
        assert_eq!(ips[0], Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(*ips.last().unwrap(), Ipv4Addr::new(192, 168, 1, 254));
    }

    #[test]
    fn parses_dash_and_exclusion() {
        let ips = parse_target_spec("10.0.0.1-5, !10.0.0.3").unwrap();
        assert_eq!(ips.len(), 4);
        assert!(!ips.contains(&Ipv4Addr::new(10, 0, 0, 3)));
    }

    #[test]
    fn parses_multiple_ranges_and_dedupes_overlap() {
        // Output of the multi-interface picker: several CIDRs joined by ", ".
        let ips = parse_target_spec("192.168.1.0/24, 10.0.10.0/30, 10.0.10.1-2").unwrap();
        assert_eq!(ips.len(), 254 + 2);
        assert!(ips.contains(&Ipv4Addr::new(10, 0, 10, 2)));
    }

    #[test]
    fn parses_port_spec() {
        let ports = parse_port_spec("22, 80, 8000-8002").unwrap();
        assert_eq!(ports, vec![22, 80, 8000, 8001, 8002]);
    }
}
