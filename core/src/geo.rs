//! Offline IP -> country lookup and remote address scope (local / LAN / public).
//!
//! Country data: DB-IP Lite Country (CC BY 4.0, "IP Geolocation by DB-IP", https://db-ip.com),
//! packed by `scripts/build-geo.mjs`:
//!   - `ipv4_country.bin`: 10-byte records = start u32 BE | end u32 BE | country ASCII[2].
//!   - `ipv6_country.bin`: 10-byte records = /64 start u64 BE | country ASCII[2]; "\0\0" = unknown.
//!     IPv6 is stored at /64 granularity, so only the top 64 bits of an address are used.
//! Records are sorted by start and never overlap.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const V4_TABLE: &[u8] = include_bytes!("data/ipv4_country.bin");
const V6_TABLE: &[u8] = include_bytes!("data/ipv6_country.bin");
const V4_REC: usize = 10;
const V6_REC: usize = 10;

/// Binary search over `start | end | cc` records (IPv4).
fn lookup_ranged(table: &'static [u8], rec: usize, key: &[u8]) -> Option<&'static str> {
    let key_len = (rec - 2) / 2;
    let n = table.len() / rec;
    let (mut lo, mut hi) = (0usize, n);
    while lo < hi {
        let mid = (lo + hi) / 2;
        let o = mid * rec;
        if &table[o..o + key_len] <= key {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if lo == 0 {
        return None;
    }
    let o = (lo - 1) * rec;
    if key <= &table[o + key_len..o + 2 * key_len] {
        code(&table[o + 2 * key_len..o + rec])
    } else {
        None
    }
}

/// Binary search over `start | cc` records (IPv6 /64 table). A record covers up to the next start.
fn lookup_prefix(table: &'static [u8], rec: usize, key: &[u8]) -> Option<&'static str> {
    let key_len = rec - 2;
    let n = table.len() / rec;
    let (mut lo, mut hi) = (0usize, n);
    while lo < hi {
        let mid = (lo + hi) / 2;
        let o = mid * rec;
        if &table[o..o + key_len] <= key {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if lo == 0 {
        return None;
    }
    let o = (lo - 1) * rec;
    code(&table[o + key_len..o + rec])
}

fn code(bytes: &'static [u8]) -> Option<&'static str> {
    match std::str::from_utf8(bytes) {
        Ok(c) if !c.is_empty() && c != "\0\0" => Some(c),
        _ => None,
    }
}

/// ISO 3166-1 alpha-2 country (uppercase, e.g. "US") for an IPv4 address, if known.
pub fn country_code(ip: Ipv4Addr) -> Option<&'static str> {
    lookup_ranged(V4_TABLE, V4_REC, &ip.octets())
}

/// ISO 3166-1 alpha-2 country for an IPv6 address, if known (/64 granularity).
pub fn country_code_v6(ip: Ipv6Addr) -> Option<&'static str> {
    lookup_prefix(V6_TABLE, V6_REC, &ip.octets()[..8])
}

/// Where an address lives relative to this machine: "local" (loopback), "lan" (private / link-local /
/// unique-local), or "" (public or unspecified).
pub fn remote_scope(ip: IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(v4) => scope_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => scope_v4(v4),
            None => scope_v6(v6),
        },
    }
}

fn scope_v4(ip: Ipv4Addr) -> &'static str {
    if ip.is_loopback() {
        "local"
    } else if ip.is_private() || ip.is_link_local() {
        "lan"
    } else {
        ""
    }
}

fn scope_v6(ip: Ipv6Addr) -> &'static str {
    let first = ip.segments()[0];
    if ip.is_loopback() {
        "local"
    } else if (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80 {
        // fc00::/7 unique local, fe80::/10 link-local
        "lan"
    } else {
        ""
    }
}

/// Scope plus country for a remote address. Country is only looked up for public, routable addresses,
/// so loopback, LAN, unspecified (0.0.0.0 / ::) and multicast never get a flag.
pub fn classify_remote(ip: IpAddr) -> (&'static str, Option<&'static str>) {
    let scope = remote_scope(ip);
    if !scope.is_empty() || ip.is_unspecified() || ip.is_multicast() {
        return (scope, None);
    }
    let country = match ip {
        IpAddr::V4(v4) => country_code(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => country_code(v4),
            None => country_code_v6(v6),
        },
    };
    (scope, country)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn known_public_addresses_resolve() {
        assert_eq!(country_code("8.8.8.8".parse().unwrap()), Some("US"));
        assert!(country_code("1.1.1.1".parse().unwrap()).is_some());
    }

    #[test]
    fn ipv6_public_address_resolves() {
        // Source row: 2001:4860:1c00::-2001:4860:1dff:... is US in DB-IP Lite.
        assert_eq!(country_code_v6("2001:4860:1c00::1".parse().unwrap()), Some("US"));
    }

    #[test]
    fn scope_classification() {
        assert_eq!(remote_scope(ip("127.0.0.1")), "local");
        assert_eq!(remote_scope(ip("::1")), "local");
        assert_eq!(remote_scope(ip("192.168.1.10")), "lan");
        assert_eq!(remote_scope(ip("10.1.2.3")), "lan");
        assert_eq!(remote_scope(ip("172.16.5.5")), "lan");
        assert_eq!(remote_scope(ip("169.254.9.9")), "lan");
        assert_eq!(remote_scope(ip("fd12:3456::1")), "lan");
        assert_eq!(remote_scope(ip("fe80::1")), "lan");
        assert_eq!(remote_scope(ip("::ffff:192.168.1.5")), "lan");
        assert_eq!(remote_scope(ip("8.8.8.8")), "");
        assert_eq!(remote_scope(ip("2001:4860:4860::8888")), "");
    }

    #[test]
    fn local_lan_unspecified_get_no_flag() {
        for s in ["127.0.0.1", "192.168.1.10", "0.0.0.0", "::", "::1", "fe80::1", "224.0.0.1"] {
            assert_eq!(classify_remote(ip(s)).1, None, "{s} should have no country");
        }
    }

    #[test]
    fn public_addresses_get_a_flag() {
        assert_eq!(classify_remote(ip("8.8.8.8")), ("", Some("US")));
        assert_eq!(classify_remote(ip("2001:4860:1c00::1")), ("", Some("US")));
    }
}
