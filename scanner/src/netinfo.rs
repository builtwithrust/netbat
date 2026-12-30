//! Local network introspection through IP Helper: adapter details (gateway, DNS, DHCP),
//! ARP neighbour table and IPv4 routing table. No admin rights required.

use netbat_core::{AdapterDetail, ArpEntry, RouteEntry};

#[cfg(windows)]
pub fn adapter_details() -> Vec<AdapterDetail> {
    windows_impl::adapter_details()
}

#[cfg(windows)]
pub fn arp_table() -> Vec<ArpEntry> {
    windows_impl::arp_table()
}

#[cfg(windows)]
pub fn route_table() -> Vec<RouteEntry> {
    windows_impl::route_table()
}

#[cfg(not(windows))]
pub fn adapter_details() -> Vec<AdapterDetail> {
    Vec::new()
}

#[cfg(not(windows))]
pub fn arp_table() -> Vec<ArpEntry> {
    Vec::new()
}

#[cfg(not(windows))]
pub fn route_table() -> Vec<RouteEntry> {
    Vec::new()
}

#[cfg(windows)]
mod windows_impl {
    use std::collections::HashMap;
    use std::net::Ipv4Addr;

    use crate::ffi_buf::AlignedBuf;
    use chrono::{Local, TimeZone};
    use netbat_core::{AdapterDetail, ArpEntry, RouteEntry};
    use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetAdaptersAddresses, GetAdaptersInfo, GetIpForwardTable2, GetIpNetTable2,
        GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
        IP_ADAPTER_ADDRESSES_LH, IP_ADAPTER_DHCP_ENABLED, IP_ADAPTER_INFO, MIB_IPFORWARD_TABLE2,
        MIB_IPNET_TABLE2,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN, SOCKET_ADDRESS};

    fn fmt_mac(bytes: &[u8]) -> String {
        bytes
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    }

    fn fmt_ts(secs: i64) -> Option<String> {
        if secs <= 0 {
            return None;
        }
        Local
            .timestamp_opt(secs, 0)
            .single()
            .map(|d| d.format("%Y-%m-%d %H:%M").to_string())
    }

    /// Reads an IPv4 address out of a SOCKET_ADDRESS, if it holds one.
    unsafe fn sock_v4(sa: &SOCKET_ADDRESS) -> Option<Ipv4Addr> {
        if sa.lpSockaddr.is_null() || (*sa.lpSockaddr).sa_family != AF_INET {
            return None;
        }
        let sin = &*(sa.lpSockaddr as *const SOCKADDR_IN);
        Some(Ipv4Addr::from(u32::from_be(sin.sin_addr.S_un.S_addr)))
    }

    /// Calls GetAdaptersAddresses with the given flags and returns the raw buffer.
    fn adapter_buffer() -> Option<AlignedBuf> {
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_INCLUDE_GATEWAYS;
        let mut size: u32 = 16 * 1024;
        let mut buf = AlignedBuf::new(size as usize);
        unsafe {
            let mut ret = GetAdaptersAddresses(
                AF_INET.0 as u32,
                flags,
                None,
                Some(buf.as_mut_ptr::<IP_ADAPTER_ADDRESSES_LH>()),
                &mut size,
            );
            if ret == windows::Win32::Foundation::ERROR_BUFFER_OVERFLOW.0 {
                buf = AlignedBuf::new(size as usize);
                ret = GetAdaptersAddresses(
                    AF_INET.0 as u32,
                    flags,
                    None,
                    Some(buf.as_mut_ptr::<IP_ADAPTER_ADDRESSES_LH>()),
                    &mut size,
                );
            }
            if ret != NO_ERROR.0 {
                return None;
            }
        }
        Some(buf)
    }

    /// Maps interface index to friendly name for every adapter (up or down).
    fn ifindex_names(buf: &AlignedBuf) -> HashMap<u32, String> {
        let mut map = HashMap::new();
        let mut curr = buf.as_ptr::<IP_ADAPTER_ADDRESSES_LH>();
        unsafe {
            while !curr.is_null() {
                let a = &*curr;
                let name = a.FriendlyName.to_string().unwrap_or_default();
                map.insert(a.Anonymous1.Anonymous.IfIndex, name);
                curr = a.Next;
            }
        }
        map
    }

    /// Lease times are only exposed by the legacy GetAdaptersInfo API, keyed by interface index.
    fn lease_times() -> HashMap<u32, (i64, i64)> {
        let mut map = HashMap::new();
        unsafe {
            let mut size: u32 = 0;
            if GetAdaptersInfo(None, &mut size) != ERROR_BUFFER_OVERFLOW.0 || size == 0 {
                return map;
            }
            let mut buf = AlignedBuf::new(size as usize);
            let ptr = buf.as_mut_ptr::<IP_ADAPTER_INFO>();
            if GetAdaptersInfo(Some(ptr), &mut size) != NO_ERROR.0 {
                return map;
            }
            let mut cur = ptr as *const IP_ADAPTER_INFO;
            while !cur.is_null() {
                let a = &*cur;
                map.insert(a.Index, (a.LeaseObtained, a.LeaseExpires));
                cur = a.Next;
            }
        }
        map
    }

    pub fn adapter_details() -> Vec<AdapterDetail> {
        let Some(buf) = adapter_buffer() else {
            return Vec::new();
        };
        let leases = lease_times();
        let mut out = Vec::new();
        let mut curr = buf.as_ptr::<IP_ADAPTER_ADDRESSES_LH>();
        unsafe {
            while !curr.is_null() {
                let a = &*curr;
                if a.OperStatus == IfOperStatusUp {
                    let mut ipv4 = Vec::new();
                    let mut uni = a.FirstUnicastAddress;
                    while !uni.is_null() {
                        let ua = &*uni;
                        if let Some(ip) = sock_v4(&ua.Address) {
                            ipv4.push(format!("{ip}/{}", ua.OnLinkPrefixLength));
                        }
                        uni = ua.Next;
                    }

                    if !ipv4.is_empty() {
                        let mut gateways = Vec::new();
                        let mut gw = a.FirstGatewayAddress;
                        while !gw.is_null() {
                            let g = &*gw;
                            if let Some(ip) = sock_v4(&g.Address) {
                                gateways.push(ip.to_string());
                            }
                            gw = g.Next;
                        }

                        let mut dns_servers = Vec::new();
                        let mut dns = a.FirstDnsServerAddress;
                        while !dns.is_null() {
                            let d = &*dns;
                            if let Some(ip) = sock_v4(&d.Address) {
                                dns_servers.push(ip.to_string());
                            }
                            dns = d.Next;
                        }

                        let dhcp_enabled = a.Anonymous2.Flags & IP_ADAPTER_DHCP_ENABLED != 0;
                        let if_index = a.Anonymous1.Anonymous.IfIndex;
                        let (obtained, expires) = leases.get(&if_index).copied().unwrap_or((0, 0));
                        out.push(AdapterDetail {
                            name: a.FriendlyName.to_string().unwrap_or_default(),
                            description: a.Description.to_string().unwrap_or_default(),
                            if_index: a.Anonymous1.Anonymous.IfIndex,
                            mac: fmt_mac(&a.PhysicalAddress[..(a.PhysicalAddressLength as usize).min(a.PhysicalAddress.len())]),
                            ipv4,
                            gateways,
                            dns_servers,
                            dhcp_enabled,
                            dhcp_server: sock_v4(&a.Dhcpv4Server).map(|ip| ip.to_string()),
                            lease_obtained: fmt_ts(obtained),
                            lease_expires: fmt_ts(expires),
                        });
                    }
                }
                curr = a.Next;
            }
        }
        out
    }

    fn neighbour_state(code: i32) -> &'static str {
        match code {
            0 => "Unreachable",
            1 => "Incomplete",
            2 => "Probe",
            3 => "Delay",
            4 => "Stale",
            5 => "Reachable",
            6 => "Permanent",
            _ => "Unknown",
        }
    }

    pub fn arp_table() -> Vec<ArpEntry> {
        let Some(buf) = adapter_buffer() else {
            return Vec::new();
        };
        let names = ifindex_names(&buf);
        let mut out = Vec::new();
        unsafe {
            let mut table: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
            if GetIpNetTable2(AF_INET, &mut table).0 != 0 || table.is_null() {
                return out;
            }
            let n = (*table).NumEntries as usize;
            let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), n);
            for r in rows {
                // Skip entries without a usable MAC (multicast / incomplete probes show as zeros).
                let len = r.PhysicalAddressLength as usize;
                if len == 0 {
                    continue;
                }
                let ip = Ipv4Addr::from(u32::from_be(r.Address.Ipv4.sin_addr.S_un.S_addr));
                let interface = names
                    .get(&r.InterfaceIndex)
                    .cloned()
                    .unwrap_or_else(|| format!("if {}", r.InterfaceIndex));
                out.push(ArpEntry {
                    ip: ip.to_string(),
                    mac: fmt_mac(&r.PhysicalAddress[..len.min(r.PhysicalAddress.len())]),
                    interface,
                    state: neighbour_state(r.State.0).to_string(),
                });
            }
            FreeMibTable(table.cast());
        }
        out.sort_by_key(|e| {
            e.ip.parse::<Ipv4Addr>()
                .map(u32::from)
                .unwrap_or(u32::MAX)
        });
        out
    }

    pub fn route_table() -> Vec<RouteEntry> {
        let names = adapter_buffer().map(|b| ifindex_names(&b)).unwrap_or_default();
        let mut out = Vec::new();
        unsafe {
            let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
            if GetIpForwardTable2(AF_INET, &mut table).0 != 0 || table.is_null() {
                return out;
            }
            let n = (*table).NumEntries as usize;
            let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), n);
            for r in rows {
                let dest = Ipv4Addr::from(u32::from_be(
                    r.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr,
                ));
                let next_hop = Ipv4Addr::from(u32::from_be(r.NextHop.Ipv4.sin_addr.S_un.S_addr));
                let interface = names
                    .get(&r.InterfaceIndex)
                    .cloned()
                    .unwrap_or_else(|| format!("if {}", r.InterfaceIndex));
                out.push(RouteEntry {
                    destination: dest.to_string(),
                    prefix_len: r.DestinationPrefix.PrefixLength,
                    next_hop: next_hop.to_string(),
                    interface,
                    metric: r.Metric,
                });
            }
            FreeMibTable(table.cast());
        }
        out.sort_by(|a, b| {
            let da = a.destination.parse::<Ipv4Addr>().map(u32::from).unwrap_or(0);
            let db = b.destination.parse::<Ipv4Addr>().map(u32::from).unwrap_or(0);
            da.cmp(&db)
                .then(b.prefix_len.cmp(&a.prefix_len))
                .then(a.metric.cmp(&b.metric))
        });
        out
    }
}
