use netbat_core::AdapterInfo;

/// Enumerate active local IPv4 network interfaces and their CIDR subnets.
pub fn list_local_adapters() -> Vec<AdapterInfo> {
    #[cfg(windows)]
    {
        windows_adapters::enumerate()
    }
    #[cfg(not(windows))]
    {
        vec![AdapterInfo {
            name: "eth0".into(),
            description: "Default LAN".into(),
            ip: "192.168.1.100".into(),
            prefix_len: 24,
            cidr: "192.168.1.0/24".into(),
            broadcast: "192.168.1.255".into(),
        }]
    }
}

#[cfg(windows)]
mod windows_adapters {
    use std::net::Ipv4Addr;

    use crate::ffi_buf::AlignedBuf;
    use netbat_core::AdapterInfo;
    use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    pub fn enumerate() -> Vec<AdapterInfo> {
        let mut results = Vec::new();
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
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
            if ret == ERROR_BUFFER_OVERFLOW.0 {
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
                return results;
            }

            let mut curr = buf.as_ptr::<IP_ADAPTER_ADDRESSES_LH>();
            while !curr.is_null() {
                let adapter = &*curr;
                if adapter.OperStatus == IfOperStatusUp {
                    let friendly = adapter
                        .FriendlyName
                        .to_string()
                        .unwrap_or_else(|_| "Adapter".into());
                    let desc = adapter
                        .Description
                        .to_string()
                        .unwrap_or_else(|_| friendly.clone());

                    let mut uni = adapter.FirstUnicastAddress;
                    while !uni.is_null() {
                        let ua = &*uni;
                        let sa = ua.Address.lpSockaddr;
                        if !sa.is_null() && (*sa).sa_family == AF_INET {
                            let sin = &*(sa as *const SOCKADDR_IN);
                            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.S_un.S_addr));
                            if !ip.is_loopback() && !ip.is_link_local() {
                                let prefix = ua.OnLinkPrefixLength.min(32);
                                // Clamp huge subnets to /24 around local IP for safe default scanning
                                let scan_prefix = if prefix < 20 { 24 } else { prefix };
                                let mask = if scan_prefix == 0 {
                                    0u32
                                } else {
                                    !0u32 << (32 - scan_prefix)
                                };
                                let net = Ipv4Addr::from(u32::from(ip) & mask);
                                let bcast = Ipv4Addr::from(u32::from(net) | !mask);
                                results.push(AdapterInfo {
                                    name: friendly.clone(),
                                    description: desc.clone(),
                                    ip: ip.to_string(),
                                    prefix_len: scan_prefix,
                                    cidr: format!("{net}/{scan_prefix}"),
                                    broadcast: bcast.to_string(),
                                });
                            }
                        }
                        uni = ua.Next;
                    }
                }
                curr = adapter.Next;
            }
        }
        // Prefer standard LAN subnets (prefix < 32, non-CGNAT 100.64.0.0/10) first
        results.sort_by_key(|a| {
            let is_host_only = a.prefix_len >= 31;
            let is_cgnat = a.ip.starts_with("100.");
            (is_host_only, is_cgnat)
        });
        results
    }
}
