//! Windows L2 ARP resolution via `SendARP` — resolves MAC addresses and discovers
//! local-subnet hosts even when Windows Firewall drops ICMP ping.

use std::net::Ipv4Addr;

pub async fn send_arp(ip: Ipv4Addr) -> Option<String> {
    #[cfg(windows)]
    {
        tokio::task::spawn_blocking(move || windows_arp::resolve(ip))
            .await
            .ok()
            .flatten()
    }
    #[cfg(not(windows))]
    {
        let _ = ip;
        None
    }
}

#[cfg(windows)]
mod windows_arp {
    use std::net::Ipv4Addr;

    use windows::Win32::Foundation::NO_ERROR;
    use windows::Win32::NetworkManagement::IpHelper::SendARP;

    pub fn resolve(ip: Ipv4Addr) -> Option<String> {
        let dest = u32::from_ne_bytes(ip.octets());
        let mut mac_buf = [0u8; 8];
        let mut mac_len: u32 = 6;

        let ret = unsafe { SendARP(dest, 0, mac_buf.as_mut_ptr().cast(), &mut mac_len) };
        if ret != NO_ERROR.0 || mac_len != 6 {
            return None;
        }
        Some(format!(
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            mac_buf[0], mac_buf[1], mac_buf[2], mac_buf[3], mac_buf[4], mac_buf[5]
        ))
    }
}
