//! ICMP traceroute built on IcmpSendEcho with an explicit TTL (no admin rights needed).

use std::net::{Ipv4Addr, ToSocketAddrs};

use anyhow::{anyhow, bail, Result};
use netbat_core::TraceHop;

pub const MAX_HOPS_LIMIT: u32 = 30;

#[cfg(windows)]
pub fn trace(target: &str, max_hops: u32) -> Result<Vec<TraceHop>> {
    windows_impl::trace(target, max_hops.clamp(1, MAX_HOPS_LIMIT))
}

#[cfg(not(windows))]
pub fn trace(_target: &str, _max_hops: u32) -> Result<Vec<TraceHop>> {
    bail!("Traceroute is only available on Windows")
}

/// Resolves a hostname or IP to its first IPv4 address.
pub fn resolve_v4(target: &str) -> Result<Ipv4Addr> {
    let t = target.trim();
    if t.is_empty() {
        bail!("Enter a hostname or IP address");
    }
    if let Ok(ip) = t.parse::<Ipv4Addr>() {
        return Ok(ip);
    }
    (t, 0u16)
        .to_socket_addrs()
        .map_err(|e| anyhow!("Could not resolve {t}: {e}"))?
        .find_map(|sa| match sa.ip() {
            std::net::IpAddr::V4(v4) => Some(v4),
            _ => None,
        })
        .ok_or_else(|| anyhow!("No IPv4 address for {t}"))
}

#[cfg(windows)]
mod windows_impl {
    use std::mem::size_of;

    use crate::ffi_buf::AlignedBuf;

    use super::*;
    use windows::Win32::NetworkManagement::IpHelper::{
        IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, ICMP_ECHO_REPLY, IP_OPTION_INFORMATION,
        IP_REQ_TIMED_OUT, IP_SUCCESS, IP_TTL_EXPIRED_TRANSIT,
    };

    const PROBE_TIMEOUT_MS: u32 = 1000;

    pub fn trace(target: &str, max_hops: u32) -> Result<Vec<TraceHop>> {
        let dest = resolve_v4(target)?;
        let dest_raw = u32::from_ne_bytes(dest.octets());
        let handle = unsafe { IcmpCreateFile() }.map_err(|e| anyhow!("ICMP unavailable: {e}"))?;

        let request = [0x52u8; 32];
        let mut reply_buf = AlignedBuf::new(size_of::<ICMP_ECHO_REPLY>() + request.len() + 64);
        let mut hops = Vec::new();

        for ttl in 1..=max_hops {
            let opts = IP_OPTION_INFORMATION {
                Ttl: ttl as u8,
                Tos: 0,
                Flags: 0,
                OptionsSize: 0,
                OptionsData: std::ptr::null_mut(),
            };
            let n = unsafe {
                IcmpSendEcho(
                    handle,
                    dest_raw,
                    request.as_ptr().cast(),
                    request.len() as u16,
                    Some(&opts),
                    reply_buf.as_mut_ptr(),
                    reply_buf.len() as u32,
                    PROBE_TIMEOUT_MS,
                )
            };

            if n == 0 {
                hops.push(TraceHop {
                    hop: ttl,
                    ip: None,
                    rtt_ms: None,
                    status: "* timed out".into(),
                    reached: false,
                });
                continue;
            }

            let reply = unsafe { &*reply_buf.as_ptr::<ICMP_ECHO_REPLY>() };
            let ip = Ipv4Addr::from(reply.Address.to_ne_bytes());
            let rtt = Some(reply.RoundTripTime as f64);
            match reply.Status {
                IP_SUCCESS => {
                    hops.push(TraceHop {
                        hop: ttl,
                        ip: Some(ip.to_string()),
                        rtt_ms: rtt,
                        status: "destination reached".into(),
                        reached: true,
                    });
                    break;
                }
                IP_TTL_EXPIRED_TRANSIT => hops.push(TraceHop {
                    hop: ttl,
                    ip: Some(ip.to_string()),
                    rtt_ms: rtt,
                    status: "router".into(),
                    reached: false,
                }),
                IP_REQ_TIMED_OUT => hops.push(TraceHop {
                    hop: ttl,
                    ip: None,
                    rtt_ms: None,
                    status: "* timed out".into(),
                    reached: false,
                }),
                code => {
                    hops.push(TraceHop {
                        hop: ttl,
                        ip: Some(ip.to_string()),
                        rtt_ms: rtt,
                        status: format!("ICMP status {code}"),
                        reached: false,
                    });
                    break;
                }
            }
        }

        unsafe {
            let _ = IcmpCloseHandle(handle);
        }
        Ok(hops)
    }
}
