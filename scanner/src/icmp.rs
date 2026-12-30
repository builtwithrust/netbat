//! High-speed Windows IP Helper ICMP echo (no admin, no ping.exe) with TTL extraction.

use std::net::Ipv4Addr;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct IcmpReply {
    pub alive: bool,
    pub rtt_ms: Option<f64>,
    pub ttl: Option<u8>,
}

pub async fn ping_ipv4(ip: Ipv4Addr, timeout: Duration) -> IcmpReply {
    #[cfg(windows)]
    {
        tokio::task::spawn_blocking(move || windows_icmp::ping(ip, timeout))
            .await
            .unwrap_or(IcmpReply {
                alive: false,
                rtt_ms: None,
                ttl: None,
            })
    }
    #[cfg(not(windows))]
    {
        let _ = (ip, timeout);
        IcmpReply {
            alive: false,
            rtt_ms: None,
            ttl: None,
        }
    }
}

#[cfg(windows)]
mod windows_icmp {
    use std::mem::size_of;

    use crate::ffi_buf::AlignedBuf;
    use std::net::Ipv4Addr;
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    use parking_lot::Mutex;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::NetworkManagement::IpHelper::{
        IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, ICMP_ECHO_REPLY,
    };

    use super::IcmpReply;

    struct IcmpHandle(HANDLE);
    unsafe impl Send for IcmpHandle {}
    unsafe impl Sync for IcmpHandle {}

    impl Drop for IcmpHandle {
        fn drop(&mut self) {
            unsafe {
                let _ = IcmpCloseHandle(self.0);
            }
        }
    }

    const POOL_SIZE: usize = 48;

    fn pool() -> Option<&'static [Mutex<IcmpHandle>]> {
        static POOL: OnceLock<Vec<Mutex<IcmpHandle>>> = OnceLock::new();
        if let Some(p) = POOL.get() {
            return Some(p.as_slice());
        }
        let mut handles = Vec::with_capacity(POOL_SIZE);
        for _ in 0..POOL_SIZE {
            if let Ok(raw) = unsafe { IcmpCreateFile() } {
                handles.push(Mutex::new(IcmpHandle(raw)));
            }
        }
        if handles.is_empty() {
            return None;
        }
        let _ = POOL.set(handles);
        POOL.get().map(|v| v.as_slice())
    }

    pub fn ping(v4: Ipv4Addr, timeout: Duration) -> IcmpReply {
        let Some(p) = pool() else {
            return fail();
        };
        let guard = p
            .iter()
            .find_map(|slot| slot.try_lock())
            .unwrap_or_else(|| p[0].lock());

        unsafe {
            let dest = u32::from_ne_bytes(v4.octets());
            let request = [0x52u8; 32];
            // Docs: reply + request + 8 bytes ICMP error + IO_STATUS_BLOCK; extra slack is harmless.
            let mut reply_buf = AlignedBuf::new(size_of::<ICMP_ECHO_REPLY>() + request.len() + 64);
            let timeout_ms = timeout.as_millis().clamp(1, u32::MAX as u128) as u32;

            let started = Instant::now();
            let n = IcmpSendEcho(
                guard.0,
                dest,
                request.as_ptr().cast(),
                request.len() as u16,
                None,
                reply_buf.as_mut_ptr(),
                reply_buf.len() as u32,
                timeout_ms,
            );
            let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;

            if n == 0 {
                return fail();
            }

            let reply = &*reply_buf.as_ptr::<ICMP_ECHO_REPLY>();
            if reply.Status != 0 {
                return fail();
            }

            let api = reply.RoundTripTime as f64;
            let rtt = if api > 0.0 {
                if (elapsed_ms - api).abs() <= 2.0 {
                    elapsed_ms
                } else {
                    api
                }
            } else {
                elapsed_ms.max(0.1)
            };

            IcmpReply {
                alive: true,
                rtt_ms: Some((rtt * 10.0).round() / 10.0),
                ttl: Some(reply.Options.Ttl),
            }
        }
    }

    fn fail() -> IcmpReply {
        IcmpReply {
            alive: false,
            rtt_ms: None,
            ttl: None,
        }
    }
}
