//! Active IPv4/IPv6 TCP & UDP connections with owning process, plus process termination
//! and TCP socket closing (IP Helper + QueryFullProcessImageNameW + TerminateProcess + SetTcpEntry).

use netbat_core::ConnectionEntry;

#[cfg(windows)]
pub fn tcp_connections() -> Vec<ConnectionEntry> {
    windows_impl::all_connections()
}

#[cfg(not(windows))]
pub fn tcp_connections() -> Vec<ConnectionEntry> {
    Vec::new()
}

#[cfg(windows)]
pub fn kill_process(pid: u32) -> Result<(), String> {
    windows_impl::kill_process(pid)
}

#[cfg(not(windows))]
pub fn kill_process(_pid: u32) -> Result<(), String> {
    Err("Not supported on this platform".into())
}

#[cfg(windows)]
pub fn close_tcp_connection(
    local_addr: &str,
    local_port: u16,
    remote_addr: &str,
    remote_port: u16,
) -> Result<(), String> {
    windows_impl::close_tcp_connection(local_addr, local_port, remote_addr, remote_port)
}

#[cfg(not(windows))]
pub fn close_tcp_connection(
    _local_addr: &str,
    _local_port: u16,
    _remote_addr: &str,
    _remote_port: u16,
) -> Result<(), String> {
    Err("Not supported on this platform".into())
}

#[cfg(windows)]
pub fn reveal_process_path(path: &str) -> Result<(), String> {
    windows_impl::reveal_process_path(path)
}

#[cfg(not(windows))]
pub fn reveal_process_path(_path: &str) -> Result<(), String> {
    Err("Not supported on this platform".into())
}

/// True when the current process token is elevated (running as Administrator).
#[cfg(windows)]
pub fn is_elevated() -> bool {
    windows_impl::is_elevated()
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    false
}

#[cfg(windows)]
mod windows_impl {
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::path::Path;
    use std::process::Command;

    use crate::ffi_buf::AlignedBuf;
    use netbat_core::ConnectionEntry;
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, ERROR_ELEVATION_REQUIRED, HANDLE};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, SetTcpEntry, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPROW_LH, MIB_TCPROW_LH_0, MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_DELETE_TCB,
        MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
        UDP_TABLE_OWNER_PID,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
        TerminateProcess, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
    };

    const PROTECTED_PROCESSES: &[&str] = &[
        "system",
        "system idle process",
        "csrss.exe",
        "lsass.exe",
        "smss.exe",
        "wininit.exe",
        "services.exe",
        "winlogon.exe",
    ];

    fn state_name(code: u32) -> &'static str {
        match code {
            1 => "CLOSED",
            2 => "LISTEN",
            3 => "SYN_SENT",
            4 => "SYN_RCVD",
            5 => "ESTABLISHED",
            6 => "FIN_WAIT1",
            7 => "FIN_WAIT2",
            8 => "CLOSE_WAIT",
            9 => "CLOSING",
            10 => "LAST_ACK",
            11 => "TIME_WAIT",
            12 => "DELETE_TCB",
            _ => "UNKNOWN",
        }
    }

    fn process_info(pid: u32) -> (String, String) {
        match pid {
            0 => return ("System Idle Process".into(), String::new()),
            4 => return ("System".into(), String::new()),
            _ => {}
        }
        unsafe {
            let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
                return ("(access denied)".into(), String::new());
            };
            let mut buf = vec![0u16; 1024];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_FORMAT(0),
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
            .is_ok();
            let _ = CloseHandle(handle);
            if !ok {
                return ("(unknown)".into(), String::new());
            }
            let full = String::from_utf16_lossy(&buf[..len as usize]);
            let name = full.rsplit('\\').next().unwrap_or(&full).to_string();
            (name, full)
        }
    }

    fn get_proc<'a>(
        cache: &'a mut HashMap<u32, (String, String)>,
        pid: u32,
    ) -> (&'a str, &'a str) {
        let entry = cache.entry(pid).or_insert_with(|| process_info(pid));
        (entry.0.as_str(), entry.1.as_str())
    }

    fn collect_tcp4(out: &mut Vec<ConnectionEntry>, cache: &mut HashMap<u32, (String, String)>) {
        unsafe {
            let mut size: u32 = 0;
            GetExtendedTcpTable(
                None,
                &mut size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if size == 0 {
                return;
            }
            let mut buf = AlignedBuf::new(size as usize);
            let ret = GetExtendedTcpTable(
                Some(buf.as_mut_ptr()),
                &mut size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if ret != 0 {
                return;
            }
            let table = buf.as_ptr::<MIB_TCPTABLE_OWNER_PID>();
            let n = (*table).dwNumEntries as usize;
            let rows = buf.rows((*table).table.as_ptr(), n);
            for r in rows {
                let local_ip = Ipv4Addr::from(u32::from_be(r.dwLocalAddr));
                let remote_ip = Ipv4Addr::from(u32::from_be(r.dwRemoteAddr));
                let lport = u16::from_be(r.dwLocalPort as u16);
                let rport = u16::from_be(r.dwRemotePort as u16);
                let (proc_name, proc_path) = get_proc(cache, r.dwOwningPid);
                let local_addr = local_ip.to_string();
                let remote_addr = remote_ip.to_string();
                out.push(ConnectionEntry {
                    protocol: "TCP".into(),
                    local: format!("{local_addr}:{lport}"),
                    remote: format!("{remote_addr}:{rport}"),
                    local_addr,
                    local_port: lport,
                    remote_addr,
                    remote_port: rport,
                    state: state_name(r.dwState).to_string(),
                    pid: r.dwOwningPid,
                    process: proc_name.to_string(),
                    process_path: proc_path.to_string(),
                    remote_country: String::new(),
                    remote_scope: String::new(),
                });
            }
        }
    }

    fn collect_tcp6(out: &mut Vec<ConnectionEntry>, cache: &mut HashMap<u32, (String, String)>) {
        unsafe {
            let mut size: u32 = 0;
            GetExtendedTcpTable(
                None,
                &mut size,
                false,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if size == 0 {
                return;
            }
            let mut buf = AlignedBuf::new(size as usize);
            let ret = GetExtendedTcpTable(
                Some(buf.as_mut_ptr()),
                &mut size,
                false,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if ret != 0 {
                return;
            }
            let table = buf.as_ptr::<MIB_TCP6TABLE_OWNER_PID>();
            let n = (*table).dwNumEntries as usize;
            let rows = buf.rows((*table).table.as_ptr(), n);
            for r in rows {
                let local_ip = Ipv6Addr::from(r.ucLocalAddr);
                let remote_ip = Ipv6Addr::from(r.ucRemoteAddr);
                let lport = u16::from_be(r.dwLocalPort as u16);
                let rport = u16::from_be(r.dwRemotePort as u16);
                let (proc_name, proc_path) = get_proc(cache, r.dwOwningPid);
                let local_addr = local_ip.to_string();
                let remote_addr = remote_ip.to_string();
                out.push(ConnectionEntry {
                    protocol: "TCP6".into(),
                    local: format!("[{local_addr}]:{lport}"),
                    remote: format!("[{remote_addr}]:{rport}"),
                    local_addr,
                    local_port: lport,
                    remote_addr,
                    remote_port: rport,
                    state: state_name(r.dwState).to_string(),
                    pid: r.dwOwningPid,
                    process: proc_name.to_string(),
                    process_path: proc_path.to_string(),
                    remote_country: String::new(),
                    remote_scope: String::new(),
                });
            }
        }
    }

    fn collect_udp4(out: &mut Vec<ConnectionEntry>, cache: &mut HashMap<u32, (String, String)>) {
        unsafe {
            let mut size: u32 = 0;
            GetExtendedUdpTable(
                None,
                &mut size,
                false,
                AF_INET.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if size == 0 {
                return;
            }
            let mut buf = AlignedBuf::new(size as usize);
            let ret = GetExtendedUdpTable(
                Some(buf.as_mut_ptr()),
                &mut size,
                false,
                AF_INET.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if ret != 0 {
                return;
            }
            let table = buf.as_ptr::<MIB_UDPTABLE_OWNER_PID>();
            let n = (*table).dwNumEntries as usize;
            let rows = buf.rows((*table).table.as_ptr(), n);
            for r in rows {
                let local_ip = Ipv4Addr::from(u32::from_be(r.dwLocalAddr));
                let lport = u16::from_be(r.dwLocalPort as u16);
                let (proc_name, proc_path) = get_proc(cache, r.dwOwningPid);
                let local_addr = local_ip.to_string();
                out.push(ConnectionEntry {
                    protocol: "UDP".into(),
                    local: format!("{local_addr}:{lport}"),
                    remote: "*:*".into(),
                    local_addr,
                    local_port: lport,
                    remote_addr: "*".into(),
                    remote_port: 0,
                    state: "LISTEN".into(),
                    pid: r.dwOwningPid,
                    process: proc_name.to_string(),
                    process_path: proc_path.to_string(),
                    remote_country: String::new(),
                    remote_scope: String::new(),
                });
            }
        }
    }

    fn collect_udp6(out: &mut Vec<ConnectionEntry>, cache: &mut HashMap<u32, (String, String)>) {
        unsafe {
            let mut size: u32 = 0;
            GetExtendedUdpTable(
                None,
                &mut size,
                false,
                AF_INET6.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if size == 0 {
                return;
            }
            let mut buf = AlignedBuf::new(size as usize);
            let ret = GetExtendedUdpTable(
                Some(buf.as_mut_ptr()),
                &mut size,
                false,
                AF_INET6.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if ret != 0 {
                return;
            }
            let table = buf.as_ptr::<MIB_UDP6TABLE_OWNER_PID>();
            let n = (*table).dwNumEntries as usize;
            let rows = buf.rows((*table).table.as_ptr(), n);
            for r in rows {
                let local_ip = Ipv6Addr::from(r.ucLocalAddr);
                let lport = u16::from_be(r.dwLocalPort as u16);
                let (proc_name, proc_path) = get_proc(cache, r.dwOwningPid);
                let local_addr = local_ip.to_string();
                out.push(ConnectionEntry {
                    protocol: "UDP6".into(),
                    local: format!("[{local_addr}]:{lport}"),
                    remote: "*:*".into(),
                    local_addr,
                    local_port: lport,
                    remote_addr: "*".into(),
                    remote_port: 0,
                    state: "LISTEN".into(),
                    pid: r.dwOwningPid,
                    process: proc_name.to_string(),
                    process_path: proc_path.to_string(),
                    remote_country: String::new(),
                    remote_scope: String::new(),
                });
            }
        }
    }

    pub fn all_connections() -> Vec<ConnectionEntry> {
        let mut out = Vec::new();
        let mut cache: HashMap<u32, (String, String)> = HashMap::new();
        collect_tcp4(&mut out, &mut cache);
        collect_tcp6(&mut out, &mut cache);
        collect_udp4(&mut out, &mut cache);
        collect_udp6(&mut out, &mut cache);
        out
    }

    pub fn kill_process(pid: u32) -> Result<(), String> {
        if pid == 0 || pid == 4 {
            return Err("Refusing to terminate protected Windows system PID.".into());
        }
        let (name, _) = process_info(pid);
        let lower = name.to_ascii_lowercase();
        if PROTECTED_PROCESSES.contains(&lower.as_str()) {
            return Err(format!("Refusing to terminate critical system process ({name})."));
        }
        unsafe {
            let handle = OpenProcess(PROCESS_TERMINATE, false, pid).map_err(|e| {
                if e.code() == ERROR_ACCESS_DENIED.to_hresult() {
                    format!("Access denied terminating PID {pid} ({name}). Try running NetBat as Administrator.")
                } else {
                    format!("OpenProcess failed for PID {pid}: {e}")
                }
            })?;
            let res = TerminateProcess(handle, 1);
            let _ = CloseHandle(handle);
            res.map_err(|e| format!("TerminateProcess failed for PID {pid}: {e}"))
        }
    }

    pub fn close_tcp_connection(
        local_addr: &str,
        local_port: u16,
        remote_addr: &str,
        remote_port: u16,
    ) -> Result<(), String> {
        let local_ip: Ipv4Addr = local_addr
            .parse()
            .map_err(|_| "Close Connection is only supported for IPv4 TCP sockets.".to_string())?;
        let remote_ip: Ipv4Addr = remote_addr
            .parse()
            .map_err(|_| "Close Connection is only supported for IPv4 TCP sockets.".to_string())?;

        let row = MIB_TCPROW_LH {
            Anonymous: MIB_TCPROW_LH_0 {
                State: MIB_TCP_STATE_DELETE_TCB,
            },
            dwLocalAddr: u32::from_ne_bytes(local_ip.octets()),
            dwLocalPort: u32::from(local_port.to_be()),
            dwRemoteAddr: u32::from_ne_bytes(remote_ip.octets()),
            dwRemotePort: u32::from(remote_port.to_be()),
        };

        let ret = unsafe { SetTcpEntry(&row) };
        if ret == 0 {
            Ok(())
        } else if ret == ERROR_ACCESS_DENIED.0 || ret == ERROR_ELEVATION_REQUIRED.0 {
            Err("Requires Administrator privileges to close TCP connections.".into())
        } else {
            Err(format!("SetTcpEntry failed (Win32 error {ret})."))
        }
    }

    pub fn is_elevated() -> bool {
        unsafe {
            let mut token = HANDLE::default();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION::default();
            let mut ret_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                Some((&mut elevation as *mut TOKEN_ELEVATION).cast::<c_void>()),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            )
            .is_ok();
            let _ = CloseHandle(token);
            ok && elevation.TokenIsElevated != 0
        }
    }

    pub fn reveal_process_path(path: &str) -> Result<(), String> {
        let trimmed = path.trim();
        if trimmed.is_empty() || !Path::new(trimmed).exists() {
            return Err("Executable path is not available for this process.".into());
        }
        Command::new("explorer.exe")
            .arg("/select,")
            .arg(trimmed)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Failed to open Explorer: {e}"))
    }
}
