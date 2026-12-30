//! DNS lookups through the Windows DNS client (`DnsQuery_W`), so results match what the
//! system resolver sees (VPN / split-DNS included).

use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::{anyhow, bail, Result};
use netbat_core::DnsRecord;

/// Supported record types, as typed in the UI.
pub const SUPPORTED_TYPES: &[&str] = &["A", "AAAA", "MX", "TXT", "NS", "CNAME", "PTR"];

#[cfg(windows)]
pub fn lookup(name: &str, rtype: &str) -> Result<Vec<DnsRecord>> {
    windows_impl::lookup(name, rtype)
}

#[cfg(not(windows))]
pub fn lookup(_name: &str, _rtype: &str) -> Result<Vec<DnsRecord>> {
    bail!("DNS lookup is only available on Windows")
}

/// Builds the query name. PTR queries accept an IPv4 address and are converted to `in-addr.arpa`.
pub fn query_name(name: &str, rtype: &str) -> Result<String> {
    let name = name.trim().trim_end_matches('.');
    if name.is_empty() {
        bail!("Enter a hostname or IP address");
    }
    if rtype == "PTR" {
        if let Ok(ip) = name.parse::<Ipv4Addr>() {
            let o = ip.octets();
            return Ok(format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]));
        }
    }
    Ok(name.to_string())
}

#[cfg(windows)]
mod windows_impl {
    use std::ffi::c_void;
    use std::ptr;

    use super::*;
    use windows::core::PCWSTR;
    use windows::Win32::NetworkManagement::Dns::{
        DnsFree, DnsQuery_W, DnsFreeRecordList, DNS_QUERY_STANDARD, DNS_RECORDA, DNS_RECORDW,
        DNS_TYPE, DNS_TYPE_A, DNS_TYPE_AAAA, DNS_TYPE_CNAME, DNS_TYPE_MX, DNS_TYPE_NS,
        DNS_TYPE_PTR, DNS_TYPE_TEXT,
    };

    fn type_code(rtype: &str) -> Result<DNS_TYPE> {
        Ok(match rtype {
            "A" => DNS_TYPE_A,
            "AAAA" => DNS_TYPE_AAAA,
            "MX" => DNS_TYPE_MX,
            "TXT" => DNS_TYPE_TEXT,
            "NS" => DNS_TYPE_NS,
            "CNAME" => DNS_TYPE_CNAME,
            "PTR" => DNS_TYPE_PTR,
            other => bail!("Unsupported record type: {other}"),
        })
    }

    pub fn lookup(name: &str, rtype: &str) -> Result<Vec<DnsRecord>> {
        let rtype = rtype.trim().to_ascii_uppercase();
        let code = type_code(&rtype)?;
        let qname = query_name(name, &rtype)?;
        let wide: Vec<u16> = qname.encode_utf16().chain(std::iter::once(0)).collect();

        let mut results: *mut DNS_RECORDA = ptr::null_mut();
        let rc = unsafe {
            DnsQuery_W(
                PCWSTR(wide.as_ptr()),
                code,
                DNS_QUERY_STANDARD,
                None,
                &mut results,
                None,
            )
        };

        // 9501 = DNS_INFO_NO_RECORDS, 9003 = name does not exist: both mean "no answer".
        if rc.0 == 9501 || rc.0 == 9003 {
            return Ok(Vec::new());
        }
        if rc.0 != 0 {
            return Err(anyhow!("DNS query failed (error {})", rc.0));
        }

        let mut out = Vec::new();
        unsafe {
            let mut cur = results as *const DNS_RECORDW;
            while !cur.is_null() {
                let r = &*cur;
                let owner = r.pName.to_string().unwrap_or_default();
                let value = match r.wType {
                    t if t == DNS_TYPE_A.0 => {
                        Ipv4Addr::from(u32::from_be(r.Data.A.IpAddress)).to_string()
                    }
                    t if t == DNS_TYPE_AAAA.0 => {
                        Ipv6Addr::from(r.Data.AAAA.Ip6Address.IP6Byte).to_string()
                    }
                    t if t == DNS_TYPE_PTR.0 || t == DNS_TYPE_NS.0 || t == DNS_TYPE_CNAME.0 => {
                        r.Data.PTR.pNameHost.to_string().unwrap_or_default()
                    }
                    t if t == DNS_TYPE_MX.0 => format!(
                        "{} (preference {})",
                        r.Data.MX.pNameExchange.to_string().unwrap_or_default(),
                        r.Data.MX.wPreference
                    ),
                    t if t == DNS_TYPE_TEXT.0 => {
                        let count = r.Data.TXT.dwStringCount as usize;
                        let parts = std::slice::from_raw_parts(r.Data.TXT.pStringArray.as_ptr(), count);
                        parts
                            .iter()
                            .map(|p| p.to_string().unwrap_or_default())
                            .collect::<Vec<_>>()
                            .join(" ")
                    }
                    other => format!("(record type {other})"),
                };
                out.push(DnsRecord {
                    name: owner,
                    rtype: rtype.clone(),
                    ttl: r.dwTtl,
                    value,
                });
                cur = r.pNext;
            }
            if !results.is_null() {
                DnsFree(Some(results as *const c_void), DnsFreeRecordList);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ptr_name_is_reversed() {
        assert_eq!(
            query_name("192.168.1.10", "PTR").unwrap(),
            "10.1.168.192.in-addr.arpa"
        );
        assert_eq!(query_name("example.com.", "A").unwrap(), "example.com");
    }
}
