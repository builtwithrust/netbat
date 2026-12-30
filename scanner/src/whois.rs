//! WHOIS lookups over TCP port 43, starting at IANA and following the `refer:` referral.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use netbat_core::WhoisResult;

const TIMEOUT: Duration = Duration::from_secs(8);
const MAX_BYTES: u64 = 256 * 1024;

fn query_server(server: &str, query: &str) -> Result<String> {
    let addr = (server, 43u16)
        .to_socket_addrs()
        .map_err(|e| anyhow!("Could not resolve {server}: {e}"))?
        .next()
        .ok_or_else(|| anyhow!("No address for {server}"))?;
    let mut stream = TcpStream::connect_timeout(&addr, TIMEOUT)
        .map_err(|e| anyhow!("Could not connect to {server}: {e}"))?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    stream.write_all(format!("{query}\r\n").as_bytes())?;

    let mut buf = Vec::new();
    stream.take(MAX_BYTES).read_to_end(&mut buf).ok();
    Ok(String::from_utf8_lossy(&buf).to_string())
}

fn referral(text: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        if key.trim().eq_ignore_ascii_case("refer") {
            let v = value.trim();
            (!v.is_empty()).then(|| v.to_string())
        } else {
            None
        }
    })
}

pub fn lookup(query: &str) -> Result<WhoisResult> {
    let q = query.trim().trim_end_matches('.');
    if q.is_empty() {
        bail!("Enter a domain or IP address");
    }
    let iana = query_server("whois.iana.org", q)?;
    let (server, text) = match referral(&iana) {
        Some(srv) => {
            let body = query_server(&srv, q)?;
            (srv, body)
        }
        None => ("whois.iana.org".to_string(), iana),
    };
    Ok(WhoisResult {
        query: q.to_string(),
        server,
        text: text.trim().to_string(),
    })
}
