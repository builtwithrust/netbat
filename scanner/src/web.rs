//! TLS certificate inspection and HTTP header checking (plain TCP + native-tls / Schannel).

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use chrono::{TimeZone, Utc};
use netbat_core::{CertInfo, HeaderPair, HttpHop};
use x509_parser::prelude::*;

const IO_TIMEOUT: Duration = Duration::from_secs(6);
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_REDIRECTS: usize = 5;

fn connect_tcp(host: &str, port: u16) -> Result<TcpStream> {
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| anyhow!("Could not resolve {host}: {e}"))?
        .next()
        .ok_or_else(|| anyhow!("No address for {host}"))?;
    let stream = TcpStream::connect_timeout(&addr, IO_TIMEOUT)
        .map_err(|e| anyhow!("Could not connect to {host}:{port}: {e}"))?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    Ok(stream)
}

fn fmt_ts(ts: i64) -> String {
    Utc.timestamp_opt(ts, 0)
        .single()
        .map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| "unknown".into())
}

/// Parses `host[:port]`, defaulting to 443.
pub fn parse_host_port(input: &str, default_port: u16) -> Result<(String, u16)> {
    let s = input
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .trim();
    if s.is_empty() {
        bail!("Enter a host, e.g. example.com or example.com:8443");
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() && !h.contains(':') => {
            let port: u16 = p.parse().map_err(|_| anyhow!("Invalid port in {s}"))?;
            Ok((h.to_string(), port))
        }
        _ => Ok((s.to_string(), default_port)),
    }
}

/// Fetches the server certificate and reports its details plus whether a validated handshake works.
pub fn tls_certificate(input: &str) -> Result<CertInfo> {
    let (host, port) = parse_host_port(input, 443)?;
    let stream = connect_tcp(&host, port)?;

    let insecure = native_tls::TlsConnector::builder()
        .danger_accept_invalid_certs(true)
        .danger_accept_invalid_hostnames(true)
        .build()
        .map_err(|e| anyhow!("TLS init failed: {e}"))?;
    let tls = insecure
        .connect(&host, stream)
        .map_err(|e| anyhow!("TLS handshake failed: {e}"))?;
    let cert = tls
        .peer_certificate()
        .map_err(|e| anyhow!("Could not read certificate: {e}"))?
        .ok_or_else(|| anyhow!("Server did not present a certificate"))?;
    let der = cert.to_der().map_err(|e| anyhow!("{e}"))?;

    // Second handshake with full validation tells us whether the chain is trusted.
    let (trusted, trust_error) = match validated_handshake(&host, port) {
        Ok(()) => (true, None),
        Err(e) => (false, Some(e.to_string())),
    };

    let (_, x509) = X509Certificate::from_der(&der).map_err(|e| anyhow!("Bad certificate: {e}"))?;
    let not_before = x509.validity().not_before.timestamp();
    let not_after = x509.validity().not_after.timestamp();
    let now = Utc::now().timestamp();
    let subject = x509.subject().to_string();
    let issuer = x509.issuer().to_string();
    let sans = match x509.subject_alternative_name() {
        Ok(Some(ext)) => ext
            .value
            .general_names
            .iter()
            .filter_map(|gn| match gn {
                GeneralName::DNSName(s) => Some(s.to_string()),
                GeneralName::IPAddress(bytes) if bytes.len() == 4 => Some(
                    std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string(),
                ),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };

    Ok(CertInfo {
        host,
        port,
        self_signed: subject == issuer,
        subject,
        issuer,
        serial: x509.raw_serial_as_string(),
        not_before: fmt_ts(not_before),
        not_after: fmt_ts(not_after),
        days_left: (not_after - now).div_euclid(86_400),
        sans,
        trusted,
        trust_error,
    })
}

fn validated_handshake(host: &str, port: u16) -> Result<()> {
    let stream = connect_tcp(host, port)?;
    let connector = native_tls::TlsConnector::new().map_err(|e| anyhow!("{e}"))?;
    connector
        .connect(host, stream)
        .map(|_| ())
        .map_err(|e| anyhow!("{e}"))
}

/// Minimal blocking HTTP GET that returns status line and headers only.
fn fetch_headers(url: &Url) -> Result<(String, Vec<HeaderPair>)> {
    let stream = connect_tcp(&url.host, url.port)?;
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: NetBat/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        url.path, url.host
    );

    let raw = if url.https {
        let connector = native_tls::TlsConnector::builder()
            // Headers are still useful when the chain is broken; the TLS tool reports trust.
            .danger_accept_invalid_certs(true)
            .danger_accept_invalid_hostnames(true)
            .build()
            .map_err(|e| anyhow!("{e}"))?;
        let mut tls = connector
            .connect(&url.host, stream)
            .map_err(|e| anyhow!("TLS handshake failed: {e}"))?;
        exchange(&mut tls, request.as_bytes())?
    } else {
        let mut plain = stream;
        exchange(&mut plain, request.as_bytes())?
    };

    let head_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("").to_string();
    if !status_line.starts_with("HTTP/") {
        bail!("Not an HTTP response from {}", url.host);
    }
    let headers = lines
        .filter_map(|l| {
            l.split_once(':').map(|(n, v)| HeaderPair {
                name: n.trim().to_string(),
                value: v.trim().to_string(),
            })
        })
        .collect();
    Ok((status_line, headers))
}

fn exchange<S: Read + Write>(stream: &mut S, request: &[u8]) -> Result<Vec<u8>> {
    stream.write_all(request)?;
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    loop {
        let n = match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if buf.windows(4).any(|w| w == b"\r\n\r\n") => {
                // Server closed or stalled after sending headers: good enough.
                let _ = e;
                break;
            }
            Err(e) => return Err(anyhow!("Read failed: {e}")),
        };
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > MAX_HEADER_BYTES {
            break;
        }
    }
    Ok(buf)
}

struct Url {
    https: bool,
    host: String,
    port: u16,
    path: String,
}

fn parse_url(input: &str) -> Result<Url> {
    let raw = input.trim();
    if raw.is_empty() {
        bail!("Enter a URL or hostname");
    }
    reject_unsafe_url_chars(raw)?;
    let (https, rest) = if let Some(r) = raw.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        (false, r)
    } else {
        (true, raw)
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let default_port = if https { 443 } else { 80 };
    let (host, port) = parse_host_port(authority, default_port)?;
    Ok(Url {
        https,
        host,
        port,
        path: path.to_string(),
    })
}

/// URL parts are written verbatim into the request line and Host header; whitespace or control
/// characters (from user input or a server-supplied Location) would inject extra request headers.
fn reject_unsafe_url_chars(s: &str) -> Result<()> {
    if s.len() > 4096 || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        bail!("URL contains invalid characters");
    }
    Ok(())
}

fn render(u: &Url) -> String {
    let scheme = if u.https { "https" } else { "http" };
    let default = if u.https { 443 } else { 80 };
    if u.port == default {
        format!("{scheme}://{}{}", u.host, u.path)
    } else {
        format!("{scheme}://{}:{}{}", u.host, u.port, u.path)
    }
}

/// Resolves a Location header against the current URL.
fn follow(current: &Url, location: &str) -> Result<Url> {
    reject_unsafe_url_chars(location)?;
    if location.starts_with("http://") || location.starts_with("https://") {
        return parse_url(location);
    }
    let path = if location.starts_with('/') {
        location.to_string()
    } else {
        let base = current.path.rsplit_once('/').map(|(b, _)| b).unwrap_or("");
        format!("{base}/{location}")
    };
    Ok(Url {
        https: current.https,
        host: current.host.clone(),
        port: current.port,
        path,
    })
}

/// Fetches the URL and follows redirects, returning every hop's status and headers.
pub fn http_headers(input: &str) -> Result<Vec<HttpHop>> {
    let mut url = parse_url(input)?;
    let mut hops = Vec::new();
    for _ in 0..=MAX_REDIRECTS {
        let (status_line, headers) = fetch_headers(&url)?;
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let location = headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("location"))
            .map(|h| h.value.clone());
        hops.push(HttpHop {
            url: render(&url),
            status,
            status_line,
            headers,
        });
        match location {
            Some(loc) if matches!(status, 301 | 302 | 303 | 307 | 308) => {
                url = follow(&url, &loc)?;
            }
            _ => return Ok(hops),
        }
    }
    Ok(hops)
}
