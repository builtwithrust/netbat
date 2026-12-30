//! Live smoke tests for the network tools. They touch the real machine and the internet,
//! so they are ignored by default. Run with:
//!   cargo test -p netbat-scanner --test live_tools_smoke -- --ignored --nocapture

use netbat_scanner::{connections, dns, netinfo, traceroute, web, whois, wifi};

#[test]
#[ignore]
fn local_network_info_runs() {
    let adapters = netinfo::adapter_details();
    println!("adapters: {}", adapters.len());
    for a in &adapters {
        println!("  {} ipv4={:?} gw={:?} dns={:?} dhcp={} lease={:?}..{:?}",
            a.name, a.ipv4, a.gateways, a.dns_servers, a.dhcp_enabled, a.lease_obtained, a.lease_expires);
    }
    assert!(!adapters.is_empty(), "expected at least one IPv4 adapter");

    let arp = netinfo::arp_table();
    println!("arp entries: {}", arp.len());
    let routes = netinfo::route_table();
    println!("route entries: {}", routes.len());
    assert!(!routes.is_empty(), "expected a routing table");
}

#[test]
#[ignore]
fn connections_run() {
    let conns = connections::tcp_connections();
    println!("tcp connections: {}", conns.len());
    for c in conns.iter().take(5) {
        println!("  {} -> {} {} {} ({})", c.local, c.remote, c.state, c.process, c.pid);
    }
}

#[test]
#[ignore]
fn wifi_runs_without_crashing() {
    match wifi::scan_available_networks() {
        Ok(nets) => println!("wifi networks: {}", nets.len()),
        Err(e) => println!("wifi unavailable (ok on desktops without Wi-Fi): {e}"),
    }
}

#[test]
#[ignore]
fn dns_lookups_run() {
    for (name, t) in [("example.com", "A"), ("example.com", "AAAA"), ("example.com", "MX"),
                      ("example.com", "TXT"), ("example.com", "NS"), ("8.8.8.8", "PTR")] {
        let recs = dns::lookup(name, t).expect("dns lookup failed");
        println!("{name} {t}: {} record(s)", recs.len());
        for r in recs.iter().take(3) {
            println!("    {} ttl={} {}", r.name, r.ttl, r.value);
        }
    }
}

#[test]
#[ignore]
fn traceroute_runs() {
    let hops = traceroute::trace("127.0.0.1", 3).expect("trace failed");
    println!("loopback hops: {hops:?}");
    assert!(hops.iter().any(|h| h.reached), "loopback should be reached");
}

#[test]
#[ignore]
fn tls_certificate_runs() {
    let c = web::tls_certificate("example.com").expect("tls check failed");
    println!("{c:#?}");
    assert!(c.trusted, "example.com should validate");
}

#[test]
#[ignore]
fn http_headers_follow_redirects() {
    let hops = web::http_headers("http://example.com").expect("http check failed");
    for h in &hops {
        println!("{} -> {} ({} headers)", h.url, h.status, h.headers.len());
    }
    assert!(!hops.is_empty());
}

#[test]
#[ignore]
fn whois_runs() {
    let w = whois::lookup("8.8.8.8").expect("whois failed");
    println!("server {}\n{}", w.server, w.text.lines().take(8).collect::<Vec<_>>().join("\n"));
    assert!(!w.text.is_empty());
}
