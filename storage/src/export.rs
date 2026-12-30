use anyhow::Result;
use netbat_core::{HostRecord, HostStatus};

pub fn export_hosts(hosts: &[HostRecord], format: &str, include_ports: bool) -> Result<String> {
    match format.to_ascii_lowercase().as_str() {
        "json" => Ok(serde_json::to_string_pretty(hosts)?),
        "csv" => {
            let mut out = String::new();
            if include_ports {
                out.push_str("IP,Hostname,Status,Ping_ms,MAC,Vendor,OS,Open_Ports\r\n");
            } else {
                out.push_str("IP,Hostname,Status,Ping_ms,MAC,Vendor,OS\r\n");
            }
            for h in hosts {
                let st = status_str(&h.status);
                let ping = h.latency.map(|v| format!("{v:.1}")).unwrap_or_default();
                let mut cols = vec![
                    csv_esc(&h.ip),
                    csv_esc(&h.hostname),
                    csv_esc(st),
                    csv_esc(&ping),
                    csv_esc(&h.mac),
                    csv_esc(&h.vendor),
                    csv_esc(&h.os),
                ];
                if include_ports {
                    let ports = h
                        .ports
                        .iter()
                        .map(|p| format!("{}/{}", p.port, p.service))
                        .collect::<Vec<_>>()
                        .join(" ");
                    cols.push(csv_esc(&ports));
                }
                out.push_str(&cols.join(","));
                out.push_str("\r\n");
            }
            Ok(out)
        }
        "xml" => {
            let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<netbat_scan>\n");
            for h in hosts {
                out.push_str(&format!(
                    "  <host ip=\"{}\" name=\"{}\" status=\"{}\" mac=\"{}\" vendor=\"{}\" os=\"{}\"",
                    xml_esc(&h.ip),
                    xml_esc(&h.hostname),
                    status_str(&h.status),
                    xml_esc(&h.mac),
                    xml_esc(&h.vendor),
                    xml_esc(&h.os),
                ));
                if include_ports && !h.ports.is_empty() {
                    out.push_str(">\n");
                    for p in &h.ports {
                        out.push_str(&format!(
                            "    <port num=\"{}\" proto=\"{}\" service=\"{}\" banner=\"{}\" />\n",
                            p.port,
                            xml_esc(&p.proto),
                            xml_esc(&p.service),
                            xml_esc(&p.banner),
                        ));
                    }
                    out.push_str("  </host>\n");
                } else {
                    out.push_str(" />\n");
                }
            }
            out.push_str("</netbat_scan>\n");
            Ok(out)
        }
        _ => {
            let mut rows = String::new();
            for h in hosts {
                let ports = if include_ports {
                    h.ports
                        .iter()
                        .map(|p| format!("{}/{}", p.port, p.service))
                        .collect::<Vec<_>>()
                        .join(", ")
                } else {
                    String::new()
                };
                rows.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    xml_esc(&h.ip),
                    xml_esc(&h.hostname),
                    status_str(&h.status),
                    xml_esc(&h.mac),
                    xml_esc(&h.vendor),
                    xml_esc(&ports),
                ));
            }
            Ok(format!(
                "<!doctype html><html><head><meta charset=\"utf-8\"><title>NetBat Scan Report</title>\
                 <style>body{{font-family:Segoe UI,sans-serif;background:#0b1220;color:#e2e8f0;padding:20px}}\
                 table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #334155;padding:7px 10px;text-align:left}}\
                 th{{background:#111827}}</style></head><body><h2>NetBat Report</h2>\
                 <table><thead><tr><th>IP</th><th>Hostname</th><th>Status</th><th>MAC</th><th>Vendor</th><th>Ports</th></tr></thead>\
                 <tbody>{rows}</tbody></table></body></html>"
            ))
        }
    }
}

fn status_str(s: &HostStatus) -> &'static str {
    match s {
        HostStatus::Alive => "alive",
        HostStatus::Warn => "warn",
        HostStatus::Dead => "dead",
    }
}

/// Hostnames, vendors and banners come from the network; a leading `=`, `+`, `-`, `@`, tab or CR
/// would be executed as a formula by Excel / LibreOffice, so such cells get a `'` prefix.
fn csv_esc(s: &str) -> String {
    let guard = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) { "'" } else { "" };
    format!("\"{guard}{}\"", s.replace('"', "\"\""))
}

#[cfg(test)]
mod tests {
    use super::csv_esc;

    #[test]
    fn csv_formulas_are_neutralized() {
        assert_eq!(csv_esc("=HYPERLINK(\"x\")"), "\"'=HYPERLINK(\"\"x\"\")\"");
        assert_eq!(csv_esc("nas-01"), "\"nas-01\"");
    }
}

fn xml_esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
