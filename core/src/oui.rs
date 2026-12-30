use std::collections::HashMap;
use std::sync::OnceLock;

use crate::models::OuiEntry;

/// Full IEEE MA-L registry (24-bit prefixes): one `AABBCC<TAB>Organization` per line.
/// Source: https://standards-oui.ieee.org/oui/oui.csv (about 40k vendors).
const IEEE_OUI_TSV: &str = include_str!("data/oui_ieee.tsv");

/// Upper bound on rows returned by `search_oui` (the UI renders every match).
const SEARCH_LIMIT: usize = 100;

fn ieee_map() -> &'static HashMap<&'static str, &'static str> {
    static MAP: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    MAP.get_or_init(|| IEEE_OUI_TSV.lines().filter_map(|line| line.split_once('\t')).collect())
}

/// First 6 hex digits of a MAC or OUI string as `AABBCC`, or `None` if there are fewer than 6.
fn oui_key(mac: &str) -> Option<String> {
    let hex: String = mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (hex.len() >= 6).then(|| hex[..6].to_string())
}

/// Locally administered (randomized / virtual) MACs have bit 0x02 set in the first octet.
fn is_locally_administered(key: &str) -> bool {
    u8::from_str_radix(&key[..2], 16).map(|b| b & 0x02 != 0).unwrap_or(false)
}

/// Curated offline IEEE OUI vendor table covering common enterprise, home-lab,
/// network infrastructure, virtualization, and consumer hardware prefixes.
const OUI_TABLE: &[(&str, &str)] = &[
    // Network gear
    ("74:4D:28", "MikroTikls SIA"),
    ("48:8F:5A", "MikroTikls SIA"),
    ("D4:01:C3", "MikroTikls SIA"),
    ("CC:2D:E0", "MikroTikls SIA"),
    ("78:8A:20", "Ubiquiti Inc."),
    ("FC:EC:DA", "Ubiquiti Inc."),
    ("18:E8:29", "Ubiquiti Inc."),
    ("B4:FB:E4", "Ubiquiti Inc."),
    ("E0:63:DA", "Ubiquiti Inc."),
    ("00:1B:44", "Cisco Systems, Inc."),
    ("00:26:CB", "Cisco Systems, Inc."),
    ("3C:CE:73", "Cisco Systems, Inc."),
    ("00:1A:1E", "Aruba, a Hewlett Packard Enterprise Co."),
    ("24:DE:C6", "Aruba, a Hewlett Packard Enterprise Co."),
    ("00:09:0F", "Fortinet, Inc."),
    ("70:4C:A5", "Fortinet, Inc."),
    ("00:1B:17", "Palo Alto Networks"),
    ("00:05:85", "Juniper Networks"),
    ("50:C7:BF", "TP-Link Corporation Limited"),
    ("98:DA:C4", "TP-Link Corporation Limited"),
    ("C0:25:E9", "TP-Link Corporation Limited"),
    ("28:C6:8E", "NETGEAR"),
    ("A0:40:A0", "NETGEAR"),
    ("B0:4E:26", "TP-Link Corporation Limited"),
    ("00:14:6C", "NETGEAR"),
    // NAS & Servers
    ("00:11:32", "Synology Incorporated"),
    ("90:09:D0", "Synology Incorporated"),
    ("24:5E:BE", "QNAP Systems, Inc."),
    ("00:08:9B", "ICP Electronics Inc. (QNAP)"),
    ("00:25:90", "Super Micro Computer, Inc."),
    ("AC:1F:6B", "Super Micro Computer, Inc."),
    ("14:FE:B5", "Dell Inc."),
    ("D4:BE:D9", "Dell Inc."),
    ("B0:83:FE", "Dell Inc."),
    ("3C:D9:2B", "Hewlett Packard"),
    ("94:57:A5", "Hewlett Packard Enterprise"),
    // Virtualization
    ("00:50:56", "VMware, Inc."),
    ("00:0C:29", "VMware, Inc."),
    ("00:15:5D", "Microsoft Hyper-V"),
    ("52:54:00", "QEMU / KVM / Proxmox"),
    ("BC:24:11", "Proxmox Server Solutions GmbH"),
    ("08:00:27", "Oracle VirtualBox"),
    // PC / Motherboards / NICs
    ("A8:A1:59", "ASRock Incorporation"),
    ("70:85:C2", "ASRock Incorporation"),
    ("D8:5E:D3", "GIGA-BYTE TECHNOLOGY CO.,LTD."),
    ("1C:1B:0D", "GIGA-BYTE TECHNOLOGY CO.,LTD."),
    ("2C:F0:5D", "Micro-Star INTL CO., LTD."),
    ("D8:BB:C1", "Micro-Star INTL CO., LTD."),
    ("34:97:F6", "ASUSTek COMPUTER INC."),
    ("04:D9:F5", "ASUSTek COMPUTER INC."),
    ("9C:B6:D0", "Intel Corporate"),
    ("A4:C3:F0", "Intel Corporate"),
    ("00:1B:21", "Intel Corporate"),
    ("00:E0:4C", "Realtek Semiconductor Corp."),
    ("52:54:99", "Realtek Semiconductor Corp."),
    ("3C:52:82", "HP Inc."),
    ("98:E7:43", "HP Inc."),
    ("54:EE:75", "Lenovo"),
    ("C8:5B:76", "Lenovo"),
    // Apple & Mobile
    ("F0:18:98", "Apple, Inc."),
    ("3C:22:FB", "Apple, Inc."),
    ("A4:83:E7", "Apple, Inc."),
    ("DC:A9:04", "Apple, Inc."),
    ("00:17:F2", "Apple, Inc."),
    ("F4:F5:D8", "Google, Inc."),
    ("54:60:09", "Google, Inc."),
    ("BC:F5:AC", "Samsung Electronics Co.,Ltd"),
    ("8C:71:F8", "Samsung Electronics Co.,Ltd"),
    // SBC, Printers, Cameras & IoT
    ("DC:A6:32", "Raspberry Pi Trading Ltd"),
    ("B8:27:EB", "Raspberry Pi Foundation"),
    ("E4:5F:01", "Raspberry Pi Trading Ltd"),
    ("28:CD:C1", "Raspberry Pi Trading Ltd"),
    ("C0:56:E3", "Hangzhou Hikvision Digital Tech"),
    ("BC:AD:28", "Hangzhou Hikvision Digital Tech"),
    ("3C:EF:8C", "Zhejiang Dahua Technology"),
    ("00:1E:8F", "Canon Inc."),
    ("00:80:77", "Brother Industries, LTD."),
    ("00:26:AB", "Seiko Epson Corporation"),
    ("24:6F:28", "Espressif Inc."),
    ("CC:50:E3", "Espressif Inc."),
    ("48:A6:B8", "Sonos, Inc."),
];

/// Normalize a MAC string (`aa-bb-cc-...` or `AA:BB:CC:...`) and lookup its OUI vendor.
pub fn lookup_vendor(mac: &str) -> String {
    let Some(key) = oui_key(mac) else {
        return "Unknown".to_string();
    };
    // 1. Curated names for common hardware take priority.
    let colon_prefix = format!("{}:{}:{}", &key[0..2], &key[2..4], &key[4..6]);
    if let Some((_, v)) = OUI_TABLE.iter().find(|(p, _)| p.eq_ignore_ascii_case(&colon_prefix)) {
        return (*v).to_string();
    }
    // 2. Full IEEE registry.
    if let Some(v) = ieee_map().get(key.as_str()) {
        return (*v).to_string();
    }
    // 3. Randomized / locally administered addresses have no registered vendor.
    if is_locally_administered(&key) {
        return "Locally Administered / Randomized".to_string();
    }
    "Unknown".to_string()
}

/// Search the embedded OUI table by MAC prefix or vendor substring.
pub fn search_oui(query: &str) -> Vec<OuiEntry> {
    let q = query.trim().to_ascii_lowercase().replace('-', ":");
    let matches = |prefix: &str, vendor: &str| {
        q.is_empty()
            || prefix.to_ascii_lowercase().contains(&q)
            || vendor.to_ascii_lowercase().contains(&q)
    };

    // Curated entries first (they carry the friendlier names), then the IEEE registry.
    let curated = OUI_TABLE
        .iter()
        .filter(|(p, v)| matches(p, v))
        .map(|(p, v)| OuiEntry { prefix: (*p).to_string(), vendor: (*v).to_string() });

    let mut ieee: Vec<OuiEntry> = ieee_map()
        .iter()
        .filter_map(|(k, v)| {
            let prefix = format!("{}:{}:{}", &k[0..2], &k[2..4], &k[4..6]);
            matches(&prefix, v).then(|| OuiEntry { prefix, vendor: (*v).to_string() })
        })
        .collect();
    ieee.sort_by(|a, b| a.prefix.cmp(&b.prefix));

    curated.chain(ieee).take(SEARCH_LIMIT).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curated_prefix_still_resolves() {
        assert_eq!(lookup_vendor("D8:5E:D3:4A:91:C2"), "GIGA-BYTE TECHNOLOGY CO.,LTD.");
    }

    #[test]
    fn ieee_registry_resolves_prefixes_missing_from_curated_table() {
        assert_eq!(lookup_vendor("0C:61:F9:00:00:01"), "Tozed Kangwei Tech Co., Ltd");
        assert!(lookup_vendor("FC-5C-EE-7C-3B-73").starts_with("LCFC"));
    }

    #[test]
    fn locally_administered_bit_is_detected_for_all_second_nibbles() {
        // 0x02 bit set: 02, 03, 06, 07, 0A, 0B, 0E, 0F in the first octet's low nibble
        for first in ["02", "03", "06", "07", "0A", "0B", "0E", "0F", "CA", "FE", "B2"] {
            let mac = format!("{first}:00:00:00:00:01");
            assert_eq!(lookup_vendor(&mac), "Locally Administered / Randomized", "{mac}");
        }
        // Globally unique first octets (bit 0x02 clear) are never flagged as randomized.
        for first in ["00", "01", "04", "08", "0C", "38", "A4", "C0"] {
            assert!(!is_locally_administered(&format!("{first}0000")), "{first}");
        }
    }

    #[test]
    fn unknown_for_bad_input() {
        assert_eq!(lookup_vendor(""), "Unknown");
        assert_eq!(lookup_vendor("zz"), "Unknown");
    }

    #[test]
    fn search_is_capped_and_finds_ieee_vendors() {
        assert!(search_oui("").len() <= SEARCH_LIMIT);
        let hits = search_oui("tozed");
        assert!(hits.iter().any(|e| e.prefix == "0C:61:F9"));
    }
}
