//! Nearby Wi-Fi networks via the native WLAN API (wlanapi.dll). Locale-independent,
//! unlike parsing `netsh` output.

use anyhow::Result;
use netbat_core::WifiNetwork;

#[cfg(windows)]
pub fn scan_available_networks() -> Result<Vec<WifiNetwork>> {
    windows_impl::available_networks()
}

#[cfg(not(windows))]
pub fn scan_available_networks() -> Result<Vec<WifiNetwork>> {
    Ok(Vec::new())
}

#[cfg(windows)]
mod windows_impl {
    use std::collections::HashMap;
    use std::ffi::c_void;

    use anyhow::{bail, Result};
    use netbat_core::WifiNetwork;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::NetworkManagement::WiFi::{
        WlanCloseHandle, WlanEnumInterfaces, WlanFreeMemory, WlanGetAvailableNetworkList,
        WlanOpenHandle, WLAN_AVAILABLE_NETWORK_CONNECTED, WLAN_AVAILABLE_NETWORK_LIST,
        WLAN_INTERFACE_INFO_LIST,
    };

    fn wide_to_string(buf: &[u16]) -> String {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }

    pub fn available_networks() -> Result<Vec<WifiNetwork>> {
        unsafe {
            let mut negotiated: u32 = 0;
            let mut client: HANDLE = HANDLE::default();
            let rc = WlanOpenHandle(2, None, &mut negotiated, &mut client);
            if rc != 0 {
                bail!("WLAN service unavailable (error {rc})");
            }

            let result = collect(client);
            WlanCloseHandle(client, None);
            result
        }
    }

    unsafe fn collect(client: HANDLE) -> Result<Vec<WifiNetwork>> {
        let mut iface_list: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
        let rc = WlanEnumInterfaces(client, None, &mut iface_list);
        if rc != 0 || iface_list.is_null() {
            bail!("No wireless interfaces found (error {rc})");
        }

        let mut best: HashMap<String, WifiNetwork> = HashMap::new();
        let count = (*iface_list).dwNumberOfItems as usize;
        let ifaces = std::slice::from_raw_parts((*iface_list).InterfaceInfo.as_ptr(), count);

        for iface in ifaces {
            let iface_name = wide_to_string(&iface.strInterfaceDescription);
            let mut list: *mut WLAN_AVAILABLE_NETWORK_LIST = std::ptr::null_mut();
            let rc = WlanGetAvailableNetworkList(client, &iface.InterfaceGuid, 0, None, &mut list);
            if rc != 0 || list.is_null() {
                continue;
            }
            let n = (*list).dwNumberOfItems as usize;
            let nets = std::slice::from_raw_parts((*list).Network.as_ptr(), n);
            for net in nets {
                let len = (net.dot11Ssid.uSSIDLength as usize).min(net.dot11Ssid.ucSSID.len());
                let ssid = String::from_utf8_lossy(&net.dot11Ssid.ucSSID[..len]).to_string();
                let entry = WifiNetwork {
                    ssid: if ssid.is_empty() { "(hidden network)".into() } else { ssid.clone() },
                    signal_percent: net.wlanSignalQuality.min(100),
                    secured: net.bSecurityEnabled.as_bool(),
                    connected: net.dwFlags & WLAN_AVAILABLE_NETWORK_CONNECTED != 0,
                    interface: iface_name.clone(),
                };
                // Keep the strongest BSS per SSID across interfaces.
                let key = format!("{}|{}", entry.ssid, entry.interface);
                match best.get(&key) {
                    Some(prev) if prev.signal_percent >= entry.signal_percent => {}
                    _ => {
                        best.insert(key, entry);
                    }
                }
            }
            WlanFreeMemory(list as *const c_void);
        }
        WlanFreeMemory(iface_list as *const c_void);

        let mut out: Vec<WifiNetwork> = best.into_values().collect();
        out.sort_by(|a, b| {
            b.connected
                .cmp(&a.connected)
                .then(b.signal_percent.cmp(&a.signal_percent))
                .then(a.ssid.cmp(&b.ssid))
        });
        Ok(out)
    }
}
