# NetBat

A portable IP and port scanner for Windows 10 and 11, with a set of network tools: a live route monitor, a ping graph, a view of the PC's own sockets, DNS, WHOIS, TLS and HTTP checks, and address calculators. It is one `netbat.exe` with no installer; its settings and data stay next to it.

**Stack:** Rust · Tauri 2 · SQLite · Vanilla HTML/CSS/JS

## Features

- **Host discovery (IPv4)**: Windows IP Helper `IcmpSendEcho` (no Admin, no `ping.exe`) + `SendARP` (catches firewalled LAN hosts & resolves MACs) + Reverse DNS + NetBIOS (`UDP 137`) + embedded IEEE OUI vendor lookup. Hosts appear in the table as they answer. A guess of the system and a group comes from the TTL, the vendor and the open ports
- **Targets**: lists the active Windows IPv4 adapters via `GetAdaptersAddresses` as one-click ranges, and takes CIDR, dash ranges (`192.168.1.1-50`), single addresses, host names, several of these at once, and exclusions (`!192.168.1.1`). At most 65,536 addresses per scan
- **Scan profiles**: Fast (ARP + ICMP, no ports), Standard (19 common TCP ports) and Full (64 TCP ports)
- **Port scanner**: concurrent TCP connect scan of one host over a preset or your own list (`22,80,8000-8100`, up to `1-65535`), a banner grabber (HTTP status, title and `Server` header on plain HTTP ports; the first line from SSH, FTP, SMTP, POP3, IMAP and VNC), and UDP probes for `DNS` and `SNMP`
- **Actions on a host**: open HTTP/HTTPS, RDP (`mstsc`), SSH (`wt.exe`), SMB Explorer (`\\ip`), Wake-on-LAN magic packet, rescan, deep port scan, and copy, from the host inspector or the right-click menu. The RDP, SSH, SMB and ping commands are templates you can change in Settings
- **Favorites**: hosts saved in `netbat.db` with a name, MAC, group and notes, and a check of which are online
- **Scan history and diff**: a snapshot of each finished scan (kept automatically or saved by hand, the last N kept), compared with the previous snapshot of the same target to show **New Hosts**, **Offline Hosts**, **MAC Changes** and **Port Changes**
- **MTR live route monitor**: sidebar view that repeats the traceroute probe every 1 / 2 / 5 s and shows per-hop loss, last, avg, best, worst, and StDev
- **Ping**: live ICMP latency graph for one or more hosts, with CSV export of the samples
- **Sockets**: the PC's own listening ports and TCP/UDP connections with the owning process, the country of the remote address, filters and CSV export. It can end a process, and close a TCP connection when NetBat runs as Administrator
- **Tools tab**, in four groups: Calculators (IPv4 CIDR, IP range ⇄ CIDR, subnet splitter / VLSM, IP format converter, IPv6 tools), Local Network (Wake-on-LAN, MAC OUI lookup, adapter details, ARP and routing tables, Wi-Fi networks, open TCP connections), Diagnostics (DNS lookup, traceroute, WHOIS / ASN), and Web & TLS (certificate checker, HTTP header checker)
- **Export** of scan results as CSV, JSON, XML or an HTML report
- Dark and light theme, table or tiles layout, keyboard shortcuts (`Ctrl+Enter` scan, `Esc` stop, `Ctrl+F` filter, `Ctrl+E` export)
- **Portable by default**: `netbat.json` and `netbat.db` live next to `netbat.exe`
- Updates itself from its GitHub releases (About, in the title bar): checks every week, every month or never, and installs on a click or by itself. Only downloads signed by the author are installed

## Not built yet

These are visible in the window but do nothing, or do less than their label says:

- **Database backups**: Settings has an Auto-Backup choice and names a `backups/` folder. No backup is made.
- **SMB share listing**: a host with port 445 open gets a shortcut that opens `\\ip` in Explorer. The shares themselves are not listed. The setting "Include SMB share shortcuts" and the export option "Include discovered SMB shares" have no effect.
- **TLS names in scan results**: HTTPS ports are reported as open without reading the certificate or the page title. The certificate checker in Tools does read certificates.
- **UDP probes**: only DNS (53) and SNMP (161) are probed, not NTP or NetBIOS.
- **Dead hosts**: a scan lists only hosts that answered, so "All (incl. Dead)" and the "Skip dead hosts" setting change nothing.
- **Default Layout** in Settings is saved but not applied at start.
- Scanning is IPv4 only.

## Requirements

- Windows 10/11 with [WebView2](https://developer.microsoft.com/microsoft-edge/webview2/)
- [Rust](https://rustup.rs/) (stable)
- [Node.js](https://nodejs.org/) 18+

## Run

```powershell
cd tauri-app
npm install
npm run dev
```

## Test

```powershell
cargo test --workspace                              # the libraries and the update code
cd tauri-app
cargo test --manifest-path src-tauri/Cargo.toml     # the app's own tests
npm test                                            # the update panel
```

The tests in `scanner/tests/live_tools_smoke.rs` touch the real machine and the internet, so they are skipped unless asked for:

```powershell
cargo test -p netbat-scanner --test live_tools_smoke -- --ignored --nocapture
```

## Build the portable `.exe`

```powershell
pwsh ./scripts/publish-win-x64.ps1
```

Produces `dist/netbat.exe` (no installer).

## Project layout

| Path | Role |
|---|---|
| `core` | Models, CIDR/range & port-spec parser, embedded IEEE OUI table, IP-to-country tables, snapshot diff |
| `scanner` | Windows ARP (`SendARP`), ICMP (`IcmpSendEcho`), adapter detection, NetBIOS, TCP/UDP port & banner scanner, WoL, and the network tools (adapter, ARP and route tables, connections, Wi-Fi, DNS, traceroute, WHOIS, TLS and HTTP checks) |
| `storage` | SQLite (`netbat.db`), JSON config (`netbat.json`), portable paths, CSV/JSON/XML/HTML exporters |
| `update` | Self-update: finds the newest release, checks its signature, swaps the exe, restarts. No UI in it |
| `tauri-app` | The window: Tauri 2 shell and commands (`src-tauri/`), plain HTML/CSS/JS (`ui/`), and the UI test (`tests/`) |
| `scripts` | `publish-win-x64.ps1` builds the release exe; `build-geo.mjs` rebuilds the country tables and flags |
| `assets` | The icon |

## Third-party data & assets

- **IP geolocation (remote country flags):** [DB-IP Lite Country](https://db-ip.com) (CC BY 4.0). IP Geolocation by DB-IP. Regenerate with `node scripts/build-geo.mjs YYYY-MM`.
- **Country flags:** [flag-icons](https://github.com/lipis/flag-icons) (MIT), 4x3 SVG set in `tauri-app/ui/flags/`.
- **MAC vendors:** the IEEE MA-L (OUI) registry, in `core/src/data/oui_ieee.tsv`.

## Releases

Download the newest from [Releases](https://github.com/builtwithrust/netbat/releases/latest): unpack the zip into a folder of its own and start `netbat.exe`.

Releases are made by the workflow in `.github/workflows/build.yml`, not by hand: it runs the tests, builds the exe, zips and signs it (`scripts/package.py`), and publishes it when the version in `Cargo.toml` has no release yet.

## License

MIT
