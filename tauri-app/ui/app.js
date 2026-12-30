// NetBat — Unified Frontend
// Speaks live Tauri 2 IPC (Rust backend) when running as desktop app;
// gracefully falls back to interactive browser mock when opened directly in a browser.

(() => {
  "use strict";

  const TAURI = window.__TAURI__ || null;
  const IS_TAURI = Boolean(TAURI && TAURI.core && TAURI.core.invoke);
  const invoke = IS_TAURI ? TAURI.core.invoke : null;
  const listen = IS_TAURI && TAURI.event ? TAURI.event.listen : null;

  // ==================== FALLBACK MOCK DATASET (Browser Preview) ====================
  const MOCK_HOSTS = [
    {
      ip: "192.168.1.1", hostname: "gw-core.lan", status: "alive", latency: 0.8, ttl: 64,
      mac: "74:4D:28:9A:11:01", vendor: "MikroTikls SIA", os: "RouterOS 7.15", netbios: "—",
      group: "Core Network", favorite: true, isNew: false, lastSeen: "Just now", notes: "Primary WAN gateway",
      ports: [
        { port: 22, proto: "TCP", service: "ssh", latency: 1.1, banner: "SSH-2.0-ROSSSH (MikroTik RouterOS)" },
        { port: 80, proto: "TCP", service: "http", latency: 1.2, banner: "HTTP 200 · RouterOS WebFig" },
        { port: 443, proto: "TCP", service: "https", latency: 1.6, banner: "TLS CN=gw-core.lan · WebFig HTTPS" },
        { port: 8291, proto: "TCP", service: "winbox", latency: 1.0, banner: "MikroTik WinBox Management" }
      ],
      shares: [{ kind: "Web UI", path: "https://192.168.1.1/", desc: "RouterOS WebFig" }]
    },
    {
      ip: "192.168.1.10", hostname: "nas-synology.lan", status: "alive", latency: 1.9, ttl: 64,
      mac: "00:11:32:B8:77:4E", vendor: "Synology Incorporated", os: "Synology DSM 7.2", netbios: "NAS-SYNOLOGY (WORKGROUP)",
      group: "Servers", favorite: true, isNew: false, lastSeen: "Just now", notes: "Primary RAID-6 NAS",
      ports: [
        { port: 22, proto: "TCP", service: "ssh", latency: 2.0, banner: "SSH-2.0-OpenSSH_8.2p1 Synology" },
        { port: 80, proto: "TCP", service: "http", latency: 2.1, banner: "HTTP 302 → :5000 (nginx)" },
        { port: 445, proto: "TCP", service: "smb", latency: 2.0, banner: "SMB 3.1.1 · Signing Supported" },
        { port: 5001, proto: "TCP", service: "https", latency: 2.7, banner: "TLS CN=nas-synology.lan · DSM 7.2 Admin" }
      ],
      shares: [
        { kind: "SMB", path: "\\\\192.168.1.10\\Public", desc: "Read/Write · 4.2 TB free" },
        { kind: "Web UI", path: "https://192.168.1.10:5001/", desc: "Synology DSM 7.2" }
      ]
    },
    {
      ip: "192.168.1.42", hostname: "ws-dev-01.corp.lan", status: "alive", latency: 0.4, ttl: 128,
      mac: "D8:5E:D3:4A:91:C2", vendor: "GIGA-BYTE TECHNOLOGY CO.,LTD.", os: "Windows 11 Pro", netbios: "WS-DEV-01 (CORP)",
      group: "Workstations", favorite: true, isNew: false, lastSeen: "Just now", notes: "Primary workstation (WoL)",
      ports: [
        { port: 135, proto: "TCP", service: "msrpc", latency: 0.5, banner: "Microsoft Windows RPC" },
        { port: 445, proto: "TCP", service: "smb", latency: 0.4, banner: "SMB 3.1.1" },
        { port: 3389, proto: "TCP", service: "rdp", latency: 0.6, banner: "Microsoft Terminal Services (NLA)" }
      ],
      shares: [{ kind: "SMB", path: "\\\\192.168.1.42", desc: "Browse Windows shares" }]
    },
    {
      ip: "192.168.1.104", hostname: "guest-laptop-7f.lan", status: "alive", latency: 14.2, ttl: 128,
      mac: "9C:B6:D0:E1:33:8A", vendor: "Intel Corporate", os: "Windows 11", netbios: "DESKTOP-7F2K9A",
      group: "Workstations", favorite: false, isNew: true, lastSeen: "Just now", notes: "New DHCP lease",
      ports: [{ port: 8080, proto: "TCP", service: "http", latency: 15.1, banner: "HTTP 200 · Dev Server" }],
      shares: []
    }
  ];

  const MOCK_OUI = [
    { prefix: "00:11:32", vendor: "Synology Incorporated" },
    { prefix: "74:4D:28", vendor: "MikroTikls SIA" },
    { prefix: "78:8A:20", vendor: "Ubiquiti Inc." },
    { prefix: "D8:5E:D3", vendor: "GIGA-BYTE TECHNOLOGY CO.,LTD." },
    { prefix: "F0:18:98", vendor: "Apple, Inc." },
    { prefix: "DC:A6:32", vendor: "Raspberry Pi Trading Ltd" }
  ];

  // ==================== STATE ====================
  const state = {
    hosts: IS_TAURI ? [] : MOCK_HOSTS.map(h => ({ ...h, ports: [...h.ports], shares: [...h.shares] })),
    favorites: [],
    snapshots: [],
    currentDiffs: [],
    adapters: [],
    selectedIp: IS_TAURI ? null : "192.168.1.10",
    sortCol: "ip",
    sortDir: "asc",
    scanning: false,
    scanTimer: null,
    totalTargets: IS_TAURI ? 0 : 254,
    selectedPsPortIdx: 0,
    psResults: [],
    selectedSnapId: null,
    contextIp: null,
    lastElapsedText: "0.0s",
    config: null,
    portable: true
  };

  // ==================== HELPERS ====================
  function ipToNum(ip) {
    const p = String(ip).split(".").map(Number);
    if (p.length !== 4 || p.some(isNaN)) return 0;
    return (((p[0] << 24) >>> 0) + ((p[1] << 16) >>> 0) + ((p[2] << 8) >>> 0) + p[3]) >>> 0;
  }

  function numToIp(num) {
    return [(num >>> 24) & 255, (num >>> 16) & 255, (num >>> 8) & 255, num & 255].join(".");
  }

  function escapeHtml(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  // Quoted CSV cell; a leading = + - @ tab/CR is prefixed with ' so spreadsheets don't run it as a formula.
  function csvCell(v) {
    let s = String(v ?? "");
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return `"${s.replace(/"/g, '""')}"`;
  }

  function toast(msg, kind = "info") {
    const stack = document.getElementById("toastStack");
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => el.remove(), 3400);
  }

  function portChipClass(port) {
    if ([80, 443, 5000, 5001, 8006, 8080, 8443].includes(port)) return "web";
    if ([139, 445].includes(port)) return "smb";
    if (port === 22) return "ssh";
    if (port === 3389) return "rdp";
    return "";
  }

  function latencyClass(ms) {
    if (ms == null) return "muted-sm";
    if (ms <= 10) return "txt-ok";
    if (ms <= 40) return "txt-warn";
    return "txt-crit";
  }

  function copyText(text, label) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).catch(() => {});
    }
    toast(`Copied ${label}: ${text}`, "ok");
  }

  // ==================== NAVIGATION & THEME ====================
  function switchView(viewName) {
    document.querySelectorAll(".nav-item").forEach(b => b.classList.toggle("active", b.dataset.view === viewName));
    document.querySelectorAll(".view").forEach(v => v.classList.toggle("active", v.id === `view-${viewName}`));
    if (viewName === "favorites" && IS_TAURI) refreshFavorites();
    if (viewName === "history" && IS_TAURI) refreshHistory();
    if (typeof tvOnViewChange === "function") tvOnViewChange(viewName === "tcpview");
  }

  document.querySelectorAll(".nav-item").forEach(btn => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  function applyTheme(pref) {
    localStorage.setItem("netbat.uiTheme", pref);
    let resolved = pref;
    if (pref === "system") {
      resolved = window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
    }
    document.documentElement.setAttribute("data-theme", resolved);
    const sel = document.getElementById("settingsThemeSelect");
    if (sel) sel.value = pref;
  }

  document.getElementById("toggleTheme").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme") || "dark";
    applyTheme(cur === "dark" ? "light" : "dark");
  });

  // Modals
  function openModal(id) { document.getElementById(id).classList.remove("hidden"); }
  function closeModal(id) { document.getElementById(id).classList.add("hidden"); }

  document.getElementById("openSettings").addEventListener("click", async () => {
    if (IS_TAURI) await loadSettingsIntoModal();
    else document.getElementById("settingsThemeSelect").value = localStorage.getItem("netbat.uiTheme") || "dark";
    openModal("settingsModal");
  });
  document.getElementById("openHelp").addEventListener("click", () => openModal("helpModal"));

  // About, from the title bar: who made it, where it lives, and updates (updates.js).
  document.getElementById("openAbout").addEventListener("click", () => {
    loadAbout();
    openModal("aboutModal");
  });

  let aboutLoaded = false;
  async function loadAbout() {
    if (aboutLoaded || !IS_TAURI) return;
    try {
      const info = await invoke("app_info");
      document.getElementById("aboutVersion").textContent = info.version;
      const link = (id, text, url) => {
        const a = document.getElementById(id);
        a.textContent = text;
        a.dataset.url = url;
      };
      link("aboutAuthor", info.author, `mailto:${info.author}`);
      link("aboutRepository", info.repository, info.repository);
      aboutLoaded = true;
    } catch (_) {
      // Leave the placeholders; updates below still work.
    }
  }

  document.getElementById("aboutModal").addEventListener("click", async (e) => {
    const link = e.target.closest(".about-link");
    if (!link) return;
    e.preventDefault();
    if (!IS_TAURI || !link.dataset.url) return;
    try {
      await invoke("open_url", { url: link.dataset.url });
    } catch (err) {
      toast(`Could not open the link: ${err}`, "crit");
    }
  });

  document.getElementById("btnOpenExport").addEventListener("click", () => openModal("exportModal"));
  document.getElementById("btnAddFavManual").addEventListener("click", () => openModal("addFavModal"));

  document.querySelectorAll("[data-close]").forEach(btn => {
    btn.addEventListener("click", () => closeModal(btn.dataset.close));
  });
  document.querySelectorAll(".modal-scrim").forEach(scrim => {
    scrim.addEventListener("click", e => {
      if (e.target === scrim) scrim.classList.add("hidden");
    });
  });

  document.querySelectorAll(".settings-tab").forEach(tab => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".settings-tab").forEach(t => t.classList.remove("active"));
      document.querySelectorAll(".stab-panel").forEach(p => p.classList.remove("active"));
      tab.classList.add("active");
      document.getElementById(`stab-${tab.dataset.stab}`).classList.add("active");
    });
  });

  // Native Tauri window captions
  document.getElementById("winMin").addEventListener("click", () => {
    if (IS_TAURI && TAURI.window) TAURI.window.getCurrentWindow().minimize();
  });
  document.getElementById("winMax").addEventListener("click", () => {
    if (IS_TAURI && TAURI.window) TAURI.window.getCurrentWindow().toggleMaximize();
  });
  document.getElementById("winClose").addEventListener("click", () => {
    if (IS_TAURI && TAURI.window) TAURI.window.getCurrentWindow().close();
  });

  // ==================== SETTINGS ====================
  async function loadSettingsIntoModal() {
    try {
      const payload = await invoke("get_settings");
      const c = payload.config;
      state.config = c;
      document.getElementById("setMaxThreads").value = c.maxThreads;
      document.getElementById("setIcmpTimeout").value = c.icmpTimeoutMs;
      document.getElementById("setTcpTimeout").value = c.tcpTimeoutMs;
      document.getElementById("setWarnLatency").value = c.warnLatencyMs;
      document.getElementById("setUseArp").checked = c.useArp;
      document.getElementById("setSkipDead").checked = c.skipDeadDefault;
      document.getElementById("setAutoSaveSnap").checked = c.autoSaveSnapshot;
      document.getElementById("setResolveRdns").checked = c.resolveRdns;
      document.getElementById("setResolveNetbios").checked = c.resolveNetbios;
      document.getElementById("setLookupOui").checked = c.lookupOui;
      document.getElementById("setGrabBanners").checked = c.grabBanners;
      document.getElementById("setEnumSmb").checked = c.enumSmbShares;
      document.getElementById("setSshTpl").value = c.sshTemplate;
      document.getElementById("setRdpTpl").value = c.rdpTemplate;
      document.getElementById("setSmbTpl").value = c.smbTemplate;
      document.getElementById("setPingTpl").value = c.pingTemplate;
      document.getElementById("settingsThemeSelect").value = c.uiTheme;
      document.getElementById("setDefaultLayout").value = c.defaultLayout;
      document.getElementById("setDbPathLine").textContent = payload.dbPath;
      document.getElementById("setKeepSnapshots").value = c.keepSnapshots;
      document.getElementById("setAutoBackup").value = c.autoBackup;
    } catch (err) {
      toast(`Failed to load settings: ${err}`, "crit");
    }
  }

  document.getElementById("btnSaveSettings").addEventListener("click", async () => {
    const theme = document.getElementById("settingsThemeSelect").value;
    applyTheme(theme);

    if (IS_TAURI) {
      const config = {
        maxThreads: Number(document.getElementById("setMaxThreads").value) || 64,
        icmpTimeoutMs: Number(document.getElementById("setIcmpTimeout").value) || 600,
        tcpTimeoutMs: Number(document.getElementById("setTcpTimeout").value) || 450,
        warnLatencyMs: Number(document.getElementById("setWarnLatency").value) || 40,
        useArp: document.getElementById("setUseArp").checked,
        skipDeadDefault: document.getElementById("setSkipDead").checked,
        autoSaveSnapshot: document.getElementById("setAutoSaveSnap").checked,
        resolveRdns: document.getElementById("setResolveRdns").checked,
        resolveNetbios: document.getElementById("setResolveNetbios").checked,
        lookupOui: document.getElementById("setLookupOui").checked,
        grabBanners: document.getElementById("setGrabBanners").checked,
        enumSmbShares: document.getElementById("setEnumSmb").checked,
        sshTemplate: document.getElementById("setSshTpl").value.trim(),
        rdpTemplate: document.getElementById("setRdpTpl").value.trim(),
        smbTemplate: document.getElementById("setSmbTpl").value.trim(),
        pingTemplate: document.getElementById("setPingTpl").value.trim(),
        uiTheme: theme,
        defaultLayout: document.getElementById("setDefaultLayout").value,
        keepSnapshots: Number(document.getElementById("setKeepSnapshots").value) || 30,
        autoBackup: document.getElementById("setAutoBackup").value
      };
      try {
        await invoke("save_settings", { config });
        state.config = config;
        toast("Settings saved to netbat.json", "ok");
      } catch (err) {
        toast(`Save failed: ${err}`, "crit");
      }
    } else {
      toast("Settings saved (browser mock)", "ok");
    }
    closeModal("settingsModal");
  });

  // ==================== FILTERING & SORTING ====================
  function getFilteredHosts() {
    const q = document.getElementById("hostSearch").value.trim().toLowerCase();
    const statusF = document.getElementById("statusFilter").value;
    const svcF = document.getElementById("serviceFilter").value;

    const list = state.hosts.filter(h => {
      if (statusF === "alive" && h.status === "dead") return false;
      if (statusF === "favorites" && !h.favorite) return false;
      if (statusF === "new" && !h.isNew) return false;

      if (svcF !== "all") {
        const hasSvc = (h.ports || []).some(p => {
          if (svcF === "http") return p.service === "http" || p.service === "https";
          return p.service === svcF;
        });
        if (!hasSvc) return false;
      }

      if (q) {
        const hay = [
          h.ip, h.hostname, h.mac, h.vendor, h.os, h.notes,
          ...(h.ports || []).map(p => `${p.port} ${p.service} ${p.banner || ""}`),
          ...(h.shares || []).map(s => `${s.kind || ""} ${s.path || ""} ${s.desc || ""}`)
        ].join(" ").toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const dir = state.sortDir === "asc" ? 1 : -1;
    list.sort((a, b) => {
      switch (state.sortCol) {
        case "ip": return (ipToNum(a.ip) - ipToNum(b.ip)) * dir;
        case "hostname": return (a.hostname || "").localeCompare(b.hostname || "") * dir;
        case "latency": return ((a.latency ?? 99999) - (b.latency ?? 99999)) * dir;
        case "mac": return (a.mac || "").localeCompare(b.mac || "") * dir;
        case "vendor": return (a.vendor || "").localeCompare(b.vendor || "") * dir;
        case "ports": return ((a.ports?.length || 0) - (b.ports?.length || 0)) * dir;
        default: return 0;
      }
    });
    return list;
  }

  // ==================== RENDER SCANNER ====================
  function updateKpis() {
    const alive = state.hosts.filter(h => h.status !== "dead");
    const slow = alive.filter(h => h.status === "warn");
    const totalPorts = alive.reduce((acc, h) => acc + (h.ports?.length || 0), 0);
    const hostsWithPorts = alive.filter(h => (h.ports?.length || 0) > 0).length;
    const httpCount = alive.filter(h => (h.ports || []).some(p => p.service === "http" || p.service === "https")).length;
    const smbCount = alive.filter(h => (h.ports || []).some(p => p.service === "smb")).length;
    const sshCount = alive.filter(h => (h.ports || []).some(p => p.service === "ssh")).length;
    const rdpCount = alive.filter(h => (h.ports || []).some(p => p.service === "rdp")).length;
    const favCount = IS_TAURI ? state.favorites.length : state.hosts.filter(h => h.favorite).length;

    document.getElementById("kpiAlive").textContent = alive.length;
    document.getElementById("kpiAliveSub").textContent = `${alive.length} Alive`;
    document.getElementById("kpiWarnSub").textContent = `${slow.length} Slow`;
    document.getElementById("kpiDeadSub").textContent = `${Math.max(0, state.totalTargets - alive.length)} Dead`;

    document.getElementById("kpiPorts").textContent = totalPorts;
    document.getElementById("kpiPortsSub").textContent = `Across ${hostsWithPorts} responding hosts`;

    document.getElementById("kpiServices").textContent = httpCount + smbCount + sshCount + rdpCount;
    document.getElementById("kpiServicesSub").textContent = `${httpCount} HTTP/S · ${smbCount} SMB · ${sshCount} SSH · ${rdpCount} RDP`;

    document.getElementById("navAliveBadge").textContent = alive.length;
    document.getElementById("navFavBadge").textContent = favCount;
    document.getElementById("statusSummary").textContent = `${alive.length} alive · ${totalPorts} open ports · ${favCount} favorites`;
  }

  const expandedIps = new Set();

  // Scheme-based label so every entry reads the same way (HTTP / HTTPS / SMB).
  function browsableKind(path) {
    if (/^https:\/\//i.test(path)) return "HTTPS";
    if (/^http:\/\//i.test(path)) return "HTTP";
    if (path.startsWith("\\\\")) return "SMB";
    return "SHARE";
  }
  function browsableIcon(path) {
    const kind = browsableKind(path);
    return kind === "HTTPS" ? "🔒" : kind === "HTTP" ? "🌐" : "📁";
  }
  // "https://ip/" and "https://ip" are the same target.
  function browsableKey(path) {
    return path.trim().replace(/\/+$/, "").toLowerCase();
  }

  // Browsable services for a host. The backend `shares` list is the source of truth
  // (it already contains one entry per HTTP/HTTPS port and SMB). Ports are only used
  // as a fallback for records that have no shares.
  function getHostBrowsables(h) {
    const items = [];
    const seen = new Set();
    const add = (path, desc) => {
      if (!path) return;
      const key = browsableKey(path);
      if (seen.has(key)) return;
      seen.add(key);
      items.push({ kind: browsableKind(path), icon: browsableIcon(path), path, desc: desc || "" });
    };

    for (const s of (h.shares || [])) add(s.path, s.desc);
    if (items.length > 0) return items;

    for (const p of (h.ports || [])) {
      const svc = (p.service || "").toLowerCase();
      if (svc === "http") {
        add(p.port === 80 ? `http://${h.ip}/` : `http://${h.ip}:${p.port}/`, p.banner);
      } else if (svc === "https") {
        add(p.port === 443 ? `https://${h.ip}/` : `https://${h.ip}:${p.port}/`, p.banner);
      } else if (svc === "smb" || p.port === 445) {
        add(`\\\\${h.ip}`, p.banner || "SMB / Windows file sharing");
      }
    }
    return items;
  }

  function updateExpandAllBtn(rows) {
    const btn = document.getElementById("btnToggleExpandAll");
    if (!btn) return;
    const expandable = rows.filter(h => getHostBrowsables(h).length > 0);
    const allOpen = expandable.length > 0 && expandable.every(h => expandedIps.has(h.ip));
    btn.textContent = allOpen ? "▾ Collapse All" : "▸ Expand All";
    btn.disabled = expandable.length === 0;
  }

  function renderHostsTable() {
    const rows = getFilteredHosts();
    const tbody = document.getElementById("hostsTableBody");
    document.getElementById("hostCountLabel").textContent = `${rows.length} shown · Right-click for actions`;
    updateExpandAllBtn(rows);

    document.querySelectorAll("#hostsTable th[data-sort]").forEach(th => {
      th.classList.remove("sort-asc", "sort-desc");
      if (th.dataset.sort === state.sortCol) {
        th.classList.add(state.sortDir === "asc" ? "sort-asc" : "sort-desc");
      }
    });

    if (rows.length === 0) {
      const msg = state.hosts.length === 0
        ? "Click ▶ Scan to discover devices on your network."
        : "No hosts match current filter.";
      tbody.innerHTML = `<tr><td colspan="7" class="muted-sm" style="text-align:center;padding:28px;">${msg}</td></tr>`;
    } else {
      tbody.innerHTML = rows.map(h => {
        const dotCls = h.status === "dead" ? "dot-dead" : (h.status === "warn" ? "dot-warn" : "dot-ok");
        const isSel = h.ip === state.selectedIp;
        const ports = h.ports || [];
        const maxShow = 4;
        const chips = ports.slice(0, maxShow).map(p =>
          `<span class="port-chip ${portChipClass(p.port)}" title="${escapeHtml(p.service)}">${p.port}</span>`
        ).join("");
        const extra = ports.length > maxShow ? `<span class="port-chip">+${ports.length - maxShow}</span>` : "";
        const newTag = h.isNew ? ` <span class="chip chip-new" style="font-size:9.5px;padding:0 5px;">NEW</span>` : "";
        const pingTxt = h.latency != null ? `${Number(h.latency).toFixed(1)} ms` : "—";
        const browsables = getHostBrowsables(h);
        const isOpen = browsables.length > 0 && expandedIps.has(h.ip);
        const expCtrl = browsables.length > 0
          ? `<button class="expand-btn" data-expand-ip="${escapeHtml(h.ip)}" type="button" title="${isOpen ? "Collapse" : "Expand"} services (${browsables.length})">${isOpen ? "▾" : "▸"}</button>`
          : `<span class="expand-spacer"></span>`;

        const parentRow = `
          <tr data-ip="${escapeHtml(h.ip)}" class="${isSel ? "selected" : ""} ${h.status === "dead" ? "row-dead" : ""}">
            <td class="col-fav">
              <button class="star-btn ${h.favorite ? "active" : ""}" data-fav-ip="${escapeHtml(h.ip)}" title="Toggle favorite">${h.favorite ? "★" : "☆"}</button>
            </td>
            <td class="mono"><span class="ip-cell">${expCtrl}<span class="dot ${dotCls}"></span>${escapeHtml(h.ip)}</span></td>
            <td>${escapeHtml(h.hostname)}${newTag}</td>
            <td class="mono ${latencyClass(h.latency)}">${pingTxt}</td>
            <td class="mono muted-sm">${escapeHtml(h.mac)}</td>
            <td class="muted-sm col-vendor" title="${escapeHtml(h.vendor)}">${escapeHtml(h.vendor)}</td>
            <td><span class="port-chips">${chips}${extra || (ports.length === 0 ? '<span class="muted-sm">—</span>' : "")}</span></td>
          </tr>
        `;

        if (!isOpen) return parentRow;
        const childRows = browsables.map(b => `
          <tr class="host-child-row" data-parent-ip="${escapeHtml(h.ip)}">
            <td colspan="7">
              <div class="host-child-inner">
                <div class="host-child-main">
                  <span>${b.icon}</span>
                  <span class="chip">${escapeHtml(b.kind)}</span>
                  <a class="host-child-link mono" data-open-share="${escapeHtml(b.path)}" href="#" title="Open ${escapeHtml(b.path)}">${escapeHtml(b.path)}</a>
                  ${b.desc ? `<span class="host-child-desc" title="${escapeHtml(b.desc)}">${escapeHtml(b.desc)}</span>` : ""}
                </div>
                <button class="btn-ghost-sm" data-open-share="${escapeHtml(b.path)}" type="button">Open</button>
              </div>
            </td>
          </tr>
        `).join("");
        return parentRow + childRows;
      }).join("");
    }

    renderTiles(rows);
    renderHostInspector();
  }

  function renderTiles(rows) {
    const grid = document.getElementById("tilesLayout");
    grid.innerHTML = rows.map(h => {
      const cls = h.status === "dead" ? "dead" : (h.status === "warn" ? "warn" : "");
      const pingTxt = h.latency != null ? `${Number(h.latency).toFixed(1)} ms` : "Offline";
      const chips = (h.ports || []).slice(0, 5).map(p => `<span class="port-chip ${portChipClass(p.port)}">${p.port}</span>`).join("");
      return `
        <div class="tile-card ${cls}" data-tile-ip="${escapeHtml(h.ip)}">
          <div class="tile-top">
            <span class="tile-name">${escapeHtml(h.hostname !== "—" ? h.hostname : h.ip)}</span>
            <span class="mono ${latencyClass(h.latency)}" style="font-size:11.5px;font-weight:700;">${pingTxt}</span>
          </div>
          <div class="tile-ip mono">${escapeHtml(h.ip)} · <span class="muted-sm">${escapeHtml(h.mac)}</span></div>
          <div class="tile-vendor">${escapeHtml(h.vendor)} · ${escapeHtml(h.os)}</div>
          <div class="port-chips" style="margin-top:4px;">${chips || '<span class="muted-sm">No open ports</span>'}</div>
        </div>
      `;
    }).join("");
  }

  function renderHostInspector() {
    const h = state.hosts.find(x => x.ip === state.selectedIp) || state.hosts[0];
    // Shared by both branches: enable/disable the quick actions and favorite star.
    const setActionsEnabled = enabled => {
      document.querySelectorAll("#detailActionBar button").forEach(b => { b.disabled = !enabled; });
      document.getElementById("btnDetailFav").disabled = !enabled;
    };

    if (!h) {
      document.getElementById("detailHostTitle").textContent = "No host selected";
      // Hide the status/OS/NEW badges: they only describe a real host.
      document.getElementById("detailStatusPill").classList.add("hidden");
      document.getElementById("detailOsChip").classList.add("hidden");
      document.getElementById("detailNewChip").classList.add("hidden");
      document.getElementById("detailMeta").textContent = "Run a scan and select any host to inspect details.";
      document.getElementById("detailInfoGrid").innerHTML = "";
      document.getElementById("detailPortsBody").innerHTML = "";
      document.getElementById("detailSharesList").innerHTML = "";
      setActionsEnabled(false);
      return;
    }
    setActionsEnabled(true);
    document.getElementById("detailOsChip").classList.remove("hidden");
    state.selectedIp = h.ip;

    document.getElementById("detailHostTitle").textContent = h.hostname !== "—" ? h.hostname : h.ip;
    const pill = document.getElementById("detailStatusPill");
    pill.textContent = h.status === "dead" ? "OFFLINE" : (h.status === "warn" ? "SLOW" : "ALIVE");
    pill.className = `status-pill ${h.status === "dead" ? "down" : (h.status === "warn" ? "warn" : "ok")}`;

    document.getElementById("detailOsChip").textContent = h.os || "Unknown OS";
    document.getElementById("detailNewChip").classList.toggle("hidden", !h.isNew);
    document.getElementById("detailMeta").textContent = `${h.ip} · MAC ${h.mac} · ${h.vendor}`;

    const favBtn = document.getElementById("btnDetailFav");
    favBtn.textContent = h.favorite ? "★" : "☆";
    favBtn.classList.toggle("active", h.favorite);

    const ports = h.ports || [];
    const hasHttp = ports.some(p => p.service === "http");
    const hasHttps = ports.some(p => p.service === "https");
    const hasRdp = ports.some(p => p.service === "rdp");
    const hasSsh = ports.some(p => p.service === "ssh");
    const hasSmb = ports.some(p => p.service === "smb");
    const hasMac = h.mac && h.mac !== "—";

    const bar = document.getElementById("detailActionBar");
    bar.querySelector('[data-action="http"]').disabled = !hasHttp;
    bar.querySelector('[data-action="https"]').disabled = !hasHttps;
    bar.querySelector('[data-action="rdp"]').disabled = !hasRdp;
    bar.querySelector('[data-action="ssh"]').disabled = !hasSsh;
    bar.querySelector('[data-action="smb"]').disabled = !hasSmb;
    bar.querySelector('[data-action="wol"]').disabled = !hasMac;

    document.getElementById("detailInfoGrid").innerHTML = `
      <div class="info-item"><span class="info-label">IP Address</span><span class="info-val mono">${escapeHtml(h.ip)}</span></div>
      <div class="info-item"><span class="info-label">MAC Address</span><span class="info-val mono">${escapeHtml(h.mac)}</span></div>
      <div class="info-item"><span class="info-label">Manufacturer (OUI)</span><span class="info-val">${escapeHtml(h.vendor)}</span></div>
      <div class="info-item"><span class="info-label">Latency / TTL</span><span class="info-val mono">${h.latency != null ? `${Number(h.latency).toFixed(1)} ms${h.ttl ? ` (TTL ${h.ttl})` : ""}` : "Unreachable"}</span></div>
      <div class="info-item"><span class="info-label">NetBIOS / Group</span><span class="info-val">${escapeHtml(h.netbios)}</span></div>
      <div class="info-item"><span class="info-label">Last Seen</span><span class="info-val">${escapeHtml(h.lastSeen)}</span></div>
    `;

    document.getElementById("detailPortsCount").textContent = `${ports.length} open`;
    const portsBody = document.getElementById("detailPortsBody");
    if (ports.length === 0) {
      portsBody.innerHTML = `<tr><td colspan="4" class="muted-sm" style="text-align:center;padding:12px;">No open ports detected in current profile.</td></tr>`;
    } else {
      portsBody.innerHTML = ports.map(p => `
        <tr>
          <td class="mono"><strong>${p.port}</strong>/${p.proto}</td>
          <td><span class="port-chip ${portChipClass(p.port)}">${escapeHtml(p.service)}</span></td>
          <td class="muted-sm col-banner" title="${escapeHtml(p.banner)}">${escapeHtml(p.banner)}</td>
          <td style="text-align:right;"><button class="btn-ghost-sm" data-inspect-port="${p.port}" type="button">Inspect</button></td>
        </tr>
      `).join("");
    }

    const shares = h.shares || [];
    document.getElementById("detailSharesCount").textContent = `${shares.length} items`;
    const sharesList = document.getElementById("detailSharesList");
    if (shares.length === 0) {
      sharesList.innerHTML = `<div class="muted-sm" style="padding:4px 2px;">No SMB shares or web endpoints detected.</div>`;
    } else {
      sharesList.innerHTML = shares.map(s => `
        <div class="share-row">
          <div style="min-width:0;overflow:hidden;text-overflow:ellipsis;">
            <span class="chip" style="margin-right:6px;">${escapeHtml(s.kind)}</span>
            <span class="mono">${escapeHtml(s.path)}</span>
            <span class="muted-sm" style="margin-left:6px;">${escapeHtml(s.desc)}</span>
          </div>
          <button class="btn-ghost-sm" data-open-share="${escapeHtml(s.path)}" type="button">Open</button>
        </div>
      `).join("");
    }
  }

  // ==================== HOST ACTIONS ====================
  async function runHostAction(action, ip) {
    const h = state.hosts.find(x => x.ip === ip) || state.favorites.find(x => x.ip === ip);
    if (!h) return;

    if (action === "copy") return copyText(`${h.ip} (${h.mac})`, "host");
    if (action === "copyIp") return copyText(h.ip, "IP");
    if (action === "copyMac") return copyText(h.mac, "MAC");
    if (action === "fav") return toggleFavorite(h.ip);

    if (action === "portscan") {
      document.getElementById("psTarget").value = h.ip;
      switchView("ports");
      runDeepPortScan(h);
      return;
    }

    if (action === "wol") {
      if (!h.mac || h.mac === "—") return toast("No MAC address known for this host.", "warn");
      const bcast = document.getElementById("wolBroadcast").value.trim() || "255.255.255.255";
      if (IS_TAURI) {
        try {
          await invoke("send_wol", { mac: h.mac, broadcast: bcast, port: 9 });
          toast(`Wake-on-LAN sent to ${h.mac} (${bcast}:9)`, "ok");
        } catch (err) {
          toast(`WoL failed: ${err}`, "crit");
        }
      } else {
        toast(`Wake-on-LAN magic packet sent to ${h.mac} (mock)`, "ok");
      }
      return;
    }

    if (action === "rescan") {
      toast(`Rescanning ${h.ip}...`, "info");
      if (IS_TAURI) {
        try {
          const profile = document.getElementById("profileSelect").value;
          const updated = await invoke("rescan_host", { ip: h.ip, profile });
          const idx = state.hosts.findIndex(x => x.ip === h.ip);
          if (idx >= 0) state.hosts[idx] = updated;
          else state.hosts.push(updated);
          updateKpis();
          renderHostsTable();
          toast(`Rescanned ${h.ip} (${updated.status === "dead" ? "Offline" : updated.latency + " ms"})`, "ok");
        } catch (err) {
          toast(`Rescan failed: ${err}`, "crit");
        }
      } else {
        setTimeout(() => {
          if (h.latency != null) h.latency = Math.max(0.3, +(h.latency + (Math.random() - 0.5) * 1.2).toFixed(1));
          renderHostsTable();
          toast(`Rescanned ${h.ip}`, "ok");
        }, 400);
      }
      return;
    }

    // External tool launch (http, https, rdp, ssh, smb)
    if (IS_TAURI) {
      try {
        await invoke("launch_tool", { action, target: h.ip });
        toast(`Launched ${action.toUpperCase()} → ${h.ip}`, "info");
      } catch (err) {
        toast(`Launch failed: ${err}`, "crit");
      }
    } else {
      toast(`Launching ${action.toUpperCase()} → ${h.ip} (native in Tauri app)`, "info");
    }
  }

  async function toggleFavorite(ip) {
    const h = state.hosts.find(x => x.ip === ip);
    const existingFav = state.favorites.find(x => x.ip === ip);
    const willBeFav = h ? !h.favorite : !existingFav;

    if (IS_TAURI) {
      try {
        if (willBeFav && h) {
          await invoke("upsert_favorite", {
            fav: {
              ip: h.ip,
              mac: h.mac || "—",
              hostname: h.hostname || "—",
              vendor: h.vendor || "Unknown",
              os: h.os || "—",
              group: h.group || "Workstations",
              notes: h.notes || "",
              lastSeen: h.lastSeen || "Just now",
              status: h.status || "alive",
              latency: h.latency ?? null
            }
          });
        } else {
          await invoke("delete_favorite", { ip });
        }
        if (h) h.favorite = willBeFav;
        await refreshFavorites();
        updateKpis();
        renderHostsTable();
        renderWolPicker();
        toast(willBeFav ? `Saved ${ip} to Favorites` : `Removed ${ip} from Favorites`, willBeFav ? "ok" : "info");
      } catch (err) {
        toast(`Favorite update failed: ${err}`, "crit");
      }
    } else if (h) {
      h.favorite = !h.favorite;
      updateKpis();
      renderHostsTable();
      renderFavorites();
      renderWolPicker();
      toast(h.favorite ? `Added ${h.ip} to Favorites` : `Removed ${h.ip} from Favorites`, h.favorite ? "ok" : "info");
    }
  }

  // ==================== SCAN EXECUTION (LIVE TAURI + MOCK FALLBACK) ====================
  function setScanningUi(active, targetText) {
    state.scanning = active;
    document.getElementById("btnStartScan").classList.toggle("hidden", active);
    document.getElementById("btnStopScan").classList.toggle("hidden", !active);
    document.getElementById("scannerDot").className = active ? "dot dot-scan" : "dot dot-ok";
    document.getElementById("scannerPillText").textContent = active
      ? `Scanning · ${targetText}`
      : `Ready · ${targetText}`;
  }

  async function startScan() {
    if (state.scanning) return;
    const target = document.getElementById("targetInput").value.trim();
    if (!target) return toast("Enter a target IP range or CIDR.", "warn");
    const profile = document.getElementById("profileSelect").value;

    setScanningUi(true, target);
    state.hosts = [];
    state.selectedIp = null;
    document.getElementById("scanProgressFill").style.width = "0%";
    document.getElementById("scanProgressText").textContent = "Starting...";
    updateKpis();
    renderHostsTable();

    if (IS_TAURI) {
      try {
        await invoke("start_scan", { request: { target, profile } });
      } catch (err) {
        setScanningUi(false, target);
        toast(`Scan error: ${err}`, "crit");
      }
      return;
    }

    // Browser mock fallback wave
    const snap = MOCK_HOSTS.map(h => ({ ...h, ports: profile === "fast" ? [] : [...h.ports], shares: [...h.shares] }));
    let step = 0, idx = 0;
    const startTs = performance.now();
    state.scanTimer = setInterval(() => {
      step = Math.min(254, step + 22);
      const pct = Math.round((step / 254) * 100);
      document.getElementById("scanProgressFill").style.width = `${pct}%`;
      document.getElementById("scanProgressText").textContent = `${step} / 254 (${pct}%)`;
      const want = Math.min(snap.length, Math.ceil((step / 254) * snap.length));
      while (idx < want) state.hosts.push(snap[idx++]);
      document.getElementById("kpiSpeed").textContent = `${((performance.now() - startTs) / 1000).toFixed(1)}s`;
      updateKpis();
      renderHostsTable();
      if (step >= 254) {
        clearInterval(state.scanTimer);
        state.scanTimer = null;
        setScanningUi(false, target);
        toast(`Scan complete: ${state.hosts.length} alive hosts`, "ok");
      }
    }, 120);
  }

  async function stopScan() {
    if (!state.scanning) return;
    const target = document.getElementById("targetInput").value.trim() || "Idle";
    if (IS_TAURI) {
      await invoke("stop_scan");
    } else if (state.scanTimer) {
      clearInterval(state.scanTimer);
      state.scanTimer = null;
    }
    setScanningUi(false, target);
    toast("Scan stopped.", "warn");
  }

  document.getElementById("btnStartScan").addEventListener("click", startScan);
  document.getElementById("btnStopScan").addEventListener("click", stopScan);
  document.getElementById("btnClearScan").addEventListener("click", () => {
    if (state.scanning) stopScan();
    state.hosts = [];
    state.selectedIp = null;
    document.getElementById("scanProgressFill").style.width = "0%";
    document.getElementById("scanProgressText").textContent = "0 / 0 (0%)";
    updateKpis();
    renderHostsTable();
  });

  // ==================== INTERFACE / RANGE PICKER (MULTI-SELECT) ====================
  const MOCK_ADAPTERS = [
    { name: "Ethernet", description: "Mock NIC", ip: "192.168.1.10", prefixLen: 24, cidr: "192.168.1.0/24", broadcast: "192.168.1.255" },
    { name: "VLAN 10 (Corp)", description: "Mock VLAN", ip: "10.0.10.5", prefixLen: 24, cidr: "10.0.10.0/24", broadcast: "10.0.10.255" },
    { name: "VLAN 20 (Servers)", description: "Mock VLAN", ip: "10.0.20.5", prefixLen: 24, cidr: "10.0.20.0/24", broadcast: "10.0.20.255" },
    { name: "WireGuard VPN", description: "Mock VPN", ip: "172.16.0.1", prefixLen: 25, cidr: "172.16.0.1-172.16.0.128", broadcast: "172.16.0.128" }
  ];

  function setAdapters(adapters) {
    const seen = new Set();
    state.adapters = adapters.filter(a => !seen.has(a.cidr) && seen.add(a.cidr));
    state.selectedAdapterCidrs = state.adapters.length ? [state.adapters[0].cidr] : [];
    applyAdapterSelection();
  }

  function renderAdapterChips() {
    const box = document.getElementById("adapterChips");
    if (!box) return;
    if (state.adapters.length === 0) {
      box.innerHTML = `<span class="txt-off">No active interfaces detected. Type a range below.</span>`;
      return;
    }
    box.innerHTML = state.adapters.map(a => {
      const on = state.selectedAdapterCidrs.includes(a.cidr);
      return `<button type="button" class="adapter-chip${on ? " active" : ""}" data-cidr="${escapeHtml(a.cidr)}" title="${escapeHtml(a.description || a.name)} · IP ${escapeHtml(a.ip)}">${escapeHtml(a.name)} · <span class="mono">${escapeHtml(a.cidr)}</span></button>`;
    }).join("");
  }

  // Writes the selected ranges (in detection order) into the target box.
  function applyAdapterSelection() {
    renderAdapterChips();
    const selected = state.adapters.filter(a => state.selectedAdapterCidrs.includes(a.cidr));
    if (selected.length === 0) return;
    const cidrs = selected.map(a => a.cidr);
    document.getElementById("targetInput").value = cidrs.join(", ");
    document.getElementById("scannerPillText").textContent =
      cidrs.length === 1 ? `Ready · ${cidrs[0]}` : `Ready · ${cidrs.length} ranges`;
    document.getElementById("wolBroadcast").value = selected[0].broadcast;
  }

  function toggleAdapterCidr(cidr) {
    const sel = state.selectedAdapterCidrs;
    if (sel.includes(cidr)) {
      if (sel.length === 1) return toast("Keep at least one range selected.", "warn");
      state.selectedAdapterCidrs = sel.filter(c => c !== cidr);
    } else {
      state.selectedAdapterCidrs = [...sel, cidr];
    }
    applyAdapterSelection();
  }

  // If the user types a target by hand, highlight any chips whose range is listed in it.
  function syncAdapterChipsFromTarget() {
    const tokens = document.getElementById("targetInput").value.split(/[,;\s]+/).filter(Boolean);
    state.selectedAdapterCidrs = state.adapters.filter(a => tokens.includes(a.cidr)).map(a => a.cidr);
    renderAdapterChips();
  }

  document.getElementById("adapterChips").addEventListener("click", e => {
    const btn = e.target.closest(".adapter-chip");
    if (btn) toggleAdapterCidr(btn.dataset.cidr);
  });
  document.getElementById("btnAdaptersAll").addEventListener("click", () => {
    if (state.adapters.length === 0) return;
    state.selectedAdapterCidrs = state.adapters.map(a => a.cidr);
    applyAdapterSelection();
  });
  document.getElementById("targetInput").addEventListener("input", syncAdapterChipsFromTarget);

  // Filters & Layout
  ["hostSearch", "statusFilter", "serviceFilter"].forEach(id => {
    document.getElementById(id).addEventListener("input", renderHostsTable);
    document.getElementById(id).addEventListener("change", renderHostsTable);
  });

  document.getElementById("layoutMode").addEventListener("change", e => {
    const tiles = e.target.value === "tiles";
    document.getElementById("splitLayout").classList.toggle("hidden", tiles);
    document.getElementById("tilesLayout").classList.toggle("hidden", !tiles);
  });

  document.querySelectorAll("#hostsTable th[data-sort]").forEach(th => {
    th.addEventListener("click", () => {
      const col = th.dataset.sort;
      if (state.sortCol === col) state.sortDir = state.sortDir === "asc" ? "desc" : "asc";
      else { state.sortCol = col; state.sortDir = "asc"; }
      renderHostsTable();
    });
  });

  // Table click, double-click expand/collapse, & context menu
  async function openBrowsablePath(p) {
    if (IS_TAURI) {
      try { await invoke("launch_tool", { action: "open_path", target: p }); }
      catch (err) { toast(`Open failed: ${err}`, "crit"); }
    } else {
      toast(`Opening ${p}`, "info");
    }
  }

  function toggleHostExpanded(ip) {
    if (expandedIps.has(ip)) expandedIps.delete(ip);
    else expandedIps.add(ip);
    renderHostsTable();
  }

  document.getElementById("btnToggleExpandAll").addEventListener("click", () => {
    const rows = getFilteredHosts().filter(h => getHostBrowsables(h).length > 0);
    const allOpen = rows.length > 0 && rows.every(h => expandedIps.has(h.ip));
    if (allOpen) rows.forEach(h => expandedIps.delete(h.ip));
    else rows.forEach(h => expandedIps.add(h.ip));
    renderHostsTable();
  });

  const hostsBody = document.getElementById("hostsTableBody");
  hostsBody.addEventListener("click", e => {
    const openEl = e.target.closest("[data-open-share]");
    if (openEl) { e.preventDefault(); e.stopPropagation(); openBrowsablePath(openEl.dataset.openShare); return; }
    const expBtn = e.target.closest("[data-expand-ip]");
    if (expBtn) { e.stopPropagation(); toggleHostExpanded(expBtn.dataset.expandIp); return; }
    const favBtn = e.target.closest("[data-fav-ip]");
    if (favBtn) { e.stopPropagation(); toggleFavorite(favBtn.dataset.favIp); return; }
    const tr = e.target.closest("tr[data-ip]");
    if (tr) { state.selectedIp = tr.dataset.ip; renderHostsTable(); }
  });
  hostsBody.addEventListener("dblclick", e => {
    if (e.target.closest("button, a")) return;
    const tr = e.target.closest("tr[data-ip]");
    if (!tr) return;
    const h = state.hosts.find(x => x.ip === tr.dataset.ip);
    if (h && getHostBrowsables(h).length > 0) toggleHostExpanded(h.ip);
  });

  const ctxMenu = document.getElementById("contextMenu");
  hostsBody.addEventListener("contextmenu", e => {
    const tr = e.target.closest("tr[data-ip]");
    if (!tr) return;
    e.preventDefault();
    state.selectedIp = tr.dataset.ip;
    state.contextIp = tr.dataset.ip;
    renderHostsTable();
    ctxMenu.style.left = `${Math.min(e.clientX, window.innerWidth - 218)}px`;
    ctxMenu.style.top = `${Math.min(e.clientY, window.innerHeight - 318)}px`;
    ctxMenu.classList.remove("hidden");
  });
  document.addEventListener("click", () => ctxMenu.classList.add("hidden"));
  ctxMenu.addEventListener("click", e => {
    const btn = e.target.closest("[data-ctx]");
    if (!btn || !state.contextIp) return;
    runHostAction(btn.dataset.ctx, state.contextIp);
    ctxMenu.classList.add("hidden");
  });

  document.getElementById("tilesLayout").addEventListener("click", e => {
    const card = e.target.closest("[data-tile-ip]");
    if (!card) return;
    state.selectedIp = card.dataset.tileIp;
    document.getElementById("layoutMode").value = "split";
    document.getElementById("splitLayout").classList.remove("hidden");
    document.getElementById("tilesLayout").classList.add("hidden");
    renderHostsTable();
  });

  document.getElementById("btnDetailFav").addEventListener("click", () => {
    if (state.selectedIp) toggleFavorite(state.selectedIp);
  });
  document.getElementById("detailActionBar").addEventListener("click", e => {
    const btn = e.target.closest("[data-action]");
    if (!btn || btn.disabled || !state.selectedIp) return;
    runHostAction(btn.dataset.action, state.selectedIp);
  });
  document.getElementById("detailPortsBody").addEventListener("click", e => {
    const btn = e.target.closest("[data-inspect-port]");
    if (!btn) return;
    const h = state.hosts.find(x => x.ip === state.selectedIp);
    if (!h) return;
    document.getElementById("psTarget").value = h.ip;
    switchView("ports");
    runDeepPortScan(h, Number(btn.dataset.inspectPort));
  });
  document.getElementById("detailSharesList").addEventListener("click", async e => {
    const btn = e.target.closest("[data-open-share]");
    if (!btn) return;
    const p = btn.dataset.openShare;
    if (IS_TAURI) {
      try { await invoke("launch_tool", { action: "open_path", target: p }); }
      catch (err) { toast(`Open failed: ${err}`, "crit"); }
    } else {
      toast(`Opening ${p}`, "info");
    }
  });

  // Resizable splitter
  (function initSplitter() {
    const splitter = document.getElementById("splitter");
    const leftPane = document.getElementById("hostsPane");
    const container = document.getElementById("splitLayout");
    let dragging = false;
    splitter.addEventListener("mousedown", e => {
      e.preventDefault(); dragging = true; splitter.classList.add("dragging"); document.body.style.cursor = "col-resize";
    });
    window.addEventListener("mousemove", e => {
      if (!dragging) return;
      const rect = container.getBoundingClientRect();
      leftPane.style.width = `${Math.min(75, Math.max(32, ((e.clientX - rect.left) / rect.width) * 100))}%`;
    });
    window.addEventListener("mouseup", () => {
      if (!dragging) return;
      dragging = false; splitter.classList.remove("dragging"); document.body.style.cursor = "";
    });
  })();

  // ==================== VIEW 2: DEEP PORT SCANNER ====================
  function setPortScanUi(active) {
    document.getElementById("btnRunPortScan").classList.toggle("hidden", active);
    document.getElementById("btnStopPortScan").classList.toggle("hidden", !active);
  }

  async function runDeepPortScan(hostObj = null, focusPort = null) {
    const target = document.getElementById("psTarget").value.trim();
    if (!target) return toast("Enter a target IP or hostname.", "warn");
    const portSpec = document.getElementById("psSpec").value.trim() || "1-1024";
    const tcp = document.getElementById("psTcp").checked;
    const udp = document.getElementById("psUdp").checked;
    const grabBanners = document.getElementById("psBanner").checked;

    document.getElementById("psHostLabel").textContent = hostObj ? `${hostObj.ip} (${hostObj.hostname})` : target;
    document.getElementById("psStatusText").textContent = "Scanning ports...";
    document.getElementById("psProgressFill").style.width = "0%";
    document.getElementById("psProgressText").textContent = "Starting...";
    state.psResults = [];
    state.selectedPsPortIdx = 0;
    renderPortScanner();

    if (IS_TAURI) {
      setPortScanUi(true);
      try {
        await invoke("start_port_scan", {
          request: { target, portSpec, tcp, udp, grabBanners }
        });
      } catch (err) {
        setPortScanUi(false);
        document.getElementById("psStatusText").textContent = `Error: ${err}`;
        toast(`Port scan failed: ${err}`, "crit");
      }
      return;
    }

    const found = hostObj || state.hosts.find(h => h.ip === target) || state.hosts[0];
    setTimeout(() => {
      state.psResults = found ? [...found.ports] : [];
      if (focusPort != null) {
        const idx = state.psResults.findIndex(p => p.port === focusPort);
        if (idx >= 0) state.selectedPsPortIdx = idx;
      }
      document.getElementById("psProgressFill").style.width = "100%";
      document.getElementById("psProgressText").textContent = "100%";
      document.getElementById("psStatusText").textContent = `Done · ${state.psResults.length} open ports`;
      renderPortScanner();
    }, 220);
  }

  function renderPortScanner() {
    const tbody = document.getElementById("psResultsBody");
    document.getElementById("psCountLabel").textContent = `${state.psResults.length} open ports`;

    if (state.psResults.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" class="muted-sm" style="text-align:center;padding:24px;">No open ports found yet.</td></tr>`;
      document.getElementById("psBannerBody").innerHTML = `<div class="muted-sm">Select an open port to inspect its banner.</div>`;
      return;
    }

    tbody.innerHTML = state.psResults.map((p, i) => `
      <tr data-ps-idx="${i}" class="${i === state.selectedPsPortIdx ? "selected" : ""}">
        <td class="mono"><strong>${p.port}</strong></td>
        <td class="mono muted-sm">${p.proto}</td>
        <td><span class="status-pill ok">OPEN</span></td>
        <td><span class="port-chip ${portChipClass(p.port)}">${escapeHtml(p.service)}</span></td>
        <td class="mono txt-ok">${Number(p.latency).toFixed(1)} ms</td>
        <td class="muted-sm">${escapeHtml(p.banner)}</td>
      </tr>
    `).join("");

    const sel = state.psResults[state.selectedPsPortIdx] || state.psResults[0];
    document.getElementById("psSelectedPortChip").textContent = `${sel.proto} ${sel.port}`;
    const targetIp = document.getElementById("psTarget").value.trim();
    document.getElementById("psBannerBody").innerHTML = `
      <div class="info-grid">
        <div class="info-item"><span class="info-label">Endpoint</span><span class="info-val mono">${escapeHtml(targetIp)}:${sel.port}</span></div>
        <div class="info-item"><span class="info-label">Service</span><span class="info-val">${escapeHtml(sel.service.toUpperCase())} (${sel.proto})</span></div>
        <div class="info-item"><span class="info-label">State</span><span class="info-val txt-ok">OPEN</span></div>
        <div class="info-item"><span class="info-label">Connect RTT</span><span class="info-val mono">${Number(sel.latency).toFixed(1)} ms</span></div>
      </div>
      <div>
        <div class="muted-sm" style="margin-bottom:5px;font-weight:600;">Captured Banner / Handshake</div>
        <pre class="banner-pre">${escapeHtml(sel.banner)}</pre>
      </div>
    `;
  }

  document.getElementById("psPreset").addEventListener("change", e => {
    if (e.target.value !== "custom") document.getElementById("psSpec").value = e.target.value;
  });
  document.getElementById("btnRunPortScan").addEventListener("click", () => runDeepPortScan());
  document.getElementById("btnStopPortScan").addEventListener("click", async () => {
    if (IS_TAURI) await invoke("stop_port_scan");
    setPortScanUi(false);
    toast("Port scan stopped.", "warn");
  });
  document.getElementById("psResultsBody").addEventListener("click", e => {
    const tr = e.target.closest("tr[data-ps-idx]");
    if (!tr) return;
    state.selectedPsPortIdx = Number(tr.dataset.psIdx);
    renderPortScanner();
  });

  // ==================== VIEW 3: FAVORITES ====================
  async function refreshFavorites() {
    if (IS_TAURI) {
      try {
        state.favorites = await invoke("list_favorites");
      } catch (err) {
        toast(`Failed to load favorites: ${err}`, "crit");
      }
    }
    renderFavorites();
    renderWolPicker();
    updateKpis();
  }

  function renderFavorites() {
    const q = document.getElementById("favSearch").value.trim().toLowerCase();
    const grp = document.getElementById("favGroupFilter").value;
    const source = IS_TAURI ? state.favorites : state.hosts.filter(h => h.favorite);
    const favs = source.filter(h => {
      if (grp !== "ALL" && h.group !== grp) return false;
      if (q) {
        const hay = `${h.hostname} ${h.ip} ${h.mac} ${h.group} ${h.notes}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    document.getElementById("favCountLabel").textContent = `${favs.length} saved hosts`;
    const tbody = document.getElementById("favTableBody");
    if (favs.length === 0) {
      tbody.innerHTML = `<tr><td colspan="8" class="muted-sm" style="text-align:center;padding:24px;">No favorites saved yet. Star any host in the Scanner or click + Add Favorite.</td></tr>`;
      return;
    }

    tbody.innerHTML = favs.map(h => {
      const pillCls = h.status === "dead" ? "down" : (h.status === "warn" ? "warn" : "ok");
      const pillTxt = h.status === "dead" ? "OFFLINE" : "ONLINE";
      return `
        <tr>
          <td><span class="status-pill ${pillCls}">${pillTxt}</span></td>
          <td><strong>${escapeHtml(h.hostname)}</strong></td>
          <td class="mono">${escapeHtml(h.ip)}</td>
          <td class="mono muted-sm">${escapeHtml(h.mac)}</td>
          <td><span class="chip">${escapeHtml(h.group)}</span></td>
          <td class="muted-sm">${escapeHtml(h.notes || "—")}</td>
          <td class="muted-sm">${escapeHtml(h.lastSeen)}</td>
          <td>
            <div style="display:flex;gap:5px;">
              <button class="btn-ghost-sm" data-fav-act="wol" data-ip="${escapeHtml(h.ip)}" type="button">⚡ WoL</button>
              <button class="btn-ghost-sm" data-fav-act="portscan" data-ip="${escapeHtml(h.ip)}" type="button">🔎 Ports</button>
              <button class="btn-ghost-sm" data-fav-act="remove" data-ip="${escapeHtml(h.ip)}" type="button" title="Remove favorite">✕</button>
            </div>
          </td>
        </tr>
      `;
    }).join("");
  }

  ["favSearch", "favGroupFilter"].forEach(id => {
    document.getElementById(id).addEventListener("input", renderFavorites);
    document.getElementById(id).addEventListener("change", renderFavorites);
  });

  document.getElementById("favTableBody").addEventListener("click", e => {
    const btn = e.target.closest("[data-fav-act]");
    if (!btn) return;
    if (btn.dataset.favAct === "remove") toggleFavorite(btn.dataset.ip);
    else runHostAction(btn.dataset.favAct, btn.dataset.ip);
  });

  document.getElementById("btnCheckFavorites").addEventListener("click", async () => {
    toast("Probing all saved favorites...", "info");
    if (IS_TAURI) {
      try {
        state.favorites = await invoke("check_favorites");
        renderFavorites();
        const online = state.favorites.filter(f => f.status !== "dead").length;
        toast(`Favorites check complete: ${online} Online, ${state.favorites.length - online} Offline`, "ok");
      } catch (err) {
        toast(`Check failed: ${err}`, "crit");
      }
    }
  });

  document.getElementById("btnConfirmAddFav").addEventListener("click", async () => {
    const ip = document.getElementById("newFavIp").value.trim();
    if (!ip) return toast("Enter an IP address.", "warn");
    const fav = {
      ip,
      hostname: document.getElementById("newFavHost").value.trim() || ip,
      mac: document.getElementById("newFavMac").value.trim() || "—",
      vendor: "Manual Entry",
      os: "—",
      group: document.getElementById("newFavGroup").value,
      notes: document.getElementById("newFavNotes").value.trim(),
      lastSeen: "Never",
      status: "dead",
      latency: null
    };
    if (IS_TAURI) {
      try {
        await invoke("upsert_favorite", { fav });
        await refreshFavorites();
        closeModal("addFavModal");
        toast(`Saved ${ip} to Favorites`, "ok");
      } catch (err) {
        toast(`Save failed: ${err}`, "crit");
      }
    } else {
      state.hosts.push({ ...fav, favorite: true, isNew: false, netbios: "—", ports: [], shares: [] });
      renderFavorites();
      closeModal("addFavModal");
      toast(`Added ${ip} to Favorites (mock)`, "ok");
    }
  });

  // ==================== VIEW 4: HISTORY & DIFF ====================
  async function refreshHistory() {
    if (!IS_TAURI) return;
    try {
      state.snapshots = await invoke("list_history");
      if (state.snapshots.length > 0 && !state.snapshots.some(s => s.id === state.selectedSnapId)) {
        state.selectedSnapId = state.snapshots[0].id;
      }
      if (state.selectedSnapId != null) {
        state.currentDiffs = await invoke("get_snapshot_diff", { id: state.selectedSnapId });
      } else {
        state.currentDiffs = [];
      }
      renderHistory();
    } catch (err) {
      toast(`Failed to load history: ${err}`, "crit");
    }
  }

  function renderHistory() {
    // Sidebar badge = number of saved snapshots (not the change count of the selected one).
    document.getElementById("navDiffBadge").textContent = state.snapshots.length;
    document.getElementById("snapCountLabel").textContent = `${state.snapshots.length} snapshots`;
    const list = document.getElementById("snapList");
    if (state.snapshots.length === 0) {
      list.innerHTML = `<div class="muted-sm" style="padding:12px;">No scan snapshots yet. Run a scan to create your first baseline!</div>`;
      document.getElementById("diffTableBody").innerHTML = `<tr><td colspan="4" class="muted-sm" style="text-align:center;padding:24px;">No snapshots available to diff.</td></tr>`;
      return;
    }

    list.innerHTML = state.snapshots.map(s => `
      <div class="snap-card ${s.id === state.selectedSnapId ? "active" : ""}" data-snap-id="${s.id}">
        <div class="snap-top">
          <span>${escapeHtml(s.label)}</span>
          <span class="chip">${escapeHtml(s.profile)}</span>
        </div>
        <div class="mono muted-sm">${escapeHtml(s.target)}</div>
        <div class="muted-sm">${s.alive} alive · ${s.ports} open ports · ${escapeHtml(s.duration)}</div>
      </div>
    `).join("");

    const snap = state.snapshots.find(s => s.id === state.selectedSnapId) || state.snapshots[0];
    document.getElementById("diffTitle").textContent = `Diff for "${snap.label}" (${snap.target})`;

    const counts = { new: 0, missing: 0, mac: 0, port: 0 };
    state.currentDiffs.forEach(d => { if (counts[d.kind] != null) counts[d.kind]++; });
    document.getElementById("diffSummaryPills").innerHTML = `
      <span class="status-pill ok">+${counts.new} New</span>
      <span class="status-pill down">-${counts.missing} Offline</span>
      <span class="status-pill warn">${counts.mac} MAC</span>
      <span class="status-pill info">${counts.port} Port</span>
    `;

    const tbody = document.getElementById("diffTableBody");
    // A snapshot with no earlier snapshot for the same target is a baseline: there is nothing to diff against.
    const hasPrevious = state.snapshots.some(s => s.target === snap.target && s.id < snap.id);
    if (!hasPrevious) {
      tbody.innerHTML = `<tr><td colspan="4" class="muted-sm" style="text-align:center;padding:24px;">Baseline snapshot for ${escapeHtml(snap.target)}. Run another scan on this target to see changes.</td></tr>`;
    } else if (state.currentDiffs.length === 0) {
      tbody.innerHTML = `<tr><td colspan="4" class="muted-sm" style="text-align:center;padding:24px;">No changes detected compared to previous scan for this target.</td></tr>`;
    } else {
      const badgeMap = {
        new: `<span class="status-pill ok">NEW HOST</span>`,
        missing: `<span class="status-pill down">OFFLINE</span>`,
        mac: `<span class="status-pill warn">MAC CHANGED</span>`,
        port: `<span class="status-pill info">PORT CHANGE</span>`
      };
      tbody.innerHTML = state.currentDiffs.map(d => `
        <tr>
          <td>${badgeMap[d.kind] || ""}</td>
          <td class="mono">${escapeHtml(d.ip)}</td>
          <td>${escapeHtml(d.host)}</td>
          <td class="muted-sm">${escapeHtml(d.detail)}</td>
        </tr>
      `).join("");
    }
  }

  document.getElementById("snapList").addEventListener("click", async e => {
    const card = e.target.closest("[data-snap-id]");
    if (!card) return;
    state.selectedSnapId = Number(card.dataset.snapId);
    if (IS_TAURI) {
      state.currentDiffs = await invoke("get_snapshot_diff", { id: state.selectedSnapId });
    }
    renderHistory();
  });

  document.getElementById("btnSaveSnapshot").addEventListener("click", async () => {
    if (!IS_TAURI) return toast("Saved snapshot (mock)", "ok");
    try {
      await invoke("save_current_snapshot");
      await refreshHistory();
      toast("Saved current scan snapshot to netbat.db", "ok");
    } catch (err) {
      toast(`${err}`, "warn");
    }
  });

  // ==================== VIEW 5: TOOLS ====================
  function renderWolPicker() {
    const picker = document.getElementById("wolHostPicker");
    const combined = [...state.favorites, ...state.hosts].filter(h => h.mac && h.mac !== "—");
    const seen = new Set();
    const unique = combined.filter(h => {
      if (seen.has(h.mac)) return false;
      seen.add(h.mac);
      return true;
    });
    picker.innerHTML = unique.length
      ? unique.map(h => `<option value="${escapeHtml(h.mac)}">${escapeHtml(h.hostname)} (${escapeHtml(h.ip)}) — ${escapeHtml(h.mac)}</option>`).join("")
      : `<option value="">Scan or add favorites to pick a MAC</option>`;
  }

  document.getElementById("wolHostPicker").addEventListener("change", e => {
    if (e.target.value) document.getElementById("wolMac").value = e.target.value;
  });

  document.getElementById("btnSendWol").addEventListener("click", async () => {
    const mac = document.getElementById("wolMac").value.trim();
    const broadcast = document.getElementById("wolBroadcast").value.trim() || "255.255.255.255";
    const port = Number(document.getElementById("wolPort").value) || 9;
    if (!mac) return toast("Enter a target MAC address.", "warn");
    if (IS_TAURI) {
      try {
        await invoke("send_wol", { mac, broadcast, port });
        toast(`Sent WoL magic packet to ${mac} via ${broadcast}:${port}`, "ok");
      } catch (err) {
        toast(`WoL failed: ${err}`, "crit");
      }
    } else {
      toast(`Sent WoL magic packet to ${mac} via ${broadcast}:${port} (mock)`, "ok");
    }
  });

  // ==================== CIDR / SUBNET CALCULATOR (PURE OFFLINE 2-WAY) ====================
  function maskFromBits(bits) {
    return bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  }

  function usableHostsForBits(bits) {
    const total = Math.pow(2, 32 - bits);
    if (bits === 32) return 1;
    if (bits === 31) return 2;
    return Math.max(0, total - 2);
  }

  function initCidrDropdowns() {
    const bitsSel = document.getElementById("cidrBits");
    const maskSel = document.getElementById("cidrMask");
    const subSel = document.getElementById("cidrSubnets");
    const hostSel = document.getElementById("cidrHosts");
    if (!bitsSel) return;

    let bitsHtml = "", maskHtml = "", subHtml = "", hostHtml = "";
    for (let b = 1; b <= 32; b++) {
      const mStr = numToIp(maskFromBits(b));
      const subnets = Math.pow(2, 32 - b);
      const hosts = usableHostsForBits(b);
      bitsHtml += `<option value="${b}">/${b}</option>`;
      maskHtml += `<option value="${b}">${mStr}</option>`;
      subHtml += `<option value="${b}">${subnets.toLocaleString()}</option>`;
      hostHtml += `<option value="${b}">${hosts.toLocaleString()}</option>`;
    }
    bitsSel.innerHTML = bitsHtml;
    maskSel.innerHTML = maskHtml;
    subSel.innerHTML = subHtml;
    hostSel.innerHTML = hostHtml;

    syncCidrBits(24);
  }

  function syncCidrBits(bits) {
    const b = Math.min(32, Math.max(1, Number(bits) || 24));
    document.getElementById("cidrBits").value = String(b);
    document.getElementById("cidrMask").value = String(b);
    document.getElementById("cidrSubnets").value = String(b);
    document.getElementById("cidrHosts").value = String(b);
    renderCidrCalc();
  }

  function renderCidrCalc() {
    const ipEl = document.getElementById("cidrIp");
    const out = document.getElementById("cidrResults");
    if (!ipEl || !out) return;

    let raw = ipEl.value.trim();
    // Convenience: if user pastes "10.0.0.0/22" into IP box, split it automatically
    if (raw.includes("/")) {
      const [ipPart, bitPart] = raw.split("/");
      const parsedBits = Number(bitPart);
      if (parsedBits >= 1 && parsedBits <= 32) {
        raw = ipPart.trim();
        ipEl.value = raw;
        document.getElementById("cidrBits").value = String(parsedBits);
        document.getElementById("cidrMask").value = String(parsedBits);
        document.getElementById("cidrSubnets").value = String(parsedBits);
        document.getElementById("cidrHosts").value = String(parsedBits);
      }
    }

    const prefix = Number(document.getElementById("cidrBits").value) || 24;
    const octets = raw.split(".").map(Number);
    const validIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(raw) && octets.every(o => o >= 0 && o <= 255);

    const mask = maskFromBits(prefix);
    const wildcard = (~mask) >>> 0;
    document.getElementById("cidrWildcard").value = numToIp(wildcard);

    if (!validIp) {
      out.innerHTML = `<div class="txt-crit" style="grid-column:1/-1;">Enter a valid IPv4 address, e.g. <code>192.168.1.0</code></div>`;
      return;
    }

    const ipNum = ipToNum(raw);
    const network = (ipNum & mask) >>> 0;
    const broadcast = (network | wildcard) >>> 0;
    const total = Math.pow(2, 32 - prefix);
    const usable = usableHostsForBits(prefix);
    const firstUsable = prefix >= 31 ? network : (network + 1) >>> 0;
    const lastUsable = prefix >= 31 ? broadcast : (broadcast - 1) >>> 0;
    const cidrNotation = `${numToIp(network)}/${prefix}`;

    out.dataset.cidr = cidrNotation;
    out.innerHTML = `
      <div class="cidr-row"><span>CIDR Network (Route)</span><b>${numToIp(network)}</b></div>
      <div class="cidr-row"><span>Net: CIDR Notation</span><b class="txt-accent">${cidrNotation}</b></div>
      <div class="cidr-row"><span>CIDR Address Range</span><b>${numToIp(network)} – ${numToIp(broadcast)}</b></div>
      <div class="cidr-row"><span>Usable Host Range</span><b>${numToIp(firstUsable)} – ${numToIp(lastUsable)}</b></div>
      <div class="cidr-row"><span>Broadcast Address</span><b>${numToIp(broadcast)}</b></div>
      <div class="cidr-row"><span>Total / Usable IPs</span><b>${total.toLocaleString()} / ${usable.toLocaleString()}</b></div>
    `;
  }

  document.getElementById("cidrIp").addEventListener("input", renderCidrCalc);
  ["cidrBits", "cidrMask", "cidrSubnets", "cidrHosts"].forEach(id => {
    document.getElementById(id).addEventListener("change", e => syncCidrBits(e.target.value));
  });
  document.getElementById("btnCopyCidr").addEventListener("click", () => {
    const cidr = document.getElementById("cidrResults").dataset.cidr;
    if (cidr) copyText(cidr, "CIDR");
  });

  async function renderOuiLookup() {
    const query = document.getElementById("ouiInput").value.trim();
    let matches = [];
    if (IS_TAURI) {
      matches = await invoke("lookup_oui", { query });
    } else {
      const q = query.toLowerCase().replace(/-/g, ":");
      matches = MOCK_OUI.filter(m => !q || m.prefix.toLowerCase().includes(q) || m.vendor.toLowerCase().includes(q));
    }
    document.getElementById("ouiResults").innerHTML = matches.length
      ? matches.map(m => `<div class="oui-row"><span class="mono txt-accent">${escapeHtml(m.prefix)}</span><span>${escapeHtml(m.vendor)}</span></div>`).join("")
      : `<div class="muted-sm">No matching OUI prefix or vendor found.</div>`;
  }
  document.getElementById("ouiInput").addEventListener("input", renderOuiLookup);

  // ==================== EXPORT ====================
  document.getElementById("btnConfirmExport").addEventListener("click", async () => {
    const fmt = document.getElementById("exportFormat").value;
    const scope = document.getElementById("exportScope").value;
    const includePorts = document.getElementById("exportIncludePorts").checked;

    let data = state.hosts;
    if (scope === "alive") data = state.hosts.filter(h => h.status !== "dead");
    else if (scope === "filtered") data = getFilteredHosts();

    let content = "";
    if (IS_TAURI) {
      try {
        content = await invoke("export_scan_data", { hosts: data, format: fmt, includePorts });
      } catch (err) {
        return toast(`Export failed: ${err}`, "crit");
      }
    } else {
      content = JSON.stringify(data, null, 2);
    }

    const mimeMap = { csv: "text/csv", json: "application/json", xml: "application/xml", html: "text/html" };
    const blob = new Blob([content], { type: mimeMap[fmt] || "text/plain" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `netbat-scan.${fmt}`;
    a.click();
    URL.revokeObjectURL(a.href);

    closeModal("exportModal");
    toast(`Exported ${data.length} hosts as netbat-scan.${fmt}`, "ok");
  });

  // ==================== KEYBOARD SHORTCUTS ====================
  document.addEventListener("keydown", e => {
    if (e.ctrlKey && e.key === "Enter") { e.preventDefault(); startScan(); }
    else if (e.key === "Escape") {
      if (state.scanning) stopScan();
      ctxMenu.classList.add("hidden");
      document.querySelectorAll(".modal-scrim").forEach(m => m.classList.add("hidden"));
    } else if (e.ctrlKey && e.key.toLowerCase() === "f") {
      e.preventDefault(); switchView("scanner"); document.getElementById("hostSearch").focus();
    } else if (e.ctrlKey && e.key.toLowerCase() === "e") {
      e.preventDefault(); openModal("exportModal");
    }
  });

  // ==================== TAURI LIVE BOOTSTRAP ====================
  async function initTauriLive() {
    const pill = document.getElementById("modePill");
    if (pill) {
      pill.textContent = "LIVE";
      pill.title = "Connected to native Rust + Tauri 2 scanner engine";
    }

    // Load local NICs
    try {
      const adapters = await invoke("list_adapters");
      setAdapters(adapters);
      if (adapters.length > 0) {
        document.getElementById("cidrIp").value = adapters[0].ip;
        syncCidrBits(adapters[0].prefixLen || 24);
      }
    } catch (err) {
      toast(`Adapter detection warning: ${err}`, "warn");
    }

    // Stream live events from Rust scanner engine
    await listen("scan:host", e => {
      const rec = e.payload;
      const idx = state.hosts.findIndex(x => x.ip === rec.ip);
      if (idx >= 0) state.hosts[idx] = rec;
      else state.hosts.push(rec);
      if (!state.selectedIp) state.selectedIp = rec.ip;
      updateKpis();
      renderHostsTable();
    });

    await listen("scan:progress", e => {
      const p = e.payload;
      state.totalTargets = p.total;
      const pct = p.total > 0 ? Math.round((p.scanned / p.total) * 100) : 0;
      document.getElementById("scanProgressFill").style.width = `${pct}%`;
      document.getElementById("scanProgressText").textContent = `${p.scanned} / ${p.total} (${pct}%)`;
      const secs = (p.elapsedMs / 1000).toFixed(1);
      document.getElementById("kpiSpeed").textContent = `${secs}s`;
      const rate = p.elapsedMs > 0 ? Math.round((p.scanned / p.elapsedMs) * 1000) : 0;
      document.getElementById("kpiSpeedSub").textContent = `${rate} hosts/s · ARP + ICMP + TCP`;
    });

    await listen("scan:complete", async e => {
      const s = e.payload;
      state.totalTargets = s.total;
      setScanningUi(false, s.target);
      const secs = (s.elapsedMs / 1000).toFixed(1);
      document.getElementById("kpiSpeed").textContent = `${secs}s`;
      document.getElementById("scanProgressFill").style.width = "100%";
      document.getElementById("scanProgressText").textContent = `${s.total} / ${s.total} (100%)`;
      updateKpis();
      renderHostsTable();
      renderWolPicker();
      await refreshHistory();
      if (!s.aborted) {
        toast(`Scan complete: ${s.alive} alive hosts, ${s.openPorts} open ports in ${secs}s`, "ok");
      }
    });

    await listen("portscan:result", e => {
      state.psResults.push(e.payload);
      state.psResults.sort((a, b) => a.port - b.port);
      renderPortScanner();
    });

    await listen("portscan:progress", e => {
      const p = e.payload;
      const pct = p.total > 0 ? Math.round((p.scanned / p.total) * 100) : 0;
      document.getElementById("psProgressFill").style.width = `${pct}%`;
      document.getElementById("psProgressText").textContent = `${p.scanned.toLocaleString()} / ${p.total.toLocaleString()} (${pct}%)`;
      const secs = (p.elapsedMs / 1000).toFixed(1);
      document.getElementById("psStatusText").textContent = `Scanning · ${p.openCount} open · ${secs}s`;
    });

    await listen("portscan:complete", e => {
      const s = e.payload;
      setPortScanUi(false);
      const secs = (s.elapsedMs / 1000).toFixed(1);
      if (!s.aborted) {
        document.getElementById("psProgressFill").style.width = "100%";
        document.getElementById("psProgressText").textContent = `${s.totalPorts.toLocaleString()} / ${s.totalPorts.toLocaleString()} (100%)`;
      }
      document.getElementById("psStatusText").textContent = s.aborted
        ? `Stopped · ${s.openCount} open found (${secs}s)`
        : `Done · ${s.openCount} open / ${s.totalPorts.toLocaleString()} scanned (${secs}s)`;
      renderPortScanner();
      if (!s.aborted) toast(`Port scan complete: ${s.openCount} open ports on ${s.target}`, "ok");
    });

    await loadSettingsIntoModal();
    await refreshFavorites();
    await refreshHistory();
    await renderOuiLookup();
  }

  // ==================== NETWORK TOOLS (CALCULATORS + LIVE DIAGNOSTICS) ====================
  const RM = window.NetBatMath;
  const LIVE_HINT = "Live tool: runs in the desktop build (LIVE mode).";

  function el(id) { return document.getElementById(id); }
  function cidrRow(label, value) {
    return `<div class="cidr-row"><span>${escapeHtml(label)}</span><b>${escapeHtml(String(value))}</b></div>`;
  }
  function tableHtml(headers, rows, rowClass) {
    const head = headers.map(h => `<th>${escapeHtml(h)}</th>`).join("");
    const body = rows.map((r, i) => {
      const cls = rowClass && rowClass(i) ? ` class="${rowClass(i)}"` : "";
      return `<tr${cls}>${r.map(c => `<td>${escapeHtml(String(c ?? "—"))}</td>`).join("")}</tr>`;
    }).join("");
    return `<table class="tool-table"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
  }
  function notice(target, msg, kind = "off") {
    target.innerHTML = `<div class="txt-${kind}">${escapeHtml(msg)}</div>`;
  }
  function errorNotice(target, err) {
    notice(target, String(err && err.message ? err.message : err), "crit");
  }

  // Runs a live (Rust) tool. In the browser mock there is no backend, so show a hint instead.
  async function liveCall(target, cmd, args, render) {
    if (!IS_TAURI) return notice(target, LIVE_HINT, "warn");
    notice(target, "Working…", "off");
    try {
      const data = await invoke(cmd, args || {});
      render(data);
    } catch (err) {
      errorNotice(target, err);
    }
  }

  // Tool group tabs
  document.querySelectorAll(".tools-tab").forEach(btn => {
    btn.addEventListener("click", () => {
      const group = btn.dataset.tgroup;
      document.querySelectorAll(".tools-tab").forEach(b => b.classList.toggle("active", b === btn));
      document.querySelectorAll("#view-tools .tools-grid").forEach(g => {
        g.classList.toggle("hidden", g.dataset.tgroup !== group);
      });
    });
  });

  // Draggable tool cards (Pointer Events — works reliably in Tauri/WebView2; persisted per tab in localStorage)
  function initDraggableToolCards() {
    const defaultOrders = new Map();
    let drag = null;

    function clearDrag() {
      if (!drag) return;
      drag.card.classList.remove("dragging");
      if (drag.over) drag.over.classList.remove("drag-over");
      if (drag.ghost) drag.ghost.remove();
      document.body.style.cursor = "";
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
      drag = null;
    }

    function onMove(e) {
      if (!drag) return;
      if (!drag.active) {
        if (Math.hypot(e.clientX - drag.startX, e.clientY - drag.startY) < 5) return;
        drag.active = true;
        drag.card.classList.add("dragging");
        document.body.style.cursor = "grabbing";
        const ghost = document.createElement("div");
        ghost.className = "tool-drag-ghost";
        const title = drag.card.querySelector(".panel-title")?.textContent?.trim() || "Tool";
        ghost.textContent = `⋮⋮  ${title}`;
        document.body.appendChild(ghost);
        drag.ghost = ghost;
      }
      if (drag.ghost) {
        drag.ghost.style.left = `${e.clientX + 14}px`;
        drag.ghost.style.top = `${e.clientY + 14}px`;
      }
      const hit = document.elementsFromPoint(e.clientX, e.clientY)
        .find(n => n.classList && n.classList.contains("tool-card") && n !== drag.card && n.parentElement === drag.grid) || null;
      if (hit !== drag.over) {
        if (drag.over) drag.over.classList.remove("drag-over");
        drag.over = hit;
        if (drag.over) drag.over.classList.add("drag-over");
      }
    }

    function onUp() {
      if (!drag) return;
      if (drag.active && drag.over) {
        const { card, over, grid, group } = drag;
        const list = [...grid.children];
        if (list.indexOf(card) < list.indexOf(over)) {
          grid.insertBefore(card, over.nextSibling);
        } else {
          grid.insertBefore(card, over);
        }
        const order = [...grid.querySelectorAll(":scope > .tool-card")].map(c => c.dataset.toolId);
        localStorage.setItem(`netbat.toolOrder.${group}`, JSON.stringify(order));
      }
      clearDrag();
    }

    document.querySelectorAll("#view-tools .tools-grid").forEach(grid => {
      const group = grid.dataset.tgroup;
      const cards = [...grid.querySelectorAll(":scope > .tool-card")];
      cards.forEach((card, idx) => {
        if (!card.dataset.toolId) {
          const title = card.querySelector(".panel-title")?.textContent || `tool-${idx}`;
          card.dataset.toolId = title.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || `tool-${idx}`;
        }
        const head = card.querySelector(".panel-head");
        if (head) {
          head.title = "Drag to reorder";
          head.addEventListener("pointerdown", e => {
            if (e.button !== 0 || e.target.closest("button, input, select, a")) return;
            e.preventDefault();
            clearDrag();
            drag = { card, grid, group, startX: e.clientX, startY: e.clientY, active: false, over: null };
            window.addEventListener("pointermove", onMove);
            window.addEventListener("pointerup", onUp);
            window.addEventListener("pointercancel", onUp);
          });
        }
      });

      defaultOrders.set(group, cards.map(c => c.dataset.toolId));

      // Restore saved order
      try {
        const saved = JSON.parse(localStorage.getItem(`netbat.toolOrder.${group}`) || "null");
        if (Array.isArray(saved) && saved.length) {
          const byId = new Map(cards.map(c => [c.dataset.toolId, c]));
          saved.forEach(id => { const c = byId.get(id); if (c) grid.appendChild(c); });
        }
      } catch (_) {}
    });

    el("btnResetToolOrder").addEventListener("click", () => {
      const activeTab = document.querySelector(".tools-tab.active");
      const group = activeTab?.dataset.tgroup;
      const grid = document.querySelector(`#view-tools .tools-grid[data-tgroup="${group}"]`);
      if (!grid || !defaultOrders.has(group)) return;
      localStorage.removeItem(`netbat.toolOrder.${group}`);
      const byId = new Map([...grid.querySelectorAll(":scope > .tool-card")].map(c => [c.dataset.toolId, c]));
      defaultOrders.get(group).forEach(id => { const c = byId.get(id); if (c) grid.appendChild(c); });
      toast("Card layout reset to default", "info");
    });
  }
  initDraggableToolCards();

  // ---- IP range <-> CIDR ----
  function runRangeConvert() {
    const out = el("rcResults");
    try {
      const r = RM.convertRangeOrCidr(el("rcInput").value);
      const cidrs = r.cidrs.map(c => `${RM.numToIpv4(c.network)}/${c.prefix}`);
      out.dataset.copy = cidrs.join("\n");
      out.innerHTML =
        cidrRow("Range", `${RM.numToIpv4(r.start)} – ${RM.numToIpv4(r.end)}`) +
        cidrRow("Addresses", (r.end - r.start + 1).toLocaleString()) +
        `<div class="cidr-row" style="grid-column:1/-1;"><span>${cidrs.length} CIDR block(s)</span><b>${cidrs.map(escapeHtml).join("<br>")}</b></div>`;
    } catch (err) {
      out.dataset.copy = "";
      out.innerHTML = `<div class="txt-crit" style="grid-column:1/-1;">${escapeHtml(err.message)}</div>`;
    }
  }

  // ---- Subnet splitter / VLSM ----
  function populateVlsmPrefixes() {
    const base = RM.parseCidr(el("vlsmBase").value);
    const sel = el("vlsmNewPrefix");
    const basePrefix = base ? base.prefix : 24;
    const current = sel.value;
    let html = "";
    for (let p = basePrefix + 1; p <= 32; p++) {
      const subnets = Math.pow(2, p - basePrefix);
      html += `<option value="${p}">/${p} · ${Math.pow(2, 32 - p).toLocaleString()} addresses · ${subnets.toLocaleString()} subnets</option>`;
    }
    sel.innerHTML = html;
    if (current && Number(current) > basePrefix) sel.value = current;
    else sel.value = String(Math.min(32, basePrefix + 2));
  }

  function parseRequirements(text) {
    return text.split("\n").map(l => l.trim()).filter(Boolean).map((line, i) => {
      const m = line.match(/^(.*?)[\s,;:]+(\d+)$/);
      if (!m) throw new Error(`Line ${i + 1} must look like "Sales 50"`);
      return { name: m[1].trim() || `Subnet ${i + 1}`, hosts: Number(m[2]) };
    });
  }

  function runVlsm() {
    const out = el("vlsmResults");
    const base = el("vlsmBase").value;
    try {
      if (el("vlsmMode").value === "split") {
        const newPrefix = Number(el("vlsmNewPrefix").value);
        const r = RM.splitCidr(base, newPrefix, 256);
        const shown = r.subnets.length;
        out.innerHTML =
          `<div class="tool-summary">${r.count.toLocaleString()} subnet(s) of /${newPrefix}${r.count > shown ? ` · showing first ${shown}` : ""}</div>` +
          tableHtml(["Subnet", "First host", "Last host", "Broadcast"],
            r.subnets.map(s => [s.cidr, s.first, s.last, s.broadcast]));
      } else {
        const v = RM.vlsmAllocate(base, parseRequirements(el("vlsmReqs").value));
        out.innerHTML =
          tableHtml(["Name", "Subnet", "Mask", "Needed", "Available", "Usable range"],
            v.rows.map(r => [r.name, r.cidr, r.mask, r.hostsNeeded, r.hostsAvailable, `${r.first} – ${r.last}`])) +
          `<div class="tool-summary">Free after allocation: ${v.freeAddresses.toLocaleString()} of ${v.totalAddresses.toLocaleString()} addresses</div>`;
      }
    } catch (err) {
      out.innerHTML = `<div class="txt-crit">${escapeHtml(err.message)}</div>`;
    }
  }

  // ---- IP format converter ----
  function runIpFormat() {
    const out = el("ipfResults");
    try {
      const f = RM.ipFormats(el("ipfInput").value);
      out.innerHTML =
        cidrRow("Dotted decimal", f.dotted) +
        cidrRow("Decimal", f.decimal) +
        cidrRow("Hexadecimal", f.hex) +
        cidrRow("Binary (octets)", f.binary) +
        cidrRow("Class", f.classful) +
        cidrRow("Type", f.type) +
        cidrRow("Reverse DNS (PTR)", f.ptr);
    } catch (err) {
      out.innerHTML = `<div class="txt-crit" style="grid-column:1/-1;">${escapeHtml(err.message)}</div>`;
    }
  }

  // ---- IPv6 ----
  function runV6() {
    const out = el("v6Results");
    const subs = el("v6Subnets");
    const sel = el("v6NewPrefix");
    try {
      const i = RM.v6Info(el("v6Input").value);
      out.innerHTML =
        cidrRow("Expanded", i.full) +
        cidrRow("Compressed", i.compressed) +
        cidrRow("Network", `${i.networkText}/${i.prefix}`) +
        cidrRow("Range first", i.first) +
        cidrRow("Range last", i.last) +
        cidrRow("Addresses", i.total.toLocaleString("en-US"));

      const from = i.prefix + 1;
      const to = Math.min(128, i.prefix + 16);
      if (from > to) {
        sel.innerHTML = "";
        subs.innerHTML = `<span class="txt-off">A /128 cannot be split.</span>`;
        return;
      }
      const keep = Number(sel.value);
      let html = "";
      for (let p = from; p <= to; p++) html += `<option value="${p}">/${p}</option>`;
      sel.innerHTML = html;
      sel.value = keep >= from && keep <= to ? String(keep) : String(Math.min(to, i.prefix + 8));
      const split = RM.v6Split(i, Number(sel.value), 64);
      subs.innerHTML =
        `<div class="tool-summary">${split.count.toString()} subnet(s)${split.count > BigInt(split.subnets.length) ? ` · showing first ${split.subnets.length}` : ""}</div>` +
        split.subnets.map(s => `<div>${escapeHtml(s)}</div>`).join("");
    } catch (err) {
      out.innerHTML = `<div class="txt-crit" style="grid-column:1/-1;">${escapeHtml(err.message)}</div>`;
      subs.innerHTML = "";
    }
  }

  // ---- Local network: adapter details ----
  async function runNetInfo() {
    const out = el("netInfoResults");
    await liveCall(out, "list_adapter_details", {}, list => {
      if (!list.length) return notice(out, "No active IPv4 adapters found.");
      out.innerHTML = list.map(a => `
        <div class="net-adapter">
          <div class="net-adapter-head"><b>${escapeHtml(a.name)}</b> <span class="txt-off">${escapeHtml(a.description)}</span></div>
          <div class="cidr-results one-col mono">
            ${cidrRow("IPv4", a.ipv4.join(", "))}
            ${cidrRow("MAC", a.mac)}
            ${cidrRow("Gateway", a.gateways.join(", ") || "none")}
            ${cidrRow("DNS servers", a.dnsServers.join(", ") || "none")}
            ${cidrRow("DHCP", a.dhcpEnabled ? `on · server ${a.dhcpServer || "unknown"}` : "off (static)")}
            ${cidrRow("Lease", a.dhcpEnabled && a.leaseObtained ? `${a.leaseObtained} → ${a.leaseExpires || "?"}` : "—")}
          </div>
        </div>`).join("");
    });
  }

  // ---- Local network: ARP / routes / Wi-Fi / connections ----
  let arpCache = [];
  function renderArp() {
    const out = el("arpResults");
    const q = el("arpFilter").value.trim().toLowerCase();
    const rows = arpCache.filter(e => !q || `${e.ip} ${e.mac} ${e.interface}`.toLowerCase().includes(q));
    if (!arpCache.length) return notice(out, "No neighbours in the ARP cache.");
    out.innerHTML = tableHtml(["IP", "MAC", "Interface", "State"], rows.map(e => [e.ip, e.mac, e.interface, e.state]));
  }
  async function runArp() {
    const out = el("arpResults");
    await liveCall(out, "list_arp_table", {}, list => {
      arpCache = list;
      renderArp();
    });
  }

  async function runRoutes() {
    const out = el("routeResults");
    await liveCall(out, "list_route_table", {}, list => {
      if (!list.length) return notice(out, "No IPv4 routes found.");
      out.innerHTML = tableHtml(["Destination", "Next hop", "Interface", "Metric"],
        list.map(r => [`${r.destination}/${r.prefixLen}`, r.nextHop, r.interface, r.metric]));
    });
  }

  async function runWifi() {
    const out = el("wifiResults");
    await liveCall(out, "list_wifi_networks", {}, list => {
      if (!list.length) return notice(out, "No Wi-Fi networks visible (or no wireless adapter).");
      const rowStyle = "display:flex;justify-content:space-between;align-items:center;gap:8px;padding:5px 2px;border-bottom:1px solid var(--border-soft);";
      const headStyle = "display:flex;justify-content:space-between;gap:8px;padding:4px 2px;color:var(--muted);font-size:11px;font-weight:600;";
      out.innerHTML = `<div style="${headStyle}"><span style="flex:2;">SSID</span><span style="flex:2;">Signal</span><span style="flex:1;">Security</span><span style="width:24px;">On</span></div>` +
        list.map(n => `<div style="${rowStyle}">
          <b style="flex:2;overflow:hidden;text-overflow:ellipsis;">${escapeHtml(n.ssid)}</b>
          <span class="mono" style="flex:2;"><span class="meter"><i style="width:${n.signalPercent}%"></i></span>${n.signalPercent}%</span>
          <span style="flex:1;">${n.secured ? "secured" : "open"}</span>
          <span class="${n.connected ? "txt-ok" : "txt-off"}" style="width:24px;">${n.connected ? "✓" : ""}</span>
        </div>`).join("");
    });
  }

  let connCache = [];
  function renderConns() {
    const out = el("connResults");
    const q = el("connFilter").value.trim().toLowerCase();
    const state = el("connState").value;
    const rows = connCache.filter(c =>
      (!state || c.state === state) &&
      (!q || `${c.local} ${c.remote} ${c.process} ${c.pid}`.toLowerCase().includes(q)));
    if (!connCache.length) return notice(out, "No TCP connections found.");
    out.innerHTML = `<div class="tool-summary">${rows.length.toLocaleString()} of ${connCache.length.toLocaleString()} connections</div>` +
      tableHtml(["Local", "Remote", "State", "Process", "PID"], rows.slice(0, 500).map(c => [c.local, c.remote, c.state, c.process, c.pid]));
  }
  async function runConns() {
    const out = el("connResults");
    await liveCall(out, "list_tcp_connections", {}, list => {
      connCache = list;
      renderConns();
    });
  }

  // ---- Diagnostics ----
  async function runDns() {
    const out = el("dnsResults");
    const name = el("dnsName").value.trim();
    const rtype = el("dnsType").value;
    await liveCall(out, "dns_lookup", { name, rtype }, recs => {
      if (!recs.length) return notice(out, `No ${rtype} records for ${name}.`);
      out.innerHTML = tableHtml(["Name", "Type", "TTL", "Value"], recs.map(r => [r.name, r.rtype, r.ttl, r.value]));
    });
  }

  async function runTrace() {
    const out = el("trResults");
    const target = el("trTarget").value.trim();
    const maxHops = Number(el("trHops").value) || 30;
    await liveCall(out, "traceroute", { target, maxHops }, hops => {
      if (!hops.length) return notice(out, "No hops returned.");
      const reached = hops.some(h => h.reached);
      out.innerHTML = `<div class="tool-summary">${reached ? "Destination reached" : "Destination not reached within " + maxHops + " hops"}</div>` +
        tableHtml(["Hop", "Address", "RTT (ms)", "Status"],
          hops.map(h => [h.hop, h.ip || "*", h.rttMs != null ? h.rttMs.toFixed(0) : "—", h.status]),
          i => hops[i].reached ? "reached" : "");
    });
  }

  async function runWhois() {
    const out = el("whoisResults");
    const query = el("whoisQuery").value.trim();
    await liveCall(out, "whois_lookup", { query }, w => {
      out.innerHTML = `<div class="tool-summary">Server: ${escapeHtml(w.server)}</div><pre class="tool-pre">${escapeHtml(w.text || "(empty response)")}</pre>`;
    });
  }

  // ---- Web & TLS ----
  async function runTls() {
    const out = el("tlsResults");
    const target = el("tlsTarget").value.trim();
    await liveCall(out, "tls_check", { target }, c => {
      const daysClass = c.daysLeft < 0 ? "txt-crit" : c.daysLeft < 30 ? "txt-warn" : "txt-ok";
      const trust = c.trusted
        ? `<span class="txt-ok">trusted (validated chain)</span>`
        : `<span class="txt-crit">not trusted: ${escapeHtml(c.trustError || "unknown error")}</span>`;
      out.innerHTML = `
        <div class="cidr-results one-col mono">
          ${cidrRow("Host", `${c.host}:${c.port}`)}
          ${cidrRow("Subject", c.subject)}
          ${cidrRow("Issuer", c.issuer)}
          ${cidrRow("Valid from", c.notBefore)}
          ${cidrRow("Valid until", c.notAfter)}
          <div class="cidr-row"><span>Days left</span><b class="${daysClass}">${c.daysLeft < 0 ? "expired" : c.daysLeft}</b></div>
          ${cidrRow("Self-signed", c.selfSigned ? "yes" : "no")}
          ${cidrRow("Serial", c.serial)}
          <div class="cidr-row" style="grid-column:1/-1;"><span>Trust</span><b>${trust}</b></div>
          <div class="cidr-row" style="grid-column:1/-1;"><span>Names (SAN)</span><b>${escapeHtml(c.sans.slice(0, 20).join(", ") || "none")}</b></div>
        </div>`;
    });
  }

  async function runHttp() {
    const out = el("httpResults");
    const url = el("httpUrl").value.trim();
    await liveCall(out, "http_check", { url }, hops => {
      out.innerHTML = hops.map((h, i) => `
        <div class="net-adapter">
          <div class="net-adapter-head"><span class="${h.status >= 400 ? "txt-crit" : h.status >= 300 ? "txt-warn" : "txt-ok"}">${h.status || "?"}</span>
            <span class="mono">${escapeHtml(h.url)}</span>${i < hops.length - 1 ? ' <span class="txt-off">→ redirect</span>' : ""}</div>
          ${tableHtml(["Header", "Value"], h.headers.map(x => [x.name, x.value]))}
        </div>`).join("");
    });
  }

  // Wire buttons
  el("btnRcConvert").addEventListener("click", runRangeConvert);
  el("rcInput").addEventListener("input", runRangeConvert);
  el("btnRcCopy").addEventListener("click", () => {
    const text = el("rcResults").dataset.copy;
    if (text) copyText(text, "CIDR list");
  });
  el("vlsmBase").addEventListener("input", populateVlsmPrefixes);
  el("vlsmMode").addEventListener("change", e => {
    const split = e.target.value === "split";
    el("vlsmSplitPane").classList.toggle("hidden", !split);
    el("vlsmReqPane").classList.toggle("hidden", split);
  });
  el("btnVlsm").addEventListener("click", runVlsm);
  el("ipfInput").addEventListener("input", runIpFormat);
  el("v6Input").addEventListener("input", runV6);
  el("v6NewPrefix").addEventListener("change", runV6);

  el("btnNetInfo").addEventListener("click", runNetInfo);
  el("btnArp").addEventListener("click", runArp);
  el("arpFilter").addEventListener("input", renderArp);
  el("btnRoutes").addEventListener("click", runRoutes);
  el("btnWifi").addEventListener("click", runWifi);
  el("btnConns").addEventListener("click", runConns);
  el("connFilter").addEventListener("input", renderConns);
  el("connState").addEventListener("change", renderConns);

  el("btnDns").addEventListener("click", runDns);
  el("btnTrace").addEventListener("click", runTrace);
  el("btnWhois").addEventListener("click", runWhois);
  el("btnTls").addEventListener("click", runTls);
  el("btnHttp").addEventListener("click", runHttp);
  [["dnsName", runDns], ["trTarget", runTrace], ["whoisQuery", runWhois], ["tlsTarget", runTls], ["httpUrl", runHttp]]
    .forEach(([id, fn]) => el(id).addEventListener("keydown", e => { if (e.key === "Enter") fn(); }));

  // Initial state: offline tools render now; live tools show a hint or wait for Refresh.
  populateVlsmPrefixes();
  runRangeConvert();
  runVlsm();
  runIpFormat();
  runV6();
  ["netInfoResults", "arpResults", "routeResults", "wifiResults", "connResults", "dnsResults", "trResults", "whoisResults", "tlsResults", "httpResults"]
    .forEach(id => {
      const target = el(id);
      notice(target, IS_TAURI ? "Click Refresh / Run to load." : LIVE_HINT, IS_TAURI ? "off" : "warn");
    });

  // ==================== MTR (LIVE ROUTE MONITOR) ====================
  // Repeats the traceroute probe every interval and keeps running per-hop stats (loss, last, avg, best, worst, stdev).
  // Rounds are chained with setTimeout so a slow round (silent hops time out) never overlaps the next one.
  const mtr = { running: false, timer: null, target: "", maxHops: 30, intervalMs: 1000, rounds: 0, stats: new Map(), ptrCache: new Map(), error: null, updated: null };

  function mtrLookupPtr(ip) {
    if (!ip || !IS_TAURI || !el("mtrResolve").checked || mtr.ptrCache.has(ip)) return;
    mtr.ptrCache.set(ip, null); // in flight
    invoke("dns_lookup", { name: ip, rtype: "PTR" })
      .then(recs => {
        const host = recs && recs.length && recs[0].value ? recs[0].value.replace(/\.$/, "") : "";
        mtr.ptrCache.set(ip, host);
        mtrRender();
      })
      .catch(() => { mtr.ptrCache.set(ip, ""); });
  }

  function mtrClear() {
    mtr.stats = new Map();
    mtr.rounds = 0;
    mtr.error = null;
    mtr.updated = null;
  }

  function mtrSetControls(running) {
    ["mtrTarget", "mtrHops", "mtrInterval"].forEach(id => { el(id).disabled = running; });
    const btn = el("btnMtrStart");
    btn.textContent = running ? "■ Stop" : "▶ Start";
    btn.classList.toggle("btn-primary", !running);
    btn.classList.toggle("btn-danger", running);
  }

  function mtrRecord(hops) {
    for (const h of hops) {
      const ip = h.ip || null;
      let s = mtr.stats.get(h.hop);
      // A different router answering this TTL means the path changed: restart this hop's stats.
      if (!s || (ip && s.ip && ip !== s.ip)) {
        s = { hop: h.hop, ip: null, sent: 0, recv: 0, last: null, best: null, worst: null, n: 0, mean: 0, m2: 0 };
        mtr.stats.set(h.hop, s);
      }
      if (ip) {
        s.ip = ip;
        s.country = h.country || "";
        s.scope = h.scope || "";
        mtrLookupPtr(ip);
      }
      s.sent++;
      if (h.rttMs != null) {
        const v = h.rttMs;
        s.recv++;
        s.last = v;
        s.best = s.best == null ? v : Math.min(s.best, v);
        s.worst = s.worst == null ? v : Math.max(s.worst, v);
        // Welford's online mean and variance
        s.n++;
        const d = v - s.mean;
        s.mean += d / s.n;
        s.m2 += d * (v - s.mean);
      }
    }
  }

  function mtrRender() {
    const out = el("mtrResults");
    const rounds = `${mtr.rounds} round${mtr.rounds === 1 ? "" : "s"}`;
    const when = mtr.updated ? ` · updated ${mtr.updated.toLocaleTimeString()}` : "";
    el("mtrStatus").textContent = mtr.running
      ? `Running · ${rounds} · every ${mtr.intervalMs / 1000}s${when}`
      : mtr.rounds ? `Stopped · ${rounds}${when}` : "Not running";

    const err = mtr.error ? `<div class="txt-crit">${escapeHtml(mtr.error)}</div>` : "";
    const hops = [...mtr.stats.values()].sort((a, b) => a.hop - b.hop);
    if (!hops.length) {
      out.innerHTML = err + `<div class="txt-off">${mtr.running ? "Waiting for the first round…" : "Enter a target and press Start."}</div>`;
      return;
    }

    const resolve = el("mtrResolve").checked;
    const fmt = v => (v == null ? "—" : v.toFixed(1));
    const rows = hops.map(s => {
      const loss = s.sent ? ((s.sent - s.recv) / s.sent) * 100 : 0;
      const lossCls = loss >= 50 ? "txt-crit" : loss >= 10 ? "txt-warn" : "";
      const stdev = s.n >= 2 ? Math.sqrt(s.m2 / (s.n - 1)) : null;
      const ptr = resolve && s.ip ? mtr.ptrCache.get(s.ip) : "";
      const geo = s.ip ? tvFlagHtml(s.country) + tvScopeTagHtml(s.scope) : "";
      const hostCell = !s.ip ? "???" : geo + (ptr ? `${escapeHtml(ptr)} <span class="muted-sm">(${escapeHtml(s.ip)})</span>` : escapeHtml(s.ip));
      return `<tr>
        <td>${s.hop}</td>
        <td>${hostCell}</td>
        <td class="${lossCls}">${loss.toFixed(1)}%</td>
        <td>${s.sent}</td>
        <td>${fmt(s.last)}</td>
        <td>${s.n ? fmt(s.mean) : "—"}</td>
        <td>${fmt(s.best)}</td>
        <td>${fmt(s.worst)}</td>
        <td>${fmt(stdev)}</td>
      </tr>`;
    }).join("");
    out.innerHTML = err + `<table class="tool-table">
      <thead><tr><th>Hop</th><th>Host</th><th>Loss</th><th>Sent</th><th>Last (ms)</th><th>Avg (ms)</th><th>Best (ms)</th><th>Worst (ms)</th><th>StDev</th></tr></thead>
      <tbody>${rows}</tbody></table>`;
  }

  // `gen` identifies one Start..Stop run; a round left in flight by an earlier run must not continue the loop.
  async function mtrTick(gen) {
    if (!mtr.running || gen !== mtr.gen) return;
    const began = Date.now();
    try {
      const hops = await invoke("traceroute", { target: mtr.target, maxHops: mtr.maxHops });
      if (!mtr.running || gen !== mtr.gen) return;
      mtrRecord(hops);
      mtr.error = null;
    } catch (err) {
      if (!mtr.running || gen !== mtr.gen) return;
      mtr.error = String(err && err.message ? err.message : err);
    }
    mtr.rounds++;
    mtr.updated = new Date();
    mtrRender();
    mtr.timer = setTimeout(() => mtrTick(gen), Math.max(0, mtr.intervalMs - (Date.now() - began)));
  }

  function mtrStart() {
    const out = el("mtrResults");
    if (!IS_TAURI) return notice(out, LIVE_HINT, "warn");
    if (mtr.running) return;
    const target = el("mtrTarget").value.trim();
    if (!target) return notice(out, "Enter a hostname or IP address.", "crit");
    if (target !== mtr.target) mtrClear(); // new target: start fresh stats
    mtr.target = target;
    mtr.maxHops = Number(el("mtrHops").value) || 30;
    mtr.intervalMs = Number(el("mtrInterval").value) || 1000;
    mtr.running = true;
    mtr.gen = (mtr.gen || 0) + 1;
    mtrSetControls(true);
    mtrRender();
    mtrTick(mtr.gen);
  }

  function mtrStop() {
    mtr.running = false;
    clearTimeout(mtr.timer);
    mtr.timer = null;
    mtrSetControls(false);
    mtrRender();
  }

  function mtrReset() {
    if (mtr.running) mtrStop();
    mtrClear();
    mtrRender();
  }

  el("btnMtrStart").addEventListener("click", () => (mtr.running ? mtrStop() : mtrStart()));
  el("btnMtrReset").addEventListener("click", mtrReset);
  el("mtrResolve").addEventListener("change", () => {
    if (el("mtrResolve").checked) {
      for (const s of mtr.stats.values()) if (s.ip) mtrLookupPtr(s.ip);
    }
    mtrRender();
  });
  el("mtrTarget").addEventListener("keydown", e => { if (e.key === "Enter") mtrStart(); });
  mtrSetControls(false);
  mtrRender();

  // ==================== TCPVIEW (ACTIVE PORTS & CONNECTIONS) ====================
  const TV_PORT_HINTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    80: "HTTP", 110: "POP3", 123: "NTP", 135: "RPC", 137: "NetBIOS", 138: "NetBIOS",
    139: "SMB", 143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 587: "SMTP", 636: "LDAPS", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1521: "Oracle", 1883: "MQTT", 2375: "Docker", 2376: "Docker",
    3000: "Dev", 3306: "MySQL", 3389: "RDP", 5000: "Dev", 5173: "Vite",
    5353: "mDNS", 5355: "LLMNR", 5432: "Postgres", 5672: "AMQP", 5900: "VNC",
    6379: "Redis", 8000: "HTTP-Alt", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    9000: "Dev", 9200: "Elastic", 27017: "MongoDB",
  };

  const tv = {
    active: false,
    timer: null,
    fetching: false,
    filters: { state: new Set(), proto: new Set(), ip: new Set() },
    elevated: null,   // null = unknown, fetched once
    sortCol: "localPort",
    sortDir: 1,
    rows: [],         // current snapshot + recently closed entries
    prevMap: new Map(), // key -> { state, entry }
    initialized: false,
  };

  function tvKey(c) {
    return `${c.protocol}|${c.local}|${c.remote}|${c.pid}`;
  }

  function tvIsExposed(c) {
    return c.state === "LISTEN" && (c.localAddr === "0.0.0.0" || c.localAddr === "::");
  }

  function tvIsLoopback(c) {
    return c.localAddr === "127.0.0.1" || c.localAddr === "::1";
  }

  function tvScheduleNext() {
    clearTimeout(tv.timer);
    tv.timer = null;
    if (!tv.active) return;
    const ms = Number(el("tvInterval").value) || 0;
    if (ms > 0) {
      tv.timer = setTimeout(tvPoll, ms);
    }
  }

  function tvOnViewChange(isActive) {
    tv.active = isActive;
    if (isActive) {
      tvPoll();
    } else {
      clearTimeout(tv.timer);
      tv.timer = null;
    }
  }

  async function checkElevation() {
    if (tv.elevated !== null) return tv.elevated;
    try {
      tv.elevated = IS_TAURI ? Boolean(await invoke("is_elevated", {})) : false;
    } catch {
      tv.elevated = false;
    }
    const chip = el("adminChip");
    if (chip) chip.classList.toggle("hidden", !tv.elevated);
    const hint = el("tvElevHint");
    if (hint) hint.classList.toggle("hidden", tv.elevated);
    return tv.elevated;
  }

  async function tvPoll() {
    if (tv.fetching) return;
    tv.fetching = true;
    try {
      if (tv.elevated === null) await checkElevation();
      let list = [];
      if (IS_TAURI) {
        list = await invoke("list_tcp_connections", {});
      } else {
        list = [
          { protocol: "TCP", localAddr: "0.0.0.0", localPort: 8080, remoteAddr: "0.0.0.0", remotePort: 0, local: "0.0.0.0:8080", remote: "0.0.0.0:0", state: "LISTEN", pid: 4120, process: "node.exe", processPath: "C:\\Program Files\\nodejs\\node.exe" },
          { protocol: "TCP", localAddr: "127.0.0.1", localPort: 5432, remoteAddr: "0.0.0.0", remotePort: 0, local: "127.0.0.1:5432", remote: "0.0.0.0:0", state: "LISTEN", pid: 2216, process: "postgres.exe", processPath: "C:\\Program Files\\PostgreSQL\\bin\\postgres.exe" },
          { protocol: "TCP", localAddr: "192.168.1.42", localPort: 52314, remoteAddr: "1.1.1.1", remotePort: 443, local: "192.168.1.42:52314", remote: "1.1.1.1:443", remoteCountry: "US", state: "ESTABLISHED", pid: 8820, process: "chrome.exe", processPath: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" },
          { protocol: "UDP", localAddr: "0.0.0.0", localPort: 5353, remoteAddr: "*", remotePort: 0, local: "0.0.0.0:5353", remote: "*:*", state: "LISTEN", pid: 8820, process: "chrome.exe", processPath: "" },
        ];
      }

      const nextMap = new Map();
      const merged = [];

      for (const c of list) {
        const key = tvKey(c);
        const prev = tv.prevMap.get(key);
        let diff = "";
        if (tv.initialized) {
          if (!prev) diff = "new";
          else if (prev.state !== c.state) diff = "changed";
        }
        nextMap.set(key, { state: c.state, entry: c });
        merged.push({ ...c, _key: key, _diff: diff });
      }

      // Retain recently closed sockets for 1 cycle (red flash)
      if (tv.initialized) {
        for (const [key, prev] of tv.prevMap.entries()) {
          if (!nextMap.has(key)) {
            merged.push({ ...prev.entry, _key: key, _diff: "closed" });
          }
        }
      }

      tv.prevMap = nextMap;
      tv.rows = merged;
      tv.initialized = true;

      const now = new Date();
      el("tvLastUpdate").textContent = `Updated ${now.toLocaleTimeString()}`;
      tvRender();
    } catch (err) {
      el("tvLastUpdate").textContent = `Error: ${err}`;
    } finally {
      tv.fetching = false;
      tvScheduleNext();
    }
  }

  function tvFilteredRows() {
    const q = el("tvSearch").value.trim().toLowerCase();
    const exposedOnly = el("tvExposedOnly").checked;
    const { state: fState, proto: fProto, ip: fIp } = tv.filters;
    return tv.rows.filter(c => {
      // Within a group, selected pills are OR'd; across groups they are AND'd.
      if (fState.size) {
        const ok = (fState.has("listen") && c.state === "LISTEN") ||
                   (fState.has("established") && c.state === "ESTABLISHED");
        if (!ok) return false;
      }
      if (fProto.size) {
        const ok = (fProto.has("tcp") && c.protocol.startsWith("TCP")) ||
                   (fProto.has("udp") && c.protocol.startsWith("UDP"));
        if (!ok) return false;
      }
      if (fIp.size) {
        const ok = (fIp.has("v4") && !c.protocol.endsWith("6")) ||
                   (fIp.has("v6") && c.protocol.endsWith("6"));
        if (!ok) return false;
      }
      if (exposedOnly && !tvIsExposed(c)) return false;
      if (q) {
        const hay = `${c.process} ${c.pid} ${c.protocol} ${c.local} ${c.remote} ${c.remoteCountry || ""} ${c.state} ${c.processPath} :${c.localPort}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function tvSortRows(rows) {
    const col = tv.sortCol;
    const dir = tv.sortDir;
    return rows.slice().sort((a, b) => {
      let va = a[col], vb = b[col];
      if (typeof va === "number" && typeof vb === "number") return (va - vb) * dir;
      va = String(va ?? "").toLowerCase();
      vb = String(vb ?? "").toLowerCase();
      if (va < vb) return -1 * dir;
      if (va > vb) return 1 * dir;
      return (a.localPort - b.localPort) * dir;
    });
  }

  function tvFlagHtml(cc) {
    if (!cc) return "";
    const code = String(cc).toLowerCase();
    return `<img class="tv-flag" src="flags/${escapeHtml(code)}.svg" alt="${escapeHtml(cc)}" title="${escapeHtml(cc)}" />`;
  }

  // Hide a flag if its SVG is missing (error events don't bubble, so listen in the capture phase).
  document.addEventListener("error", e => {
    if (e.target instanceof HTMLImageElement && e.target.classList.contains("tv-flag")) e.target.style.display = "none";
  }, true);

  function tvScopeTagHtml(scope) {
    if (scope === "lan") return `<span class="tv-badge tv-badge-lan" title="Private LAN address">LAN</span>`;
    if (scope === "local") return `<span class="tv-badge tv-badge-local" title="This computer">Local</span>`;
    return "";
  }

  function tvRowHtml(c) {
    const diffClass = c._diff === "new" ? "tv-row-new"
      : c._diff === "changed" ? "tv-row-changed"
      : c._diff === "closed" ? "tv-row-closed" : "";
    const protoCls = c.protocol.startsWith("UDP") ? "tv-proto-udp" : "tv-proto-tcp";
    const stateCls = c.state === "LISTEN" ? "tv-state-listen"
      : c.state === "ESTABLISHED" ? "tv-state-estab"
      : (c.state.includes("WAIT") ? "tv-state-wait" : "tv-state-other");

    let expBadge = "";
    if (c.state === "LISTEN") {
      if (tvIsExposed(c)) expBadge = `<span class="tv-badge tv-badge-lan" title="Bound to all interfaces (reachable on LAN)">LAN</span>`;
      else if (tvIsLoopback(c)) expBadge = `<span class="tv-badge tv-badge-local" title="Loopback only (localhost)">Local</span>`;
    }

    const hint = TV_PORT_HINTS[c.localPort];
    const portHtml = `<span class="mono">${c.localPort}</span>${hint ? `<span class="tv-port-hint">${hint}</span>` : ""}`;
    const canKill = c._diff !== "closed" && c.pid > 4;
    const canClose = c._diff !== "closed" && c.protocol === "TCP" && c.state === "ESTABLISHED" && tv.elevated === true;
    const hasPath = Boolean(c.processPath);

    return `<tr class="${diffClass}" data-pid="${c.pid}" data-proc="${escapeHtml(c.process)}" data-path="${escapeHtml(c.processPath)}" data-laddr="${escapeHtml(c.localAddr)}" data-lport="${c.localPort}" data-raddr="${escapeHtml(c.remoteAddr)}" data-rport="${c.remotePort}" data-local="${escapeHtml(c.local)}" data-remote="${escapeHtml(c.remote)}">
      <td title="${escapeHtml(c.processPath || c.process)}">${escapeHtml(c.process)}</td>
      <td class="mono num">${c.pid}</td>
      <td><span class="tv-proto ${protoCls}">${escapeHtml(c.protocol)}</span></td>
      <td class="mono">${escapeHtml(c.localAddr)}${expBadge}</td>
      <td class="num">${portHtml}</td>
      <td class="mono">${tvFlagHtml(c.remoteCountry)}${tvScopeTagHtml(c.remoteScope)}${escapeHtml(c.remote)}</td>
      <td><span class="tv-state ${stateCls}">${escapeHtml(c.state)}</span></td>
      <td>
        <div class="tv-actions">
          ${canClose ? `<button type="button" class="tv-act-btn tv-act-close" data-tvact="close" title="Close this TCP connection (requires Admin)">Close</button>` : ""}
          ${canKill ? `<button type="button" class="tv-act-btn tv-act-kill" data-tvact="kill" title="Terminate process PID ${c.pid}">Kill</button>` : ""}
          ${hasPath ? `<button type="button" class="tv-act-btn" data-tvact="reveal" title="Show executable in Explorer">📂</button>` : ""}
          <button type="button" class="tv-act-btn" data-tvact="copy" title="Copy endpoint details">📋</button>
        </div>
      </td>
    </tr>`;
  }

  function tvRender() {
    const activeRows = tv.rows.filter(r => r._diff !== "closed");
    const listenCount = activeRows.filter(r => r.state === "LISTEN").length;
    const estabCount = activeRows.filter(r => r.state === "ESTABLISHED").length;
    el("tvStatListen").textContent = `${listenCount} listening`;
    el("tvStatEstab").textContent = `${estabCount} established`;
    el("tvStatTotal").textContent = `${activeRows.length} total`;

    const badge = el("navTcpViewBadge");
    if (badge) {
      badge.textContent = String(listenCount);
      badge.style.display = listenCount > 0 ? "" : "none";
    }

    // Update sort indicators
    document.querySelectorAll("#tvTable th.tv-sort").forEach(th => {
      th.classList.remove("sorted-asc", "sorted-desc");
      if (th.dataset.tvsort === tv.sortCol) {
        th.classList.add(tv.sortDir === 1 ? "sorted-asc" : "sorted-desc");
      }
    });

    const filtered = tvSortRows(tvFilteredRows());
    const tbody = el("tvTbody");
    if (!filtered.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="muted-sm" style="text-align:center;padding:24px;">No matching sockets.</td></tr>`;
      return;
    }

    const groupByProc = el("tvGroupByProc").checked;
    if (!groupByProc) {
      tbody.innerHTML = filtered.slice(0, 800).map(tvRowHtml).join("");
      return;
    }

    const groups = new Map();
    for (const c of filtered) {
      const gkey = `${c.process} (${c.pid})`;
      if (!groups.has(gkey)) groups.set(gkey, { process: c.process, pid: c.pid, items: [] });
      groups.get(gkey).items.push(c);
    }
    const html = [];
    for (const g of groups.values()) {
      const lCnt = g.items.filter(x => x.state === "LISTEN").length;
      html.push(`<tr class="tv-group-row"><td colspan="8">${escapeHtml(g.process)} <span class="muted-sm mono">PID ${g.pid}</span> · <span class="muted-sm">${g.items.length} socket${g.items.length === 1 ? "" : "s"}${lCnt ? ` (${lCnt} listening)` : ""}</span></td></tr>`);
      for (const c of g.items) html.push(tvRowHtml(c));
    }
    tbody.innerHTML = html.join("");
  }

  // Filter pills (composable across state, protocol, and IP version)
  el("tvFilterPills").addEventListener("click", e => {
    const btn = e.target.closest(".tv-pill");
    if (!btn) return;
    const grp = btn.dataset.tvgroup;
    const val = btn.dataset.tvfilter;
    if (grp === "reset") {
      Object.values(tv.filters).forEach(set => set.clear());
    } else {
      const set = tv.filters[grp];
      if (set.has(val)) set.delete(val);
      else set.add(val);
    }
    const anyActive = Object.values(tv.filters).some(set => set.size > 0);
    document.querySelectorAll("#tvFilterPills .tv-pill").forEach(b => {
      const g = b.dataset.tvgroup;
      if (g === "reset") b.classList.toggle("active", !anyActive);
      else b.classList.toggle("active", tv.filters[g].has(b.dataset.tvfilter));
    });
    tvRender();
  });

  el("tvSearch").addEventListener("input", tvRender);
  el("tvExposedOnly").addEventListener("change", tvRender);
  el("tvGroupByProc").addEventListener("change", tvRender);
  el("tvInterval").addEventListener("change", () => tvScheduleNext());
  el("btnTvRefresh").addEventListener("click", () => tvPoll());

  // Column sorting
  document.querySelectorAll("#tvTable th.tv-sort").forEach(th => {
    th.addEventListener("click", () => {
      const col = th.dataset.tvsort;
      if (tv.sortCol === col) tv.sortDir *= -1;
      else { tv.sortCol = col; tv.sortDir = 1; }
      tvRender();
    });
  });

  // Row actions (Kill, Close, Reveal, Copy)
  el("tvTbody").addEventListener("click", async e => {
    const btn = e.target.closest("[data-tvact]");
    if (!btn) return;
    const tr = btn.closest("tr");
    if (!tr) return;
    const act = btn.dataset.tvact;
    const pid = Number(tr.dataset.pid);
    const proc = tr.dataset.proc;

    if (act === "copy") {
      const text = `${proc} (PID ${pid}) ${tr.dataset.local} -> ${tr.dataset.remote}`;
      copyText(text, "connection");
      return;
    }

    if (act === "reveal") {
      if (!IS_TAURI) return toast("Reveal in Explorer requires desktop app", "warn");
      try {
        await invoke("reveal_process_path", { path: tr.dataset.path });
      } catch (err) {
        toast(String(err), "err");
      }
      return;
    }

    if (act === "close") {
      if (!IS_TAURI) return toast("Close Connection requires desktop app", "warn");
      try {
        await invoke("close_tcp_connection", {
          localAddr: tr.dataset.laddr,
          localPort: Number(tr.dataset.lport),
          remoteAddr: tr.dataset.raddr,
          remotePort: Number(tr.dataset.rport),
        });
        toast(`Closed TCP connection ${tr.dataset.local} → ${tr.dataset.remote}`, "ok");
        tvPoll();
      } catch (err) {
        toast(String(err), "err");
      }
      return;
    }

    if (act === "kill") {
      tv.pendingKill = { pid, proc, local: tr.dataset.local };
      el("killProcSummary").innerHTML = `Terminate <strong>${escapeHtml(proc)}</strong> <span class="mono">(PID ${pid})</span> on <span class="mono">${escapeHtml(tr.dataset.local)}</span>?`;
      openModal("killProcModal");
    }
  });

  el("btnConfirmKillProc").addEventListener("click", async () => {
    const target = tv.pendingKill;
    tv.pendingKill = null;
    closeModal("killProcModal");
    if (!target) return;
    if (!IS_TAURI) return toast(`Mock killed ${target.proc} (PID ${target.pid})`, "ok");
    try {
      await invoke("kill_process", { pid: target.pid });
      toast(`Terminated ${target.proc} (PID ${target.pid})`, "ok");
      setTimeout(tvPoll, 250);
    } catch (err) {
      toast(String(err), "err");
    }
  });

  // Export CSV
  el("btnTvExport").addEventListener("click", () => {
    const rows = tvSortRows(tvFilteredRows()).filter(r => r._diff !== "closed");
    if (!rows.length) return toast("Nothing to export", "warn");
    const escCsv = csvCell;
    const header = ["Process", "PID", "Protocol", "LocalAddr", "LocalPort", "RemoteAddr", "RemotePort", "RemoteCountry", "State", "Path"];
    const lines = [header.join(",")].concat(
      rows.map(r => [r.process, r.pid, r.protocol, r.localAddr, r.localPort, r.remoteAddr, r.remotePort, r.remoteCountry, r.state, r.processPath].map(escCsv).join(","))
    );
    const blob = new Blob([lines.join("\r\n")], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `netbat-sockets-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    toast(`Exported ${rows.length} rows to CSV`, "ok");
  });

  // ==================== PING (LIVE ICMP LATENCY GRAPH) ====================
  // One independent poll loop per host (chained with setTimeout, generation-guarded like MTR),
  // so a slow or dead host never delays the others. Samples are aligned on the right edge of the graph.
  const PING_COLORS = ["#60a5fa", "#34d399", "#f59e0b", "#c084fc", "#f472b6", "#22d3ee", "#fb7185", "#a3e635"];
  const PING = { hosts: [], nextId: 1, running: false, intervalMs: 1000, timeoutMs: 1000, maxHistory: 7200, windowSize: 300, hover: null };

  function pingAddHost(raw) {
    const target = (raw || "").trim();
    if (!target) return null;
    if (PING.hosts.some(h => h.target.toLowerCase() === target.toLowerCase())) {
      toast(`${target} is already on the graph`, "warn");
      return null;
    }
    const h = {
      id: PING.nextId++, target, ip: null, ttl: null, error: null,
      color: PING_COLORS[PING.hosts.length % PING_COLORS.length],
      samples: [], gen: 0, running: false, timer: null,
    };
    PING.hosts.push(h);
    if (PING.running) pingStartHost(h);
    pingRenderChips();
    pingRender();
    return h;
  }

  function pingRemoveHost(id) {
    const h = PING.hosts.find(x => x.id === id);
    if (!h) return;
    pingStopHost(h);
    PING.hosts = PING.hosts.filter(x => x !== h);
    pingRenderChips();
    pingRender();
  }

  function pingStartHost(h) {
    h.running = true;
    h.gen = (h.gen || 0) + 1;
    pingTick(h, h.gen);
  }

  function pingStopHost(h) {
    h.running = false;
    clearTimeout(h.timer);
    h.timer = null;
  }

  async function pingTick(h, gen) {
    if (!h.running || gen !== h.gen) return;
    const began = Date.now();
    const sample = { t: began, rtt: null, ttl: null };
    try {
      const r = await invoke("ping_host", { target: h.target, timeoutMs: PING.timeoutMs });
      if (!h.running || gen !== h.gen) return;
      h.ip = r.ip;
      h.country = r.country || "";
      h.scope = r.scope || "";
      h.error = null;
      if (r.alive && r.rttMs != null) {
        sample.rtt = r.rttMs;
        sample.ttl = r.ttl;
        h.ttl = r.ttl;
      }
    } catch (err) {
      if (!h.running || gen !== h.gen) return;
      h.error = String(err && err.message ? err.message : err);
    }
    h.samples.push(sample);
    if (h.samples.length > PING.maxHistory) h.samples.splice(0, h.samples.length - PING.maxHistory);
    pingRender();
    h.timer = setTimeout(() => pingTick(h, gen), Math.max(0, PING.intervalMs - (Date.now() - began)));
  }

  function pingSetControls() {
    el("btnPingStart").textContent = PING.running ? "■ Stop" : "▶ Start";
    el("btnPingStart").classList.toggle("btn-primary", !PING.running);
    el("btnPingStart").classList.toggle("btn-danger", PING.running);
    el("pingInterval").disabled = PING.running;
    el("pingTimeout").disabled = PING.running;
  }

  function pingToggle() {
    if (!IS_TAURI) return notice(el("pingStats"), LIVE_HINT, "warn");
    if (!PING.running) {
      if (!PING.hosts.length) return toast("Add a host first", "warn");
      PING.intervalMs = Number(el("pingInterval").value) || 1000;
      PING.timeoutMs = Number(el("pingTimeout").value) || 1000;
      PING.running = true;
      PING.hosts.forEach(pingStartHost);
    } else {
      PING.running = false;
      PING.hosts.forEach(pingStopHost);
    }
    pingSetControls();
    pingRender();
  }

  function pingStats(h) {
    const all = h.samples;
    const sent = all.length;
    const ok = all.filter(s => s.rtt != null);
    const recv = ok.length;
    let min = null, max = null, sum = 0;
    for (const s of ok) {
      min = min == null ? s.rtt : Math.min(min, s.rtt);
      max = max == null ? s.rtt : Math.max(max, s.rtt);
      sum += s.rtt;
    }
    // Jitter: mean absolute difference between consecutive successful replies.
    let prev = null, jSum = 0, jN = 0;
    for (const s of all) {
      if (s.rtt == null) { prev = null; continue; }
      if (prev != null) { jSum += Math.abs(s.rtt - prev); jN++; }
      prev = s.rtt;
    }
    return {
      sent, recv,
      loss: sent ? ((sent - recv) / sent) * 100 : 0,
      last: sent ? all[sent - 1].rtt : null,
      min, max,
      avg: recv ? sum / recv : null,
      jitter: jN ? jSum / jN : null,
    };
  }

  function pingRenderChips() {
    const box = el("pingChips");
    if (!PING.hosts.length) {
      box.innerHTML = `<span class="muted-sm">No hosts yet</span>`;
      return;
    }
    box.innerHTML = PING.hosts.map(h =>
      `<span class="ping-chip" title="${escapeHtml(h.target)}">
        <span class="ping-chip-swatch" style="background:${h.color}"></span>${tvFlagHtml(h.country)}${tvScopeTagHtml(h.scope)}${escapeHtml(h.target)}
        <button type="button" class="ping-chip-remove" data-ping-remove="${h.id}" title="Remove">×</button>
      </span>`
    ).join("");
  }

  function pingNiceMax(v) {
    for (const s of [10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10000]) if (s >= v) return s;
    return Math.ceil(v / 1000) * 1000;
  }

  function pingDrawGraph() {
    const canvas = el("pingCanvas");
    const cssW = canvas.clientWidth;
    const cssH = canvas.clientHeight;
    if (!cssW || !cssH) return;
    const dpr = window.devicePixelRatio || 1;
    if (canvas.width !== Math.round(cssW * dpr) || canvas.height !== Math.round(cssH * dpr)) {
      canvas.width = Math.round(cssW * dpr);
      canvas.height = Math.round(cssH * dpr);
    }
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, cssW, cssH);

    const cs = getComputedStyle(document.documentElement);
    const muted = cs.getPropertyValue("--muted").trim() || "#8b93a7";
    const border = cs.getPropertyValue("--border").trim() || "#2a3140";
    const font = "11px Consolas, ui-monospace, monospace";
    const padL = 56, padR = 16, padT = 12, padB = 26;
    const plotW = cssW - padL - padR;
    const plotH = cssH - padT - padB;
    const N = PING.windowSize;

    if (!PING.hosts.length) {
      ctx.fillStyle = muted;
      ctx.font = font;
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText("Add a host and press Start to begin graphing latency.", cssW / 2, cssH / 2);
      return;
    }

    let maxRtt = 0;
    for (const h of PING.hosts) {
      for (const s of h.samples.slice(-N)) if (s.rtt != null) maxRtt = Math.max(maxRtt, s.rtt);
    }
    const yMax = pingNiceMax(Math.max(maxRtt * 1.15, 20));
    const yOf = v => padT + plotH - (v / yMax) * plotH;
    const xOf = idx => padL + (N <= 1 ? plotW : (idx / (N - 1)) * plotW);

    ctx.font = font;
    ctx.strokeStyle = border;
    ctx.fillStyle = muted;
    ctx.lineWidth = 1;
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    for (let i = 0; i <= 4; i++) {
      const v = (yMax * i) / 4;
      const y = yOf(v);
      ctx.beginPath();
      ctx.moveTo(padL, y);
      ctx.lineTo(padL + plotW, y);
      ctx.stroke();
      ctx.fillText(`${Math.round(v)} ms`, padL - 6, y);
    }

    const maxLen = Math.max(...PING.hosts.map(h => Math.min(h.samples.length, N)));
    ctx.textBaseline = "top";
    ctx.textAlign = "left";
    ctx.fillText(`${maxLen} / ${N} samples`, padL, cssH - padB + 8);
    ctx.textAlign = "right";
    ctx.fillText("now", padL + plotW, cssH - padB + 8);

    for (const h of PING.hosts) {
      const arr = h.samples.slice(-N);
      const offset = N - arr.length;
      ctx.strokeStyle = h.color;
      ctx.lineWidth = 1.8;
      ctx.beginPath();
      let pen = false;
      arr.forEach((s, j) => {
        if (s.rtt == null) { pen = false; return; }
        const x = xOf(offset + j);
        const y = yOf(Math.min(s.rtt, yMax));
        if (pen) ctx.lineTo(x, y); else { ctx.moveTo(x, y); pen = true; }
      });
      ctx.stroke();

      // Timeouts as red crosses along the baseline.
      ctx.strokeStyle = "#ef4444";
      ctx.lineWidth = 1.5;
      arr.forEach((s, j) => {
        if (s.rtt != null) return;
        const x = xOf(offset + j);
        const y = padT + plotH - 4;
        ctx.beginPath();
        ctx.moveTo(x - 3, y - 3); ctx.lineTo(x + 3, y + 3);
        ctx.moveTo(x + 3, y - 3); ctx.lineTo(x - 3, y + 3);
        ctx.stroke();
      });
    }

    // Crosshair: snaps to the nearest sample index and shows every host's value at that point.
    const hx = PING.hover;
    if (hx != null && hx >= padL && hx <= padL + plotW) {
      const p = Math.round(((hx - padL) / plotW) * (N - 1));
      const x = xOf(p);
      ctx.strokeStyle = muted;
      ctx.lineWidth = 1;
      ctx.setLineDash([4, 4]);
      ctx.beginPath();
      ctx.moveTo(x, padT);
      ctx.lineTo(x, padT + plotH);
      ctx.stroke();
      ctx.setLineDash([]);

      let stamp = null;
      const rows = PING.hosts.map(h => {
        const arr = h.samples.slice(-N);
        const k = p - (N - arr.length);
        if (k < 0 || k >= arr.length) return { h, s: null };
        const s = arr[k];
        if (stamp == null) stamp = s.t;
        if (s.rtt != null) {
          ctx.fillStyle = h.color;
          ctx.beginPath();
          ctx.arc(x, yOf(Math.min(s.rtt, yMax)), 3.5, 0, Math.PI * 2);
          ctx.fill();
        }
        return { h, s };
      });

      const header = stamp == null ? "no sample" : new Date(stamp).toLocaleTimeString();
      const valueText = ({ h, s }) =>
        !s ? `${h.target}: —` : s.rtt == null ? `${h.target}: timeout` : `${h.target}: ${s.rtt.toFixed(1)} ms`;
      const lineH = 16, pad = 8;
      ctx.font = font;
      const textW = Math.max(ctx.measureText(header).width, ...rows.map(r => ctx.measureText(valueText(r)).width));
      const boxW = textW + 30 + pad * 2;
      const boxH = pad * 2 + lineH * (rows.length + 1);
      let bx = x + 12;
      if (bx + boxW > padL + plotW) bx = x - 12 - boxW;
      const by = padT + 4;

      ctx.fillStyle = "rgba(15, 18, 28, 0.92)";
      ctx.fillRect(bx, by, boxW, boxH);
      ctx.strokeStyle = border;
      ctx.strokeRect(bx + 0.5, by + 0.5, boxW - 1, boxH - 1);

      ctx.textAlign = "left";
      ctx.textBaseline = "middle";
      ctx.fillStyle = "#e5e7eb";
      ctx.fillText(header, bx + pad, by + pad + lineH / 2);
      rows.forEach((r, i) => {
        const cy = by + pad + lineH * (i + 1.5);
        ctx.fillStyle = r.h.color;
        ctx.beginPath();
        ctx.arc(bx + pad + 4, cy, 3.5, 0, Math.PI * 2);
        ctx.fill();
        ctx.fillStyle = "#e5e7eb";
        ctx.fillText(valueText(r), bx + pad + 14, cy);
      });
    }
  }

  function pingRender() {
    pingRenderChips();
    const running = PING.hosts.filter(h => h.running).length;
    el("pingStatus").textContent = PING.running
      ? `Running · ${running} host${running === 1 ? "" : "s"} · every ${PING.intervalMs / 1000}s`
      : PING.hosts.some(h => h.samples.length) ? "Stopped" : "Not running";

    if (PING.hosts.length) {
      const rows = PING.hosts.map(h => {
        const st = pingStats(h);
        const fmt = v => (v == null ? "—" : v.toFixed(1));
        const lossCls = st.loss >= 50 ? "txt-crit" : st.loss >= 10 ? "txt-warn" : "";
        const hostCell = `<span class="ping-chip-swatch" style="display:inline-block;background:${h.color}"></span> ${tvFlagHtml(h.country)}${tvScopeTagHtml(h.scope)}${escapeHtml(h.target)}` +
          (h.ip && h.ip !== h.target ? ` <span class="muted-sm">(${escapeHtml(h.ip)})</span>` : "") +
          (h.error ? `<div class="txt-crit" style="font-size:11px;">${escapeHtml(h.error)}</div>` : "");
        return `<tr>
          <td>${hostCell}</td>
          <td>${st.sent}</td>
          <td class="${lossCls}">${st.loss.toFixed(1)}%</td>
          <td>${st.last == null ? (st.sent ? "timeout" : "—") : fmt(st.last)}</td>
          <td>${fmt(st.avg)}</td>
          <td>${fmt(st.min)}</td>
          <td>${fmt(st.max)}</td>
          <td>${fmt(st.jitter)}</td>
          <td>${h.ttl == null ? "—" : h.ttl}</td>
        </tr>`;
      }).join("");
      el("pingStats").innerHTML = `<table class="tool-table">
        <thead><tr><th>Host</th><th>Sent</th><th>Loss</th><th>Last (ms)</th><th>Avg (ms)</th><th>Min (ms)</th><th>Max (ms)</th><th>Jitter (ms)</th><th>TTL</th></tr></thead>
        <tbody>${rows}</tbody></table>`;
    } else {
      el("pingStats").innerHTML = `<div class="txt-off">Add a host to begin.</div>`;
    }
    pingDrawGraph();
  }

  el("btnPingAdd").addEventListener("click", () => {
    if (pingAddHost(el("pingTarget").value)) el("pingTarget").value = "";
  });
  el("pingTarget").addEventListener("keydown", e => {
    if (e.key === "Enter") el("btnPingAdd").click();
  });
  el("btnPingStart").addEventListener("click", pingToggle);
  el("btnPingClear").addEventListener("click", () => {
    PING.hosts.forEach(h => { h.samples = []; h.ttl = null; });
    pingRender();
  });
  el("pingChips").addEventListener("click", e => {
    const btn = e.target.closest("[data-ping-remove]");
    if (btn) pingRemoveHost(Number(btn.dataset.pingRemove));
  });
  el("btnPingExport").addEventListener("click", () => {
    const lines = ["host,ip,time,rtt_ms,ttl"];
    for (const h of PING.hosts) {
      for (const s of h.samples) {
        lines.push([h.target, h.ip || "", new Date(s.t).toISOString(), s.rtt == null ? "" : s.rtt, s.ttl ?? ""]
          .map(csvCell).join(","));
      }
    }
    if (lines.length === 1) return toast("No samples to export", "warn");
    const blob = new Blob([lines.join("\r\n")], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `netbat-ping-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  });
  window.addEventListener("resize", pingDrawGraph);
  const pingCanvas = el("pingCanvas");
  pingCanvas.addEventListener("mousemove", e => {
    const r = pingCanvas.getBoundingClientRect();
    PING.hover = e.clientX - r.left;
    pingDrawGraph();
  });
  pingCanvas.addEventListener("mouseleave", () => {
    PING.hover = null;
    pingDrawGraph();
  });
  if (typeof ResizeObserver !== "undefined") new ResizeObserver(pingDrawGraph).observe(el("pingCanvas"));

  pingAddHost("1.1.1.1");
  pingRenderChips();
  pingSetControls();
  pingRender();

  // ==================== INIT ====================
  updateKpis();
  renderHostsTable();
  initCidrDropdowns();
  // An update restarts NetBat: it must know what is only on screen.
  function tellUpdater() {
    const pinged = PING.hosts.some(h => h.samples.length > 0);
    const results = state.hosts.length > 0 || state.psResults.length > 0 || mtr.rounds > 0 || pinged;
    invoke("update_hold", { monitoring: mtr.running || PING.hosts.some(h => h.running), results }).catch(() => {});
  }

  if (IS_TAURI) {
    initTauriLive();
    checkElevation();
    tellUpdater();
    setInterval(tellUpdater, 1000);
  } else {
    setAdapters(MOCK_ADAPTERS);
    state.psResults = state.hosts[1]?.ports || [];
    renderPortScanner();
    renderFavorites();
    renderWolPicker();
    renderOuiLookup();
  }
})();
