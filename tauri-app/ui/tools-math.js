/* NetBat - offline IP math for the Calculators tab.
 * Pure functions only (no DOM, no Tauri), so they can be unit-tested in Node.
 * Exposed as window.NetBatMath in the browser and module.exports under Node. */
(function (root) {
  "use strict";

  const TWO32 = 4294967296;

  // ---------- IPv4 basics ----------
  function parseIpv4Strict(text) {
    const parts = String(text).trim().split(".");
    if (parts.length !== 4) return null;
    let n = 0;
    for (const p of parts) {
      if (!/^\d{1,3}$/.test(p)) return null;
      const v = Number(p);
      if (v > 255) return null;
      n = n * 256 + v;
    }
    return n;
  }

  function numToIpv4(n) {
    return [Math.floor(n / 16777216) % 256, Math.floor(n / 65536) % 256, Math.floor(n / 256) % 256, n % 256].join(".");
  }

  function prefixSize(prefix) {
    return Math.pow(2, 32 - prefix);
  }

  function maskNum(prefix) {
    return TWO32 - prefixSize(prefix);
  }

  function parseCidr(text) {
    const m = String(text).trim().match(/^(.+?)\/(\d{1,2})$/);
    if (!m) return null;
    const prefix = Number(m[2]);
    const ip = parseIpv4Strict(m[1]);
    if (ip === null || prefix < 0 || prefix > 32) return null;
    const network = ip - (ip % prefixSize(prefix));
    return { network, prefix, ip };
  }

  // ---------- IP range <-> CIDR ----------
  /** Minimal CIDR list covering start..end (inclusive), both as numbers. */
  function rangeToCidrs(start, end) {
    const out = [];
    let s = start;
    while (s <= end) {
      let size = 1;
      while (size * 2 <= TWO32 && s % (size * 2) === 0 && s + size * 2 - 1 <= end) {
        size *= 2;
      }
      out.push({ network: s, prefix: 32 - Math.log2(size) });
      s += size;
    }
    return out;
  }

  /** Accepts "a.b.c.d-e.f.g.h", "a.b.c.d-last-octet", or "a.b.c.d/nn". Returns CIDR list + range. */
  function convertRangeOrCidr(input) {
    const text = String(input).trim();
    if (text.includes("/")) {
      const c = parseCidr(text);
      if (!c) throw new Error("Invalid CIDR. Example: 10.0.0.0/24");
      const last = c.network + prefixSize(c.prefix) - 1;
      return {
        kind: "cidr",
        start: c.network,
        end: last,
        cidrs: [{ network: c.network, prefix: c.prefix }],
      };
    }
    const m = text.match(/^(\S+?)\s*-\s*(\S+)$/);
    if (!m) throw new Error("Enter a range like 10.0.0.5-10.0.0.200 or a CIDR like 10.0.0.0/24");
    const start = parseIpv4Strict(m[1]);
    let end = parseIpv4Strict(m[2]);
    if (end === null && /^\d{1,3}$/.test(m[2].trim())) {
      const last = Number(m[2].trim());
      if (last > 255) throw new Error("Last octet must be 0-255");
      end = start - (start % 256) + last;
    }
    if (start === null || end === null) throw new Error("Invalid IPv4 address in range");
    if (end < start) throw new Error("Range end is smaller than start");
    return { kind: "range", start, end, cidrs: rangeToCidrs(start, end) };
  }

  // ---------- IP format converter ----------
  function classOf(first) {
    if (first < 128) return "A";
    if (first < 192) return "B";
    if (first < 224) return "C";
    if (first < 240) return "D (multicast)";
    return "E (reserved)";
  }

  function addressType(n) {
    const a = Math.floor(n / 16777216);
    const b = Math.floor(n / 65536) % 256;
    if (a === 10) return "Private (10/8)";
    if (a === 172 && b >= 16 && b <= 31) return "Private (172.16/12)";
    if (a === 192 && b === 168) return "Private (192.168/16)";
    if (a === 127) return "Loopback";
    if (a === 169 && b === 254) return "Link-local (APIPA)";
    if (a === 100 && b >= 64 && b <= 127) return "Shared / CGNAT (100.64/10)";
    if (a >= 224 && a <= 239) return "Multicast";
    if (n === 4294967295) return "Broadcast";
    if (a === 0) return "This network (0/8)";
    return "Public";
  }

  function toBinaryOctets(n) {
    return [3, 2, 1, 0]
      .map(i => String(Math.floor(n / Math.pow(256, i)) % 256).padStart(8, "0"))
      .map(s => parseInt(s, 2).toString(2).padStart(8, "0"))
      .join(".");
  }

  /** Parses dotted, decimal, hex (0x...), or binary (32 bits, optionally dotted per octet). */
  function parseAnyIpv4(input) {
    const t = String(input).trim();
    if (!t) throw new Error("Enter an IPv4 address in any format");
    if (/^[01]{8}(\.[01]{8}){3}$/.test(t)) {
      return t.split(".").reduce((acc, oct) => acc * 256 + parseInt(oct, 2), 0);
    }
    if (/^[01]{32}$/.test(t)) return parseInt(t, 2);
    if (/^0x[0-9a-f]{1,8}$/i.test(t)) return parseInt(t, 16);
    if (/^\d{1,10}$/.test(t)) {
      const v = Number(t);
      if (v > 4294967295) throw new Error("Decimal value exceeds 4294967295");
      return v;
    }
    const v4 = parseIpv4Strict(t);
    if (v4 !== null) return v4;
    throw new Error("Unrecognised IPv4 format");
  }

  function ipFormats(input) {
    const n = parseAnyIpv4(input);
    const octets = [Math.floor(n / 16777216) % 256, Math.floor(n / 65536) % 256, Math.floor(n / 256) % 256, n % 256];
    return {
      dotted: numToIpv4(n),
      decimal: String(n),
      hex: "0x" + n.toString(16).toUpperCase().padStart(8, "0"),
      binary: toBinaryOctets(n),
      classful: classOf(octets[0]),
      type: addressType(n),
      ptr: octets.slice().reverse().join(".") + ".in-addr.arpa",
    };
  }

  // ---------- Subnet splitter & VLSM ----------
  /** Equal split of a CIDR into subnets of newPrefix. */
  function splitCidr(cidrText, newPrefix, limit) {
    const c = parseCidr(cidrText);
    if (!c) throw new Error("Invalid base CIDR. Example: 10.0.0.0/22");
    if (newPrefix <= c.prefix || newPrefix > 32) throw new Error("New prefix must be longer than /" + c.prefix);
    const count = Math.pow(2, newPrefix - c.prefix);
    const size = prefixSize(newPrefix);
    const shown = Math.min(count, limit || 256);
    const subnets = [];
    for (let i = 0; i < shown; i++) {
      const net = c.network + i * size;
      subnets.push({ cidr: numToIpv4(net) + "/" + newPrefix, first: numToIpv4(net + (size > 2 ? 1 : 0)), last: numToIpv4(net + size - (size > 2 ? 2 : 1)), broadcast: numToIpv4(net + size - 1) });
    }
    return { count, subnets };
  }

  /** VLSM: allocate blocks for host requirements, largest first, aligned, inside the base block. */
  function vlsmAllocate(cidrText, requirements) {
    const c = parseCidr(cidrText);
    if (!c) throw new Error("Invalid base CIDR. Example: 10.0.0.0/22");
    if (!requirements.length) throw new Error("Add at least one requirement");
    const reqs = requirements.map(r => {
      if (!(r.hosts >= 1) || !Number.isInteger(r.hosts)) throw new Error(`Host count for "${r.name}" must be a whole number >= 1`);
      const need = r.hosts + 2;
      let size = 4;
      while (size < need) size *= 2;
      return { name: r.name, hosts: r.hosts, size };
    });
    reqs.sort((a, b) => b.size - a.size);

    const baseStart = c.network;
    const baseEnd = c.network + prefixSize(c.prefix) - 1;
    let cursor = baseStart;
    const rows = [];
    for (const r of reqs) {
      cursor = Math.ceil(cursor / r.size) * r.size;
      if (cursor + r.size - 1 > baseEnd) {
        throw new Error(`"${r.name}" does not fit in ${numToIpv4(baseStart)}/${c.prefix}`);
      }
      const prefix = 32 - Math.log2(r.size);
      rows.push({
        name: r.name,
        cidr: numToIpv4(cursor) + "/" + prefix,
        mask: numToIpv4(maskNum(prefix)),
        hostsNeeded: r.hosts,
        hostsAvailable: r.size - 2,
        first: numToIpv4(cursor + 1),
        last: numToIpv4(cursor + r.size - 2),
      });
      cursor += r.size;
    }
    const total = prefixSize(c.prefix);
    const used = reqs.reduce((s, r) => s + r.size, 0);
    return { rows, freeAddresses: total - used, totalAddresses: total };
  }

  // ---------- IPv6 ----------
  const V6_FULL = (1n << 128n) - 1n;

  function parseIpv6(text) {
    let s = String(text).trim();
    if (!s) return null;
    const lastColon = s.lastIndexOf(":");
    const last = s.slice(lastColon + 1);
    if (last.includes(".")) {
      const v4 = parseIpv4Strict(last);
      if (v4 === null) return null;
      s = s.slice(0, lastColon + 1) + Math.floor(v4 / 65536).toString(16) + ":" + (v4 % 65536).toString(16);
    }
    const dbl = s.split("::");
    if (dbl.length > 2) return null;
    const groupsOf = str => (str === "" ? [] : str.split(":"));
    const head = groupsOf(dbl[0]);
    const tail = dbl.length === 2 ? groupsOf(dbl[1]) : [];
    const all = head.concat(tail);
    if (!all.every(g => /^[0-9a-f]{1,4}$/i.test(g))) return null;
    let groups;
    if (dbl.length === 2) {
      const fill = 8 - all.length;
      if (fill < 1) return null;
      groups = head.concat(Array(fill).fill("0"), tail);
    } else {
      if (head.length !== 8) return null;
      groups = head;
    }
    let n = 0n;
    for (const g of groups) n = (n << 16n) | BigInt(parseInt(g, 16));
    return n;
  }

  function v6Groups(n) {
    const out = [];
    for (let i = 7; i >= 0; i--) out.push(Number((n >> BigInt(i * 16)) & 0xffffn));
    return out;
  }

  function v6Full(n) {
    return v6Groups(n).map(g => g.toString(16).padStart(4, "0")).join(":");
  }

  /** RFC 5952 compression: longest run of zero groups (length >= 2), first if tied. */
  function v6Compressed(n) {
    const g = v6Groups(n).map(x => x.toString(16));
    let bestStart = -1, bestLen = 0;
    for (let i = 0; i < 8; ) {
      if (g[i] === "0") {
        let j = i;
        while (j < 8 && g[j] === "0") j++;
        if (j - i > bestLen && j - i >= 2) { bestStart = i; bestLen = j - i; }
        i = j;
      } else i++;
    }
    if (bestLen === 0) return g.join(":");
    const left = g.slice(0, bestStart).join(":");
    const right = g.slice(bestStart + bestLen).join(":");
    return left + "::" + right;
  }

  function v6Info(text) {
    const m = String(text).trim().match(/^([^/]+)(?:\/(\d{1,3}))?$/);
    if (!m) throw new Error("Enter an IPv6 address, optionally with /prefix");
    const addr = parseIpv6(m[1]);
    if (addr === null) throw new Error("Invalid IPv6 address");
    const prefix = m[2] === undefined ? 128 : Number(m[2]);
    if (prefix < 0 || prefix > 128) throw new Error("IPv6 prefix must be 0-128");
    const hostBits = BigInt(128 - prefix);
    const hostMask = (1n << hostBits) - 1n;
    const network = addr & (V6_FULL ^ hostMask);
    return {
      input: m[1],
      prefix,
      address: addr,
      full: v6Full(addr),
      compressed: v6Compressed(addr),
      network,
      networkText: v6Compressed(network),
      first: v6Compressed(network),
      last: v6Compressed(network | hostMask),
      total: (1n << hostBits),
    };
  }

  /** Lists subnets of newPrefix inside an IPv6 network (capped). */
  function v6Split(info, newPrefix, limit) {
    if (newPrefix <= info.prefix || newPrefix > 128) throw new Error("New prefix must be longer than /" + info.prefix);
    const count = 1n << BigInt(newPrefix - info.prefix);
    const step = 1n << BigInt(128 - newPrefix);
    const shown = count > BigInt(limit || 64) ? BigInt(limit || 64) : count;
    const subnets = [];
    for (let i = 0n; i < shown; i++) {
      subnets.push(v6Compressed(info.network + i * step) + "/" + newPrefix);
    }
    return { count, subnets };
  }

  const api = {
    parseIpv4Strict, numToIpv4, parseCidr, rangeToCidrs, convertRangeOrCidr,
    ipFormats, splitCidr, vlsmAllocate, parseIpv6, v6Full, v6Compressed, v6Info, v6Split,
  };

  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.NetBatMath = api;
})(typeof window !== "undefined" ? window : globalThis);
