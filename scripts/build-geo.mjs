// Builds NetBat's offline IP -> country tables and copies country flag SVGs.
//
// Usage: node scripts/build-geo.mjs [YYYY-MM]   (defaults to 2026-12)
//
// Sources:
//   - IP geolocation: DB-IP Lite Country (CC BY 4.0). Attribution is required in the app/docs:
//     "IP Geolocation by DB-IP" (https://db-ip.com).
//   - Flags: flag-icons (MIT, https://github.com/lipis/flag-icons), 4x3 SVG set.
//
// Output:
//   - core/src/data/ipv4_country.bin : records of 10 bytes = start u32 BE | end u32 BE | country ASCII[2]
//   - core/src/data/ipv6_country.bin : records of 10 bytes = /64 start u64 BE | country ASCII[2];
//                                      "\0\0" marks unknown space. IPv6 is stored at /64 granularity to keep the
//                                      table small (about 3 MB instead of 12 MB at full precision).
//   - tauri-app/ui/flags/<cc>.svg    : one SVG per ISO 3166-1 alpha-2 code (lowercase).

import { gunzipSync } from "node:zlib";
import { writeFileSync, mkdirSync, readdirSync, copyFileSync, rmSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const month = process.argv[2] || "2026-12";
const url = `https://download.db-ip.com/free/dbip-country-lite-${month}.csv.gz`;
const dataDir = join(root, "core", "src", "data");
const outFlags = join(root, "tauri-app", "ui", "flags");

// ---- address parsing (to BigInt so IPv4 and IPv6 share one code path) ----
function ipv4ToBig(s) {
  const o = s.split(".").map(Number);
  if (o.length !== 4 || o.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return o.reduce((acc, n) => (acc << 8n) | BigInt(n), 0n);
}

function ipv6ToBig(s) {
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const groups = t => (t ? t.split(":") : []);
  const head = groups(halves[0]);
  const tail = halves.length === 2 ? groups(halves[1]) : [];
  const fill = 8 - head.length - tail.length;
  if (halves.length === 1 ? head.length !== 8 : fill < 1) return null;
  const all = [...head, ...Array(halves.length === 2 ? fill : 0).fill("0"), ...tail];
  let v = 0n;
  for (const g of all) {
    const n = parseInt(g || "0", 16);
    if (Number.isNaN(n) || n < 0 || n > 0xffff) return null;
    v = (v << 16n) | BigInt(n);
  }
  return v;
}

// ---- download + parse ----
const res = await fetch(url);
if (!res.ok) throw new Error(`DB-IP download failed (${res.status}): ${url}`);
const csv = gunzipSync(Buffer.from(await res.arrayBuffer())).toString("utf8");

const v4 = [];
const v6 = [];
for (const line of csv.split("\n")) {
  if (!line) continue;
  const [start, end, cc] = line.trim().split(",");
  if (!start || !end || !/^[A-Z]{2}$/.test(cc || "")) continue;
  if (start.includes(":")) {
    const s = ipv6ToBig(start), e = ipv6ToBig(end);
    if (s !== null && e !== null) v6.push([s, e, cc]);
  } else {
    const s = ipv4ToBig(start), e = ipv4ToBig(end);
    if (s !== null && e !== null) v4.push([s, e, cc]);
  }
}

// ---- sort, merge adjacent same-country ranges, pack ----
function sortMerge(ranges) {
  ranges.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const out = [];
  for (const r of ranges) {
    let [s, e, cc] = r;
    const last = out[out.length - 1];
    if (last && s <= last[1]) {
      // Overlap (only from sub-block truncation): keep the earlier owner, trim the new one.
      if (e <= last[1]) continue;
      s = last[1] + 1n;
    }
    if (last && last[2] === cc && last[1] + 1n === s) last[1] = e;
    else out.push([s, e, cc]);
  }
  return out;
}

function pack(ranges, bytes) {
  const merged = sortMerge(ranges);
  const rec = bytes * 2 + 2;
  const buf = Buffer.alloc(merged.length * rec);
  merged.forEach(([s, e, cc], i) => {
    const o = i * rec;
    Buffer.from(s.toString(16).padStart(bytes * 2, "0"), "hex").copy(buf, o);
    Buffer.from(e.toString(16).padStart(bytes * 2, "0"), "hex").copy(buf, o + bytes);
    buf.write(cc, o + bytes * 2, 2, "ascii");
  });
  return { count: merged.length, source: ranges.length, buf };
}

// IPv6: /64 granularity (top 64 bits), start-only records. Gaps get an explicit "unknown" record
// so a lookup never reads a stale country. Record = start u64 BE | country ASCII[2] (10 bytes).
const UNKNOWN = "\0\0";
function packIPv6Prefix64(ranges) {
  const units = ranges.map(([s, e, cc]) => [s >> 64n, e >> 64n, cc]);
  const merged = sortMerge(units);
  const recs = [];
  let prevEnd = -1n;
  for (const [s, e, cc] of merged) {
    if (s > prevEnd + 1n) recs.push([prevEnd + 1n, UNKNOWN]);
    recs.push([s, cc]);
    prevEnd = e;
  }
  recs.push([prevEnd + 1n, UNKNOWN]);
  const buf = Buffer.alloc(recs.length * 10);
  recs.forEach(([s, cc], i) => {
    const o = i * 10;
    Buffer.from(s.toString(16).padStart(16, "0"), "hex").copy(buf, o);
    buf.write(cc, o + 8, 2, "latin1");
  });
  return { count: recs.length, source: ranges.length, buf };
}

mkdirSync(dataDir, { recursive: true });
const t4 = pack(v4, 4);
writeFileSync(join(dataDir, "ipv4_country.bin"), t4.buf);
console.log(`ipv4_country.bin: ${t4.source} source ranges -> ${t4.count} merged, ${t4.buf.length} bytes`);

const t6 = packIPv6Prefix64(v6);
writeFileSync(join(dataDir, "ipv6_country.bin"), t6.buf);
console.log(`ipv6_country.bin: ${t6.source} source ranges -> ${t6.count} /64 records, ${t6.buf.length} bytes`);

// ---- flags ----
const tmp = join(tmpdir(), `netbat-flags-${Date.now()}`);
mkdirSync(tmp, { recursive: true });
try {
  execFileSync("npm", ["pack", "flag-icons", "--silent"], { cwd: tmp, shell: true, stdio: ["ignore", "ignore", "inherit"] });
  const tgz = readdirSync(tmp).find(f => f.endsWith(".tgz"));
  if (!tgz) throw new Error("npm pack produced no tarball");
  execFileSync("tar", ["-xzf", join(tmp, tgz), "-C", tmp]);

  const src = join(tmp, "package", "flags", "4x3");
  rmSync(outFlags, { recursive: true, force: true });
  mkdirSync(outFlags, { recursive: true });
  let count = 0;
  for (const f of readdirSync(src)) {
    if (!f.endsWith(".svg")) continue;
    copyFileSync(join(src, f), join(outFlags, f));
    count++;
  }
  console.log(`flags: copied ${count} SVGs to ${outFlags}`);
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
