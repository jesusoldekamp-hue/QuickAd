#!/usr/bin/env node
/**
 * QuickAD Blocklist Compiler
 * Downloads HaGeZi wildcard domain lists defined in quickad.config.json,
 * deduplicates, removes allowlisted entries, hashes with 64-bit FNV-1a,
 * sorts them, and emits a zero-copy little-endian binary index:
 *   src/data/blocklist.bin
 *   src/data/meta.json
 */

import fs from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { fnv1a64, normalizeDomain } from "../src/hash.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const CONFIG_PATH = path.join(ROOT, "quickad.config.json");
const OUT_DIR = path.join(ROOT, "src", "data");
const BIN_PATH = path.join(OUT_DIR, "blocklist.bin");
const META_PATH = path.join(OUT_DIR, "meta.json");

const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

async function fetchText(url) {
  const res = await fetch(url, {
    headers: { "User-Agent": "QuickAD-Blocklist-Compiler/1.0" },
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} fetching ${url}`);
  }
  return res.text();
}

function parseDomains(rawText, targetSet) {
  let added = 0;
  const lines = rawText.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    let line = lines[i].trim();
    if (!line || line.startsWith("#") || line.startsWith("!") || line.startsWith("@@")) {
      continue;
    }
    // Support Adblock format ||domain.com^ as well as hosts / plain domain lists
    if (line.startsWith("||")) {
      line = line.slice(2).split("^")[0];
    } else if (line.startsWith("0.0.0.0 ") || line.startsWith("127.0.0.1 ")) {
      line = line.split(/\s+/)[1] || "";
    }
    const domain = normalizeDomain(line);
    if (domain && DOMAIN_RE.test(domain)) {
      if (!targetSet.has(domain)) {
        targetSet.add(domain);
        added++;
      }
    }
  }
  return added;
}

async function main() {
  const t0 = performance.now();
  const config = JSON.parse(await fs.readFile(CONFIG_PATH, "utf8"));
  const domains = new Set();
  const allowSet = new Set((config.customAllowlist || []).map(normalizeDomain));

  const sourceStats = [];

  for (const src of config.sources || []) {
    process.stdout.write(`↓ Fetching ${src.name}... `);
    try {
      const text = await fetchText(src.url);
      const added = parseDomains(text, domains);
      console.log(`+${added.toLocaleString()} unique domains`);
      sourceStats.push({
        id: src.id,
        name: src.name,
        url: src.url,
        addedDomains: added,
        status: "ok",
      });
    } catch (err) {
      console.error(`FAILED (${err.message})`);
      sourceStats.push({
        id: src.id,
        name: src.name,
        url: src.url,
        addedDomains: 0,
        status: `error: ${err.message}`,
      });
    }
  }

  // Merge custom blocklist
  for (const d of config.customBlocklist || []) {
    const norm = normalizeDomain(d);
    if (norm && DOMAIN_RE.test(norm)) domains.add(norm);
  }

  // Remove any explicitly allowlisted domains
  for (const allowed of allowSet) {
    domains.delete(allowed);
  }

  if (domains.size === 0) {
    throw new Error("No domains compiled! Check network connectivity or sources.");
  }

  console.log(`\n⚡ Hashing ${domains.size.toLocaleString()} unique domains (64-bit FNV-1a)...`);
  const hashes = new BigUint64Array(domains.size);
  let idx = 0;
  for (const d of domains) {
    hashes[idx++] = fnv1a64(d);
  }

  console.log("⚡ Sorting 64-bit index for O(log N) binary search...");
  hashes.sort();

  // Deduplicate hashes (defensive)
  let uniqueCount = 1;
  for (let i = 1; i < hashes.length; i++) {
    if (hashes[i] !== hashes[uniqueCount - 1]) {
      hashes[uniqueCount++] = hashes[i];
    }
  }
  const finalHashes = hashes.subarray(0, uniqueCount);

  // Serialize explicitly as little-endian Uint8Array
  const buf = Buffer.allocUnsafe(finalHashes.length * 8);
  for (let i = 0; i < finalHashes.length; i++) {
    buf.writeBigUInt64LE(finalHashes[i], i * 8);
  }

  await fs.mkdir(OUT_DIR, { recursive: true });
  await fs.writeFile(BIN_PATH, buf);

  const sha256 = crypto.createHash("sha256").update(buf).digest("hex").slice(0, 16);
  const elapsedMs = Math.round(performance.now() - t0);

  const meta = {
    name: config.name || "QuickAD",
    profile: config.profile || "custom",
    domainCount: finalHashes.length,
    binaryBytes: buf.length,
    binaryMB: Number((buf.length / (1024 * 1024)).toFixed(2)),
    maxBinarySearchSteps: Math.ceil(Math.log2(finalHashes.length)),
    hashAlgorithm: "FNV-1a-64",
    sha256Prefix: sha256,
    builtAt: new Date().toISOString(),
    buildMs: elapsedMs,
    sources: sourceStats,
    defaultAllowlist: [...allowSet],
  };

  await fs.writeFile(META_PATH, JSON.stringify(meta, null, 2) + "\n");

  console.log(`\n✅ QuickAD binary index compiled in ${elapsedMs}ms!`);
  console.log(`   • Domains indexed : ${meta.domainCount.toLocaleString()}`);
  console.log(`   • Binary size     : ${meta.binaryMB} MB (${buf.length.toLocaleString()} bytes)`);
  console.log(`   • Max search ops  : ${meta.maxBinarySearchSteps} comparisons / label`);
  console.log(`   • Output          : ${path.relative(ROOT, BIN_PATH)}`);
}

main().catch((err) => {
  console.error("❌ Build failed:", err);
  process.exit(1);
});
