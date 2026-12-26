#!/usr/bin/env node
/**
 * QuickAD v2.0 — Graf & Lemire 16-bit Binary Fuse Filter Compiler
 *
 * 1. Fetches Full HaGeZi Multi PRO + TIF Medium wildcard blocklists (~530k+ domains)
 * 2. Prunes redundant subdomains already covered by parent wildcards
 * 3. Peels a 3-uniform windowed hypergraph into an O(1) BinaryFuse16 image (~2.26 bytes/domain)
 * 4. Guarantees 0 collisions on `protectedSafeDomains` (banking, streaming, MX sites)
 * 5. Verifies 100.000% of compiled domains directly inside `#![no_std]` Rust WebAssembly!
 */

import fs from "node:fs/promises";
import fsSync from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import {
  HEADER_BYTES,
  MAGIC_QABF,
  VERSION_V2,
  calculateFuseGeometry,
  createWasmFuseMatcher,
  fingerprint16,
  fuseLocations,
  hashDomainSeeded,
  normalizeDomain,
} from "../src/hash.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const CONFIG_PATH = path.join(ROOT, "quickad.config.json");
const WASM_PATH = path.join(ROOT, "src", "wasm", "quickad_engine.wasm");
const OUT_DIR = path.join(ROOT, "src", "data");
const BFUSE_PATH = path.join(OUT_DIR, "blocklist.bfuse");
const LEGACY_BIN_PATH = path.join(OUT_DIR, "blocklist.bin");
const META_PATH = path.join(OUT_DIR, "meta.json");

const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

async function fetchText(url) {
  const res = await fetch(url, {
    headers: { "User-Agent": "QuickAD-BinaryFuse-Compiler/2.0" },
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

function hasParentInSet(domain, domainSet) {
  let cur = domain;
  while (true) {
    const dot = cur.indexOf(".");
    if (dot === -1) return false;
    const parent = cur.slice(dot + 1);
    if (!parent.includes(".")) return false;
    if (domainSet.has(parent)) return true;
    cur = parent;
  }
}

/**
 * Construct a 16-bit Binary Fuse Filter by peeling the 3-uniform windowed hypergraph.
 * Automatically finds a seed that peels 100% of keys AND produces 0 false positives
 * on all `protectedSafeDomains` (and their `www.` variants).
 */
function buildBinaryFuse16(domainList, protectedDomains) {
  const n = domainList.length;
  const geom = calculateFuseGeometry(n);
  const { segmentLength, segmentMask, segmentCount, arrayLength } = geom;

  const t2count = new Uint32Array(arrayLength);
  const t2hash = new BigUint64Array(arrayLength);
  const queue = new Uint32Array(arrayLength);
  const revHash = new BigUint64Array(n);
  const revAlone = new Uint32Array(n);
  const hashes = new BigUint64Array(n);

  let seed = 0x2026122600000001n;

  for (let attempt = 1; attempt <= 64; attempt++, seed += 0x9e3779b97f4a7c15n) {
    const curSeed = seed & 0xffffffffffffffffn;
    t2count.fill(0);
    t2hash.fill(0n);

    // 1. Hash keys & populate hypergraph degree/XOR tables (deduplicating any identical 64-bit hashes)
    const seenHashes = new Set();
    let uniqueKeys = 0;
    for (let i = 0; i < n; i++) {
      const h = hashDomainSeeded(domainList[i], curSeed);
      if (seenHashes.has(h)) continue;
      seenHashes.add(h);
      hashes[uniqueKeys++] = h;

      const [h0, h1, h2] = fuseLocations(h, segmentCount, segmentLength, segmentMask);
      t2count[h0]++;
      t2hash[h0] ^= h;
      t2count[h1]++;
      t2hash[h1] ^= h;
      t2count[h2]++;
      t2hash[h2] ^= h;
    }

    // 2. Seed peeling queue with degree-1 vertices
    let qHead = 0;
    let qTail = 0;
    for (let v = 0; v < arrayLength; v++) {
      if (t2count[v] === 1) {
        queue[qTail++] = v;
      }
    }

    // 3. Peel hypergraph
    let stackSize = 0;
    while (qHead < qTail) {
      const v = queue[qHead++];
      if (t2count[v] !== 1) continue;

      const h = t2hash[v];
      revHash[stackSize] = h;
      revAlone[stackSize] = v;
      stackSize++;

      const [h0, h1, h2] = fuseLocations(h, segmentCount, segmentLength, segmentMask);
      for (const u of [h0, h1, h2]) {
        t2count[u]--;
        t2hash[u] ^= h;
        if (t2count[u] === 1) {
          queue[qTail++] = u;
        }
      }
    }

    if (stackSize !== uniqueKeys) {
      console.log(`   ↻ Peeling retry #${attempt} (${stackSize}/${uniqueKeys} peeled)...`);
      continue;
    }

    // 4. Assign 16-bit fingerprints in reverse peeling order
    const fingerprints = new Uint16Array(arrayLength);
    for (let i = stackSize - 1; i >= 0; i--) {
      const h = revHash[i];
      const alone = revAlone[i];
      const [h0, h1, h2] = fuseLocations(h, segmentCount, segmentLength, segmentMask);
      const fp = fingerprint16(h);
      fingerprints[alone] = (fp ^ fingerprints[h0] ^ fingerprints[h1] ^ fingerprints[h2]) & 0xffff;
    }

    // 5. Verify 0 collisions against protectedSafeDomains (+ www. variants)
    let safeCollision = null;
    for (const safe of protectedDomains) {
      for (const candidate of [safe, `www.${safe}`]) {
        let cur = candidate;
        while (true) {
          const sh = hashDomainSeeded(cur, curSeed);
          const sfp = fingerprint16(sh);
          const [s0, s1, s2] = fuseLocations(sh, segmentCount, segmentLength, segmentMask);
          if ((fingerprints[s0] ^ fingerprints[s1] ^ fingerprints[s2]) === sfp) {
            safeCollision = `${candidate} (via ${cur})`;
            break;
          }
          const dot = cur.indexOf(".");
          if (dot === -1) break;
          const next = cur.slice(dot + 1);
          if (!next.includes(".")) break;
          cur = next;
        }
        if (safeCollision) break;
      }
      if (safeCollision) break;
    }

    if (safeCollision) {
      console.log(`   ↻ Seed #${attempt} had 1/65536 collision on ${safeCollision}; rotating seed...`);
      continue;
    }

    return {
      seed: curSeed,
      geom,
      fingerprints,
      attempt,
    };
  }

  throw new Error("Failed to construct collision-free Binary Fuse 16 filter after 64 attempts");
}

async function main() {
  const t0 = performance.now();
  const config = JSON.parse(await fs.readFile(CONFIG_PATH, "utf8"));
  const rawDomains = new Set();
  const allowSet = new Set((config.customAllowlist || []).map(normalizeDomain));
  const protectedSafe = [
    ...new Set([
      ...allowSet,
      ...(config.protectedSafeDomains || []).map(normalizeDomain),
    ]),
  ].filter((d) => d && d.includes("."));

  const sourceStats = [];

  for (const src of config.sources || []) {
    process.stdout.write(`↓ Fetching ${src.name}... `);
    const text = await fetchText(src.url);
    const added = parseDomains(text, rawDomains);
    console.log(`+${added.toLocaleString()} unique domains`);
    sourceStats.push({
      id: src.id,
      name: src.name,
      url: src.url,
      addedDomains: added,
      status: "ok",
    });
  }

  for (const d of config.customBlocklist || []) {
    const norm = normalizeDomain(d);
    if (norm && DOMAIN_RE.test(norm)) rawDomains.add(norm);
  }

  // Remove any allowlisted or protected safe root domains
  for (const safe of protectedSafe) {
    rawDomains.delete(safe);
  }

  const totalRawUnique = rawDomains.size;
  if (totalRawUnique === 0) {
    throw new Error("No domains downloaded! Check network or config.");
  }

  // Prune redundant subdomains already covered by a parent wildcard in rawDomains
  const effectiveDomains = [];
  for (const d of rawDomains) {
    if (!hasParentInSet(d, rawDomains)) {
      effectiveDomains.push(d);
    }
  }
  const prunedCount = totalRawUnique - effectiveDomains.length;

  console.log(
    `\n⚡ Total unique wildcard rules: ${totalRawUnique.toLocaleString()} ` +
      `(${effectiveDomains.length.toLocaleString()} apex/minimal rules after pruning ${prunedCount.toLocaleString()} redundant subdomains)`
  );

  console.log("⚡ Peeling 3-uniform hypergraph into O(1) 16-bit Binary Fuse Filter...");
  const { seed, geom, fingerprints, attempt } = buildBinaryFuse16(effectiveDomains, protectedSafe);

  // Serialize 32-byte header + little-endian Uint16 array
  const totalBytes = HEADER_BYTES + geom.arrayLength * 2;
  const buf = Buffer.allocUnsafe(totalBytes);
  buf.writeUInt32LE(MAGIC_QABF, 0);
  buf.writeUInt32LE(VERSION_V2, 4);
  buf.writeBigUInt64LE(seed, 8);
  buf.writeUInt32LE(geom.segmentLength, 16);
  buf.writeUInt32LE(geom.segmentCount, 20);
  buf.writeUInt32LE(geom.arrayLength, 24);
  buf.writeUInt32LE(totalRawUnique, 28);

  for (let i = 0; i < geom.arrayLength; i++) {
    buf.writeUInt16LE(fingerprints[i], HEADER_BYTES + i * 2);
  }

  // Verify 100% of compiled domains inside the real `#![no_std]` Rust WebAssembly engine!
  if (fsSync.existsSync(WASM_PATH)) {
    process.stdout.write("🦀 Verifying 100% of domains in #![no_std] Rust WebAssembly engine... ");
    const wasmBytes = await fs.readFile(WASM_PATH);
    const wasmMod = new WebAssembly.Module(wasmBytes);
    const matcher = createWasmFuseMatcher(wasmMod, buf);

    for (let i = 0; i < effectiveDomains.length; i++) {
      if (!matcher.lookup(effectiveDomains[i])) {
        throw new Error(`WASM verification failed on blocked domain: ${effectiveDomains[i]}`);
      }
    }
    for (const safe of protectedSafe) {
      if (matcher.lookup(safe)) {
        throw new Error(`WASM verification caught unexpected collision on safe domain: ${safe}`);
      }
    }
    console.log("100.000% PASS (0 false negatives, 0 safe-domain collisions)!");
  }

  await fs.mkdir(OUT_DIR, { recursive: true });
  await fs.writeFile(BFUSE_PATH, buf);
  // Remove legacy v1 blocklist.bin if present so bundle stays ultra-compact
  await fs.rm(LEGACY_BIN_PATH, { force: true });

  const sha256 = crypto.createHash("sha256").update(buf).digest("hex").slice(0, 16);
  const elapsedMs = Math.round(performance.now() - t0);
  const bitsPerDomain = Number(((buf.length * 8) / effectiveDomains.length).toFixed(2));

  const meta = {
    name: config.name || "QuickAD",
    version: "2.0.0",
    engine: "Rust (#![no_std]) -> WebAssembly + BinaryFuse16 O(1)",
    profile: config.profile,
    domainCount: totalRawUnique,
    effectiveRuleCount: effectiveDomains.length,
    prunedSubdomains: prunedCount,
    binaryBytes: buf.length,
    binaryMB: Number((buf.length / (1024 * 1024)).toFixed(2)),
    bitsPerRule: bitsPerDomain,
    lookupComplexity: "O(1) — 3 L1-cached reads",
    maxBinarySearchSteps: 3,
    hashAlgorithm: "FNV-1a-64 + SplitMix64 + BinaryFuse16",
    peelAttempts: attempt,
    protectedSafeCount: protectedSafe.length,
    sha256Prefix: sha256,
    builtAt: new Date().toISOString(),
    buildMs: elapsedMs,
    sources: sourceStats,
    defaultAllowlist: [...allowSet],
  };

  await fs.writeFile(META_PATH, JSON.stringify(meta, null, 2) + "\n");

  console.log(`\n✅ QuickAD v2.0 Binary Fuse 16 compiled in ${elapsedMs}ms!`);
  console.log(`   • Protected rules : ${meta.domainCount.toLocaleString()} domains (${meta.effectiveRuleCount.toLocaleString()} minimal wildcards)`);
  console.log(`   • Binary size     : ${meta.binaryMB} MB (${buf.length.toLocaleString()} bytes — ${bitsPerDomain} bits/rule)`);
  console.log(`   • Lookup cost     : O(1) — 3 memory reads / label in Rust WASM`);
  console.log(`   • Output          : ${path.relative(ROOT, BFUSE_PATH)}`);
}

main().catch((err) => {
  console.error("❌ Build failed:", err);
  process.exit(1);
});
