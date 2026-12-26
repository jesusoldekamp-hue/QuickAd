import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { checkDomain, createWasmFuseMatcher } from "../src/hash.js";
import { createExactIndex } from "../src/exact.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const tLoad0 = performance.now();
const wasmModule = new WebAssembly.Module(
  fs.readFileSync(path.join(ROOT, "src", "wasm", "quickad_engine.wasm"))
);
const filterBytes = fs.readFileSync(path.join(ROOT, "src", "data", "blocklist.bfuse"));
const exactBytes = fs.readFileSync(path.join(ROOT, "src", "data", "blocklist.exact"));
const fuseMatcher = createWasmFuseMatcher(wasmModule, filterBytes);
const exactIndex = createExactIndex(exactBytes);
const loadMs = (performance.now() - tLoad0).toFixed(3);

const cleanDomains = [
  "google.com",
  "github.com",
  "mercadolibre.com.mx",
  "bbva.mx",
  "netflix.com",
];
const blockedDomains = [
  "ads.doubleclick.net",
  "pagead2.googlesyndication.com",
  "telemetry.microsoft.com",
  "ads.tiktok.com",
  "pixel.facebook.com",
];
const mixedDomains = [...blockedDomains, ...cleanDomains];

function runBench(label, domains, useExact, iterations = 200_000) {
  const ex = useExact ? exactIndex : null;
  for (let i = 0; i < 10_000; i++) checkDomain(domains[i % domains.length], fuseMatcher, null, null, ex);

  const t0 = performance.now();
  let blocked = 0;
  for (let i = 0; i < iterations; i++) {
    if (checkDomain(domains[i % domains.length], fuseMatcher, null, null, ex).blocked) blocked++;
  }
  const elapsedMs = performance.now() - t0;
  const us = (elapsedMs * 1000) / iterations;
  const qps = Math.round(iterations / (elapsedMs / 1000));
  console.log(
    `   • ${label.padEnd(36)}: ${us.toFixed(3)} µs/op | ${qps.toLocaleString().padStart(10)} qps (blocked=${blocked.toLocaleString()})`
  );
}

console.log("🦀 QuickAD v3.0 — Stage 1 (BinaryFuse16) vs Stage 1 + Stage 2 (QADX Exact) Benchmark");
console.log(`   • Protected rules : ${fuseMatcher.domainCount.toLocaleString()} domains (${exactIndex.domainCount.toLocaleString()} exact minimal rules)`);
console.log(`   • Data bundle     : ${(filterBytes.length / 1048576).toFixed(2)} MiB (.bfuse) + ${(exactBytes.length / 1048576).toFixed(2)} MiB (.exact) = ${((filterBytes.length + exactBytes.length) / 1048576).toFixed(2)} MiB / 64 MiB limit`);
console.log(`   • Cold init (WASM + QADX): ${loadMs} ms\n`);

runBench("Clean traffic  (Fuse16 only)", cleanDomains, false);
runBench("Clean traffic  (Fuse16 + QADX Exact)", cleanDomains, true);
runBench("Blocked ads    (Fuse16 only)", blockedDomains, false);
runBench("Blocked ads    (Fuse16 + QADX Exact)", blockedDomains, true);
runBench("Mixed 50/50    (Fuse16 only)", mixedDomains, false);
runBench("Mixed 50/50    (Fuse16 + QADX Exact)", mixedDomains, true);
