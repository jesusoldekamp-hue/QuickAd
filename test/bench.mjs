import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { checkDomain, createWasmFuseMatcher } from "../src/hash.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const tLoad0 = performance.now();
const wasmModule = new WebAssembly.Module(
  fs.readFileSync(path.join(ROOT, "src", "wasm", "quickad_engine.wasm"))
);
const filterBytes = fs.readFileSync(path.join(ROOT, "src", "data", "blocklist.bfuse"));
const fuseMatcher = createWasmFuseMatcher(wasmModule, filterBytes);
const loadMs = (performance.now() - tLoad0).toFixed(3);

const sampleDomains = [
  "ads.doubleclick.net",
  "pagead2.googlesyndication.com",
  "telemetry.microsoft.com",
  "ads.tiktok.com",
  "pixel.facebook.com",
  "google.com",
  "github.com",
  "mercadolibre.com.mx",
  "bbva.mx",
  "netflix.com",
];

const ITERATIONS = 200_000;

// Warmup V8 + WASM Liftoff/TurboFan
for (let i = 0; i < 10_000; i++) {
  checkDomain(sampleDomains[i % sampleDomains.length], fuseMatcher);
}

const t0 = performance.now();
let blockedCount = 0;
for (let i = 0; i < ITERATIONS; i++) {
  if (checkDomain(sampleDomains[i % sampleDomains.length], fuseMatcher).blocked) {
    blockedCount++;
  }
}
const elapsedMs = performance.now() - t0;
const usPerLookup = (elapsedMs * 1000) / ITERATIONS;
const qps = Math.round(ITERATIONS / (elapsedMs / 1000));

console.log("🦀 QuickAD v2.0 (#![no_std] Rust -> WebAssembly BinaryFuse16) Benchmark");
console.log(`   • Protected rules : ${fuseMatcher.domainCount.toLocaleString()} domains`);
console.log(`   • Filter image    : ${(fuseMatcher.binaryBytes / (1024 * 1024)).toFixed(2)} MB (18.0 bits/rule)`);
console.log(`   • WASM cold init  : ${loadMs} ms`);
console.log(`   • Lookups run     : ${ITERATIONS.toLocaleString()} (${blockedCount.toLocaleString()} blocked)`);
console.log(`   • Total time      : ${elapsedMs.toFixed(2)} ms`);
console.log(`   • Avg latency     : ${usPerLookup.toFixed(3)} µs / query (${(usPerLookup / 1000).toFixed(5)} ms)`);
console.log(`   • Throughput      : ${qps.toLocaleString()} queries/sec (single thread)`);
