import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { checkDomain } from "../src/hash.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const tLoad0 = performance.now();
const rawBuf = fs.readFileSync(path.join(ROOT, "src", "data", "blocklist.bin"));
const aligned = new Uint8Array(rawBuf.length);
aligned.set(rawBuf);
const blockIndex = new BigUint64Array(aligned.buffer);
const loadMs = (performance.now() - tLoad0).toFixed(3);

const sampleDomains = [
  "ads.doubleclick.net",
  "pagead2.googlesyndication.com",
  "telemetry.microsoft.com",
  "ads.tiktok.com",
  "pixel.facebook.com",
  "google.com",
  "github.com",
  "apple.com",
  "api.openai.com",
  "cdn.netflix.com",
];

const ITERATIONS = 100_000;

// Warmup JIT
for (let i = 0; i < 5_000; i++) {
  checkDomain(sampleDomains[i % sampleDomains.length], blockIndex);
}

const t0 = performance.now();
let blockedCount = 0;
for (let i = 0; i < ITERATIONS; i++) {
  if (checkDomain(sampleDomains[i % sampleDomains.length], blockIndex).blocked) {
    blockedCount++;
  }
}
const elapsedMs = performance.now() - t0;
const usPerLookup = (elapsedMs * 1000) / ITERATIONS;
const qps = Math.round(ITERATIONS / (elapsedMs / 1000));

console.log("⚡ QuickAD Zero-Copy Engine Benchmark");
console.log(`   • Indexed domains : ${blockIndex.length.toLocaleString()}`);
console.log(`   • Index view init : ${loadMs} ms (zero-copy BigUint64Array)`);
console.log(`   • Lookups run     : ${ITERATIONS.toLocaleString()} (${blockedCount.toLocaleString()} blocked)`);
console.log(`   • Total time      : ${elapsedMs.toFixed(2)} ms`);
console.log(`   • Avg latency     : ${usPerLookup.toFixed(3)} µs / query (${(usPerLookup / 1000).toFixed(5)} ms)`);
console.log(`   • Throughput      : ${qps.toLocaleString()} queries/sec (single thread)`);
