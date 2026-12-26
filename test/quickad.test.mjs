import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { checkDomain, fnv1a64 } from "../src/hash.js";
import {
  QTYPE,
  base64UrlEncode,
  buildDnsQuery,
  decodeName,
  inspectDnsResponse,
  parseDnsQuestion,
} from "../src/dns.js";
import { createQuickADHandler } from "../src/engine.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const rawBuf = fs.readFileSync(path.join(ROOT, "src", "data", "blocklist.bin"));
const aligned = new Uint8Array(rawBuf.length);
aligned.set(rawBuf);
const blockIndex = new BigUint64Array(aligned.buffer);
const meta = JSON.parse(fs.readFileSync(path.join(ROOT, "src", "data", "meta.json"), "utf8"));

/**
 * Helper to craft a synthetic upstream DNS response containing a CNAME record
 * pointing to `cnameTarget` (to verify Deep CNAME Cloaking protection).
 */
function buildMockCnameResponse(queryBytes, cnameTarget) {
  const q = parseDnsQuestion(queryBytes);
  const qSection = queryBytes.subarray(12, q.questionEndOffset);

  const labels = cnameTarget.split(".");
  let rdataLen = 1;
  for (const l of labels) rdataLen += 1 + l.length;

  const out = new Uint8Array(12 + qSection.length + 12 + rdataLen);
  const view = new DataView(out.buffer);
  view.setUint16(0, q.id, false);
  view.setUint16(2, 0x8180, false); // QR=1, RD=1, RA=1, NOERROR
  view.setUint16(4, 1, false); // QDCOUNT
  view.setUint16(6, 1, false); // ANCOUNT
  out.set(qSection, 12);

  const ansOff = 12 + qSection.length;
  view.setUint16(ansOff, 0xc00c, false); // pointer to question name
  view.setUint16(ansOff + 2, QTYPE.CNAME, false);
  view.setUint16(ansOff + 4, 1, false); // IN
  view.setUint32(ansOff + 6, 300, false); // TTL
  view.setUint16(ansOff + 10, rdataLen, false);

  let off = ansOff + 12;
  for (const l of labels) {
    out[off++] = l.length;
    for (let i = 0; i < l.length; i++) out[off++] = l.charCodeAt(i);
  }
  out[off] = 0;
  return out;
}

function buildMockAllowedAResponse(queryBytes, ip = [93, 184, 216, 34]) {
  const q = parseDnsQuestion(queryBytes);
  const qSection = queryBytes.subarray(12, q.questionEndOffset);
  const out = new Uint8Array(12 + qSection.length + 16);
  const view = new DataView(out.buffer);
  view.setUint16(0, q.id, false);
  view.setUint16(2, 0x8180, false);
  view.setUint16(4, 1, false);
  view.setUint16(6, 1, false);
  out.set(qSection, 12);

  const ansOff = 12 + qSection.length;
  view.setUint16(ansOff, 0xc00c, false);
  view.setUint16(ansOff + 2, QTYPE.A, false);
  view.setUint16(ansOff + 4, 1, false);
  view.setUint32(ansOff + 6, 120, false);
  view.setUint16(ansOff + 10, 4, false);
  out.set(ip, ansOff + 12);
  return out;
}

async function runTests() {
  let passed = 0;
  const test = async (name, fn) => {
    await fn();
    passed++;
    console.log(`  ✓ ${name}`);
  };

  console.log("⚡ Running QuickAD Verification Suite...\n");

  await test("Binary index is loaded, populated (>200k domains), and strictly sorted", () => {
    assert.ok(blockIndex.length > 200_000, `Expected >200k domains, got ${blockIndex.length}`);
    for (let i = 1; i < blockIndex.length; i++) {
      assert.ok(blockIndex[i] > blockIndex[i - 1], `Index not strictly sorted at ${i}`);
    }
    assert.equal(fnv1a64("doubleclick.net"), fnv1a64("doubleclick.net"));
  });

  await test("Wildcard suffix blocking catches deep subdomains of ad/tracker networks", () => {
    const res1 = checkDomain("sub.ad.doubleclick.net.", blockIndex);
    assert.equal(res1.blocked, true);
    assert.equal(res1.matchedRule, "doubleclick.net");

    const res2 = checkDomain("pagead2.googlesyndication.com", blockIndex);
    assert.equal(res2.blocked, true);

    const res3 = checkDomain("ads.tiktok.com", blockIndex);
    assert.equal(res3.blocked, true);

    const clean = checkDomain("github.com", blockIndex);
    assert.equal(clean.blocked, false);
  });

  await test("Allowlist overrides blocklist cleanly", () => {
    const allow = new Set(["doubleclick.net"]);
    const res = checkDomain("stats.doubleclick.net", blockIndex, allow);
    assert.equal(res.blocked, false);
    assert.equal(res.reason, "allowlist");
  });

  // Mock upstream fetch for deterministic DoH + CNAME cloaking tests
  const mockFetch = async (_url, init) => {
    const queryBytes = new Uint8Array(init.body);
    const q = parseDnsQuestion(queryBytes);
    if (q.qname === "metrics.disguised-shop.example") {
      return new Response(buildMockCnameResponse(queryBytes, "ads.doubleclick.net"), {
        status: 200,
        headers: { "Content-Type": "application/dns-message" },
      });
    }
    return new Response(buildMockAllowedAResponse(queryBytes), {
      status: 200,
      headers: { "Content-Type": "application/dns-message" },
    });
  };

  const handler = createQuickADHandler({ blockIndex, meta, fetchImpl: mockFetch });

  await test("RFC 8484 POST /dns-query blocks ad A record with 0.0.0.0", async () => {
    const query = buildDnsQuery("ads.doubleclick.net", QTYPE.A, 0xabcd);
    const res = await handler(
      new Request("https://quickad.example.workers.dev/dns-query", {
        method: "POST",
        headers: { "Content-Type": "application/dns-message" },
        body: query,
      })
    );
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("X-QuickAD-Status"), "BLOCKED");
    const wire = new Uint8Array(await res.arrayBuffer());
    const view = new DataView(wire.buffer);
    assert.equal(view.getUint16(0, false), 0xabcd); // preserved Transaction ID
    assert.equal(view.getUint16(6, false), 1); // ANCOUNT=1
    // Last 4 bytes must be 0.0.0.0
    assert.deepEqual([...wire.slice(-4)], [0, 0, 0, 0]);
  });

  await test("RFC 8484 GET /dns-query?dns=... blocks ad AAAA record with ::", async () => {
    const query = buildDnsQuery("telemetry.microsoft.com", QTYPE.AAAA, 0x4242);
    const b64 = base64UrlEncode(query);
    const res = await handler(
      new Request(`https://quickad.example.workers.dev/dns-query?dns=${b64}`, { method: "GET" })
    );
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("X-QuickAD-Status"), "BLOCKED");
    const wire = new Uint8Array(await res.arrayBuffer());
    assert.deepEqual([...wire.slice(-16)], new Array(16).fill(0));
  });

  await test("Deep CNAME Cloaking Inspection catches disguised first-party tracker", async () => {
    const query = buildDnsQuery("metrics.disguised-shop.example", QTYPE.A, 0x9999);
    const res = await handler(
      new Request("https://quickad.example.workers.dev/dns-query", {
        method: "POST",
        headers: { "Content-Type": "application/dns-message" },
        body: query,
      })
    );
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("X-QuickAD-Status"), "BLOCKED-CNAME");
    assert.equal(res.headers.get("X-QuickAD-CNAME"), "ads.doubleclick.net");
    const wire = new Uint8Array(await res.arrayBuffer());
    assert.deepEqual([...wire.slice(-4)], [0, 0, 0, 0]);
  });

  await test("Clean domains pass through upstream with valid DNS wire response", async () => {
    const query = buildDnsQuery("example.com", QTYPE.A, 0x2222);
    const res = await handler(
      new Request("https://quickad.example.workers.dev/dns-query", {
        method: "POST",
        headers: { "Content-Type": "application/dns-message" },
        body: query,
      })
    );
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("X-QuickAD-Status"), "ALLOWED");
    const wire = new Uint8Array(await res.arrayBuffer());
    const inspected = inspectDnsResponse(wire);
    assert.equal(inspected.answerCount, 1);
    assert.deepEqual([...wire.slice(-4)], [93, 184, 216, 34]);
  });

  await test("Dynamic /apple.mobileconfig generates valid macOS/iOS DoH profile", async () => {
    const res = await handler(new Request("https://quickad.myuser.workers.dev/apple.mobileconfig"));
    assert.equal(res.status, 200);
    assert.match(res.headers.get("Content-Type"), /x-apple-aspen-config/);
    const xml = await res.text();
    assert.ok(xml.includes("<string>https://quickad.myuser.workers.dev/dns-query</string>"));
    assert.ok(xml.includes("com.apple.dnsSettings.managed"));
  });

  await test("Live API (/api/check, /api/stats) and Dashboard HTML (/) work", async () => {
    const checkRes = await handler(
      new Request("https://quickad.myuser.workers.dev/api/check?domain=metrics.disguised-shop.example&live=true")
    );
    const checkJson = await checkRes.json();
    assert.equal(checkJson.blocked, true);
    assert.equal(checkJson.status, "BLOCKED-CNAME");
    assert.deepEqual(checkJson.cnameChain, ["ads.doubleclick.net"]);

    const statsRes = await handler(new Request("https://quickad.myuser.workers.dev/api/stats"));
    const statsJson = await statsRes.json();
    assert.equal(statsJson.service, "QuickAD");
    assert.equal(statsJson.runtime.blockedCname, 1);

    const htmlRes = await handler(new Request("https://quickad.myuser.workers.dev/"));
    const html = await htmlRes.text();
    assert.equal(htmlRes.status, 200);
    assert.ok(html.includes("<title>QuickAD"));
    assert.ok(html.includes("https://quickad.myuser.workers.dev/dns-query"));
  });

  await test("decodeName rejects compression pointer infinite loop safely", () => {
    const malicious = new Uint8Array([0xc0, 0x00]); // points to itself
    assert.throws(() => decodeName(malicious, 0), /loop/i);
  });

  console.log(`\n✅ All ${passed} QuickAD tests passed!`);
}

runTests().catch((err) => {
  console.error("❌ Test failed:", err);
  process.exit(1);
});
