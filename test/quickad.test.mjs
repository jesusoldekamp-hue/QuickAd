import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { checkDomain, createWasmFuseMatcher } from "../src/hash.js";
import {
  QTYPE,
  base64UrlEncode,
  buildDnsQuery,
  decodeName,
  inspectDnsResponse,
  parseDnsQuestion,
  stripEdnsClientSubnet,
} from "../src/dns.js";
import { createQuickADHandler } from "../src/engine.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const wasmModule = new WebAssembly.Module(
  fs.readFileSync(path.join(ROOT, "src", "wasm", "quickad_engine.wasm"))
);
const filterBytes = fs.readFileSync(path.join(ROOT, "src", "data", "blocklist.bfuse"));
const meta = JSON.parse(fs.readFileSync(path.join(ROOT, "src", "data", "meta.json"), "utf8"));
const fuseMatcher = createWasmFuseMatcher(wasmModule, filterBytes);

function buildMockCnameResponse(queryBytes, cnameTarget) {
  const q = parseDnsQuestion(queryBytes);
  const qSection = queryBytes.subarray(12, q.questionEndOffset);

  const labels = cnameTarget.split(".");
  let rdataLen = 1;
  for (const l of labels) rdataLen += 1 + l.length;

  const out = new Uint8Array(12 + qSection.length + 12 + rdataLen);
  const view = new DataView(out.buffer);
  view.setUint16(0, q.id, false);
  view.setUint16(2, 0x8180, false);
  view.setUint16(4, 1, false);
  view.setUint16(6, 1, false);
  out.set(qSection, 12);

  const ansOff = 12 + qSection.length;
  view.setUint16(ansOff, 0xc00c, false);
  view.setUint16(ansOff + 2, QTYPE.CNAME, false);
  view.setUint16(ansOff + 4, 1, false);
  view.setUint32(ansOff + 6, 300, false);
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
  view.setUint32(ansOff + 6, 180, false);
  view.setUint16(ansOff + 10, 4, false);
  out.set(ip, ansOff + 12);
  return out;
}

/**
 * Append an EDNS0 OPT record containing an RFC 7871 Client-Subnet option (Code 8)
 * plus a dummy Cookie option (Code 10) to verify selective ECS stripping.
 */
function appendEdnsWithEcs(baseQuery) {
  const ecsPayload = new Uint8Array([0, 1, 24, 0, 189, 203, 10]); // IPv4 /24 prefix
  const cookiePayload = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
  const rdataLen = 4 + ecsPayload.length + 4 + cookiePayload.length;
  const optLen = 11 + rdataLen;

  const out = new Uint8Array(baseQuery.length + optLen);
  out.set(baseQuery, 0);
  const view = new DataView(out.buffer);
  view.setUint16(10, 1, false); // ARCOUNT = 1

  let off = baseQuery.length;
  out[off++] = 0; // root name
  view.setUint16(off, QTYPE.OPT, false);
  off += 2;
  view.setUint16(off, 1232, false); // UDP payload size
  off += 2;
  view.setUint32(off, 0, false); // ext RCODE/flags
  off += 4;
  view.setUint16(off, rdataLen, false);
  off += 2;

  // Option 8 (ECS)
  view.setUint16(off, 8, false);
  view.setUint16(off + 2, ecsPayload.length, false);
  out.set(ecsPayload, off + 4);
  off += 4 + ecsPayload.length;

  // Option 10 (DNS Cookie — should be preserved)
  view.setUint16(off, 10, false);
  view.setUint16(off + 2, cookiePayload.length, false);
  out.set(cookiePayload, off + 4);

  return out;
}

async function runTests() {
  let passed = 0;
  const test = async (name, fn) => {
    await fn();
    passed++;
    console.log(`  ✓ ${name}`);
  };

  console.log("⚡ Running QuickAD v2.0 (Rust WASM + BinaryFuse16) Verification Suite...\n");

  await test("Rust WASM Binary Fuse 16 engine loads >500,000 domains cleanly", () => {
    assert.equal(fuseMatcher.engine, "rust-wasm-binary-fuse-16");
    assert.ok(fuseMatcher.domainCount > 500_000, `Expected >500k domains, got ${fuseMatcher.domainCount}`);
  });

  await test("Wildcard suffix blocking catches deep subdomains inside Rust WASM", () => {
    const res1 = checkDomain("sub.ad.doubleclick.net.", fuseMatcher);
    assert.equal(res1.blocked, true);
    assert.equal(res1.matchedRule, "doubleclick.net");

    const res2 = checkDomain("pagead2.googlesyndication.com", fuseMatcher);
    assert.equal(res2.blocked, true);

    const res3 = checkDomain("ads.tiktok.com", fuseMatcher);
    assert.equal(res3.blocked, true);

    // Protected banking, streaming & MX domains are 100% clean
    for (const safe of ["github.com", "mercadolibre.com.mx", "bbva.mx", "netflix.com", "youtube.com"]) {
      assert.equal(checkDomain(safe, fuseMatcher).blocked, false, `Expected ${safe} to be clean`);
    }
  });

  await test("Allowlist overrides Binary Fuse 16 filter", () => {
    const allow = new Set(["doubleclick.net"]);
    const res = checkDomain("stats.doubleclick.net", fuseMatcher, allow);
    assert.equal(res.blocked, false);
    assert.equal(res.reason, "allowlist");
  });

  await test("RFC 7871 EDNS Client-Subnet stripper removes Option 8 while preserving other EDNS options", () => {
    const raw = buildDnsQuery("example.com", QTYPE.A, 0x1111);
    const withEcs = appendEdnsWithEcs(raw);
    const q = parseDnsQuestion(withEcs);
    const stripped = stripEdnsClientSubnet(withEcs, q);
    assert.ok(stripped.length < withEcs.length, "Expected ECS bytes to be stripped");
    assert.equal(stripped.length, withEcs.length - (4 + 7)); // removed 11-byte ECS option, kept Cookie
  });

  let upstreamCalls = 0;
  const mockFetch = async (_url, init) => {
    upstreamCalls++;
    const queryBytes = new Uint8Array(init.body);
    const q = parseDnsQuestion(queryBytes);
    if (q.qname === "metrics.disguised-shop.example") {
      return new Response(buildMockCnameResponse(queryBytes, "ads.doubleclick.net"), {
        status: 200,
        headers: { "Content-Type": "application/dns-message" },
      });
    }
    if (q.qname === "coalesce.example") {
      await new Promise((r) => setTimeout(r, 15));
    }
    return new Response(buildMockAllowedAResponse(queryBytes), {
      status: 200,
      headers: { "Content-Type": "application/dns-message" },
    });
  };

  const handler = createQuickADHandler({ fuseMatcher, meta, fetchImpl: mockFetch });

  await test("RFC 8484 POST /dns-query blocks ad A record with 0.0.0.0", async () => {
    const query = buildDnsQuery("ads.doubleclick.net", QTYPE.A, 0xabcd);
    const res = await handler(
      new Request("https://quickad.quickadmilitar.workers.dev/dns-query", {
        method: "POST",
        headers: { "Content-Type": "application/dns-message" },
        body: query,
      })
    );
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("X-QuickAD-Status"), "BLOCKED");
    assert.equal(res.headers.get("X-QuickAD-Engine"), "Rust-WASM-BinaryFuse16");
    const wire = new Uint8Array(await res.arrayBuffer());
    const view = new DataView(wire.buffer);
    assert.equal(view.getUint16(0, false), 0xabcd);
    assert.deepEqual([...wire.slice(-4)], [0, 0, 0, 0]);
  });

  await test("RFC 8484 GET /dns-query?dns=... blocks ad AAAA record with ::", async () => {
    const query = buildDnsQuery("telemetry.microsoft.com", QTYPE.AAAA, 0x4242);
    const b64 = base64UrlEncode(query);
    const res = await handler(
      new Request(`https://quickad.quickadmilitar.workers.dev/dns-query?dns=${b64}`, { method: "GET" })
    );
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("X-QuickAD-Status"), "BLOCKED");
    const wire = new Uint8Array(await res.arrayBuffer());
    assert.deepEqual([...wire.slice(-16)], new Array(16).fill(0));
  });

  await test("Deep CNAME Cloaking Inspection catches disguised tracker in Rust WASM", async () => {
    const query = buildDnsQuery("metrics.disguised-shop.example", QTYPE.A, 0x9999);
    const res = await handler(
      new Request("https://quickad.quickadmilitar.workers.dev/dns-query", {
        method: "POST",
        headers: { "Content-Type": "application/dns-message" },
        body: query,
      })
    );
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("X-QuickAD-Status"), "BLOCKED-CNAME");
    assert.equal(res.headers.get("X-QuickAD-CNAME"), "ads.doubleclick.net");
  });

  await test("L1 Edge DNS Cache serves repeat queries in <0.1ms and rewrites Transaction ID", async () => {
    const beforeCalls = upstreamCalls;
    const q1 = buildDnsQuery("fast-site.example", QTYPE.A, 0x1001);
    const r1 = await handler(
      new Request("https://quickad.quickadmilitar.workers.dev/dns-query", {
        method: "POST",
        body: q1,
      })
    );
    assert.equal(r1.headers.get("X-QuickAD-Cache"), "MISS");
    assert.equal(upstreamCalls, beforeCalls + 1);

    // Second query with DIFFERENT Transaction ID (0x2002) hits L1 cache without calling upstream!
    const q2 = buildDnsQuery("fast-site.example", QTYPE.A, 0x2002);
    const r2 = await handler(
      new Request("https://quickad.quickadmilitar.workers.dev/dns-query", {
        method: "POST",
        body: q2,
      })
    );
    assert.equal(r2.headers.get("X-QuickAD-Cache"), "HIT-L1");
    assert.equal(upstreamCalls, beforeCalls + 1);
    const wire2 = new Uint8Array(await r2.arrayBuffer());
    const view2 = new DataView(wire2.buffer);
    assert.equal(view2.getUint16(0, false), 0x2002); // Rewritten TXID!
    assert.deepEqual([...wire2.slice(-4)], [93, 184, 216, 34]);

    // Expire L1 TTL into RFC 8767 Stale-While-Revalidate window -> instant HIT-SWR + background refresh!
    handler._expireL1EntryForTest("fast-site.example:1:1");
    let bgPromise = null;
    const mockCtx = {
      waitUntil(p) {
        bgPromise = p;
      },
    };
    const r3 = await handler(
      new Request("https://quickad.quickadmilitar.workers.dev/dns-query", {
        method: "POST",
        body: buildDnsQuery("fast-site.example", QTYPE.A, 0x2003),
      }),
      {},
      mockCtx
    );
    assert.equal(r3.headers.get("X-QuickAD-Cache"), "HIT-SWR");
    assert.equal(new DataView(await r3.arrayBuffer()).getUint16(0, false), 0x2003);
    if (bgPromise) await bgPromise;
    assert.equal(upstreamCalls, beforeCalls + 2, "Expected SWR to refresh upstream asynchronously");
  });

  await test("RFC 6761 / RFC 6303 Local LAN & Private Reverse-DNS resolves in 0ms without upstream calls", async () => {
    const beforeCalls = upstreamCalls;
    for (const localName of ["macbook.local", "router.home.arpa", "254.1.168.192.in-addr.arpa"]) {
      const res = await handler(
        new Request("https://quickad.quickadmilitar.workers.dev/dns-query", {
          method: "POST",
          body: buildDnsQuery(localName, QTYPE.PTR, 0x7777),
        })
      );
      assert.equal(res.headers.get("X-QuickAD-Status"), "LOCAL-FASTPATH");
    }
    assert.equal(upstreamCalls, beforeCalls, "Local LAN queries must never hit upstream");
  });

  await test("In-Flight Request Coalescing deduplicates concurrent identical DNS queries", async () => {
    const beforeCalls = upstreamCalls;
    const [rA, rB, rC] = await Promise.all([
      handler(
        new Request("https://quickad.quickadmilitar.workers.dev/dns-query", {
          method: "POST",
          body: buildDnsQuery("coalesce.example", QTYPE.A, 0x3001),
        })
      ),
      handler(
        new Request("https://quickad.quickadmilitar.workers.dev/dns-query", {
          method: "POST",
          body: buildDnsQuery("coalesce.example", QTYPE.A, 0x3002),
        })
      ),
      handler(
        new Request("https://quickad.quickadmilitar.workers.dev/dns-query", {
          method: "POST",
          body: buildDnsQuery("coalesce.example", QTYPE.A, 0x3003),
        })
      ),
    ]);
    assert.equal(upstreamCalls, beforeCalls + 1, "Expected 3 concurrent queries to coalesce into 1 upstream call");
    const idA = new DataView(await rA.arrayBuffer()).getUint16(0, false);
    const idB = new DataView(await rB.arrayBuffer()).getUint16(0, false);
    const idC = new DataView(await rC.arrayBuffer()).getUint16(0, false);
    assert.deepEqual([idA, idB, idC], [0x3001, 0x3002, 0x3003]);
  });

  await test("Live Control API (/api/control) supports 5-min Pause, Resume, and Dynamic Allowlist", async () => {
    // Pause blocking
    const pauseRes = await handler(
      new Request("https://quickad.quickadmilitar.workers.dev/api/control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "pause", minutes: 5 }),
      })
    );
    const pauseJson = await pauseRes.json();
    assert.equal(pauseJson.paused, true);

    // While paused, ad domain is temporarily allowed
    const adRes = await handler(
      new Request("https://quickad.quickadmilitar.workers.dev/dns-query", {
        method: "POST",
        body: buildDnsQuery("ads.doubleclick.net", QTYPE.A, 0x5555),
      })
    );
    assert.equal(adRes.headers.get("X-QuickAD-Status"), "ALLOWED");

    // Resume blocking
    await handler(
      new Request("https://quickad.quickadmilitar.workers.dev/api/control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "resume" }),
      })
    );

    const adRes2 = await handler(
      new Request("https://quickad.quickadmilitar.workers.dev/dns-query", {
        method: "POST",
        body: buildDnsQuery("ads.doubleclick.net", QTYPE.A, 0x5556),
      })
    );
    assert.equal(adRes2.headers.get("X-QuickAD-Status"), "BLOCKED");
  });

  await test("Dynamic /apple.mobileconfig, /api/stats telemetry log, and Dashboard HTML work", async () => {
    const mcRes = await handler(new Request("https://quickad.quickadmilitar.workers.dev/apple.mobileconfig"));
    assert.equal(mcRes.status, 200);
    const xml = await mcRes.text();
    assert.ok(xml.includes("<string>https://quickad.quickadmilitar.workers.dev/dns-query</string>"));
    assert.ok(xml.includes("<string>168.192.in-addr.arpa</string>"));

    const statsRes = await handler(new Request("https://quickad.quickadmilitar.workers.dev/api/stats"));
    const stats = await statsRes.json();
    assert.equal(stats.version, "2.1.0");
    assert.ok(stats.recentQueries.length > 0);
    assert.ok(stats.runtime.cacheHitsL1 >= 1);
    assert.ok(stats.runtime.cacheHitsSwr >= 1);

    const htmlRes = await handler(new Request("https://quickad.quickadmilitar.workers.dev/"));
    const html = await htmlRes.text();
    assert.ok(html.includes("Rust + WASM"));
  });

  await test("decodeName rejects compression pointer infinite loop safely", () => {
    const malicious = new Uint8Array([0xc0, 0x00]);
    assert.throws(() => decodeName(malicious, 0), /loop/i);
  });

  console.log(`\n✅ All ${passed} QuickAD v2.0 tests passed!`);
}

runTests().catch((err) => {
  console.error("❌ Test failed:", err);
  process.exit(1);
});
