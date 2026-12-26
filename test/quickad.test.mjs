import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { checkDomain, createWasmFuseMatcher } from "../src/hash.js";
import { buildExactIndexBuffer, createExactIndex } from "../src/exact.js";
import {
  QTYPE,
  base64UrlEncode,
  buildDnsQuery,
  decodeName,
  inspectDnsResponse,
  parseDnsQuestion,
  stripEdnsClientSubnet,
} from "../src/dns.js";
import { createQuickADResolver } from "../src/engine.js";
import { createQuickADAdminHandler } from "../src/admin.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const wasmModule = new WebAssembly.Module(
  fs.readFileSync(path.join(ROOT, "src", "wasm", "quickad_engine.wasm"))
);
const filterBytes = fs.readFileSync(path.join(ROOT, "src", "data", "blocklist.bfuse"));
const exactBytes = fs.readFileSync(path.join(ROOT, "src", "data", "blocklist.exact"));
const meta = JSON.parse(fs.readFileSync(path.join(ROOT, "src", "data", "meta.json"), "utf8"));
const fuseMatcher = createWasmFuseMatcher(wasmModule, filterBytes);
const exactIndex = createExactIndex(exactBytes);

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

function buildMockAllowedAResponse(queryBytes, ip = [93, 184, 216, 34], ttl = 180) {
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
  view.setUint32(ansOff + 6, ttl, false);
  view.setUint16(ansOff + 10, 4, false);
  out.set(ip, ansOff + 12);
  return out;
}

function buildMockNxdomainWithSoa(queryBytes, soaMinimum = 75) {
  const q = parseDnsQuestion(queryBytes);
  const qSection = queryBytes.subarray(12, q.questionEndOffset);

  // Minimal SOA in Authority section: root owner (0x00) + type 6 + class 1 + ttl 90 + rdlen 22 (mname=0, rname=0, 5*u32)
  const soaRecordLen = 1 + 10 + 22;
  const out = new Uint8Array(12 + qSection.length + soaRecordLen);
  const view = new DataView(out.buffer);
  view.setUint16(0, q.id, false);
  view.setUint16(2, 0x8183, false); // RCODE=3 NXDOMAIN
  view.setUint16(4, 1, false); // QDCOUNT=1
  view.setUint16(6, 0, false); // ANCOUNT=0
  view.setUint16(8, 1, false); // NSCOUNT=1
  out.set(qSection, 12);

  let off = 12 + qSection.length;
  out[off++] = 0; // root owner
  view.setUint16(off, QTYPE.SOA, false);
  off += 2;
  view.setUint16(off, 1, false);
  off += 2;
  view.setUint32(off, 90, false); // RR TTL=90
  off += 4;
  view.setUint16(off, 22, false); // RDLENGTH=22
  off += 2;
  out[off++] = 0; // MNAME = .
  out[off++] = 0; // RNAME = .
  view.setUint32(off, 1, false); // SERIAL
  view.setUint32(off + 4, 3600, false); // REFRESH
  view.setUint32(off + 8, 600, false); // RETRY
  view.setUint32(off + 12, 86400, false); // EXPIRE
  view.setUint32(off + 16, soaMinimum, false); // MINIMUM
  return out;
}

function appendEdnsWithEcs(baseQuery) {
  const ecsPayload = new Uint8Array([0, 1, 24, 0, 189, 203, 10]);
  const cookiePayload = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
  const rdataLen = 4 + ecsPayload.length + 4 + cookiePayload.length;
  const optLen = 11 + rdataLen;

  const out = new Uint8Array(baseQuery.length + optLen);
  out.set(baseQuery, 0);
  const view = new DataView(out.buffer);
  view.setUint16(10, 1, false);

  let off = baseQuery.length;
  out[off++] = 0;
  view.setUint16(off, QTYPE.OPT, false);
  off += 2;
  view.setUint16(off, 1232, false);
  off += 2;
  view.setUint32(off, 0, false);
  off += 4;
  view.setUint16(off, rdataLen, false);
  off += 2;

  view.setUint16(off, 8, false);
  view.setUint16(off + 2, ecsPayload.length, false);
  out.set(ecsPayload, off + 4);
  off += 4 + ecsPayload.length;

  view.setUint16(off, 10, false);
  view.setUint16(off + 2, cookiePayload.length, false);
  out.set(cookiePayload, off + 4);
  return out;
}

function createMockKv() {
  const map = new Map();
  return {
    async get(key, type) {
      const val = map.get(key);
      if (val === undefined) return null;
      return type === "json" ? JSON.parse(val) : val;
    },
    async put(key, val) {
      map.set(key, String(val));
    },
  };
}

async function runTests() {
  let passed = 0;
  const test = async (name, fn) => {
    await fn();
    passed++;
    console.log(`  ✓ ${name}`);
  };

  console.log("⚡ Running QuickAD v3.0 (Privacy + Exact QADX + Prefetch/Fallback) Verification Suite...\n");

  await test("Stage 1 (BinaryFuse16) + Stage 2 (QADX Exact) load >500k domains cleanly", () => {
    assert.equal(fuseMatcher.engine, "rust-wasm-binary-fuse-16");
    assert.equal(exactIndex.format, "QADX-v1");
    assert.ok(fuseMatcher.domainCount > 500_000);
    assert.ok(exactIndex.domainCount > 500_000);
    assert.equal(exactIndex.has("doubleclick.net"), true);
    assert.equal(exactIndex.has("google.com"), false);
  });

  await test("Stage 2 QADX rejects real BinaryFuse16 false positives AND preserves parent wildcard blocking", () => {
    // 1. Construct a synthetic Stage-1 matcher that deliberately triggers a false positive on `fp.doubleclick.net` and `fp.safe-bank.mx`
    const syntheticExact = createExactIndex(
      buildExactIndexBuffer(["doubleclick.net", "ads.example.net"]).buffer
    );
    const collidingFuse = {
      lookup(d) {
        if (d === "fp.safe-bank.mx") return "fp.safe-bank.mx";
        if (d === "fp.doubleclick.net") return "fp.doubleclick.net";
        if (d === "doubleclick.net") return "doubleclick.net";
        return null;
      },
    };

    let rejectedCount = 0;
    const hooks = { onFalsePositiveRejected: () => rejectedCount++ };

    // False positive on safe domain is REJECTED by Stage 2 -> ALLOWED!
    const safeRes = checkDomain("fp.safe-bank.mx", collidingFuse, null, null, syntheticExact, hooks);
    assert.equal(safeRes.blocked, false);
    assert.equal(rejectedCount, 1);

    // False positive on child label of a blocked parent continues walking suffixes -> STILL BLOCKED on parent!
    const parentRes = checkDomain("fp.doubleclick.net", collidingFuse, null, null, syntheticExact, hooks);
    assert.equal(parentRes.blocked, true);
    assert.equal(parentRes.matchedRule, "doubleclick.net");
    assert.equal(parentRes.exactVerified, true);
    assert.equal(rejectedCount, 2);

    // 2. Find at least one REAL BinaryFuse16 collision against the real 520k filter and prove QADX rejects it!
    let realFuseFp = null;
    for (let i = 0; i < 400_000; i++) {
      const cand = `fp-probe-${i}-unseen-mx.invalid`;
      if (fuseMatcher.lookup(cand) !== null) {
        realFuseFp = cand;
        break;
      }
    }
    assert.ok(realFuseFp, "Expected to find a real 1/65536 BinaryFuse16 collision within 400k probes");
    assert.equal(checkDomain(realFuseFp, fuseMatcher, null, null, null).blocked, true, "Stage 1 alone would falsely block");
    const verified = checkDomain(realFuseFp, fuseMatcher, null, null, exactIndex);
    assert.equal(verified.blocked, false, `Stage 2 QADX must reject real BinaryFuse16 FP (${realFuseFp})`);
  });

  await test("Wildcard suffix blocking catches deep subdomains with exact verification", () => {
    const res1 = checkDomain("sub.ad.doubleclick.net.", fuseMatcher, null, null, exactIndex);
    assert.equal(res1.blocked, true);
    assert.equal(res1.matchedRule, "doubleclick.net");
    assert.equal(res1.exactVerified, true);

    for (const safe of ["github.com", "mercadolibre.com.mx", "bbva.mx", "netflix.com", "youtube.com"]) {
      assert.equal(checkDomain(safe, fuseMatcher, null, null, exactIndex).blocked, false);
    }
  });

  await test("RFC 7871 EDNS Client-Subnet stripper removes Option 8 while preserving other EDNS options", () => {
    const raw = buildDnsQuery("example.com", QTYPE.A, 0x1111);
    const withEcs = appendEdnsWithEcs(raw);
    const q = parseDnsQuestion(withEcs);
    const stripped = stripEdnsClientSubnet(withEcs, q);
    assert.equal(stripped.length, withEcs.length - 11);
  });

  await test("RFC 2308 SOA minimum TTL parser extracts negative cache TTL safely", () => {
    const q = buildDnsQuery("nonexistent.example", QTYPE.A, 0x2222);
    const nx = buildMockNxdomainWithSoa(q, 75);
    const inspected = inspectDnsResponse(nx);
    assert.equal(inspected.rcode, 3);
    assert.equal(inspected.negativeTtl, 75);
  });

  // Stateful mock upstream for resolver & admin integration tests
  let upstreamCalls = 0;
  let primaryBehavior = "ok"; // "ok" | "fail" | "slow" | "all-fail"
  const callsByHost = {};

  const mockFetch = async (url, init) => {
    upstreamCalls++;
    const host = new URL(url).hostname;
    callsByHost[host] = (callsByHost[host] || 0) + 1;
    const isPrimary = host === "cloudflare-dns.com";

    if (primaryBehavior === "all-fail") {
      return new Response("down", { status: 503 });
    }
    if (isPrimary && primaryBehavior === "fail") {
      return new Response("upstream failure", { status: 502 });
    }
    if (isPrimary && primaryBehavior === "slow") {
      await new Promise((resolve, reject) => {
        const t = setTimeout(resolve, 400);
        init?.signal?.addEventListener("abort", () => {
          clearTimeout(t);
          reject(new Error("aborted"));
        });
      });
    }

    const queryBytes = new Uint8Array(init.body);
    const q = parseDnsQuestion(queryBytes);
    if (q.qname === "metrics.disguised-shop.example") {
      return new Response(buildMockCnameResponse(queryBytes, "ads.doubleclick.net"), {
        status: 200,
        headers: { "Content-Type": "application/dns-message" },
      });
    }
    if (q.qname === "missing-host.example") {
      return new Response(buildMockNxdomainWithSoa(queryBytes, 60), {
        status: 200,
        headers: { "Content-Type": "application/dns-message" },
      });
    }
    if (q.qname === "coalesce.example") {
      await new Promise((r) => setTimeout(r, 20));
    }
    return new Response(buildMockAllowedAResponse(queryBytes), {
      status: 200,
      headers: { "Content-Type": "application/dns-message" },
    });
  };

  const mockKv = createMockKv();
  const resolver = createQuickADResolver({ fuseMatcher, exactIndex, meta, fetchImpl: mockFetch });
  const resolverEnv = {
    QUICKAD_CONTROL: mockKv,
    UPSTREAM_DOH: "https://cloudflare-dns.com/dns-query",
    FALLBACK_DOH: "https://dns.google/dns-query,https://dns.quad9.net/dns-query",
    HEDGE_DELAY_MS: "50",
    UPSTREAM_TIMEOUT_MS: "1000",
    PREFETCH_COMPANION: "true",
    ADMIN_URL: "https://quickad-admin.quickadmilitar.workers.dev",
  };
  const adminEnv = {
    ADMIN_TOKEN: "super-secure-quickad-admin-token-2026",
    QUICKAD_CONTROL: mockKv,
    RESOLVER_URL: "https://quickad.quickadmilitar.workers.dev",
    RESOLVER: {
      getStats: () => resolver.getStatsSnapshot(resolverEnv),
      checkDomain: (d, live) => resolver.checkDomainLive(d, live, resolverEnv),
      syncControl: (state) => resolver.applyControlState(state, { force: true }),
      flushCache: () => resolver.flushCache(),
    },
  };
  const adminHandler = createQuickADAdminHandler({ meta });

  await test("Public DNS Resolver exposes ZERO query history and ZERO admin/control routes", async () => {
    // Public resolver must reject /api/control, /api/stats, /api/check with 404
    for (const p of ["/api/control", "/api/stats", "/api/check"]) {
      const r = await resolver.handleRequest(new Request(`https://quickad.local${p}`), resolverEnv);
      assert.equal(r.status, 404, `Expected 404 on resolver ${p}`);
    }

    // Resolver home page must not contain admin buttons or history tables
    const home = await (await resolver.handleRequest(new Request("https://quickad.local/"), resolverEnv)).text();
    assert.ok(!home.includes("recentQueries"));
    assert.ok(!home.includes("Pausar 5"));
    assert.ok(home.includes("https://quickad-admin.quickadmilitar.workers.dev"));
  });

  await test("Separated Admin Worker fails closed without ADMIN_TOKEN and enforces constant-time auth + CSRF", async () => {
    // 1. Fail-closed (503) when ADMIN_TOKEN is missing
    const noTokenEnv = { ...adminEnv, ADMIN_TOKEN: "" };
    const r503 = await adminHandler(new Request("https://quickad-admin.local/api/stats"), noTokenEnv);
    assert.equal(r503.status, 503);

    // 2. Rejects unauthenticated requests (401)
    const r401 = await adminHandler(
      new Request("https://quickad-admin.local/api/control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "pause", minutes: 5 }),
      }),
      adminEnv
    );
    assert.equal(r401.status, 401);

    // 3. Rejects invalid bearer token (401)
    const rWrong = await adminHandler(
      new Request("https://quickad-admin.local/api/stats", {
        headers: { Authorization: "Bearer wrong-token-1234567890" },
      }),
      adminEnv
    );
    assert.equal(rWrong.status, 401);

    // 4. Login issues HttpOnly + Secure + SameSite=Strict signed session cookie
    const loginRes = await adminHandler(
      new Request("https://quickad-admin.local/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: adminEnv.ADMIN_TOKEN }),
      }),
      adminEnv
    );
    assert.equal(loginRes.status, 200);
    const setCookie = loginRes.headers.get("Set-Cookie") || "";
    assert.ok(setCookie.includes("HttpOnly"));
    assert.ok(setCookie.includes("Secure"));
    assert.ok(setCookie.includes("SameSite=Strict"));
    const cookiePair = setCookie.split(";")[0];

    // 5. Cross-origin POST with session cookie is blocked (403 CSRF)
    const csrfRes = await adminHandler(
      new Request("https://quickad-admin.local/api/control", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: cookiePair,
          Origin: "https://evil.example",
        },
        body: JSON.stringify({ action: "pause", minutes: 5 }),
      }),
      adminEnv
    );
    assert.equal(csrfRes.status, 403);

    // 6. Same-origin cookie POST succeeds, persists to KV, syncs to Resolver via RPC, and NEVER adds auth to /dns-query!
    const pauseRes = await adminHandler(
      new Request("https://quickad-admin.local/api/control", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: cookiePair,
          Origin: "https://quickad-admin.local",
        },
        body: JSON.stringify({ action: "pause", minutes: 5 }),
      }),
      adminEnv
    );
    assert.equal(pauseRes.status, 200);
    assert.equal((await pauseRes.json()).paused, true);

    // Resolver allows ad while paused (with ZERO auth header on /dns-query!)
    const pausedDns = await resolver.handleRequest(
      new Request("https://quickad.local/dns-query", {
        method: "POST",
        body: buildDnsQuery("ads.doubleclick.net", QTYPE.A, 0x5555),
      }),
      resolverEnv
    );
    assert.equal(pausedDns.headers.get("X-QuickAD-Status"), "ALLOWED");

    // Resume via Bearer token
    const resumeRes = await adminHandler(
      new Request("https://quickad-admin.local/api/control", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${adminEnv.ADMIN_TOKEN}`,
        },
        body: JSON.stringify({ action: "resume" }),
      }),
      adminEnv
    );
    assert.equal((await resumeRes.json()).paused, false);

    // Admin stats have ZERO `recentQueries` field (privacy guarantee)
    const statsRes = await adminHandler(
      new Request("https://quickad-admin.local/api/stats", {
        headers: { Authorization: `Bearer ${adminEnv.ADMIN_TOKEN}` },
      }),
      adminEnv
    );
    const stats = await statsRes.json();
    assert.equal(stats.historyLogging, false);
    assert.equal("recentQueries" in stats, false, "recentQueries must be completely eliminated");
  });

  await test("RFC 8484 POST/GET blocking, Deep CNAME Cloaking & Local LAN 0ms Fast-Path work", async () => {
    const postRes = await resolver.handleRequest(
      new Request("https://quickad.local/dns-query", {
        method: "POST",
        body: buildDnsQuery("ads.doubleclick.net", QTYPE.A, 0xabcd),
      }),
      resolverEnv
    );
    assert.equal(postRes.headers.get("X-QuickAD-Status"), "BLOCKED");
    assert.equal(postRes.headers.get("X-QuickAD-Exact"), "1");
    assert.deepEqual([...new Uint8Array(await postRes.arrayBuffer()).slice(-4)], [0, 0, 0, 0]);

    const getQ = buildDnsQuery("telemetry.microsoft.com", QTYPE.AAAA, 0x4242);
    const getRes = await resolver.handleRequest(
      new Request(`https://quickad.local/dns-query?dns=${base64UrlEncode(getQ)}`),
      resolverEnv
    );
    assert.equal(getRes.headers.get("X-QuickAD-Status"), "BLOCKED");
    assert.deepEqual([...new Uint8Array(await getRes.arrayBuffer()).slice(-16)], new Array(16).fill(0));

    const cnameRes = await resolver.handleRequest(
      new Request("https://quickad.local/dns-query", {
        method: "POST",
        body: buildDnsQuery("metrics.disguised-shop.example", QTYPE.A, 0x9999),
      }),
      resolverEnv
    );
    assert.equal(cnameRes.headers.get("X-QuickAD-Status"), "BLOCKED-CNAME");

    const before = upstreamCalls;
    const lanRes = await resolver.handleRequest(
      new Request("https://quickad.local/dns-query", {
        method: "POST",
        body: buildDnsQuery("macbook.local", QTYPE.PTR, 0x7777),
      }),
      resolverEnv
    );
    assert.equal(lanRes.headers.get("X-QuickAD-Status"), "LOCAL-FASTPATH");
    assert.equal(upstreamCalls, before);
  });

  await test("Proactive Ahead-of-Expiry Prefetch, Companion A->AAAA/HTTPS Prefetch, SWR & Negative Cache work", async () => {
    const bgTasks = [];
    const mockCtx = { waitUntil: (p) => bgTasks.push(p) };

    // 1. A query triggers bounded companion prefetch for HTTPS & AAAA in background
    const rA = await resolver.handleRequest(
      new Request("https://quickad.local/dns-query", {
        method: "POST",
        body: buildDnsQuery("prefetch-site.example", QTYPE.A, 0x1001),
      }),
      resolverEnv,
      mockCtx
    );
    assert.equal(rA.headers.get("X-QuickAD-Cache"), "MISS");
    await Promise.all(bgTasks.splice(0));

    // Immediate follow-up AAAA & HTTPS queries hit L1 cache in 0ms!
    const callsBeforeComp = upstreamCalls;
    const rAAAA = await resolver.handleRequest(
      new Request("https://quickad.local/dns-query", {
        method: "POST",
        body: buildDnsQuery("prefetch-site.example", QTYPE.AAAA, 0x1002),
      }),
      resolverEnv,
      mockCtx
    );
    const rHTTPS = await resolver.handleRequest(
      new Request("https://quickad.local/dns-query", {
        method: "POST",
        body: buildDnsQuery("prefetch-site.example", QTYPE.HTTPS, 0x1003),
      }),
      resolverEnv,
      mockCtx
    );
    assert.equal(rAAAA.headers.get("X-QuickAD-Cache"), "HIT-L1");
    assert.equal(rHTTPS.headers.get("X-QuickAD-Cache"), "HIT-L1");
    assert.equal(upstreamCalls, callsBeforeComp, "Companion AAAA/HTTPS must be served from L1 without upstream call");

    // 2. Proactive ahead-of-expiry TTL prefetch refreshes hot domain BEFORE TTL hits 0
    resolver._expireL1EntryForTest("prefetch-site.example:1:1", "near-expiry");
    const callsBeforePre = upstreamCalls;
    const rPre = await resolver.handleRequest(
      new Request("https://quickad.local/dns-query", {
        method: "POST",
        body: buildDnsQuery("prefetch-site.example", QTYPE.A, 0x1004),
      }),
      resolverEnv,
      mockCtx
    );
    assert.equal(rPre.headers.get("X-QuickAD-Cache"), "HIT-L1-PREFETCH");
    await Promise.all(bgTasks.splice(0));
    assert.equal(upstreamCalls, callsBeforePre + 1);

    // 3. RFC 8767 SWR when past TTL
    resolver._expireL1EntryForTest("prefetch-site.example:1:1", "swr");
    const rSwr = await resolver.handleRequest(
      new Request("https://quickad.local/dns-query", {
        method: "POST",
        body: buildDnsQuery("prefetch-site.example", QTYPE.A, 0x1005),
      }),
      resolverEnv,
      mockCtx
    );
    assert.equal(rSwr.headers.get("X-QuickAD-Cache"), "HIT-SWR");
    await Promise.all(bgTasks.splice(0));

    // 4. RFC 2308 Negative Caching (NXDOMAIN cached on second lookup)
    const callsBeforeNeg = upstreamCalls;
    const rNeg1 = await resolver.handleRequest(
      new Request("https://quickad.local/dns-query", {
        method: "POST",
        body: buildDnsQuery("missing-host.example", QTYPE.A, 0x2001),
      }),
      resolverEnv,
      mockCtx
    );
    assert.equal(rNeg1.headers.get("X-QuickAD-Cache"), "MISS-NEG");
    const rNeg2 = await resolver.handleRequest(
      new Request("https://quickad.local/dns-query", {
        method: "POST",
        body: buildDnsQuery("missing-host.example", QTYPE.A, 0x2002),
      }),
      resolverEnv,
      mockCtx
    );
    assert.equal(rNeg2.headers.get("X-QuickAD-Cache"), "HIT-L1-NEG");
    assert.equal(upstreamCalls, callsBeforeNeg + 1);
  });

  await test("Multi-Upstream Failover, Tail-Latency Hedging & Serve-Stale-on-Error keep DNS alive", async () => {
    // 1. Primary errors -> instant automatic failover to dns.google
    primaryBehavior = "fail";
    const rFail = await resolver.handleRequest(
      new Request("https://quickad.local/dns-query", {
        method: "POST",
        body: buildDnsQuery("failover-test.example", QTYPE.A, 0x3001),
      }),
      { ...resolverEnv, PREFETCH_COMPANION: "false" }
    );
    assert.equal(rFail.status, 200);
    assert.equal(rFail.headers.get("X-QuickAD-Fallback"), "1");
    assert.equal(rFail.headers.get("X-QuickAD-Upstream"), "dns.google");

    // 2. Primary stalls (400ms) -> hedged race (50ms) wins on dns.google in ~55ms instead of 400ms!
    resolver._resetUpstreamHealthForTest();
    primaryBehavior = "slow";
    const t0 = performance.now();
    const rHedge = await resolver.handleRequest(
      new Request("https://quickad.local/dns-query", {
        method: "POST",
        body: buildDnsQuery("hedged-test.example", QTYPE.A, 0x3002),
      }),
      { ...resolverEnv, PREFETCH_COMPANION: "false" }
    );
    const hedgeMs = performance.now() - t0;
    assert.equal(rHedge.status, 200);
    assert.equal(rHedge.headers.get("X-QuickAD-Hedged"), "1");
    assert.equal(rHedge.headers.get("X-QuickAD-Upstream"), "dns.google");
    assert.ok(hedgeMs < 250, `Expected hedged query to beat 400ms stall, took ${hedgeMs.toFixed(1)}ms`);

    // 3. ALL upstreams fail -> RFC 8767 Emergency Serve-Stale-on-Error keeps site reachable!
    resolver._expireL1EntryForTest("hedged-test.example:1:1", "error-stale");
    primaryBehavior = "all-fail";
    const rStale = await resolver.handleRequest(
      new Request("https://quickad.local/dns-query", {
        method: "POST",
        body: buildDnsQuery("hedged-test.example", QTYPE.A, 0x3003),
      }),
      { ...resolverEnv, PREFETCH_COMPANION: "false" }
    );
    assert.equal(rStale.status, 200);
    assert.equal(rStale.headers.get("X-QuickAD-Cache"), "STALE-ON-ERROR");

    primaryBehavior = "ok";
    resolver._resetUpstreamHealthForTest();
  });

  await test("In-Flight Coalescing & compression pointer loop defense work", async () => {
    const before = upstreamCalls;
    const [rA, rB, rC] = await Promise.all([
      resolver.handleRequest(
        new Request("https://quickad.local/dns-query", {
          method: "POST",
          body: buildDnsQuery("coalesce.example", QTYPE.A, 0x4001),
        }),
        { ...resolverEnv, PREFETCH_COMPANION: "false" }
      ),
      resolver.handleRequest(
        new Request("https://quickad.local/dns-query", {
          method: "POST",
          body: buildDnsQuery("coalesce.example", QTYPE.A, 0x4002),
        }),
        { ...resolverEnv, PREFETCH_COMPANION: "false" }
      ),
      resolver.handleRequest(
        new Request("https://quickad.local/dns-query", {
          method: "POST",
          body: buildDnsQuery("coalesce.example", QTYPE.A, 0x4003),
        }),
        { ...resolverEnv, PREFETCH_COMPANION: "false" }
      ),
    ]);
    assert.equal(upstreamCalls, before + 1);
    assert.deepEqual(
      [
        new DataView(await rA.arrayBuffer()).getUint16(0, false),
        new DataView(await rB.arrayBuffer()).getUint16(0, false),
        new DataView(await rC.arrayBuffer()).getUint16(0, false),
      ],
      [0x4001, 0x4002, 0x4003]
    );

    assert.throws(() => decodeName(new Uint8Array([0xc0, 0x00]), 0), /loop/i);
  });

  console.log(`\n✅ All ${passed} QuickAD v3.0 tests passed!`);
}

runTests().catch((err) => {
  console.error("❌ Test failed:", err);
  process.exit(1);
});
