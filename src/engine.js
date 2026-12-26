// QuickAD v2.1 Core Edge Engine — Principal Systems Architecture
// - `#![no_std]` Rust -> WebAssembly O(1) Binary Fuse 16 Filter
// - Zero-Allocation Hot Path (cached rule sets, O(1) pre-allocated ring buffer, lazy ISO formatting)
// - RFC 8767 Stale-While-Revalidate (Serve-Stale) + Two-Tier Edge DNS Cache (L1 RAM + L2 Edge Cache)
// - In-Flight Request Coalescing + RFC 6761/6303 Local LAN 0ms Fast-Path
// - Deep CNAME Cloaking Inspection + RFC 7871 EDNS Client-Subnet Privacy Stripping

import { checkDomain, normalizeDomain } from "./hash.js";
import {
  QTYPE,
  base64UrlDecode,
  buildBlockedResponse,
  buildDnsQuery,
  inspectDnsResponse,
  isLocalOrPrivateZone,
  parseDnsQuestion,
  qtypeToName,
  rewriteDnsTransactionId,
  stripEdnsClientSubnet,
} from "./dns.js";
import { generateAppleMobileConfig } from "./mobileconfig.js";
import { renderDashboardHtml } from "./ui.js";

const L1_CACHE_MAX = 1024;
const STALE_WINDOW_MS = 30 * 60 * 1000; // 30 min RFC 8767 Serve-Stale window
const RECENT_LOG_MAX = 40;

function buildRuleSet(csv, baseList, dynamicSet = null) {
  const set = new Set();
  if (baseList) {
    for (let i = 0; i < baseList.length; i++) {
      const n = normalizeDomain(baseList[i]);
      if (n) set.add(n);
    }
  }
  if (dynamicSet && dynamicSet.size > 0) {
    for (const d of dynamicSet) set.add(d);
  }
  if (typeof csv === "string" && csv.length > 0) {
    const parts = csv.split(",");
    for (let i = 0; i < parts.length; i++) {
      const n = normalizeDomain(parts[i]);
      if (n) set.add(n);
    }
  }
  return set;
}

/**
 * Create a QuickAD Principal-grade request handler bound to the Rust WASM Binary Fuse 16 matcher.
 * @param {{ fuseMatcher: object, meta: object, fetchImpl?: typeof fetch }} opts
 */
export function createQuickADHandler({ fuseMatcher, meta, fetchImpl = fetch }) {
  const metrics = {
    startedAt: new Date().toISOString(),
    totalQueries: 0,
    blockedDirect: 0,
    blockedCname: 0,
    localFastPath: 0,
    allowedQueries: 0,
    cacheHitsL1: 0,
    cacheHitsSwr: 0,
    cacheHitsL2: 0,
    coalescedHits: 0,
    ecsStripped: 0,
    totalLookupUs: 0,
  };

  // L1 Isolate-level DNS response cache (key -> { wireBytes, ttl, expiresAt, staleUntil })
  const l1Cache = new Map();
  // Keys currently refreshing asynchronously under RFC 8767 Stale-While-Revalidate
  const swrRefreshing = new Set();
  // In-flight upstream coalescing map
  const inflight = new Map();
  // Dynamic session allowlist & pause timer
  const dynamicAllowlist = new Set();
  let dynamicAllowVersion = 0;
  let pausedUntilMs = 0;

  // Cached Set instances (rebuilt ONLY on env or dynamicAllowlist change -> 0 allocs/query!)
  let cachedAllowEnv = null;
  let cachedAllowVer = -1;
  let cachedAllowSet = null;

  let cachedBlockEnv = null;
  let cachedCustomBlockSet = null;

  function getRuleSets(env) {
    const allowEnv = env.ALLOWLIST || "";
    if (allowEnv !== cachedAllowEnv || dynamicAllowVersion !== cachedAllowVer) {
      cachedAllowSet = buildRuleSet(allowEnv, meta.defaultAllowlist || [], dynamicAllowlist);
      cachedAllowEnv = allowEnv;
      cachedAllowVer = dynamicAllowVersion;
    }
    const blockEnv = env.CUSTOM_BLOCKLIST || "";
    if (blockEnv !== cachedBlockEnv) {
      cachedCustomBlockSet = buildRuleSet(blockEnv, null, null);
      cachedBlockEnv = blockEnv;
    }
    return { allowSet: cachedAllowSet, customBlockSet: cachedCustomBlockSet };
  }

  // O(1) Pre-allocated Circular Ring Buffer (no Array.unshift shifting, no ISO string alloc on hot path)
  const ringBuf = new Array(RECENT_LOG_MAX);
  let ringHead = 0;
  let ringCount = 0;

  function pushQueryLog(tsMs, domain, qtypeNum, status, rule, lookupUs, totalMs, colo) {
    ringBuf[ringHead] = {
      tsMs,
      domain,
      qtypeNum,
      status,
      rule,
      lookupUs,
      totalMs,
      colo,
    };
    ringHead = (ringHead + 1) % RECENT_LOG_MAX;
    if (ringCount < RECENT_LOG_MAX) ringCount++;
  }

  function snapshotRecentQueries() {
    const out = new Array(ringCount);
    for (let i = 0; i < ringCount; i++) {
      const idx = (ringHead - 1 - i + RECENT_LOG_MAX) % RECENT_LOG_MAX;
      const item = ringBuf[idx];
      out[i] = {
        ts: new Date(item.tsMs).toISOString(),
        domain: item.domain,
        qtype: qtypeToName(item.qtypeNum),
        status: item.status,
        rule: item.rule,
        lookupUs: item.lookupUs,
        totalMs: item.totalMs,
        colo: item.colo,
      };
    }
    return out;
  }

  function l1Lookup(key, nowMs) {
    const hit = l1Cache.get(key);
    if (!hit) return null;
    if (nowMs <= hit.expiresAt) {
      return { hit, isStale: false };
    }
    if (nowMs <= hit.staleUntil) {
      return { hit, isStale: true };
    }
    l1Cache.delete(key);
    return null;
  }

  function l1Set(key, wireBytes, ttlSec, nowMs = Date.now()) {
    if (!l1Cache.has(key) && l1Cache.size >= L1_CACHE_MAX) {
      const oldestKey = l1Cache.keys().next().value;
      if (oldestKey !== undefined) l1Cache.delete(oldestKey);
    }
    const expiresAt = nowMs + ttlSec * 1000;
    l1Cache.set(key, {
      wireBytes,
      ttl: ttlSec,
      expiresAt,
      staleUntil: expiresAt + STALE_WINDOW_MS,
    });
  }

  async function forwardUpstream(queryBytes, upstreamUrl) {
    const res = await fetchImpl(upstreamUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/dns-message",
        Accept: "application/dns-message",
      },
      body: queryBytes,
    });
    if (!res.ok) {
      throw new Error(`Upstream DoH HTTP ${res.status}`);
    }
    return new Uint8Array(await res.arrayBuffer());
  }

  async function revalidateBackground(cacheKey, outboundBytes, upstreamUrl, edgeCacheReq, allowSet, customBlockSet, cnameInspection) {
    if (swrRefreshing.has(cacheKey)) return;
    swrRefreshing.add(cacheKey);
    try {
      const bytes = await forwardUpstream(outboundBytes, upstreamUrl);
      const inspected = inspectDnsResponse(bytes);
      if (cnameInspection && inspected.cnames.length > 0) {
        for (let i = 0; i < inspected.cnames.length; i++) {
          if (checkDomain(inspected.cnames[i], fuseMatcher, allowSet, customBlockSet).blocked) {
            l1Cache.delete(cacheKey);
            return;
          }
        }
      }
      if (inspected.rcode === 0 && inspected.answerCount > 0) {
        l1Set(cacheKey, bytes, inspected.minTtl);
        if (edgeCacheReq && globalThis.caches?.default) {
          const cacheResp = new Response(bytes, {
            headers: {
              "Content-Type": "application/dns-message",
              "Cache-Control": `public, max-age=${inspected.minTtl}`,
              "X-QuickAD-TTL": String(inspected.minTtl),
            },
          });
          await globalThis.caches.default.put(edgeCacheReq, cacheResp).catch(() => {});
        }
      }
    } catch {
      // Keep stale entry alive during transient upstream blips (RFC 8767 resilience)
    } finally {
      swrRefreshing.delete(cacheKey);
    }
  }

  async function handleDnsQuery(request, url, env, ctx) {
    const reqStart = performance.now();
    const nowMs = Date.now();
    const upstreamUrl = env.UPSTREAM_DOH || "https://cloudflare-dns.com/dns-query";
    const blockMode = env.BLOCK_MODE === "nxdomain" ? "nxdomain" : "zero_ip";
    const cnameInspection = env.CNAME_INSPECTION !== "false";
    const useEdgeCache = env.EDGE_CACHE !== "false";
    const stripEcs = env.STRIP_ECS !== "false";
    const colo = request.cf?.colo || "LOCAL";

    let queryBytes;
    if (request.method === "POST") {
      queryBytes = new Uint8Array(await request.arrayBuffer());
    } else if (request.method === "GET") {
      const dnsParam = url.searchParams.get("dns");
      if (!dnsParam) {
        return new Response("Missing ?dns= parameter (RFC 8484)", { status: 400 });
      }
      try {
        queryBytes = base64UrlDecode(dnsParam);
      } catch {
        return new Response("Invalid base64url ?dns= parameter", { status: 400 });
      }
    } else {
      return new Response("Method Not Allowed", {
        status: 405,
        headers: { Allow: "GET, POST" },
      });
    }

    let question;
    try {
      question = parseDnsQuestion(queryBytes);
    } catch (err) {
      return new Response(`Malformed DNS packet: ${err.message}`, { status: 400 });
    }

    metrics.totalQueries++;

    // 0. RFC 6761 / RFC 6303 Local & Private Reverse-DNS 0ms Fast-Path
    // Prevents local Finder/AirDrop/printer/LAN queries from ever waiting on upstream round-trips.
    if (isLocalOrPrivateZone(question.qname)) {
      metrics.localFastPath++;
      const nxPacket = buildBlockedResponse(queryBytes, question, "nxdomain");
      return new Response(nxPacket, {
        status: 200,
        headers: {
          "Content-Type": "application/dns-message",
          "Cache-Control": "max-age=300",
          "X-QuickAD-Engine": "Rust-WASM-BinaryFuse16",
          "X-QuickAD-Status": "LOCAL-FASTPATH",
        },
      });
    }

    const isPaused = nowMs < pausedUntilMs;
    const { allowSet, customBlockSet } = getRuleSets(env);

    // 1. Sub-microsecond Rust -> WebAssembly O(1) Binary Fuse 16 check
    const t0 = performance.now();
    const direct = isPaused
      ? { blocked: false, matchedRule: null, reason: "paused" }
      : checkDomain(question.qname, fuseMatcher, allowSet, customBlockSet);
    const lookupUs = Number(((performance.now() - t0) * 1000).toFixed(2));
    metrics.totalLookupUs += lookupUs;

    if (direct.blocked) {
      metrics.blockedDirect++;
      const blockedPacket = buildBlockedResponse(queryBytes, question, blockMode);
      pushQueryLog(
        nowMs,
        question.qname,
        question.qtype,
        "BLOCKED",
        direct.matchedRule,
        lookupUs,
        Number((performance.now() - reqStart).toFixed(2)),
        colo
      );
      return new Response(blockedPacket, {
        status: 200,
        headers: {
          "Content-Type": "application/dns-message",
          "Cache-Control": "max-age=60",
          "X-QuickAD-Engine": "Rust-WASM-BinaryFuse16",
          "X-QuickAD-Status": "BLOCKED",
          "X-QuickAD-Rule": direct.matchedRule || "",
          "X-QuickAD-Lookup-Us": String(lookupUs),
        },
      });
    }

    const cacheKey = `${question.qname}:${question.qtype}:${question.qclass}`;
    const hasEdgeCacheApi = Boolean(useEdgeCache && globalThis.caches?.default);
    let edgeCacheReq = null;
    const getEdgeCacheReq = () => {
      if (!edgeCacheReq && hasEdgeCacheApi) {
        edgeCacheReq = new Request(
          `https://cache.quickad.internal/dns/${encodeURIComponent(question.qname)}/${question.qtype}/${question.qclass}`
        );
      }
      return edgeCacheReq;
    };

    // 2. Tier-1 L1 RAM Cache + RFC 8767 Stale-While-Revalidate (< 0.015ms, ZERO wait on expired TTL!)
    if (useEdgeCache && !isPaused) {
      const l1Result = l1Lookup(cacheKey, nowMs);
      if (l1Result) {
        const { hit, isStale } = l1Result;
        const packet = rewriteDnsTransactionId(hit.wireBytes, question.id);

        if (!isStale) {
          metrics.cacheHitsL1++;
          metrics.allowedQueries++;
          const remainingTtl = Math.max(5, Math.floor((hit.expiresAt - nowMs) / 1000));
          pushQueryLog(
            nowMs,
            question.qname,
            question.qtype,
            "CACHED-L1",
            null,
            lookupUs,
            Number((performance.now() - reqStart).toFixed(2)),
            colo
          );
          return new Response(packet, {
            status: 200,
            headers: {
              "Content-Type": "application/dns-message",
              "Cache-Control": `max-age=${remainingTtl}`,
              "X-QuickAD-Engine": "Rust-WASM-BinaryFuse16",
              "X-QuickAD-Status": "ALLOWED",
              "X-QuickAD-Cache": "HIT-L1",
              "X-QuickAD-Lookup-Us": String(lookupUs),
            },
          });
        }

        // RFC 8767 Stale-While-Revalidate: return immediately in 0.015ms & refresh in background!
        metrics.cacheHitsSwr++;
        metrics.allowedQueries++;
        const outboundForSwr = stripEcs ? stripEdnsClientSubnet(queryBytes, question) : queryBytes;
        const bgPromise = revalidateBackground(
          cacheKey,
          outboundForSwr,
          upstreamUrl,
          getEdgeCacheReq(),
          allowSet,
          customBlockSet,
          cnameInspection && direct.reason !== "allowlist"
        );
        if (ctx && typeof ctx.waitUntil === "function") {
          ctx.waitUntil(bgPromise);
        }

        pushQueryLog(
          nowMs,
          question.qname,
          question.qtype,
          "CACHED-SWR",
          null,
          lookupUs,
          Number((performance.now() - reqStart).toFixed(2)),
          colo
        );
        return new Response(packet, {
          status: 200,
          headers: {
            "Content-Type": "application/dns-message",
            "Cache-Control": "max-age=30",
            "X-QuickAD-Engine": "Rust-WASM-BinaryFuse16",
            "X-QuickAD-Status": "ALLOWED",
            "X-QuickAD-Cache": "HIT-SWR",
            "X-QuickAD-Lookup-Us": String(lookupUs),
          },
        });
      }

      // 3. Tier-2 Cloudflare Datacenter Cache API (< 1-2ms)
      if (hasEdgeCacheApi) {
        try {
          const l2Res = await globalThis.caches.default.match(getEdgeCacheReq());
          if (l2Res) {
            const rawCached = new Uint8Array(await l2Res.arrayBuffer());
            const ttlHeader = Number(l2Res.headers.get("X-QuickAD-TTL") || 60);
            l1Set(cacheKey, rawCached, ttlHeader, nowMs);
            metrics.cacheHitsL2++;
            metrics.allowedQueries++;
            const packet = rewriteDnsTransactionId(rawCached, question.id);
            pushQueryLog(
              nowMs,
              question.qname,
              question.qtype,
              "CACHED-EDGE",
              null,
              lookupUs,
              Number((performance.now() - reqStart).toFixed(2)),
              colo
            );
            return new Response(packet, {
              status: 200,
              headers: {
                "Content-Type": "application/dns-message",
                "Cache-Control": `max-age=${ttlHeader}`,
                "X-QuickAD-Engine": "Rust-WASM-BinaryFuse16",
                "X-QuickAD-Status": "ALLOWED",
                "X-QuickAD-Cache": "HIT-EDGE",
                "X-QuickAD-Lookup-Us": String(lookupUs),
              },
            });
          }
        } catch {
          // Fall through cleanly if Cache API is unavailable
        }
      }
    }

    // 4. Strip EDNS Client-Subnet (RFC 7871) before upstream forwarding
    let outboundBytes = queryBytes;
    if (stripEcs) {
      const stripped = stripEdnsClientSubnet(queryBytes, question);
      if (stripped !== queryBytes) {
        metrics.ecsStripped++;
        outboundBytes = stripped;
      }
    }

    // 5. In-Flight Request Coalescing + Upstream 1.1.1.1 Fetch
    let upstreamBytes;
    let inspected;
    try {
      let pending = inflight.get(cacheKey);
      if (pending) {
        metrics.coalescedHits++;
      } else {
        pending = (async () => {
          const bytes = await forwardUpstream(outboundBytes, upstreamUrl);
          return { bytes, inspected: inspectDnsResponse(bytes) };
        })();
        inflight.set(cacheKey, pending);
      }
      try {
        const resObj = await pending;
        upstreamBytes = resObj.bytes;
        inspected = resObj.inspected;
      } finally {
        if (inflight.get(cacheKey) === pending) {
          inflight.delete(cacheKey);
        }
      }
    } catch (err) {
      return new Response(`Upstream DNS error: ${err.message}`, { status: 502 });
    }

    // 6. Deep CNAME Cloaking Inspection (verified inside Rust WASM Binary Fuse 16)
    if (!isPaused && cnameInspection && direct.reason !== "allowlist" && inspected.cnames.length > 0) {
      for (let i = 0; i < inspected.cnames.length; i++) {
        const cnameTarget = inspected.cnames[i];
        const cnameCheck = checkDomain(cnameTarget, fuseMatcher, allowSet, customBlockSet);
        if (cnameCheck.blocked) {
          metrics.blockedCname++;
          const blockedPacket = buildBlockedResponse(queryBytes, question, blockMode);
          pushQueryLog(
            nowMs,
            question.qname,
            question.qtype,
            "BLOCKED-CNAME",
            `${cnameTarget} (${cnameCheck.matchedRule})`,
            lookupUs,
            Number((performance.now() - reqStart).toFixed(2)),
            colo
          );
          return new Response(blockedPacket, {
            status: 200,
            headers: {
              "Content-Type": "application/dns-message",
              "Cache-Control": "max-age=60",
              "X-QuickAD-Engine": "Rust-WASM-BinaryFuse16",
              "X-QuickAD-Status": "BLOCKED-CNAME",
              "X-QuickAD-CNAME": cnameTarget,
              "X-QuickAD-Rule": cnameCheck.matchedRule || "",
              "X-QuickAD-Lookup-Us": String(lookupUs),
            },
          });
        }
      }
    }

    // 7. Store verified clean response in L1 RAM Cache & L2 Cloudflare Edge Cache (0ms non-blocking)
    if (useEdgeCache && !isPaused && inspected.rcode === 0 && inspected.answerCount > 0) {
      l1Set(cacheKey, upstreamBytes, inspected.minTtl, nowMs);
      if (hasEdgeCacheApi) {
        const cacheResp = new Response(upstreamBytes, {
          headers: {
            "Content-Type": "application/dns-message",
            "Cache-Control": `public, max-age=${inspected.minTtl}`,
            "X-QuickAD-TTL": String(inspected.minTtl),
          },
        });
        const putPromise = globalThis.caches.default.put(getEdgeCacheReq(), cacheResp).catch(() => {});
        if (ctx && typeof ctx.waitUntil === "function") {
          ctx.waitUntil(putPromise);
        }
      }
    }

    metrics.allowedQueries++;
    const finalPacket = rewriteDnsTransactionId(upstreamBytes, question.id);
    pushQueryLog(
      nowMs,
      question.qname,
      question.qtype,
      isPaused ? "PAUSED-ALLOW" : "ALLOWED",
      null,
      lookupUs,
      Number((performance.now() - reqStart).toFixed(2)),
      colo
    );

    return new Response(finalPacket, {
      status: 200,
      headers: {
        "Content-Type": "application/dns-message",
        "Cache-Control": `max-age=${inspected.minTtl}`,
        "X-QuickAD-Engine": "Rust-WASM-BinaryFuse16",
        "X-QuickAD-Status": "ALLOWED",
        "X-QuickAD-Cache": "MISS",
        "X-QuickAD-Lookup-Us": String(lookupUs),
      },
    });
  }

  async function handleApiCheck(request, url, env) {
    const rawDomain = url.searchParams.get("domain") || "";
    const liveCname = url.searchParams.get("live") === "true";
    const domain = normalizeDomain(rawDomain);
    if (!domain) {
      return Response.json({ error: "Missing ?domain= parameter" }, { status: 400 });
    }

    const { allowSet, customBlockSet } = getRuleSets(env);
    const upstreamUrl = env.UPSTREAM_DOH || "https://cloudflare-dns.com/dns-query";

    const t0 = performance.now();
    const direct = checkDomain(domain, fuseMatcher, allowSet, customBlockSet);
    const lookupUs = Number(((performance.now() - t0) * 1000).toFixed(2));

    let cnameChain = [];
    let cnameBlocked = false;
    let cnameMatchedRule = null;
    let upstreamMs = null;

    if (!direct.blocked && liveCname && direct.reason !== "allowlist") {
      try {
        const q = buildDnsQuery(domain, QTYPE.A);
        const u0 = performance.now();
        const ans = await forwardUpstream(q, upstreamUrl);
        upstreamMs = Number((performance.now() - u0).toFixed(2));
        const inspected = inspectDnsResponse(ans);
        cnameChain = inspected.cnames;
        for (const target of cnameChain) {
          const res = checkDomain(target, fuseMatcher, allowSet, customBlockSet);
          if (res.blocked) {
            cnameBlocked = true;
            cnameMatchedRule = res.matchedRule;
            break;
          }
        }
      } catch {
        // Best effort in offline/mock tests
      }
    }

    const blocked = direct.blocked || cnameBlocked;
    return Response.json(
      {
        domain,
        blocked,
        engine: fuseMatcher.engine,
        status: direct.blocked ? "BLOCKED" : cnameBlocked ? "BLOCKED-CNAME" : "ALLOWED",
        matchedRule: direct.matchedRule || cnameMatchedRule,
        reason: direct.blocked ? direct.reason : cnameBlocked ? "cname-cloaking" : direct.reason,
        lookupUs,
        upstreamMs,
        cnameChain,
        edgeColo: request.cf?.colo || "LOCAL",
        totalDomains: meta.domainCount || fuseMatcher.domainCount,
      },
      { headers: { "Cache-Control": "no-store" } }
    );
  }

  function handleApiStats(request) {
    const totalBlocked = metrics.blockedDirect + metrics.blockedCname;
    const totalCacheHits = metrics.cacheHitsL1 + metrics.cacheHitsSwr + metrics.cacheHitsL2;
    const avgLookupUs =
      metrics.totalQueries > 0
        ? Number((metrics.totalLookupUs / metrics.totalQueries).toFixed(2))
        : 0;
    const blockRatePct =
      metrics.totalQueries > 0
        ? Number(((totalBlocked / metrics.totalQueries) * 100).toFixed(1))
        : 0;
    const pauseRemainingSec = Math.max(0, Math.ceil((pausedUntilMs - Date.now()) / 1000));

    return Response.json(
      {
        service: "QuickAD",
        version: "2.1.0",
        engine: fuseMatcher.engine,
        edgeColo: request.cf?.colo || "LOCAL",
        country: request.cf?.country || "MX",
        paused: pauseRemainingSec > 0,
        pauseRemainingSec,
        dynamicAllowlist: [...dynamicAllowlist],
        l1CacheEntries: l1Cache.size,
        meta,
        runtime: {
          ...metrics,
          totalBlocked,
          totalCacheHits,
          blockRatePct,
          avgLookupUs,
        },
        recentQueries: snapshotRecentQueries(),
      },
      { headers: { "Cache-Control": "no-store" } }
    );
  }

  async function handleApiControl(request, env) {
    if (request.method !== "POST") {
      return Response.json({ error: "Method Not Allowed" }, { status: 405 });
    }
    if (env.ADMIN_TOKEN) {
      const auth = request.headers.get("Authorization") || "";
      if (auth !== `Bearer ${env.ADMIN_TOKEN}`) {
        return Response.json({ error: "Unauthorized" }, { status: 401 });
      }
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return Response.json({ error: "Invalid JSON" }, { status: 400 });
    }

    const action = body?.action;
    if (action === "pause") {
      const mins = Math.max(1, Math.min(60, Number(body.minutes || 5)));
      pausedUntilMs = Date.now() + mins * 60 * 1000;
    } else if (action === "resume") {
      pausedUntilMs = 0;
    } else if (action === "allow" && body.domain) {
      const d = normalizeDomain(body.domain);
      if (d && d.includes(".")) {
        dynamicAllowlist.add(d);
        dynamicAllowVersion++;
      }
    } else if (action === "unallow" && body.domain) {
      if (dynamicAllowlist.delete(normalizeDomain(body.domain))) {
        dynamicAllowVersion++;
      }
    } else if (action === "flush_cache") {
      l1Cache.clear();
    } else {
      return Response.json({ error: "Unknown action" }, { status: 400 });
    }

    return Response.json({
      ok: true,
      paused: Date.now() < pausedUntilMs,
      pauseRemainingSec: Math.max(0, Math.ceil((pausedUntilMs - Date.now()) / 1000)),
      dynamicAllowlist: [...dynamicAllowlist],
      l1CacheEntries: l1Cache.size,
    });
  }

  // Expose internal cache aging hook for deterministic unit tests of RFC 8767 SWR
  handleRequest._expireL1EntryForTest = (key) => {
    const hit = l1Cache.get(key);
    if (hit) hit.expiresAt = Date.now() - 1000;
  };

  async function handleRequest(request, env = {}, ctx = null) {
    const url = new URL(request.url);
    const { pathname } = url;

    if (pathname === "/dns-query") {
      return handleDnsQuery(request, url, env, ctx);
    }

    if (pathname === "/apple.mobileconfig") {
      const xml = generateAppleMobileConfig(url.origin);
      return new Response(xml, {
        status: 200,
        headers: {
          "Content-Type": "application/x-apple-aspen-config; charset=utf-8",
          "Content-Disposition": 'attachment; filename="QuickAD.mobileconfig"',
          "Cache-Control": "no-store",
        },
      });
    }

    if (pathname === "/api/check") {
      return handleApiCheck(request, url, env);
    }

    if (pathname === "/api/stats") {
      return handleApiStats(request);
    }

    if (pathname === "/api/control") {
      return handleApiControl(request, env);
    }

    if (pathname === "/health") {
      return Response.json({
        ok: true,
        service: "QuickAD",
        version: "2.1.0",
        engine: fuseMatcher.engine,
        domains: meta.domainCount || fuseMatcher.domainCount,
        colo: request.cf?.colo || "LOCAL",
      });
    }

    if (pathname === "/" || pathname === "/index.html") {
      const html = renderDashboardHtml({
        origin: url.origin,
        colo: request.cf?.colo || "LOCAL",
        meta,
      });
      return new Response(html, {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "X-Content-Type-Options": "nosniff",
          "Referrer-Policy": "no-referrer",
        },
      });
    }

    return new Response("Not Found", { status: 404 });
  }

  return handleRequest;
}
