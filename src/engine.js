// QuickAD v3.1 — Hardened Pure DNS Resolver Engine
//
// Security & Privacy Architecture:
// - ZERO query history stored or exposed (no ring buffer, no domain logs).
// - Hard 4,096-byte streaming body cap on POST /dns-query (blocks unauthenticated OOM DoS).
// - Strict RFC 1035 query validation (QR=0, OPCODE=0, QDCOUNT>=1).
// - Admin panel & mutations live in separated `quickad-admin` Worker.
// - `/dns-query` runs with ZERO auth checks and ZERO blocking KV reads; control state
//   (pause, dynamic allowlist, global `cacheEpoch`) syncs via Service Binding RPC + async 60s KV poll.
//
// Accuracy & Speed Architecture:
// - Stage 1: `#![no_std]` Rust -> WASM O(1) BinaryFuse16 (~0.18 µs fast reject)
// - Stage 2: Zero-copy QADX v2 front-coded exact verifier (0.000000% FP / 0.000000% FN)
// - True O(1) LRU L1 RAM Cache + Cloudflare L2 Edge Cache API (versioned by `cacheEpoch` + `doBit`)
// - Decrements binary wire RR TTLs + preserves client 0x20 question casing on every cache hit
// - RFC 2308 Authority SOA on blocked HTTPS (Type 65) & NXDOMAIN responses (TTL 300s)
// - Tight 120s SWR window (safe for fast-rotating gaming/streaming CDNs) + 24h Serve-Stale-on-Error
// - Exposes `resolveDnsWire()` for zero-HTTP-overhead local UDP/TCP <1ms Mac DNS daemon.

import { checkDomain, normalizeDomain } from "./hash.js";
import {
  DEFAULT_BLOCKED_TTL_SEC,
  MAX_DNS_QUERY_BYTES,
  QTYPE,
  base64UrlDecode,
  buildBlockedResponse,
  buildDnsQuery,
  inspectDnsResponse,
  isLocalOrPrivateZone,
  parseDnsQuestion,
  rewriteCachedDnsPacket,
  stripEdnsClientSubnet,
} from "./dns.js";
import { generateAppleMobileConfig } from "./mobileconfig.js";
import { renderResolverStatusHtml } from "./ui.js";
import { createUpstreamClient } from "./upstream.js";
import {
  createDefaultControlState,
  readControlStateFromKv,
  sanitizeControlState,
} from "./control-state.js";

const L1_CACHE_MAX = 4096;
const STALE_WINDOW_MS = 120 * 1000; // 2 min safe SWR window (prevents serving dead CDN IPs)
const STALE_ERROR_WINDOW_MS = 24 * 60 * 60 * 1000; // 24h emergency serve-stale-on-error ONLY when upstreams fail
const NEGATIVE_STALE_MS = 60 * 1000; // 60s max stale for NXDOMAIN/NODATA
const SWR_RETURN_TTL_CLAMP_SEC = 15; // Clamp binary wire TTL on SWR/stale-on-error so OS revalidates promptly
const CONTROL_SYNC_INTERVAL_MS = 60_000; // Matches Cloudflare KV ~60s global propagation; 6x fewer KV reads
const MAX_BG_PREFETCH = 4;

async function readBoundedQueryBytes(request, maxBytes = MAX_DNS_QUERY_BYTES) {
  const clHeader = request.headers.get("Content-Length");
  if (clHeader !== null) {
    const parsed = Number(clHeader);
    if (Number.isFinite(parsed) && parsed > maxBytes) {
      return { ok: false, status: 413, error: `DNS query exceeds ${maxBytes} bytes` };
    }
  }

  if (!request.body) {
    const ab = await request.arrayBuffer();
    if (ab.byteLength > maxBytes) {
      return { ok: false, status: 413, error: `DNS query exceeds ${maxBytes} bytes` };
    }
    return { ok: true, bytes: new Uint8Array(ab) };
  }

  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        try {
          await reader.cancel();
        } catch {}
        return { ok: false, status: 413, error: `DNS query exceeds ${maxBytes} bytes` };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const out = new Uint8Array(total);
  let off = 0;
  for (let i = 0; i < chunks.length; i++) {
    out.set(chunks[i], off);
    off += chunks[i].byteLength;
  }
  return { ok: true, bytes: out };
}

function buildRuleSet(csv, baseList, dynamicList = null) {
  const set = new Set();
  if (baseList) {
    for (let i = 0; i < baseList.length; i++) {
      const n = normalizeDomain(baseList[i]);
      if (n) set.add(n);
    }
  }
  if (dynamicList && dynamicList.length > 0) {
    for (let i = 0; i < dynamicList.length; i++) {
      const n = normalizeDomain(dynamicList[i]);
      if (n) set.add(n);
    }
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

export function createQuickADResolver({ fuseMatcher, exactIndex = null, meta, fetchImpl = fetch }) {
  const upstreamClient = createUpstreamClient(fetchImpl);

  const metrics = {
    startedAt: new Date().toISOString(),
    totalQueries: 0,
    blockedDirect: 0,
    blockedCname: 0,
    falsePositivesRejected: 0,
    localFastPath: 0,
    allowedQueries: 0,
    cacheHitsL1: 0,
    cacheHitsSwr: 0,
    cacheHitsL2: 0,
    negativeCacheHits: 0,
    staleOnErrorHits: 0,
    prefetchTriggered: 0,
    companionPrefetched: 0,
    prefetchHits: 0,
    coalescedHits: 0,
    upstreamFallbackHits: 0,
    upstreamHedgedHits: 0,
    ecsStripped: 0,
    totalLookupUs: 0,
  };

  const checkHooks = {
    onFalsePositiveRejected() {
      metrics.falsePositivesRejected++;
    },
  };

  const l1Cache = new Map();
  const swrRefreshing = new Set();
  const inflight = new Map();
  let bgPrefetchActive = 0;

  let controlState = createDefaultControlState();
  let lastControlSyncMs = 0;
  let controlSyncInFlight = null;

  let cachedAllowEnv = null;
  let cachedAllowVer = -1;
  let cachedAllowSet = null;
  let cachedBlockEnv = null;
  let cachedCustomBlockSet = null;

  function getRuleSets(env) {
    const allowEnv = env.ALLOWLIST || "";
    if (allowEnv !== cachedAllowEnv || controlState.version !== cachedAllowVer) {
      cachedAllowSet = buildRuleSet(allowEnv, meta.defaultAllowlist || [], controlState.dynamicAllowlist);
      cachedAllowEnv = allowEnv;
      cachedAllowVer = controlState.version;
    }
    const blockEnv = env.CUSTOM_BLOCKLIST || "";
    if (blockEnv !== cachedBlockEnv) {
      cachedCustomBlockSet = buildRuleSet(blockEnv, null, null);
      cachedBlockEnv = blockEnv;
    }
    return { allowSet: cachedAllowSet, customBlockSet: cachedCustomBlockSet };
  }

  function applyControlState(rawState, { force = true } = {}) {
    const clean = sanitizeControlState(rawState);
    if (force || clean.version >= controlState.version) {
      const prevAllow = controlState.dynamicAllowlist.join(",");
      const nextAllow = clean.dynamicAllowlist.join(",");
      const epochAdvanced = clean.cacheEpoch > controlState.cacheEpoch;
      controlState = clean;
      if (prevAllow !== nextAllow) {
        cachedAllowVer = -1;
      }
      if (epochAdvanced) {
        l1Cache.clear();
      }
    }
    lastControlSyncMs = Date.now();
    return {
      ok: true,
      version: controlState.version,
      cacheEpoch: controlState.cacheEpoch,
      paused: Date.now() < controlState.pausedUntilMs,
      pauseRemainingSec: Math.max(0, Math.ceil((controlState.pausedUntilMs - Date.now()) / 1000)),
      dynamicAllowlist: [...controlState.dynamicAllowlist],
      l1CacheEntries: l1Cache.size,
    };
  }

  function maybeSyncControlInBackground(env, ctx, nowMs) {
    if (!env?.QUICKAD_CONTROL) return;
    if (controlSyncInFlight) return;
    if (nowMs - lastControlSyncMs < CONTROL_SYNC_INTERVAL_MS) return;

    lastControlSyncMs = nowMs;
    const p = readControlStateFromKv(env.QUICKAD_CONTROL)
      .then((loaded) => {
        if (loaded && loaded.version > controlState.version) {
          applyControlState(loaded, { force: false });
        }
      })
      .catch(() => {})
      .finally(() => {
        controlSyncInFlight = null;
      });
    controlSyncInFlight = p;
    if (ctx && typeof ctx.waitUntil === "function") {
      ctx.waitUntil(p);
    }
  }

  function flushCache() {
    const cleared = l1Cache.size;
    l1Cache.clear();
    return { ok: true, clearedEntries: cleared, l1CacheEntries: 0, cacheEpoch: controlState.cacheEpoch };
  }

  function l1Lookup(key, nowMs) {
    const hit = l1Cache.get(key);
    if (!hit) return null;

    if (nowMs <= hit.expiresAt) {
      l1Cache.delete(key);
      l1Cache.set(key, hit);
      hit.hits++;
      return { hit, state: "fresh" };
    }
    if (nowMs <= hit.staleUntil) {
      l1Cache.delete(key);
      l1Cache.set(key, hit);
      hit.hits++;
      return { hit, state: "swr" };
    }
    if (nowMs <= hit.errorStaleUntil) {
      return { hit, state: "error-stale" };
    }
    l1Cache.delete(key);
    return null;
  }

  function l1Set(key, wireBytes, ttlSec, { nowMs = Date.now(), negative = false, prefetched = false } = {}) {
    if (l1Cache.has(key)) {
      l1Cache.delete(key);
    } else if (l1Cache.size >= L1_CACHE_MAX) {
      const lruKey = l1Cache.keys().next().value;
      if (lruKey !== undefined) l1Cache.delete(lruKey);
    }
    const expiresAt = nowMs + ttlSec * 1000;
    const staleWindow = negative ? NEGATIVE_STALE_MS : STALE_WINDOW_MS;
    const errWindow = negative ? NEGATIVE_STALE_MS : STALE_ERROR_WINDOW_MS;
    l1Cache.set(key, {
      wireBytes,
      ttl: ttlSec,
      cachedAt: nowMs,
      expiresAt,
      staleUntil: expiresAt + staleWindow,
      errorStaleUntil: expiresAt + errWindow,
      hits: prefetched ? 0 : 1,
      negative,
      prefetched,
      blockedCname: null,
    });
  }

  function l1SetBlockedCname(key, blockedPacket, ttlSec, { nowMs = Date.now(), target = "", matchedRule = "" } = {}) {
    if (l1Cache.has(key)) {
      l1Cache.delete(key);
    } else if (l1Cache.size >= L1_CACHE_MAX) {
      const lruKey = l1Cache.keys().next().value;
      if (lruKey !== undefined) l1Cache.delete(lruKey);
    }
    const expiresAt = nowMs + ttlSec * 1000;
    l1Cache.set(key, {
      wireBytes: blockedPacket,
      ttl: ttlSec,
      cachedAt: nowMs,
      expiresAt,
      staleUntil: expiresAt,
      errorStaleUntil: expiresAt,
      hits: 1,
      negative: true,
      prefetched: false,
      blockedCname: { target, matchedRule },
    });
  }

  function computeCachePolicy(inspected) {
    if (inspected.rcode === 0 && inspected.answerCount > 0) {
      return { cacheable: true, ttl: inspected.minTtl, negative: false };
    }
    if (inspected.rcode === 3 || (inspected.rcode === 0 && inspected.answerCount === 0)) {
      return { cacheable: true, ttl: inspected.negativeTtl, negative: true };
    }
    return { cacheable: false, ttl: 0, negative: false };
  }

  function isCnameBlocked(inspected, allowSet, customBlockSet) {
    if (!inspected.cnames || inspected.cnames.length === 0) return null;
    for (let i = 0; i < inspected.cnames.length; i++) {
      const target = inspected.cnames[i];
      const res = checkDomain(target, fuseMatcher, allowSet, customBlockSet, exactIndex, checkHooks);
      if (res.blocked) {
        return { target, matchedRule: res.matchedRule, reason: res.reason };
      }
    }
    return null;
  }

  async function storeInL2(edgeCacheReq, bytes, ttlSec, negative, nowMs) {
    if (!edgeCacheReq || !globalThis.caches?.default) return;
    const cacheResp = new Response(bytes, {
      headers: {
        "Content-Type": "application/dns-message",
        "Cache-Control": `public, max-age=${ttlSec}`,
        "X-QuickAD-TTL": String(ttlSec),
        "X-QuickAD-Cached-At": String(nowMs),
        "X-QuickAD-Negative": negative ? "1" : "0",
      },
    });
    await globalThis.caches.default.put(edgeCacheReq, cacheResp).catch(() => {});
  }

  async function revalidateBackground(
    cacheKey,
    outboundBytes,
    env,
    edgeCacheReq,
    allowSet,
    customBlockSet,
    cnameInspection,
    { isPrefetch = false, isCompanion = false } = {}
  ) {
    if (swrRefreshing.has(cacheKey)) return;
    if ((isPrefetch || isCompanion) && bgPrefetchActive >= MAX_BG_PREFETCH) return;

    swrRefreshing.add(cacheKey);
    if (isPrefetch || isCompanion) bgPrefetchActive++;

    try {
      const res = await upstreamClient.query(outboundBytes, env, { allowHedge: true });
      const inspected = inspectDnsResponse(res.bytes);

      if (cnameInspection && isCnameBlocked(inspected, allowSet, customBlockSet)) {
        l1Cache.delete(cacheKey);
        return;
      }

      const policy = computeCachePolicy(inspected);
      if (policy.cacheable) {
        const nowMs = Date.now();
        l1Set(cacheKey, res.bytes, policy.ttl, {
          nowMs,
          negative: policy.negative,
          prefetched: isCompanion,
        });
        await storeInL2(edgeCacheReq, res.bytes, policy.ttl, policy.negative, nowMs);
      }
    } catch {
      // Keep existing stale entry alive during transient upstream blips (RFC 8767)
    } finally {
      swrRefreshing.delete(cacheKey);
      if (isPrefetch || isCompanion) bgPrefetchActive = Math.max(0, bgPrefetchActive - 1);
    }
  }

  function shouldProactivelyPrefetch(hit, nowMs) {
    if (hit.negative || hit.hits < 2) return false;
    const remainingMs = hit.expiresAt - nowMs;
    if (remainingMs <= 0) return false;
    const thresholdMs = Math.min(30_000, Math.max(10_000, hit.ttl * 1000 * 0.25));
    return remainingMs <= thresholdMs;
  }

  function maybeScheduleCompanionPrefetch(
    qname,
    qclass,
    doBit,
    env,
    ctx,
    hasEdgeCacheApi,
    allowSet,
    customBlockSet,
    cnameInspection
  ) {
    // Opt-in only: modern macOS/iOS mDNSResponder already issues A + AAAA + HTTPS in parallel
    if (env.PREFETCH_COMPANION !== "true") return;
    if (!ctx || typeof ctx.waitUntil !== "function") return;
    if (bgPrefetchActive >= MAX_BG_PREFETCH) return;

    const companionTypes = [QTYPE.HTTPS, QTYPE.AAAA];
    const nowMs = Date.now();
    const epoch = controlState.cacheEpoch;

    for (let i = 0; i < companionTypes.length; i++) {
      if (bgPrefetchActive >= MAX_BG_PREFETCH) break;
      const compType = companionTypes[i];
      const compKey = `${qname}:${compType}:${qclass}:do${doBit}`;
      const existing = l1Cache.get(compKey);
      if (existing && nowMs < existing.expiresAt) continue;
      if (inflight.has(compKey) || swrRefreshing.has(compKey)) continue;

      const compQuery = buildDnsQuery(qname, compType, 0x0000);
      const compEdgeReq = hasEdgeCacheApi
        ? new Request(
            `https://cache.quickad.internal/dns/v${epoch}/${encodeURIComponent(qname)}/${compType}/${qclass}/do${doBit}`
          )
        : null;

      metrics.companionPrefetched++;
      ctx.waitUntil(
        revalidateBackground(
          compKey,
          compQuery,
          env,
          compEdgeReq,
          allowSet,
          customBlockSet,
          cnameInspection,
          { isCompanion: true }
        )
      );
    }
  }

  /**
   * Core DNS wire-format resolution pipeline (shared by HTTP DoH `/dns-query` AND local UDP/TCP daemon!).
   * Returns `{ status, packet, headers, error }`.
   */
  async function resolveDnsWire(queryBytes, env = {}, ctx = null) {
    const nowMs = Date.now();
    maybeSyncControlInBackground(env, ctx, nowMs);

    const blockMode = env.BLOCK_MODE === "nxdomain" ? "nxdomain" : "zero_ip";
    const cnameInspection = env.CNAME_INSPECTION !== "false";
    const useEdgeCache = env.EDGE_CACHE !== "false";
    const stripEcs = env.STRIP_ECS !== "false";
    const engineLabel = exactIndex ? `Rust-WASM-BinaryFuse16+${exactIndex.format}` : "Rust-WASM-BinaryFuse16";

    let question;
    try {
      question = parseDnsQuestion(queryBytes);
    } catch (err) {
      return { status: 400, error: `Malformed DNS packet: ${err.message}`, headers: {} };
    }

    metrics.totalQueries++;

    // 0. RFC 6761 / RFC 6303 Local & Private Reverse-DNS 0ms Fast-Path (with RFC 2308 SOA)
    if (isLocalOrPrivateZone(question.qname)) {
      metrics.localFastPath++;
      const nxPacket = buildBlockedResponse(queryBytes, question, "nxdomain", DEFAULT_BLOCKED_TTL_SEC);
      return {
        status: 200,
        packet: nxPacket,
        headers: {
          "Content-Type": "application/dns-message",
          "Cache-Control": `max-age=${DEFAULT_BLOCKED_TTL_SEC}`,
          "X-QuickAD-Engine": engineLabel,
          "X-QuickAD-Status": "LOCAL-FASTPATH",
        },
      };
    }

    const isPaused = nowMs < controlState.pausedUntilMs;
    const { allowSet, customBlockSet } = getRuleSets(env);

    // 1. Two-Stage Engine: Rust WASM O(1) BinaryFuse16 -> QADX v2 Exact Verification (0% FP, 0% FN)
    const t0 = performance.now();
    const direct = isPaused
      ? { blocked: false, matchedRule: null, reason: "paused", exactVerified: true }
      : checkDomain(question.qname, fuseMatcher, allowSet, customBlockSet, exactIndex, checkHooks);
    const lookupUs = Number(((performance.now() - t0) * 1000).toFixed(2));
    metrics.totalLookupUs += lookupUs;

    if (direct.blocked) {
      metrics.blockedDirect++;
      const blockedPacket = buildBlockedResponse(queryBytes, question, blockMode, DEFAULT_BLOCKED_TTL_SEC);
      return {
        status: 200,
        packet: blockedPacket,
        headers: {
          "Content-Type": "application/dns-message",
          "Cache-Control": `max-age=${DEFAULT_BLOCKED_TTL_SEC}`,
          "X-QuickAD-Engine": engineLabel,
          "X-QuickAD-Status": "BLOCKED",
          "X-QuickAD-Rule": direct.matchedRule || "",
          "X-QuickAD-Exact": direct.exactVerified ? "1" : "0",
          "X-QuickAD-Lookup-Us": String(lookupUs),
        },
      };
    }

    const cacheKey = `${question.qname}:${question.qtype}:${question.qclass}:do${question.doBit}`;
    const cacheEpoch = controlState.cacheEpoch;
    const hasEdgeCacheApi = Boolean(useEdgeCache && globalThis.caches?.default);
    let edgeCacheReq = null;
    const getEdgeCacheReq = () => {
      if (!edgeCacheReq && hasEdgeCacheApi) {
        edgeCacheReq = new Request(
          `https://cache.quickad.internal/dns/v${cacheEpoch}/${encodeURIComponent(question.qname)}/${question.qtype}/${question.qclass}/do${question.doBit}`
        );
      }
      return edgeCacheReq;
    };

    let emergencyStaleEntry = null;

    // 2. Tier-1 True LRU L1 RAM Cache (with binary wire RR TTL decrement & 0x20 casing preservation)
    if (useEdgeCache && !isPaused) {
      const l1Result = l1Lookup(cacheKey, nowMs);
      if (l1Result) {
        const { hit, state } = l1Result;
        const elapsedSec = Math.max(0, Math.floor((nowMs - hit.cachedAt) / 1000));

        if (state === "fresh") {
          const packet = rewriteCachedDnsPacket(hit.wireBytes, question.id, elapsedSec, {
            originalQuestion: question.rawQuestion,
            stripOptForNonEdns: !question.hasEdns,
          });
          metrics.cacheHitsL1++;

          if (hit.blockedCname) {
            metrics.blockedCname++;
            const remainingTtl = Math.max(1, Math.floor((hit.expiresAt - nowMs) / 1000));
            return {
              status: 200,
              packet,
              question,
              headers: {
                "Content-Type": "application/dns-message",
                "Cache-Control": `max-age=${remainingTtl}`,
                "X-QuickAD-Engine": engineLabel,
                "X-QuickAD-Status": "BLOCKED-CNAME",
                "X-QuickAD-Cache": "HIT-L1-CNAME",
                "X-QuickAD-CNAME": hit.blockedCname.target,
                "X-QuickAD-Rule": hit.blockedCname.matchedRule,
                "X-QuickAD-Lookup-Us": String(lookupUs),
              },
            };
          }

          metrics.allowedQueries++;
          if (hit.negative) metrics.negativeCacheHits++;
          if (hit.prefetched) {
            hit.prefetched = false;
            metrics.prefetchHits++;
          }

          let cacheStatus = hit.negative ? "HIT-L1-NEG" : "HIT-L1";

          if (shouldProactivelyPrefetch(hit, nowMs)) {
            metrics.prefetchTriggered++;
            cacheStatus = "HIT-L1-PREFETCH";
            const outboundForPrefetch = stripEcs
              ? stripEdnsClientSubnet(queryBytes, question)
              : queryBytes;
            const bgPromise = revalidateBackground(
              cacheKey,
              outboundForPrefetch,
              env,
              getEdgeCacheReq(),
              allowSet,
              customBlockSet,
              cnameInspection && direct.reason !== "allowlist",
              { isPrefetch: true }
            );
            if (ctx && typeof ctx.waitUntil === "function") {
              ctx.waitUntil(bgPromise);
            }
          }

          const remainingTtl = Math.max(1, Math.floor((hit.expiresAt - nowMs) / 1000));
          return {
            status: 200,
            packet,
            question,
            headers: {
              "Content-Type": "application/dns-message",
              "Cache-Control": `max-age=${remainingTtl}`,
              "X-QuickAD-Engine": engineLabel,
              "X-QuickAD-Status": "ALLOWED",
              "X-QuickAD-Cache": cacheStatus,
              "X-QuickAD-Lookup-Us": String(lookupUs),
            },
          };
        }

        if (state === "swr") {
          const packet = rewriteCachedDnsPacket(hit.wireBytes, question.id, elapsedSec, {
            forceTtlSec: SWR_RETURN_TTL_CLAMP_SEC,
            originalQuestion: question.rawQuestion,
            stripOptForNonEdns: !question.hasEdns,
          });
          metrics.cacheHitsSwr++;
          metrics.allowedQueries++;
          const outboundForSwr = stripEcs ? stripEdnsClientSubnet(queryBytes, question) : queryBytes;
          const bgPromise = revalidateBackground(
            cacheKey,
            outboundForSwr,
            env,
            getEdgeCacheReq(),
            allowSet,
            customBlockSet,
            cnameInspection && direct.reason !== "allowlist"
          );
          if (ctx && typeof ctx.waitUntil === "function") {
            ctx.waitUntil(bgPromise);
          }

          return {
            status: 200,
            packet,
            question,
            headers: {
              "Content-Type": "application/dns-message",
              "Cache-Control": `max-age=${SWR_RETURN_TTL_CLAMP_SEC}`,
              "X-QuickAD-Engine": engineLabel,
              "X-QuickAD-Status": "ALLOWED",
              "X-QuickAD-Cache": "HIT-SWR",
              "X-QuickAD-Lookup-Us": String(lookupUs),
            },
          };
        }

        if (state === "error-stale") {
          emergencyStaleEntry = hit;
        }
      }

      // 3. Tier-2 Cloudflare Datacenter Cache API (< 1-2ms, versioned by cacheEpoch + doBit)
      if (hasEdgeCacheApi) {
        try {
          const l2Res = await globalThis.caches.default.match(getEdgeCacheReq());
          if (l2Res) {
            const rawCached = new Uint8Array(await l2Res.arrayBuffer());
            const origTtl = Math.max(15, Number(l2Res.headers.get("X-QuickAD-TTL") || 60));
            const cachedAt = Number(l2Res.headers.get("X-QuickAD-Cached-At") || nowMs);
            const isNeg = l2Res.headers.get("X-QuickAD-Negative") === "1";
            const elapsedSec = Math.max(0, Math.floor((nowMs - cachedAt) / 1000));
            const remainingTtl = Math.max(5, origTtl - elapsedSec);

            l1Set(cacheKey, rawCached, remainingTtl, { nowMs: cachedAt, negative: isNeg });
            metrics.cacheHitsL2++;
            metrics.allowedQueries++;
            if (isNeg) metrics.negativeCacheHits++;

            const packet = rewriteCachedDnsPacket(rawCached, question.id, elapsedSec, {
              originalQuestion: question.rawQuestion,
              stripOptForNonEdns: !question.hasEdns,
            });
            return {
              status: 200,
              packet,
              question,
              headers: {
                "Content-Type": "application/dns-message",
                "Cache-Control": `max-age=${remainingTtl}`,
                "X-QuickAD-Engine": engineLabel,
                "X-QuickAD-Status": "ALLOWED",
                "X-QuickAD-Cache": isNeg ? "HIT-EDGE-NEG" : "HIT-EDGE",
                "X-QuickAD-Lookup-Us": String(lookupUs),
              },
            };
          }
        } catch {
          // Fall through cleanly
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

    // 5. In-Flight Coalescing + Resilient Multi-Upstream Fetch
    let upstreamBytes;
    let inspected;
    let upstreamMeta;
    try {
      let pending = inflight.get(cacheKey);
      if (pending) {
        metrics.coalescedHits++;
      } else {
        pending = (async () => {
          const res = await upstreamClient.query(outboundBytes, env, { allowHedge: true });
          return {
            bytes: res.bytes,
            inspected: inspectDnsResponse(res.bytes),
            upstreamHost: res.upstreamHost,
            usedFallback: res.usedFallback,
            hedged: res.hedged,
          };
        })();
        inflight.set(cacheKey, pending);
      }
      try {
        const resObj = await pending;
        upstreamBytes = resObj.bytes;
        inspected = resObj.inspected;
        upstreamMeta = resObj;
      } finally {
        if (inflight.get(cacheKey) === pending) {
          inflight.delete(cacheKey);
        }
      }
    } catch (err) {
      if (emergencyStaleEntry) {
        metrics.staleOnErrorHits++;
        metrics.allowedQueries++;
        const staleElapsed = Math.max(0, Math.floor((nowMs - emergencyStaleEntry.cachedAt) / 1000));
        const stalePacket = rewriteCachedDnsPacket(emergencyStaleEntry.wireBytes, question.id, staleElapsed, {
          forceTtlSec: SWR_RETURN_TTL_CLAMP_SEC,
          originalQuestion: question.rawQuestion,
          stripOptForNonEdns: !question.hasEdns,
        });
        return {
          status: 200,
          packet: stalePacket,
          question,
          headers: {
            "Content-Type": "application/dns-message",
            "Cache-Control": `max-age=${SWR_RETURN_TTL_CLAMP_SEC}`,
            "X-QuickAD-Engine": engineLabel,
            "X-QuickAD-Status": "ALLOWED",
            "X-QuickAD-Cache": "STALE-ON-ERROR",
            "X-QuickAD-Lookup-Us": String(lookupUs),
          },
        };
      }
      return { status: 502, error: `Upstream DNS error: ${err.message}`, headers: {} };
    }

    if (upstreamMeta.usedFallback) metrics.upstreamFallbackHits++;
    if (upstreamMeta.hedged) metrics.upstreamHedgedHits++;

    // 6. Deep CNAME Cloaking Inspection (verified via Stage 1 + Stage 2 Exact Index & cached in L1/L2!)
    if (!isPaused && cnameInspection && direct.reason !== "allowlist" && inspected.cnames.length > 0) {
      const cnameHit = isCnameBlocked(inspected, allowSet, customBlockSet);
      if (cnameHit) {
        metrics.blockedCname++;
        const cnameTtl = Math.max(60, Math.min(DEFAULT_BLOCKED_TTL_SEC, inspected.minTtl || DEFAULT_BLOCKED_TTL_SEC));
        const blockedPacket = buildBlockedResponse(queryBytes, question, blockMode, cnameTtl);
        if (useEdgeCache) {
          const storeNow = Date.now();
          l1SetBlockedCname(cacheKey, blockedPacket, cnameTtl, {
            nowMs: storeNow,
            target: cnameHit.target,
            matchedRule: cnameHit.matchedRule || "",
          });
          if (hasEdgeCacheApi) {
            const putPromise = storeInL2(getEdgeCacheReq(), blockedPacket, cnameTtl, true, storeNow);
            if (ctx && typeof ctx.waitUntil === "function") {
              ctx.waitUntil(putPromise);
            }
          }
        }
        return {
          status: 200,
          packet: blockedPacket,
          question,
          headers: {
            "Content-Type": "application/dns-message",
            "Cache-Control": `max-age=${cnameTtl}`,
            "X-QuickAD-Engine": engineLabel,
            "X-QuickAD-Status": "BLOCKED-CNAME",
            "X-QuickAD-CNAME": cnameHit.target,
            "X-QuickAD-Rule": cnameHit.matchedRule || "",
            "X-QuickAD-Lookup-Us": String(lookupUs),
          },
        };
      }
    }

    // 7. Store verified clean response (positive OR RFC 2308 negative) in L1 & L2 Cache
    const cachePolicy = computeCachePolicy(inspected);
    if (useEdgeCache && !isPaused && cachePolicy.cacheable) {
      const storeNow = Date.now();
      l1Set(cacheKey, upstreamBytes, cachePolicy.ttl, {
        nowMs: storeNow,
        negative: cachePolicy.negative,
      });
      if (hasEdgeCacheApi) {
        const putPromise = storeInL2(
          getEdgeCacheReq(),
          upstreamBytes,
          cachePolicy.ttl,
          cachePolicy.negative,
          storeNow
        );
        if (ctx && typeof ctx.waitUntil === "function") {
          ctx.waitUntil(putPromise);
        }
      }

      if (!cachePolicy.negative && question.qtype === QTYPE.A) {
        maybeScheduleCompanionPrefetch(
          question.qname,
          question.qclass,
          question.doBit,
          env,
          ctx,
          hasEdgeCacheApi,
          allowSet,
          customBlockSet,
          cnameInspection && direct.reason !== "allowlist"
        );
      }
    }

    metrics.allowedQueries++;
    const finalPacket = rewriteCachedDnsPacket(upstreamBytes, question.id, 0, {
      originalQuestion: question.rawQuestion,
      stripOptForNonEdns: !question.hasEdns,
    });
    const cacheHeader = cachePolicy.negative ? "MISS-NEG" : "MISS";

    return {
      status: 200,
      packet: finalPacket,
      question,
      headers: {
        "Content-Type": "application/dns-message",
        "Cache-Control": `max-age=${cachePolicy.cacheable ? cachePolicy.ttl : 30}`,
        "X-QuickAD-Engine": engineLabel,
        "X-QuickAD-Status": "ALLOWED",
        "X-QuickAD-Cache": cacheHeader,
        "X-QuickAD-Upstream": upstreamMeta.upstreamHost,
        "X-QuickAD-Fallback": upstreamMeta.usedFallback ? "1" : "0",
        "X-QuickAD-Hedged": upstreamMeta.hedged ? "1" : "0",
        "X-QuickAD-Lookup-Us": String(lookupUs),
      },
    };
  }

  async function handleDnsQuery(request, url, env, ctx) {
    let queryBytes;
    if (request.method === "POST") {
      const bounded = await readBoundedQueryBytes(request, MAX_DNS_QUERY_BYTES);
      if (!bounded.ok) {
        return new Response(bounded.error, { status: bounded.status });
      }
      queryBytes = bounded.bytes;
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
      if (queryBytes.byteLength > MAX_DNS_QUERY_BYTES) {
        return new Response(`DNS query exceeds ${MAX_DNS_QUERY_BYTES} bytes`, { status: 413 });
      }
    } else {
      return new Response("Method Not Allowed", {
        status: 405,
        headers: { Allow: "GET, POST" },
      });
    }

    const resolved = await resolveDnsWire(queryBytes, env, ctx);
    if (resolved.status !== 200) {
      return new Response(resolved.error || "DNS error", { status: resolved.status });
    }
    return new Response(resolved.packet, {
      status: 200,
      headers: resolved.headers,
    });
  }

  async function checkDomainLive(rawDomain, liveCname = false, env = {}) {
    const domain = normalizeDomain(rawDomain);
    if (!domain) {
      return { error: "Missing domain parameter", status: 400 };
    }

    const { allowSet, customBlockSet } = getRuleSets(env);
    const t0 = performance.now();
    const direct = checkDomain(domain, fuseMatcher, allowSet, customBlockSet, exactIndex, checkHooks);
    const lookupUs = Number(((performance.now() - t0) * 1000).toFixed(2));

    let cnameChain = [];
    let cnameBlocked = false;
    let cnameMatchedRule = null;
    let upstreamMs = null;
    let upstreamHost = null;

    if (!direct.blocked && liveCname && direct.reason !== "allowlist") {
      try {
        const q = buildDnsQuery(domain, QTYPE.A);
        const u0 = performance.now();
        const res = await upstreamClient.query(q, env, { allowHedge: true });
        upstreamMs = Number((performance.now() - u0).toFixed(2));
        upstreamHost = res.upstreamHost;
        const inspected = inspectDnsResponse(res.bytes);
        cnameChain = inspected.cnames;
        const hit = isCnameBlocked(inspected, allowSet, customBlockSet);
        if (hit) {
          cnameBlocked = true;
          cnameMatchedRule = hit.matchedRule;
        }
      } catch {
        // Best effort when upstream unreachable
      }
    }

    const blocked = direct.blocked || cnameBlocked;
    return {
      domain,
      blocked,
      exactVerified: Boolean(exactIndex),
      engine: exactIndex ? `rust-wasm-binary-fuse-16+${exactIndex.format.toLowerCase()}` : fuseMatcher.engine,
      status: direct.blocked ? "BLOCKED" : cnameBlocked ? "BLOCKED-CNAME" : "ALLOWED",
      matchedRule: direct.matchedRule || cnameMatchedRule,
      reason: direct.blocked ? direct.reason : cnameBlocked ? "cname-cloaking" : direct.reason,
      lookupUs,
      upstreamMs,
      upstreamHost,
      cnameChain,
      totalDomains: meta.domainCount || fuseMatcher.domainCount,
    };
  }

  async function getStatsSnapshot(env = {}) {
    if (env?.QUICKAD_CONTROL) {
      const loaded = await readControlStateFromKv(env.QUICKAD_CONTROL);
      if (loaded && loaded.version > controlState.version) {
        applyControlState(loaded, { force: false });
      }
    }

    const totalBlocked = metrics.blockedDirect + metrics.blockedCname;
    const totalCacheHits =
      metrics.cacheHitsL1 + metrics.cacheHitsSwr + metrics.cacheHitsL2 + metrics.staleOnErrorHits;
    const avgLookupUs =
      metrics.totalQueries > 0
        ? Number((metrics.totalLookupUs / metrics.totalQueries).toFixed(2))
        : 0;
    const blockRatePct =
      metrics.totalQueries > 0
        ? Number(((totalBlocked / metrics.totalQueries) * 100).toFixed(1))
        : 0;
    const pauseRemainingSec = Math.max(0, Math.ceil((controlState.pausedUntilMs - Date.now()) / 1000));

    return {
      service: "QuickAD",
      version: "3.1.0",
      statsScope: "single-isolate-ephemeral",
      engine: exactIndex ? `rust-wasm-binary-fuse-16+${exactIndex.format.toLowerCase()}` : fuseMatcher.engine,
      exactVerification: Boolean(exactIndex),
      historyLogging: false,
      paused: pauseRemainingSec > 0,
      pauseRemainingSec,
      controlVersion: controlState.version,
      cacheEpoch: controlState.cacheEpoch,
      dynamicAllowlist: [...controlState.dynamicAllowlist],
      l1CacheEntries: l1Cache.size,
      l1CacheMax: L1_CACHE_MAX,
      upstreamHealth: upstreamClient.snapshotHealth(),
      meta,
      runtime: {
        ...metrics,
        totalBlocked,
        totalCacheHits,
        blockRatePct,
        avgLookupUs,
      },
    };
  }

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

    if (pathname === "/health") {
      return Response.json(
        {
          ok: true,
          service: "QuickAD",
          version: "3.2.0",
          engine: exactIndex ? `rust-wasm-binary-fuse-16+${exactIndex.format.toLowerCase()}` : fuseMatcher.engine,
          exactVerification: Boolean(exactIndex),
          historyLogging: false,
          adminSeparated: true,
          domains: meta.domainCount || fuseMatcher.domainCount,
          effectiveRules: meta.effectiveRuleCount || fuseMatcher.domainCount,
          colo: request.cf?.colo || "LOCAL",
        },
        { headers: { "Cache-Control": "no-store" } }
      );
    }

    if (pathname === "/" || pathname === "/index.html") {
      const html = renderResolverStatusHtml({
        origin: url.origin,
        adminUrl: env.ADMIN_URL || "",
        colo: request.cf?.colo || "LOCAL",
        meta,
      });
      return new Response(html, {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "X-Content-Type-Options": "nosniff",
          "X-Frame-Options": "DENY",
          "Referrer-Policy": "no-referrer",
          "Cache-Control": "no-store",
        },
      });
    }

    return new Response("Not Found", { status: 404 });
  }

  handleRequest._expireL1EntryForTest = (key, mode = "swr") => {
    const targetKey = l1Cache.has(key) ? key : `${key}:do0`;
    const hit = l1Cache.get(targetKey);
    if (!hit) return;
    const now = Date.now();
    if (mode === "near-expiry") {
      hit.hits = Math.max(hit.hits, 2);
      hit.expiresAt = now + 5_000;
    } else if (mode === "error-stale") {
      hit.cachedAt = now - STALE_WINDOW_MS - 120_000;
      hit.expiresAt = now - STALE_WINDOW_MS - 10_000;
      hit.staleUntil = now - 5_000;
      hit.errorStaleUntil = now + 60_000;
    } else {
      hit.cachedAt = now - 90_000;
      hit.expiresAt = now - 1000;
    }
  };
  handleRequest._resetUpstreamHealthForTest = () => upstreamClient.resetHealth();

  return {
    handleRequest,
    resolveDnsWire,
    getStatsSnapshot,
    checkDomainLive,
    applyControlState,
    flushCache,
    _expireL1EntryForTest: handleRequest._expireL1EntryForTest,
    _resetUpstreamHealthForTest: handleRequest._resetUpstreamHealthForTest,
  };
}

export function createQuickADHandler(opts) {
  return createQuickADResolver(opts).handleRequest;
}
