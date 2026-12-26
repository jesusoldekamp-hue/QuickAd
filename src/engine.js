// QuickAD Core Edge Engine — Runtime-agnostic (Cloudflare Workers + Node.js)
// Implements RFC 8484 DoH, Zero-Copy 64-bit Binary Lookup, Deep CNAME Cloaking Inspection,
// Dynamic Apple .mobileconfig generation, Live Domain Inspector API, and Control Panel UI.

import { checkDomain, normalizeDomain } from "./hash.js";
import {
  QTYPE,
  base64UrlDecode,
  buildBlockedResponse,
  buildDnsQuery,
  inspectDnsResponse,
  parseDnsQuestion,
} from "./dns.js";
import { generateAppleMobileConfig } from "./mobileconfig.js";
import { renderDashboardHtml } from "./ui.js";

function parseCsvSet(csv, baseList = []) {
  const set = new Set();
  for (const d of baseList) {
    const n = normalizeDomain(d);
    if (n) set.add(n);
  }
  if (typeof csv === "string" && csv.trim()) {
    for (const part of csv.split(",")) {
      const n = normalizeDomain(part);
      if (n) set.add(n);
    }
  }
  return set;
}

/**
 * Create a QuickAD request handler bound to a zero-copy BigUint64Array blocklist index.
 * @param {{ blockIndex: BigUint64Array, meta: object, fetchImpl?: typeof fetch }} opts
 */
export function createQuickADHandler({ blockIndex, meta, fetchImpl = fetch }) {
  // Isolate-level telemetry (resets on cold start, zero storage cost)
  const metrics = {
    startedAt: new Date().toISOString(),
    totalQueries: 0,
    blockedDirect: 0,
    blockedCname: 0,
    allowedQueries: 0,
    totalLookupUs: 0,
  };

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

  async function handleDnsQuery(request, url, env) {
    const upstreamUrl = env.UPSTREAM_DOH || "https://cloudflare-dns.com/dns-query";
    const blockMode = env.BLOCK_MODE === "nxdomain" ? "nxdomain" : "zero_ip";
    const cnameInspection = env.CNAME_INSPECTION !== "false";
    const allowSet = parseCsvSet(env.ALLOWLIST, meta.defaultAllowlist || []);
    const customBlockSet = parseCsvSet(env.CUSTOM_BLOCKLIST);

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

    // 1. Direct zero-copy O(log N) lookup
    const t0 = performance.now();
    const direct = checkDomain(question.qname, blockIndex, allowSet, customBlockSet);
    const lookupUs = Math.round((performance.now() - t0) * 1000);
    metrics.totalLookupUs += lookupUs;

    if (direct.blocked) {
      metrics.blockedDirect++;
      const blockedPacket = buildBlockedResponse(queryBytes, question, blockMode);
      return new Response(blockedPacket, {
        status: 200,
        headers: {
          "Content-Type": "application/dns-message",
          "Cache-Control": "max-age=60",
          "X-QuickAD-Status": "BLOCKED",
          "X-QuickAD-Rule": direct.matchedRule || "",
          "X-QuickAD-Reason": direct.reason,
          "X-QuickAD-Lookup-Us": String(lookupUs),
        },
      });
    }

    // 2. Forward to ultra-fast upstream (Cloudflare 1.1.1.1 same-network edge)
    let upstreamBytes;
    try {
      upstreamBytes = await forwardUpstream(queryBytes, upstreamUrl);
    } catch (err) {
      return new Response(`Upstream DNS error: ${err.message}`, { status: 502 });
    }

    // 3. Deep CNAME Cloaking Inspection (only if domain wasn't explicitly allowlisted)
    const inspected = inspectDnsResponse(upstreamBytes);
    if (cnameInspection && direct.reason !== "allowlist" && inspected.cnames.length > 0) {
      for (const cnameTarget of inspected.cnames) {
        const cnameCheck = checkDomain(cnameTarget, blockIndex, allowSet, customBlockSet);
        if (cnameCheck.blocked) {
          metrics.blockedCname++;
          const blockedPacket = buildBlockedResponse(queryBytes, question, blockMode);
          return new Response(blockedPacket, {
            status: 200,
            headers: {
              "Content-Type": "application/dns-message",
              "Cache-Control": "max-age=60",
              "X-QuickAD-Status": "BLOCKED-CNAME",
              "X-QuickAD-CNAME": cnameTarget,
              "X-QuickAD-Rule": cnameCheck.matchedRule || "",
              "X-QuickAD-Lookup-Us": String(lookupUs),
            },
          });
        }
      }
    }

    metrics.allowedQueries++;
    return new Response(upstreamBytes, {
      status: 200,
      headers: {
        "Content-Type": "application/dns-message",
        "Cache-Control": `max-age=${inspected.minTtl}`,
        "X-QuickAD-Status": "ALLOWED",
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

    const allowSet = parseCsvSet(env.ALLOWLIST, meta.defaultAllowlist || []);
    const customBlockSet = parseCsvSet(env.CUSTOM_BLOCKLIST);
    const upstreamUrl = env.UPSTREAM_DOH || "https://cloudflare-dns.com/dns-query";

    const t0 = performance.now();
    const direct = checkDomain(domain, blockIndex, allowSet, customBlockSet);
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
          const res = checkDomain(target, blockIndex, allowSet, customBlockSet);
          if (res.blocked) {
            cnameBlocked = true;
            cnameMatchedRule = res.matchedRule;
            break;
          }
        }
      } catch {
        // Live upstream inspection is best-effort in offline/local tests
      }
    }

    const blocked = direct.blocked || cnameBlocked;
    return Response.json(
      {
        domain,
        blocked,
        status: direct.blocked ? "BLOCKED" : cnameBlocked ? "BLOCKED-CNAME" : "ALLOWED",
        matchedRule: direct.matchedRule || cnameMatchedRule,
        reason: direct.blocked ? direct.reason : cnameBlocked ? "cname-cloaking" : direct.reason,
        lookupUs,
        upstreamMs,
        cnameChain,
        edgeColo: request.cf?.colo || "LOCAL",
        totalDomains: blockIndex.length,
      },
      {
        headers: { "Cache-Control": "no-store" },
      }
    );
  }

  function handleApiStats(request) {
    const totalBlocked = metrics.blockedDirect + metrics.blockedCname;
    const avgLookupUs =
      metrics.totalQueries > 0
        ? Number((metrics.totalLookupUs / metrics.totalQueries).toFixed(2))
        : 0;
    const blockRatePct =
      metrics.totalQueries > 0
        ? Number(((totalBlocked / metrics.totalQueries) * 100).toFixed(1))
        : 0;

    return Response.json(
      {
        service: "QuickAD",
        edgeColo: request.cf?.colo || "LOCAL",
        country: request.cf?.country || "MX",
        meta,
        runtime: {
          ...metrics,
          totalBlocked,
          blockRatePct,
          avgLookupUs,
        },
      },
      {
        headers: { "Cache-Control": "no-store" },
      }
    );
  }

  return async function handleRequest(request, env = {}) {
    const url = new URL(request.url);
    const { pathname } = url;

    if (pathname === "/dns-query") {
      return handleDnsQuery(request, url, env);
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

    if (pathname === "/health") {
      return Response.json({
        ok: true,
        service: "QuickAD",
        domains: blockIndex.length,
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
  };
}
