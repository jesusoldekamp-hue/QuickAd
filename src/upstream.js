// QuickAD v3.0 — Resilient Multi-Upstream DoH Client
// - Configurable primary + fallback DoH endpoints (1.1.1.1 -> dns.google -> quad9)
// - Per-attempt AbortController timeout (no hung DNS sockets)
// - Tail-latency hedging (Jeff Dean "The Tail at Scale"): fires secondary ONLY when
//   primary stalls past `hedgeDelayMs`, racing both and aborting the loser cleanly
// - Lightweight per-isolate circuit breaker (skips repeatedly failing upstream for 30s)

const DEFAULT_PRIMARY_DOH = "https://cloudflare-dns.com/dns-query";
const DEFAULT_FALLBACK_DOH = "https://dns.google/dns-query,https://dns.quad9.net/dns-query";
const DEFAULT_TIMEOUT_MS = 1800;
const DEFAULT_HEDGE_DELAY_MS = 300;
const CIRCUIT_FAILURE_THRESHOLD = 3;
const CIRCUIT_COOLDOWN_MS = 30_000;

export function parseUpstreamList(env = {}) {
  const primary = (env.UPSTREAM_DOH || DEFAULT_PRIMARY_DOH).trim();
  const fallbackRaw =
    env.FALLBACK_DOH !== undefined ? String(env.FALLBACK_DOH) : DEFAULT_FALLBACK_DOH;

  const list = [];
  const seen = new Set();
  for (const candidate of [primary, ...fallbackRaw.split(",")]) {
    const url = candidate.trim();
    if (url && !seen.has(url)) {
      seen.add(url);
      list.push(url);
    }
  }
  return list.length > 0 ? list : [DEFAULT_PRIMARY_DOH];
}

function getHostLabel(url) {
  try {
    return new URL(url).hostname;
  } catch {
    return url;
  }
}

/**
 * Create a resilient DoH upstream router with circuit breaking, timeout protection,
 * automatic failover, and tail-latency hedging.
 */
export function createUpstreamClient(fetchImpl = fetch) {
  // url -> { consecutiveFailures, openUntilMs, totalOk, totalFail }
  const health = new Map();

  function getHealth(url) {
    let h = health.get(url);
    if (!h) {
      h = { consecutiveFailures: 0, openUntilMs: 0, totalOk: 0, totalFail: 0 };
      health.set(url, h);
    }
    return h;
  }

  function recordSuccess(url) {
    const h = getHealth(url);
    h.consecutiveFailures = 0;
    h.openUntilMs = 0;
    h.totalOk++;
  }

  function recordFailure(url, nowMs = Date.now()) {
    const h = getHealth(url);
    h.consecutiveFailures++;
    h.totalFail++;
    if (h.consecutiveFailures >= CIRCUIT_FAILURE_THRESHOLD) {
      h.openUntilMs = nowMs + CIRCUIT_COOLDOWN_MS;
    }
  }

  function isCircuitOpen(url, nowMs = Date.now()) {
    const h = health.get(url);
    return Boolean(h && h.openUntilMs > nowMs);
  }

  async function singleAttempt(url, queryBytes, timeoutMs, externalSignal = null) {
    const controller = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);

    const onExternalAbort = () => controller.abort();
    if (externalSignal) {
      if (externalSignal.aborted) {
        clearTimeout(timer);
        throw new Error("Aborted before start");
      }
      externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }

    const t0 = performance.now();
    try {
      const res = await fetchImpl(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/dns-message",
          Accept: "application/dns-message",
        },
        body: queryBytes,
        signal: controller.signal,
      });

      if (!res.ok) {
        // Drain/cancel body to avoid leaked connections in Workers runtime
        try {
          await res.body?.cancel();
        } catch {}
        throw new Error(`Upstream DoH HTTP ${res.status} (${getHostLabel(url)})`);
      }

      const bytes = new Uint8Array(await res.arrayBuffer());
      if (bytes.byteLength < 12) {
        throw new Error(`Upstream DoH malformed short packet (${getHostLabel(url)})`);
      }

      recordSuccess(url);
      return {
        bytes,
        upstreamUrl: url,
        upstreamHost: getHostLabel(url),
        upstreamMs: Number((performance.now() - t0).toFixed(2)),
      };
    } catch (err) {
      // Only penalize upstream circuit if it wasn't aborted because the peer won the hedge race
      if (!externalSignal?.aborted) {
        recordFailure(url);
      }
      if (timedOut) {
        throw new Error(`Upstream DoH timeout after ${timeoutMs}ms (${getHostLabel(url)})`);
      }
      throw err;
    } finally {
      clearTimeout(timer);
      if (externalSignal) {
        externalSignal.removeEventListener("abort", onExternalAbort);
      }
    }
  }

  /**
   * Forward DNS wire query across primary + fallback upstreams with optional tail-latency hedging.
   *
   * @param {Uint8Array} queryBytes
   * @param {object} [env]
   * @param {{ allowHedge?: boolean }} [opts]
   */
  async function query(queryBytes, env = {}, { allowHedge = true } = {}) {
    const upstreams = parseUpstreamList(env);
    const timeoutMs = Math.max(200, Math.min(8000, Number(env.UPSTREAM_TIMEOUT_MS || DEFAULT_TIMEOUT_MS)));
    const hedgeDelayMs =
      env.HEDGE_DELAY_MS !== undefined
        ? Math.max(0, Math.min(3000, Number(env.HEDGE_DELAY_MS)))
        : DEFAULT_HEDGE_DELAY_MS;

    const nowMs = Date.now();
    const healthy = [];
    const degraded = [];
    for (let i = 0; i < upstreams.length; i++) {
      if (isCircuitOpen(upstreams[i], nowMs)) degraded.push(upstreams[i]);
      else healthy.push(upstreams[i]);
    }
    // Always try healthy upstreams first, then fall back to open-circuit ones as last resort
    const ordered = healthy.length > 0 ? [...healthy, ...degraded] : upstreams;
    const primaryUrl = ordered[0];
    const usedCircuitBypass = primaryUrl !== upstreams[0];

    // Fast path: only 1 upstream or hedging disabled -> sequential failover
    if (ordered.length === 1 || !allowHedge || hedgeDelayMs === 0) {
      let lastErr = null;
      for (let i = 0; i < ordered.length; i++) {
        try {
          const result = await singleAttempt(ordered[i], queryBytes, timeoutMs);
          return {
            ...result,
            usedFallback: i > 0 || usedCircuitBypass,
            hedged: false,
          };
        } catch (err) {
          lastErr = err;
        }
      }
      throw lastErr || new Error("All DNS upstreams failed");
    }

    // Hedged race between ordered[0] and ordered[1] (with fallback to ordered[2..])
    const secondaryUrl = ordered[1];
    const primaryAbort = new AbortController();
    const secondaryAbort = new AbortController();

    let hedged = false;
    let settled = false;
    let hedgeTimer = null;

    const raceResult = await new Promise((resolve, reject) => {
      let primaryFailed = false;
      let secondaryStarted = false;
      let secondaryFailed = false;
      let lastErr = null;

      const finishWin = (res, isSecondary) => {
        if (settled) return;
        settled = true;
        if (hedgeTimer) clearTimeout(hedgeTimer);
        if (isSecondary) primaryAbort.abort();
        else secondaryAbort.abort();
        resolve({
          ...res,
          usedFallback: isSecondary || usedCircuitBypass,
          hedged: isSecondary && hedged,
        });
      };

      const startSecondary = (triggeredByHedge) => {
        if (secondaryStarted || settled) return;
        secondaryStarted = true;
        if (triggeredByHedge) hedged = true;
        singleAttempt(secondaryUrl, queryBytes, timeoutMs, secondaryAbort.signal)
          .then((res) => finishWin(res, true))
          .catch((err) => {
            secondaryFailed = true;
            lastErr = err;
            if (primaryFailed && !settled) {
              settled = true;
              reject(lastErr);
            }
          });
      };

      hedgeTimer = setTimeout(() => {
        if (!settled) startSecondary(true);
      }, hedgeDelayMs);

      singleAttempt(primaryUrl, queryBytes, timeoutMs, primaryAbort.signal)
        .then((res) => finishWin(res, false))
        .catch((err) => {
          primaryFailed = true;
          lastErr = err;
          if (hedgeTimer) clearTimeout(hedgeTimer);
          if (!secondaryStarted) {
            // Immediate failover on primary error (0ms extra wait)
            startSecondary(false);
          } else if (secondaryFailed && !settled) {
            settled = true;
            reject(lastErr);
          }
        });
    }).catch(async (err) => {
      // Try remaining tertiary fallbacks (e.g. Quad9) if both primary & secondary failed
      let lastErr = err;
      for (let i = 2; i < ordered.length; i++) {
        try {
          const res = await singleAttempt(ordered[i], queryBytes, timeoutMs);
          return { ...res, usedFallback: true, hedged: false };
        } catch (nextErr) {
          lastErr = nextErr;
        }
      }
      throw lastErr;
    });

    return raceResult;
  }

  function snapshotHealth() {
    const out = {};
    const nowMs = Date.now();
    for (const [url, h] of health.entries()) {
      out[getHostLabel(url)] = {
        ok: h.totalOk,
        fail: h.totalFail,
        consecutiveFailures: h.consecutiveFailures,
        circuitOpen: h.openUntilMs > nowMs,
      };
    }
    return out;
  }

  function resetHealth() {
    health.clear();
  }

  return { query, snapshotHealth, resetHealth };
}
