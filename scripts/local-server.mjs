#!/usr/bin/env node
/**
 * QuickAD v3.0 Local Node.js Server
 * Runs BOTH separated services locally:
 *   - Public DNS Resolver : http://127.0.0.1:8787 (zero auth, zero query history)
 *   - Private Admin Panel : http://127.0.0.1:8788 (server-side ADMIN_TOKEN auth required)
 */

import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createWasmFuseMatcher } from "../src/hash.js";
import { createExactIndex } from "../src/exact.js";
import { createQuickADResolver } from "../src/engine.js";
import { createQuickADAdminHandler } from "../src/admin.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const WASM_PATH = path.join(ROOT, "src", "wasm", "quickad_engine.wasm");
const BFUSE_PATH = path.join(ROOT, "src", "data", "blocklist.bfuse");
const EXACT_PATH = path.join(ROOT, "src", "data", "blocklist.exact");
const META_PATH = path.join(ROOT, "src", "data", "meta.json");

const wasmModule = new WebAssembly.Module(fs.readFileSync(WASM_PATH));
const filterBytes = fs.readFileSync(BFUSE_PATH);
const exactBytes = fs.existsSync(EXACT_PATH) ? fs.readFileSync(EXACT_PATH) : null;
const meta = JSON.parse(fs.readFileSync(META_PATH, "utf8"));

const fuseMatcher = createWasmFuseMatcher(wasmModule, filterBytes);
const exactIndex = exactBytes ? createExactIndex(exactBytes) : null;
const resolver = createQuickADResolver({ fuseMatcher, exactIndex, meta });

const RESOLVER_PORT = Number(process.env.PORT || 8787);
const ADMIN_PORT = Number(process.env.ADMIN_PORT || 8788);

const resolverBridge = {
  getStats: () => resolver.getStatsSnapshot(process.env),
  checkDomain: (domain, live) => resolver.checkDomainLive(domain, live, process.env),
  syncControl: (state) => resolver.applyControlState(state, { force: true }),
  flushCache: () => resolver.flushCache(),
};
const adminHandler = createQuickADAdminHandler({ meta, resolverBridge });

function attachWebHandler(handler, port, extraEnv = {}) {
  return http.createServer(async (req, res) => {
    try {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const body = chunks.length > 0 ? Buffer.concat(chunks) : undefined;
      const url = `http://${req.headers.host || `127.0.0.1:${port}`}${req.url}`;

      const webReq = new Request(url, {
        method: req.method,
        headers: req.headers,
        body: req.method === "GET" || req.method === "HEAD" ? undefined : body,
      });

      const webRes = await handler(webReq, { ...process.env, ...extraEnv });
      res.statusCode = webRes.status;
      webRes.headers.forEach((v, k) => res.setHeader(k, v));
      const resBuf = Buffer.from(await webRes.arrayBuffer());
      res.end(resBuf);
    } catch (err) {
      res.statusCode = 500;
      res.end(`QuickAD Error: ${err.message}`);
    }
  });
}

const resolverServer = attachWebHandler(resolver.handleRequest, RESOLVER_PORT, {
  ADMIN_URL: `http://127.0.0.1:${ADMIN_PORT}`,
});
const adminServer = attachWebHandler(adminHandler, ADMIN_PORT, {
  RESOLVER_URL: `http://127.0.0.1:${RESOLVER_PORT}`,
});

resolverServer.listen(RESOLVER_PORT, "127.0.0.1", () => {
  console.log(`⚡ QuickAD v3.0 Resolver running at http://127.0.0.1:${RESOLVER_PORT}`);
  console.log(`   • Protected rules : ${(meta.domainCount || 0).toLocaleString()} domains (Exact QADX: ${Boolean(exactIndex)})`);
  console.log(`   • DoH Endpoint    : http://127.0.0.1:${RESOLVER_PORT}/dns-query`);
  console.log(`   • Apple Profile   : http://127.0.0.1:${RESOLVER_PORT}/apple.mobileconfig`);
});

adminServer.listen(ADMIN_PORT, "127.0.0.1", () => {
  console.log(`🔐 QuickAD v3.0 Admin Panel running at http://127.0.0.1:${ADMIN_PORT}`);
  if (!process.env.ADMIN_TOKEN) {
    console.log("   • Fail-closed active: export ADMIN_TOKEN='<secret>=16+ chars' to unlock Admin.");
  }
});
