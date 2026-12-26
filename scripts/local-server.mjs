#!/usr/bin/env node
/**
 * QuickAD v2.0 Local Node.js Server
 * Runs the identical Cloudflare Workers `#![no_std]` Rust -> WebAssembly
 * Binary Fuse 16 engine locally on http://127.0.0.1:8787.
 */

import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createWasmFuseMatcher } from "../src/hash.js";
import { createQuickADHandler } from "../src/engine.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const WASM_PATH = path.join(ROOT, "src", "wasm", "quickad_engine.wasm");
const BFUSE_PATH = path.join(ROOT, "src", "data", "blocklist.bfuse");
const META_PATH = path.join(ROOT, "src", "data", "meta.json");

const wasmModule = new WebAssembly.Module(fs.readFileSync(WASM_PATH));
const filterBytes = fs.readFileSync(BFUSE_PATH);
const meta = JSON.parse(fs.readFileSync(META_PATH, "utf8"));

const fuseMatcher = createWasmFuseMatcher(wasmModule, filterBytes);
const handler = createQuickADHandler({ fuseMatcher, meta });
const PORT = Number(process.env.PORT || 8787);

const server = http.createServer(async (req, res) => {
  try {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = chunks.length > 0 ? Buffer.concat(chunks) : undefined;
    const url = `http://${req.headers.host || `127.0.0.1:${PORT}`}${req.url}`;

    const webReq = new Request(url, {
      method: req.method,
      headers: req.headers,
      body: req.method === "GET" || req.method === "HEAD" ? undefined : body,
    });

    const webRes = await handler(webReq, process.env);
    res.statusCode = webRes.status;
    webRes.headers.forEach((v, k) => res.setHeader(k, v));
    const resBuf = Buffer.from(await webRes.arrayBuffer());
    res.end(resBuf);
  } catch (err) {
    res.statusCode = 500;
    res.end(`QuickAD Error: ${err.message}`);
  }
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`⚡ QuickAD v2.0 (Rust WASM BinaryFuse16) running at http://127.0.0.1:${PORT}`);
  console.log(`   • Protected rules : ${(meta.domainCount || 0).toLocaleString()} domains (${meta.binaryMB} MB)`);
  console.log(`   • DoH Endpoint    : http://127.0.0.1:${PORT}/dns-query`);
  console.log(`   • Apple Profile   : http://127.0.0.1:${PORT}/apple.mobileconfig`);
});
