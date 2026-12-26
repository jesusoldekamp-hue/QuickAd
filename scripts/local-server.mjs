#!/usr/bin/env node
/**
 * QuickAD Local Node.js Server
 * Runs the exact same Cloudflare Workers QuickAD engine locally on http://127.0.0.1:8787
 * using Node.js 22 native HTTP + zero-copy BigUint64Array binary blocklist.
 */

import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createQuickADHandler } from "../src/engine.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const BIN_PATH = path.join(ROOT, "src", "data", "blocklist.bin");
const META_PATH = path.join(ROOT, "src", "data", "meta.json");

const rawBuf = fs.readFileSync(BIN_PATH);
const aligned = new Uint8Array(rawBuf.length);
aligned.set(rawBuf);
const blockIndex = new BigUint64Array(aligned.buffer);
const meta = JSON.parse(fs.readFileSync(META_PATH, "utf8"));

const handler = createQuickADHandler({ blockIndex, meta });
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
  console.log(`⚡ QuickAD Local Server running at http://127.0.0.1:${PORT}`);
  console.log(`   • Indexed domains : ${blockIndex.length.toLocaleString()} (${meta.binaryMB} MB zero-copy)`);
  console.log(`   • DoH Endpoint    : http://127.0.0.1:${PORT}/dns-query`);
  console.log(`   • Apple Profile   : http://127.0.0.1:${PORT}/apple.mobileconfig`);
});
