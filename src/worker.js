// Cloudflare Workers Entry Point for QuickAD v3.0 DNS Resolver (`quickad`)
// - Stage 1: `#![no_std]` Rust -> WebAssembly O(1) BinaryFuse16 (~1.14 MiB)
// - Stage 2: Zero-copy QADX exact byte-for-byte verification index (~11 MiB, within 64 MiB Free limit)
// - Exports `WorkerEntrypoint` for internal Service Binding RPC from `quickad-admin`
//   while exposing ZERO admin endpoints and ZERO query history on the public HTTP surface.

import { WorkerEntrypoint } from "cloudflare:workers";
import wasmModule from "./wasm/quickad_engine.wasm";
import filterBuffer from "./data/blocklist.bfuse";
import exactBuffer from "./data/blocklist.exact";
import meta from "./data/meta.json";
import { createWasmFuseMatcher } from "./hash.js";
import { createExactIndex } from "./exact.js";
import { createQuickADResolver } from "./engine.js";

const fuseMatcher = createWasmFuseMatcher(wasmModule, filterBuffer);
const exactIndex = createExactIndex(exactBuffer);
const resolver = createQuickADResolver({ fuseMatcher, exactIndex, meta });

export default class QuickADResolver extends WorkerEntrypoint {
  async fetch(request) {
    return resolver.handleRequest(request, this.env, this.ctx);
  }

  // Internal RPC methods callable ONLY via Service Binding from `quickad-admin`
  async getStats() {
    return resolver.getStatsSnapshot(this.env);
  }

  async checkDomain(domain, liveCname = false) {
    return resolver.checkDomainLive(domain, Boolean(liveCname), this.env);
  }

  async syncControl(controlState) {
    return resolver.applyControlState(controlState, { force: true });
  }

  async flushCache() {
    return resolver.flushCache();
  }
}
