// Cloudflare Workers Entry Point for QuickAD v2.0
// Instantiates `#![no_std]` Rust -> WebAssembly O(1) Binary Fuse 16 Engine
// over 1.07M+ HaGeZi Multi PRO + Threat Intelligence Feeds domains at isolate init.

import wasmModule from "./wasm/quickad_engine.wasm";
import filterBuffer from "./data/blocklist.bfuse";
import meta from "./data/meta.json";
import { createWasmFuseMatcher } from "./hash.js";
import { createQuickADHandler } from "./engine.js";

const fuseMatcher = createWasmFuseMatcher(wasmModule, filterBuffer);
const handler = createQuickADHandler({ fuseMatcher, meta });

export default {
  async fetch(request, env, ctx) {
    return handler(request, env, ctx);
  },
};
