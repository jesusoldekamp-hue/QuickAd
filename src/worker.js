// Cloudflare Workers Entry Point for QuickAD
// Imports src/data/blocklist.bin natively as a zero-copy ArrayBuffer via wrangler [[rules]].

import blocklistBuffer from "./data/blocklist.bin";
import meta from "./data/meta.json";
import { createQuickADHandler } from "./engine.js";

// Zero-copy O(1) view over compiled 64-bit FNV-1a sorted binary index (0ms cold start)
const blockIndex = new BigUint64Array(blocklistBuffer);
const handler = createQuickADHandler({ blockIndex, meta });

export default {
  async fetch(request, env, ctx) {
    return handler(request, env, ctx);
  },
};
