// Where the relay (the Cloudflare Worker in ../worker) lives.
// After `wrangler deploy`, replace REPLACE-ME with your workers.dev subdomain.
const local = location.hostname === "localhost" || location.hostname === "127.0.0.1";

export const RELAY_URL = local ? "ws://localhost:8787" : "wss://closed-door.REPLACE-ME.workers.dev";
