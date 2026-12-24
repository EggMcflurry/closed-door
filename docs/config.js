// Where the relay (the Cloudflare Worker in ../worker) lives.
// If this changes, also change connect-src in index.html.
const local = location.hostname === "localhost" || location.hostname === "127.0.0.1";

export const RELAY_URL = local ? "ws://localhost:8787" : "wss://closed-door.nordstrom001.workers.dev";
