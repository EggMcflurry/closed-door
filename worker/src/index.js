// closed-door relay. It stores and forwards opaque ciphertext. It never has
// the room key, so it cannot read messages. One Durable Object per room.
import { DurableObject } from "cloudflare:workers";

const MAX_FRAME = 16384; // characters per incoming WebSocket message
const KEEP = 200; // encrypted messages kept per room
const TTL_MS = 7 * 24 * 60 * 60 * 1000; // room wiped 7 days after its last message
const MAX_SOCKETS = 20; // people per room
const RATE_WINDOW_MS = 10_000;
const RATE_MAX = 20; // messages per socket per window
const B64URL = /^[A-Za-z0-9_-]+$/;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/") return new Response("closed-door relay\n");
    const match = url.pathname.match(/^\/room\/([0-9a-f]{64})$/);
    if (!match) return new Response("not found\n", { status: 404 });
    if (request.headers.get("Upgrade") !== "websocket") {
      return new Response("expected websocket\n", { status: 426 });
    }
    // Stops other websites from using this relay from their visitors' browsers.
    // It is not a secret: non-browser clients can send any Origin.
    const allowed = (env.ALLOWED_ORIGINS || "").split(",").map((s) => s.trim()).filter(Boolean);
    if (!allowed.includes(request.headers.get("Origin"))) {
      return new Response("origin not allowed\n", { status: 403 });
    }
    const stub = env.ROOMS.get(env.ROOMS.idFromName(match[1]));
    return stub.fetch(request);
  },
};

const key = (seq) => "m:" + String(seq).padStart(12, "0");

export class Room extends DurableObject {
  async fetch() {
    if (this.ctx.getWebSockets().length >= MAX_SOCKETS) {
      return new Response("room full\n", { status: 429 });
    }
    const [client, server] = Object.values(new WebSocketPair());
    // Hibernation API: the object can sleep between messages and costs nothing idle.
    this.ctx.acceptWebSocket(server);
    server.serializeAttachment({ windowStart: Date.now(), count: 0 });
    const history = await this.ctx.storage.list({ prefix: "m:" });
    server.send(JSON.stringify({ type: "history", messages: [...history.values()] }));
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws, data) {
    if (typeof data !== "string" || data.length > MAX_FRAME) {
      ws.close(1009, "message too big");
      return;
    }
    let frame;
    try {
      frame = JSON.parse(data);
    } catch {
      ws.close(1003, "bad json");
      return;
    }
    if (
      !frame || typeof frame !== "object" || Object.keys(frame).length !== 2 ||
      typeof frame.iv !== "string" || !B64URL.test(frame.iv) || frame.iv.length !== 16 ||
      typeof frame.ct !== "string" || !B64URL.test(frame.ct)
    ) {
      ws.close(1003, "bad frame");
      return;
    }

    const now = Date.now();
    const rate = ws.deserializeAttachment();
    if (now - rate.windowStart > RATE_WINDOW_MS) {
      rate.windowStart = now;
      rate.count = 0;
    }
    rate.count++;
    ws.serializeAttachment(rate);
    if (rate.count > RATE_MAX) {
      ws.send(JSON.stringify({ type: "error", error: "slow down" }));
      return;
    }

    const seq = ((await this.ctx.storage.get("seq")) || 0) + 1;
    const entry = { seq, iv: frame.iv, ct: frame.ct };
    await this.ctx.storage.put({ seq, [key(seq)]: entry });
    if (seq > KEEP) await this.ctx.storage.delete(key(seq - KEEP));
    await this.ctx.storage.setAlarm(now + TTL_MS);

    const out = JSON.stringify({ type: "msg", ...entry });
    for (const peer of this.ctx.getWebSockets()) {
      try {
        peer.send(out);
      } catch {
        // peer is closing; ignore
      }
    }
  }

  async webSocketClose(ws, code) {
    try {
      ws.close(code === 1005 ? 1000 : code, "bye");
    } catch {
      // already closed
    }
  }

  async alarm() {
    await this.ctx.storage.deleteAll();
  }
}
