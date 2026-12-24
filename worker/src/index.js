// closed-door relay. Holds accounts (usernames and PUBLIC keys only), invites,
// contacts, and encrypted messages it cannot read. One Durable Object ("hub")
// holds everything; each signed-in browser keeps one WebSocket to it.
import { DurableObject } from "cloudflare:workers";

const MAX_FRAME = 65536; // characters per incoming WebSocket message (an image part is ~54k)
const KEEP = 200; // encrypted messages kept per conversation
const MAX_CONV_BYTES = 4_000_000; // and at most this much ciphertext per conversation
const HISTORY_FRAME_BYTES = 500_000; // history is sent in frames of about this size
const MAX_AGE_MS = 30 * 24 * 60 * 60 * 1000; // messages deleted 30 days after sending
const DAY_MS = 24 * 60 * 60 * 1000;
const RATE_WINDOW_MS = 10_000;
const RATE_MAX = 60; // frames per socket per window (an image is up to 14 frames, paced by the client)
const MAX_SOCKETS = 500;
const MAX_REG_PER_IP_PER_DAY = 5;
const MAX_OPEN_INVITES = 50;

const USERNAME = /^[a-z0-9_]{3,20}$/;
const B64URL = /^[A-Za-z0-9_-]+$/;
const PUB_LEN = 87; // 65-byte uncompressed P-256 point, base64url
const CONV = /^[0-9a-f]{64}$/;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/") return new Response("closed-door relay\n");
    if (url.pathname !== "/ws") return new Response("not found\n", { status: 404 });
    if (request.headers.get("Upgrade") !== "websocket") {
      return new Response("expected websocket\n", { status: 426 });
    }
    // Stops other websites from using this relay from their visitors' browsers.
    // Not a secret: non-browser clients can send any Origin.
    const allowed = (env.ALLOWED_ORIGINS || "").split(",").map((s) => s.trim()).filter(Boolean);
    if (!allowed.includes(request.headers.get("Origin"))) {
      return new Response("origin not allowed\n", { status: 403 });
    }
    const inner = new Request(request);
    // Set by us, so a client cannot fake it.
    inner.headers.set("X-Client-IP", request.headers.get("CF-Connecting-IP") || "local");
    return env.HUB.get(env.HUB.idFromName("hub")).fetch(inner);
  },
};

const enc = new TextEncoder();

function b64urlBytes(s) {
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function b64url(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function sha256hex(text) {
  const d = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Same formula as docs/crypto.js convIdFor().
export function convIdFor(a, b) {
  const [x, y] = [a, b].sort();
  return sha256hex(`closed-door conv v2|${x}|${y}`);
}

const isPub = (s) => typeof s === "string" && s.length === PUB_LEN && B64URL.test(s);

async function validPublicKeys(signPub, dhPub) {
  try {
    await crypto.subtle.importKey("raw", b64urlBytes(signPub), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    await crypto.subtle.importKey("raw", b64urlBytes(dhPub), { name: "ECDH", namedCurve: "P-256" }, false, []);
    return true;
  } catch {
    return false;
  }
}

async function verifyAuth(signPub, nonce, sig) {
  if (typeof sig !== "string" || !B64URL.test(sig) || sig.length !== 86) return false;
  try {
    const key = await crypto.subtle.importKey("raw", b64urlBytes(signPub), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      b64urlBytes(sig),
      enc.encode(`closed-door auth v1|${nonce}`),
    );
  } catch {
    return false;
  }
}

class Refuse extends Error {}

export class Hub extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`CREATE TABLE IF NOT EXISTS users (
      name TEXT PRIMARY KEY, sign_pub TEXT NOT NULL, dh_pub TEXT NOT NULL, created INTEGER NOT NULL)`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS invites (
      from_u TEXT NOT NULL, to_u TEXT NOT NULL, created INTEGER NOT NULL, PRIMARY KEY (from_u, to_u))`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS convs (
      id TEXT PRIMARY KEY, a TEXT NOT NULL, b TEXT NOT NULL, created INTEGER NOT NULL)`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS messages (
      conv TEXT NOT NULL, seq INTEGER NOT NULL, sender TEXT NOT NULL, iv TEXT NOT NULL, ct TEXT NOT NULL,
      at INTEGER NOT NULL, PRIMARY KEY (conv, seq))`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS reg_limit (
      ip TEXT NOT NULL, day INTEGER NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (ip, day))`);
  }

  // ---- helpers ----
  user(name) {
    const r = this.sql.exec("SELECT name, sign_pub, dh_pub FROM users WHERE name = ?", name).toArray()[0];
    return r ? { username: r.name, signPub: r.sign_pub, dhPub: r.dh_pub } : null;
  }

  conv(id, me) {
    const c = this.sql.exec("SELECT id, a, b FROM convs WHERE id = ?", id).toArray()[0];
    if (!c || (c.a !== me && c.b !== me)) throw new Refuse("no such conversation");
    return c;
  }

  socketsOf(name) {
    return this.ctx.getWebSockets().filter((w) => w.deserializeAttachment()?.user === name);
  }

  push(name, obj) {
    const s = JSON.stringify(obj);
    for (const w of this.socketsOf(name)) {
      try {
        w.send(s);
      } catch {
        // closing; ignore
      }
    }
  }

  state(me) {
    const contacts = this.sql
      .exec("SELECT id, a, b FROM convs WHERE a = ? OR b = ? ORDER BY created", me, me)
      .toArray()
      .map((c) => ({ conv: c.id, peer: this.user(c.a === me ? c.b : c.a) }));
    const invitesIn = this.sql
      .exec("SELECT from_u FROM invites WHERE to_u = ? ORDER BY created", me)
      .toArray()
      .map((r) => this.user(r.from_u));
    const invitesOut = this.sql
      .exec("SELECT to_u FROM invites WHERE from_u = ? ORDER BY created", me)
      .toArray()
      .map((r) => r.to_u);
    return { t: "state", me: this.user(me), contacts, invitesIn, invitesOut };
  }

  async makeContact(a, b) {
    const id = await convIdFor(a, b);
    this.sql.exec("DELETE FROM invites WHERE (from_u = ? AND to_u = ?) OR (from_u = ? AND to_u = ?)", a, b, b, a);
    this.sql.exec("INSERT OR IGNORE INTO convs (id, a, b, created) VALUES (?, ?, ?, ?)", id, a, b, Date.now());
    this.push(a, { t: "contact", conv: id, peer: this.user(b) });
    this.push(b, { t: "contact", conv: id, peer: this.user(a) });
  }

  // ---- WebSocket lifecycle ----
  async fetch(request) {
    if (this.ctx.getWebSockets().length >= MAX_SOCKETS) return new Response("busy\n", { status: 503 });
    const [client, server] = Object.values(new WebSocketPair());
    this.ctx.acceptWebSocket(server);
    const nonce = b64url(crypto.getRandomValues(new Uint8Array(32)));
    server.serializeAttachment({
      user: null,
      nonce,
      ip: request.headers.get("X-Client-IP") || "unknown",
      windowStart: Date.now(),
      count: 0,
    });
    server.send(JSON.stringify({ t: "challenge", nonce }));
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws, data) {
    if (typeof data !== "string" || data.length > MAX_FRAME) {
      ws.close(1009, "message too big");
      return;
    }
    let f;
    try {
      f = JSON.parse(data);
    } catch {
      ws.close(1003, "bad json");
      return;
    }
    if (!f || typeof f !== "object" || typeof f.t !== "string") {
      ws.close(1003, "bad frame");
      return;
    }

    const att = ws.deserializeAttachment();
    const now = Date.now();
    if (now - att.windowStart > RATE_WINDOW_MS) {
      att.windowStart = now;
      att.count = 0;
    }
    att.count++;
    ws.serializeAttachment(att);
    if (att.count > RATE_MAX) {
      ws.send(JSON.stringify({ t: "error", error: "slow down" }));
      return;
    }

    try {
      if (!att.user) await this.unauthed(ws, att, f);
      else await this.authed(ws, att.user, f);
    } catch (err) {
      if (!(err instanceof Refuse)) throw err;
      ws.send(JSON.stringify({ t: "error", for: f.t, error: err.message }));
    }
  }

  async unauthed(ws, att, f) {
    if (f.t === "register") {
      const { username, signPub, dhPub, sig } = f;
      if (typeof username !== "string" || !USERNAME.test(username)) {
        throw new Refuse("username must be 3-20 characters: a-z, 0-9 or _");
      }
      if (!isPub(signPub) || !isPub(dhPub) || !(await validPublicKeys(signPub, dhPub))) {
        throw new Refuse("bad public keys");
      }
      if (!(await verifyAuth(signPub, att.nonce, sig))) throw new Refuse("bad signature");
      const day = Math.floor(Date.now() / DAY_MS);
      const used = this.sql.exec("SELECT n FROM reg_limit WHERE ip = ? AND day = ?", att.ip, day).toArray()[0]?.n || 0;
      const limit = Number(this.env.REG_LIMIT_PER_DAY) || MAX_REG_PER_IP_PER_DAY;
      if (used >= limit) throw new Refuse("too many new accounts from your network today");
      if (this.user(username)) throw new Refuse("username taken");
      this.sql.exec(
        "INSERT INTO users (name, sign_pub, dh_pub, created) VALUES (?, ?, ?, ?)",
        username, signPub, dhPub, Date.now(),
      );
      this.sql.exec(
        "INSERT INTO reg_limit (ip, day, n) VALUES (?, ?, 1) ON CONFLICT (ip, day) DO UPDATE SET n = n + 1",
        att.ip, day,
      );
      this.sql.exec("DELETE FROM reg_limit WHERE day < ?", day - 1);
      this.signIn(ws, att, username);
      return;
    }
    if (f.t === "login") {
      const u = typeof f.username === "string" && USERNAME.test(f.username) ? this.user(f.username) : null;
      // Same answer for unknown user and bad signature: do not confirm which usernames exist.
      if (!u || !(await verifyAuth(u.signPub, att.nonce, f.sig))) throw new Refuse("login failed");
      this.signIn(ws, att, u.username);
      return;
    }
    throw new Refuse("sign in first");
  }

  signIn(ws, att, username) {
    att.user = username;
    att.nonce = null; // single use
    ws.serializeAttachment(att);
    ws.send(JSON.stringify(this.state(username)));
  }

  async authed(ws, me, f) {
    switch (f.t) {
      case "invite": {
        const to = typeof f.to === "string" ? f.to.toLowerCase() : "";
        if (!USERNAME.test(to) || !this.user(to)) throw new Refuse("no user with that name");
        if (to === me) throw new Refuse("you cannot invite yourself");
        const id = await convIdFor(me, to);
        if (this.sql.exec("SELECT 1 FROM convs WHERE id = ?", id).toArray().length) {
          throw new Refuse("already in your contacts");
        }
        // They already invited me: inviting back is accepting.
        if (this.sql.exec("SELECT 1 FROM invites WHERE from_u = ? AND to_u = ?", to, me).toArray().length) {
          await this.makeContact(me, to);
          return;
        }
        const open = this.sql.exec("SELECT COUNT(*) AS n FROM invites WHERE from_u = ?", me).toArray()[0].n;
        if (open >= MAX_OPEN_INVITES) throw new Refuse("too many open invites");
        this.sql.exec("INSERT OR IGNORE INTO invites (from_u, to_u, created) VALUES (?, ?, ?)", me, to, Date.now());
        ws.send(JSON.stringify({ t: "invited", to }));
        this.push(to, { t: "invite", from: this.user(me) });
        return;
      }
      case "accept": {
        const from = String(f.from || "");
        if (!this.sql.exec("SELECT 1 FROM invites WHERE from_u = ? AND to_u = ?", from, me).toArray().length) {
          throw new Refuse("no such invite");
        }
        await this.makeContact(from, me);
        return;
      }
      case "decline": {
        const from = String(f.from || "");
        this.sql.exec("DELETE FROM invites WHERE from_u = ? AND to_u = ?", from, me);
        this.push(me, { t: "invite-gone", from });
        this.push(from, { t: "invite-declined", to: me });
        return;
      }
      case "cancel": {
        const to = String(f.to || "");
        this.sql.exec("DELETE FROM invites WHERE from_u = ? AND to_u = ?", me, to);
        this.push(me, { t: "invite-declined", to });
        this.push(to, { t: "invite-gone", from: me });
        return;
      }
      case "history": {
        const c = this.conv(String(f.conv || ""), me);
        const rows = this.sql
          .exec("SELECT seq, sender, iv, ct, at FROM messages WHERE conv = ? ORDER BY seq", c.id)
          .toArray()
          .map((m) => ({ seq: m.seq, from: m.sender, iv: m.iv, ct: m.ct, at: m.at }));
        // Several frames, so no single WebSocket message gets huge.
        let batch = [];
        let size = 0;
        let first = true;
        const flush = (last) => {
          ws.send(JSON.stringify({ t: "history", conv: c.id, messages: batch, first, last }));
          batch = [];
          size = 0;
          first = false;
        };
        for (const m of rows) {
          if (batch.length && size + m.ct.length > HISTORY_FRAME_BYTES) flush(false);
          batch.push(m);
          size += m.ct.length;
        }
        flush(true);
        return;
      }
      case "send": {
        if (typeof f.conv !== "string" || !CONV.test(f.conv)) throw new Refuse("bad conversation");
        const c = this.conv(f.conv, me);
        if (
          typeof f.iv !== "string" || f.iv.length !== 16 || !B64URL.test(f.iv) ||
          typeof f.ct !== "string" || !B64URL.test(f.ct)
        ) {
          throw new Refuse("bad message");
        }
        const at = Date.now();
        const seq = (this.sql.exec("SELECT MAX(seq) AS s FROM messages WHERE conv = ?", c.id).toArray()[0].s || 0) + 1;
        this.sql.exec(
          "INSERT INTO messages (conv, seq, sender, iv, ct, at) VALUES (?, ?, ?, ?, ?, ?)",
          c.id, seq, me, f.iv, f.ct, at,
        );
        this.sql.exec("DELETE FROM messages WHERE conv = ? AND seq <= ?", c.id, seq - KEEP);
        // Byte budget: drop the oldest messages until the conversation fits.
        const budget = Number(this.env.MAX_CONV_BYTES) || MAX_CONV_BYTES;
        let kept = 0;
        let cutoff = 0;
        for (const r of this.sql.exec("SELECT seq, LENGTH(ct) AS n FROM messages WHERE conv = ? ORDER BY seq DESC", c.id)) {
          kept += r.n;
          if (kept > budget) {
            cutoff = r.seq;
            break;
          }
        }
        if (cutoff) this.sql.exec("DELETE FROM messages WHERE conv = ? AND seq <= ?", c.id, cutoff);
        if ((await this.ctx.storage.getAlarm()) === null) await this.ctx.storage.setAlarm(at + DAY_MS);
        const out = { t: "msg", conv: c.id, seq, from: me, iv: f.iv, ct: f.ct, at };
        this.push(c.a, out);
        this.push(c.b, out);
        return;
      }
      case "burn": {
        const c = this.conv(String(f.conv || ""), me);
        this.sql.exec("DELETE FROM messages WHERE conv = ?", c.id);
        this.sql.exec("DELETE FROM convs WHERE id = ?", c.id);
        const out = { t: "burned", conv: c.id, by: me };
        this.push(c.a, out);
        this.push(c.b, out);
        return;
      }
      default:
        throw new Refuse("unknown request");
    }
  }

  async webSocketClose(ws, code) {
    try {
      ws.close(code === 1005 ? 1000 : code, "bye");
    } catch {
      // already closed
    }
  }

  // Daily: delete messages older than MAX_AGE_MS.
  async alarm() {
    this.sql.exec("DELETE FROM messages WHERE at < ?", Date.now() - MAX_AGE_MS);
    const left = this.sql.exec("SELECT COUNT(*) AS n FROM messages").toArray()[0].n;
    if (left > 0) await this.ctx.storage.setAlarm(Date.now() + DAY_MS);
  }
}
