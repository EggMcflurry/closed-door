#!/usr/bin/env node
// End-to-end test against a running relay (`wrangler dev` in ../worker).
// Uses the same crypto module as the website.
// Usage: node test/e2e.mjs [ws://localhost:8787]
import { newRoomSecret, open, openRoom, randomId, seal } from "../docs/crypto.js";

const RELAY = process.argv[2] || "ws://localhost:8787";
const ORIGIN = "http://localhost:8000";
let failed = 0;

function check(name, ok, detail = "") {
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`);
  if (!ok) failed++;
}

// Connects and returns a socket plus a queue of parsed incoming frames and raw strings.
function connect(roomId, origin = ORIGIN) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`${RELAY}/room/${roomId}`, { headers: { Origin: origin } });
    const frames = [];
    const raw = [];
    const waiters = [];
    ws.onmessage = (e) => {
      raw.push(e.data);
      frames.push(JSON.parse(e.data));
      // Take the current waiters first: an unsatisfied one re-queues itself.
      for (const w of waiters.splice(0)) w();
    };
    ws.onopen = () => resolve({ ws, frames, raw, next: (n) => waitFor(frames, waiters, n) });
    ws.onerror = () => reject(new Error("connect failed"));
  });
}

function waitFor(frames, waiters, n, ms = 3000) {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error(`timeout waiting for ${n} frames, have ${frames.length}`)), ms);
    const tick = () => (frames.length >= n ? (clearTimeout(t), resolve(frames)) : waiters.push(tick));
    tick();
  });
}

function closed(ws, ms = 3000) {
  return new Promise((resolve) => {
    if (ws.readyState === WebSocket.CLOSED) return resolve({ code: "already" });
    const t = setTimeout(() => resolve({ code: "timeout" }), ms);
    ws.onclose = (e) => (clearTimeout(t), resolve({ code: e.code, reason: e.reason }));
  });
}

const secret = newRoomSecret();
const room = await openRoom(secret);
const PLAIN = "the eagle lands at midnight " + randomId();

// 1. Two people in a room: A sends, B decrypts.
const a = await connect(room.roomId);
const b = await connect(room.roomId);
await a.next(1);
await b.next(1);
check("new room starts with empty history", a.frames[0].type === "history" && a.frames[0].messages.length === 0);

const msg = { v: 1, id: randomId(), nick: "alice", text: PLAIN, ts: Date.now() };
a.ws.send(JSON.stringify(await seal(room, msg)));
await b.next(2);
const got = await open(room, b.frames[1]);
check("B decrypts A's message", got.text === PLAIN && got.nick === "alice");
check("relay frames never contain the plaintext", !b.raw.join("").includes("eagle") && !b.raw.join("").includes("alice"));

// 2. A late joiner gets the encrypted history.
const c = await connect(room.roomId);
await c.next(1);
const hist = c.frames[0].messages;
check("late joiner receives history", hist.length === 1 && (await open(room, hist[0])).text === PLAIN);

// 3. Someone with a different link cannot read it.
const other = await openRoom(newRoomSecret());
let wrongKeyFails = false;
try {
  await open({ ...other, aad: room.aad }, b.frames[1]);
} catch {
  wrongKeyFails = true;
}
check("wrong key cannot decrypt", wrongKeyFails);

// 4. Tampering is detected.
const t = { ...b.frames[1] };
const flip = t.ct[10] === "A" ? "B" : "A";
t.ct = t.ct.slice(0, 10) + flip + t.ct.slice(11);
let tamperFails = false;
try {
  await open(room, t);
} catch {
  tamperFails = true;
}
check("tampered ciphertext is rejected", tamperFails);

// 5. Moving a ciphertext to another room is detected (roomId is bound as AAD).
let movedFails = false;
try {
  await open({ ...room, aad: other.aad }, b.frames[1]);
} catch {
  movedFails = true;
}
check("ciphertext bound to its room", movedFails);

// 6. Padding hides short-message lengths.
const s1 = await seal(room, { ...msg, id: randomId(), text: "hi" });
const s2 = await seal(room, { ...msg, id: randomId(), text: "x".repeat(150) });
check("padding: 'hi' and 150 chars give same ciphertext size", s1.ct.length === s2.ct.length, `${s1.ct.length} vs ${s2.ct.length}`);

// 7. Other websites are refused.
let refused = false;
try {
  const evil = await connect(room.roomId, "https://evil.example");
  evil.ws.close();
} catch {
  refused = true;
}
check("foreign Origin refused", refused);

// 8. Garbage and oversize frames close the socket.
const d = await connect(room.roomId);
await d.next(1);
d.ws.send("not json");
const r1 = await closed(d.ws);
check("garbage frame closes socket", r1.code === 1003, `code ${r1.code}`);

const e = await connect(room.roomId);
await e.next(1);
e.ws.send(JSON.stringify({ iv: "A".repeat(16), ct: "A".repeat(20000) }));
const r2 = await closed(e.ws);
check("oversize frame closes socket", r2.code === 1009, `code ${r2.code}`);

// 9. Rate limit.
const f = await connect(room.roomId);
await f.next(1);
const frame = JSON.stringify(await seal(room, { ...msg, id: randomId() }));
for (let i = 0; i < 25; i++) f.ws.send(frame);
await f.next(26);
check("rate limit kicks in after 20 messages", f.frames.slice(1).some((x) => x.type === "error"));

for (const s of [a, b, c, f]) s.ws.close();
console.log(failed ? `\n${failed} FAILED` : "\nall passed");
process.exit(failed ? 1 : 0);
