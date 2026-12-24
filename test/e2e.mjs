#!/usr/bin/env node
// End-to-end test against a running relay (`wrangler dev` in ../worker).
// Uses the same crypto module as the website.
// Usage: node test/e2e.mjs [ws://localhost:8787]
import {
  LIMITS, convIdFor, conversationKey, exportBackup, imageParts, importBackup, joinImage, newIdentity, open,
  randomId, safetyNumber, seal, signChallenge,
} from "../docs/crypto.js";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function randomBytes(n) {
  const b = new Uint8Array(n);
  for (let i = 0; i < n; i += 65536) crypto.getRandomValues(b.subarray(i, Math.min(n, i + 65536)));
  return b;
}

// Wait until at least n frames after index `from` match pred.
async function waitCount(c, pred, n, from, ms = 15000) {
  const start = Date.now();
  for (;;) {
    const hits = c.frames.slice(from).filter(pred);
    if (hits.length >= n) return hits;
    if (Date.now() - start > ms) throw new Error(`timeout: ${hits.length}/${n}`);
    await sleep(50);
  }
}

const RELAY = process.argv[2] || "ws://localhost:8787";
const ORIGIN = "http://localhost:8000";
let failed = 0;

function check(name, ok, detail = "") {
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`);
  if (!ok) failed++;
}

// A test client: one WebSocket, a log of every frame received.
async function client(origin = ORIGIN) {
  const ws = new WebSocket(`${RELAY}/ws`, { headers: { Origin: origin } });
  const frames = [];
  const raw = [];
  const waiters = [];
  ws.onmessage = (e) => {
    raw.push(e.data);
    frames.push(JSON.parse(e.data));
    for (const w of waiters.splice(0)) w();
  };
  await new Promise((resolve, reject) => {
    ws.onopen = resolve;
    ws.onerror = () => reject(new Error("connect failed"));
  });
  const c = {
    ws, frames, raw,
    send: (obj) => ws.send(typeof obj === "string" ? obj : JSON.stringify(obj)),
    // Wait for the first frame (after index `from`) matching pred.
    waitFor(pred, from = 0, ms = 3000) {
      return new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(new Error(`timeout; got ${JSON.stringify(frames.slice(from)).slice(0, 300)}`)), ms);
        const tick = () => {
          const hit = frames.slice(from).find(pred);
          if (hit) {
            clearTimeout(t);
            resolve(hit);
          } else waiters.push(tick);
        };
        tick();
      });
    },
    mark: () => frames.length,
  };
  c.nonce = (await c.waitFor((f) => f.t === "challenge")).nonce;
  return c;
}

async function register(identity) {
  const c = await client();
  c.send({ t: "register", username: identity.username, signPub: identity.signPub, dhPub: identity.dhPub, sig: await signChallenge(identity, c.nonce) });
  const r = await c.waitFor((f) => f.t === "state" || f.t === "error");
  return { c, r };
}

async function login(identity) {
  const c = await client();
  c.send({ t: "login", username: identity.username, sig: await signChallenge(identity, c.nonce) });
  const r = await c.waitFor((f) => f.t === "state" || f.t === "error");
  return { c, r };
}

const suffix = randomId().slice(0, 6);
const alice = await newIdentity(`alice_${suffix}`);
const bob = await newIdentity(`bob_${suffix}`);
const eve = await newIdentity(`eve_${suffix}`);

// --- accounts ---
const A = await register(alice);
check("register alice", A.r.t === "state" && A.r.me.username === alice.username);
const B = await register(bob);
check("register bob", B.r.t === "state");
const E = await register(eve);
check("register eve", E.r.t === "state");

const dup = await register({ ...(await newIdentity(alice.username)) });
check("username taken is refused", dup.r.t === "error" && dup.r.error === "username taken");

{
  const c = await client();
  const other = await newIdentity(`x_${suffix}`);
  c.send({ t: "register", username: other.username, signPub: other.signPub, dhPub: other.dhPub, sig: await signChallenge(alice, c.nonce) });
  const r = await c.waitFor((f) => f.t === "state" || f.t === "error");
  check("register with someone else's signature refused", r.t === "error" && r.error === "bad signature");
}

{
  // Eve tries to log in as alice with her own key.
  const c = await client();
  c.send({ t: "login", username: alice.username, sig: await signChallenge(eve, c.nonce) });
  const r = await c.waitFor((f) => f.t === "state" || f.t === "error");
  check("login with wrong key refused", r.t === "error" && r.error === "login failed");
}

{
  // A captured login signature cannot be replayed on a new connection.
  const c1 = await client();
  const sig = await signChallenge(alice, c1.nonce);
  const c2 = await client();
  c2.send({ t: "login", username: alice.username, sig });
  const r = await c2.waitFor((f) => f.t === "state" || f.t === "error");
  check("replayed login signature refused", r.t === "error");
  c1.ws.close();
  c2.ws.close();
}

{
  const c = await client();
  c.send({ t: "invite", to: bob.username });
  const r = await c.waitFor((f) => f.t === "error");
  check("actions before sign-in refused", r.error === "sign in first");
  c.ws.close();
}

const A2 = await login(alice);
check("login with right key works (second device)", A2.r.t === "state" && A2.r.me.username === alice.username);

// --- invites ---
let m = B.c.mark();
A.c.send({ t: "invite", to: bob.username });
const inv = await B.c.waitFor((f) => f.t === "invite", m);
check("bob is notified of alice's invite", inv.from.username === alice.username && inv.from.dhPub === alice.dhPub);

A.c.send({ t: "invite", to: "nobody_" + suffix });
check("invite to unknown user refused", (await A.c.waitFor((f) => f.t === "error" && f.for === "invite")).error === "no user with that name");

{
  const c = await client();
  c.send({ t: "accept", from: alice.username });
  const r = await c.waitFor((f) => f.t === "error");
  check("accept without signing in refused", r.error === "sign in first");
  c.ws.close();
}
m = E.c.mark();
E.c.send({ t: "accept", from: alice.username });
check("eve (signed in) cannot accept an invite meant for bob", (await E.c.waitFor((f) => f.t === "error", m)).error === "no such invite");

const mA = A.c.mark();
const mB = B.c.mark();
B.c.send({ t: "accept", from: alice.username });
const cA = await A.c.waitFor((f) => f.t === "contact", mA);
const cB = await B.c.waitFor((f) => f.t === "contact", mB);
const convId = await convIdFor(alice.username, bob.username);
check("accept makes them contacts on both sides", cA.peer.username === bob.username && cB.peer.username === alice.username);
check("relay conversation ID matches the client's own", cA.conv === convId && cB.conv === convId);

// --- messages ---
const kA = await conversationKey(alice, cA.peer);
const kB = await conversationKey(bob, cB.peer);
const PLAIN = "meet at the old bridge " + randomId();
m = B.c.mark();
const mA2 = A2.c.mark();
A.c.send({ t: "send", conv: convId, ...(await seal(kA, { v: 2, id: randomId(), from: alice.username, text: PLAIN, ts: Date.now() })) });
const got = await B.c.waitFor((f) => f.t === "msg", m);
const plain = await open(kB, got, got.from);
check("bob decrypts alice's message", plain.text === PLAIN && got.from === alice.username);
const got2 = await A2.c.waitFor((f) => f.t === "msg", mA2);
check("alice's other device gets it too", (await open(kA, got2, got2.from)).text === PLAIN);
check("relay frames never contain the plaintext", !B.c.raw.join("").includes("old bridge"));

// Eve, a stranger, cannot read or write the conversation.
m = E.c.mark();
E.c.send({ t: "history", conv: convId });
check("eve cannot fetch their history", (await E.c.waitFor((f) => f.t === "error", m)).error === "no such conversation");
m = E.c.mark();
E.c.send({ t: "send", conv: convId, iv: "A".repeat(16), ct: "AAAA" });
check("eve cannot post into their conversation", (await E.c.waitFor((f) => f.t === "error", m)).error === "no such conversation");

// Eve's own key cannot decrypt it, even with the ciphertext.
const kE = await conversationKey(eve, { username: bob.username, dhPub: bob.dhPub, signPub: bob.signPub });
let eveFails = false;
try {
  await open({ ...kE, aad: kB.aad, members: kB.members }, got);
} catch {
  eveFails = true;
}
check("eve's key cannot decrypt a stolen ciphertext", eveFails);

// Relay lies about the sender.
let spoofFails = false;
try {
  await open(kB, got, bob.username);
} catch {
  spoofFails = true;
}
check("relay mislabelling the sender is detected", spoofFails);

// Tampering
const t = { ...got, ct: got.ct.slice(0, 10) + (got.ct[10] === "A" ? "B" : "A") + got.ct.slice(11) };
let tamperFails = false;
try {
  await open(kB, t, t.from);
} catch {
  tamperFails = true;
}
check("tampered ciphertext is rejected", tamperFails);

// History
m = B.c.mark();
B.c.send({ t: "history", conv: convId });
const hist = await B.c.waitFor((f) => f.t === "history", m);
check("history returns the stored message", hist.messages.length === 1 && (await open(kB, hist.messages[0], hist.messages[0].from)).text === PLAIN);

// Padding
const s1 = await seal(kA, { v: 2, id: randomId(), from: alice.username, text: "hi", ts: 1 });
const s2 = await seal(kA, { v: 2, id: randomId(), from: alice.username, text: "x".repeat(150), ts: 1 });
check("padding hides short-message length", s1.ct.length === s2.ct.length, `${s1.ct.length} vs ${s2.ct.length}`);

// Safety numbers agree only with the real keys.
const snA = await safetyNumber(alice, cA.peer);
const snB = await safetyNumber(bob, cB.peer);
const snFake = await safetyNumber(alice, { ...cA.peer, dhPub: eve.dhPub });
check("safety numbers match on both sides", snA === snB, snA);
check("a swapped key gives a different safety number", snA !== snFake);

// Backup round trip
const file = await exportBackup(alice, { [bob.username]: "pin" }, "correct horse battery");
let wrongPass = false;
try {
  await importBackup(file, "wrong passphrase");
} catch (e) {
  wrongPass = e.message === "wrong passphrase or damaged file";
}
check("backup refuses the wrong passphrase", wrongPass);
const restored = await importBackup(file, "correct horse battery");
const R = await login(restored.identity);
check("restored backup can log in", R.r.t === "state" && R.r.me.username === alice.username);
const kR = await conversationKey(restored.identity, cA.peer);
check("restored backup decrypts old messages", (await open(kR, got, got.from)).text === PLAIN);
check("backup file does not contain the private key in clear", !file.includes(JSON.stringify((await crypto.subtle.exportKey("jwk", alice.dhPriv)).d)));

// --- images ---
{
  let tooBig = false;
  try {
    imageParts(randomBytes(LIMITS.imageBytes + 1), alice.username);
  } catch {
    tooBig = true;
  }
  check("an image over the size limit is refused", tooBig);

  // Send an image as parts, paced like the app does.
  async function sendImage(bytes) {
    const parts = imageParts(bytes, alice.username);
    let biggest = 0;
    for (const p of parts) {
      const frame = JSON.stringify({ t: "send", conv: convId, ...(await seal(kA, p)) });
      biggest = Math.max(biggest, frame.length);
      A.c.send(frame);
      await sleep(100);
    }
    return { parts, biggest };
  }

  const img1 = randomBytes(390_000); // random bytes do not compress: a worst case
  let m = B.c.mark();
  const { parts, biggest } = await sendImage(img1);
  check("a 390 kB image fits in 16 parts", parts.length <= LIMITS.maxParts, `${parts.length} parts`);
  check("each part fits the relay's frame limit", biggest < 65536, `largest frame ${biggest} chars`);
  const got = await waitCount(B.c, (f) => f.t === "msg", parts.length, m);
  const pieces = new Map();
  for (const f of got) {
    const p = await open(kB, f, f.from);
    pieces.set(p.n, p.data);
  }
  const joined = joinImage(pieces, parts.length);
  check("bob reassembles the exact image", joined && joined.length === img1.length && joined.every((b, i) => b === img1[i]));
  check("image bytes never appear in clear on the wire", !B.c.raw.join("").includes(parts[0].data.slice(0, 64)));

  // A forged part claiming too many parts is rejected by the receiver.
  let forged = false;
  try {
    await open(kB, await seal(kA, { ...parts[0], id: randomId(), total: 17, n: 0 }), alice.username);
  } catch {
    forged = true;
  }
  check("a part claiming more than 16 parts is rejected", forged);

  // History now holds > 500 kB of ciphertext: it must come in several frames.
  m = B.c.mark();
  B.c.send({ t: "history", conv: convId });
  await B.c.waitFor((f) => f.t === "history" && f.last === true, m, 10000);
  const hframes = B.c.frames.slice(m).filter((f) => f.t === "history");
  const hcount = hframes.reduce((s, f) => s + f.messages.length, 0);
  check("large history arrives in several frames", hframes.length >= 2 && hframes[0].first === true, `${hframes.length} frames, ${hcount} messages`);

  // Two more images push the conversation over its byte budget (1 MB in .dev.vars):
  // the oldest messages, including the first text message, are dropped.
  await sendImage(randomBytes(390_000));
  await sendImage(randomBytes(390_000));
  await sleep(500);
  m = B.c.mark();
  B.c.send({ t: "history", conv: convId });
  await B.c.waitFor((f) => f.t === "history" && f.last === true, m, 10000);
  const after = B.c.frames.slice(m).filter((f) => f.t === "history").flatMap((f) => f.messages);
  const bytes = after.reduce((s, x) => s + x.ct.length, 0);
  const firstText = after.find((x) => x.seq === 1);
  check("conversation stays within its byte budget", bytes <= 1_000_000, `${bytes} chars kept, ${after.length} messages`);
  check("oldest messages were dropped first", !firstText && after.every((x, i) => i === 0 || x.seq > after[i - 1].seq));
}

// --- burn ---
m = B.c.mark();
const mA3 = A.c.mark();
A.c.send({ t: "burn", conv: convId });
const bB = await B.c.waitFor((f) => f.t === "burned", m);
await A.c.waitFor((f) => f.t === "burned", mA3);
check("burn notifies both", bB.conv === convId && bB.by === alice.username);
m = B.c.mark();
B.c.send({ t: "history", conv: convId });
check("burned conversation is gone", (await B.c.waitFor((f) => f.t === "error", m)).error === "no such conversation");
const B2 = await login(bob);
check("burned contact no longer in state", !B2.r.contacts.some((c) => c.conv === convId));
m = A.c.mark();
A.c.send({ t: "invite", to: bob.username });
check("they can invite each other again after a burn", (await A.c.waitFor((f) => f.t === "invited" || f.t === "error", m)).t === "invited");

// --- abuse ---
let refused = false;
try {
  await client("https://evil.example");
} catch {
  refused = true;
}
check("foreign Origin refused", refused);

function closed(ws, ms = 3000) {
  return new Promise((resolve) => {
    const t = setTimeout(() => resolve({ code: "timeout" }), ms);
    ws.onclose = (e) => (clearTimeout(t), resolve({ code: e.code }));
  });
}
{
  const c = await client();
  c.send("not json");
  check("garbage closes the socket", (await closed(c.ws)).code === 1003);
}
{
  const c = await client();
  c.send("x".repeat(70000));
  check("oversize frame closes the socket", (await closed(c.ws)).code === 1009);
}
{
  m = E.c.mark();
  for (let i = 0; i < 70; i++) E.c.send({ t: "history", conv: convId });
  check("rate limit kicks in", !!(await E.c.waitFor((f) => f.t === "error" && f.error === "slow down", m)));
}

for (const s of [A, A2, B, B2, E, R]) s.c.ws.close();
console.log(failed ? `\n${failed} FAILED` : "\nall passed");
process.exit(failed ? 1 : 0);
