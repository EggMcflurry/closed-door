// closed-door crypto. Everything secret happens here, in the browser, using
// the browser's built-in WebCrypto. Nothing here talks to the network.
//
// An account is two P-256 keypairs made in the browser:
//   - a signing key (ECDSA): proves to the relay that you own your username
//   - an agreement key (ECDH): two contacts combine their keys into a shared
//     secret that only the two of them can compute
// The relay stores only the public halves.
//
// Per conversation:  ECDH secret -> HKDF-SHA256 -> AES-256-GCM message key.

const enc = new TextEncoder();
const dec = new TextDecoder();
const SALT = enc.encode("closed-door v2");
const PAD_BLOCK = 256; // ciphertexts padded to a multiple of this, to hide length
const MAX_BODY = 48_000; // bytes of JSON plaintext per message (an image part is ~40 kB)
const BACKUP_ITERATIONS = 600_000;

// An image is sent as up to MAX_PARTS messages, each carrying PART_CHARS
// characters of the base64url-encoded JPEG.
export const LIMITS = { text: 1500, imageBytes: 400_000, partChars: 40_000, maxParts: 16 };
export const USERNAME = /^[a-z0-9_]{3,20}$/;

const ECDSA = { name: "ECDSA", namedCurve: "P-256" };
const ECDH = { name: "ECDH", namedCurve: "P-256" };

// ---------- encoding ----------
export function b64urlEncode(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64urlDecode(str) {
  if (typeof str !== "string" || !/^[A-Za-z0-9_-]*$/.test(str)) throw new Error("not base64url");
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const sha256 = (text) => crypto.subtle.digest("SHA-256", enc.encode(text));

export function randomId() {
  return hex(crypto.getRandomValues(new Uint8Array(16)));
}

// ---------- identity ----------
async function rawPublic(key) {
  return b64urlEncode(new Uint8Array(await crypto.subtle.exportKey("raw", key)));
}

// A new account's keys. Private keys are extractable only so they can go into
// a passphrase-encrypted backup file.
export async function newIdentity(username) {
  const sign = await crypto.subtle.generateKey(ECDSA, true, ["sign", "verify"]);
  const dh = await crypto.subtle.generateKey(ECDH, true, ["deriveBits"]);
  return {
    username,
    signPriv: sign.privateKey,
    dhPriv: dh.privateKey,
    signPub: await rawPublic(sign.publicKey),
    dhPub: await rawPublic(dh.publicKey),
  };
}

// Login: sign the relay's one-time challenge.
export async function signChallenge(identity, nonce) {
  const sig = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    identity.signPriv,
    enc.encode(`closed-door auth v1|${nonce}`),
  );
  return b64urlEncode(new Uint8Array(sig));
}

// ---------- contacts ----------
// Same formula as the relay's convIdFor(). The client computes it itself so the
// relay cannot quietly point a conversation somewhere else.
export async function convIdFor(a, b) {
  const [x, y] = [a, b].sort();
  return hex(await sha256(`closed-door conv v2|${x}|${y}`));
}

// A short identity for a public key pair, used to notice if a contact's keys change.
export async function fingerprint(user) {
  return hex(await sha256(`${user.signPub}|${user.dhPub}`));
}

// Safety number: the same 30 digits on both sides only if each of you has the
// other's real keys. Compare it in person or on a call.
export async function safetyNumber(a, b) {
  const parts = [a, b].map((u) => `${u.username}|${u.signPub}|${u.dhPub}`).sort();
  const h = new Uint8Array(await sha256(parts.join("\n")));
  const groups = [];
  for (let i = 0; i < 6; i++) {
    let n = 0n;
    for (const byte of h.subarray(i * 5, i * 5 + 5)) n = (n << 8n) | BigInt(byte);
    groups.push(String(n % 100000n).padStart(5, "0"));
  }
  return groups.join(" ");
}

export async function conversationKey(identity, peer) {
  const convId = await convIdFor(identity.username, peer.username);
  const peerKey = await crypto.subtle.importKey("raw", b64urlDecode(peer.dhPub), ECDH, false, []);
  const shared = await crypto.subtle.deriveBits({ name: "ECDH", public: peerKey }, identity.dhPriv, 256);
  const base = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: SALT, info: enc.encode(`message-key|${convId}`) },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
  // convId is bound into every ciphertext, so a message cannot be moved to another conversation.
  return { convId, key, aad: enc.encode(convId), members: [identity.username, peer.username] };
}

// ---------- messages ----------
export async function seal(conv, msg) {
  const body = enc.encode(JSON.stringify(msg));
  if (body.length > MAX_BODY) throw new Error("message too long");
  const total = Math.ceil((body.length + 4) / PAD_BLOCK) * PAD_BLOCK;
  const buf = new Uint8Array(total);
  new DataView(buf.buffer).setUint32(0, body.length);
  buf.set(body, 4);
  const iv = crypto.getRandomValues(new Uint8Array(12)); // fresh random nonce per message
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: conv.aad }, conv.key, buf);
  return { iv: b64urlEncode(iv), ct: b64urlEncode(new Uint8Array(ct)) };
}

// Decrypt and validate. `claimedFrom` is the sender the relay reports; the
// encrypted sender must match it. Throws on any mismatch or tampering.
export async function open(conv, { iv, ct }, claimedFrom) {
  const ivBytes = b64urlDecode(iv);
  if (ivBytes.length !== 12) throw new Error("bad iv");
  const plain = new Uint8Array(
    await crypto.subtle.decrypt({ name: "AES-GCM", iv: ivBytes, additionalData: conv.aad }, conv.key, b64urlDecode(ct)),
  );
  const len = new DataView(plain.buffer).getUint32(0);
  if (len > plain.length - 4) throw new Error("bad length");
  const msg = JSON.parse(dec.decode(plain.subarray(4, 4 + len)));
  const common =
    msg?.v === 2 &&
    typeof msg.id === "string" && /^[0-9a-f]{32}$/.test(msg.id) &&
    typeof msg.from === "string" && conv.members.includes(msg.from) &&
    typeof msg.ts === "number";
  const isText = msg?.kind === undefined && typeof msg?.text === "string" && msg.text.length <= LIMITS.text;
  const isImagePart =
    msg?.kind === "img" &&
    typeof msg.img === "string" && /^[0-9a-f]{32}$/.test(msg.img) &&
    Number.isInteger(msg.total) && msg.total >= 1 && msg.total <= LIMITS.maxParts &&
    Number.isInteger(msg.n) && msg.n >= 0 && msg.n < msg.total &&
    msg.mime === "image/jpeg" &&
    typeof msg.data === "string" && msg.data.length <= LIMITS.partChars && /^[A-Za-z0-9_-]*$/.test(msg.data);
  if (!common || !(isText || isImagePart)) throw new Error("bad message shape");
  if (claimedFrom !== undefined && msg.from !== claimedFrom) throw new Error("sender mismatch");
  return msg;
}

// Split image bytes into message objects ready for seal(). Every part carries
// the same image id and the total, so the receiver can reassemble them.
export function imageParts(bytes, from) {
  if (bytes.length > LIMITS.imageBytes) throw new Error("image too large");
  const b64 = b64urlEncode(bytes);
  const total = Math.ceil(b64.length / LIMITS.partChars) || 1;
  if (total > LIMITS.maxParts) throw new Error("image too large");
  const img = randomId();
  const ts = Date.now();
  return Array.from({ length: total }, (_, n) => ({
    v: 2, id: randomId(), from, ts, kind: "img", img, n, total, mime: "image/jpeg",
    data: b64.slice(n * LIMITS.partChars, (n + 1) * LIMITS.partChars),
  }));
}

// Reassemble once every part is present. `parts` maps n -> data string.
export function joinImage(parts, total) {
  let b64 = "";
  for (let n = 0; n < total; n++) {
    if (!parts.has(n)) return null;
    b64 += parts.get(n);
  }
  return b64urlDecode(b64);
}

// ---------- backup ----------
async function backupKey(passphrase, salt) {
  const pk = await crypto.subtle.importKey("raw", enc.encode(passphrase), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: BACKUP_ITERATIONS },
    pk,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function exportBackup(identity, pins, passphrase) {
  const payload = enc.encode(
    JSON.stringify({
      username: identity.username,
      signPriv: await crypto.subtle.exportKey("jwk", identity.signPriv),
      dhPriv: await crypto.subtle.exportKey("jwk", identity.dhPriv),
      signPub: identity.signPub,
      dhPub: identity.dhPub,
      pins,
    }),
  );
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await backupKey(passphrase, salt), payload);
  return JSON.stringify({
    format: "closed-door-backup",
    v: 1,
    kdf: "PBKDF2-SHA256",
    iterations: BACKUP_ITERATIONS,
    salt: b64urlEncode(salt),
    iv: b64urlEncode(iv),
    ct: b64urlEncode(new Uint8Array(ct)),
  });
}

export async function importBackup(text, passphrase) {
  const f = JSON.parse(text);
  if (f?.format !== "closed-door-backup" || f.v !== 1 || f.iterations !== BACKUP_ITERATIONS) {
    throw new Error("not a closed-door backup file");
  }
  let plain;
  try {
    plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64urlDecode(f.iv) },
      await backupKey(passphrase, b64urlDecode(f.salt)),
      b64urlDecode(f.ct),
    );
  } catch {
    throw new Error("wrong passphrase or damaged file");
  }
  const p = JSON.parse(dec.decode(plain));
  const identity = {
    username: p.username,
    signPriv: await crypto.subtle.importKey("jwk", p.signPriv, ECDSA, true, ["sign"]),
    dhPriv: await crypto.subtle.importKey("jwk", p.dhPriv, ECDH, true, ["deriveBits"]),
    signPub: p.signPub,
    dhPub: p.dhPub,
  };
  return { identity, pins: p.pins || {} };
}
