// closed-door crypto: everything secret happens here, in the browser.
//
// A room is one 32-byte random secret. It lives only in the URL fragment
// (the part after #), which browsers never send to any server.
// From it we derive, with HKDF-SHA256:
//   - roomId:     a public name for the room, the only thing the relay sees
//   - messageKey: an AES-256-GCM key that encrypts every message
// HKDF is one-way, so knowing roomId does not reveal the secret or the key.

const enc = new TextEncoder();
const dec = new TextDecoder();
const SALT = enc.encode("closed-door v1");
const PAD_BLOCK = 256; // ciphertexts are padded to a multiple of this, to hide length
const MAX_BODY = 8000; // bytes of JSON plaintext per message

export const LIMITS = { nick: 32, text: 1500 };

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

function hex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function newRoomSecret() {
  return b64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
}

export function randomId() {
  return hex(crypto.getRandomValues(new Uint8Array(16)));
}

export async function openRoom(secretB64) {
  const secret = b64urlDecode(secretB64);
  if (secret.length !== 32) throw new Error("room key must be 32 bytes");
  const base = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveBits", "deriveKey"]);
  const idBits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: SALT, info: enc.encode("room-id") },
    base,
    256,
  );
  const roomId = hex(idBits);
  const key = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: SALT, info: enc.encode("message-key") },
    base,
    { name: "AES-GCM", length: 256 },
    false, // non-extractable: page scripts cannot read the raw key back out
    ["encrypt", "decrypt"],
  );
  // The roomId is bound into every ciphertext as associated data, so a
  // message cannot be moved from one room into another.
  return { roomId, key, aad: enc.encode(roomId) };
}

// Encrypt one message object. Returns { iv, ct } as base64url strings.
export async function seal(room, msg) {
  const body = enc.encode(JSON.stringify(msg));
  if (body.length > MAX_BODY) throw new Error("message too long");
  // Layout before encryption: 4-byte big-endian length, JSON body, zero padding.
  const total = Math.ceil((body.length + 4) / PAD_BLOCK) * PAD_BLOCK;
  const buf = new Uint8Array(total);
  new DataView(buf.buffer).setUint32(0, body.length);
  buf.set(body, 4);
  const iv = crypto.getRandomValues(new Uint8Array(12)); // fresh random nonce per message
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: room.aad }, room.key, buf);
  return { iv: b64urlEncode(iv), ct: b64urlEncode(new Uint8Array(ct)) };
}

// Decrypt and validate. Throws on any tampering, wrong key or malformed content.
export async function open(room, { iv, ct }) {
  const ivBytes = b64urlDecode(iv);
  if (ivBytes.length !== 12) throw new Error("bad iv");
  const plain = new Uint8Array(
    await crypto.subtle.decrypt({ name: "AES-GCM", iv: ivBytes, additionalData: room.aad }, room.key, b64urlDecode(ct)),
  );
  const len = new DataView(plain.buffer).getUint32(0);
  if (len > plain.length - 4) throw new Error("bad length");
  const msg = JSON.parse(dec.decode(plain.subarray(4, 4 + len)));
  if (
    msg?.v !== 1 ||
    typeof msg.id !== "string" || !/^[0-9a-f]{32}$/.test(msg.id) ||
    typeof msg.nick !== "string" || msg.nick.length > LIMITS.nick ||
    typeof msg.text !== "string" || msg.text.length > LIMITS.text ||
    typeof msg.ts !== "number"
  ) {
    throw new Error("bad message shape");
  }
  return msg;
}
