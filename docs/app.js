import { RELAY_URL } from "./config.js";
import {
  LIMITS, USERNAME, conversationKey, convIdFor, exportBackup, fingerprint, imageParts, importBackup,
  joinImage, newIdentity, open, randomId, safetyNumber, seal, signChallenge,
} from "./crypto.js";
import * as store from "./store.js";

const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text; // never innerHTML: relay data is never parsed as HTML
  return e;
};

// ---------- state ----------
let me = null; // identity: { username, signPriv, dhPriv, signPub, dhPub }
let pins = {}; // username -> key fingerprint first seen (trust on first use)
let verified = {}; // username -> fingerprint the user confirmed with the safety number
let mode = null; // "register" | "restore" | "login"
let ws = null;
let retry = 0;
let queue = Promise.resolve();
let current = null; // username of the open conversation
const contacts = new Map(); // username -> { conv, peer, status, key, messages, seen, unread, loaded }
const invitesIn = new Map(); // username -> user
const invitesOut = new Set();

// ---------- views ----------
function view(name) {
  $("welcome").hidden = name !== "welcome";
  $("app").hidden = name !== "app";
}

function setTitle(user) {
  $("win-title").textContent = `${user || "guest"}@closed-door: ~`;
}

function setStatus(text, bad = false) {
  $("status").textContent = text;
  $("status").classList.toggle("bad", bad);
}

function sideMsg(text, bad = false) {
  $("side-msg").textContent = text;
  $("side-msg").className = `small ${bad ? "err" : "dim"}`;
}

// ---------- connection ----------
function connect(how) {
  mode = how;
  setStatus("connecting…");
  const sock = new WebSocket(`${RELAY_URL}/ws`);
  ws = sock;
  sock.onmessage = (e) => {
    queue = queue.then(async () => {
      if (ws !== sock) return;
      let f;
      try {
        f = JSON.parse(e.data);
      } catch {
        return;
      }
      try {
        await handle(f);
      } catch (err) {
        console.error(err);
      }
    });
  };
  sock.onclose = () => {
    if (ws !== sock) return;
    ws = null;
    if (mode !== "login") return; // a failed sign-up/restore does not retry
    const delay = Math.min(30000, 1000 * 2 ** retry++);
    setStatus(`disconnected. retrying in ${Math.round(delay / 1000)}s…`, true);
    setTimeout(() => {
      if (!ws && me && mode === "login") connect("login");
    }, delay);
  };
}

function disconnect() {
  const old = ws;
  ws = null;
  old?.close();
}

function send(obj) {
  if (!ws || ws.readyState !== WebSocket.OPEN) return false;
  ws.send(JSON.stringify(obj));
  return true;
}

async function handle(f) {
  switch (f.t) {
    case "challenge": {
      const sig = await signChallenge(me, f.nonce);
      if (mode === "register") {
        send({ t: "register", username: me.username, signPub: me.signPub, dhPub: me.dhPub, sig });
      } else {
        send({ t: "login", username: me.username, sig });
      }
      return;
    }
    case "state": {
      const firstTime = mode === "register";
      if (mode !== "login") {
        // Only now is the account real: keep it.
        await store.put("account", me);
        await store.put("pins", pins);
        mode = "login";
      }
      retry = 0;
      setStatus(`connected as ${me.username}`);
      $("me-name").textContent = me.username;
      setTitle(me.username);
      view("app");
      contacts.clear();
      invitesIn.clear();
      invitesOut.clear();
      for (const c of f.contacts) await addContact(c.conv, c.peer, false);
      for (const u of f.invitesIn) invitesIn.set(u.username, u);
      for (const u of f.invitesOut) invitesOut.add(u);
      renderSide();
      if (current && contacts.has(current)) openChat(current);
      else showChat(null);
      if (firstTime) openBackup(true);
      return;
    }
    case "error": {
      if (mode === "register" || mode === "restore") {
        $("welcome-error").textContent = `error: ${f.error}`;
        me = null;
        mode = null;
        disconnect();
        setStatus("offline");
        return;
      }
      if (f.error === "login failed") {
        setStatus("the relay does not recognise this account", true);
        mode = null;
        disconnect();
        return;
      }
      if (["invite", "accept", "decline", "cancel"].includes(f.for)) sideMsg(`error: ${f.error}`, true);
      else if (current) logLine("bad", `relay: ${f.error}`);
      return;
    }
    case "invite":
      invitesIn.set(f.from.username, f.from);
      renderSide();
      sideMsg(`invite from ${f.from.username}`);
      return;
    case "invited":
      invitesOut.add(f.to);
      renderSide();
      sideMsg(`invite sent to ${f.to}`);
      return;
    case "invite-gone":
      invitesIn.delete(f.from);
      renderSide();
      return;
    case "invite-declined":
      invitesOut.delete(f.to);
      renderSide();
      return;
    case "contact":
      invitesIn.delete(f.peer.username);
      invitesOut.delete(f.peer.username);
      await addContact(f.conv, f.peer, true);
      renderSide();
      sideMsg(`${f.peer.username} is now a contact`);
      return;
    case "history": {
      // Arrives in one or more frames: first resets, last marks it loaded.
      const c = byConv(f.conv);
      if (!c) return;
      if (f.first !== false) {
        c.messages = [];
        c.seen = new Set();
        c.images = new Map();
      }
      for (const m of f.messages) await receive(c, m, false);
      if (f.last !== false) {
        // Parts still missing once all history is in were deleted by the relay
        // (age or size limits): that image is gone, not loading.
        for (const entry of c.images.values()) if (!entry.url) entry.expired = true;
        c.loaded = true;
        if (current === c.peer.username) renderLog();
      }
      return;
    }
    case "msg": {
      const c = byConv(f.conv);
      if (!c || !c.loaded) {
        // Not open yet: count it as unread (an image counts once, by its first part).
        if (c && c.status === "ok" && f.from !== me.username) {
          try {
            const m = await open(c.key, f, f.from);
            if (m.kind !== "img" || m.n === 0) c.unread++;
          } catch {
            c.unread++;
          }
        }
        renderSide();
        return;
      }
      await receive(c, f, true);
      return;
    }
    case "burned": {
      const c = byConv(f.conv);
      if (!c) return;
      contacts.delete(c.peer.username);
      renderSide();
      if (current === c.peer.username) {
        $("log").replaceChildren();
        logLine("sys", `conversation burned by ${f.by === me.username ? "you" : f.by}. every stored message was deleted from the relay.`);
        $("text").disabled = true;
        $("composer").querySelector("button[type=submit]").disabled = true;
        $("img-btn").disabled = true;
        $("verify-btn").disabled = true;
        $("burn-btn").disabled = true;
      }
      return;
    }
  }
}

// ---------- contacts and keys ----------
const byConv = (id) => [...contacts.values()].find((c) => c.conv === id);

async function addContact(conv, peer, isNew) {
  const c = { conv, peer, status: "ok", key: null, messages: [], seen: new Set(), images: new Map(), unread: 0, loaded: false };
  const fp = await fingerprint(peer);
  if (!pins[peer.username]) {
    pins[peer.username] = fp; // first time we see this person: remember their key
    await store.put("pins", pins);
  } else if (pins[peer.username] !== fp) {
    c.status = "changed"; // the relay is handing out a different key than before
  }
  if ((await convIdFor(me.username, peer.username)) !== conv) c.status = "changed";
  if (c.status === "ok") c.key = await conversationKey(me, peer);
  if (isNew) c.unread = 0;
  contacts.set(peer.username, c);
}

async function receive(c, wire, live) {
  if (c.status !== "ok") return;
  let msg;
  try {
    msg = await open(c.key, wire, wire.from);
  } catch {
    c.messages.push({ bad: true });
    if (live && current === c.peer.username) logLine("bad", "a message failed to decrypt (tampered or not for you).");
    return;
  }
  if (c.seen.has(msg.id)) return; // replay or duplicate
  c.seen.add(msg.id);
  const open_ = current === c.peer.username;

  if (msg.kind === "img") {
    // One log entry per image, created by its first part to arrive.
    let entry = c.images.get(msg.img);
    const isNew = !entry;
    if (isNew) {
      entry = { kind: "img", img: msg.img, from: msg.from, ts: msg.ts, total: msg.total, parts: new Map(), url: null };
      c.images.set(msg.img, entry);
      c.messages.push(entry);
    }
    if (msg.total !== entry.total || msg.from !== entry.from) return; // parts must agree
    entry.expired = false;
    entry.parts.set(msg.n, msg.data);
    if (!entry.url && entry.parts.size === entry.total) {
      const bytes = joinImage(entry.parts, entry.total);
      if (bytes) {
        entry.url = URL.createObjectURL(new Blob([bytes], { type: "image/jpeg" }));
        entry.parts = new Map(); // free the text copy
      }
    }
    if (!live) return;
    if (open_) (isNew ? renderMsg(entry) : updateImage(entry));
    if (isNew && msg.from !== me.username && (!open_ || document.hidden)) {
      c.unread++;
      renderSide();
    }
    return;
  }

  c.messages.push(msg);
  if (!live) return;
  if (open_) renderMsg(msg);
  if (msg.from !== me.username && (!open_ || document.hidden)) {
    c.unread++;
    renderSide();
  }
}

// ---------- rendering ----------
function renderSide() {
  const inList = $("invites-in");
  inList.replaceChildren();
  for (const u of invitesIn.values()) {
    const li = el("li");
    const acc = el("button", "", "[ y ]");
    acc.title = `accept ${u.username}`;
    acc.onclick = () => send({ t: "accept", from: u.username });
    const dec = el("button", "warn", "[ n ]");
    dec.title = `decline ${u.username}`;
    dec.onclick = () => send({ t: "decline", from: u.username });
    li.append(el("span", "name", u.username), acc, dec);
    inList.append(li);
  }
  if (!invitesIn.size) inList.append(el("li", "empty"));
  $("in-count").textContent = invitesIn.size ? `(${invitesIn.size})` : "";

  const outList = $("invites-out");
  outList.replaceChildren();
  for (const name of invitesOut) {
    const li = el("li");
    const x = el("button", "dim-btn", "[ x ]");
    x.title = `cancel invite to ${name}`;
    x.onclick = () => send({ t: "cancel", to: name });
    li.append(el("span", "name dim", `${name} …waiting`), x);
    outList.append(li);
  }
  if (!invitesOut.size) outList.append(el("li", "empty"));

  const list = $("contacts");
  list.replaceChildren();
  for (const c of contacts.values()) {
    const li = el("li");
    const b = el("button", `contact${current === c.peer.username ? " active" : ""}`);
    const flag =
      c.status !== "ok" ? el("span", "flag bad", "!!") :
      verified[c.peer.username] === pins[c.peer.username] ? el("span", "flag ok", "✓") :
      el("span", "flag", "?");
    flag.title = c.status !== "ok" ? "key changed" : flag.textContent === "✓" ? "verified" : "not verified yet";
    b.append(flag, el("span", "name", c.peer.username));
    if (c.unread) b.append(el("span", "unread", `*${c.unread}`));
    b.onclick = () => openChat(c.peer.username);
    li.append(b);
    list.append(li);
  }
  if (!contacts.size) list.append(el("li", "empty"));
}

function showChat(name) {
  current = name;
  $("chat-empty").hidden = !!name;
  $("chat-open").hidden = !name;
  $("app").classList.toggle("chatting", !!name);
}

function openChat(name) {
  const c = contacts.get(name);
  if (!c) return;
  showChat(name);
  c.unread = 0;
  $("peer-name").textContent = name;
  const ok = c.status === "ok";
  const isVerified = ok && verified[name] === pins[name];
  // A long and a short form; narrow screens show the short one.
  $("peer-badge").replaceChildren(
    el("span", "long", !ok ? "[key changed]" : isVerified ? "[verified]" : "[unverified]"),
    el("span", "short", !ok ? "!!" : isVerified ? "✓" : "?"),
  );
  $("peer-badge").title = !ok ? "key changed" : isVerified ? "verified" : "not verified yet";
  $("peer-badge").className = `small ${!ok ? "bad" : isVerified ? "ok" : "dim"}`;
  $("key-warning").hidden = ok;
  for (const id of ["text", "verify-btn", "burn-btn"]) $(id).disabled = false;
  $("text").disabled = !ok;
  $("composer").querySelector("button[type=submit]").disabled = !ok;
  $("img-btn").disabled = !ok;
  renderSide();
  if (ok && !c.loaded) {
    $("log").replaceChildren();
    logLine("sys", "loading…");
    send({ t: "history", conv: c.conv });
  } else renderLog();
  if (ok) $("text").focus();
}

function renderLog() {
  const c = contacts.get(current);
  $("log").replaceChildren();
  if (!c) return;
  logLine("sys", `-- start of conversation with ${c.peer.username}. end-to-end encrypted. --`);
  for (const m of c.messages) {
    if (m.bad) logLine("bad", "a message failed to decrypt (tampered or not for you).");
    else renderMsg(m);
  }
}

function renderMsg(msg) {
  const mine = msg.from === me.username;
  const li = el("li", mine ? "mine" : "");
  const t = new Date(msg.ts);
  const hhmm = `${String(t.getHours()).padStart(2, "0")}:${String(t.getMinutes()).padStart(2, "0")}`;
  li.append(el("span", "ts", `[${hhmm}] `), el("span", "who", `<${mine ? "you" : msg.from}> `));
  if (msg.kind === "img") {
    li.dataset.img = msg.img;
    li.append(imageBody(msg));
  } else {
    li.append(document.createTextNode(msg.text));
  }
  $("log").append(li);
  li.scrollIntoView({ block: "end" });
}

function imageBody(entry) {
  if (entry.url) {
    const img = el("img", "pic");
    img.src = entry.url; // a blob: URL of the decrypted JPEG, made in this tab
    img.alt = `image from ${entry.from}`;
    img.onclick = () => img.classList.toggle("full");
    img.onload = () => img.scrollIntoView({ block: "end" });
    return img;
  }
  if (entry.expired) return el("span", "dim", "[image no longer on the relay]");
  return el("span", "dim", `[image ${entry.parts.size}/${entry.total}…]`); // still arriving
}

function updateImage(entry) {
  const li = [...$("log").children].find((x) => x.dataset.img === entry.img);
  if (!li) return;
  li.lastChild.replaceWith(imageBody(entry));
}

function logLine(cls, text) {
  const li = el("li", cls, text);
  $("log").append(li);
  li.scrollIntoView({ block: "end" });
}

// ---------- actions ----------
async function sendMessage() {
  const c = contacts.get(current);
  const text = $("text").value.trim();
  if (!c || !text || c.status !== "ok") return;
  const msg = { v: 2, id: randomId(), from: me.username, text: text.slice(0, LIMITS.text), ts: Date.now() };
  try {
    const wire = await seal(c.key, msg);
    if (!send({ t: "send", conv: c.conv, ...wire })) {
      logLine("bad", "not connected. message not sent.");
      return;
    }
    $("text").value = "";
    autosize();
  } catch (err) {
    logLine("bad", `not sent: ${err.message}`);
  }
}

// Shrink a photo to a JPEG of at most LIMITS.imageBytes. Re-encoding through a
// canvas also drops all metadata (EXIF: location, camera, time).
async function shrinkImage(file) {
  const url = URL.createObjectURL(file);
  try {
    const img = new Image();
    img.src = url;
    await img.decode();
    for (const [maxSide, quality] of [[1280, 0.8], [1280, 0.65], [1024, 0.6], [800, 0.6], [640, 0.5]]) {
      const scale = Math.min(1, maxSide / Math.max(img.naturalWidth, img.naturalHeight));
      const w = Math.max(1, Math.round(img.naturalWidth * scale));
      const h = Math.max(1, Math.round(img.naturalHeight * scale));
      const canvas = document.createElement("canvas");
      canvas.width = w;
      canvas.height = h;
      const ctx = canvas.getContext("2d");
      ctx.fillStyle = "#ffffff"; // transparent PNGs get a white background, not black
      ctx.fillRect(0, 0, w, h);
      ctx.drawImage(img, 0, 0, w, h);
      const blob = await new Promise((resolve) => canvas.toBlob(resolve, "image/jpeg", quality));
      if (blob && blob.size <= LIMITS.imageBytes) return new Uint8Array(await blob.arrayBuffer());
    }
    throw new Error("could not make the image small enough");
  } catch (err) {
    throw new Error(err.message?.includes("small enough") ? err.message : "this file is not an image the browser can read");
  } finally {
    URL.revokeObjectURL(url);
  }
}

async function sendImage(file) {
  const c = contacts.get(current);
  if (!c || c.status !== "ok") return;
  $("img-btn").disabled = true;
  setStatus("encrypting image…");
  try {
    const parts = imageParts(await shrinkImage(file), me.username);
    for (const [i, part] of parts.entries()) {
      setStatus(`sending image ${i + 1}/${parts.length}…`);
      const wire = await seal(c.key, part);
      if (!send({ t: "send", conv: c.conv, ...wire })) throw new Error("not connected");
      // Pace the parts: at most ~33 per 10 s, well under the relay's limit of 60.
      if (i < parts.length - 1) await new Promise((r) => setTimeout(r, 300));
    }
  } catch (err) {
    logLine("bad", `image not sent: ${err.message}`);
  } finally {
    $("img-btn").disabled = c.status !== "ok";
    setStatus(ws ? `connected as ${me.username}` : "offline", !ws);
  }
}

$("img-btn").addEventListener("click", () => $("img-input").click());
$("img-input").addEventListener("change", () => {
  const file = $("img-input").files[0];
  $("img-input").value = ""; // allow picking the same file again
  if (file) sendImage(file);
});

$("register-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("welcome-error").textContent = "";
  const name = $("reg-name").value.trim().toLowerCase();
  if (!USERNAME.test(name)) {
    $("welcome-error").textContent = "error: username must be 3-20 characters: a-z, 0-9 or _";
    return;
  }
  me = await newIdentity(name);
  pins = {};
  verified = {};
  connect("register");
});

$("restore-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("welcome-error").textContent = "";
  const file = $("restore-file").files[0];
  if (!file) return;
  try {
    const r = await importBackup(await file.text(), $("restore-pass").value);
    me = r.identity;
    pins = r.pins;
    verified = {};
  } catch (err) {
    $("welcome-error").textContent = `error: ${err.message}`;
    return;
  }
  $("restore-pass").value = "";
  connect("restore");
});

$("invite-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const to = $("invite-name").value.trim().toLowerCase();
  if (!USERNAME.test(to)) return sideMsg("error: not a valid username", true);
  if (send({ t: "invite", to })) $("invite-name").value = "";
  else sideMsg("error: not connected", true);
});

$("composer").addEventListener("submit", (e) => {
  e.preventDefault();
  sendMessage();
});

function autosize() {
  const t = $("text");
  t.style.height = "auto";
  t.style.height = `${t.scrollHeight}px`;
}
$("text").addEventListener("input", autosize);
$("text").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey) {
    e.preventDefault();
    sendMessage();
  }
});
$("text").maxLength = LIMITS.text;

$("back-btn").addEventListener("click", () => {
  showChat(null);
  renderSide();
});

$("burn-btn").addEventListener("click", () => {
  const c = contacts.get(current);
  if (!c) return;
  const sure = confirm(
    `burn the conversation with ${c.peer.username}?\n\n` +
      "the relay deletes every stored message and removes the contact for both of you. " +
      "this cannot be undone. anything either of you already saved stays saved.",
  );
  if (sure) send({ t: "burn", conv: c.conv });
});

$("verify-btn").addEventListener("click", async () => {
  const c = contacts.get(current);
  if (!c) return;
  $("verify-peer").textContent = c.peer.username;
  $("verify-peer2").textContent = c.peer.username;
  $("safety-number").textContent = (await safetyNumber(me, c.peer)).replace(/ (?=\d{5} \d{5}$)/, "\n");
  $("verify-mark").disabled = c.status !== "ok";
  $("verify-dlg").showModal();
});
$("verify-mark").addEventListener("click", async () => {
  const name = current;
  verified[name] = pins[name];
  await store.put("verified", verified);
  $("verify-dlg").close();
  openChat(name);
});
$("verify-close").addEventListener("click", () => $("verify-dlg").close());

function openBackup(afterSignup) {
  $("backup-intro").textContent = afterSignup
    ? "account created. back it up now: if this browser's data is cleared, a backup is the only way back in."
    : "downloads your private keys, encrypted with a passphrase. you need this file to use your account on another device, or after clearing this browser.";
  $("backup-err").textContent = "";
  $("backup-form").reset();
  $("backup-dlg").showModal();
}
$("backup-btn").addEventListener("click", () => openBackup(false));
$("backup-close").addEventListener("click", () => $("backup-dlg").close());
$("backup-later-top").addEventListener("click", () => $("backup-dlg").close());
$("verify-close-top").addEventListener("click", () => $("verify-dlg").close());
// Return in the first passphrase field moves to the second instead of submitting.
$("bk-pass").addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    e.preventDefault();
    $("bk-pass2").focus();
  }
});
$("backup-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const p1 = $("bk-pass").value;
  if (p1 !== $("bk-pass2").value) {
    $("backup-err").textContent = "passphrases do not match";
    return;
  }
  $("backup-err").textContent = "encrypting…";
  const blob = new Blob([await exportBackup(me, pins, p1)], { type: "application/json" });
  const a = el("a");
  a.href = URL.createObjectURL(blob);
  a.download = `closed-door-${me.username}.backup.json`;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
  $("backup-dlg").close();
  sideMsg("backup downloaded. keep it somewhere safe.");
});

$("logout-btn").addEventListener("click", async () => {
  const sure = confirm(
    "log out and remove your account from this browser?\n\n" +
      "without a backup file you can never use this account again.",
  );
  if (!sure) return;
  mode = null;
  disconnect();
  await store.del("account");
  await store.del("pins");
  await store.del("verified");
  me = null;
  pins = {};
  verified = {};
  contacts.clear();
  invitesIn.clear();
  invitesOut.clear();
  showChat(null);
  setStatus("offline");
  setTitle(null);
  view("welcome");
});

// ---------- fit the visible screen (iPhone keyboard) ----------
// On iPhone the keyboard covers the page instead of shrinking it. visualViewport
// reports the part that is really visible; size the app to that, so the
// composer sits right above the keyboard and the newest message stays in view.
const vv = window.visualViewport;
function fitViewport() {
  if (!vv) return;
  document.documentElement.style.setProperty("--app-h", `${Math.round(vv.height)}px`);
  const keyboard = window.innerHeight - vv.height > 120; // a keyboard, not a toolbar
  document.body.classList.toggle("kb", keyboard);
  if (keyboard) {
    window.scrollTo(0, 0); // iOS scrolls the page up under the keyboard; undo that
    $("log").lastElementChild?.scrollIntoView({ block: "end" });
  }
}
vv?.addEventListener("resize", fitViewport);
vv?.addEventListener("scroll", fitViewport);
fitViewport();

// ---------- start ----------
(async () => {
  try {
    me = (await store.get("account")) || null;
    pins = (await store.get("pins")) || {};
    verified = (await store.get("verified")) || {};
  } catch {
    me = null;
    $("welcome-error").textContent = "error: this browser blocks storage (private mode?). the account cannot be kept.";
  }
  if (me) {
    view("app");
    $("me-name").textContent = me.username;
    setTitle(me.username);
    renderSide();
    showChat(null);
    connect("login");
  } else {
    view("welcome");
  }
})();
