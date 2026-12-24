import { RELAY_URL } from "./config.js";
import { LIMITS, newRoomSecret, open, openRoom, randomId, seal } from "./crypto.js";

const $ = (id) => document.getElementById(id);

let room = null; // { roomId, key, aad }
let ws = null;
let retry = 0;
let seen = new Set(); // message ids already shown (drops duplicates and replays)
let mine = new Set(); // ids this tab sent
let queue = Promise.resolve(); // decrypt in arrival order

function show(view) {
  $("home").hidden = view !== "home";
  $("chat").hidden = view !== "chat";
}

function setStatus(text, ok = false) {
  $("status").textContent = text;
  $("status").classList.toggle("ok", ok);
}

function note(text) {
  const li = document.createElement("li");
  li.className = "note";
  li.textContent = text;
  $("log").append(li);
  li.scrollIntoView({ block: "end" });
}

function render(msg) {
  const li = document.createElement("li");
  if (mine.has(msg.id)) li.className = "mine";
  const head = document.createElement("div");
  head.className = "head";
  const who = document.createElement("span");
  who.className = "nick";
  who.textContent = msg.nick || "anon"; // textContent only: message content never becomes HTML
  const when = document.createElement("time");
  when.textContent = new Date(msg.ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  head.append(who, when);
  const body = document.createElement("div");
  body.className = "text";
  body.textContent = msg.text;
  li.append(head, body);
  $("log").append(li);
  li.scrollIntoView({ block: "end" });
}

async function receive(wire) {
  let msg;
  try {
    msg = await open(room, wire);
  } catch {
    note("A message could not be decrypted (wrong key or tampered with).");
    return;
  }
  if (seen.has(msg.id)) return;
  seen.add(msg.id);
  render(msg);
}

function disconnect() {
  if (!ws) return;
  const old = ws;
  ws = null; // tells the close handler not to reconnect
  old.close();
}

function connect() {
  setStatus("Connecting…");
  const sock = new WebSocket(`${RELAY_URL}/room/${room.roomId}`);
  ws = sock;
  sock.onopen = () => {
    retry = 0;
    setStatus("Connected · end-to-end encrypted", true);
  };
  sock.onmessage = (e) => {
    queue = queue.then(async () => {
      if (ws !== sock) return;
      let m;
      try {
        m = JSON.parse(e.data);
      } catch {
        return;
      }
      if (m.type === "history") for (const x of m.messages) await receive(x);
      else if (m.type === "msg") await receive(m);
      else if (m.type === "error") note(`Relay: ${String(m.error)}`);
    });
  };
  sock.onclose = () => {
    if (ws !== sock) return;
    const delay = Math.min(30000, 1000 * 2 ** retry++);
    setStatus(`Disconnected, retrying in ${Math.round(delay / 1000)} s…`);
    setTimeout(() => {
      if (ws === sock && room) connect();
    }, delay);
  };
}

async function start() {
  disconnect();
  room = null;
  $("log").replaceChildren();
  seen = new Set();
  const secret = location.hash.slice(1);
  $("home-error").textContent = "";
  if (!secret) {
    show("home");
    return;
  }
  try {
    room = await openRoom(secret);
  } catch {
    show("home");
    $("home-error").textContent = "That room link is broken or incomplete.";
    return;
  }
  show("chat");
  $("text").focus();
  connect();
}

async function send() {
  const text = $("text").value.trim();
  if (!text) return;
  if (!ws || ws.readyState !== WebSocket.OPEN) {
    note("Not connected, message not sent.");
    return;
  }
  const nick = $("nick").value.trim().slice(0, LIMITS.nick) || "anon";
  const msg = { v: 1, id: randomId(), nick, text: text.slice(0, LIMITS.text), ts: Date.now() };
  try {
    const wire = await seal(room, msg);
    mine.add(msg.id);
    ws.send(JSON.stringify(wire));
    $("text").value = "";
  } catch (err) {
    note(`Not sent: ${err.message}`);
  }
}

$("create").addEventListener("click", () => {
  location.hash = newRoomSecret(); // triggers hashchange → start()
});

$("leave").addEventListener("click", () => {
  history.replaceState(null, "", location.pathname);
  start();
});

$("copy").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(location.href);
    $("copy").textContent = "Copied";
  } catch {
    $("copy").textContent = "Copy failed: copy the address bar";
  }
  setTimeout(() => ($("copy").textContent = "Copy invite link"), 2000);
});

$("composer").addEventListener("submit", (e) => {
  e.preventDefault();
  send();
});

$("text").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey) {
    e.preventDefault();
    send();
  }
});

$("text").maxLength = LIMITS.text;
$("nick").maxLength = LIMITS.nick;
try {
  $("nick").value = localStorage.getItem("closed-door-nick") || "";
} catch {}
$("nick").addEventListener("change", () => {
  try {
    localStorage.setItem("closed-door-nick", $("nick").value.trim());
  } catch {}
});

window.addEventListener("hashchange", start);
start();
