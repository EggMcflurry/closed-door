# closed-door

Private chat rooms with end-to-end encryption, free to host.

- `docs/`: the website (plain HTML, CSS and JS, no build step), served by GitHub Pages.
- `worker/`: the relay, a Cloudflare Worker with one Durable Object per room. It stores and forwards ciphertext only.
- `test/e2e.mjs`: end-to-end tests against a running relay.

## How it works

1. **Create a room.** Your browser makes a 32-byte random secret and puts it in the link after `#`.
   Browsers never send the `#` part to any server.
2. From that secret, HKDF-SHA256 derives two things:
   - a **room ID**, the only thing the relay ever sees, and
   - an **AES-256-GCM key**, which encrypts every message (name, text and time) in the browser.
3. The relay passes the ciphertext to everyone in the room. It keeps the last 200 encrypted
   messages so latecomers see history, and wipes the room 7 days after its last message.

All crypto is the browser's built-in WebCrypto. Nothing is home-made.

## Threat model: what this protects and what it does not

Protects against:
- The relay (Cloudflare, or someone who breaks into the Worker) reading messages.
- Someone on the network reading messages.
- Tampering: a modified or moved ciphertext fails to decrypt and is shown as such.
- Message length leaking for short messages: plaintext is padded to 256-byte blocks.

Does **not** protect against:
- **Anyone who has the link.** The link *is* the key. Whoever gets it (chat history, screenshots,
  browser history, sync) can read the whole room. Share it over a channel you already trust.
- **A compromised site.** If someone can change the files on GitHub Pages (your GitHub account,
  this repo), they can ship JavaScript that steals keys. This is true of every web-based E2E app.
- **Lost keys later.** There is no forward secrecy: a link that leaks later decrypts all stored history.
- **Impersonation inside a room.** Anyone in the room can type any name.
- **Metadata.** The relay sees IP addresses, timing, room IDs and roughly how much is sent.
- **A malicious relay hiding or replaying messages.** It cannot read or forge them, but it can
  drop, delay or resend old ones (exact duplicates are hidden by the client).

This has not been audited. For conversations where safety matters, use Signal.

## Run it locally

```sh
# terminal 1: the relay on :8787
cd worker && nix shell nixpkgs#wrangler --command wrangler dev
# terminal 2: the site on :8000
cd docs && nix shell nixpkgs#python3 --command python3 -m http.server 8000
# terminal 3: tests
nix shell nixpkgs#nodejs --command node test/e2e.mjs
```

Open <http://localhost:8000> in two browser windows.

## Deploy (free)

1. **Relay.** Make a free Cloudflare account, then:
   ```sh
   cd worker
   nix shell nixpkgs#wrangler --command wrangler login
   nix shell nixpkgs#wrangler --command wrangler deploy
   ```
   It prints a URL such as `https://closed-door.<you>.workers.dev`.
2. **Point the site at it.** In `docs/config.js`, replace `REPLACE-ME` with your `<you>` subdomain. Commit and push.
3. **Site.** In the GitHub repo: Settings → Pages → Build and deployment → Source: *Deploy from a branch*,
   branch `main`, folder `/docs`. The site appears at `https://eggmcflurry.github.io/closed-door/`.

`worker/wrangler.toml` only lets that GitHub Pages origin use the relay. Change `ALLOWED_ORIGINS`
there if the site moves.

Free limits (Cloudflare Workers free plan): 100,000 requests a day. Each message and each
connection counts, which is plenty for personal use.
