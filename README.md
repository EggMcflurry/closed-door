# closed-door

End-to-end encrypted one-to-one chat with accounts and invites. Free to host.

- `docs/`: the website (plain HTML, CSS and JS, no build step), served by GitHub Pages.
- `worker/`: the relay, a Cloudflare Worker with one Durable Object. It stores usernames,
  **public** keys, invites, contacts and ciphertext. It cannot read messages.
- `test/e2e.mjs`: end-to-end tests against a running relay.

## How it works

1. **Create an account.** Pick a username. Your browser generates two P-256 keypairs and keeps
   the private halves in IndexedDB:
   - a signing key (ECDSA): your login. The relay sends a one-time challenge and you sign it.
     There is no password to guess, leak or phish.
   - an agreement key (ECDH): used to agree on a secret with each contact.
2. **Invite someone** by username. They accept or decline.
3. **Chat.** Both browsers compute the same ECDH secret. HKDF-SHA256 turns it into an
   AES-256-GCM key for that conversation. Every message (sender, text, time) is encrypted
   before it leaves the browser and padded to 256-byte blocks to hide its length.
   **Images** are shrunk in the browser to at most 1280 px and 400 kB of JPEG, which also drops
   all metadata (EXIF: location, camera, time). The JPEG is split into parts of about 40 kB and
   each part is encrypted and sent like a message. The receiver reassembles and decrypts it.
4. **Verify.** Each conversation has a 30-digit safety number built from both people's public
   keys. Compare it in person or on a call. If it matches, nobody is in between.
5. **Burn** deletes every stored message of a conversation from the relay and removes the contact
   for both people.

All crypto is the browser's built-in WebCrypto. Nothing is home-made.

### Key pinning

The first time your browser sees a contact's keys, it remembers them. If the relay later hands
out different keys for that person, the conversation is marked `!!`, a warning is shown and
sending is blocked. Keys never legitimately change in this design, so a change means the relay
(or someone controlling it) is trying to get in between.

## Threat model

Protects against:
- The relay operator (Cloudflare, or whoever breaks into the Worker) reading messages.
- Someone on the network reading messages.
- Tampered, moved or mislabelled messages: they fail to decrypt and are shown as such.
- Someone logging in as you: that needs your private key, which never leaves your browser.
- The relay swapping a contact's key *after* first contact (key pinning), or *at* first contact
  if you compare safety numbers.

Does **not** protect against:
- **Metadata.** The relay knows every username, who is in contact with whom, when each message
  was sent and roughly how big it is.
- **A compromised site.** Whoever can change the files on GitHub Pages (your GitHub account, this
  repo) can ship JavaScript that steals keys. This is true of every web-based E2E app.
- **A compromised device.** Malware or a malicious browser extension can read everything.
- **Lost keys later.** There is no forward secrecy: if a private key leaks later, every message
  of that account the attacker has stored can be decrypted. Burn removes what the relay keeps,
  but not copies someone made before.
- **An unverified first contact.** Until you compare safety numbers, a hostile relay could have
  given you a fake key from the very start.
- **The relay dropping, delaying or replaying messages.** It cannot read or forge them, but it can
  withhold them or resend old ones (exact duplicates are hidden).
- **Sender clocks.** Message times come from the sender's device and can be wrong or faked by
  the sender.
- **Lost browser data without a backup.** The account is gone. Nobody can reset it.

This has not been audited. For conversations where safety matters, use Signal.

## Run it locally

```sh
cp worker/.dev.vars.example worker/.dev.vars
# terminal 1: the relay on :8787
cd worker && nix shell nixpkgs#wrangler --command wrangler dev
# terminal 2: the site on :8000
cd docs && nix shell nixpkgs#python3 --command python3 -m http.server 8000
# terminal 3: tests
nix shell nixpkgs#nodejs --command node test/e2e.mjs
```

Open <http://localhost:8000> in two different browsers (or one normal and one private window).

## Deploy (free)

1. **Relay.** Make a free Cloudflare account, then:
   ```sh
   cd worker
   nix shell nixpkgs#wrangler --command wrangler login
   nix shell nixpkgs#wrangler --command wrangler deploy
   ```
   It prints a URL such as `https://closed-door.<you>.workers.dev`.
2. **Point the site at it.** Put the relay's address in `RELAY_URL` in `docs/config.js` and in
   `connect-src` in the CSP in `docs/index.html`. Commit and push.
   (This repo's live relay: `wss://closed-door.nordstrom001.workers.dev`.)
3. **Site.** In the GitHub repo: Settings → Pages → Build and deployment → Source:
   *Deploy from a branch*, branch `main`, folder `/docs`.
   The site appears at `https://eggmcflurry.github.io/closed-door/`.

`worker/wrangler.toml` only lets that GitHub Pages origin use the relay. Change `ALLOWED_ORIGINS`
there if the site moves.

Limits on the free plan: 100,000 Worker requests a day (each WebSocket message counts; an image
is up to 14). The relay allows 5 new accounts per IP address per day, keeps the last 200 messages
and at most 4 MB of ciphertext per conversation (oldest dropped first; an image that lost parts
shows as "no longer on the relay"), and deletes messages after 30 days. Accounts never expire.
