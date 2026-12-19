# /!sonet license server — going live

Right now the server runs on your PC (127.0.0.1) for testing. For buyers to
activate, it has to live on a public URL. Here's the shortest path.

## What the pieces are
- `index.js` — the server. Zero dependencies, needs only Node 18+.
- `admin.js` + `gen-keys.bat` — you generate/revoke keys with these.
- `signing-key.pem` — the PRIVATE key. It proves activations are real.
  Keep it secret. It lives ONLY on the server, never in the app you hand out.
- `signing-pub.pem` — the public key. Already baked into the app
  (`config/license.json`) so the app can verify the server's replies.

## Step 1 — pick a host (free tier is fine)
Any host that runs Node works. Easiest is **Render** (render.com):
1. Make a free account.
2. Put this `server` folder in a GitHub repo (private is fine).
3. In Render: New → Web Service → connect that repo.
4. Build command: leave blank. Start command: `node index.js`.
5. Add environment variables (Settings → Environment):
   - `ADMIN_TOKEN` = a long random secret you choose (NOT the test one).
   - `SIGNING_KEY` = the full contents of `signing-key.pem`, including the
     BEGIN/END lines. Paste it as-is; Render keeps the line breaks.
   - `DATA_FILE` = `/var/data/data.json` (see Step 2 about persistence).
   - `GRACE_DAYS` = `7` (how long the app works offline after activating).
6. Deploy. Render gives you a URL like `https://sonet-xxxx.onrender.com`.
   Open `https://…/health` — you should see `{"ok":true,...}`.

Railway, Fly.io, or any small VPS work the same way: run `node index.js`,
set those env vars.

## Step 2 — make keys survive restarts
On most free tiers the disk is wiped on redeploy, which would erase your keys.
Add a persistent disk (Render: Settings → Disks → add one mounted at
`/var/data`) and point `DATA_FILE` at it (as above). On a VPS this isn't needed.

## Step 3 — point the app at your server
1. In `config/license.json`, change `serverUrl` to your public URL, e.g.
   `"serverUrl": "https://sonet-xxxx.onrender.com"`.
2. Rebuild the exe: double-click `build.bat`. The new `dist/sonet.exe` is the
   one you sell. It never contains the private key.

## Step 4 — point your admin tool at the server
In `server/admin.config.json` set:
```
{ "server": "https://sonet-xxxx.onrender.com", "adminToken": "YOUR-REAL-ADMIN-TOKEN" }
```
Then make keys from your PC anytime:
- `gen-keys.bat` (makes 3), or
- open a terminal here and run `node admin.js create 20`
- `node admin.js list` — see every key and whether it's in use
- `node admin.js revoke SONET-....` — kill a leaked/refunded key instantly
- `node admin.js resethwid SONET-....` — let a buyer move to a new PC

## Security notes (honest version)
- The real protection is here on the server: the list of valid keys and the
  private signing key never ship in the app, so nobody can forge a key or fake
  the server. Changing their DNS/hosts to a fake server fails too — a fake
  server can't sign replies.
- HWID lock means one key = one machine. Sharing a key just fails on the second PC.
- Temporary lockout + server rate-limiting slow down bots guessing keys.
- No desktop app is 100% uncrackable — a determined person can still pull apart
  the local UI. What they CANNOT do is mint working keys or bypass the server
  check, which is what protects your sales.
- When you build for sale, keep `ADMIN_TOKEN` strong and never commit
  `signing-key.pem` to a public repo.
