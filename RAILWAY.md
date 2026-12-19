# Host the /ISONET license server on Railway

This one folder *is* the whole server — the login/key-auth and the license
checks run from `index.js`, with zero dependencies. Railway runs it as a Node
service, so you don't need to build anything: just put the files in and host.

## 1. Put this `server` folder on Railway
Pick ONE:

**A. From GitHub (recommended)**
1. Push this `server/` folder to a **private** GitHub repo.
2. railway.app -> New Project -> Deploy from GitHub repo -> pick it.

**B. Straight from your PC (no GitHub)**
1. Install the CLI: `npm i -g @railway/cli`
2. In this `server` folder: `railway login` then `railway up`.

Railway auto-detects Node and runs `node index.js` (set in `railway.json`).

## 2. Set the variables
In the service -> **Variables**, add the ones from `.env.example`:
- `ADMIN_TOKEN` - long random string (used by `admin.js` to make/revoke keys)
- `OWNER_PASSWORD` - the owner-panel password
- `SIGNING_KEY` - paste the **full** contents of `signing-key.pem`
  **Use the same key you already have**, or every key you've sold and the
  app's built-in public key stop matching. (Or just keep `signing-key.pem`
  in the uploaded files and skip this - the server falls back to the file.)
- `GRACE_DAYS` - e.g. `7`
Do **not** set `PORT` - Railway provides it and the server already reads it.

## 3. Make your keys survive redeploys (important)
Railway wipes the disk on every deploy, so the key database (`data.json`)
would reset. Fix it once:
1. Service -> **Volumes** -> add a volume, mount path `/data`.
2. Add variable `DATA_FILE=/data/data.json`.
Now keys/activations persist.

## 4. Get your URL and point the app at it
1. Service -> **Settings** -> **Networking** -> **Generate Domain**.
   You'll get something like `https://isonet-server.up.railway.app`.
2. Open `https://<your-domain>/health` in a browser - you should see
   `{"ok":true,...}`.
3. In the app, edit `config/license.json` and set:
   `"serverUrl": "https://<your-domain>"`  (no trailing slash)
   Rebuild/relaunch the app. Logins now hit your hosted server - no more
   local server window.

## 5. Make keys against the hosted server
On your PC, point `admin.js` at the live URL (see `admin.config.json`:
set the base URL to your Railway domain and `ADMIN_TOKEN` to the same value),
then run `gen-keys.bat` as before.

---

### Optional: a single standalone .exe (for a VPS/local box, no Node)
Railway doesn't need this, but if you want one portable executable:
1. On a machine with internet: `npm i -g @yao-pkg/pkg`
2. In this folder: `npm run build:exe`
3. You get `isonet-server.exe` - copy it anywhere and run it. Set the same
   env vars first (or keep `signing-key.pem` beside it).
