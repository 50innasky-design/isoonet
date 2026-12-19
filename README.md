# /ISONET license server — Railway

Key-auth / license server for the ISONET desktop app. Zero dependencies, Node 18+.
This folder is the whole server: drop it in a new (private) repo and deploy to Railway.

## Files
| file | what it is |
|---|---|
| `index.js` | the server (activate / verify / owner / staff / tickets / presence) |
| `signing-key.pem` | Ed25519 private key — signs license responses. **Must stay the same key**, the app has its public half baked in. |
| `package.json` | `start: node index.js`, engines node>=18 |
| `railway.json` / `Procfile` | Railway build + start command |
| `.env.example` | the variables to set in Railway |
| `.gitignore` | keeps `data.json`, `node_modules`, logs out of git |
| `admin.js` | CLI to mint/revoke keys against the live server |
| `RAILWAY.md`, `DEPLOY.md` | step-by-step deploy notes |

## Deploy
1. New **private** repo → push these files.
2. Railway → New Project → Deploy from GitHub → pick the repo.
3. Service → **Variables**:
   - `ADMIN_TOKEN` = long random string
   - `OWNER_PASSWORD` = owner panel password
   - `GRACE_DAYS` = 7
   - `SIGNING_KEY` = full contents of `signing-key.pem` (or leave unset and keep the file in the repo)
   - `DATA_FILE` = `/data/data.json`
4. Service → **Volumes** → add a volume, mount path `/data` (so keys survive redeploys).
5. Service → **Settings → Networking → Generate Domain**.
6. Open `https://<domain>/health` → expect `{"ok":true,...}`.
7. The app already points at `https://isoonet-production.up.railway.app`
   (`config/license.json`). If your new domain differs, change `serverUrl` there and rebuild the exe.

## Do NOT push
`fastdb.bin` (392 MB, lives inside the exe), `data.json` (key database — lives on the volume),
`node_modules/`, `keys.txt`.
