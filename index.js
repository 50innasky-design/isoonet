'use strict';
/* /!sonet license server — zero dependencies, Node 18+ */
const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 8787;
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || 'change-me-admin-token';
const OWNER_PASSWORD = process.env.OWNER_PASSWORD || 'owner-local-pass';
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');
const GRACE_DAYS = Number(process.env.GRACE_DAYS || 7);
const DISCORD_CLIENT_ID = process.env.DISCORD_CLIENT_ID || '1583240734398611660';
const DISCORD_CLIENT_SECRET = process.env.DISCORD_CLIENT_SECRET || '';
const DISCORD_REDIRECT = process.env.DISCORD_REDIRECT || 'https://isoonet-production.up.railway.app/api/oauth/discord/callback';
const IP_LOG_MAX = 25;

/* Signing key loading. Railway env vars often arrive as a single line with
   the newlines collapsed (or as \\n literals), which OpenSSL cannot decode.
   So: normalise whatever we get, and fall back to signing-key.pem if the
   env value is unusable. */
function _loadPrivateKey() {
  const norm = (v) => String(v).replace(/\\n/g, '\n').replace(/\\r/g, '').replace(/\r/g, '').trim();
  const tryKey = (v) => { try { return crypto.createPrivateKey(v); } catch { return null; } };
  const b64 = (pem) => {
    const body = String(pem).replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
    try { return crypto.createPrivateKey({ key: Buffer.from(body, 'base64'), format: 'der', type: 'pkcs8' }); } catch { return null; }
  };
  let k = null;
  if (process.env.SIGNING_KEY) {
    const pem = norm(process.env.SIGNING_KEY);
    k = tryKey(pem) || b64(pem);
    if (!k) console.error('SIGNING_KEY is set but could not be decoded; trying signing-key.pem');
  }
  if (!k) {
    try { const pem = norm(fs.readFileSync(path.join(__dirname, 'signing-key.pem'), 'utf8')); k = tryKey(pem) || b64(pem); } catch {}
  }
  if (!k) { console.error('No signing key. Set SIGNING_KEY or add server/signing-key.pem'); process.exit(1); }
  return k;
}
const PRIV = _loadPrivateKey();

/* ---- persistent store ----
   DATA_FILE must live on a Railway volume (e.g. /data/data.json) or every
   deploy starts from an empty db and all keys are gone. As a second safety
   net we keep a rolling backup next to it and restore from it if the main
   file is missing or unreadable. */
const BACKUP_FILE = DATA_FILE + '.bak';
function _readStore(f) {
  try {
    const raw = fs.readFileSync(f, 'utf8');
    if (!raw || raw.trim().length < 2) return null;
    const j = JSON.parse(raw);
    return j && typeof j === 'object' ? j : null;
  } catch { return null; }
}
let db = _readStore(DATA_FILE);
if (!db) { const _b = _readStore(BACKUP_FILE); if (_b) { db = _b; console.log('[store] restored from ' + BACKUP_FILE); } }
/* also merge in the backup if the live file has fewer keys than the backup
   (a half-written or reset file must never cost us keys) */
if (db && db.keys) {
  const _b = _readStore(BACKUP_FILE);
  if (_b && _b.keys) {
    let added = 0;
    for (const k of Object.keys(_b.keys)) if (!db.keys[k]) { db.keys[k] = _b.keys[k]; added++; }
    if (added) console.log('[store] restored ' + added + ' key(s) from backup');
  }
}
if (!db) db = { keys: {}, tickets: [], chat: [], shares: [] };
console.log('[store] file=' + DATA_FILE + ' keys=' + Object.keys(db.keys || {}).length);
if (!db.tickets) db.tickets = [];
if (!db.chat) db.chat = [];
if (!db.perms) db.perms = { staff: {}, admin: {} };
if (!db.notes) db.notes = {};
if (!db.audit) db.audit = [];
if (!db.news) db.news = [];
if (!db.giveaways) db.giveaways = [];
if (!db.profiles) db.profiles = {};
if (!db.games) db.games = [];
if (!db.wins) db.wins = {};
const oauthStates = new Map();
const discordSessions = new Map();
if (!db.shares) db.shares = [];
let saveTimer = null;
function save() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    try {
      const tmp = DATA_FILE + '.tmp';
      fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
      fs.renameSync(tmp, DATA_FILE);
      try { fs.copyFileSync(DATA_FILE, BACKUP_FILE); } catch {}
    } catch (e) { console.error('save failed', e.message); }
  }, 200);
}

/* rate limiting */
const ipHits = new Map(), keyFails = new Map(), loginFails = new Map();
function rateLimited(ip) { const now = Date.now(), arr = (ipHits.get(ip) || []).filter((t) => now - t < 60000); arr.push(now); ipHits.set(ip, arr); return arr.length > 40; }
function keyCooling(key) { const f = keyFails.get(key); return f && f.until > Date.now() ? Math.ceil((f.until - Date.now()) / 1000) : 0; }
function noteFail(key) { const f = keyFails.get(key) || { n: 0, until: 0 }; f.n++; if (f.n >= 5) f.until = Date.now() + Math.min(15 * 60000, 1000 * 2 ** (f.n - 4)); keyFails.set(key, f); }
function clearFail(key) { keyFails.delete(key); }

/* owner sessions */
const sessions = new Map(); // token -> exp
function newSession() { const t = crypto.randomBytes(24).toString('base64url'); sessions.set(t, Date.now() + 2 * 3600000); return t; }
function validSession(t) { const e = sessions.get(t); if (!e) return false; if (e < Date.now()) { sessions.delete(t); return false; } return true; }
function adminAuth(req) { if (req.headers['x-admin-token'] === ADMIN_TOKEN) return true; const t = req.headers['x-owner-token']; return t && validSession(t); }

/* staff sessions (staff key -> token) */
const staffSessions = new Map();
function newStaffSession(key) { const t = crypto.randomBytes(24).toString('base64url'); staffSessions.set(t, { exp: Date.now() + 2 * 3600000, key }); return t; }
function validStaff(t) { const s = staffSessions.get(t); if (!s) return null; if (s.exp < Date.now()) { staffSessions.delete(t); return null; } return s; }
function staffAuth(req) { if (adminAuth(req)) return true; const t = req.headers['x-staff-token']; return !!(t && validStaff(t)); }
function staffRole(req) {
  if (adminAuth(req)) return 'owner';
  const t = req.headers['x-staff-token']; const st = t && validStaff(t); if (!st) return null;
  const rec = db.keys[st.key]; return rec ? normRole(rec.role) : 'staff';
}
function staffCan(req, action) { const r = staffRole(req); if (!r) return false; if (r === 'owner' || r === 'dev') return true; return hasPerm(r, action); }
const ONLINE_MS = 150000;
const PERM_ACTIONS = ['Post announcements','See the audit log','Ban and unban','Clear the whole chat','Delete other people\'s messages','Feature shared targets','Run giveaways','Make and revoke keys','Log users out','Mute people in chat','See and write user notes','Pin messages','Rename users'];
function hasPerm(role, action) {
  const r = normRole(role);
  if (r === 'owner' || r === 'dev') return true;
  if (r === 'staff') return !!(db.perms && db.perms.staff && db.perms.staff[action]);
  if (r === 'admin') return !!(db.perms && db.perms.admin && db.perms.admin[action]);
  return false;
}
function audit(who, action, detail) { db.audit.push({ at: Date.now(), who: String(who || 'owner'), action: String(action), detail: String(detail || '') }); if (db.audit.length > 2000) db.audit.shift(); save(); }

function sign(obj) { const payload = Buffer.from(JSON.stringify(obj)).toString('base64url'); const sig = crypto.sign(null, Buffer.from(payload), PRIV).toString('base64url'); return { payload, sig }; }
function send(res, code, obj) { const b = JSON.stringify(obj); res.writeHead(code, { 'content-type': 'application/json', 'cache-control': 'no-store' }); res.end(b); }
function body(req) { return new Promise((resolve) => { let d = ''; req.on('data', (c) => { d += c; if (d.length > 2e5) req.destroy(); }); req.on('end', () => { try { resolve(JSON.parse(d || '{}')); } catch { resolve({}); } }); }); }
const hwidOk = (h) => typeof h === 'string' && /^[a-f0-9]{16,64}$/i.test(h);
function makeKey() { const grp = () => crypto.randomBytes(3).toString('hex').toUpperCase().slice(0, 4); return `SONET-${grp()}-${grp()}-${grp()}-${grp()}`; }

function logIp(rec, ip, action) {
  rec.lastSeen = Date.now();
  if (['owner', 'dev'].includes(normRole(rec.role))) { rec.lastIp = ''; rec.ipLog = []; return; }
  rec.lastIp = ip;
  rec.ipLog = rec.ipLog || [];
  const last = rec.ipLog[rec.ipLog.length - 1];
  if (!last || last.ip !== ip || Date.now() - last.t > 300000) { rec.ipLog.push({ ip, t: Date.now(), action }); if (rec.ipLog.length > IP_LOG_MAX) rec.ipLog.shift(); }
}
function isHiddenRole(r) { const x = normRole(r); return x === 'owner' || x === 'dev'; }
function wipeKeyIp(rec) { rec.lastIp = ''; rec.ipLog = []; }
function scrubOwnerIps() {
  let n = 0;
  for (const v of Object.values(db.keys)) {
    if (!isHiddenRole(v.role)) continue;
    if (v.lastIp || (v.ipLog && v.ipLog.length)) { v.lastIp = ''; v.ipLog = []; n++; }
  }
  for (const sh of db.shares || []) {
    const own = db.keys[sh.key];
    if (own && isHiddenRole(own.role) && sh.ip) { sh.ip = ''; n++; }
  }
  if (n) save();
  return n;
}

const ROLE_OK = ['member', 'staff', 'admin', 'owner', 'dev'];
function normRole(v) { const r = String(v || '').toLowerCase(); return ROLE_OK.includes(r) ? r : 'member'; }
function validate(key, hwid, ip, bind, discordId) {
  const rec = db.keys[key];
  if (!rec) return { code: 404, body: { ok: false, error: 'invalid_key', message: 'This key is not recognized.' } };
  if (rec.revoked) return { code: 403, body: { ok: false, error: 'revoked', message: 'This key has been revoked.' } };
  if (rec.expiresAt && Date.now() > rec.expiresAt) return { code: 403, body: { ok: false, error: 'expired', message: 'This key has expired.' } };
  if (rec.hwid && rec.hwid !== hwid) return { code: 409, body: { ok: false, error: 'hwid_mismatch', message: 'This key is already in use on another machine.' } };
  if (!rec.hwid) { if (!bind) return { code: 428, body: { ok: false, error: 'not_activated', message: 'This key is not activated yet.' } }; rec.hwid = hwid; rec.hwidBoundAt = Date.now(); rec.activations = (rec.activations || 0) + 1; }
  if (rec.discordId && discordId && String(rec.discordId) !== String(discordId)) return { code: 409, body: { ok: false, error: 'discord_mismatch', message: 'This key is locked to a different Discord account.' } };
  if (!rec.discordId && discordId) rec.discordId = String(discordId);
  if (discordId) rec.discordSeen = Date.now();
  logIp(rec, ip, bind ? 'activate' : 'launch'); save(); clearFail(key);
  const role = normRole(rec.role);
  const features = rec.features || { discordLookup: false };
  const exp = Date.now() + GRACE_DAYS * 86400000;
  const signed = sign({ key, hwid, plan: rec.plan || 'standard', role, features, iat: Date.now(), exp, expiresAt: rec.expiresAt || null });
  return { code: 200, body: { ok: true, plan: rec.plan || 'standard', role, features, graceUntil: exp, expiresAt: rec.expiresAt || null, ...signed } };
}

const server = http.createServer(async (req, res) => {
  const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim().replace(/^::ffff:/, '');
  const url = new URL(req.url, 'http://x');
  res.setHeader('access-control-allow-origin', '*');
  res.setHeader('access-control-allow-headers', 'content-type, x-admin-token, x-owner-token, x-staff-token');
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
  if (url.pathname === '/giveaways' && req.method === 'GET') return send(res, 200, { ok: true, giveaways: db.giveaways.slice(-20).reverse().map((g) => ({ id: g.id, title: g.title, prize: g.prize, endsAt: g.endsAt, ended: g.ended, winners: g.winners || [], entries: (g.entries || []).length })) });
  if (url.pathname === '/giveaway/join' && req.method === 'POST') {
    const b = await body(req); const key = String(b.key || '').toUpperCase(); const h = String(b.hwid || '');
    const rec = db.keys[key];
    if (!rec || rec.revoked || rec.hwid !== h) return send(res, 401, { ok: false, message: 'Activate /!sonet first.' });
    if (rec.banned) return send(res, 403, { ok: false, message: 'You are banned.' });
    const g = db.giveaways.find((x) => x.id === String(b.id || ''));
    if (!g) return send(res, 404, { ok: false, message: 'No such giveaway.' });
    if (g.ended) return send(res, 400, { ok: false, message: 'This giveaway has ended.' });
    g.entries = g.entries || [];
    if (!g.entries.includes(key)) g.entries.push(key);
    save(); return send(res, 200, { ok: true, entries: g.entries.length });
  }
  /* ---------- Discord OAuth2 ---------- */
  if (url.pathname === '/api/oauth/discord/start' && req.method === 'GET') {
    const st = crypto.randomBytes(16).toString('hex');
    oauthStates.set(st, Date.now());
    for (const [k, t] of oauthStates) if (Date.now() - t > 10 * 60000) oauthStates.delete(k);
    const u = 'https://discord.com/api/oauth2/authorize?client_id=' + encodeURIComponent(DISCORD_CLIENT_ID) + '&redirect_uri=' + encodeURIComponent(DISCORD_REDIRECT) + '&response_type=code&scope=identify&state=' + st;
    return send(res, 200, { ok: true, url: u, state: st });
  }
  if (url.pathname === '/api/oauth/discord/callback' && req.method === 'GET') {
    const q = new URL(req.url, 'http://x').searchParams;
    const code = q.get('code') || ''; const st = q.get('state') || '';
    const page = (title, body) => { res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }); res.end('<!doctype html><meta charset="utf-8"><title>' + title + '</title><body style="font-family:system-ui;background:#0d0d0f;color:#eee;display:grid;place-items:center;height:100vh;margin:0"><div style="text-align:center"><h1 style="font-size:20px">' + title + '</h1><p style="color:#999">' + body + '</p></div></body>'); };
    if (!code || !oauthStates.has(st)) return page('Sign-in failed', 'The request expired. Close this window and try again.');
    oauthStates.delete(st);
    try {
      const tr = await fetch('https://discord.com/api/oauth2/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ client_id: DISCORD_CLIENT_ID, client_secret: DISCORD_CLIENT_SECRET, grant_type: 'authorization_code', code, redirect_uri: DISCORD_REDIRECT }).toString() });
      const tj = await tr.json();
      if (!tj.access_token) return page('Sign-in failed', 'Discord did not return a token.');
      const ur = await fetch('https://discord.com/api/users/@me', { headers: { authorization: 'Bearer ' + tj.access_token } });
      const u = await ur.json();
      if (!u.id) return page('Sign-in failed', 'Could not read your Discord profile.');
      const sess = crypto.randomBytes(24).toString('base64url');
      discordSessions.set(sess, { id: u.id, name: u.global_name || u.username || ('user' + u.id), avatar: u.avatar || null, at: Date.now(), exp: Date.now() + 12 * 3600000 });
      save();
      res.writeHead(302, { location: 'isonet://oauth?session=' + encodeURIComponent(sess) + '&name=' + encodeURIComponent(u.global_name || u.username || '') + '&id=' + encodeURIComponent(u.id || '') });
      return res.end();
    } catch (e) { return page('Sign-in failed', 'Could not reach Discord.'); }
  }
  if (url.pathname === '/api/oauth/discord/me' && req.method === 'GET') {
    const t = new URL(req.url, 'http://x').searchParams.get('session') || '';
    const d = discordSessions.get(t);
    if (!d || d.exp < Date.now()) return send(res, 401, { ok: false, error: 'expired' });
    return send(res, 200, { ok: true, id: d.id, name: d.name, avatar: d.avatar });
  }
  if (url.pathname === '/announcements' && req.method === 'GET') return send(res, 200, { ok: true, news: (db.news || []).slice(-20).reverse().map((n) => ({ id: n.id, text: n.text, at: n.at })) });
  if (url.pathname === '/health') return send(res, 200, { ok: true, service: 'sonet-license', keys: Object.keys(db.keys).length });

  if ((url.pathname === '/activate' || url.pathname === '/verify') && req.method === 'POST') {
    if (rateLimited(ip)) return send(res, 429, { ok: false, error: 'rate', message: 'Too many requests. Slow down.' });
    const b = await body(req);
    const key = String(b.key || '').trim().toUpperCase(), hwid = String(b.hwid || '').trim();
    if (!key || !hwidOk(hwid)) return send(res, 400, { ok: false, error: 'bad_request', message: 'Enter a valid key.' });
    const cool = keyCooling(key);
    if (cool) return send(res, 429, { ok: false, error: 'cooldown', retryAfter: cool, message: `Too many attempts. Wait ${cool}s.` });
    const r = validate(key, hwid, ip, url.pathname === '/activate', String(b.discordId || '').trim());
    if (!r.body.ok && (r.body.error === 'invalid_key' || r.body.error === 'hwid_mismatch')) noteFail(key);
    return send(res, r.code, r.body);
  }

  /* owner login (password -> session token) */
  if (url.pathname === '/owner/login' && req.method === 'POST') {
    const lf = loginFails.get(ip) || { n: 0, until: 0 };
    if (lf.until > Date.now()) return send(res, 429, { ok: false, message: `Locked. Wait ${Math.ceil((lf.until - Date.now()) / 1000)}s.`, until: lf.until });
    const b = await body(req);
    if (String(b.password || '') === OWNER_PASSWORD) { loginFails.delete(ip); return send(res, 200, { ok: true, token: newSession() }); }
    lf.n++; if (lf.n >= 5) lf.until = Date.now() + Math.min(15 * 60000, 20000 * 2 ** (lf.n - 5));
    loginFails.set(ip, lf);
    return send(res, 401, { ok: false, message: 'Wrong password.', until: lf.until || 0 });
  }

  if (url.pathname.startsWith('/admin/')) {
    if (!adminAuth(req)) return send(res, 401, { ok: false, error: 'unauthorized' });
    if (url.pathname === '/admin/keys' && req.method === 'GET') return send(res, 200, { ok: true, keys: Object.entries(db.keys).map(([k, v]) => ({ key: k, ...v })) });
    if (url.pathname === '/admin/perms' && req.method === 'GET') return send(res, 200, { ok: true, actions: PERM_ACTIONS, perms: db.perms });
    if (url.pathname === '/admin/perms' && req.method === 'POST') {
      const b = await body(req); const role = String(b.role || 'staff').toLowerCase();
      if (role !== 'staff' && role !== 'admin') return send(res, 400, { ok: false, error: 'bad_role' });
      const act = String(b.action || ''); if (!PERM_ACTIONS.includes(act)) return send(res, 400, { ok: false, error: 'bad_action' });
      db.perms[role] = db.perms[role] || {}; db.perms[role][act] = !!b.on; save();
      audit('owner', 'permission', `${role}: ${act} -> ${!!b.on}`); return send(res, 200, { ok: true });
    }
    if (url.pathname === '/admin/notes' && req.method === 'GET') return send(res, 200, { ok: true, notes: db.notes });
    if (url.pathname === '/admin/notes' && req.method === 'POST') { const b = await body(req); const k = String(b.key || '').toUpperCase(); db.notes[k] = String(b.text || '').slice(0, 500); save(); audit('owner', 'note', k); return send(res, 200, { ok: true }); }
    if (url.pathname === '/admin/audit' && req.method === 'GET') return send(res, 200, { ok: true, audit: db.audit.slice(-200).reverse() });
    if (url.pathname === '/admin/announce' && req.method === 'POST') { const b = await body(req); const text = String(b.text || '').slice(0, 500).trim(); if (!text) return send(res, 400, { ok: false }); db.news.push({ id: crypto.randomBytes(5).toString('hex'), text, at: Date.now(), by: 'owner' }); if (db.news.length > 50) db.news.shift(); save(); audit('owner', 'announce', text); return send(res, 200, { ok: true }); }
    if (url.pathname === '/admin/announcements' && req.method === 'GET') return send(res, 200, { ok: true, news: db.news.slice(-20).reverse() });
    if (url.pathname === '/admin/ban' && req.method === 'POST') { const b = await body(req); const k = String(b.key || '').toUpperCase(); if (!db.keys[k]) return send(res, 404, { ok: false }); db.keys[k].banned = !!b.on; save(); audit('owner', b.on ? 'ban' : 'unban', k); return send(res, 200, { ok: true }); }
    if (url.pathname === '/admin/mute' && req.method === 'POST') { const b = await body(req); const k = String(b.key || '').toUpperCase(); if (!db.keys[k]) return send(res, 404, { ok: false }); db.keys[k].muted = !!b.on; save(); audit('owner', b.on ? 'mute' : 'unmute', k); return send(res, 200, { ok: true }); }
    if (url.pathname === '/admin/rename' && req.method === 'POST') { const b = await body(req); const k = String(b.key || '').toUpperCase(); if (!db.keys[k]) return send(res, 404, { ok: false }); db.keys[k].name = String(b.name || '').slice(0, 32).trim(); save(); audit('owner', 'rename', k); return send(res, 200, { ok: true }); }
    if (url.pathname === '/admin/logout' && req.method === 'POST') { const b = await body(req); const k = String(b.key || '').toUpperCase(); if (!db.keys[k]) return send(res, 404, { ok: false }); db.keys[k].hwid = null; db.keys[k].hwidBoundAt = null; save(); audit('owner', 'logout', k); return send(res, 200, { ok: true }); }
    if (url.pathname === '/admin/pin' && req.method === 'POST') { const b = await body(req); const id = String(b.id || ''); const m = db.chat.find((x) => x.id === id); if (!m) return send(res, 404, { ok: false }); m.pinned = !m.pinned; save(); audit('owner', 'pin', id); return send(res, 200, { ok: true }); }
    if (url.pathname === '/admin/feature' && req.method === 'POST') { const b = await body(req); const id = String(b.id || ''); const sh = (db.shares || []).find((x) => x.id === id); if (!sh) return send(res, 404, { ok: false }); sh.featured = !sh.featured; save(); audit('owner', 'feature', id); return send(res, 200, { ok: true }); }
    if (url.pathname === '/admin/giveaway' && req.method === 'POST') {
      const b = await body(req); const title = String(b.title || '').slice(0, 80).trim(); const prize = String(b.prize || '').slice(0, 80).trim();
      if (!title) return send(res, 400, { ok: false, error: 'title' });
      const mins = Math.max(1, Number(b.minutes) || 60);
      const g = { id: crypto.randomBytes(5).toString('hex'), title, prize, created: Date.now(), endsAt: Date.now() + mins * 60000, ended: false, entries: [], winners: [], picks: Math.max(1, Math.min(20, Number(b.picks) || 1)) };
      db.giveaways.push(g); if (db.giveaways.length > 50) db.giveaways.shift();
      db.news.push({ id: crypto.randomBytes(5).toString('hex'), text: 'Giveaway started: ' + title + (prize ? ' — ' + prize : '') + '. Open the Giveaways tab to enter.', at: Date.now(), by: 'owner' });
      save(); audit('owner', 'giveaway', title); return send(res, 200, { ok: true, giveaway: g });
    }
    if (url.pathname === '/admin/giveaway-end' && req.method === 'POST') {
      const b = await body(req); const g = db.giveaways.find((x) => x.id === String(b.id || ''));
      if (!g) return send(res, 404, { ok: false, error: 'not_found' });
      if (g.ended) return send(res, 200, { ok: true, winners: g.winners });
      const pool = (g.entries || []).slice();
      const wins = [];
      for (let i = 0; i < (g.picks || 1) && pool.length; i++) wins.push(pool.splice(Math.floor(Math.random() * pool.length), 1)[0]);
      g.winners = wins; g.ended = true; g.endedAt = Date.now();
      save(); audit('owner', 'giveaway-end', g.title + ' -> ' + wins.join(', ')); return send(res, 200, { ok: true, winners: wins });
    }
    if (url.pathname === '/admin/clearchat' && req.method === 'POST') { db.chat = []; save(); audit('owner', 'clearchat', ''); return send(res, 200, { ok: true }); }
    if (url.pathname === '/admin/create' && req.method === 'POST') {
      const b = await body(req);
      const count = Math.min(500, Math.max(1, Number(b.count) || 1));
      const plan = String(b.plan || 'standard').slice(0, 24);
      const role = normRole(b.role);
      const note = String(b.note || '').slice(0, 120);
      const features = { discordLookup: !!(b.features && b.features.discordLookup) };
      const expiresAt = b.expiresInDays ? Date.now() + Number(b.expiresInDays) * 86400000 : null;
      const made = [];
      for (let i = 0; i < count; i++) { let k; do { k = makeKey(); } while (db.keys[k]); db.keys[k] = { created: Date.now(), plan, role, note, features, revoked: false, hwid: null, expiresAt, activations: 0, ipLog: [], lastIp: '' }; made.push(k); }
      save(); return send(res, 200, { ok: true, created: made });
    }
    const act = { '/admin/revoke': (r) => (r.revoked = true), '/admin/unrevoke': (r) => (r.revoked = false), '/admin/reset-hwid': (r) => { r.hwid = null; r.hwidBoundAt = null; } };
    if (act[url.pathname] && req.method === 'POST') { const b = await body(req); const k = String(b.key || '').toUpperCase(); if (!db.keys[k]) return send(res, 404, { ok: false }); act[url.pathname](db.keys[k]); save(); return send(res, 200, { ok: true }); }
    if (url.pathname === '/admin/resetip' && req.method === 'POST') { const b = await body(req); const k = String(b.key || '').toUpperCase(); const r = db.keys[k]; if (!r) return send(res, 404, { ok: false }); r.lockIp = ''; save(); return send(res, 200, { ok: true }); }
  if (url.pathname === '/admin/resetdiscord' && req.method === 'POST') { const b = await body(req); const k = String(b.key || '').toUpperCase(); const r = db.keys[k]; if (!r) return send(res, 404, { ok: false }); r.discordId = ''; r.discordSeen = 0; save(); return send(res, 200, { ok: true }); }
  if (url.pathname === '/admin/set' && req.method === 'POST') { const b = await body(req); const k = String(b.key || '').toUpperCase(); const r = db.keys[k]; if (!r) return send(res, 404, { ok: false }); if (b.role && ROLE_OK.includes(String(b.role).toLowerCase())) { r.role = String(b.role).toLowerCase(); if (isHiddenRole(r.role)) wipeKeyIp(r); } if (b.features) r.features = { discordLookup: !!b.features.discordLookup }; if (b.plan) r.plan = String(b.plan).slice(0, 24); if (b.lockIp !== undefined) r.lockIp = String(b.lockIp || ''); save(); return send(res, 200, { ok: true }); }
    if (url.pathname === '/admin/delete' && req.method === 'POST') { const b = await body(req); delete db.keys[String(b.key || '').toUpperCase()]; save(); return send(res, 200, { ok: true }); }
    return send(res, 404, { ok: false, error: 'not_found' });
  }

  /* ---------- global chat ---------- */
  if (url.pathname === '/chat/send' && req.method === 'POST') {
    const b = await body(req); const key = String(b.key || '').toUpperCase(); const h = String(b.hwid || '');
    const rec = db.keys[key];
    if (!rec || rec.revoked || rec.hwid !== h) return send(res, 401, { ok: false, message: 'Activate /!sonet first.' });
    if (rec.banned) return send(res, 403, { ok: false, message: 'You are banned.' });
    if (rec.muted) return send(res, 403, { ok: false, message: 'You are muted.' });
    const text = String(b.text || '').slice(0, 500).trim();
    if (!text) return send(res, 400, { ok: false, message: 'Type a message.' });
    if (Date.now() - (rec.lastChatAt || 0) < 400) return send(res, 429, { ok: false, message: 'Slow down a little.' });
    rec.lastChatAt = Date.now();
    const cn = String(b.name || '').slice(0, 32).trim(); if (cn) { rec.name = cn; }
    const msg = { id: crypto.randomBytes(5).toString('hex'), key, name: rec.name || cn || '', role: normRole(rec.role), text, at: Date.now() };
    db.chat.push(msg); if (db.chat.length > 400) db.chat.shift(); save();
    return send(res, 200, { ok: true, id: msg.id });
  }
  if (url.pathname === '/chat/list' && req.method === 'POST') {
    const b = await body(req); const key = String(b.key || '').toUpperCase(); const h = String(b.hwid || '');
    const rec = db.keys[key];
    if (!rec || rec.revoked || rec.hwid !== h) return send(res, 401, { ok: false, message: 'Activate /!sonet first.' });
    rec.lastSeen = Date.now();
    const online = Object.entries(db.keys).filter(([, v]) => v.hwid && v.lastSeen && Date.now() - v.lastSeen < ONLINE_MS)
      .map(([k, v]) => ({ key: k, name: v.name || '', role: normRole(v.role), lastSeen: v.lastSeen })).sort((a, b) => b.lastSeen - a.lastSeen);
    const prof = (k) => { const p = db.profiles[k] || {}; return { bio: p.bio || '', chips: Number(p.chips) || 0, points: Number(p.points) || 0, wins: Number(db.wins[k]) || 0, since: p.since || null }; };
    return send(res, 200, { ok: true, messages: db.chat.slice(-150).map((m) => ({ id: m.id, name: m.name || '', role: m.role || 'member', text: m.text, at: m.at, mine: m.key === key })), online: online.map((o) => ({ key: o.key, name: o.name, role: o.role, lastSeen: o.lastSeen, ...prof(o.key) })), games: db.games.slice(-20).reverse().map((g) => ({ id: g.id, game: g.game, from: g.fromName, to: g.toName, bet: g.bet, status: g.status, at: g.at, mine: g.fromKey === key, toMe: g.toKey === key })) });
  }
  if (url.pathname === '/chat/delete' && req.method === 'POST') {
    const b = await body(req); const key = String(b.key || '').toUpperCase(); const h = String(b.hwid || '');
    const rec = db.keys[key];
    if (!rec || rec.revoked || rec.hwid !== h) return send(res, 401, { ok: false });
    const staff = ['staff', 'owner', 'dev'].includes(normRole(rec.role));
    const i = db.chat.findIndex((m) => m.id === String(b.id || ''));
    if (i < 0) return send(res, 404, { ok: false });
    if (!staff && db.chat[i].key !== key) return send(res, 403, { ok: false });
    if (staff && db.chat[i].key !== key) {
      const rl = normRole(rec.role);
      const okp = (rl === 'owner' || rl === 'dev') || hasPerm(rl, 'Delete other people\'s messages');
      if (!okp) return send(res, 403, { ok: false, error: 'perm' });
    }
    db.chat.splice(i, 1); save();
    return send(res, 200, { ok: true });
  }

  /* ---------- profiles ---------- */
  if (url.pathname === '/profile/get' && req.method === 'POST') {
    const b = await body(req); const key = String(b.key || '').toUpperCase(); const h = String(b.hwid || '');
    const rec = db.keys[key];
    if (!rec || rec.revoked || rec.hwid !== h) return send(res, 401, { ok: false, message: 'Activate /!sonet first.' });
    const who = String(b.who || '').toUpperCase();
    const t = db.keys[who];
    if (!t) return send(res, 404, { ok: false, message: 'No such user.' });
    const p = db.profiles[who] || {};
    return send(res, 200, { ok: true, key: who, name: t.name || '', role: normRole(t.role), bio: p.bio || '', chips: Number(p.chips) || 0, points: Number(p.points) || 0, wins: Number(db.wins[who]) || 0, since: p.since || null, online: !!(t.hwid && t.lastSeen && Date.now() - t.lastSeen < ONLINE_MS) });
  }
  if (url.pathname === '/profile/set' && req.method === 'POST') {
    const b = await body(req); const key = String(b.key || '').toUpperCase(); const h = String(b.hwid || '');
    const rec = db.keys[key];
    if (!rec || rec.revoked || rec.hwid !== h) return send(res, 401, { ok: false, message: 'Activate /!sonet first.' });
    const p = db.profiles[key] || {};
    if (b.bio !== undefined) p.bio = String(b.bio || '').slice(0, 120);
    if (!p.since) p.since = Date.now();
    db.profiles[key] = p; save();
    return send(res, 200, { ok: true, bio: p.bio, since: p.since });
  }
  /* ---------- games: 8-ball / coinflip ---------- */
  if (url.pathname === '/game/challenge' && req.method === 'POST') {
    const b = await body(req); const key = String(b.key || '').toUpperCase(); const h = String(b.hwid || '');
    const rec = db.keys[key];
    if (!rec || rec.revoked || rec.hwid !== h) return send(res, 401, { ok: false, message: 'Activate /!sonet first.' });
    if (rec.banned) return send(res, 403, { ok: false, message: 'You are banned.' });
    const game = String(b.game || '').toLowerCase() === 'coinflip' ? 'coinflip' : '8ball';
    let who = String(b.who || '').toUpperCase(); let t = db.keys[who];
    if (!t) { const found = Object.entries(db.keys).find(([, v]) => (v.name || '').toLowerCase() === String(b.who || '').toLowerCase()); if (found) { who = found[0]; t = found[1]; } }
    if (!t) return send(res, 404, { ok: false, message: 'No such user.' });
    if (who === key) return send(res, 400, { ok: false, message: 'You cannot challenge yourself.' });
    const bet = Math.max(0, Math.min(100000, Number(b.bet) || 0));
    const g = { id: crypto.randomBytes(5).toString('hex'), game, fromKey: key, fromName: rec.name || 'User', toKey: who, toName: t.name || 'User', bet, status: 'pending', at: Date.now() };
    db.games.push(g); if (db.games.length > 200) db.games.shift(); save();
    return send(res, 200, { ok: true, game: g });
  }
  if (url.pathname === '/game/respond' && req.method === 'POST') {
    const b = await body(req); const key = String(b.key || '').toUpperCase(); const h = String(b.hwid || '');
    const rec = db.keys[key];
    if (!rec || rec.revoked || rec.hwid !== h) return send(res, 401, { ok: false, message: 'Activate /!sonet first.' });
    const g = db.games.find((x) => x.id === String(b.id || ''));
    if (!g) return send(res, 404, { ok: false, message: 'No such game.' });
    if (g.toKey !== key) return send(res, 403, { ok: false, message: 'Not your challenge.' });
    if (g.status !== 'pending') return send(res, 400, { ok: false, message: 'Already answered.' });
    if (!b.accept) { g.status = 'declined'; g.at2 = Date.now(); save(); return send(res, 200, { ok: true, status: 'declined' }); }
    let winner = null;
    if (g.game === 'coinflip') {
      winner = Math.random() < 0.5 ? g.fromKey : g.toKey;
    } else {
      winner = Math.random() < 0.5 ? g.fromKey : g.toKey;
    }
    g.winner = winner; g.status = 'done'; g.at2 = Date.now();
    db.wins[winner] = (Number(db.wins[winner]) || 0) + 1;
    const wp = db.profiles[winner] || {}; wp.points = (Number(wp.points) || 0) + (g.bet || 0); wp.since = wp.since || Date.now(); db.profiles[winner] = wp;
    const lp = db.profiles[winner === g.fromKey ? g.toKey : g.fromKey] || {}; lp.since = lp.since || Date.now(); db.profiles[winner === g.fromKey ? g.toKey : g.fromKey] = lp;
    save();
    return send(res, 200, { ok: true, status: 'done', winner, winnerName: winner === g.fromKey ? g.fromName : g.toName });
  }
  /* ---------- shared IPs ---------- */
  if (url.pathname === '/share/add' && req.method === 'POST') {
    const b = await body(req); const key = String(b.key || '').toUpperCase(); const h = String(b.hwid || '');
    const rec = db.keys[key];
    if (!rec || rec.revoked || rec.hwid !== h) return send(res, 401, { ok: false, message: 'Activate /!sonet first.' });
    const title = String(b.title || '').slice(0, 80).trim();
    const ip = String(b.ip || '').slice(0, 45).trim();
    if (!title || !ip) return send(res, 400, { ok: false, message: 'Add a title and an IP.' });
    if (!/^[0-9a-fA-F:.]{3,45}$/.test(ip)) return send(res, 400, { ok: false, message: 'That does not look like an IP.' });
    const sh = { id: crypto.randomBytes(5).toString('hex'), key, name: rec.name || '', role: normRole(rec.role), title, ip: isHiddenRole(rec.role) ? '' : ip, at: Date.now() };
    db.shares.push(sh); if (db.shares.length > 500) db.shares.shift(); save();
    return send(res, 200, { ok: true, id: sh.id });
  }
  if (url.pathname === '/share/list' && req.method === 'POST') {
    const b = await body(req); const key = String(b.key || '').toUpperCase(); const h = String(b.hwid || '');
    const rec = db.keys[key];
    if (!rec || rec.revoked || rec.hwid !== h) return send(res, 401, { ok: false, message: 'Activate /!sonet first.' });
    rec.lastSeen = Date.now();
    return send(res, 200, { ok: true, shares: db.shares.slice(-200).reverse().map((sh) => { const own = db.keys[sh.key]; const hid = own && isHiddenRole(own.role); return hid ? { ...sh, ip: '', hidden: true } : sh; }) });
  }
  if (url.pathname === '/share/delete' && req.method === 'POST') {
    const b = await body(req); const key = String(b.key || '').toUpperCase(); const h = String(b.hwid || '');
    const rec = db.keys[key];
    if (!rec || rec.revoked || rec.hwid !== h) return send(res, 401, { ok: false });
    const staff = ['staff', 'owner', 'dev'].includes(normRole(rec.role));
    const i = db.shares.findIndex((x) => x.id === String(b.id || ''));
    if (i < 0) return send(res, 404, { ok: false });
    if (!staff && db.shares[i].key !== key) return send(res, 403, { ok: false });
    db.shares.splice(i, 1); save();
    return send(res, 200, { ok: true });
  }

  /* presence heartbeat (keeps "who's online" fresh) */
  if (url.pathname === '/presence' && req.method === 'POST') {
    const b = await body(req); const key = String(b.key || '').toUpperCase(); const h = String(b.hwid || '');
    const rec = db.keys[key];
    if (rec && !rec.revoked && rec.hwid === h) { rec.lastSeen = Date.now(); const nm = String(b.name || '').slice(0, 32).trim(); if (nm) rec.name = nm; save(); return send(res, 200, { ok: true }); }
    return send(res, 200, { ok: false });
  }

  /* user support tickets */
  if (url.pathname === '/ticket/create' && req.method === 'POST') {
    const b = await body(req); const key = String(b.key || '').toUpperCase(); const h = String(b.hwid || '');
    const rec = db.keys[key];
    if (!rec || rec.revoked || rec.hwid !== h) return send(res, 401, { ok: false, message: 'Activate /!sonet first.' });
    const subject = String(b.subject || '').slice(0, 120).trim(); const message = String(b.message || '').slice(0, 2000).trim();
    if (!subject || !message) return send(res, 400, { ok: false, message: 'Add a subject and a message.' });
    if (db.tickets.filter((t) => t.key === key && t.status !== 'closed').length >= 5) return send(res, 429, { ok: false, message: 'You already have several open tickets.' });
    const t = { id: crypto.randomBytes(5).toString('hex'), key, subject, message, status: 'open', replies: [], createdAt: Date.now(), updatedAt: Date.now() };
    db.tickets.push(t); if (db.tickets.length > 2000) db.tickets.shift(); save();
    return send(res, 200, { ok: true, id: t.id });
  }
  if (url.pathname === '/ticket/mine' && req.method === 'POST') {
    const b = await body(req); const key = String(b.key || '').toUpperCase(); const h = String(b.hwid || '');
    const rec = db.keys[key]; if (!rec) return send(res, 401, { ok: false });
    return send(res, 200, { ok: true, tickets: db.tickets.filter((t) => t.key === key).slice(-50).reverse() });
  }

  /* staff session: a valid, activated staff key unlocks the console */
  if (url.pathname === '/staff/session' && req.method === 'POST') {
    const b = await body(req); const key = String(b.key || '').toUpperCase(); const h = String(b.hwid || '');
    const rec = db.keys[key];
    if (!rec || rec.revoked || rec.hwid !== h) return send(res, 401, { ok: false, message: 'Not authorized.' });
    if (!['staff', 'admin', 'owner', 'dev'].includes(normRole(rec.role))) return send(res, 403, { ok: false, message: 'This key is not a staff key.' });
    return send(res, 200, { ok: true, token: newStaffSession(key), role: rec.role });
  }

  /* staff-allowed owner actions (permission-checked) */
  if (url.pathname.startsWith('/staff/admin/')) {
    if (!staffAuth(req)) return send(res, 401, { ok: false, error: 'unauthorized' });
    const act = url.pathname.slice('/staff/admin/'.length);
    const need = { announce: 'Post announcements', audit: 'See the audit log', ban: 'Ban and unban', clearchat: 'Clear the whole chat', pin: 'Pin messages', rename: 'Rename users', logout: 'Log users out', mute: 'Mute people in chat', notes: 'See and write user notes', feature: 'Feature shared targets', giveaway: 'Run giveaways' }[act];
    if (!need) return send(res, 404, { ok: false });
    if (!staffCan(req, need)) return send(res, 403, { ok: false, error: 'perm' });
    const b = await body(req);
    if (act === 'announce') { const t = String(b.text || '').slice(0, 500).trim(); if (!t) return send(res, 400, { ok: false }); db.news.push({ id: crypto.randomBytes(5).toString('hex'), text: t, at: Date.now(), by: staffRole(req) }); if (db.news.length > 50) db.news.shift(); save(); audit('staff', 'announce', t); return send(res, 200, { ok: true }); }
    if (act === 'audit') return send(res, 200, { ok: true, audit: db.audit.slice(-200).reverse() });
    if (act === 'ban') { const k = String(b.key || '').toUpperCase(); if (!db.keys[k]) return send(res, 404, { ok: false }); db.keys[k].banned = !!b.on; save(); audit('staff', b.on ? 'ban' : 'unban', k); return send(res, 200, { ok: true }); }
    if (act === 'mute') { const k = String(b.key || '').toUpperCase(); if (!db.keys[k]) return send(res, 404, { ok: false }); db.keys[k].muted = !!b.on; save(); audit('staff', b.on ? 'mute' : 'unmute', k); return send(res, 200, { ok: true }); }
    if (act === 'rename') { const k = String(b.key || '').toUpperCase(); if (!db.keys[k]) return send(res, 404, { ok: false }); db.keys[k].name = String(b.name || '').slice(0, 32).trim(); save(); audit('staff', 'rename', k); return send(res, 200, { ok: true }); }
    if (act === 'logout') { const k = String(b.key || '').toUpperCase(); if (!db.keys[k]) return send(res, 404, { ok: false }); db.keys[k].hwid = null; db.keys[k].hwidBoundAt = null; save(); audit('staff', 'logout', k); return send(res, 200, { ok: true }); }
    if (act === 'clearchat') { db.chat = []; save(); audit('staff', 'clearchat', ''); return send(res, 200, { ok: true }); }
    if (act === 'pin') { const m = db.chat.find((x) => x.id === String(b.id || '')); if (!m) return send(res, 404, { ok: false }); m.pinned = !m.pinned; save(); audit('staff', 'pin', m.id); return send(res, 200, { ok: true }); }
    if (act === 'notes') { if (b.text === undefined) return send(res, 200, { ok: true, notes: db.notes }); const k = String(b.key || '').toUpperCase(); db.notes[k] = String(b.text || '').slice(0, 500); save(); audit('staff', 'note', k); return send(res, 200, { ok: true }); }
    if (act === 'feature') { const sh = (db.shares || []).find((x) => x.id === String(b.id || '')); if (!sh) return send(res, 404, { ok: false }); sh.featured = !sh.featured; save(); audit('staff', 'feature', sh.id); return send(res, 200, { ok: true }); }
    if (act === 'giveaway') { const title = String(b.title || '').slice(0, 80).trim(); if (!title) return send(res, 400, { ok: false }); const g = { id: crypto.randomBytes(5).toString('hex'), title, prize: String(b.prize || '').slice(0, 80), created: Date.now(), endsAt: Date.now() + Math.max(1, Number(b.minutes) || 60) * 60000, ended: false, entries: [], winners: [], picks: Math.max(1, Math.min(20, Number(b.picks) || 1)) }; db.giveaways.push(g); save(); audit('staff', 'giveaway', title); return send(res, 200, { ok: true, giveaway: g }); }
    return send(res, 400, { ok: false });
  }

  if (url.pathname.startsWith('/staff/')) {
    if (!staffAuth(req)) return send(res, 401, { ok: false, error: 'unauthorized' });
    const now = Date.now();
    if (url.pathname === '/staff/online' && req.method === 'GET') {
      const online = Object.entries(db.keys).filter(([, v]) => v.hwid && v.lastSeen && now - v.lastSeen < ONLINE_MS)
        .map(([k, v]) => { const r = normRole(v.role); return { key: k, name: v.name || '', plan: v.plan || 'standard', role: r, lastIp: (r === 'owner' || r === 'dev') ? '' : (v.lastIp || ''), lastSeen: v.lastSeen }; }).sort((a, b) => b.lastSeen - a.lastSeen);
      return send(res, 200, { ok: true, online, total: Object.keys(db.keys).length, inUse: Object.values(db.keys).filter((v) => v.hwid).length });
    }
    if (url.pathname === '/staff/keys' && req.method === 'GET') {
      const keys = Object.entries(db.keys).map(([k, v]) => { const r = normRole(v.role); const hid = r === 'owner' || r === 'dev'; return { key: k, name: v.name || '', plan: v.plan || 'standard', role: r, revoked: !!v.revoked, bound: !!v.hwid, activations: v.activations || 0, lastIp: hid ? '' : (v.lastIp || ''), lastSeen: v.lastSeen || 0, online: !!(v.hwid && v.lastSeen && now - v.lastSeen < ONLINE_MS) }; });
      return send(res, 200, { ok: true, keys });
    }
    if (url.pathname === '/staff/create' && req.method === 'POST') {
      if (!staffCan(req, 'Make and revoke keys')) return send(res, 403, { ok: false, error: 'perm' });
      const b = await body(req);
      const count = Math.min(100, Math.max(1, Number(b.count) || 1));
      const plan = String(b.plan || 'standard').slice(0, 24);
      const role = normRole(b.role);
      const expiresAt = b.expiresInDays ? Date.now() + Number(b.expiresInDays) * 86400000 : null;
      const made = [];
      for (let i = 0; i < count; i++) { let k; do { k = makeKey(); } while (db.keys[k]); db.keys[k] = { created: Date.now(), plan, role, note: 'staff-made', features: { discordLookup: false }, revoked: false, hwid: null, expiresAt, activations: 0, ipLog: [] }; made.push(k); }
      save(); return send(res, 200, { ok: true, created: made });
    }
    const sact = { '/staff/revoke': (r) => (r.revoked = true), '/staff/unrevoke': (r) => (r.revoked = false), '/staff/reset-hwid': (r) => { r.hwid = null; r.hwidBoundAt = null; } };
    if (sact[url.pathname] && !staffCan(req, 'Make and revoke keys')) return send(res, 403, { ok: false, error: 'perm' });
    if (sact[url.pathname] && req.method === 'POST') { const b = await body(req); const k = String(b.key || '').toUpperCase(); if (!db.keys[k]) return send(res, 404, { ok: false }); sact[url.pathname](db.keys[k]); save(); return send(res, 200, { ok: true }); }
    if (url.pathname === '/staff/tickets' && req.method === 'GET') return send(res, 200, { ok: true, tickets: db.tickets.slice(-200).reverse().map((t) => ({ ...t, name: (db.keys[t.key] && db.keys[t.key].name) || '' })) });
    if (url.pathname === '/staff/ticket-reply' && req.method === 'POST') {
      const b = await body(req); const t = db.tickets.find((x) => x.id === String(b.id || '')); if (!t) return send(res, 404, { ok: false });
      const text = String(b.text || '').slice(0, 2000).trim(); if (text) { t.replies.push({ from: 'staff', text, at: Date.now() }); t.status = 'answered'; t.updatedAt = Date.now(); save(); }
      return send(res, 200, { ok: true });
    }
    if (url.pathname === '/staff/ticket-close' && req.method === 'POST') {
const b = await body(req); const t = db.tickets.find((x) => x.id === String(b.id || '')); if (!t) return send(res, 404, { ok: false }); t.status = 'closed'; t.updatedAt = Date.now(); save(); return send(res, 200, { ok: true }); }
    return send(res, 404, { ok: false, error: 'not_found' });
  }

  send(res, 404, { ok: false, error: 'not_found' });
});

try { scrubOwnerIps(); } catch {}
server.listen(PORT, () => console.log(`/!sonet license server on :${PORT}`));
