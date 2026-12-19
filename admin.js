'use strict';
/* /!sonet admin — generate, list, revoke keys.
   Usage:
     node admin.js create 10            generate 10 keys
     node admin.js create 5 vip "paid"  5 keys, plan "vip", note "paid"
     node admin.js list                 list all keys
     node admin.js revoke SONET-....     revoke a key
     node admin.js unrevoke SONET-....   un-revoke
     node admin.js resethwid SONET-....  unbind machine (buyer changed PC)
     node admin.js delete SONET-....     delete a key
   Reads SERVER and ADMIN_TOKEN from env or ./admin.config.json */
const fs = require('fs');
const path = require('path');
let cfg = {};
try { cfg = JSON.parse(fs.readFileSync(path.join(__dirname, 'admin.config.json'), 'utf8')); } catch {}
const SERVER = process.env.SERVER || cfg.server || 'http://127.0.0.1:8787';
const TOKEN = process.env.ADMIN_TOKEN || cfg.adminToken || 'change-me-admin-token';

async function call(method, route, bodyObj) {
  const r = await fetch(SERVER + route, { method, headers: { 'content-type': 'application/json', 'x-admin-token': TOKEN }, body: bodyObj ? JSON.stringify(bodyObj) : undefined });
  const t = await r.text(); let j; try { j = JSON.parse(t); } catch { j = { raw: t }; }
  if (!r.ok) { console.error(`Error ${r.status}:`, j); process.exit(1); }
  return j;
}

(async () => {
  const [cmd, a, b, c] = process.argv.slice(2);
  if (cmd === 'create') {
    const r = await call('POST', '/admin/create', { count: Number(a) || 1, plan: b, note: c });
    console.log(`\nCreated ${r.created.length} key(s):\n`);
    r.created.forEach((k) => console.log('  ' + k));
    console.log('\nHand these to buyers. Each locks to the first PC it is activated on.\n');
  } else if (cmd === 'list') {
    const r = await call('GET', '/admin/keys');
    if (!r.keys.length) return console.log('No keys yet. Run: node admin.js create 5');
    console.log(`\n${r.keys.length} key(s):\n`);
    for (const k of r.keys) {
      const st = k.revoked ? 'REVOKED' : k.hwid ? 'in use' : 'unused';
      const exp = k.expiresAt ? ` exp ${new Date(k.expiresAt).toISOString().slice(0, 10)}` : '';
      console.log(`  ${k.key}  [${st}]  ${k.plan || 'standard'}${k.note ? ' · ' + k.note : ''}${exp}`);
    }
    console.log('');
  } else if (['revoke', 'unrevoke', 'resethwid', 'delete'].includes(cmd)) {
    const route = { revoke: '/admin/revoke', unrevoke: '/admin/unrevoke', resethwid: '/admin/reset-hwid', delete: '/admin/delete' }[cmd];
    await call('POST', route, { key: a });
    console.log(`Done: ${cmd} ${a}`);
  } else {
    console.log('Commands: create <n> [plan] [note] | list | revoke <key> | unrevoke <key> | resethwid <key> | delete <key>');
  }
})();
