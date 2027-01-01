'use strict';
// Admin helper: node admin.js free|paid [days] [maxDevices]
//               node admin.js reset <deviceHash>
//               node admin.js revoke <KEY>
const crypto = require('node:crypto');
const { db, hashKey, prefixOf } = require('./server.js');
const ALPH = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const rand = n => Array.from(crypto.randomBytes(n),
  b => ALPH[b % ALPH.length]).join('');
const [cmd, a, b] = process.argv.slice(2);
if (cmd === 'free' || cmd === 'paid') {
  const key = (cmd === 'free' ? 'FREE-' : 'MAXA-') + rand(6);
  const days = a ? +a : (cmd === 'free' ? 0 : 30);
  const maxDevices = b ? +b : 1;
  db.prepare(`INSERT INTO licenses(key_hash,key_prefix,type,max_devices,expires_at,created_at)
    VALUES(?,?,?,?,?,?)`).run(hashKey(key), prefixOf(key), cmd, maxDevices,
    days > 0 ? Date.now() + days * 864e5 : null, Date.now());
  console.log(key + '  (' + cmd + ', maxDevices=' + maxDevices +
    (days > 0 ? ', ' + days + ' days' : ', no expiry') + ')');
} else if (cmd === 'reset' && a) {
  const r1 = db.prepare('DELETE FROM activations WHERE device_hash=?').run(a);
  const r2 = db.prepare('DELETE FROM free_redemptions WHERE device_hash=?').run(a);
  console.log('reset device ' + a + ': activations=' + r1.changes +
    ' free=' + r2.changes);
} else if (cmd === 'revoke' && a) {
  const key = a.trim().toUpperCase();
  const r = db.prepare("UPDATE licenses SET status='revoked' WHERE key_hash=?")
    .run(hashKey(key));
  console.log('revoked: ' + r.changes);
} else {
  console.log('usage: node admin.js free|paid [days] [maxDevices]\n' +
    '       node admin.js reset <deviceHash>\n' +
    '       node admin.js revoke <KEY>');
  process.exit(1);
}
