'use strict';
// Max Ai license server — Node built-ins only (node:sqlite, http, crypto).
const http = require('node:http');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const PORT = +(process.env.PORT || 8787);
const DB_PATH = process.env.DB_PATH || __dirname + '/licenses.db';
const SECRET = process.env.LICENSE_SECRET || 'dev-secret-change-me';
const ADMIN_SECRET = process.env.ADMIN_SECRET || SECRET;
const TOKEN_TTL_DAYS = +(process.env.TOKEN_TTL_DAYS || 30);
const RATE_MAX = +(process.env.RATE_MAX || 20);       // per window
const RATE_WINDOW_MS = +(process.env.RATE_WINDOW_MS || 60000);

const db = new DatabaseSync(DB_PATH);
db.exec(`
CREATE TABLE IF NOT EXISTS licenses(
  id INTEGER PRIMARY KEY, key_hash TEXT NOT NULL UNIQUE,
  key_prefix TEXT NOT NULL, type TEXT NOT NULL CHECK(type IN('free','paid')),
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN('active','revoked')),
  max_devices INTEGER NOT NULL DEFAULT 1, expires_at INTEGER,
  created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS activations(
  id INTEGER PRIMARY KEY, license_id INTEGER NOT NULL REFERENCES licenses(id),
  device_hash TEXT NOT NULL, app_version TEXT, platform TEXT,
  activated_at INTEGER NOT NULL, last_verified_at INTEGER,
  UNIQUE(license_id, device_hash));
-- one FREE redemption per device, enforced by the DB itself:
CREATE TABLE IF NOT EXISTS free_redemptions(
  device_hash TEXT PRIMARY KEY, license_id INTEGER NOT NULL,
  redeemed_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit_logs(
  id INTEGER PRIMARY KEY, event_type TEXT NOT NULL, license_prefix TEXT,
  device_hash TEXT, ip_address TEXT, success INTEGER NOT NULL,
  reason TEXT, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_act_device ON activations(device_hash);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at);`);

const hashKey = k => crypto.createHmac('sha256', SECRET)
  .update('key:' + k).digest('hex');
const prefixOf = k => k.slice(0, 9); // e.g. FREE-ABCD / MAXA-ABCD
const b64u = b => Buffer.from(b).toString('base64url');
function signToken(payload) {
  const body = b64u(JSON.stringify(payload));
  const sig = crypto.createHmac('sha256', SECRET)
    .update(body).digest('base64url');
  return body + '.' + sig;
}
function verifyToken(token) {
  if (!token || typeof token !== 'string') return null;
  const [body, sig] = token.split('.');
  if (!body || !sig) return null;
  const expect = crypto.createHmac('sha256', SECRET)
    .update(body).digest('base64url');
  const a = Buffer.from(sig), b = Buffer.from(expect);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const p = JSON.parse(Buffer.from(body, 'base64url').toString());
    if (!p.exp || p.exp < Date.now()) return null;
    return p;
  } catch { return null; }
}
const audit = (ev, pre, dev, ip, ok, reason) => db.prepare(
  `INSERT INTO audit_logs(event_type,license_prefix,device_hash,ip_address,success,reason,created_at)
   VALUES(?,?,?,?,?,?,?)`).run(ev, pre || null, dev || null, ip || null,
   ok ? 1 : 0, reason || null, Date.now());

// rate limit by IP and by deviceHash
const hits = new Map();
function rateLimited(ip, dev) {
  const now = Date.now();
  for (const k of ['ip:' + ip, 'dev:' + dev]) {
    const arr = (hits.get(k) || []).filter(t => now - t < RATE_WINDOW_MS);
    arr.push(now); hits.set(k, arr);
    if (arr.length > RATE_MAX) return true;
  }
  return false;
}
const KEY_RE = /^(FREE|MAXA)-[A-Z0-9]{6,}$/;

function activate({ licenseKey, deviceHash, appVersion, platform }, ip) {
  const key = String(licenseKey || '').trim().toUpperCase().replace(/\s/g, '');
  const dev = String(deviceHash || '');
  const fail = (code, status = 400) => {
    audit('activate', prefixOf(key), dev, ip, false, code);
    return { status, body: { ok: false, error: code } };
  };
  if (!KEY_RE.test(key) || dev.length < 16) return fail('invalid_key');
  if (rateLimited(ip, dev)) return fail('rate_limited', 429);
  const lic = db.prepare('SELECT * FROM licenses WHERE key_hash=?')
    .get(hashKey(key));
  if (!lic) return fail('invalid_key', 404);
  if (lic.status === 'revoked') return fail('key_revoked', 403);
  if (lic.expires_at && lic.expires_at < Date.now())
    return fail('key_expired', 403);
  const now = Date.now();
  // Atomic: BEGIN IMMEDIATE serializes writers; free_redemptions PK
  // makes double FREE redemption on one device impossible.
  db.exec('BEGIN IMMEDIATE');
  try {
    const existing = db.prepare(
      'SELECT * FROM activations WHERE license_id=? AND device_hash=?')
      .get(lic.id, dev);
    if (!existing) {
      if (lic.type === 'free') {
        const used = db.prepare(
          'SELECT * FROM free_redemptions WHERE device_hash=?').get(dev);
        if (used) { db.exec('ROLLBACK');
          return fail('free_already_used', 403); }
      }
      const count = db.prepare(
        'SELECT COUNT(*) c FROM activations WHERE license_id=?')
        .get(lic.id).c;
      if (count >= lic.max_devices) { db.exec('ROLLBACK');
        return fail('device_limit_reached', 403); }
      db.prepare(`INSERT INTO activations(license_id,device_hash,app_version,platform,activated_at,last_verified_at)
        VALUES(?,?,?,?,?,?)`).run(lic.id, dev, appVersion || null,
        platform || null, now, now);
      if (lic.type === 'free')
        db.prepare(`INSERT INTO free_redemptions(device_hash,license_id,redeemed_at)
          VALUES(?,?,?)`).run(dev, lic.id, now);
    } else {
      db.prepare('UPDATE activations SET last_verified_at=? WHERE id=?')
        .run(now, existing.id);
    }
    db.exec('COMMIT');
  } catch (e) {
    try { db.exec('ROLLBACK'); } catch {}
    if (String(e.message).includes('free_redemptions'))
      return fail('free_already_used', 403);
    throw e;
  }
  audit('activate', lic.key_prefix, dev, ip, true, lic.type);
  const token = signToken({ sub: lic.id, type: lic.type, dev,
    iat: now, exp: now + TOKEN_TTL_DAYS * 864e5,
    licExp: lic.expires_at || null });
  return { status: 200, body: { ok: true, token, type: lic.type,
    expiresAt: lic.expires_at || null } };
}

function verify({ token, deviceHash }, ip) {
  const dev = String(deviceHash || '');
  const fail = (code, status = 401) => {
    audit('verify', null, dev, ip, false, code);
    return { status, body: { ok: false, error: code } };
  };
  if (rateLimited(ip, dev)) return fail('rate_limited', 429);
  const p = verifyToken(token);
  if (!p || p.dev !== dev) return fail('invalid_token');
  const lic = db.prepare('SELECT * FROM licenses WHERE id=?').get(p.sub);
  if (!lic) return fail('invalid_key', 404);
  if (lic.status === 'revoked') return fail('key_revoked', 403);
  if (lic.expires_at && lic.expires_at < Date.now())
    return fail('key_expired', 403);
  const act = db.prepare(
    'SELECT * FROM activations WHERE license_id=? AND device_hash=?')
    .get(lic.id, dev);
  if (!act) return fail('device_limit_reached', 403);
  db.prepare('UPDATE activations SET last_verified_at=? WHERE id=?')
    .run(Date.now(), act.id);
  audit('verify', lic.key_prefix, dev, ip, true, lic.type);
  return { status: 200, body: { ok: true, type: lic.type,
    expiresAt: lic.expires_at || null } };
}


// v12.4 admin issue: only admin-issued keys exist on the server.
const KEY_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'; // unambiguous
function adminOk(given) {
  if (!given || typeof given !== 'string') return false;
  const a = Buffer.from(given), b = Buffer.from(ADMIN_SECRET);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function issue({ type, days, maxDevices }, ip, givenSecret) {
  const fail = (code, status = 400) => {
    audit('issue', null, null, ip, false, code);
    return { status, body: { ok: false, error: code } };
  };
  if (rateLimited(ip, 'admin')) return fail('rate_limited', 429);
  if (!adminOk(givenSecret)) return fail('unauthorized', 401);
  if (type !== 'free' && type !== 'paid') return fail('invalid_type');
  let md = maxDevices == null ? (type === 'free' ? 50 : 1) : +maxDevices;
  if (!Number.isInteger(md) || md < 1 || md > 1000)
    return fail('invalid_max_devices');
  let exp = null;
  if (type === 'paid') {
    const d = days == null ? 30 : +days;
    if (!Number.isInteger(d) || d < 1 || d > 36500)
      return fail('invalid_days');
    exp = Date.now() + d * 864e5;
  } else if (days != null) {
    const d = +days;
    if (!Number.isInteger(d) || d < 1 || d > 36500)
      return fail('invalid_days');
    exp = Date.now() + d * 864e5;
  }
  const pre = type === 'free' ? 'FREE-' : 'MAXA-';
  for (let tries = 0; tries < 20; tries++) {
    let body = '';
    const bytes = crypto.randomBytes(6);
    for (let i = 0; i < 6; i++)
      body += KEY_ALPHABET[bytes[i] % KEY_ALPHABET.length];
    const key = pre + body;
    try {
      db.prepare(`INSERT INTO licenses(key_hash,key_prefix,type,max_devices,expires_at,created_at)
        VALUES(?,?,?,?,?,?)`).run(hashKey(key), prefixOf(key), type,
        md, exp, Date.now());
      audit('issue', prefixOf(key), null, ip, true, type);
      return { status: 200, body: { ok: true, key, type,
        maxDevices: md, expiresAt: exp } };
    } catch (e) {
      if (!String(e.message).includes('UNIQUE')) throw e;
    }
  }
  return fail('issue_failed', 500);
}

function readBody(req) {
  return new Promise((res, rej) => {
    let s = ''; req.on('data', c => { s += c; if (s.length > 65536) rej(new Error('big')); });
    req.on('end', () => { try { res(JSON.parse(s || '{}')); } catch { rej(new Error('json')); } });
    req.on('error', rej);
  });
}
const server = http.createServer(async (req, res) => {
  const send = (status, body) => { res.writeHead(status,
    { 'Content-Type': 'application/json' }); res.end(JSON.stringify(body)); };
  const ip = req.headers['x-forwarded-for']?.split(',')[0].trim()
    || req.socket.remoteAddress || '';
  try {
    if (req.method === 'GET' && req.url === '/health')
      return send(200, { ok: true });
    if (req.method === 'POST' && req.url === '/api/license/activate') {
      const r = activate(await readBody(req), ip);
      return send(r.status, r.body);
    }
    if (req.method === 'POST' && req.url === '/api/admin/issue') {
      const r = issue(await readBody(req), ip,
        req.headers['x-admin-secret']);
      return send(r.status, r.body);
    }
    if (req.method === 'POST' && req.url === '/api/license/verify') {
      const r = verify(await readBody(req), ip);
      return send(r.status, r.body);
    }
    send(404, { ok: false, error: 'not_found' });
  } catch { send(400, { ok: false, error: 'invalid_key' }); }
});
if (require.main === module)
  server.listen(PORT, () => console.log('license server on :' + PORT));
module.exports = { server, db, hashKey, prefixOf, SECRET };
