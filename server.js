'use strict';
// Max Ai license server.
// Storage: Postgres (Neon) when DATABASE_URL is set — codes, activations
// and FREE-once records then survive Render restarts/redeploys.
// Without DATABASE_URL it falls back to local SQLite (node:sqlite),
// which is only for local dev/tests: on Render free the filesystem is
// ephemeral, so SQLite data there is lost on spin-down/redeploy.
const http = require('node:http');
const crypto = require('node:crypto');

const PORT = +(process.env.PORT || 8787);
const DB_PATH = process.env.DB_PATH || __dirname + '/licenses.db';
const DATABASE_URL = process.env.DATABASE_URL || '';
const SECRET = process.env.LICENSE_SECRET || 'dev-secret-change-me';
const ADMIN_SECRET = process.env.ADMIN_SECRET || SECRET;
const TOKEN_TTL_DAYS = +(process.env.TOKEN_TTL_DAYS || 30);
const RATE_MAX = +(process.env.RATE_MAX || 20);       // per window
const RATE_WINDOW_MS = +(process.env.RATE_WINDOW_MS || 60000);
const DB_KIND = DATABASE_URL ? 'postgres' : 'sqlite';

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
// pg returns BIGINT as string; normalize ids/timestamps to numbers.
const normLic = r => r && ({ ...r, id: Number(r.id),
  max_devices: Number(r.max_devices),
  expires_at: r.expires_at == null ? null : Number(r.expires_at),
  created_at: Number(r.created_at) });
const isUniqueErr = e => e && (e.code === '23505' ||
  String(e.message).includes('UNIQUE'));

// ---------- SQLite store (local fallback) ----------
function sqliteStore() {
  const { DatabaseSync } = require('node:sqlite');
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
  return {
    kind: 'sqlite', db,
    async init() {},
    async ping() { db.prepare('SELECT 1').get(); },
    async audit(ev, pre, dev, ip, ok, reason) {
      db.prepare(`INSERT INTO audit_logs(event_type,license_prefix,device_hash,ip_address,success,reason,created_at)
        VALUES(?,?,?,?,?,?,?)`).run(ev, pre || null, dev || null,
        ip || null, ok ? 1 : 0, reason || null, Date.now());
    },
    async licenseByHash(h) {
      return normLic(db.prepare('SELECT * FROM licenses WHERE key_hash=?')
        .get(h)) || null;
    },
    async licenseById(id) {
      return normLic(db.prepare('SELECT * FROM licenses WHERE id=?')
        .get(id)) || null;
    },
    async activation(licId, dev) {
      return db.prepare(
        'SELECT * FROM activations WHERE license_id=? AND device_hash=?')
        .get(licId, dev) || null;
    },
    async touchActivation(id, now) {
      db.prepare('UPDATE activations SET last_verified_at=? WHERE id=?')
        .run(now, id);
    },
    async insertLicense(key, type, md, exp, now) {
      db.prepare(`INSERT INTO licenses(key_hash,key_prefix,type,max_devices,expires_at,created_at)
        VALUES(?,?,?,?,?,?)`).run(hashKey(key), prefixOf(key), type,
        md, exp, now);
    },
    // Returns 'ok' | 'free_already_used' | 'device_limit_reached'.
    // BEGIN IMMEDIATE serializes writers; free_redemptions PK makes
    // double FREE redemption on one device impossible.
    async activateTx(lic, dev, appVersion, platform, now) {
      db.exec('BEGIN IMMEDIATE');
      try {
        const existing = db.prepare(
          'SELECT * FROM activations WHERE license_id=? AND device_hash=?')
          .get(lic.id, dev);
        if (!existing) {
          if (lic.type === 'free') {
            const used = db.prepare(
              'SELECT * FROM free_redemptions WHERE device_hash=?').get(dev);
            if (used) { db.exec('ROLLBACK'); return 'free_already_used'; }
          }
          const count = db.prepare(
            'SELECT COUNT(*) c FROM activations WHERE license_id=?')
            .get(lic.id).c;
          if (count >= lic.max_devices) {
            db.exec('ROLLBACK'); return 'device_limit_reached';
          }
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
        return 'ok';
      } catch (e) {
        try { db.exec('ROLLBACK'); } catch {}
        if (String(e.message).includes('free_redemptions'))
          return 'free_already_used';
        throw e;
      }
    },
    async resetDevice(dev) {
      const r1 = db.prepare('DELETE FROM activations WHERE device_hash=?')
        .run(dev);
      const r2 = db.prepare('DELETE FROM free_redemptions WHERE device_hash=?')
        .run(dev);
      return { activations: r1.changes, free: r2.changes };
    },
    async revokeKey(key) {
      return db.prepare("UPDATE licenses SET status='revoked' WHERE key_hash=?")
        .run(hashKey(key)).changes;
    },
  };
}

// ---------- Postgres store (Neon via DATABASE_URL) ----------
function postgresStore() {
  const { Pool } = require('pg');
  const local = /@(localhost|127\.0\.0\.1)[:/]/.test(DATABASE_URL);
  const pool = new Pool({
    connectionString: DATABASE_URL,
    // Neon requires TLS; its connection string carries sslmode=require.
    ssl: local ? false : { rejectUnauthorized: false },
    max: 5,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 15000, // Neon compute may need to wake
  });
  pool.on('error', e => console.error('pg pool error:', e.message));
  const q = (text, params) => pool.query(text, params);
  return {
    kind: 'postgres', pool,
    async init() {
      await q(`
CREATE TABLE IF NOT EXISTS licenses(
  id BIGSERIAL PRIMARY KEY, key_hash TEXT NOT NULL UNIQUE,
  key_prefix TEXT NOT NULL, type TEXT NOT NULL CHECK(type IN('free','paid')),
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN('active','revoked')),
  max_devices INTEGER NOT NULL DEFAULT 1, expires_at BIGINT,
  created_at BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS activations(
  id BIGSERIAL PRIMARY KEY,
  license_id BIGINT NOT NULL REFERENCES licenses(id),
  device_hash TEXT NOT NULL, app_version TEXT, platform TEXT,
  activated_at BIGINT NOT NULL, last_verified_at BIGINT,
  UNIQUE(license_id, device_hash));
-- one FREE redemption per device, enforced by the DB itself:
CREATE TABLE IF NOT EXISTS free_redemptions(
  device_hash TEXT PRIMARY KEY, license_id BIGINT NOT NULL,
  redeemed_at BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_logs(
  id BIGSERIAL PRIMARY KEY, event_type TEXT NOT NULL, license_prefix TEXT,
  device_hash TEXT, ip_address TEXT, success INTEGER NOT NULL,
  reason TEXT, created_at BIGINT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_act_device ON activations(device_hash);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at);`);
    },
    async ping() { await q('SELECT 1'); },
    async audit(ev, pre, dev, ip, ok, reason) {
      await q(`INSERT INTO audit_logs(event_type,license_prefix,device_hash,ip_address,success,reason,created_at)
        VALUES($1,$2,$3,$4,$5,$6,$7)`,
        [ev, pre || null, dev || null, ip || null, ok ? 1 : 0,
         reason || null, Date.now()]);
    },
    async licenseByHash(h) {
      const r = await q('SELECT * FROM licenses WHERE key_hash=$1', [h]);
      return normLic(r.rows[0]) || null;
    },
    async licenseById(id) {
      const r = await q('SELECT * FROM licenses WHERE id=$1', [id]);
      return normLic(r.rows[0]) || null;
    },
    async activation(licId, dev) {
      const r = await q(
        'SELECT * FROM activations WHERE license_id=$1 AND device_hash=$2',
        [licId, dev]);
      return r.rows[0] || null;
    },
    async touchActivation(id, now) {
      await q('UPDATE activations SET last_verified_at=$1 WHERE id=$2',
        [now, id]);
    },
    async insertLicense(key, type, md, exp, now) {
      await q(`INSERT INTO licenses(key_hash,key_prefix,type,max_devices,expires_at,created_at)
        VALUES($1,$2,$3,$4,$5,$6)`,
        [hashKey(key), prefixOf(key), type, md, exp, now]);
    },
    // Race-safe: the license row lock (FOR UPDATE) serializes the
    // max_devices count per key; a per-device advisory lock serializes
    // the FREE-once check across different FREE keys; the
    // free_redemptions PK is the final guard.
    async activateTx(lic, dev, appVersion, platform, now) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const locked = await client.query(
          'SELECT * FROM licenses WHERE id=$1 FOR UPDATE', [lic.id]);
        const cur = normLic(locked.rows[0]);
        if (!cur) { await client.query('ROLLBACK'); return 'invalid_key'; }
        if (cur.status === 'revoked') {
          await client.query('ROLLBACK'); return 'key_revoked';
        }
        if (cur.expires_at && cur.expires_at < now) {
          await client.query('ROLLBACK'); return 'key_expired';
        }
        await client.query(
          'SELECT pg_advisory_xact_lock(hashtext($1))', ['dev:' + dev]);
        const existing = await client.query(
          'SELECT * FROM activations WHERE license_id=$1 AND device_hash=$2',
          [cur.id, dev]);
        if (!existing.rows[0]) {
          if (cur.type === 'free') {
            const used = await client.query(
              'SELECT * FROM free_redemptions WHERE device_hash=$1', [dev]);
            if (used.rows[0]) {
              await client.query('ROLLBACK'); return 'free_already_used';
            }
          }
          const count = Number((await client.query(
            'SELECT COUNT(*) c FROM activations WHERE license_id=$1',
            [cur.id])).rows[0].c);
          if (count >= cur.max_devices) {
            await client.query('ROLLBACK'); return 'device_limit_reached';
          }
          await client.query(`INSERT INTO activations(license_id,device_hash,app_version,platform,activated_at,last_verified_at)
            VALUES($1,$2,$3,$4,$5,$6)`,
            [cur.id, dev, appVersion || null, platform || null, now, now]);
          if (cur.type === 'free')
            await client.query(`INSERT INTO free_redemptions(device_hash,license_id,redeemed_at)
              VALUES($1,$2,$3)`, [dev, cur.id, now]);
        } else {
          await client.query(
            'UPDATE activations SET last_verified_at=$1 WHERE id=$2',
            [now, existing.rows[0].id]);
        }
        await client.query('COMMIT');
        return 'ok';
      } catch (e) {
        try { await client.query('ROLLBACK'); } catch {}
        if (e.code === '23505' &&
            String(e.constraint || e.message).includes('free_redemptions'))
          return 'free_already_used';
        throw e;
      } finally {
        client.release();
      }
    },
    async resetDevice(dev) {
      const r1 = await q('DELETE FROM activations WHERE device_hash=$1', [dev]);
      const r2 = await q(
        'DELETE FROM free_redemptions WHERE device_hash=$1', [dev]);
      return { activations: r1.rowCount, free: r2.rowCount };
    },
    async revokeKey(key) {
      const r = await q(
        "UPDATE licenses SET status='revoked' WHERE key_hash=$1",
        [hashKey(key)]);
      return r.rowCount;
    },
  };
}

const store = DATABASE_URL ? postgresStore() : sqliteStore();
let initPromise = null;
function ready() {
  if (!initPromise) {
    initPromise = store.init().catch(e => {
      initPromise = null; // retry on next request (e.g. Neon waking)
      throw e;
    });
  }
  return initPromise;
}
async function audit(ev, pre, dev, ip, ok, reason) {
  try { await store.audit(ev, pre, dev, ip, ok, reason); }
  catch (e) { console.error('audit failed:', e.message); }
}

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

async function activate({ licenseKey, deviceHash, appVersion, platform }, ip) {
  const key = String(licenseKey || '').trim().toUpperCase().replace(/\s/g, '');
  const dev = String(deviceHash || '');
  const fail = async (code, status = 400) => {
    await audit('activate', prefixOf(key), dev, ip, false, code);
    return { status, body: { ok: false, error: code } };
  };
  if (!KEY_RE.test(key) || dev.length < 16) return fail('invalid_key');
  if (rateLimited(ip, dev)) return fail('rate_limited', 429);
  const lic = await store.licenseByHash(hashKey(key));
  if (!lic) return fail('invalid_key', 404);
  if (lic.status === 'revoked') return fail('key_revoked', 403);
  if (lic.expires_at && lic.expires_at < Date.now())
    return fail('key_expired', 403);
  const now = Date.now();
  const r = await store.activateTx(lic, dev, appVersion, platform, now);
  if (r !== 'ok')
    return fail(r, r === 'invalid_key' ? 404 : 403);
  await audit('activate', lic.key_prefix, dev, ip, true, lic.type);
  const token = signToken({ sub: lic.id, type: lic.type, dev,
    iat: now, exp: now + TOKEN_TTL_DAYS * 864e5,
    licExp: lic.expires_at || null });
  return { status: 200, body: { ok: true, token, type: lic.type,
    expiresAt: lic.expires_at || null } };
}

async function verify({ token, deviceHash }, ip) {
  const dev = String(deviceHash || '');
  const fail = async (code, status = 401) => {
    await audit('verify', null, dev, ip, false, code);
    return { status, body: { ok: false, error: code } };
  };
  if (rateLimited(ip, dev)) return fail('rate_limited', 429);
  const p = verifyToken(token);
  if (!p || p.dev !== dev) return fail('invalid_token');
  const lic = await store.licenseById(p.sub);
  if (!lic) return fail('invalid_key', 404);
  if (lic.status === 'revoked') return fail('key_revoked', 403);
  if (lic.expires_at && lic.expires_at < Date.now())
    return fail('key_expired', 403);
  const act = await store.activation(lic.id, dev);
  if (!act) return fail('device_limit_reached', 403);
  await store.touchActivation(act.id, Date.now());
  await audit('verify', lic.key_prefix, dev, ip, true, lic.type);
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
async function issue({ type, days, maxDevices }, ip, givenSecret) {
  const fail = async (code, status = 400) => {
    await audit('issue', null, null, ip, false, code);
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
      await store.insertLicense(key, type, md, exp, Date.now());
      await audit('issue', prefixOf(key), null, ip, true, type);
      return { status: 200, body: { ok: true, key, type,
        maxDevices: md, expiresAt: exp } };
    } catch (e) {
      if (!isUniqueErr(e)) throw e;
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
    if (req.method === 'GET' && req.url === '/health') {
      // db field lets the admin confirm DATABASE_URL took effect.
      try {
        await ready(); await store.ping();
        return send(200, { ok: true, db: DB_KIND });
      } catch (e) {
        console.error('health db check failed:', e.message);
        return send(500, { ok: false, db: DB_KIND, error: 'db_unavailable' });
      }
    }
    if (req.method === 'POST' && req.url === '/api/license/activate') {
      await ready();
      const r = await activate(await readBody(req), ip);
      return send(r.status, r.body);
    }
    if (req.method === 'POST' && req.url === '/api/admin/issue') {
      await ready();
      const r = await issue(await readBody(req), ip,
        req.headers['x-admin-secret']);
      return send(r.status, r.body);
    }
    if (req.method === 'POST' && req.url === '/api/license/verify') {
      await ready();
      const r = await verify(await readBody(req), ip);
      return send(r.status, r.body);
    }
    send(404, { ok: false, error: 'not_found' });
  } catch (e) {
    console.error('request failed:', e.message);
    send(500, { ok: false, error: 'server_error' });
  }
});
if (require.main === module) {
  ready()
    .then(() => console.log('license server db ready (' + DB_KIND + ')'))
    .catch(e => console.error('db init failed, will retry:', e.message));
  server.listen(PORT, () => console.log('license server on :' + PORT));
}
module.exports = { server, store, ready, DB_KIND, hashKey, prefixOf, SECRET };
