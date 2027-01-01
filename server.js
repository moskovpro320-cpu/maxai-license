'use strict';
// Max Ai license + admin server (v2.2.0).
// Storage: Postgres (Neon) when DATABASE_URL is set — codes, activations,
// FREE-once records, devices, submissions and config then survive Render
// restarts/redeploys. Without DATABASE_URL it falls back to local SQLite
// (node:sqlite), which is only for local dev/tests: on Render free the
// filesystem is ephemeral, so SQLite data there is lost on spin-down/redeploy.
const http = require('node:http');
const crypto = require('node:crypto');

const VERSION = '2.2.0';
const STARTED_AT = Date.now();
const PORT = +(process.env.PORT || 8787);
const DB_PATH = process.env.DB_PATH || __dirname + '/licenses.db';
const DATABASE_URL = process.env.DATABASE_URL || '';
const SECRET = process.env.LICENSE_SECRET || 'dev-secret-change-me';
const ADMIN_SECRET = process.env.ADMIN_SECRET || SECRET;
const TOKEN_TTL_DAYS = +(process.env.TOKEN_TTL_DAYS || 30);
const RATE_MAX = +(process.env.RATE_MAX || 20);       // per window
const RATE_WINDOW_MS = +(process.env.RATE_WINDOW_MS || 60000);
const ERROR_RATE_MAX = +(process.env.ERROR_RATE_MAX || 5); // strict
const DB_KIND = DATABASE_URL ? 'postgres' : 'sqlite';
const DAY_MS = 864e5;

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
const num = v => v == null ? null : Number(v);
const normLic = r => r && ({ ...r, id: Number(r.id),
  max_devices: Number(r.max_devices),
  expires_at: num(r.expires_at), created_at: Number(r.created_at) });
const isUniqueErr = e => e && (e.code === '23505' ||
  String(e.message).includes('UNIQUE'));
const uptimeSec = () => Math.floor((Date.now() - STARTED_AT) / 1000);

// Schema shared by both stores; only id/blob/bigint spellings differ.
// All CREATEs are IF NOT EXISTS so migrations are idempotent.
function schemaSql(pg) {
  const id = pg ? 'BIGSERIAL PRIMARY KEY' : 'INTEGER PRIMARY KEY';
  const big = pg ? 'BIGINT' : 'INTEGER';
  const blob = pg ? 'BYTEA' : 'BLOB';
  return `
CREATE TABLE IF NOT EXISTS licenses(
  id ${id}, key_hash TEXT NOT NULL UNIQUE,
  key_prefix TEXT NOT NULL, type TEXT NOT NULL CHECK(type IN('free','paid')),
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN('active','revoked')),
  max_devices INTEGER NOT NULL DEFAULT 1, expires_at ${big},
  created_at ${big} NOT NULL);
CREATE TABLE IF NOT EXISTS activations(
  id ${id}, license_id ${big} NOT NULL REFERENCES licenses(id),
  device_hash TEXT NOT NULL, app_version TEXT, platform TEXT,
  activated_at ${big} NOT NULL, last_verified_at ${big},
  UNIQUE(license_id, device_hash));
-- one FREE redemption per device, enforced by the DB itself:
CREATE TABLE IF NOT EXISTS free_redemptions(
  device_hash TEXT PRIMARY KEY, license_id ${big} NOT NULL,
  redeemed_at ${big} NOT NULL);
CREATE TABLE IF NOT EXISTS audit_logs(
  id ${id}, event_type TEXT NOT NULL, license_prefix TEXT,
  device_hash TEXT, ip_address TEXT, success INTEGER NOT NULL,
  reason TEXT, created_at ${big} NOT NULL);
CREATE TABLE IF NOT EXISTS config(
  "key" TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS devices(
  device_hash TEXT PRIMARY KEY, model TEXT, app_version TEXT,
  first_seen ${big} NOT NULL, last_seen ${big} NOT NULL,
  banned INTEGER NOT NULL DEFAULT 0,
  vip_until ${big} NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS submissions(
  id ${id}, device_hash TEXT NOT NULL, last6 TEXT NOT NULL,
  amount ${big} NOT NULL, months INTEGER NOT NULL DEFAULT 0,
  days INTEGER NOT NULL DEFAULT 0, method TEXT,
  receipt ${blob},
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK(status IN('pending','approved','rejected')),
  created_at ${big} NOT NULL, decided_at ${big},
  coupon_id ${big});
CREATE TABLE IF NOT EXISTS announcements(
  id INTEGER PRIMARY KEY, title TEXT, text TEXT,
  image ${blob}, updated_at ${big});
CREATE TABLE IF NOT EXISTS errors(
  id ${id}, device_hash TEXT, app_version TEXT, model TEXT,
  summary TEXT, created_at ${big} NOT NULL);
CREATE TABLE IF NOT EXISTS support_messages(
  id ${id}, device_hash TEXT NOT NULL,
  sender TEXT NOT NULL CHECK(sender IN('user','admin')),
  text TEXT NOT NULL, model TEXT, app_version TEXT,
  read_by_user INTEGER NOT NULL DEFAULT 0,
  read_by_admin INTEGER NOT NULL DEFAULT 0,
  created_at ${big} NOT NULL);
CREATE TABLE IF NOT EXISTS coupons(
  id ${id}, code_hash TEXT NOT NULL UNIQUE, code_prefix TEXT NOT NULL,
  discount_pct INTEGER NOT NULL, max_uses INTEGER NOT NULL,
  used_count INTEGER NOT NULL DEFAULT 0, expires_at ${big},
  active INTEGER NOT NULL DEFAULT 1, created_at ${big} NOT NULL);
CREATE TABLE IF NOT EXISTS trial_claims(
  device_hash TEXT PRIMARY KEY, claimed_at ${big} NOT NULL,
  days INTEGER NOT NULL);
-- v2.2.0: ads the admin deleted in-app; every phone hides these ids
-- (Telegram post itself is untouched, it just stops showing in Max Ai).
CREATE TABLE IF NOT EXISTS hidden_ads(
  ad_id TEXT PRIMARY KEY, created_at ${big} NOT NULL);
CREATE INDEX IF NOT EXISTS idx_act_device ON activations(device_hash);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_devices_last_seen ON devices(last_seen);
CREATE INDEX IF NOT EXISTS idx_sub_device ON submissions(device_hash);
CREATE INDEX IF NOT EXISTS idx_sub_status ON submissions(status);
CREATE INDEX IF NOT EXISTS idx_errors_created ON errors(created_at);
CREATE INDEX IF NOT EXISTS idx_support_device
  ON support_messages(device_hash, id);
CREATE INDEX IF NOT EXISTS idx_support_unread
  ON support_messages(sender, read_by_admin);` +
  // Migration for pre-v2.1 databases: CREATE TABLE IF NOT EXISTS above
  // does not add coupon_id to an existing submissions table. Postgres
  // supports ADD COLUMN IF NOT EXISTS; SQLite does not, so the SQLite
  // store checks PRAGMA table_info instead (see sqliteStore).
  (pg ? `
ALTER TABLE submissions ADD COLUMN IF NOT EXISTS coupon_id BIGINT;` : '');
}

// ---------- SQLite store (local fallback) ----------
function sqliteStore() {
  const { DatabaseSync } = require('node:sqlite');
  const db = new DatabaseSync(DB_PATH);
  db.exec(schemaSql(false));
  // Migration for pre-v2.1 databases (SQLite has no ADD COLUMN
  // IF NOT EXISTS): add submissions.coupon_id only when missing.
  const subCols = db.prepare('PRAGMA table_info(submissions)').all();
  if (!subCols.some(c => c.name === 'coupon_id'))
    db.exec('ALTER TABLE submissions ADD COLUMN coupon_id INTEGER');
  const all = async (sql, p = []) => db.prepare(sql).all(...p);
  const get = async (sql, p = []) => db.prepare(sql).get(...p) || null;
  const run = async (sql, p = []) => db.prepare(sql).run(...p).changes;
  return {
    kind: 'sqlite', db, all, get, run,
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
  // Shared SQL below uses '?' placeholders; translate for pg.
  const pgSql = sql => { let i = 0; return sql.replace(/\?/g, () => '$' + (++i)); };
  const all = async (sql, p = []) => (await q(pgSql(sql), p)).rows;
  const get = async (sql, p = []) => (await all(sql, p))[0] || null;
  const run = async (sql, p = []) => (await q(pgSql(sql), p)).rowCount;
  return {
    kind: 'postgres', pool, all, get, run,
    async init() { await q(schemaSql(true)); },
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
function rateLimited(ip, dev, max = RATE_MAX, bucket = '') {
  const now = Date.now();
  for (const k of [bucket + 'ip:' + ip, bucket + 'dev:' + dev]) {
    const arr = (hits.get(k) || []).filter(t => now - t < RATE_WINDOW_MS);
    arr.push(now); hits.set(k, arr);
    if (arr.length > max) return true;
  }
  return false;
}
const KEY_RE = /^(FREE|MAXA)-[A-Z0-9]{6,}$/;
const okRes = body => ({ status: 200, body: { ok: true, ...body } });
const errRes = (status, error) => ({ status, body: { ok: false, error } });
const isInt = (v, lo, hi) => Number.isInteger(v) && v >= lo && v <= hi;
const str = (v, cap) => typeof v === 'string' ? v.slice(0, cap) : '';
const validDevice = d => typeof d === 'string' && d.length >= 16 &&
  d.length <= 256;

// ---------- shared helpers (both stores, '?' placeholders) ----------
async function getDevice(dev) {
  const r = await store.get(
    'SELECT * FROM devices WHERE device_hash=?', [dev]);
  return r && { deviceHash: r.device_hash, model: r.model || '',
    appVersion: r.app_version || '', firstSeen: Number(r.first_seen),
    lastSeen: Number(r.last_seen), banned: !!Number(r.banned),
    vipUntil: Number(r.vip_until || 0) };
}
async function registerDevice(dev, model, appVersion) {
  const now = Date.now();
  await store.run(`INSERT INTO devices(device_hash,model,app_version,first_seen,last_seen,banned,vip_until)
    VALUES(?,?,?,?,?,0,0)
    ON CONFLICT(device_hash) DO UPDATE SET
      model=COALESCE(excluded.model,devices.model),
      app_version=COALESCE(excluded.app_version,devices.app_version),
      last_seen=excluded.last_seen`,
    [dev, model ? str(model, 128) : null,
     appVersion ? str(appVersion, 64) : null, now, now]);
  return getDevice(dev);
}
const vipDaysLeft = vipUntil =>
  vipUntil > Date.now()
    ? Math.ceil((vipUntil - Date.now()) / DAY_MS) : 0;
// days>0 extends from max(now, vip_until); days<0 subtracts from
// vip_until itself and may land in the past (= VIP removed).
async function adjustVip(dev, days) {
  await registerDevice(dev);
  const d = await getDevice(dev);
  const base = days > 0 ? Math.max(Date.now(), d.vipUntil) : d.vipUntil;
  const vipUntil = base + days * DAY_MS;
  await store.run('UPDATE devices SET vip_until=? WHERE device_hash=?',
    [vipUntil, dev]);
  return vipUntil;
}
async function configMap() {
  const rows = await store.all('SELECT "key", value FROM config');
  const m = {};
  for (const r of rows) m[r.key] = r.value;
  return m;
}
async function setConfig(entries) {
  for (const [k, v] of Object.entries(entries))
    await store.run(`INSERT INTO config("key",value) VALUES(?,?)
      ON CONFLICT("key") DO UPDATE SET value=excluded.value`,
      [k, v == null ? null : String(v)]);
  await store.run(`INSERT INTO config("key",value) VALUES('updatedAt',?)
    ON CONFLICT("key") DO UPDATE SET value=excluded.value`,
    [String(Date.now())]);
}
async function announcement() {
  return store.get('SELECT * FROM announcements WHERE id=1');
}
async function publicConfig() {
  const m = await configMap();
  const ann = await announcement();
  const intOr = (v, d) => v == null || v === '' || isNaN(+v) ? d : +v;
  return {
    pricePerMonth: intOr(m.pricePerMonth, 5000),
    quotaPerDay: intOr(m.quotaPerDay, 3),
    paymentNumber: m.paymentNumber || '09787868877',
    minVersion: m.minVersion || '',
    updateUrl: m.updateUrl || '',
    broadcastId: intOr(m.broadcastId, 0),
    broadcastText: m.broadcastText || '',
    trialEnabled: m.trialEnabled == null ? true
      : (m.trialEnabled === '1' || m.trialEnabled === 'true'),
    trialDays: Math.min(30, Math.max(1, intOr(m.trialDays, 1))),
    annTitle: (ann && ann.title) || '',
    annText: (ann && ann.text) || '',
    hasQr: !!(m.qrImage),
    hasAnnImage: !!(ann && ann.image && ann.image.length),
    updatedAt: intOr(m.updatedAt, 0),
  };
}
function decodeImage(b64, capBytes) {
  // Returns Buffer, null for empty/missing, or 'too_large' / 'invalid'.
  if (b64 == null || b64 === '') return null;
  if (typeof b64 !== 'string') return 'invalid';
  const clean = b64.replace(/^data:image\/[a-z+]+;base64,/i, '');
  if (!/^[A-Za-z0-9+/=\s]+$/.test(clean)) return 'invalid';
  const buf = Buffer.from(clean, 'base64');
  if (!buf.length) return 'invalid';
  if (buf.length > capBytes) return 'too_large';
  return buf;
}
const subRow = r => ({ id: Number(r.id), deviceHash: r.device_hash,
  last6: r.last6, amount: Number(r.amount), months: Number(r.months),
  days: Number(r.days), method: r.method || '', status: r.status,
  createdAt: Number(r.created_at), decidedAt: num(r.decided_at),
  hasReceipt: !!(r.has_receipt != null ? Number(r.has_receipt)
    : (r.receipt && r.receipt.length)) });

// ---------- coupons (shared) ----------
// Codes are stored only as an HMAC hash (same scheme as license keys)
// plus a display prefix; the raw code is shown once at creation.
const COUPON_RE = /^[A-Z0-9-]{4,24}$/;
const normCouponCode = c =>
  typeof c === 'string' ? c.trim().toUpperCase() : '';
const discountedAmount = (amount, pct) =>
  Math.round(amount * (100 - pct) / 100);
// Returns the coupon row only when usable right now. Every failure
// (unknown / inactive / expired / exhausted) collapses to null so
// callers answer one generic invalid_coupon (enumeration guard).
async function findValidCoupon(rawCode) {
  const code = normCouponCode(rawCode);
  if (!COUPON_RE.test(code)) return null;
  const r = await store.get(
    'SELECT * FROM coupons WHERE code_hash=?', [hashKey(code)]);
  if (!r || !Number(r.active)) return null;
  if (r.expires_at != null && Number(r.expires_at) <= Date.now())
    return null;
  if (Number(r.used_count) >= Number(r.max_uses)) return null;
  return { id: Number(r.id), discountPct: Number(r.discount_pct),
    maxUses: Number(r.max_uses), usedCount: Number(r.used_count),
    expiresAt: num(r.expires_at) };
}
const supportText = v => {
  const t = typeof v === 'string' ? v.trim() : '';
  return t.length >= 1 && t.length <= 1000 ? t : null;
};

// ---------- license activate / verify ----------
async function activate({ licenseKey, deviceHash, appVersion, platform, model }, ip) {
  const key = String(licenseKey || '').trim().toUpperCase().replace(/\s/g, '');
  const dev = String(deviceHash || '');
  const fail = async (code, status = 400) => {
    await audit('activate', prefixOf(key), dev, ip, false, code);
    return { status, body: { ok: false, error: code } };
  };
  if (!KEY_RE.test(key) || dev.length < 16) return fail('invalid_key');
  if (rateLimited(ip, dev)) return fail('rate_limited', 429);
  const existing = await getDevice(dev);
  if (existing && existing.banned) return fail('banned', 403);
  if (model || appVersion) await registerDevice(dev, model, appVersion);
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
    iat: now, exp: now + TOKEN_TTL_DAYS * DAY_MS,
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

// ---------- public: device / submissions / errors ----------
async function deviceCheck({ deviceHash, model, appVersion }, ip) {
  const dev = String(deviceHash || '');
  if (!validDevice(dev)) return errRes(400, 'invalid_device');
  if (rateLimited(ip, dev)) return errRes(429, 'rate_limited');
  const d = await registerDevice(dev, model, appVersion);
  const latest = await store.get(
    `SELECT * FROM submissions WHERE device_hash=?
     ORDER BY created_at DESC, id DESC LIMIT 1`, [dev]);
  return okRes({ banned: d.banned, vipUntil: d.vipUntil,
    vipDaysLeft: vipDaysLeft(d.vipUntil),
    submission: latest ? { status: latest.status,
      amount: Number(latest.amount), days: Number(latest.days),
      createdAt: Number(latest.created_at) } : null });
}

async function submitPayment(body, ip) {
  const dev = String(body.deviceHash || '');
  if (!validDevice(dev)) return errRes(400, 'invalid_device');
  if (rateLimited(ip, dev)) return errRes(429, 'rate_limited');
  const last6 = String(body.last6 || '');
  if (!/^\d{6}$/.test(last6)) return errRes(400, 'invalid_last6');
  const amount = Math.round(+body.amount);
  if (!Number.isFinite(amount) || amount <= 0 || amount > 1e9)
    return errRes(400, 'invalid_amount');
  const months = body.months == null ? 0 : +body.months;
  let days = body.days == null ? 0 : +body.days;
  if (!isInt(months, 0, 120)) return errRes(400, 'invalid_months');
  if (!days && months) days = months * 30;
  if (!isInt(days, 1, 3650)) return errRes(400, 'invalid_days');
  const receipt = decodeImage(body.receiptBase64, 600 * 1024);
  if (receipt === 'too_large') return errRes(413, 'receipt_too_large');
  if (receipt === 'invalid') return errRes(400, 'invalid_receipt');
  const d = await registerDevice(dev, body.model, body.appVersion);
  if (d.banned) return errRes(403, 'banned');
  // Optional coupon: app sends the ORIGINAL amount + couponCode; the
  // server validates and stores the discounted amount + coupon_id.
  // An invalid coupon rejects the whole submission (nothing stored).
  // used_count is only incremented on approve, not here.
  let finalAmount = amount, couponId = null;
  if (body.couponCode != null &&
      !(typeof body.couponCode === 'string' &&
        body.couponCode.trim() === '')) {
    const coupon = await findValidCoupon(body.couponCode);
    if (!coupon) return errRes(400, 'invalid_coupon');
    finalAmount = discountedAmount(amount, coupon.discountPct);
    couponId = coupon.id;
  }
  const dup = await store.get(
    `SELECT id FROM submissions WHERE device_hash=? AND last6=?
     AND amount=? AND status IN('pending','approved') LIMIT 1`,
    [dev, last6, finalAmount]);
  if (dup) return errRes(409, 'duplicate');
  const row = await store.get(
    `INSERT INTO submissions(device_hash,last6,amount,months,days,method,receipt,status,created_at,coupon_id)
     VALUES(?,?,?,?,?,?,?,'pending',?,?) RETURNING id`,
    [dev, last6, finalAmount, months, days, str(body.method, 32) || null,
     receipt, Date.now(), couponId]);
  await audit('submission', null, dev, ip, true, 'id:' + row.id);
  return okRes({ id: Number(row.id), status: 'pending' });
}

function sanitizeSummary(s) {
  return str(s, 2000)
    .replace(/\b(FREE|MAXA)-[A-Z0-9-]{4,}\b/gi, '[redacted]')
    .replace(/\b(secret|token|password|api[_-]?key|license[_-]?key)\b\s*[:=]\s*\S+/gi,
      '$1=[redacted]')
    .replace(/\b[A-Za-z0-9+/=_-]{32,}\b/g, '[redacted]')
    .slice(0, 500);
}
async function reportError(body, ip) {
  const dev = String(body.deviceHash || '');
  if (rateLimited(ip, dev || 'anon', ERROR_RATE_MAX, 'err:'))
    return errRes(429, 'rate_limited');
  const summary = sanitizeSummary(body.summary);
  if (!summary) return errRes(400, 'invalid_summary');
  await store.run(
    `INSERT INTO errors(device_hash,app_version,model,summary,created_at)
     VALUES(?,?,?,?,?)`,
    [dev ? dev.slice(0, 256) : null, str(body.appVersion, 64) || null,
     str(body.model, 128) || null, summary, Date.now()]);
  return okRes({});
}

// ---------- public: support / coupon / trial ----------
async function supportMessage(body, ip) {
  const dev = String(body.deviceHash || '');
  if (!validDevice(dev)) return errRes(400, 'invalid_device');
  if (rateLimited(ip, dev)) return errRes(429, 'rate_limited');
  const text = supportText(body.text);
  if (!text) return errRes(400, 'invalid_text');
  const d = await registerDevice(dev, body.model, body.appVersion);
  if (d.banned) return errRes(403, 'banned');
  const row = await store.get(
    `INSERT INTO support_messages(device_hash,sender,text,model,app_version,read_by_user,read_by_admin,created_at)
     VALUES(?,'user',?,?,?,?,0,?) RETURNING id`,
    [dev, text, str(body.model, 128) || null,
     str(body.appVersion, 64) || null, 1, Date.now()]);
  return okRes({ id: Number(row.id) });
}
async function supportMessages(deviceHash, ip) {
  const dev = String(deviceHash || '');
  if (!validDevice(dev)) return errRes(400, 'invalid_device');
  if (rateLimited(ip, dev)) return errRes(429, 'rate_limited');
  const rows = await store.all(
    `SELECT id,sender,text,read_by_user,created_at
     FROM support_messages WHERE device_hash=?
     ORDER BY created_at ASC, id ASC LIMIT 200`, [dev]);
  return okRes({ messages: rows.map(r => ({ id: Number(r.id),
    sender: r.sender, text: r.text,
    createdAt: Number(r.created_at),
    readByUser: !!Number(r.read_by_user) })) });
}
async function supportRead(body, ip) {
  const dev = String(body.deviceHash || '');
  if (!validDevice(dev)) return errRes(400, 'invalid_device');
  if (rateLimited(ip, dev)) return errRes(429, 'rate_limited');
  await store.run(
    `UPDATE support_messages SET read_by_user=1
     WHERE device_hash=? AND sender='admin'`, [dev]);
  return okRes({});
}
async function couponValidate(body, ip) {
  const dev = String(body.deviceHash || '');
  if (!validDevice(dev)) return errRes(400, 'invalid_device');
  if (rateLimited(ip, dev)) return errRes(429, 'rate_limited');
  const amount = Math.round(+body.amount);
  if (!Number.isFinite(amount) || amount <= 0 || amount > 1e9)
    return errRes(400, 'invalid_amount');
  const coupon = await findValidCoupon(body.code);
  if (!coupon) return errRes(400, 'invalid_coupon');
  return okRes({ discountPct: coupon.discountPct,
    amountAfter: discountedAmount(amount, coupon.discountPct) });
}
async function trialClaim(body, ip) {
  const dev = String(body.deviceHash || '');
  if (!validDevice(dev)) return errRes(400, 'invalid_device');
  if (rateLimited(ip, dev)) return errRes(429, 'rate_limited');
  const cfg = await publicConfig();
  if (!cfg.trialEnabled) return errRes(400, 'trial_disabled');
  const d = await registerDevice(dev, body.model, body.appVersion);
  if (d.banned) return errRes(403, 'banned');
  const days = cfg.trialDays;
  // Insert the claim first: the PK makes a second claim (even a
  // concurrent one) impossible, so VIP can never be granted twice.
  try {
    await store.run(
      `INSERT INTO trial_claims(device_hash,claimed_at,days)
       VALUES(?,?,?)`, [dev, Date.now(), days]);
  } catch (e) {
    if (isUniqueErr(e)) return errRes(409, 'trial_already_used');
    throw e;
  }
  const vipUntil = await adjustVip(dev, days);
  await audit('trial_claim', null, dev, ip, true, 'days:' + days);
  return okRes({ vipUntil, vipDaysLeft: vipDaysLeft(vipUntil), days });
}

// ---------- hidden ads (v2.2.0) ----------
const AD_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_:\-./]{0,199}$/;
const validAdId = v => typeof v === 'string' && AD_ID_RE.test(v.trim());
async function hiddenAdIds() {
  const rows = await store.all(
    'SELECT ad_id FROM hidden_ads ORDER BY created_at, ad_id LIMIT 1000');
  return rows.map(r => r.ad_id);
}
async function hideAd(body) {
  const adId = String(body.adId || '').trim();
  if (!validAdId(adId)) return errRes(400, 'invalid_ad_id');
  await store.run(
    `INSERT INTO hidden_ads(ad_id,created_at) VALUES(?,?)
     ON CONFLICT(ad_id) DO NOTHING`, [adId, Date.now()]);
  return okRes({ adId, hidden: await hiddenAdIds() });
}
async function unhideAd(adId) {
  adId = String(adId || '').trim();
  if (!validAdId(adId)) return errRes(400, 'invalid_ad_id');
  const changed = await store.run(
    'DELETE FROM hidden_ads WHERE ad_id=?', [adId]);
  return okRes({ adId, removed: changed > 0,
    hidden: await hiddenAdIds() });
}

// ---------- admin ----------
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
    exp = Date.now() + d * DAY_MS;
  } else if (days != null) {
    const d = +days;
    if (!Number.isInteger(d) || d < 1 || d > 36500)
      return fail('invalid_days');
    exp = Date.now() + d * DAY_MS;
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

const count = async (sql, p = []) =>
  Number((await store.get(sql, p)).c);
async function adminOverview() {
  const now = Date.now();
  const rev = async since => Number((await store.get(
    `SELECT COALESCE(SUM(amount),0) c FROM submissions
     WHERE status='approved' AND decided_at>=?`, [since])).c);
  return okRes({
    stats: {
      devices: await count('SELECT COUNT(*) c FROM devices'),
      active7d: await count(
        'SELECT COUNT(*) c FROM devices WHERE last_seen>=?',
        [now - 7 * DAY_MS]),
      active30d: await count(
        'SELECT COUNT(*) c FROM devices WHERE last_seen>=?',
        [now - 30 * DAY_MS]),
      vip: await count(
        'SELECT COUNT(*) c FROM devices WHERE vip_until>?', [now]),
      pendingSubmissions: await count(
        "SELECT COUNT(*) c FROM submissions WHERE status='pending'"),
    },
    revenue: { total: await rev(0), d7: await rev(now - 7 * DAY_MS),
      d30: await rev(now - 30 * DAY_MS) },
    health: { db: DB_KIND, uptimeSec: uptimeSec(), version: VERSION },
  });
}
async function decideSubmission(id, approve) {
  const sub = await store.get('SELECT * FROM submissions WHERE id=?', [id]);
  if (!sub) return errRes(404, 'not_found');
  const target = approve ? 'approved' : 'rejected';
  if (sub.status === target) { // idempotent, no double VIP
    const d = await getDevice(sub.device_hash);
    return okRes({ id: Number(id), status: target,
      vipUntil: d ? d.vipUntil : 0 });
  }
  if (sub.status !== 'pending') return errRes(409, 'already_decided');
  // Conditional update: only the caller that flips pending->target
  // grants VIP, so concurrent approves cannot double-grant.
  const changed = await store.run(
    `UPDATE submissions SET status=?, decided_at=?
     WHERE id=? AND status='pending'`, [target, Date.now(), id]);
  let vipUntil = 0;
  if (changed && approve) {
    vipUntil = await adjustVip(sub.device_hash, Number(sub.days));
    // Coupon use counts on the pending->approved transition only
    // (changed proves this call made it; re-approve returns above).
    // No cap re-check here: exceeding max_uses still approves.
    if (sub.coupon_id != null)
      await store.run(
        'UPDATE coupons SET used_count=used_count+1 WHERE id=?',
        [Number(sub.coupon_id)]);
  } else {
    const d = await getDevice(sub.device_hash);
    vipUntil = d ? d.vipUntil : 0;
  }
  return okRes({ id: Number(id), status: target, vipUntil,
    vipDaysLeft: vipDaysLeft(vipUntil) });
}
async function adminConfig(body) {
  const entries = {};
  if (body.pricePerMonth != null) {
    if (!isInt(+body.pricePerMonth, 0, 10000000))
      return errRes(400, 'invalid_price');
    entries.pricePerMonth = +body.pricePerMonth;
  }
  if (body.quotaPerDay != null) {
    if (!isInt(+body.quotaPerDay, 0, 1000))
      return errRes(400, 'invalid_quota');
    entries.quotaPerDay = +body.quotaPerDay;
  }
  if (body.paymentNumber != null) {
    const v = String(body.paymentNumber).trim();
    if (!/^\+?[0-9 ]{5,20}$/.test(v))
      return errRes(400, 'invalid_payment_number');
    entries.paymentNumber = v;
  }
  if (body.minVersion != null) {
    const v = String(body.minVersion).trim();
    if (v.length > 32 || (v && !/^[0-9][0-9A-Za-z.\-]*$/.test(v)))
      return errRes(400, 'invalid_min_version');
    entries.minVersion = v;
  }
  if (body.updateUrl != null) {
    const v = String(body.updateUrl).trim();
    if (v.length > 500 || (v && !/^https?:\/\//.test(v)))
      return errRes(400, 'invalid_update_url');
    entries.updateUrl = v;
  }
  if (body.trialEnabled != null) {
    const v = body.trialEnabled;
    if (typeof v !== 'boolean' && v !== 0 && v !== 1 &&
        v !== 'true' && v !== 'false')
      return errRes(400, 'invalid_trial_enabled');
    entries.trialEnabled = (v === true || v === 1 || v === 'true')
      ? '1' : '0';
  }
  if (body.trialDays != null) {
    if (!Number.isFinite(+body.trialDays))
      return errRes(400, 'invalid_trial_days');
    entries.trialDays = Math.min(30,
      Math.max(1, Math.round(+body.trialDays))); // clamp 1..30
  }
  await setConfig(entries);
  return okRes({ config: await publicConfig() });
}
async function adminBackup() {
  const codes = await store.all(
    `SELECT key_hash, key_prefix, type, status, max_devices,
       expires_at, created_at FROM licenses ORDER BY id DESC LIMIT 1000`);
  const devices = await store.all(
    'SELECT * FROM devices ORDER BY last_seen DESC LIMIT 1000');
  const subs = await store.all(
    `SELECT id,device_hash,last6,amount,months,days,method,status,
       created_at,decided_at FROM submissions
     ORDER BY id DESC LIMIT 1000`);
  const auditRows = await store.all(
    'SELECT * FROM audit_logs ORDER BY id DESC LIMIT 1000');
  // Hashes + prefixes only: raw keys are never stored, receipts excluded.
  return okRes({ exportedAt: Date.now(), config: await publicConfig(),
    codes: codes.map(r => ({ keyHash: r.key_hash, prefix: r.key_prefix,
      type: r.type, status: r.status,
      maxDevices: Number(r.max_devices), expiresAt: num(r.expires_at),
      createdAt: Number(r.created_at) })),
    devices: devices.map(r => ({ deviceHash: r.device_hash,
      model: r.model || '', appVersion: r.app_version || '',
      firstSeen: Number(r.first_seen), lastSeen: Number(r.last_seen),
      banned: !!Number(r.banned), vipUntil: Number(r.vip_until || 0) })),
    submissions: subs.map(r => ({ ...subRow(r), hasReceipt: undefined })),
    audit: auditRows.map(auditRow) });
}
const auditRow = r => ({ id: Number(r.id), event: r.event_type,
  prefix: r.license_prefix || null, detail: r.reason || null,
  deviceHash: r.device_hash || null, success: !!Number(r.success),
  createdAt: Number(r.created_at) });

// ---------- admin: support / coupons / stats ----------
async function adminSupportThreads() {
  const threads = await store.all(
    `SELECT s.device_hash, MAX(s.created_at) last_at, MAX(s.id) last_id,
       SUM(CASE WHEN s.sender='user' AND s.read_by_admin=0
           THEN 1 ELSE 0 END) unread,
       d.model, d.app_version
     FROM support_messages s
     LEFT JOIN devices d ON d.device_hash=s.device_hash
     GROUP BY s.device_hash, d.model, d.app_version
     ORDER BY last_at DESC, last_id DESC LIMIT 100`);
  const out = [];
  for (const t of threads) {
    // Last 100 messages of the thread, returned ascending.
    const rows = await store.all(
      `SELECT id,sender,text,model,app_version,created_at
       FROM support_messages WHERE device_hash=?
       ORDER BY created_at DESC, id DESC LIMIT 100`, [t.device_hash]);
    rows.reverse();
    let model = t.model || '', appVersion = t.app_version || '';
    for (const r of rows) { // fall back to latest message metadata
      if (r.model) model = model || r.model;
      if (r.app_version) appVersion = appVersion || r.app_version;
    }
    out.push({ deviceHash: t.device_hash, model, appVersion,
      unread: Number(t.unread || 0), lastAt: Number(t.last_at),
      messages: rows.map(r => ({ id: Number(r.id), sender: r.sender,
        text: r.text, createdAt: Number(r.created_at) })) });
  }
  return okRes({ threads: out });
}
async function adminSupportReply(body) {
  const dev = String(body.deviceHash || '');
  if (!validDevice(dev)) return errRes(400, 'invalid_device');
  const text = supportText(body.text);
  if (!text) return errRes(400, 'invalid_text');
  const row = await store.get(
    `INSERT INTO support_messages(device_hash,sender,text,model,app_version,read_by_user,read_by_admin,created_at)
     VALUES(?,'admin',?,NULL,NULL,0,1,?) RETURNING id`,
    [dev, text, Date.now()]);
  await store.run(
    `UPDATE support_messages SET read_by_admin=1
     WHERE device_hash=? AND sender='user'`, [dev]);
  return okRes({ id: Number(row.id) });
}
async function adminCreateCoupon(body) {
  const discountPct = +body.discountPct;
  if (!isInt(discountPct, 1, 90)) return errRes(400, 'invalid_discount');
  const maxUses = +body.maxUses;
  if (!isInt(maxUses, 1, 100000)) return errRes(400, 'invalid_max_uses');
  const expiresDays = body.expiresDays == null ? 0 : +body.expiresDays;
  if (!isInt(expiresDays, 0, 3650))
    return errRes(400, 'invalid_expires_days');
  const expiresAt = expiresDays ? Date.now() + expiresDays * DAY_MS : null;
  const custom = body.code != null &&
    !(typeof body.code === 'string' && body.code.trim() === '');
  if (custom && !COUPON_RE.test(normCouponCode(body.code)))
    return errRes(400, 'invalid_code');
  const genCode = () => {
    let s = 'SAVE-';
    const bytes = crypto.randomBytes(6);
    for (let i = 0; i < 6; i++)
      s += KEY_ALPHABET[bytes[i] % KEY_ALPHABET.length];
    return s;
  };
  for (let tries = 0; tries < 20; tries++) {
    const code = custom ? normCouponCode(body.code) : genCode();
    try {
      const row = await store.get(
        `INSERT INTO coupons(code_hash,code_prefix,discount_pct,max_uses,used_count,expires_at,active,created_at)
         VALUES(?,?,?,?,0,?,1,?) RETURNING id`,
        [hashKey(code), code.slice(0, 9), discountPct, maxUses,
         expiresAt, Date.now()]);
      return okRes({ id: Number(row.id), code, discountPct, maxUses,
        expiresAt });
    } catch (e) {
      if (!isUniqueErr(e)) throw e;
      if (custom) return errRes(409, 'coupon_exists');
      // generated code collided: retry with a fresh one
    }
  }
  return errRes(500, 'coupon_failed');
}
async function adminListCoupons() {
  const rows = await store.all(
    `SELECT id,code_prefix,discount_pct,max_uses,used_count,expires_at,
       active,created_at FROM coupons
     ORDER BY created_at DESC, id DESC LIMIT 200`);
  return okRes({ coupons: rows.map(r => ({ id: Number(r.id),
    prefix: r.code_prefix, discountPct: Number(r.discount_pct),
    maxUses: Number(r.max_uses), usedCount: Number(r.used_count),
    expiresAt: num(r.expires_at), active: !!Number(r.active),
    createdAt: Number(r.created_at) })) });
}
async function adminDisableCoupon(body) {
  const id = +body.id;
  if (!isInt(id, 1, Number.MAX_SAFE_INTEGER))
    return errRes(400, 'invalid_id');
  const changed = await store.run(
    'UPDATE coupons SET active=0 WHERE id=?', [id]);
  return changed ? okRes({}) : errRes(404, 'not_found');
}
async function adminDailyStats() {
  // Last 14 Asia/Yangon (+6:30) days incl. today, zero-filled,
  // oldest first. Yangon has no DST, so a fixed offset is exact.
  const OFFSET = (6 * 60 + 30) * 60000;
  const shifted = new Date(Date.now() + OFFSET);
  const todayStart = Date.UTC(shifted.getUTCFullYear(),
    shifted.getUTCMonth(), shifted.getUTCDate()) - OFFSET;
  const start0 = todayStart - 13 * DAY_MS, end = todayStart + DAY_MS;
  const days = [];
  for (let i = 0; i < 14; i++) {
    const d = new Date(start0 + i * DAY_MS + OFFSET);
    const pad = n => String(n).padStart(2, '0');
    days.push({ date: d.getUTCFullYear() + '-' +
      pad(d.getUTCMonth() + 1) + '-' + pad(d.getUTCDate()),
      revenue: 0, newDevices: 0, submissions: 0 });
  }
  const bucket = t => Math.floor((Number(t) - start0) / DAY_MS);
  const rev = await store.all(
    `SELECT decided_at, amount FROM submissions
     WHERE status='approved' AND decided_at>=? AND decided_at<?`,
    [start0, end]);
  for (const r of rev) days[bucket(r.decided_at)].revenue +=
    Number(r.amount);
  const devs = await store.all(
    `SELECT first_seen FROM devices
     WHERE first_seen>=? AND first_seen<?`, [start0, end]);
  for (const r of devs) days[bucket(r.first_seen)].newDevices++;
  const subs = await store.all(
    `SELECT created_at FROM submissions
     WHERE created_at>=? AND created_at<?`, [start0, end]);
  for (const r of subs) days[bucket(r.created_at)].submissions++;
  return okRes({ days });
}
async function adminPending() {
  const latest = await store.get(
    'SELECT MAX(id) c FROM submissions');
  return okRes({
    pendingSubmissions: await count(
      "SELECT COUNT(*) c FROM submissions WHERE status='pending'"),
    unreadSupport: await count(
      `SELECT COUNT(*) c FROM support_messages
       WHERE sender='user' AND read_by_admin=0`),
    latestSubmissionId: latest && latest.c != null
      ? Number(latest.c) : 0,
  });
}

// Admin dispatch: every action (incl. unauthorized) is audited.
async function adminRoute(method, path, body, ip) {
  const seg = path.split('/').filter(Boolean); // api, admin, ...
  const name = seg.slice(2)
    .map(s => /^\d+$/.test(s) || s.length >= 16 ? 'id' : s)
    .join('_') || 'admin';
  const detail = seg.length > 3 ? seg[3] : null;
  let r;
  const m = (meth, re) => method === meth && re.test(path);
  let mm;
  if (m('GET', /^\/api\/admin\/overview$/)) r = await adminOverview();
  else if (m('GET', /^\/api\/admin\/submissions$/)) {
    const rows = await store.all(
      `SELECT id,device_hash,last6,amount,months,days,method,status,
         created_at,decided_at,
         CASE WHEN receipt IS NULL THEN 0 ELSE 1 END has_receipt
       FROM submissions ORDER BY created_at DESC, id DESC LIMIT 100`);
    r = okRes({ submissions: rows.map(subRow) });
  } else if ((mm = path.match(
      /^\/api\/admin\/submissions\/(\d+)\/receipt$/)) && method === 'GET') {
    const row = await store.get(
      'SELECT receipt FROM submissions WHERE id=?', [+mm[1]]);
    r = row && row.receipt && row.receipt.length
      ? { status: 200, image: Buffer.from(row.receipt) }
      : errRes(404, 'not_found');
  } else if ((mm = path.match(
      /^\/api\/admin\/submissions\/(\d+)\/(approve|reject)$/)) &&
      method === 'POST') {
    r = await decideSubmission(+mm[1], mm[2] === 'approve');
  } else if (m('GET', /^\/api\/admin\/codes$/)) {
    const rows = await store.all(
      `SELECT l.key_prefix, l.type, l.status, l.max_devices,
         l.expires_at, l.created_at,
         (SELECT COUNT(*) FROM activations a
          WHERE a.license_id=l.id) used
       FROM licenses l ORDER BY l.created_at DESC, l.id DESC LIMIT 200`);
    r = okRes({ codes: rows.map(x => ({ prefix: x.key_prefix,
      type: x.type, status: x.status,
      maxDevices: Number(x.max_devices), used: Number(x.used),
      expiresAt: num(x.expires_at), createdAt: Number(x.created_at) })) });
  } else if ((mm = path.match(
      /^\/api\/admin\/codes\/([^/]+)\/revoke$/)) && method === 'POST') {
    const prefix = decodeURIComponent(mm[1]).toUpperCase();
    const changed = await store.run(
      "UPDATE licenses SET status='revoked' WHERE key_prefix=?", [prefix]);
    r = changed ? okRes({ prefix, revoked: changed })
      : errRes(404, 'not_found');
  } else if ((mm = path.match(
      /^\/api\/admin\/codes\/([^/]+)\/devices$/)) && method === 'GET') {
    const prefix = decodeURIComponent(mm[1]).toUpperCase();
    const rows = await store.all(
      `SELECT a.device_hash, a.app_version, a.activated_at,
         a.last_verified_at, d.model, d.app_version dev_version
       FROM activations a JOIN licenses l ON l.id=a.license_id
       LEFT JOIN devices d ON d.device_hash=a.device_hash
       WHERE l.key_prefix=? ORDER BY a.activated_at DESC LIMIT 200`,
      [prefix]);
    r = okRes({ devices: rows.map(x => ({ deviceHash: x.device_hash,
      model: x.model || '',
      appVersion: x.dev_version || x.app_version || '',
      activatedAt: Number(x.activated_at),
      lastVerifiedAt: num(x.last_verified_at) })) });
  } else if (m('GET', /^\/api\/admin\/devices$/)) {
    const rows = await store.all(
      'SELECT * FROM devices ORDER BY last_seen DESC LIMIT 200');
    r = okRes({ devices: rows.map(x => ({ deviceHash: x.device_hash,
      model: x.model || '', appVersion: x.app_version || '',
      firstSeen: Number(x.first_seen), lastSeen: Number(x.last_seen),
      banned: !!Number(x.banned), vipUntil: Number(x.vip_until || 0) })) });
  } else if ((mm = path.match(
      /^\/api\/admin\/devices\/([^/]+)\/(ban|unban|reset-free|vip)$/)) &&
      method === 'POST') {
    const dev = decodeURIComponent(mm[1]), action = mm[2];
    if (!validDevice(dev)) r = errRes(400, 'invalid_device');
    else if (action === 'ban' || action === 'unban') {
      await registerDevice(dev);
      await store.run('UPDATE devices SET banned=? WHERE device_hash=?',
        [action === 'ban' ? 1 : 0, dev]);
      r = okRes({ deviceHash: dev, banned: action === 'ban' });
    } else if (action === 'reset-free') {
      const changed = await store.run(
        'DELETE FROM free_redemptions WHERE device_hash=?', [dev]);
      r = okRes({ deviceHash: dev, reset: changed > 0 });
    } else { // vip {days: delta, may be negative}
      const days = +body.days;
      if (!isInt(days, -3650, 3650) || days === 0)
        r = errRes(400, 'invalid_days');
      else {
        const vipUntil = await adjustVip(dev, days);
        r = okRes({ deviceHash: dev, vipUntil,
          vipDaysLeft: vipDaysLeft(vipUntil) });
      }
    }
  } else if (m('POST', /^\/api\/admin\/gift$/)) {
    const days = +body.days;
    if (!isInt(days, -3650, 3650) || days === 0)
      r = errRes(400, 'invalid_days');
    else {
      const now = Date.now();
      const changed = days > 0
        ? await store.run(
          `UPDATE devices SET vip_until=
             (CASE WHEN vip_until>? THEN vip_until ELSE ? END)+?`,
          [now, now, days * DAY_MS])
        : await store.run(
          'UPDATE devices SET vip_until=vip_until+?', [days * DAY_MS]);
      r = okRes({ count: changed, days });
    }
  } else if (m('POST', /^\/api\/admin\/config$/)) r = await adminConfig(body);
  else if (m('POST', /^\/api\/admin\/broadcast$/)) {
    const text = str(body.text, 500);
    const cur = await publicConfig();
    const broadcastId = cur.broadcastId + 1; // increments even on clear
    await setConfig({ broadcastId, broadcastText: text });
    r = okRes({ broadcastId, broadcastText: text });
  } else if (m('POST', /^\/api\/admin\/announcement$/)) {
    const title = str(body.title, 200), text = str(body.text, 2000);
    let image; // undefined = keep, null = clear (imageBase64:"")
    if (body.imageBase64 !== undefined) {
      image = decodeImage(body.imageBase64, 800 * 1024);
      if (image === 'too_large') r = errRes(413, 'image_too_large');
      else if (image === 'invalid') r = errRes(400, 'invalid_image');
    }
    if (!r) {
      const ann = await announcement();
      const keep = ann && ann.image ? Buffer.from(ann.image) : null;
      await store.run(
        `INSERT INTO announcements(id,title,text,image,updated_at)
         VALUES(1,?,?,?,?)
         ON CONFLICT(id) DO UPDATE SET title=excluded.title,
           text=excluded.text, image=excluded.image,
           updated_at=excluded.updated_at`,
        [title, text, image === undefined ? keep : image, Date.now()]);
      await setConfig({});
      r = okRes({ config: await publicConfig() });
    }
  } else if (m('POST', /^\/api\/admin\/qr$/)) {
    const image = decodeImage(body.imageBase64, 800 * 1024);
    if (image === 'too_large') r = errRes(413, 'image_too_large');
    else if (image === 'invalid') r = errRes(400, 'invalid_image');
    else {
      await setConfig({ qrImage: image ? image.toString('base64') : '' });
      r = okRes({ config: await publicConfig() });
    }
  } else if (m('GET', /^\/api\/admin\/errors$/)) {
    const rows = await store.all(
      'SELECT * FROM errors ORDER BY created_at DESC, id DESC LIMIT 100');
    r = okRes({ errors: rows.map(x => ({ id: Number(x.id),
      deviceHash: x.device_hash || '', appVersion: x.app_version || '',
      model: x.model || '', summary: x.summary || '',
      createdAt: Number(x.created_at) })) });
  } else if (m('GET', /^\/api\/admin\/audit$/)) {
    const rows = await store.all(
      'SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100');
    r = okRes({ audit: rows.map(auditRow) });
  } else if (m('GET', /^\/api\/admin\/backup$/)) r = await adminBackup();
  else if (m('GET', /^\/api\/admin\/support$/))
    r = await adminSupportThreads();
  else if (m('POST', /^\/api\/admin\/support\/reply$/))
    r = await adminSupportReply(body);
  else if (m('POST', /^\/api\/admin\/coupons$/))
    r = await adminCreateCoupon(body);
  else if (m('GET', /^\/api\/admin\/coupons$/))
    r = await adminListCoupons();
  else if (m('POST', /^\/api\/admin\/coupons\/disable$/))
    r = await adminDisableCoupon(body);
  else if (m('GET', /^\/api\/admin\/stats\/daily$/))
    r = await adminDailyStats();
  else if (m('GET', /^\/api\/admin\/pending$/)) r = await adminPending();
  else if (m('GET', /^\/api\/admin\/ads\/hidden$/))
    r = okRes({ hidden: await hiddenAdIds() });
  else if (m('POST', /^\/api\/admin\/ads\/hidden$/))
    r = await hideAd(body);
  else if ((mm = path.match(
      /^\/api\/admin\/ads\/hidden\/(.+)$/)) && method === 'DELETE')
    r = await unhideAd(decodeURIComponent(mm[1]));
  else r = errRes(404, 'not_found');
  await audit('admin_' + name,
    detail && /^(FREE|MAXA)-/.test(detail) ? detail : null,
    null, ip, r.status < 400,
    r.status < 400 ? (detail || 'ok') : r.body.error);
  return r;
}

function readBody(req) {
  return new Promise((res, rej) => {
    let s = '', big = false;
    req.on('data', c => {
      s += c;
      // 800KB image as base64 is ~1.07MB; cap a little above that.
      if (s.length > 1500000) { big = true; s = ''; }
    });
    req.on('end', () => {
      if (big) return rej(Object.assign(new Error('big'), { status: 413 }));
      try { res(JSON.parse(s || '{}')); }
      catch { rej(Object.assign(new Error('json'), { status: 400 })); }
    });
    req.on('error', rej);
  });
}
const server = http.createServer(async (req, res) => {
  const send = (status, body) => { res.writeHead(status,
    { 'Content-Type': 'application/json' }); res.end(JSON.stringify(body)); };
  const sendImage = buf => { res.writeHead(200,
    { 'Content-Type': 'image/jpeg', 'Cache-Control': 'no-cache' });
    res.end(buf); };
  const ip = req.headers['x-forwarded-for']?.split(',')[0].trim()
    || req.socket.remoteAddress || '';
  const url = new URL(req.url || '/', 'http://localhost');
  const path = url.pathname;
  try {
    if (req.method === 'GET' && path === '/health') {
      // db field lets the admin confirm DATABASE_URL took effect.
      try {
        await ready(); await store.ping();
        return send(200, { ok: true, db: DB_KIND,
          uptimeSec: uptimeSec(), version: VERSION });
      } catch (e) {
        console.error('health db check failed:', e.message);
        return send(500, { ok: false, db: DB_KIND, error: 'db_unavailable',
          uptimeSec: uptimeSec(), version: VERSION });
      }
    }
    await ready();
    if (req.method === 'GET' && path === '/api/support/messages') {
      const r = await supportMessages(
        url.searchParams.get('deviceHash'), ip);
      return send(r.status, r.body);
    }
    if (req.method === 'GET' && path === '/api/config')
      return send(200, { ok: true, config: await publicConfig() });
    if (req.method === 'GET' && path === '/api/ads/hidden')
      return send(200, { ok: true, hidden: await hiddenAdIds() });
    if (req.method === 'GET' && path === '/api/config/qr') {
      const m = await configMap();
      return m.qrImage
        ? sendImage(Buffer.from(m.qrImage, 'base64'))
        : send(404, { ok: false, error: 'not_found' });
    }
    if (req.method === 'GET' && path === '/api/announcement/image') {
      const ann = await announcement();
      return ann && ann.image && ann.image.length
        ? sendImage(Buffer.from(ann.image))
        : send(404, { ok: false, error: 'not_found' });
    }
    if (req.method === 'POST' &&
        (!path.startsWith('/api/admin/') || path === '/api/admin/issue')) {
      const body = await readBody(req);
      if (path === '/api/license/activate') {
        const r = await activate(body, ip);
        return send(r.status, r.body);
      }
      if (path === '/api/license/verify') {
        const r = await verify(body, ip);
        return send(r.status, r.body);
      }
      if (path === '/api/device/check') {
        const r = await deviceCheck(body, ip);
        return send(r.status, r.body);
      }
      if (path === '/api/submissions') {
        const r = await submitPayment(body, ip);
        return send(r.status, r.body);
      }
      if (path === '/api/errors') {
        const r = await reportError(body, ip);
        return send(r.status, r.body);
      }
      if (path === '/api/support/message') {
        const r = await supportMessage(body, ip);
        return send(r.status, r.body);
      }
      if (path === '/api/support/read') {
        const r = await supportRead(body, ip);
        return send(r.status, r.body);
      }
      if (path === '/api/coupon/validate') {
        const r = await couponValidate(body, ip);
        return send(r.status, r.body);
      }
      if (path === '/api/trial/claim') {
        const r = await trialClaim(body, ip);
        return send(r.status, r.body);
      }
      if (path === '/api/admin/issue') {
        const r = await issue(body, ip, req.headers['x-admin-secret']);
        return send(r.status, r.body);
      }
    }
    if (path.startsWith('/api/admin/')) {
      if (!adminOk(req.headers['x-admin-secret'])) {
        await audit('admin_unauthorized', null, null, ip, false, path);
        return send(401, { ok: false, error: 'unauthorized' });
      }
      const body = req.method === 'POST' ? await readBody(req) : {};
      const r = await adminRoute(req.method, path, body, ip);
      return r.image ? sendImage(r.image) : send(r.status, r.body);
    }
    send(404, { ok: false, error: 'not_found' });
  } catch (e) {
    console.error('request failed:', e.message);
    send(e.status || 500,
      { ok: false, error: e.status === 413 ? 'too_large'
        : e.status === 400 ? 'invalid_json' : 'server_error' });
  }
});
if (require.main === module) {
  ready()
    .then(() => console.log('license server db ready (' + DB_KIND + ')'))
    .catch(e => console.error('db init failed, will retry:', e.message));
  server.listen(PORT, () => console.log('license server on :' + PORT));
}
module.exports = { server, store, ready, DB_KIND, hashKey, prefixOf, SECRET,
  VERSION };
