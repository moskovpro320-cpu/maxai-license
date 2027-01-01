# Max Ai License Server

Node built-ins only (`node:sqlite`, `http`, `crypto`) — no npm install.
Requires Node ≥ 22.5 (for `node:sqlite`).

## Setup
```bash
cd license-server
cp .env.example .env   # set LICENSE_SECRET to a long random string
export $(grep -v '^#' .env | xargs)
node server.js         # listens on $PORT (default 8787)
```
Put it behind HTTPS (Caddy/nginx/Cloudflare Tunnel) before real use —
the app should only talk to an `https://` URL.

## Generate keys / admin
```bash
node admin.js free            # FREE-XXXXXX, 1 device, no expiry
node admin.js paid 30         # MAXA-XXXXXX, 1 device, 30 days
node admin.js paid 365 2      # paid, 365 days, 2 devices
node admin.js reset <deviceHash>   # unbind device (+ free redemption)
node admin.js revoke <KEY>
```
Keys are stored only as HMAC-SHA256 hashes (`key_hash`) + prefix.

## API
`POST /api/license/activate` `{licenseKey, deviceHash, appVersion, platform}`
→ `{ok:true, token, type, expiresAt}` or `{ok:false, error}` where error ∈
`invalid_key | free_already_used | device_limit_reached | key_revoked |
key_expired | rate_limited`.

`POST /api/license/verify` `{token, deviceHash}` → same shape.
Token is HMAC-signed, bound to the device hash, `TOKEN_TTL_DAYS` lifetime.
Rate limited per IP **and** per deviceHash (`RATE_MAX`/`RATE_WINDOW_MS`).
Every attempt is written to `audit_logs`. FREE-once-per-device is enforced
atomically (`BEGIN IMMEDIATE` + `free_redemptions` primary key).

Tables: `licenses`, `activations`, `free_redemptions`, `audit_logs`
(schema auto-created in `server.js`).

## Tests
```bash
node --test test/license.test.js
```
3 cases: valid paid key (+verify, 2nd device blocked), duplicate FREE on
same device → `free_already_used`, invalid key → `invalid_key`.

## Client (Max Ai)
Admin sets the server URL in Settings (empty = local fallback gate).
App sends a salted SHA-256 device hash (never raw ANDROID_ID), stores the
token in app-private prefs, and allows a 7-day offline grace after the
last successful verify.
