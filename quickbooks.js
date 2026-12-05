// Wrenqo QuickBooks Online — OAuth + two-way sync (server module).
//
// Connects a shop's own QuickBooks Online account so invoices and
// customers sync both ways (Phase T, sandbox only — see qb_sync.js).
// The OAuth flow, the token refresh and the invoice mapping are real;
// the sync engine below pushes local customers/invoices to QuickBooks
// and pulls QuickBooks changes back into the synced records, with
// duplicate detection before every push and a visible sync log.
//
//   GET  /api/quickbooks/connect        (Bearer) -> 302 to Intuit's
//                          authorization page (needs QB_CLIENT_ID +
//                          QB_REDIRECT_URI env vars, else 503
//                          'QuickBooks not configured')
//   GET  /api/quickbooks/callback       (Intuit redirects here with
//                          ?code=...&realmId=...&state=...) -> exchanges
//                          the code for tokens (QB_CLIENT_SECRET) and
//                          stores them business-scoped in qb_tokens;
//                          without the env vars or a database it
//                          answers 503
//   GET  /api/quickbooks/status         (Bearer) -> { ok, connected }
//   POST /api/quickbooks/disconnect     (Bearer, owner-only) -> revokes
//                          the tokens at Intuit (best-effort), deletes
//                          the stored qb_tokens row, and turns sync off
//   POST /api/quickbooks/export-invoice (Bearer) { invoice } -> the
//                          invoice mapped to QuickBooks Online's
//                          invoice shape. MAPPING ONLY — nothing is
//                          sent to Intuit.
//   GET  /api/quickbooks/sync-settings  (Bearer, owner/dispatcher) ->
//                          the business's sync settings (enabled, what
//                          syncs, direction, conflict rule, last sync)
//   POST /api/quickbooks/sync-settings  (Bearer, owner-only) -> save
//                          the sync settings (validated)
//   POST /api/quickbooks/sync           (Bearer, owner-only) -> run one
//                          sync: customers first, invoices second
//   GET  /api/quickbooks/sync-log       (Bearer, owner/dispatcher) ->
//                          the recent sync log (last 50 rows)
//   POST /api/quickbooks/sync/stop      (Bearer, owner-only) -> turn
//                          sync off. Tokens stay, local data is
//                          untouched, and nothing syncs until the
//                          owner turns it back on.
//
// The mapping reuses the app's QuickBooks-format CSV export
// (lib/services.dart ExportService.exportForQuickBooks) as the source
// of truth: one line per line item, tax as its own row, drafts skipped.
// QBO shape: CustomerRef / DocNumber / TxnDate / DueDate / Line[] of
// SalesItemLineDetail + TxnTaxDetail for the tax.
//
// SECURITY (P1 §18): OAuth tokens are stored ENCRYPTED in qb_tokens
// (AES-256-GCM, key from env QB_TOKEN_KEY — base64 of 32 bytes). A
// token write is refused, never stored in plaintext, when the key is
// missing or malformed (the connect is refused with 503 and the
// failure is logged loudly). Rows written before encryption carry
// plaintext and are re-encrypted in place on first use after the key
// exists (lazy migration); realm_id is not a secret and stays plain.
//
// Env vars (Railway; the user creates them in the Intuit developer
// portal — see QB_SETUP.md):
//   QB_CLIENT_ID, QB_CLIENT_SECRET, QB_REDIRECT_URI
//   (redirect URI must be exactly https://wrenqo.com/api/quickbooks/callback)
//   QB_TOKEN_KEY (AES-256-GCM key for token encryption at rest;
//   base64 of 32 random bytes — required, see SECURITY above)
//
// Usage:
//   const qb = require('./quickbooks.js');
//   const qbHandler = qb.registerQuickBooksRoutes({ pool, verifyAuthToken, authKey });
//   // pool may be null (status answers {connected:false}; connect and
//   // callback answer 503 'QuickBooks storage unavailable').
//   // authKey is the token-signing key string (server.js authKey()).
//   if (qb.isQuickBooksRoute(req.method, urlPath)) { ... }
'use strict';

const crypto = require('crypto');
// Phase T: mapping + reconciliation + the QuickBooks API client
// (sandbox only). quickbooks.js keeps the OAuth flow, the token
// handling and the sync engine that drives this module.
const qbSync = require('./qb_sync.js');

// P1 §18 — token encryption at rest (AES-256-GCM). One factory, used
// by both token modules (each with its own env var). Format:
// 'enc1:' + base64(iv[12] || authTag[16] || ciphertext). The 'enc1:'
// prefix marks an encrypted row; a value without it is a legacy
// plaintext row (written before encryption) — decrypt() returns it
// as-is so old rows keep working, and callers re-encrypt them in
// place on first use. encrypt() returns null when the key is missing
// or malformed, and callers MUST refuse the write then — never store
// plaintext. Exported for tests.
function createTokenCrypto(envVarName) {
  let warned = false;
  function warnOnce(msg) {
    if (!warned) {
      warned = true;
      console.error(msg);
    }
  }
  // The raw 32-byte key, or null. Reads process.env on every call so
  // a key added without a restart is still picked up.
  function key() {
    const b64 = String(process.env[envVarName] || '').trim();
    if (!b64) {
      warnOnce('TOKEN ENCRYPTION NOT CONFIGURED: ' + envVarName + ' is missing — token writes will be refused, never stored in plaintext.');
      return null;
    }
    let buf = null;
    try {
      buf = Buffer.from(b64, 'base64');
    } catch (e) {
      buf = null;
    }
    if (!buf || buf.length !== 32 || buf.toString('base64') !== b64) {
      warnOnce('TOKEN ENCRYPTION MISCONFIGURED: ' + envVarName + ' must be base64 of exactly 32 bytes — token writes will be refused, never stored in plaintext.');
      return null;
    }
    return buf;
  }
  function isLegacy(stored) {
    return typeof stored !== 'string' || !stored.startsWith('enc1:');
  }
  function encrypt(plain) {
    const k = key();
    if (!k) return null;
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', k, iv);
    const ct = Buffer.concat([cipher.update(String(plain), 'utf8'), cipher.final()]);
    return 'enc1:' + Buffer.concat([iv, cipher.getAuthTag(), ct]).toString('base64');
  }
  // Plaintext string, or null when the value cannot be used (an
  // encrypted row with no/invalid key, or a tampered/corrupt row).
  // A legacy plaintext row decrypts to itself — the caller migrates it.
  function decrypt(stored) {
    if (typeof stored !== 'string' || !stored) return null;
    if (isLegacy(stored)) return stored;
    const k = key();
    if (!k) return null;
    let buf = null;
    try {
      buf = Buffer.from(stored.slice(5), 'base64');
    } catch (e) {
      return null;
    }
    if (!buf || buf.length < 28) return null;
    try {
      const decipher = crypto.createDecipheriv('aes-256-gcm', k, buf.subarray(0, 12));
      decipher.setAuthTag(buf.subarray(12, 28));
      return Buffer.concat([decipher.update(buf.subarray(28)), decipher.final()]).toString('utf8');
    } catch (e) {
      return null;
    }
  }
  return { keyAvailable: () => key() !== null, isLegacy, encrypt, decrypt };
}

const qbCrypto = createTokenCrypto('QB_TOKEN_KEY');

// 64 KB is plenty for one invoice JSON; the app's invoices are small.
const MAX_BODY_BYTES = 64 * 1024;
const STATE_TTL_MS = 10 * 60 * 1000;
const QB_AUTHORIZE_URL = 'https://appcenter.intuit.com/connect/oauth2';
const QB_TOKEN_URL = 'https://oauth.platform.intuit.com/oauth2/v1/tokens/bearer';
const QB_SCOPE = 'com.intuit.quickbooks.accounting';

const QB_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS qb_tokens (
  business_id        TEXT PRIMARY KEY,
  realm_id           TEXT NOT NULL DEFAULT '',
  access_token       TEXT NOT NULL,
  refresh_token      TEXT NOT NULL,
  expires_at         TIMESTAMPTZ NOT NULL,
  refresh_expires_at TIMESTAMPTZ,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Phase T: the durable dedupe. One row per local record that has a
-- QuickBooks counterpart, so a sync run never creates a second
-- customer or invoice for the same record. local_updated_at /
-- qb_updated_at are the versions last synced, so a run can tell
-- "unchanged since last sync" from "changed on one side".
CREATE TABLE IF NOT EXISTS qb_links (
  business_id      TEXT NOT NULL,
  entity           TEXT NOT NULL,
  local_id         TEXT NOT NULL,
  qb_id            TEXT NOT NULL,
  local_updated_at TIMESTAMPTZ,
  qb_updated_at    TIMESTAMPTZ,
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (business_id, entity, local_id)
);
CREATE INDEX IF NOT EXISTS qb_links_qb_idx
  ON qb_links (business_id, entity, qb_id);
-- Phase T: one sync-settings row per business. Sync is OFF until the
-- owner turns it on; the conflict rule defaults to 'ask' so a sync
-- never silently overwrites a record both sides changed.
CREATE TABLE IF NOT EXISTS qb_sync_settings (
  business_id       TEXT PRIMARY KEY,
  enabled           BOOLEAN NOT NULL DEFAULT FALSE,
  sync_customers    BOOLEAN NOT NULL DEFAULT TRUE,
  sync_invoices     BOOLEAN NOT NULL DEFAULT TRUE,
  direction         TEXT NOT NULL DEFAULT 'both',
  conflict_rule     TEXT NOT NULL DEFAULT 'ask',
  last_sync_at      TIMESTAMPTZ,
  last_sync_summary TEXT,
  updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Phase T: the visible sync log, one row per event (push, pull, link,
-- skip, conflict, error). Kept to the newest 200 rows per business.
CREATE TABLE IF NOT EXISTS qb_sync_log (
  id          BIGSERIAL PRIMARY KEY,
  business_id TEXT NOT NULL,
  kind        TEXT NOT NULL DEFAULT 'sync',
  entity      TEXT NOT NULL DEFAULT '',
  local_id    TEXT NOT NULL DEFAULT '',
  qb_id       TEXT NOT NULL DEFAULT '',
  action      TEXT NOT NULL DEFAULT '',
  status      TEXT NOT NULL DEFAULT '',
  detail      TEXT NOT NULL DEFAULT '',
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS qb_sync_log_business_idx
  ON qb_sync_log (business_id, created_at DESC);
`;

// ------------------------------------------------------------ http helpers
// Mirrors sync.js / portal.js conventions: JSON responses, a byte-capped
// body read, and a 400 on unparseable JSON instead of a silent {}.

function jsonRes(res, status, obj) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(obj));
}

function htmlRes(res, status, html) {
  res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(html);
}

function readBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', (chunk) => {
      body += chunk;
      if (body.length > maxBytes) {
        req.destroy();
        reject(new Error('body too large'));
      }
    });
    req.on('end', () => resolve(body));
    req.on('error', reject);
  });
}

async function readJsonBody(req, res) {
  let raw = '';
  try {
    raw = await readBody(req, MAX_BODY_BYTES);
  } catch (e) {
    jsonRes(res, 400, { ok: false, error: 'body too large' });
    return null;
  }
  try {
    return JSON.parse(raw || '{}');
  } catch (e) {
    jsonRes(res, 400, { ok: false, error: 'invalid JSON' });
    return null;
  }
}

function bearerToken(req) {
  const header = String((req.headers && req.headers.authorization) || '');
  return header.startsWith('Bearer ') ? header.slice(7) : '';
}

function escapeHtml(value) {
  return String(value || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function isDbFailure(err) {
  const code = String((err && err.code) || '');
  return (
    code.startsWith('08') ||
    ['ECONNREFUSED', 'ECONNRESET', 'ENOTFOUND', 'ETIMEDOUT', 'EPIPE'].includes(code) ||
    /connect|connection|timeout/i.test(String((err && err.message) || ''))
  );
}

function qbPage(title, body) {
  return '<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>' +
    escapeHtml(title) + ' — Wrenqo</title></head><body style="font-family:sans-serif;max-width:560px;margin:48px auto;padding:0 16px;color:#0F2A43">' +
    '<h1>' + escapeHtml(title) + '</h1><p>' + body + '</p>' +
    '<p><a href="/">Back to wrenqo.com</a></p></body></html>';
}

// ------------------------------------------------------------- lazy schema

function schemaFirstPool(rawPool) {
  let schemaPromise = null;
  function ensureSchema() {
    if (!schemaPromise) {
      schemaPromise = rawPool.query(QB_SCHEMA_SQL).catch((e) => {
        schemaPromise = null;
        throw e;
      });
    }
    return schemaPromise;
  }
  return {
    async query(text, params) {
      await ensureSchema();
      return rawPool.query(text, params);
    },
  };
}

// ------------------------------------------------------------------ routes

function isQuickBooksRoute(method, urlPath) {
  if (method === 'GET' && urlPath === '/api/quickbooks/connect') return true;
  if (method === 'GET' && urlPath === '/api/quickbooks/callback') return true;
  if (method === 'GET' && urlPath === '/api/quickbooks/status') return true;
  if (method === 'POST' && urlPath === '/api/quickbooks/disconnect') return true;
  if (method === 'POST' && urlPath === '/api/quickbooks/export-invoice') return true;
  if (method === 'GET' && urlPath === '/api/quickbooks/sync-settings') return true;
  if (method === 'POST' && urlPath === '/api/quickbooks/sync-settings') return true;
  if (method === 'POST' && urlPath === '/api/quickbooks/sync') return true;
  if (method === 'GET' && urlPath === '/api/quickbooks/sync-log') return true;
  if (method === 'POST' && urlPath === '/api/quickbooks/sync/stop') return true;
  return false;
}

function handleQuickBooksUnavailable(req, res, urlPath) {
  return jsonRes(res, 503, { ok: false, error: 'quickbooks unavailable' });
}

function registerQuickBooksRoutes(ctx) {
  if (!ctx || typeof ctx.verifyAuthToken !== 'function') {
    throw new Error('registerQuickBooksRoutes: ctx.verifyAuthToken is required');
  }
  const verifyAuthToken = ctx.verifyAuthToken;
  // pool is optional: null means no token storage (status is false,
  // connect/callback answer 503).
  const pool = ctx.pool ? schemaFirstPool(ctx.pool) : null;
  // Phase T: the QuickBooks API client is created per sync run (see
  // runSync) so the run can count every HTTP request against its
  // budget. ctx.qboFetch is only ever set by tests (a fake fetch) —
  // in production the client uses the global fetch against the
  // sandbox host in qb_sync.js.
  const qboFetchImpl = ctx.qboFetch || undefined;
  const stateKey = String(
    ctx.authKey || process.env.AUTH_SECRET || process.env.POLAR_WEBHOOK_SECRET || ''
  );

  function qbConfigured() {
    return Boolean(String(process.env.QB_CLIENT_ID || '').trim()) &&
      Boolean(String(process.env.QB_REDIRECT_URI || '').trim());
  }

  // The caller's business id (owner-first, like portal.js), or null
  // when there is no members table to ask.
  async function businessIdForEmail(email) {
    if (!pool) return null;
    try {
      const { rows } = await pool.query(
        `SELECT business_id FROM members WHERE email = $1
          ORDER BY (role = 'owner') DESC LIMIT 1`,
        [String(email || '').toLowerCase()]
      );
      return rows.length ? rows[0].business_id : null;
    } catch (e) {
      return null; // members table may not exist until first sync
    }
  }

  // The caller's membership, technician-first like sync.js: an
  // explicit technician join wins over the caller's own business.
  // Null when there is no members table to ask. Used by the P0 §8
  // owner-only check on connect/callback.
  async function membershipForEmail(email) {
    if (!pool) return null;
    try {
      const { rows } = await pool.query(
        `SELECT business_id, role FROM members WHERE email = $1
         ORDER BY (role = 'technician') DESC LIMIT 1`,
        [String(email || '').toLowerCase()]
      );
      return rows.length
        ? { businessId: rows[0].business_id, role: rows[0].role }
        : null;
    } catch (e) {
      return null; // members table may not exist until first sync
    }
  }

  // OAuth state: signed, 10-minute, carries the email + business so
  // the callback needs no server-side session. Same HMAC shape as the
  // app's auth tokens (base64url payload + '.' + HMAC-SHA256).
  function signState(email, businessId, role) {
    if (!stateKey) return null;
    const payload = Buffer.from(JSON.stringify({
      email,
      businessId,
      role: role || 'owner',
      exp: Math.floor(Date.now() / 1000) + STATE_TTL_MS / 1000,
      nonce: crypto.randomBytes(8).toString('hex'),
    })).toString('base64url');
    const sig = crypto.createHmac('sha256', stateKey).update(payload).digest('base64url');
    return payload + '.' + sig;
  }

  function verifyState(state) {
    if (!stateKey || !state) return null;
    const dot = String(state).lastIndexOf('.');
    if (dot < 0) return null;
    const payload = String(state).slice(0, dot);
    const sig = String(state).slice(dot + 1);
    const expected = crypto.createHmac('sha256', stateKey).update(payload).digest('base64url');
    const a = Buffer.from(sig, 'utf8');
    const b = Buffer.from(expected, 'utf8');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    try {
      const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
      if (!data.email || !data.businessId || !data.role || !data.exp) return null;
      if (data.exp < Math.floor(Date.now() / 1000)) return null;
      return { email: String(data.email), businessId: String(data.businessId), role: String(data.role) };
    } catch (e) {
      return null;
    }
  }

  // 'YYYY-MM-DD' from an ISO date/datetime string; '' when unparseable.
  function isoDate(value) {
    const t = Date.parse(String(value || ''));
    if (Number.isNaN(t)) return '';
    return new Date(t).toISOString().slice(0, 10);
  }

  async function handleConnect(req, res) {
    const email = verifyAuthToken(bearerToken(req));
    if (!email) return jsonRes(res, 401, { ok: false, error: 'invalid token' });
    if (!qbConfigured()) {
      return jsonRes(res, 503, { ok: false, error: 'QuickBooks not configured' });
    }
    if (!pool) {
      return jsonRes(res, 503, { ok: false, error: 'QuickBooks storage unavailable' });
    }
    // P0 §8: connecting the shop's money apps is owner-only. A
    // technician membership wins over the caller's own business (same
    // rule as sync.js), so a tech can never link the shop's business
    // to their own QuickBooks account.
    const membership = await membershipForEmail(email);
    if (membership && membership.role === 'technician') {
      return jsonRes(res, 403, { ok: false, error: 'owner only' });
    }
    const businessId = (membership && membership.businessId) ||
      await businessIdForEmail(email);
    if (!businessId) {
      return jsonRes(res, 503, { ok: false, error: 'QuickBooks storage unavailable' });
    }
    const state = signState(email, businessId, membership ? membership.role : 'owner');
    if (!state) {
      return jsonRes(res, 503, { ok: false, error: 'QuickBooks not configured' });
    }
    const params = new URLSearchParams({
      client_id: String(process.env.QB_CLIENT_ID).trim(),
      redirect_uri: String(process.env.QB_REDIRECT_URI).trim(),
      response_type: 'code',
      scope: QB_SCOPE,
      state,
    });
    res.writeHead(302, { Location: QB_AUTHORIZE_URL + '?' + params.toString() });
    return res.end();
  }

  async function handleCallback(req, res) {
    let url;
    try {
      url = new URL(req.url, 'http://localhost');
    } catch (e) {
      return htmlRes(res, 400, qbPage('QuickBooks', 'That link looks broken — please try connecting again from the Wrenqo app.'));
    }
    const code = String(url.searchParams.get('code') || '');
    const realmId = String(url.searchParams.get('realmId') || '');
    const state = String(url.searchParams.get('state') || '');
    if (!code || !realmId) {
      return htmlRes(res, 400, qbPage('QuickBooks not connected', 'Intuit did not return a code. Please try connecting again from the Wrenqo app.'));
    }
    const verified = verifyState(state);
    if (!verified) {
      return htmlRes(res, 400, qbPage('QuickBooks not connected', 'That sign-in link expired or is not valid. Please try connecting again from the Wrenqo app.'));
    }
    // P0 §8: the state was signed at connect time by an owner, but a
    // replayed state — or a role that changed to technician since —
    // must never link a tech's account to the shop. Re-check the live
    // membership too; either check failing refuses the connection.
    if (verified.role !== 'owner') {
      return htmlRes(res, 403, qbPage('QuickBooks not connected', 'Only the business owner can connect QuickBooks. Please ask the shop owner to connect it.'));
    }
    const liveMembership = await membershipForEmail(verified.email);
    if (liveMembership && liveMembership.role === 'technician') {
      return htmlRes(res, 403, qbPage('QuickBooks not connected', 'Only the business owner can connect QuickBooks. Please ask the shop owner to connect it.'));
    }
    if (!qbConfigured() || !String(process.env.QB_CLIENT_SECRET || '').trim()) {
      return htmlRes(res, 503, qbPage('QuickBooks not configured', 'The QuickBooks connection is not set up on the server yet.'));
    }
    if (!pool) {
      return htmlRes(res, 503, qbPage('QuickBooks not available', 'The QuickBooks connection storage is not reachable right now. Please try again later.'));
    }
    // P1 §18: refuse the connect before exchanging the code when the
    // encryption key is missing — the auth code is single-use, so
    // exchanging it and then refusing to store the tokens would burn
    // the sign-in for nothing.
    if (!qbCrypto.keyAvailable()) {
      console.error('quickbooks connect refused: QB_TOKEN_KEY is missing or malformed — token encryption is required');
      return htmlRes(res, 503, qbPage('QuickBooks not configured', 'Token encryption is not set up on the server yet. Please try again later.'));
    }
    // Exchange the authorization code for tokens (10 s cap, like the
    // server's other outbound calls).
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    let tokenData = null;
    try {
      const basic = Buffer.from(
        String(process.env.QB_CLIENT_ID).trim() + ':' + String(process.env.QB_CLIENT_SECRET).trim()
      ).toString('base64');
      const tokenRes = await fetch(QB_TOKEN_URL, {
        method: 'POST',
        headers: {
          Authorization: 'Basic ' + basic,
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
        },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code,
          redirect_uri: String(process.env.QB_REDIRECT_URI).trim(),
        }).toString(),
        signal: controller.signal,
      });
      if (!tokenRes.ok) {
        console.error('quickbooks token exchange failed', tokenRes.status);
        return htmlRes(res, 502, qbPage('QuickBooks not connected', 'Intuit refused the sign-in. Please try connecting again from the Wrenqo app.'));
      }
      tokenData = await tokenRes.json();
    } catch (e) {
      console.error('quickbooks token exchange error', e.message);
      return htmlRes(res, 502, qbPage('QuickBooks not connected', 'Intuit could not be reached. Please try connecting again from the Wrenqo app.'));
    } finally {
      clearTimeout(timer);
    }
    if (!tokenData || !tokenData.access_token || !tokenData.refresh_token) {
      return htmlRes(res, 502, qbPage('QuickBooks not connected', 'Intuit returned an incomplete sign-in. Please try connecting again from the Wrenqo app.'));
    }
    const now = Date.now();
    const expiresAt = new Date(now + Number(tokenData.expires_in || 3600) * 1000).toISOString();
    const refreshExpiresAt = tokenData.x_refresh_token_expires_in
      ? new Date(now + Number(tokenData.x_refresh_token_expires_in) * 1000).toISOString()
      : null;
    // P1 §18: tokens are stored encrypted, never plaintext. A missing
    // key refuses the write — the tokens are never written raw.
    const encAccess = qbCrypto.encrypt(String(tokenData.access_token));
    const encRefresh = qbCrypto.encrypt(String(tokenData.refresh_token));
    if (!encAccess || !encRefresh) {
      console.error('quickbooks callback refused to store tokens: QB_TOKEN_KEY is missing or malformed');
      return htmlRes(res, 503, qbPage('QuickBooks not configured', 'Token encryption is not set up on the server yet. Please try connecting again later.'));
    }
    try {
      await pool.query(
        `INSERT INTO qb_tokens (business_id, realm_id, access_token, refresh_token, expires_at, refresh_expires_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, now())
         ON CONFLICT (business_id) DO UPDATE SET
           realm_id = EXCLUDED.realm_id,
           access_token = EXCLUDED.access_token,
           refresh_token = EXCLUDED.refresh_token,
           expires_at = EXCLUDED.expires_at,
           refresh_expires_at = EXCLUDED.refresh_expires_at,
           updated_at = now()`,
        [verified.businessId, realmId, encAccess, encRefresh, expiresAt, refreshExpiresAt]
      );
    } catch (e) {
      if (isDbFailure(e)) {
        return htmlRes(res, 503, qbPage('QuickBooks not available', 'The QuickBooks connection storage is not reachable right now. Please try again later.'));
      }
      throw e;
    }
    return htmlRes(res, 200, qbPage(
      'QuickBooks connected',
      'Your QuickBooks Online account is connected to Wrenqo. ' +
      'Customer and invoice sync can be turned on in Settings → ' +
      'QuickBooks in the app — it is off until you turn it on. Your ' +
      'invoices keep working inside Wrenqo either way. You can close this page.'
    ));
  }

  async function handleStatus(req, res) {
    const email = verifyAuthToken(bearerToken(req));
    if (!email) return jsonRes(res, 401, { ok: false, error: 'invalid token' });
    if (!pool) return jsonRes(res, 200, { ok: true, connected: false });
    const businessId = await businessIdForEmail(email);
    if (!businessId) return jsonRes(res, 200, { ok: true, connected: false });
    try {
      const { rows } = await pool.query(
        'SELECT realm_id FROM qb_tokens WHERE business_id = $1',
        [businessId]
      );
      if (!rows.length) return jsonRes(res, 200, { ok: true, connected: false });
      // P1 §15: Intuit access tokens live 1 hour. Refresh proactively
      // when the stored token is expiring, so a connected shop does
      // not silently break an hour after connecting. A refresh that
      // fails because the refresh token is dead deletes the row (the
      // shop must reconnect); a transient failure keeps the row and
      // the status stays connected — the next check retries.
      const refreshed = await refreshAccessToken(businessId);
      if (refreshed && refreshed.error === 'refresh_token_expired') {
        return jsonRes(res, 200, { ok: true, connected: false, error: 'token_expired_reconnect' });
      }
      return jsonRes(res, 200, { ok: true, connected: true, realmId: rows[0].realm_id });
    } catch (e) {
      if (isDbFailure(e)) return jsonRes(res, 503, { ok: false, error: 'quickbooks unavailable' });
      throw e;
    }
  }

  // P1 §18 — lazy migration of a plaintext row written before
  // encryption (e.g. the sandbox connect of 28 Nov 2026). The values
  // do not change — only their storage form does. Best-effort: a
  // failed UPDATE never fails the caller's request, and a missing key
  // leaves the row working as plaintext until the key is set.
  async function reEncryptLegacyRow(businessId, row) {
    if (!pool) return;
    if (!qbCrypto.isLegacy(row.access_token) && !qbCrypto.isLegacy(row.refresh_token)) return;
    const encAccess = qbCrypto.encrypt(String(row.access_token || ''));
    const encRefresh = row.refresh_token ? qbCrypto.encrypt(String(row.refresh_token)) : null;
    if (!encAccess || (row.refresh_token && !encRefresh)) return;
    try {
      await pool.query(
        'UPDATE qb_tokens SET access_token = $2, refresh_token = $3, updated_at = now() WHERE business_id = $1',
        [businessId, encAccess, encRefresh]
      );
      console.error('quickbooks legacy plaintext token row re-encrypted for business');
    } catch (e) { /* best-effort migration only */ }
  }

  // P1 §15 — token refresh. Intuit access tokens expire after 1 hour;
  // the refresh token (90+ days) is exchanged for a fresh pair with
  // grant_type=refresh_token. Returns { ok, fresh } where fresh=true
  // means a new token was stored. When force is false, no call is made
  // while the stored token still has more than 5 minutes of life.
  // When Intuit answers invalid_grant the refresh token is dead — the
  // row is deleted so the shop is honestly "not connected" instead of
  // stuck on a token that can never work again. A network failure
  // returns ok:false and keeps the row untouched.
  async function refreshAccessToken(businessId, force) {
    if (!pool) return { ok: false, error: 'no_storage' };
    if (!qbConfigured() || !String(process.env.QB_CLIENT_SECRET || '').trim()) {
      return { ok: false, error: 'not_configured' };
    }
    let row = null;
    try {
      const { rows } = await pool.query(
        'SELECT access_token, refresh_token, expires_at, refresh_expires_at FROM qb_tokens WHERE business_id = $1',
        [businessId]
      );
      if (!rows.length) return { ok: false, error: 'not_connected' };
      row = rows[0];
    } catch (e) {
      if (isDbFailure(e)) return { ok: false, error: 'unavailable' };
      throw e;
    }
    const expiresMs = Date.parse(String(row.expires_at || ''));
    // P1 §18: decrypt the stored tokens before use. A legacy
    // plaintext row decrypts to itself and is migrated below; an
    // encrypted row with no/invalid key cannot be used at all — and
    // the row is kept (a key problem must never destroy a valid
    // token the way an invalid_grant does below).
    const accessToken = qbCrypto.decrypt(row.access_token);
    const refreshToken = row.refresh_token ? qbCrypto.decrypt(row.refresh_token) : null;
    if (accessToken === null || (row.refresh_token && refreshToken === null)) {
      console.error('quickbooks stored token cannot be decrypted — check QB_TOKEN_KEY');
      return { ok: false, error: qbCrypto.keyAvailable() ? 'token_decrypt_failed' : 'token_encryption_not_configured' };
    }
    if (!force && !Number.isNaN(expiresMs) && expiresMs - Date.now() > 5 * 60 * 1000) {
      // Token still fresh — no refresh needed. Migrate a legacy row
      // in place while we are here (best-effort, never fails this).
      await reEncryptLegacyRow(businessId, row);
      return { ok: true, fresh: false };
    }
    if (!refreshToken) return { ok: false, error: 'no_refresh_token' };
    // P1 §18: refuse the refresh before calling Intuit when the key
    // is missing — the new tokens could not be stored encrypted, and
    // a refresh may consume the old refresh token. The stored row
    // stays untouched and keeps working until the key is set.
    if (!qbCrypto.keyAvailable()) {
      console.error('quickbooks token refresh refused: QB_TOKEN_KEY is missing or malformed — keeping the stored row');
      return { ok: false, error: 'token_encryption_not_configured' };
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    let tokenData = null;
    let status = 0;
    try {
      const basic = Buffer.from(
        String(process.env.QB_CLIENT_ID).trim() + ':' + String(process.env.QB_CLIENT_SECRET).trim()
      ).toString('base64');
      const tokenRes = await fetch(QB_TOKEN_URL, {
        method: 'POST',
        headers: {
          Authorization: 'Basic ' + basic,
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
        },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          refresh_token: refreshToken,
        }).toString(),
        signal: controller.signal,
      });
      status = tokenRes.status;
      if (tokenRes.ok) tokenData = await tokenRes.json();
    } catch (e) {
      console.error('quickbooks token refresh error', e.message);
      return { ok: false, error: 'unavailable' };
    } finally {
      clearTimeout(timer);
    }
    if (!tokenData || !tokenData.access_token) {
      // invalid_grant (400) = the refresh token is revoked/expired.
      // Delete the row: the shop must reconnect, and keeping a dead
      // token would only lie about the connection state.
      if (status === 400) {
        try {
          await pool.query('DELETE FROM qb_tokens WHERE business_id = $1', [businessId]);
        } catch (e) { /* row already gone or DB down — status answers it */ }
        console.error('quickbooks refresh token dead for business, row deleted');
        return { ok: false, error: 'refresh_token_expired' };
      }
      console.error('quickbooks token refresh failed', status);
      return { ok: false, error: 'refresh_failed' };
    }
    const now = Date.now();
    const expiresAt = new Date(now + Number(tokenData.expires_in || 3600) * 1000).toISOString();
    const refreshExpiresAt = tokenData.x_refresh_token_expires_in
      ? new Date(now + Number(tokenData.x_refresh_token_expires_in) * 1000).toISOString()
      : String(row.refresh_expires_at || '');
    // P1 §18: store the new pair encrypted. Intuit may not return a
    // new refresh token — then the old (decrypted) one is re-stored,
    // encrypted. The key was checked above, so encrypt() cannot fail
    // here except if the key vanished mid-flight; guard anyway and
    // keep the old row rather than writing plaintext.
    const newRefreshPlain = tokenData.refresh_token ? String(tokenData.refresh_token) : refreshToken;
    const encAccess = qbCrypto.encrypt(String(tokenData.access_token));
    const encRefresh = qbCrypto.encrypt(newRefreshPlain);
    if (!encAccess || !encRefresh) {
      console.error('quickbooks token refresh succeeded at Intuit but the new tokens cannot be stored encrypted — keeping the old row');
      return { ok: false, error: 'token_encryption_not_configured' };
    }
    try {
      await pool.query(
        `UPDATE qb_tokens SET access_token = $2, refresh_token = $3,
           expires_at = $4, refresh_expires_at = $5, updated_at = now()
         WHERE business_id = $1`,
        [
          businessId,
          encAccess,
          encRefresh,
          expiresAt,
          refreshExpiresAt || null,
        ]
      );
    } catch (e) {
      if (isDbFailure(e)) return { ok: false, error: 'unavailable' };
      throw e;
    }
    return { ok: true, fresh: true };
  }

  // P1 §15 — disconnect (owner-only). Revokes the tokens at Intuit
  // (best-effort: a failed revoke never blocks the disconnect — the
  // row deletion is what disconnects the shop) and deletes the stored
  // qb_tokens row. A technician can never disconnect the shop's
  // QuickBooks account.
  async function handleDisconnect(req, res) {
    const email = verifyAuthToken(bearerToken(req));
    if (!email) return jsonRes(res, 401, { ok: false, error: 'invalid token' });
    if (!pool) return jsonRes(res, 503, { ok: false, error: 'QuickBooks storage unavailable' });
    const membership = await membershipForEmail(email);
    if (membership && membership.role === 'technician') {
      return jsonRes(res, 403, { ok: false, error: 'owner only' });
    }
    const businessId = (membership && membership.businessId) ||
      await businessIdForEmail(email);
    if (!businessId) return jsonRes(res, 200, { ok: true, disconnected: false });
    let refreshToken = null;
    try {
      const { rows } = await pool.query(
        'SELECT refresh_token FROM qb_tokens WHERE business_id = $1',
        [businessId]
      );
      if (!rows.length) return jsonRes(res, 200, { ok: true, disconnected: false });
      // P1 §18: decrypt before revoking. A legacy row revokes with
      // its plaintext value; an undecryptable row skips the revoke
      // (the row deletion below is the disconnect either way).
      refreshToken = qbCrypto.decrypt(rows[0].refresh_token);
      if (rows[0].refresh_token && refreshToken === null) {
        console.error('quickbooks disconnect: stored token cannot be decrypted, skipping Intuit revoke — check QB_TOKEN_KEY');
      }
    } catch (e) {
      if (isDbFailure(e)) return jsonRes(res, 503, { ok: false, error: 'quickbooks unavailable' });
      throw e;
    }
    if (refreshToken && qbConfigured() && String(process.env.QB_CLIENT_SECRET || '').trim()) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 10000);
      try {
        const basic = Buffer.from(
          String(process.env.QB_CLIENT_ID).trim() + ':' + String(process.env.QB_CLIENT_SECRET).trim()
        ).toString('base64');
        await fetch('https://appcenter.intuit.com/api/v1/connection/revoke', {
          method: 'POST',
          headers: {
            Authorization: 'Basic ' + basic,
            'Content-Type': 'application/x-www-form-urlencoded',
            Accept: 'application/json',
          },
          body: new URLSearchParams({ token: String(refreshToken) }).toString(),
          signal: controller.signal,
        });
      } catch (e) {
        // Best-effort only: the row deletion below is the disconnect.
        console.error('quickbooks revoke failed (continuing with disconnect)', e.message);
      } finally {
        clearTimeout(timer);
      }
    }
    try {
      await pool.query('DELETE FROM qb_tokens WHERE business_id = $1', [businessId]);
    } catch (e) {
      if (isDbFailure(e)) return jsonRes(res, 503, { ok: false, error: 'quickbooks unavailable' });
      throw e;
    }
    // Phase T: disconnecting also turns sync off, so a stale schedule
    // can never try to sync a business with no tokens. Local invoices
    // and customers are untouched — only the sync stops.
    await disableSyncForBusiness(businessId);
    return jsonRes(res, 200, { ok: true, disconnected: true });
  }

  // P1 §15 — used by server.js handleAuthDeleteAccount: when an
  // account is deleted, its stored QuickBooks tokens must go with it
  // (the P0 delete left them behind). Best-effort: returns the number
  // of rows deleted, never throws.
  async function deleteTokensForEmail(email) {
    if (!pool) return 0;
    try {
      const businessId = await businessIdForEmail(email);
      if (!businessId) return 0;
      const { rowCount } = await pool.query(
        'DELETE FROM qb_tokens WHERE business_id = $1',
        [businessId]
      );
      return rowCount || 0;
    } catch (e) {
      console.error('quickbooks deleteTokensForEmail failed', e.message);
      return 0;
    }
  }

  // Maps one of our invoices to QuickBooks Online's invoice shape.
  // MAPPING ONLY — nothing is sent to Intuit. Field mapping mirrors
  // the app's QuickBooks-format CSV export (one line per line item,
  // tax as its own row, drafts skipped): the CSV's InvoiceNo is
  // DocNumber, Customer is CustomerRef, InvoiceDate/DueDate are
  // TxnDate/DueDate, and each Item row becomes a SalesItemLineDetail.
  async function handleExportInvoice(req, res) {
    const email = verifyAuthToken(bearerToken(req));
    if (!email) return jsonRes(res, 401, { ok: false, error: 'invalid token' });
    const body = await readJsonBody(req, res);
    if (body === null) return;
    const inv = body.invoice;
    if (!inv || typeof inv !== 'object' || Array.isArray(inv)) {
      return jsonRes(res, 400, { ok: false, error: 'invoice is required' });
    }
    if (String(inv.status || '').toLowerCase() === 'draft') {
      return jsonRes(res, 400, { ok: false, error: 'draft invoices are not exported' });
    }
    const number = String(inv.number || '').trim();
    const customerId = String(inv.customerId || '').trim();
    const customerName = String(inv.customerName || '').trim();
    const items = Array.isArray(inv.items) ? inv.items : [];
    const taxCents = Number(inv.taxCents || 0);
    if (!number || !customerId || !items.length) {
      return jsonRes(res, 400, { ok: false, error: 'invoice needs a number, a customerId and at least one line item' });
    }
    for (const li of items) {
      if (!li || typeof li !== 'object' ||
          !String(li.description || '').trim() ||
          !Number.isFinite(Number(li.priceCents)) || Number(li.priceCents) < 0) {
        return jsonRes(res, 400, { ok: false, error: 'each line item needs a description and a priceCents of 0 or more' });
      }
    }
    if (!Number.isFinite(taxCents) || taxCents < 0) {
      return jsonRes(res, 400, { ok: false, error: 'taxCents must be 0 or more' });
    }
    // Phase T: the shape comes from the shared mapper in qb_sync.js
    // (the sync push uses the same function, so the preview and the
    // real sync can never drift apart). The export keeps its old
    // behaviour exactly: every line item, and CustomerRef carrying
    // the LOCAL customer id — the notes below say so, and a real sync
    // maps local ids to QuickBooks ids instead.
    const qbInvoice = qbSync.mapInvoiceToQbo(
      { number, createdAt: inv.createdAt, dueDate: inv.dueDate, items, taxRateBps: 0 },
      customerId,
      { includeOptional: true, taxCents }
    );
    if (customerName) qbInvoice.CustomerRef.name = customerName;
    const notes = [
      'Mapping only — nothing was sent to Intuit.',
      'CustomerRef uses your local customer id: the customer must exist in QuickBooks first, and a real sync maps local customer ids to QuickBooks customer ids.',
      "Line items use QuickBooks' default Services item (ItemRef '1'); a real sync maps each line to the shop's own QuickBooks items.",
    ];
    if (taxCents > 0) {
      notes.push('Tax is mapped to TxnTaxDetail; QuickBooks needs a matching tax code in the company file.');
    }
    return jsonRes(res, 200, { ok: true, quickbooksInvoice: qbInvoice, notes });
  }

  // ------------------------------------------------- Phase T sync engine
  //
  // Reads the business's customers + invoices from sync_records (the
  // app's cloud sync keeps that table current — the app pushes its
  // local changes before triggering a QuickBooks sync), pushes them to
  // QuickBooks Online (sandbox), and pulls QuickBooks changes back
  // into sync_records, where the app's next cloud pull picks them up.
  // Customers always run before invoices, one direction at a time.
  //
  // Safety, in order: duplicate detection before every push (the
  // qb_links table first, then a QuickBooks query by email/DocNumber);
  // a conflict rule that defaults to 'ask' (log it, touch nothing);
  // a call budget + wall-clock cap per run; and a per-business
  // in-progress guard so two phones cannot run the same sync twice.
  // Nothing here ever deletes a local record, and turning sync off
  // leaves every local record exactly where it was.

  const QB_SYNC_DEFAULTS = {
    enabled: false,
    syncCustomers: true,
    syncInvoices: true,
    direction: 'both',
    conflictRule: 'ask',
    lastSyncAt: null,
    lastSyncSummary: null,
  };
  const QB_SYNC_RUN_WALL_MS = 100 * 1000;
  const syncRunning = new Set();

  function validDirection(v) {
    return v === 'both' || v === 'push' || v === 'pull' ? v : 'both';
  }

  function validConflictRule(v) {
    return v === 'qb_wins' || v === 'wrenqo_wins' || v === 'ask' ? v : 'ask';
  }

  function asBool(v, fallback) {
    if (v === true || v === false) return v;
    if (v === 'true') return true;
    if (v === 'false') return false;
    return fallback;
  }

  function settingsFromRow(row) {
    if (!row) return { ...QB_SYNC_DEFAULTS };
    let summary = null;
    try {
      summary = row.last_sync_summary ? JSON.parse(row.last_sync_summary) : null;
    } catch (e) {
      summary = null;
    }
    return {
      enabled: row.enabled === true,
      syncCustomers: row.sync_customers !== false,
      syncInvoices: row.sync_invoices !== false,
      direction: validDirection(row.direction),
      conflictRule: validConflictRule(row.conflict_rule),
      lastSyncAt: row.last_sync_at ? new Date(row.last_sync_at).toISOString() : null,
      lastSyncSummary: summary,
    };
  }

  function settingsToWire(settings) {
    return {
      enabled: settings.enabled,
      syncCustomers: settings.syncCustomers,
      syncInvoices: settings.syncInvoices,
      direction: settings.direction,
      conflictRule: settings.conflictRule,
      lastSyncAt: settings.lastSyncAt,
      lastSyncSummary: settings.lastSyncSummary,
    };
  }

  async function getSyncSettings(businessId) {
    const { rows } = await pool.query(
      'SELECT enabled, sync_customers, sync_invoices, direction, conflict_rule, last_sync_at, last_sync_summary FROM qb_sync_settings WHERE business_id = $1',
      [businessId]
    );
    return settingsFromRow(rows.length ? rows[0] : null);
  }

  async function saveSyncSettings(businessId, patch) {
    const current = await getSyncSettings(businessId);
    const next = {
      enabled: asBool(patch.enabled, current.enabled),
      syncCustomers: asBool(patch.syncCustomers, current.syncCustomers),
      syncInvoices: asBool(patch.syncInvoices, current.syncInvoices),
      direction: patch.direction !== undefined ? validDirection(patch.direction) : current.direction,
      conflictRule: patch.conflictRule !== undefined ? validConflictRule(patch.conflictRule) : current.conflictRule,
      lastSyncAt: patch.lastSyncAt !== undefined ? patch.lastSyncAt : current.lastSyncAt,
      lastSyncSummary: patch.lastSyncSummary !== undefined ? patch.lastSyncSummary : current.lastSyncSummary,
    };
    await pool.query(
      `INSERT INTO qb_sync_settings (business_id, enabled, sync_customers, sync_invoices, direction, conflict_rule, last_sync_at, last_sync_summary, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now())
       ON CONFLICT (business_id) DO UPDATE SET
         enabled = EXCLUDED.enabled,
         sync_customers = EXCLUDED.sync_customers,
         sync_invoices = EXCLUDED.sync_invoices,
         direction = EXCLUDED.direction,
         conflict_rule = EXCLUDED.conflict_rule,
         last_sync_at = EXCLUDED.last_sync_at,
         last_sync_summary = EXCLUDED.last_sync_summary,
         updated_at = now()`,
      [
        businessId,
        next.enabled,
        next.syncCustomers,
        next.syncInvoices,
        next.direction,
        next.conflictRule,
        next.lastSyncAt,
        next.lastSyncSummary == null ? null : JSON.stringify(next.lastSyncSummary),
      ]
    );
    return settingsFromRow({
      enabled: next.enabled,
      sync_customers: next.syncCustomers,
      sync_invoices: next.syncInvoices,
      direction: next.direction,
      conflict_rule: next.conflictRule,
      last_sync_at: next.lastSyncAt,
      last_sync_summary: next.lastSyncSummary == null ? null : JSON.stringify(next.lastSyncSummary),
    });
  }

  // Turning sync off (and disconnecting) never touches local data —
  // it only stops future sync runs. Best-effort: never fails the
  // caller.
  async function disableSyncForBusiness(businessId) {
    try {
      await saveSyncSettings(businessId, { enabled: false });
    } catch (e) {
      console.error('quickbooks disable sync failed', e.message);
    }
  }

  async function logSync(businessId, entry) {
    try {
      await pool.query(
        `INSERT INTO qb_sync_log (business_id, kind, entity, local_id, qb_id, action, status, detail)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
        [
          businessId,
          String(entry.kind || 'sync'),
          String(entry.entity || ''),
          String(entry.localId || ''),
          String(entry.qbId || ''),
          String(entry.action || ''),
          String(entry.status || ''),
          String(entry.detail || ''),
        ]
      );
      // Keep the log bounded: newest 200 rows per business.
      await pool.query(
        `DELETE FROM qb_sync_log WHERE business_id = $1 AND id NOT IN (
           SELECT id FROM qb_sync_log WHERE business_id = $1
           ORDER BY created_at DESC, id DESC LIMIT 200
         )`,
        [businessId]
      );
    } catch (e) {
      console.error('quickbooks sync log write failed', e.message);
    }
  }

  async function getLink(businessId, entity, localId) {
    const { rows } = await pool.query(
      'SELECT qb_id, local_updated_at, qb_updated_at FROM qb_links WHERE business_id = $1 AND entity = $2 AND local_id = $3',
      [businessId, entity, String(localId)]
    );
    if (!rows.length) return null;
    return {
      qbId: rows[0].qb_id,
      localUpdatedAt: rows[0].local_updated_at ? new Date(rows[0].local_updated_at).toISOString() : null,
      qbUpdatedAt: rows[0].qb_updated_at ? new Date(rows[0].qb_updated_at).toISOString() : null,
    };
  }

  async function getLinkByQbId(businessId, entity, qbId) {
    const { rows } = await pool.query(
      'SELECT local_id, local_updated_at, qb_updated_at FROM qb_links WHERE business_id = $1 AND entity = $2 AND qb_id = $3',
      [businessId, entity, String(qbId)]
    );
    if (!rows.length) return null;
    return {
      localId: rows[0].local_id,
      localUpdatedAt: rows[0].local_updated_at ? new Date(rows[0].local_updated_at).toISOString() : null,
      qbUpdatedAt: rows[0].qb_updated_at ? new Date(rows[0].qb_updated_at).toISOString() : null,
    };
  }

  async function saveLink(businessId, entity, localId, qbId, localUpdatedAt, qbUpdatedAt) {
    await pool.query(
      `INSERT INTO qb_links (business_id, entity, local_id, qb_id, local_updated_at, qb_updated_at, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6, now())
       ON CONFLICT (business_id, entity, local_id) DO UPDATE SET
         qb_id = EXCLUDED.qb_id,
         local_updated_at = EXCLUDED.local_updated_at,
         qb_updated_at = EXCLUDED.qb_updated_at,
         updated_at = now()`,
      [businessId, entity, String(localId), String(qbId), localUpdatedAt || null, qbUpdatedAt || null]
    );
  }

  // The business's synced records for one entity, newest first.
  // Deleted rows are excluded — a deleted local record is never
  // pushed, and a deleted record that QuickBooks still has is left
  // alone (re-creating it would undo the delete).
  async function readSyncedRecords(businessId, entity) {
    const { rows } = await pool.query(
      `SELECT record_id, data, updated_at FROM sync_records
        WHERE business_id = $1 AND entity = $2 AND (deleted IS NULL OR deleted = FALSE)
        ORDER BY updated_at DESC`,
      [businessId, entity]
    );
    return rows.map((r) => {
      let data = r.data;
      if (typeof data === 'string') {
        try {
          data = JSON.parse(data);
        } catch (e) {
          data = null;
        }
      }
      return {
        id: r.record_id,
        data,
        updatedAt: r.updated_at ? new Date(r.updated_at).toISOString() : '',
      };
    }).filter((r) => r.data && typeof r.data === 'object');
  }

  // Writes a pulled QuickBooks record back into sync_records with a
  // fresh updated_at, so the app's next cloud pull applies it. The
  // write always wins the last-write-wins check (updated_at is now)
  // — that is the point: the pulled version is the newest truth.
  async function writeSyncedRecord(businessId, entity, recordId, data) {
    await pool.query(
      `INSERT INTO sync_records (business_id, entity, record_id, data, updated_at, deleted)
       VALUES ($1, $2, $3, $4::jsonb, now(), FALSE)
       ON CONFLICT (business_id, entity, record_id) DO UPDATE SET
         data = EXCLUDED.data,
         updated_at = EXCLUDED.updated_at,
         deleted = FALSE,
         received_at = now()`,
      [businessId, entity, String(recordId), JSON.stringify(data)]
    );
  }

  // A usable access token for the business (refreshing first when it
  // is expiring), plus the realm id. Fails loudly — never returns a
  // stale token, and never burns a refresh when the encryption key is
  // missing (refreshAccessToken refuses first).
  async function loadAccessToken(businessId) {
    const refreshed = await refreshAccessToken(businessId, false);
    if (!refreshed.ok) return { ok: false, error: refreshed.error };
    const { rows } = await pool.query(
      'SELECT realm_id, access_token FROM qb_tokens WHERE business_id = $1',
      [businessId]
    );
    if (!rows.length) return { ok: false, error: 'not_connected' };
    const accessToken = qbCrypto.decrypt(rows[0].access_token);
    if (accessToken === null) {
      return { ok: false, error: qbCrypto.keyAvailable() ? 'token_decrypt_failed' : 'token_encryption_not_configured' };
    }
    return { ok: true, accessToken, realmId: rows[0].realm_id };
  }

  // One QuickBooks call with a single retry on a 401 (the stored token
  // may have expired between the refresh check and the call). Counts
  // against the run budget.
  async function qbCall(run, method, path, body) {
    if (run.calls >= qbSync.MAX_QBO_CALLS_PER_RUN) {
      run.capped = true;
      return { ok: false, error: 'sync_call_budget_exceeded' };
    }
    let loaded = await loadAccessToken(run.businessId);
    if (!loaded.ok) return { ok: false, error: loaded.error };
    let r = await run.client.qboRequest({
      accessToken: loaded.accessToken,
      realmId: run.realmId,
      method,
      path,
      body,
    });
    if (!r.ok && r.status === 401) {
      const forced = await refreshAccessToken(run.businessId, true);
      if (forced.ok) {
        loaded = await loadAccessToken(run.businessId);
        if (loaded.ok) {
          r = await run.client.qboRequest({
            accessToken: loaded.accessToken,
            realmId: run.realmId,
            method,
            path,
            body,
          });
        }
      }
    }
    return r;
  }

  async function qbQuery(run, select, maxRows) {
    const loaded = await loadAccessToken(run.businessId);
    if (!loaded.ok) return { ok: false, error: loaded.error };
    return run.client.query(loaded.accessToken, run.realmId, select, maxRows);
  }

  function runBudgetLeft(run) {
    if (run.capped) return false;
    if (run.calls >= qbSync.MAX_QBO_CALLS_PER_RUN) {
      run.capped = true;
      return false;
    }
    if (Date.now() - run.startedAtMs > QB_SYNC_RUN_WALL_MS) {
      run.capped = true;
      return false;
    }
    return true;
  }

  function normEmail(value) {
    return String(value || '').trim().toLowerCase();
  }

  // Finds a QuickBooks customer by email, then display name. Returns
  // the first match or null. Never throws for a "no match" answer.
  async function qbFindCustomer(run, customer) {
    const select = qbSync.customerDedupeQuery(customer);
    const r = await qbQuery(run, select, 5);
    if (!r.ok || !Array.isArray(r.rows) || !r.rows.length) return null;
    return r.rows[0];
  }

  // Finds a QuickBooks invoice by DocNumber (the Wrenqo invoice
  // number). Returns the first match or null.
  async function qbFindInvoice(run, docNumber) {
    const r = await qbQuery(run, qbSync.invoiceDedupeQuery(docNumber), 5);
    if (!r.ok || !Array.isArray(r.rows) || !r.rows.length) return null;
    return r.rows[0];
  }

  async function qbFetchById(run, entity, qbId) {
    const r = await qbQuery(run, qbSync.fetchByIdQuery(entity, qbId), 1);
    if (!r.ok || !Array.isArray(r.rows) || !r.rows.length) return null;
    return r.rows[0];
  }

  function qbLastUpdated(qbo) {
    return (qbo && qbo.MetaData && qbo.MetaData.LastUpdatedTime) || '';
  }

  // ---- customers: push -------------------------------------------------
  async function pushCustomers(run, locals) {
    for (const rec of locals) {
      if (!runBudgetLeft(run)) break;
      if (run.processed >= qbSync.MAX_RECORDS_PER_ENTITY_PER_RUN) {
        run.capped = true;
        break;
      }
      const c = rec.data;
      if (!c || !String(c.name || '').trim()) continue;
      if (c.archived) {
        run.summary.skipped += 1;
        continue;
      }
      run.processed += 1;
      let link = await getLink(run.businessId, 'customers', rec.id);
      let qb = null;
      if (link) qb = await qbFetchById(run, 'Customer', link.qbId);
      if (!qb) {
        qb = await qbFindCustomer(run, c);
        if (qb) {
          await saveLink(run.businessId, 'customers', rec.id, String(qb.Id), rec.updatedAt, qbLastUpdated(qb));
          run.summary.duplicatesSkipped += 1;
          await logSync(run.businessId, {
            entity: 'customers', localId: rec.id, qbId: String(qb.Id),
            action: 'linked_duplicate', status: 'ok',
            detail: 'A QuickBooks customer already had this email/name — linked instead of creating a second one.',
          });
          link = await getLink(run.businessId, 'customers', rec.id);
        }
      }
      if (!qb) {
        const created = await qbCall(run, 'POST', '/customer', qbSync.mapCustomerToQbo(c));
        if (!created.ok) {
          run.summary.errors += 1;
          await logSync(run.businessId, {
            entity: 'customers', localId: rec.id,
            action: 'push', status: 'error',
            detail: 'QuickBooks refused the customer: ' + String(created.error || 'unknown error'),
          });
          continue;
        }
        const createdQb = created.data && created.data.Customer;
        if (!createdQb || !createdQb.Id) {
          run.summary.errors += 1;
          await logSync(run.businessId, {
            entity: 'customers', localId: rec.id,
            action: 'push', status: 'error',
            detail: 'QuickBooks answered without a customer id.',
          });
          continue;
        }
        await saveLink(run.businessId, 'customers', rec.id, String(createdQb.Id), rec.updatedAt, qbLastUpdated(createdQb));
        run.summary.pushedCustomers += 1;
        await logSync(run.businessId, {
          entity: 'customers', localId: rec.id, qbId: String(createdQb.Id),
          action: 'push', status: 'ok',
          detail: 'Customer created in QuickBooks.',
        });
        continue;
      }
      const decision = qbSync.decidePush({
        localUpdatedAt: rec.updatedAt,
        qbUpdatedAt: qbLastUpdated(qb),
        lastSyncedLocalAt: link ? link.localUpdatedAt : null,
        conflictRule: run.settings.conflictRule,
      });
      if (decision === 'skip') {
        run.summary.skipped += 1;
        continue;
      }
      if (decision === 'conflict') {
        run.summary.conflicts += 1;
        await logSync(run.businessId, {
          entity: 'customers', localId: rec.id, qbId: String(qb.Id),
          action: 'push', status: 'conflict',
          detail: 'Changed in both Wrenqo and QuickBooks. Rule is "ask me" — nothing was overwritten. Pick "QuickBooks wins" or "Wrenqo wins" in Settings to resolve it.',
        });
        continue;
      }
      const updated = await qbCall(run, 'POST', '/customer', {
        ...qbSync.mapCustomerToQbo(c),
        Id: String(qb.Id),
        SyncToken: String(qb.SyncToken),
        sparse: true,
      });
      if (!updated.ok) {
        run.summary.errors += 1;
        await logSync(run.businessId, {
          entity: 'customers', localId: rec.id, qbId: String(qb.Id),
          action: 'push', status: 'error',
          detail: 'QuickBooks refused the customer update: ' + String(updated.error || 'unknown error'),
        });
        continue;
      }
      const updatedQb = (updated.data && updated.data.Customer) || qb;
      await saveLink(run.businessId, 'customers', rec.id, String(qb.Id), rec.updatedAt, qbLastUpdated(updatedQb));
      run.summary.pushedCustomers += 1;
      await logSync(run.businessId, {
        entity: 'customers', localId: rec.id, qbId: String(qb.Id),
        action: 'push', status: 'ok',
        detail: 'Customer updated in QuickBooks.',
      });
    }
  }

  // ---- customers: pull -------------------------------------------------
  async function pullCustomers(run, localsById, localsByEmail) {
    const since = run.settings.lastSyncAt;
    const r = await qbQuery(
      run,
      qbSync.changedSinceQuery('Customer', since),
      qbSync.MAX_PULL_RECORDS_PER_RUN
    );
    if (!r.ok) {
      run.summary.errors += 1;
      await logSync(run.businessId, {
        entity: 'customers', action: 'pull', status: 'error',
        detail: 'Could not read customers from QuickBooks: ' + String(r.error || 'unknown error'),
      });
      return;
    }
    for (const qb of r.rows || []) {
      if (!runBudgetLeft(run)) break;
      if (qb.Active === false) {
        run.summary.skipped += 1;
        continue;
      }
      const qbId = String(qb.Id || '');
      if (!qbId) continue;
      let link = await getLinkByQbId(run.businessId, 'customers', qbId);
      let localId = link ? link.localId : null;
      let local = localId ? localsById.get(localId) || null : null;
      if (!localId) {
        const email = normEmail(qb.PrimaryEmailAddr && qb.PrimaryEmailAddr.Address);
        if (email && localsByEmail.has(email)) {
          local = localsByEmail.get(email);
          localId = local.id;
          await saveLink(run.businessId, 'customers', localId, qbId, local.updatedAt, qbLastUpdated(qb));
          run.summary.duplicatesSkipped += 1;
          await logSync(run.businessId, {
            entity: 'customers', localId, qbId,
            action: 'linked_duplicate', status: 'ok',
            detail: 'A Wrenqo customer already had this email — linked instead of creating a second one.',
          });
          link = await getLinkByQbId(run.businessId, 'customers', qbId);
        }
      }
      const decision = qbSync.decidePull({
        localUpdatedAt: local ? local.updatedAt : null,
        qbUpdatedAt: qbLastUpdated(qb),
        lastSyncedQbAt: link ? link.qbUpdatedAt : null,
        conflictRule: run.settings.conflictRule,
      });
      if (decision === 'skip') {
        run.summary.skipped += 1;
        continue;
      }
      if (decision === 'conflict') {
        run.summary.conflicts += 1;
        await logSync(run.businessId, {
          entity: 'customers', localId: localId || '', qbId,
          action: 'pull', status: 'conflict',
          detail: 'Changed in both Wrenqo and QuickBooks. Rule is "ask me" — nothing was overwritten. Pick "QuickBooks wins" or "Wrenqo wins" in Settings to resolve it.',
        });
        continue;
      }
      const id = localId || qbSync.newLocalId();
      const mapped = qbSync.mapQboCustomerToWrenqo(qb, id);
      await writeSyncedRecord(run.businessId, 'customers', id, mapped);
      await saveLink(run.businessId, 'customers', id, qbId, mapped.updatedAt, qbLastUpdated(qb));
      run.summary.pulledCustomers += 1;
      await logSync(run.businessId, {
        entity: 'customers', localId: id, qbId,
        action: 'pull', status: 'ok',
        detail: localId ? 'Customer updated from QuickBooks.' : 'Customer added from QuickBooks.',
      });
    }
  }

  // ---- invoices: push --------------------------------------------------
  async function resolveCustomerQbId(run, localCustomerId, localsById) {
    if (!localCustomerId) return null;
    const link = await getLink(run.businessId, 'customers', localCustomerId);
    if (link) return link.qbId;
    const local = localsById.get(String(localCustomerId));
    if (!local) return null;
    const found = await qbFindCustomer(run, local.data);
    if (!found) return null;
    await saveLink(run.businessId, 'customers', local.id, String(found.Id), local.updatedAt, qbLastUpdated(found));
    return String(found.Id);
  }

  // Invoice rows arrive from sync_records the way the app stores
  // them: `items` is a JSON string, not a list. Normalise it once
  // here so every guard and mapper below sees the same shape as the
  // export endpoint (which gets a list from the app).
  function normalizeInvoiceRecord(inv) {
    if (!inv || typeof inv !== 'object') return inv;
    if (typeof inv.items === 'string') {
      let parsed = [];
      try {
        parsed = JSON.parse(inv.items);
      } catch {
        parsed = [];
      }
      return { ...inv, items: Array.isArray(parsed) ? parsed : [] };
    }
    return inv;
  }

  async function pushInvoices(run, locals, customersById) {
    for (const rec of locals) {
      if (!runBudgetLeft(run)) break;
      if (run.processed >= qbSync.MAX_RECORDS_PER_ENTITY_PER_RUN) {
        run.capped = true;
        break;
      }
      const inv = normalizeInvoiceRecord(rec.data);
      if (!inv || !String(inv.number || '').trim()) continue;
      if (inv.archived || String(inv.status || '').toLowerCase() === 'draft') {
        run.summary.skipped += 1;
        continue;
      }
      if (!Array.isArray(inv.items) || !inv.items.length) {
        run.summary.skipped += 1;
        continue;
      }
      run.processed += 1;
      let link = await getLink(run.businessId, 'invoices', rec.id);
      let qb = null;
      if (link) qb = await qbFetchById(run, 'Invoice', link.qbId);
      if (!qb) {
        const found = await qbFindInvoice(run, inv.number);
        if (found) {
          qb = found;
          await saveLink(run.businessId, 'invoices', rec.id, String(found.Id), rec.updatedAt, qbLastUpdated(found));
          run.summary.duplicatesSkipped += 1;
          await logSync(run.businessId, {
            entity: 'invoices', localId: rec.id, qbId: String(found.Id),
            action: 'linked_duplicate', status: 'ok',
            detail: 'A QuickBooks invoice already had this number — linked instead of creating a second one.',
          });
          link = await getLink(run.businessId, 'invoices', rec.id);
        }
      }
      if (!qb) {
        const customerQbId = await resolveCustomerQbId(run, inv.customerId, customersById);
        if (!customerQbId) {
          run.summary.skipped += 1;
          await logSync(run.businessId, {
            entity: 'invoices', localId: rec.id,
            action: 'push', status: 'skipped',
            detail: 'The customer is not in QuickBooks yet, so this invoice cannot be created there. Sync the customer first.',
          });
          continue;
        }
        const created = await qbCall(run, 'POST', '/invoice', qbSync.mapInvoiceToQbo(inv, customerQbId, { includeOptional: false }));
        if (!created.ok) {
          run.summary.errors += 1;
          await logSync(run.businessId, {
            entity: 'invoices', localId: rec.id,
            action: 'push', status: 'error',
            detail: 'QuickBooks refused the invoice: ' + String(created.error || 'unknown error'),
          });
          continue;
        }
        const createdQb = created.data && created.data.Invoice;
        if (!createdQb || !createdQb.Id) {
          run.summary.errors += 1;
          await logSync(run.businessId, {
            entity: 'invoices', localId: rec.id,
            action: 'push', status: 'error',
            detail: 'QuickBooks answered without an invoice id.',
          });
          continue;
        }
        await saveLink(run.businessId, 'invoices', rec.id, String(createdQb.Id), rec.updatedAt, qbLastUpdated(createdQb));
        run.summary.pushedInvoices += 1;
        await logSync(run.businessId, {
          entity: 'invoices', localId: rec.id, qbId: String(createdQb.Id),
          action: 'push', status: 'ok',
          detail: String(inv.status || '').toLowerCase() === 'paid'
            ? 'Invoice created in QuickBooks. Its payment was not synced — QuickBooks shows it as open.'
            : 'Invoice created in QuickBooks.',
        });
        continue;
      }
      // A paid QuickBooks invoice is owned by QuickBooks now — never
      // rewrite it from Wrenqo.
      if (Number(qb.Balance) === 0) {
        run.summary.skipped += 1;
        await logSync(run.businessId, {
          entity: 'invoices', localId: rec.id, qbId: String(qb.Id),
          action: 'push', status: 'skipped',
          detail: 'This invoice is already paid in QuickBooks, so it was left alone.',
        });
        continue;
      }
      const decision = qbSync.decidePush({
        localUpdatedAt: rec.updatedAt,
        qbUpdatedAt: qbLastUpdated(qb),
        lastSyncedLocalAt: link ? link.localUpdatedAt : null,
        conflictRule: run.settings.conflictRule,
      });
      if (decision === 'skip') {
        run.summary.skipped += 1;
        continue;
      }
      if (decision === 'conflict') {
        run.summary.conflicts += 1;
        await logSync(run.businessId, {
          entity: 'invoices', localId: rec.id, qbId: String(qb.Id),
          action: 'push', status: 'conflict',
          detail: 'Changed in both Wrenqo and QuickBooks. Rule is "ask me" — nothing was overwritten. Pick "QuickBooks wins" or "Wrenqo wins" in Settings to resolve it.',
        });
        continue;
      }
      const customerQbId = await resolveCustomerQbId(run, inv.customerId, customersById);
      if (!customerQbId) {
        run.summary.skipped += 1;
        await logSync(run.businessId, {
          entity: 'invoices', localId: rec.id, qbId: String(qb.Id),
          action: 'push', status: 'skipped',
          detail: 'The customer is not in QuickBooks yet, so this invoice cannot be updated there.',
        });
        continue;
      }
      const updated = await qbCall(run, 'POST', '/invoice', {
        ...qbSync.mapInvoiceToQbo(inv, customerQbId, { includeOptional: false }),
        Id: String(qb.Id),
        SyncToken: String(qb.SyncToken),
        sparse: true,
      });
      if (!updated.ok) {
        run.summary.errors += 1;
        await logSync(run.businessId, {
          entity: 'invoices', localId: rec.id, qbId: String(qb.Id),
          action: 'push', status: 'error',
          detail: 'QuickBooks refused the invoice update: ' + String(updated.error || 'unknown error'),
        });
        continue;
      }
      const updatedQb = (updated.data && updated.data.Invoice) || qb;
      await saveLink(run.businessId, 'invoices', rec.id, String(qb.Id), rec.updatedAt, qbLastUpdated(updatedQb));
      run.summary.pushedInvoices += 1;
      await logSync(run.businessId, {
        entity: 'invoices', localId: rec.id, qbId: String(qb.Id),
        action: 'push', status: 'ok',
        detail: 'Invoice updated in QuickBooks.',
      });
    }
  }

  // ---- invoices: pull --------------------------------------------------
  async function pullInvoices(run, localsById, localsByNumber, customersById) {
    const since = run.settings.lastSyncAt;
    const r = await qbQuery(
      run,
      qbSync.changedSinceQuery('Invoice', since),
      qbSync.MAX_PULL_RECORDS_PER_RUN
    );
    if (!r.ok) {
      run.summary.errors += 1;
      await logSync(run.businessId, {
        entity: 'invoices', action: 'pull', status: 'error',
        detail: 'Could not read invoices from QuickBooks: ' + String(r.error || 'unknown error'),
      });
      return;
    }
    for (const qb of r.rows || []) {
      if (!runBudgetLeft(run)) break;
      const qbId = String(qb.Id || '');
      if (!qbId) continue;
      const salesLines = Array.isArray(qb.Line)
        ? qb.Line.filter((li) => li && li.DetailType === 'SalesItemLineDetail')
        : [];
      if (!salesLines.length) {
        run.summary.skipped += 1;
        await logSync(run.businessId, {
          entity: 'invoices', qbId,
          action: 'pull', status: 'skipped',
          detail: 'This QuickBooks invoice has no sales lines, so there is nothing to bring into Wrenqo.',
        });
        continue;
      }
      let link = await getLinkByQbId(run.businessId, 'invoices', qbId);
      let localId = link ? link.localId : null;
      let local = localId ? localsById.get(localId) || null : null;
      if (!localId && qb.DocNumber) {
        const byNumber = localsByNumber.get(String(qb.DocNumber).trim());
        if (byNumber) {
          local = byNumber;
          localId = byNumber.id;
          await saveLink(run.businessId, 'invoices', localId, qbId, byNumber.updatedAt, qbLastUpdated(qb));
          run.summary.duplicatesSkipped += 1;
          await logSync(run.businessId, {
            entity: 'invoices', localId, qbId,
            action: 'linked_duplicate', status: 'ok',
            detail: 'A Wrenqo invoice already had this number — linked instead of creating a second one.',
          });
          link = await getLinkByQbId(run.businessId, 'invoices', qbId);
        }
      }
      // The invoice's customer must exist locally first. Customers
      // pull before invoices in the same run, so this is normally
      // already linked; if it is not, fetch that one customer from
      // QuickBooks and pull it now instead of dropping the invoice.
      const qbCustId = qb.CustomerRef && qb.CustomerRef.value ? String(qb.CustomerRef.value) : '';
      let localCustId = '';
      if (qbCustId) {
        const custLink = await getLinkByQbId(run.businessId, 'customers', qbCustId);
        if (custLink) localCustId = custLink.localId;
      }
      if (!localCustId && qbCustId) {
        const qc = await qbFetchById(run, 'Customer', qbCustId);
        if (qc && qc.Active !== false) {
          localCustId = qbSync.newLocalId();
          const mappedCust = qbSync.mapQboCustomerToWrenqo(qc, localCustId);
          await writeSyncedRecord(run.businessId, 'customers', localCustId, mappedCust);
          await saveLink(run.businessId, 'customers', localCustId, qbCustId, mappedCust.updatedAt, qbLastUpdated(qc));
          run.summary.pulledCustomers += 1;
          await logSync(run.businessId, {
            entity: 'customers', localId: localCustId, qbId: qbCustId,
            action: 'pull', status: 'ok',
            detail: 'Customer added from QuickBooks (needed by an invoice).',
          });
        }
      }
      if (!localCustId) {
        run.summary.skipped += 1;
        await logSync(run.businessId, {
          entity: 'invoices', qbId,
          action: 'pull', status: 'skipped',
          detail: 'This invoice belongs to a customer Wrenqo cannot find, so it was left in QuickBooks.',
        });
        continue;
      }
      const decision = qbSync.decidePull({
        localUpdatedAt: local ? local.updatedAt : null,
        qbUpdatedAt: qbLastUpdated(qb),
        lastSyncedQbAt: link ? link.qbUpdatedAt : null,
        conflictRule: run.settings.conflictRule,
      });
      if (decision === 'skip') {
        run.summary.skipped += 1;
        continue;
      }
      if (decision === 'conflict') {
        run.summary.conflicts += 1;
        await logSync(run.businessId, {
          entity: 'invoices', localId: localId || '', qbId,
          action: 'pull', status: 'conflict',
          detail: 'Changed in both Wrenqo and QuickBooks. Rule is "ask me" — nothing was overwritten. Pick "QuickBooks wins" or "Wrenqo wins" in Settings to resolve it.',
        });
        continue;
      }
      const id = localId || qbSync.newLocalId();
      const mapped = qbSync.mapQboInvoiceToWrenqo(qb, localCustId, id);
      await writeSyncedRecord(run.businessId, 'invoices', id, mapped);
      await saveLink(run.businessId, 'invoices', id, qbId, mapped.updatedAt, qbLastUpdated(qb));
      run.summary.pulledInvoices += 1;
      await logSync(run.businessId, {
        entity: 'invoices', localId: id, qbId,
        action: 'pull', status: 'ok',
        detail: localId ? 'Invoice updated from QuickBooks.' : 'Invoice added from QuickBooks.',
      });
    }
  }

  async function runSync(businessId) {
    if (syncRunning.has(businessId)) {
      return { ok: false, error: 'sync_already_running' };
    }
    syncRunning.add(businessId);
    const summary = {
      pushedCustomers: 0,
      pulledCustomers: 0,
      pushedInvoices: 0,
      pulledInvoices: 0,
      duplicatesSkipped: 0,
      conflicts: 0,
      skipped: 0,
      errors: 0,
      capped: false,
      startedAt: new Date().toISOString(),
      finishedAt: null,
    };
    try {
      const settings = await getSyncSettings(businessId);
      if (!settings.enabled) return { ok: false, error: 'sync_disabled', summary };
      const tokenRows = await pool.query(
        'SELECT realm_id FROM qb_tokens WHERE business_id = $1',
        [businessId]
      );
      if (!tokenRows.rows.length) return { ok: false, error: 'not_connected', summary };
      const run = {
        businessId,
        realmId: tokenRows.rows[0].realm_id,
        settings,
        summary,
        calls: 0,
        processed: 0,
        capped: false,
        startedAtMs: Date.now(),
        // The client counts every HTTP request (including query
        // pages) against the run budget through this hook.
        client: qbSync.createQboClient(qboFetchImpl, {
          onRequest: () => {
            run.calls += 1;
          },
        }),
      };
      const customers = await readSyncedRecords(businessId, 'customers');
      const customersById = new Map(customers.map((r) => [r.id, r]));
      const customersByEmail = new Map();
      for (const r of customers) {
        const email = normEmail(r.data && r.data.email);
        if (email && !customersByEmail.has(email)) customersByEmail.set(email, r);
      }
      const invoices = await readSyncedRecords(businessId, 'invoices');
      const invoicesById = new Map(invoices.map((r) => [r.id, r]));
      const invoicesByNumber = new Map();
      for (const r of invoices) {
        const number = String((r.data && r.data.number) || '').trim();
        if (number && !invoicesByNumber.has(number)) invoicesByNumber.set(number, r);
      }
      // Customers first, invoices second — one direction at a time.
      // processed is reset between entities so each gets its own cap.
      if (settings.syncCustomers) {
        run.processed = 0;
        if (settings.direction !== 'pull') await pushCustomers(run, customers);
        run.processed = 0;
        if (settings.direction !== 'push' && runBudgetLeft(run)) await pullCustomers(run, customersById, customersByEmail);
      }
      if (settings.syncInvoices && runBudgetLeft(run)) {
        run.processed = 0;
        if (settings.direction !== 'pull') await pushInvoices(run, invoices, customersById);
        run.processed = 0;
        if (settings.direction !== 'push' && runBudgetLeft(run)) await pullInvoices(run, invoicesById, invoicesByNumber, customersById);
      }
      summary.capped = run.capped;
      summary.finishedAt = new Date().toISOString();
      await saveSyncSettings(businessId, {
        lastSyncAt: summary.finishedAt,
        lastSyncSummary: summary,
      });
      await logSync(businessId, {
        kind: 'run', action: 'sync_finished', status: summary.errors > 0 ? 'partial' : 'ok',
        detail: JSON.stringify(summary),
      });
      return { ok: true, summary };
    } catch (e) {
      summary.errors += 1;
      summary.finishedAt = new Date().toISOString();
      try {
        await logSync(businessId, {
          kind: 'run', action: 'sync_failed', status: 'error',
          detail: String((e && e.message) || 'sync failed'),
        });
      } catch (logErr) { /* the log failing must not mask the error */ }
      if (isDbFailure(e)) return { ok: false, error: 'quickbooks unavailable', summary };
      return { ok: false, error: 'sync_failed', summary };
    } finally {
      syncRunning.delete(businessId);
    }
  }

  // ---- sync route handlers -------------------------------------------
  // Reads are open to the owner and the dispatcher; writes, runs and
  // stops are owner-only (a technician must never sync the shop's
  // QuickBooks, and a dispatcher must never change what syncs). A
  // business with no members row yet is its owner's own — the
  // membership check only blocks an explicit technician/dispatcher.

  async function syncBusinessIdFor(req, res, ownerOnly) {
    const email = verifyAuthToken(bearerToken(req));
    if (!email) {
      jsonRes(res, 401, { ok: false, error: 'invalid token' });
      return null;
    }
    if (!pool) {
      jsonRes(res, 503, { ok: false, error: 'QuickBooks storage unavailable' });
      return null;
    }
    const membership = await membershipForEmail(email);
    if (membership && membership.role === 'technician') {
      jsonRes(res, 403, { ok: false, error: 'owner only' });
      return null;
    }
    if (ownerOnly && membership && membership.role !== 'owner') {
      jsonRes(res, 403, { ok: false, error: 'owner only' });
      return null;
    }
    const businessId = (membership && membership.businessId) ||
      await businessIdForEmail(email);
    if (!businessId) {
      jsonRes(res, 503, { ok: false, error: 'QuickBooks storage unavailable' });
      return null;
    }
    return businessId;
  }

  async function handleSyncSettingsGet(req, res) {
    const businessId = await syncBusinessIdFor(req, res, false);
    if (!businessId) return;
    try {
      const settings = await getSyncSettings(businessId);
      return jsonRes(res, 200, { ok: true, settings: settingsToWire(settings) });
    } catch (e) {
      if (isDbFailure(e)) return jsonRes(res, 503, { ok: false, error: 'quickbooks unavailable' });
      throw e;
    }
  }

  async function handleSyncSettingsPost(req, res) {
    const businessId = await syncBusinessIdFor(req, res, true);
    if (!businessId) return;
    const body = await readJsonBody(req, res);
    if (body === null) return;
    const patch = (body.settings && typeof body.settings === 'object') ? body.settings : body;
    try {
      const settings = await saveSyncSettings(businessId, patch);
      return jsonRes(res, 200, { ok: true, settings: settingsToWire(settings) });
    } catch (e) {
      if (isDbFailure(e)) return jsonRes(res, 503, { ok: false, error: 'quickbooks unavailable' });
      throw e;
    }
  }

  async function handleSyncRun(req, res) {
    const businessId = await syncBusinessIdFor(req, res, true);
    if (!businessId) return;
    const result = await runSync(businessId);
    if (!result.ok) {
      const status =
        result.error === 'sync_disabled' || result.error === 'not_connected' || result.error === 'sync_already_running'
          ? 409
          : 503;
      return jsonRes(res, status, { ok: false, error: result.error, summary: result.summary || null });
    }
    return jsonRes(res, 200, { ok: true, summary: result.summary });
  }

  async function handleSyncLogGet(req, res) {
    const businessId = await syncBusinessIdFor(req, res, false);
    if (!businessId) return;
    try {
      const { rows } = await pool.query(
        `SELECT id, kind, entity, local_id, qb_id, action, status, detail, created_at
           FROM qb_sync_log WHERE business_id = $1
          ORDER BY created_at DESC, id DESC LIMIT 50`,
        [businessId]
      );
      const log = rows.map((r) => ({
        id: String(r.id),
        kind: r.kind,
        entity: r.entity,
        localId: r.local_id,
        qbId: r.qb_id,
        action: r.action,
        status: r.status,
        detail: r.detail,
        createdAt: r.created_at ? new Date(r.created_at).toISOString() : '',
      }));
      return jsonRes(res, 200, { ok: true, log });
    } catch (e) {
      if (isDbFailure(e)) return jsonRes(res, 503, { ok: false, error: 'quickbooks unavailable' });
      throw e;
    }
  }

  async function handleSyncStop(req, res) {
    const businessId = await syncBusinessIdFor(req, res, true);
    if (!businessId) return;
    await disableSyncForBusiness(businessId);
    await logSync(businessId, {
      kind: 'run', action: 'sync_stopped', status: 'ok',
      detail: 'Sync turned off. Local invoices and customers were left untouched.',
    });
    return jsonRes(res, 200, { ok: true, stopped: true });
  }

  async function quickbooksHandler(req, res, urlPath) {
    try {
      if (req.method === 'GET' && urlPath === '/api/quickbooks/connect') {
        await handleConnect(req, res);
        return true;
      }
      if (req.method === 'GET' && urlPath === '/api/quickbooks/callback') {
        await handleCallback(req, res);
        return true;
      }
      if (req.method === 'GET' && urlPath === '/api/quickbooks/status') {
        await handleStatus(req, res);
        return true;
      }
      if (req.method === 'POST' && urlPath === '/api/quickbooks/disconnect') {
        await handleDisconnect(req, res);
        return true;
      }
      if (req.method === 'POST' && urlPath === '/api/quickbooks/export-invoice') {
        await handleExportInvoice(req, res);
        return true;
      }
      if (req.method === 'GET' && urlPath === '/api/quickbooks/sync-settings') {
        await handleSyncSettingsGet(req, res);
        return true;
      }
      if (req.method === 'POST' && urlPath === '/api/quickbooks/sync-settings') {
        await handleSyncSettingsPost(req, res);
        return true;
      }
      if (req.method === 'POST' && urlPath === '/api/quickbooks/sync') {
        await handleSyncRun(req, res);
        return true;
      }
      if (req.method === 'GET' && urlPath === '/api/quickbooks/sync-log') {
        await handleSyncLogGet(req, res);
        return true;
      }
      if (req.method === 'POST' && urlPath === '/api/quickbooks/sync/stop') {
        await handleSyncStop(req, res);
        return true;
      }
      return false;
    } catch (err) {
      console.error('quickbooks route error', err);
      if (!res.headersSent) {
        if (isDbFailure(err)) {
          jsonRes(res, 503, { ok: false, error: 'quickbooks unavailable' });
        } else {
          jsonRes(res, 500, { ok: false, error: 'quickbooks failed' });
        }
      }
      return true;
    }
  }

  // P1 §15: server.js calls this from handleAuthDeleteAccount so a
  // deleted account's QuickBooks tokens are removed with it.
  quickbooksHandler.deleteTokensForEmail = deleteTokensForEmail;
  return quickbooksHandler;
}

module.exports = { registerQuickBooksRoutes, isQuickBooksRoute, handleQuickBooksUnavailable, createTokenCrypto };
