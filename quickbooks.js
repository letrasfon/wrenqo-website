// Wrenqo QuickBooks Online — OAuth scaffolding (server module).
//
// Connects a shop's own QuickBooks Online account so invoices (and
// later customers) can sync both ways. This module is scaffolding:
// the OAuth flow and the invoice mapping are real, but nothing is
// sent to Intuit yet and no background sync runs.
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
//                          the tokens at Intuit (best-effort) and
//                          deletes the stored qb_tokens row
//   POST /api/quickbooks/export-invoice (Bearer) { invoice } -> the
//                          invoice mapped to QuickBooks Online's
//                          invoice shape. MAPPING ONLY — nothing is
//                          sent to Intuit.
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
      'Nothing is synced yet — invoice sync is the next step, and your ' +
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
    const lines = items.map((li) => {
      const amount = Number(li.priceCents) / 100;
      return {
        DetailType: 'SalesItemLineDetail',
        Amount: amount,
        Description: String(li.description).trim(),
        SalesItemLineDetail: {
          // '1' is QuickBooks' default Services item. A real sync maps
          // each line to the shop's own QuickBooks items instead.
          ItemRef: { value: '1' },
          Qty: 1,
          UnitPrice: amount,
        },
      };
    });
    const qbInvoice = {
      CustomerRef: { value: customerId, name: customerName || undefined },
      DocNumber: number,
      TxnDate: isoDate(inv.createdAt) || undefined,
      DueDate: isoDate(inv.dueDate) || undefined,
      Line: lines,
    };
    if (taxCents > 0) {
      // The CSV export puts tax on its own "Sales Tax" row; in the
      // QBO API the same tax goes on TxnTaxDetail (QuickBooks needs a
      // matching tax code in the company file for it to stick).
      qbInvoice.TxnTaxDetail = { TotalTax: taxCents / 100 };
    }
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
