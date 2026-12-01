// Wrenqo Square — OAuth scaffolding (server module).
//
// Connects a shop's own Square account so the shop can take card
// payments (in-person Tap to Pay / dip / swipe, and in-app) from its
// own customers. This is the PLATFORM model: each US shop connects
// its OWN Square account, and the card money goes to that shop's
// Square account (Square's 2.6% + 15c per in-person payment, on the
// shop's free tier). Wrenqo (Pakistan) never touches the card money
// and is never the merchant of record for a shop's jobs.
//
// This module is scaffolding: the OAuth connect flow and token
// storage are real, but no payment is taken yet and no background
// sync runs. Taking a payment (the Mobile Payments SDK in the app +
// a server-side charge/payment call) is the next build.
//
//   GET  /api/square/connect   (Bearer) -> 302 to Square's
//                          authorization page (needs the app id for
//                          the selected env, else 503 'Square not
//                          configured')
//   GET  /api/square/callback  (Square redirects here with
//                          ?code=...&state=...) -> exchanges the code
//                          for tokens (client_secret_post) and stores
//                          them business-scoped in square_tokens;
//                          without the env vars or a database it
//                          answers 503
//   GET  /api/square/status    (Bearer) -> { ok, connected }
//   POST /api/square/disconnect (Bearer, owner-only) -> revokes the
//                          tokens at Square (best-effort) and deletes
//                          the stored square_tokens row
//   GET  /api/square/authorize (Bearer) -> { ok, accessToken,
//                          locationId, merchantId, environment }
//                          The shop's own OAuth access token + the
//                          location the Mobile Payments SDK must be
//                          authorized with. The token belongs to the
//                          shop, is handed to the shop's own phone
//                          only, and the app holds it in memory for
//                          one payment session — it is never written
//                          to disk, never synced, never logged.
//   POST /api/square/charge    (Bearer) { invoiceId, amountCents,
//                          paymentId } -> VERIFIES a payment the
//                          Mobile Payments SDK already took in the
//                          app: re-reads the payment from Square
//                          with the merchant token and only answers
//                          ok when the payment is COMPLETED and the
//                          amount matches. The app records the
//                          payment on the invoice only after this
//                          answer, so a tampered client cannot invent
//                          a payment. The SDK charges the card
//                          itself — there is no card nonce in this
//                          SDK's API (no sourceId on Payment), so
//                          there is no CreatePayment-with-nonce call
//                          to make; the server's job is verification,
//                          not charging.
//   POST /api/square/report-offline-payment (Bearer)
//                          { invoiceId, amountCents, locationId?,
//                          attemptedAt? } -> records a card payment
//                          the SDK queued OFFLINE on the phone, so
//                          reconcile can match it later. The payment
//                          is NOT recorded on the invoice here.
//   POST /api/square/reconcile  (Bearer, owner-only)
//                          { pending?: [...] } -> lists the shop's
//                          Square payments and matches them against
//                          the pending offline rows by reference_id
//                          (= invoice id) + amount. Only COMPLETED
//                          payments match; matched payments are
//                          stored in square_charges (like /charge)
//                          so they can never be recorded twice.
//
// Tokens are stored PER ENVIRONMENT (square_tokens PK is
// (business_id, environment)): a shop can hold a sandbox token and
// a production token at the same time, and flipping SQUARE_ENV
// never mixes them up. A migration in ensureSchema() upgrades the
// original single-row table (PK business_id) in place.
//
// Environments: SQUARE_ENV selects 'sandbox' (default) or
// 'production'. Both environments use the same Square hosts — the
// credentials decide which side the tokens belong to:
//   sandbox:    SQUARE_SANDBOX_APP_ID + SQUARE_SANDBOX_APP_SECRET
//   production: SQUARE_APP_ID + SQUARE_APP_SECRET
// Scopes requested: PAYMENTS_WRITE PAYMENTS_READ
// MERCHANT_PROFILE_READ (the app must have these permissions
// enabled in the Square developer dashboard — see SQUARE_SETUP.md).
//
// SECURITY (P1 §18): OAuth tokens are stored ENCRYPTED in
// square_tokens (AES-256-GCM, key from env SQUARE_TOKEN_KEY — base64
// of 32 bytes). A token write is refused, never stored in plaintext,
// when the key is missing or malformed (the connect is refused with
// 503 and the failure is logged loudly). Rows written before
// encryption carry plaintext and are re-encrypted in place on first
// use after the key exists (lazy migration); merchant_id is not a
// secret and stays plain.
//
// Env vars (Railway; the user creates them in the Square developer
// portal — see SQUARE_SETUP.md):
//   SQUARE_ENV ('sandbox' or 'production'; default 'sandbox')
//   SQUARE_APP_ID, SQUARE_APP_SECRET (production — already added)
//   SQUARE_SANDBOX_APP_ID, SQUARE_SANDBOX_APP_SECRET (sandbox)
//   SQUARE_TOKEN_KEY (AES-256-GCM key for token encryption at rest;
//   base64 of 32 random bytes — required, see SECURITY above)
//   (redirect URI is fixed: https://wrenqo.com/api/square/callback)
//
// Usage:
//   const sq = require('./square.js');
//   const sqHandler = sq.registerSquareRoutes({ pool, verifyAuthToken, authKey });
//   // pool may be null (status answers {connected:false}; connect and
//   // callback answer 503 'Square storage unavailable').
//   // authKey is the token-signing key string (server.js authKey()).
//   if (sq.isSquareRoute(req.method, urlPath)) { ... }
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

const sqCrypto = createTokenCrypto('SQUARE_TOKEN_KEY');

const STATE_TTL_MS = 10 * 60 * 1000;
const SQUARE_AUTHORIZE_URL = 'https://connect.squareup.com/oauth2/authorize';
const SQUARE_TOKEN_URL = 'https://connect.squareup.com/oauth2/token';
const SQUARE_API_BASE = 'https://connect.squareup.com';
const SQUARE_API_VERSION = '2025-01-23';
const SQUARE_SCOPE = 'PAYMENTS_WRITE PAYMENTS_READ MERCHANT_PROFILE_READ';
const SQUARE_REDIRECT_URI = 'https://wrenqo.com/api/square/callback';

// A charge request is a few hundred bytes; 64 KB is far more than
// enough and keeps a bad client from stuffing the server.
const MAX_BODY_BYTES = 64 * 1024;
// A charge is at most $100,000 — far above any real invoice, and a
// hard cap so a bad client cannot ask Square for an absurd amount.
const MAX_CHARGE_CENTS = 10000000;

const SQUARE_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS square_tokens (
  business_id         TEXT NOT NULL,
  environment         TEXT NOT NULL DEFAULT 'sandbox',
  merchant_id         TEXT NOT NULL DEFAULT '',
  access_token        TEXT NOT NULL,
  refresh_token       TEXT,
  expires_at          TIMESTAMPTZ,
  refresh_expires_at  TIMESTAMPTZ,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (business_id, environment)
);
CREATE TABLE IF NOT EXISTS square_charges (
  id                  TEXT PRIMARY KEY,
  business_id         TEXT NOT NULL,
  invoice_id          TEXT NOT NULL,
  amount_cents        INTEGER NOT NULL,
  payment_id          TEXT NOT NULL,
  status              TEXT NOT NULL DEFAULT '',
  receipt_url         TEXT,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (business_id, payment_id)
);
-- P1 §16: card payments the Mobile Payments SDK queued OFFLINE on a
-- phone. The SDK gives no payment id for an offline payment, so the
-- app reports (invoice id + amount + location + attempt time) here
-- and the reconcile endpoint matches those rows against Square's
-- ListPayments by reference_id (= invoice id, set by the SDK) +
-- amount. A row is 'pending' until a COMPLETED Square payment
-- matches it, then 'matched'. Rows are business-scoped; the
-- reconcile endpoint is owner-only.
CREATE TABLE IF NOT EXISTS pending_square_payments (
  id                  TEXT PRIMARY KEY,
  business_id         TEXT NOT NULL,
  invoice_id          TEXT NOT NULL,
  amount_cents        INTEGER NOT NULL,
  location_id         TEXT NOT NULL DEFAULT '',
  attempted_at        TIMESTAMPTZ NOT NULL,
  status              TEXT NOT NULL DEFAULT 'pending',
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
`;

// Upgrades the original square_tokens table (PK business_id, no
// environment column) to the per-environment shape. Runs once per
// process via ensureSchema(); idempotent — the DO block only fires
// when the old single-column primary key is still there. The live
// table has no real seller connected yet (the sandbox connect test
// has not run), so this is a no-rows migration in practice.
const SQUARE_MIGRATION_SQL = `
ALTER TABLE square_tokens ADD COLUMN IF NOT EXISTS environment TEXT NOT NULL DEFAULT 'sandbox';
DO $$ BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'square_tokens_pkey'
      AND pg_get_constraintdef(oid) = 'PRIMARY KEY (business_id)'
  ) THEN
    ALTER TABLE square_tokens DROP CONSTRAINT square_tokens_pkey;
    ALTER TABLE square_tokens ADD PRIMARY KEY (business_id, environment);
  END IF;
END $$;
`;

// ------------------------------------------------------------ http helpers
// Mirrors quickbooks.js conventions: JSON responses and an HTML page
// for the browser-side callback result.

function jsonRes(res, status, obj) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(obj));
}

function htmlRes(res, status, html) {
  res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(html);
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

// Body reading with a hard cap (mirrors quickbooks.js): a body over
// the cap is rejected, not read into memory.
function readBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    let size = 0;
    let raw = '';
    let tooBig = false;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        tooBig = true;
        return;
      }
      raw += chunk.toString('utf8');
    });
    req.on('end', () => {
      if (tooBig) return reject(new Error('body too large'));
      resolve(raw);
    });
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
    const data = JSON.parse(raw || '{}');
    if (data === null || typeof data !== 'object' || Array.isArray(data)) {
      jsonRes(res, 400, { ok: false, error: 'invalid JSON' });
      return null;
    }
    return data;
  } catch (e) {
    jsonRes(res, 400, { ok: false, error: 'invalid JSON' });
    return null;
  }
}

function isDbFailure(err) {
  const code = String((err && err.code) || '');
  return (
    code.startsWith('08') ||
    ['ECONNREFUSED', 'ECONNRESET', 'ENOTFOUND', 'ETIMEDOUT', 'EPIPE'].includes(code) ||
    /connect|connection|timeout/i.test(String((err && err.message) || ''))
  );
}

function sqPage(title, body) {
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
      schemaPromise = (async () => {
        await rawPool.query(SQUARE_SCHEMA_SQL);
        // Upgrade a pre-existing single-environment table in place.
        await rawPool.query(SQUARE_MIGRATION_SQL);
      })().catch((e) => {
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

function isSquareRoute(method, urlPath) {
  if (method === 'GET' && urlPath === '/api/square/connect') return true;
  if (method === 'GET' && urlPath === '/api/square/callback') return true;
  if (method === 'GET' && urlPath === '/api/square/status') return true;
  if (method === 'POST' && urlPath === '/api/square/disconnect') return true;
  if (method === 'GET' && urlPath === '/api/square/authorize') return true;
  if (method === 'POST' && urlPath === '/api/square/charge') return true;
  if (method === 'POST' && urlPath === '/api/square/report-offline-payment') return true;
  if (method === 'POST' && urlPath === '/api/square/reconcile') return true;
  return false;
}

function handleSquareUnavailable(req, res, urlPath) {
  return jsonRes(res, 503, { ok: false, error: 'square unavailable' });
}

function registerSquareRoutes(ctx) {
  if (!ctx || typeof ctx.verifyAuthToken !== 'function') {
    throw new Error('registerSquareRoutes: ctx.verifyAuthToken is required');
  }
  const verifyAuthToken = ctx.verifyAuthToken;
  // pool is optional: null means no token storage (status is false,
  // connect/callback answer 503).
  const pool = ctx.pool ? schemaFirstPool(ctx.pool) : null;
  const stateKey = String(
    ctx.authKey || process.env.AUTH_SECRET || process.env.POLAR_WEBHOOK_SECRET || ''
  );

  // 'production' only when SQUARE_ENV says so; anything else (unset,
  // 'sandbox', a typo) is sandbox. Sandbox is the safe default: no
  // real money can move until the user deliberately flips the env.
  function squareEnv() {
    return String(process.env.SQUARE_ENV || 'sandbox').trim().toLowerCase() === 'production'
      ? 'production'
      : 'sandbox';
  }

  // Both environments talk to the same Square hosts; the credentials
  // decide which side the tokens belong to.
  function squareCreds() {
    if (squareEnv() === 'production') {
      return {
        appId: String(process.env.SQUARE_APP_ID || '').trim(),
        appSecret: String(process.env.SQUARE_APP_SECRET || '').trim(),
      };
    }
    return {
      appId: String(process.env.SQUARE_SANDBOX_APP_ID || '').trim(),
      appSecret: String(process.env.SQUARE_SANDBOX_APP_SECRET || '').trim(),
    };
  }

  function squareConfigured() {
    return Boolean(squareCreds().appId);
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

  async function handleConnect(req, res) {
    const email = verifyAuthToken(bearerToken(req));
    if (!email) return jsonRes(res, 401, { ok: false, error: 'invalid token' });
    if (!squareConfigured()) {
      return jsonRes(res, 503, { ok: false, error: 'Square not configured' });
    }
    if (!pool) {
      return jsonRes(res, 503, { ok: false, error: 'Square storage unavailable' });
    }
    // P0 §8: connecting the shop's money apps is owner-only. A
    // technician membership wins over the caller's own business (same
    // rule as sync.js), so a tech can never link the shop's business
    // to their own Square account.
    const membership = await membershipForEmail(email);
    if (membership && membership.role === 'technician') {
      return jsonRes(res, 403, { ok: false, error: 'owner only' });
    }
    const businessId = (membership && membership.businessId) ||
      await businessIdForEmail(email);
    if (!businessId) {
      return jsonRes(res, 503, { ok: false, error: 'Square storage unavailable' });
    }
    const state = signState(email, businessId, membership ? membership.role : 'owner');
    if (!state) {
      return jsonRes(res, 503, { ok: false, error: 'Square not configured' });
    }
    const params = new URLSearchParams({
      client_id: squareCreds().appId,
      redirect_uri: SQUARE_REDIRECT_URI,
      response_type: 'code',
      scope: SQUARE_SCOPE,
      state,
    });
    res.writeHead(302, { Location: SQUARE_AUTHORIZE_URL + '?' + params.toString() });
    return res.end();
  }

  async function handleCallback(req, res) {
    let url;
    try {
      url = new URL(req.url, 'http://localhost');
    } catch (e) {
      return htmlRes(res, 400, sqPage('Square', 'That link looks broken — please try connecting again from the Wrenqo app.'));
    }
    const error = String(url.searchParams.get('error') || '');
    if (error) {
      return htmlRes(res, 400, sqPage('Square not connected', 'Square said the sign-in was declined (' + escapeHtml(error) + '). Please try connecting again from the Wrenqo app.'));
    }
    const code = String(url.searchParams.get('code') || '');
    const state = String(url.searchParams.get('state') || '');
    if (!code) {
      return htmlRes(res, 400, sqPage('Square not connected', 'Square did not return a code. Please try connecting again from the Wrenqo app.'));
    }
    const verified = verifyState(state);
    if (!verified) {
      return htmlRes(res, 400, sqPage('Square not connected', 'That sign-in link expired or is not valid. Please try connecting again from the Wrenqo app.'));
    }
    // P0 §8: the state was signed at connect time by an owner, but a
    // replayed state — or a role that changed to technician since —
    // must never link a tech's account to the shop. Re-check the live
    // membership too; either check failing refuses the connection.
    if (verified.role !== 'owner') {
      return htmlRes(res, 403, sqPage('Square not connected', 'Only the business owner can connect Square. Please ask the shop owner to connect it.'));
    }
    const liveMembership = await membershipForEmail(verified.email);
    if (liveMembership && liveMembership.role === 'technician') {
      return htmlRes(res, 403, sqPage('Square not connected', 'Only the business owner can connect Square. Please ask the shop owner to connect it.'));
    }
    const creds = squareCreds();
    if (!creds.appId || !creds.appSecret) {
      return htmlRes(res, 503, sqPage('Square not configured', 'The Square connection is not set up on the server yet.'));
    }
    if (!pool) {
      return htmlRes(res, 503, sqPage('Square not available', 'The Square connection storage is not reachable right now. Please try again later.'));
    }
    // P1 §18: refuse the connect before exchanging the code when the
    // encryption key is missing — the auth code is single-use, so
    // exchanging it and then refusing to store the tokens would burn
    // the sign-in for nothing.
    if (!sqCrypto.keyAvailable()) {
      console.error('square connect refused: SQUARE_TOKEN_KEY is missing or malformed — token encryption is required');
      return htmlRes(res, 503, sqPage('Square not configured', 'Token encryption is not set up on the server yet. Please try again later.'));
    }
    // Exchange the authorization code for tokens. Square uses
    // client_secret_post: client_id + client_secret in the JSON body
    // (not an Authorization header). 10 s cap, like the server's
    // other outbound calls.
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    let tokenData = null;
    try {
      const tokenRes = await fetch(SQUARE_TOKEN_URL, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({
          client_id: creds.appId,
          client_secret: creds.appSecret,
          code,
          grant_type: 'authorization_code',
          redirect_uri: SQUARE_REDIRECT_URI,
        }),
        signal: controller.signal,
      });
      if (!tokenRes.ok) {
        console.error('square token exchange failed', tokenRes.status);
        return htmlRes(res, 502, sqPage('Square not connected', 'Square refused the sign-in. Please try connecting again from the Wrenqo app.'));
      }
      tokenData = await tokenRes.json();
    } catch (e) {
      console.error('square token exchange error', e.message);
      return htmlRes(res, 502, sqPage('Square not connected', 'Square could not be reached. Please try connecting again from the Wrenqo app.'));
    } finally {
      clearTimeout(timer);
    }
    if (!tokenData || !tokenData.access_token || !tokenData.merchant_id) {
      return htmlRes(res, 502, sqPage('Square not connected', 'Square returned an incomplete sign-in. Please try connecting again from the Wrenqo app.'));
    }
    // P1 §18: tokens are stored encrypted, never plaintext. A missing
    // key refuses the write — the tokens are never written raw.
    // Square's refresh_token may be absent (null stays null).
    const encAccess = sqCrypto.encrypt(String(tokenData.access_token));
    const encRefresh = tokenData.refresh_token ? sqCrypto.encrypt(String(tokenData.refresh_token)) : null;
    if (!encAccess || (tokenData.refresh_token && !encRefresh)) {
      console.error('square callback refused to store tokens: SQUARE_TOKEN_KEY is missing or malformed');
      return htmlRes(res, 503, sqPage('Square not configured', 'Token encryption is not set up on the server yet. Please try connecting again later.'));
    }
    try {
      await pool.query(
        `INSERT INTO square_tokens (business_id, environment, merchant_id, access_token, refresh_token, expires_at, refresh_expires_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, now())
         ON CONFLICT (business_id, environment) DO UPDATE SET
           merchant_id = EXCLUDED.merchant_id,
           access_token = EXCLUDED.access_token,
           refresh_token = EXCLUDED.refresh_token,
           expires_at = EXCLUDED.expires_at,
           refresh_expires_at = EXCLUDED.refresh_expires_at,
           updated_at = now()`,
        [
          verified.businessId,
          squareEnv(),
          String(tokenData.merchant_id),
          encAccess,
          encRefresh,
          tokenData.expires_at ? String(tokenData.expires_at) : null,
          tokenData.refresh_token_expires_at ? String(tokenData.refresh_token_expires_at) : null,
        ]
      );
    } catch (e) {
      if (isDbFailure(e)) {
        return htmlRes(res, 503, sqPage('Square not available', 'The Square connection storage is not reachable right now. Please try again later.'));
      }
      throw e;
    }
    return htmlRes(res, 200, sqPage(
      'Square connected',
      'Your Square account is connected to Wrenqo. From an invoice, ' +
      'use "Take card payment" to take a card payment from your ' +
      'customer — the money lands in this Square account. ' +
      'You can close this page.'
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
        'SELECT merchant_id FROM square_tokens WHERE business_id = $1 AND environment = $2',
        [businessId, squareEnv()]
      );
      if (!rows.length) return jsonRes(res, 200, { ok: true, connected: false });
      // P1 §15: Square access tokens expire after 30 days. Refresh
      // proactively when the stored token is expiring, so a connected
      // shop does not silently break a month after connecting. A
      // refresh that fails because the refresh token is dead deletes
      // the row (the shop must reconnect); a transient failure keeps
      // the row and the status stays connected — the next check
      // retries.
      const refreshed = await refreshAccessToken(businessId, false);
      if (refreshed && refreshed.error === 'refresh_token_expired') {
        return jsonRes(res, 200, { ok: true, connected: false, error: 'token_expired_reconnect' });
      }
      return jsonRes(res, 200, { ok: true, connected: true, merchantId: rows[0].merchant_id });
    } catch (e) {
      if (isDbFailure(e)) return jsonRes(res, 503, { ok: false, error: 'square unavailable' });
      throw e;
    }
  }

  // P1 §15 — disconnect (owner-only). Revokes the tokens at Square
  // (best-effort: a failed revoke never blocks the disconnect — the
  // row deletion is what disconnects the shop) and deletes the stored
  // square_tokens row for the current environment. A technician can
  // never disconnect the shop's Square account.
  async function handleDisconnect(req, res) {
    const email = verifyAuthToken(bearerToken(req));
    if (!email) return jsonRes(res, 401, { ok: false, error: 'invalid token' });
    if (!pool) return jsonRes(res, 503, { ok: false, error: 'Square storage unavailable' });
    const membership = await membershipForEmail(email);
    if (membership && membership.role === 'technician') {
      return jsonRes(res, 403, { ok: false, error: 'owner only' });
    }
    const businessId = (membership && membership.businessId) ||
      await businessIdForEmail(email);
    if (!businessId) return jsonRes(res, 200, { ok: true, disconnected: false });
    let accessToken = null;
    try {
      const { rows } = await pool.query(
        'SELECT access_token FROM square_tokens WHERE business_id = $1 AND environment = $2',
        [businessId, squareEnv()]
      );
      if (!rows.length) return jsonRes(res, 200, { ok: true, disconnected: false });
      // P1 §18: decrypt before revoking. A legacy row revokes with
      // its plaintext value; an undecryptable row skips the revoke
      // (the row deletion below is the disconnect either way).
      accessToken = sqCrypto.decrypt(rows[0].access_token);
      if (rows[0].access_token && accessToken === null) {
        console.error('square disconnect: stored token cannot be decrypted, skipping Square revoke — check SQUARE_TOKEN_KEY');
      }
    } catch (e) {
      if (isDbFailure(e)) return jsonRes(res, 503, { ok: false, error: 'square unavailable' });
      throw e;
    }
    if (accessToken && squareConfigured()) {
      const creds = squareCreds();
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 10000);
      try {
        await fetch('https://connect.squareup.com/oauth2/revoke', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
          body: JSON.stringify({ client_id: creds.appId, access_token: String(accessToken) }),
          signal: controller.signal,
        });
      } catch (e) {
        // Best-effort only: the row deletion below is the disconnect.
        console.error('square revoke failed (continuing with disconnect)', e.message);
      } finally {
        clearTimeout(timer);
      }
    }
    try {
      await pool.query(
        'DELETE FROM square_tokens WHERE business_id = $1 AND environment = $2',
        [businessId, squareEnv()]
      );
      await pool.query(
        'DELETE FROM pending_square_payments WHERE business_id = $1',
        [businessId]
      ).catch(() => { /* table ships with the step-16 schema; ignore until then */ });
    } catch (e) {
      if (isDbFailure(e)) return jsonRes(res, 503, { ok: false, error: 'square unavailable' });
      throw e;
    }
    return jsonRes(res, 200, { ok: true, disconnected: true });
  }

  // P1 §15 — used by server.js handleAuthDeleteAccount: when an
  // account is deleted, its stored Square tokens must go with it
  // (the P0 delete left them behind). Best-effort: returns the number
  // of rows deleted, never throws.
  async function deleteTokensForEmail(email) {
    if (!pool) return 0;
    try {
      const businessId = await businessIdForEmail(email);
      if (!businessId) return 0;
      const { rowCount } = await pool.query(
        'DELETE FROM square_tokens WHERE business_id = $1',
        [businessId]
      );
      await pool.query(
        'DELETE FROM pending_square_payments WHERE business_id = $1',
        [businessId]
      ).catch(() => { /* table ships with the step-16 schema */ });
      return rowCount || 0;
    } catch (e) {
      console.error('square deleteTokensForEmail failed', e.message);
      return 0;
    }
  }

  // P1 §18 — lazy migration of a plaintext row written before
  // encryption. The values do not change — only their storage form
  // does. Best-effort: a failed UPDATE never fails the caller's
  // request, and a missing key leaves the row working as plaintext
  // until the key is set.
  async function reEncryptLegacyRow(businessId, row) {
    if (!pool) return;
    if (!sqCrypto.isLegacy(row.access_token) && !sqCrypto.isLegacy(row.refresh_token)) return;
    const encAccess = sqCrypto.encrypt(String(row.access_token || ''));
    const encRefresh = row.refresh_token ? sqCrypto.encrypt(String(row.refresh_token)) : null;
    if (!encAccess || (row.refresh_token && !encRefresh)) return;
    try {
      await pool.query(
        'UPDATE square_tokens SET access_token = $2, refresh_token = $3, updated_at = now() WHERE business_id = $1 AND environment = $2',
        [businessId, squareEnv(), encAccess, encRefresh]
      );
      console.error('square legacy plaintext token row re-encrypted for business');
    } catch (e) { /* best-effort migration only */ }
  }

  // The shop's stored OAuth token for the current environment, or
  // null when the shop has not connected that environment yet.
  // Tokens are business-scoped; the business id always comes from
  // the server-side token, never from the client.
  async function merchantTokenFor(businessId) {
    if (!pool) return null;
    const { rows } = await pool.query(
      'SELECT merchant_id, access_token, refresh_token FROM square_tokens WHERE business_id = $1 AND environment = $2',
      [businessId, squareEnv()]
    );
    if (!rows.length) return null;
    // P1 §18: decrypt before handing the token out. An encrypted row
    // with no/invalid key cannot be used (null). A legacy row is
    // migrated in place while we are here.
    const accessToken = sqCrypto.decrypt(rows[0].access_token);
    if (accessToken === null) {
      console.error('square stored token cannot be decrypted — check SQUARE_TOKEN_KEY');
      return null;
    }
    await reEncryptLegacyRow(businessId, rows[0]);
    return { merchantId: rows[0].merchant_id, accessToken };
  }

  // P1 §15 — token refresh. Square access tokens expire after 30
  // days; the refresh token (90 days, rolling) is exchanged for a
  // fresh pair with grant_type=refresh_token. Returns
  // { ok, fresh, accessToken, merchantId } where fresh=true means a
  // new token was stored. When force is false, no call is made while
  // the stored token still has more than 5 minutes of life. When
  // Square answers invalid_grant the refresh token is dead — the row
  // is deleted so the shop is honestly "not connected" instead of
  // stuck on a token that can never work again. A network failure
  // returns ok:false and keeps the row untouched.
  async function refreshAccessToken(businessId, force) {
    if (!pool) return { ok: false, error: 'no_storage' };
    if (!squareConfigured()) return { ok: false, error: 'not_configured' };
    let row = null;
    try {
      const { rows } = await pool.query(
        'SELECT merchant_id, access_token, refresh_token, expires_at, refresh_expires_at FROM square_tokens WHERE business_id = $1 AND environment = $2',
        [businessId, squareEnv()]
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
    const accessToken = sqCrypto.decrypt(row.access_token);
    const refreshToken = row.refresh_token ? sqCrypto.decrypt(row.refresh_token) : null;
    if (accessToken === null || (row.refresh_token && refreshToken === null)) {
      console.error('square stored token cannot be decrypted — check SQUARE_TOKEN_KEY');
      return { ok: false, error: sqCrypto.keyAvailable() ? 'token_decrypt_failed' : 'token_encryption_not_configured' };
    }
    if (!force && !Number.isNaN(expiresMs) && expiresMs - Date.now() > 5 * 60 * 1000) {
      // Token still fresh — no refresh needed. Migrate a legacy row
      // in place while we are here (best-effort, never fails this).
      await reEncryptLegacyRow(businessId, row);
      return { ok: true, fresh: false, accessToken, merchantId: row.merchant_id };
    }
    if (!refreshToken) return { ok: false, error: 'no_refresh_token' };
    // P1 §18: refuse the refresh before calling Square when the key
    // is missing — the new tokens could not be stored encrypted, and
    // a refresh may consume the old refresh token. The stored row
    // stays untouched and keeps working until the key is set.
    if (!sqCrypto.keyAvailable()) {
      console.error('square token refresh refused: SQUARE_TOKEN_KEY is missing or malformed — keeping the stored row');
      return { ok: false, error: 'token_encryption_not_configured' };
    }
    const creds = squareCreds();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    let tokenData = null;
    let status = 0;
    try {
      const tokenRes = await fetch(SQUARE_TOKEN_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({
          client_id: creds.appId,
          client_secret: creds.appSecret,
          grant_type: 'refresh_token',
          refresh_token: refreshToken,
        }),
        signal: controller.signal,
      });
      status = tokenRes.status;
      if (tokenRes.ok) tokenData = await tokenRes.json();
    } catch (e) {
      console.error('square token refresh error', e.message);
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
          await pool.query(
            'DELETE FROM square_tokens WHERE business_id = $1 AND environment = $2',
            [businessId, squareEnv()]
          );
        } catch (e) { /* row already gone or DB down — status answers it */ }
        console.error('square refresh token dead for business, row deleted');
        return { ok: false, error: 'refresh_token_expired' };
      }
      console.error('square token refresh failed', status);
      return { ok: false, error: 'refresh_failed' };
    }
    // P1 §18: store the new pair encrypted. Square may not return a
    // new refresh token — then the old (decrypted) one is re-stored,
    // encrypted. The key was checked above, so encrypt() cannot fail
    // here except if the key vanished mid-flight; guard anyway and
    // keep the old row rather than writing plaintext.
    const newRefreshPlain = tokenData.refresh_token ? String(tokenData.refresh_token) : refreshToken;
    const encAccess = sqCrypto.encrypt(String(tokenData.access_token));
    const encRefresh = sqCrypto.encrypt(newRefreshPlain);
    if (!encAccess || !encRefresh) {
      console.error('square token refresh succeeded at Square but the new tokens cannot be stored encrypted — keeping the old row');
      return { ok: false, error: 'token_encryption_not_configured' };
    }
    try {
      await pool.query(
        `UPDATE square_tokens SET access_token = $3, refresh_token = $4,
           expires_at = $5, refresh_expires_at = $6, updated_at = now()
         WHERE business_id = $1 AND environment = $2`,
        [
          businessId,
          squareEnv(),
          encAccess,
          encRefresh,
          tokenData.expires_at ? String(tokenData.expires_at) : null,
          tokenData.refresh_token_expires_at ? String(tokenData.refresh_token_expires_at) : null,
        ]
      );
    } catch (e) {
      if (isDbFailure(e)) return { ok: false, error: 'unavailable' };
      throw e;
    }
    return {
      ok: true,
      fresh: true,
      accessToken: String(tokenData.access_token),
      merchantId: tokenData.merchant_id ? String(tokenData.merchant_id) : String(row.merchant_id || ''),
    };
  }

  // The shop's token with a refresh attempt first when the stored
  // token is expired or expiring. A dead refresh token returns null
  // (not connected any more); a transient refresh failure falls back
  // to the stored token, which Square may still accept for a short
  // grace period.
  async function freshMerchantTokenFor(businessId) {
    if (!pool) return null;
    const refreshed = await refreshAccessToken(businessId, false);
    if (!refreshed.ok) {
      if (refreshed.error === 'refresh_token_expired' || refreshed.error === 'not_connected') return null;
      return merchantTokenFor(businessId);
    }
    return { merchantId: refreshed.merchantId, accessToken: refreshed.accessToken };
  }

  // One Square API call with a 10 s cap, like the server's other
  // outbound calls. Returns { status, data } where data is the
  // parsed JSON body (or null). A network failure throws.
  async function squareFetch(path, accessToken) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    try {
      const res = await fetch(SQUARE_API_BASE + path, {
        method: 'GET',
        headers: {
          Authorization: 'Bearer ' + accessToken,
          'Square-Version': SQUARE_API_VERSION,
          Accept: 'application/json',
        },
        signal: controller.signal,
      });
      let data = null;
      try {
        data = await res.json();
      } catch (e) {
        data = null;
      }
      return { status: res.status, data };
    } finally {
      clearTimeout(timer);
    }
  }

  // GET /api/square/authorize — the credentials the Mobile Payments
  // SDK needs on the phone: the shop's own OAuth access token and
  // the location id to authorize against. The location comes from
  // Square's Locations API (first ACTIVE location), so the shop
  // never has to paste a location id anywhere.
  //
  // SECURITY: this hands the shop's OAuth token to the shop's own
  // phone. That is how Square's Mobile Payments SDK is designed —
  // authorization happens on the device — and the token is the
  // shop's own, not Wrenqo's. The app holds it in memory for one
  // payment session and never writes it to disk, never syncs it,
  // and never logs it. If the token is ever leaked, the shop can
  // revoke it from Square's dashboard (OAuth → Revoke).
  async function handleAuthorize(req, res) {
    const email = verifyAuthToken(bearerToken(req));
    if (!email) return jsonRes(res, 401, { ok: false, error: 'invalid token' });
    if (!pool) {
      return jsonRes(res, 503, { ok: false, error: 'Square storage unavailable' });
    }
    const businessId = await businessIdForEmail(email);
    if (!businessId) {
      return jsonRes(res, 503, { ok: false, error: 'Square storage unavailable' });
    }
    // P1 §15: refresh proactively when the stored token is expired or
    // expiring, so the shop does not have to reconnect every 30 days.
    let token = await freshMerchantTokenFor(businessId);
    if (!token) {
      return jsonRes(res, 409, { ok: false, error: 'square_not_connected' });
    }
    let locations = null;
    try {
      let fetched = await squareFetch('/v2/locations', token.accessToken);
      // P1 §15: a 401 here means the stored token died since the
      // proactive check (clock skew, or Square revoked it). Refresh
      // once and retry — only a second 401 means "reconnect".
      if (fetched.status === 401) {
        const retried = await refreshAccessToken(businessId, true);
        if (retried.ok && retried.accessToken) {
          token = { merchantId: retried.merchantId, accessToken: retried.accessToken };
          fetched = await squareFetch('/v2/locations', token.accessToken);
        }
      }
      const { status, data } = fetched;
      if (status === 401) {
        return jsonRes(res, 502, { ok: false, error: 'square_token_expired' });
      }
      if (status !== 200 || !data || !Array.isArray(data.locations)) {
        console.error('square locations failed', status);
        return jsonRes(res, 502, { ok: false, error: 'square unavailable' });
      }
      locations = data.locations;
    } catch (e) {
      console.error('square locations error', e.message);
      return jsonRes(res, 502, { ok: false, error: 'square unavailable' });
    }
    if (!locations.length) {
      return jsonRes(res, 502, { ok: false, error: 'square_no_location' });
    }
    const active = locations.find((l) => l.status === 'ACTIVE') || locations[0];
    if (!active || !active.id) {
      return jsonRes(res, 502, { ok: false, error: 'square_no_location' });
    }
    return jsonRes(res, 200, {
      ok: true,
      accessToken: token.accessToken,
      locationId: String(active.id),
      merchantId: token.merchantId,
      environment: squareEnv(),
    });
  }

  // POST /api/square/charge — VERIFIES a payment the Mobile Payments
  // SDK already took in the app. The SDK charges the card on the
  // phone (autocomplete); the app sends the Square payment id here,
  // and this endpoint re-reads that payment from Square with the
  // merchant token. It only answers ok when the payment exists, is
  // COMPLETED, and its amount matches the invoice balance the app
  // asked to charge. The app records the payment on the invoice
  // only after this answer, so a tampered client cannot invent a
  // payment, replay someone else's payment id, or change the amount.
  //
  // Idempotency: a verified payment is stored in square_charges keyed
  // by (business, payment_id). A retry of the same payment id returns
  // the stored result instead of calling Square again, so a flaky
  // connection can never record the same payment twice. A second,
  // separate payment on the same invoice has a different Square
  // payment id and is a different row.
  async function handleCharge(req, res) {
    const email = verifyAuthToken(bearerToken(req));
    if (!email) return jsonRes(res, 401, { ok: false, error: 'invalid token' });
    const data = await readJsonBody(req, res);
    if (!data) return;
    const invoiceId = String(data.invoiceId || '').trim();
    const paymentId = String(data.paymentId || '').trim();
    const amountCents = data.amountCents;
    if (!invoiceId || invoiceId.length > 128) {
      return jsonRes(res, 400, { ok: false, error: 'invalid invoiceId' });
    }
    if (!paymentId || paymentId.length > 128) {
      return jsonRes(res, 400, { ok: false, error: 'invalid paymentId' });
    }
    if (!Number.isInteger(amountCents) || amountCents <= 0 || amountCents > MAX_CHARGE_CENTS) {
      return jsonRes(res, 400, { ok: false, error: 'invalid amountCents' });
    }
    if (!pool) {
      return jsonRes(res, 503, { ok: false, error: 'Square storage unavailable' });
    }
    const businessId = await businessIdForEmail(email);
    if (!businessId) {
      return jsonRes(res, 503, { ok: false, error: 'Square storage unavailable' });
    }
    // P1 §15: refresh proactively when the stored token is expired or
    // expiring, so a payment does not fail on a stale token.
    let token = await freshMerchantTokenFor(businessId);
    if (!token) {
      return jsonRes(res, 409, { ok: false, error: 'square_not_connected' });
    }
    // Already verified? Return the stored result — never verify or
    // record the same Square payment twice.
    try {
      const { rows } = await pool.query(
        'SELECT status, receipt_url FROM square_charges WHERE business_id = $1 AND payment_id = $2',
        [businessId, paymentId]
      );
      if (rows.length) {
        return jsonRes(res, 200, {
          ok: true,
          duplicate: true,
          paymentId,
          status: rows[0].status,
          receiptUrl: rows[0].receipt_url || null,
        });
      }
    } catch (e) {
      if (isDbFailure(e)) return jsonRes(res, 503, { ok: false, error: 'square unavailable' });
      throw e;
    }
    // Re-read the payment from Square with the merchant token.
    let payment = null;
    try {
      let fetched = await squareFetch(
        '/v2/payments/' + encodeURIComponent(paymentId),
        token.accessToken
      );
      // P1 §15: a 401 here means the stored token died since the
      // proactive check. Refresh once and retry — only a second 401
      // means "reconnect". The payment is never recorded on a 401.
      if (fetched.status === 401) {
        const retried = await refreshAccessToken(businessId, true);
        if (retried.ok && retried.accessToken) {
          token = { merchantId: retried.merchantId, accessToken: retried.accessToken };
          fetched = await squareFetch(
            '/v2/payments/' + encodeURIComponent(paymentId),
            token.accessToken
          );
        }
      }
      const { status, data: sq } = fetched;
      if (status === 401) {
        return jsonRes(res, 502, { ok: false, error: 'square_token_expired' });
      }
      if (status === 404) {
        return jsonRes(res, 404, { ok: false, error: 'square_payment_not_found' });
      }
      if (status !== 200 || !sq || !sq.payment) {
        console.error('square payment lookup failed', status);
        return jsonRes(res, 502, { ok: false, error: 'square unavailable' });
      }
      payment = sq.payment;
    } catch (e) {
      console.error('square payment lookup error', e.message);
      return jsonRes(res, 502, { ok: false, error: 'square unavailable' });
    }
    // The payment must belong to this merchant, be finished, and be
    // for exactly the amount the app asked to charge.
    if (payment.merchant_id && token.merchantId && payment.merchant_id !== token.merchantId) {
      console.error('square payment merchant mismatch', businessId);
      return jsonRes(res, 409, { ok: false, error: 'square_payment_mismatch' });
    }
    if (payment.status !== 'COMPLETED') {
      return jsonRes(res, 409, {
        ok: false,
        error: 'square_payment_not_completed',
        status: String(payment.status || ''),
      });
    }
    const money = payment.amount_money || {};
    if (money.currency !== 'USD' || Number(money.amount) !== amountCents) {
      console.error('square payment amount mismatch', businessId, invoiceId);
      return jsonRes(res, 409, { ok: false, error: 'square_amount_mismatch' });
    }
    const receiptUrl = payment.receipt_url ? String(payment.receipt_url) : null;
    try {
      await pool.query(
        `INSERT INTO square_charges (id, business_id, invoice_id, amount_cents, payment_id, status, receipt_url)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (business_id, payment_id) DO NOTHING`,
        [
          'sqcharge_' + crypto.randomBytes(12).toString('hex'),
          businessId,
          invoiceId,
          amountCents,
          paymentId,
          'COMPLETED',
          receiptUrl,
        ]
      );
    } catch (e) {
      if (isDbFailure(e)) return jsonRes(res, 503, { ok: false, error: 'square unavailable' });
      throw e;
    }
    return jsonRes(res, 200, {
      ok: true,
      paymentId,
      status: 'COMPLETED',
      receiptUrl,
    });
  }

  // P1 §16 — records a card payment the Mobile Payments SDK queued
  // OFFLINE on the phone. The SDK's OfflinePayment carries no payment
  // id, so the app reports the invoice id + amount + location +
  // attempt time; reconcile matches it later against Square. Nothing
  // is recorded on the invoice here — only a COMPLETED Square payment
  // matched by reconcile ever becomes a recorded payment.
  async function handleReportOfflinePayment(req, res) {
    const email = verifyAuthToken(bearerToken(req));
    if (!email) return jsonRes(res, 401, { ok: false, error: 'invalid token' });
    const data = await readJsonBody(req, res);
    if (!data) return;
    const id = String(data.id || '').trim();
    const invoiceId = String(data.invoiceId || '').trim();
    const amountCents = data.amountCents;
    const locationId = String(data.locationId || '').trim();
    const attemptedAt = String(data.attemptedAt || '').trim();
    if (!id || id.length > 128) return jsonRes(res, 400, { ok: false, error: 'invalid id' });
    if (!invoiceId || invoiceId.length > 128) return jsonRes(res, 400, { ok: false, error: 'invalid invoiceId' });
    if (!Number.isInteger(amountCents) || amountCents <= 0 || amountCents > MAX_CHARGE_CENTS) {
      return jsonRes(res, 400, { ok: false, error: 'invalid amountCents' });
    }
    if (locationId.length > 128) return jsonRes(res, 400, { ok: false, error: 'invalid locationId' });
    const attemptedMs = Date.parse(attemptedAt);
    if (Number.isNaN(attemptedMs)) return jsonRes(res, 400, { ok: false, error: 'invalid attemptedAt' });
    if (!pool) return jsonRes(res, 503, { ok: false, error: 'Square storage unavailable' });
    const businessId = await businessIdForEmail(email);
    if (!businessId) return jsonRes(res, 503, { ok: false, error: 'Square storage unavailable' });
    try {
      await pool.query(
        `INSERT INTO pending_square_payments (id, business_id, invoice_id, amount_cents, location_id, attempted_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (id) DO NOTHING`,
        [id, businessId, invoiceId, amountCents, locationId, new Date(attemptedMs).toISOString()]
      );
    } catch (e) {
      if (isDbFailure(e)) return jsonRes(res, 503, { ok: false, error: 'square unavailable' });
      throw e;
    }
    return jsonRes(res, 200, { ok: true, id });
  }

  // P1 §16 — "Check for uploaded payments" (manual first, per the
  // plan's recommended default). Lists the shop's Square payments in
  // the window since the oldest pending attempt and matches each
  // pending row by reference_id (= invoice id, set by the SDK) +
  // exact amount. Only COMPLETED payments match. A matched payment is
  // stored in square_charges (same as /charge) so it can never be
  // recorded twice, and the pending row flips to 'matched'. The app
  // may also send its own local pending rows in the body — a phone
  // that queued offline could not report them at the time, so the
  // reconcile call itself delivers them (upserted by id).
  async function handleReconcile(req, res) {
    const email = verifyAuthToken(bearerToken(req));
    if (!email) return jsonRes(res, 401, { ok: false, error: 'invalid token' });
    if (!pool) return jsonRes(res, 503, { ok: false, error: 'Square storage unavailable' });
    const membership = await membershipForEmail(email);
    if (membership && membership.role === 'technician') {
      return jsonRes(res, 403, { ok: false, error: 'owner only' });
    }
    const businessId = (membership && membership.businessId) ||
      await businessIdForEmail(email);
    if (!businessId) return jsonRes(res, 503, { ok: false, error: 'Square storage unavailable' });
    const body = await readJsonBody(req, res);
    if (body === null) return;
    // Upsert any client-supplied pending rows first (phones that were
    // offline when they queued could not report at the time).
    const supplied = Array.isArray(body.pending) ? body.pending : [];
    for (const p of supplied) {
      const id = String((p && p.id) || '').trim();
      const invoiceId = String((p && p.invoiceId) || '').trim();
      const amountCents = p && p.amountCents;
      const locationId = String((p && p.locationId) || '').trim();
      const attemptedMs = Date.parse(String((p && p.attemptedAt) || ''));
      if (!id || id.length > 128 || !invoiceId || invoiceId.length > 128 ||
          !Number.isInteger(amountCents) || amountCents <= 0 || amountCents > MAX_CHARGE_CENTS ||
          locationId.length > 128 || Number.isNaN(attemptedMs)) {
        return jsonRes(res, 400, { ok: false, error: 'invalid pending row in body' });
      }
      try {
        await pool.query(
          `INSERT INTO pending_square_payments (id, business_id, invoice_id, amount_cents, location_id, attempted_at)
           VALUES ($1, $2, $3, $4, $5, $6)
           ON CONFLICT (id) DO NOTHING`,
          [id, businessId, invoiceId, amountCents, locationId, new Date(attemptedMs).toISOString()]
        );
      } catch (e) {
        if (isDbFailure(e)) return jsonRes(res, 503, { ok: false, error: 'square unavailable' });
        throw e;
      }
    }
    let pending = [];
    try {
      const { rows } = await pool.query(
        `SELECT id, invoice_id, amount_cents, location_id, attempted_at
         FROM pending_square_payments
         WHERE business_id = $1 AND status = 'pending'
         ORDER BY attempted_at ASC`,
        [businessId]
      );
      pending = rows;
    } catch (e) {
      if (isDbFailure(e)) return jsonRes(res, 503, { ok: false, error: 'square unavailable' });
      throw e;
    }
    if (!pending.length) {
      return jsonRes(res, 200, { ok: true, matched: [], unmatched: [], paymentsChecked: 0 });
    }
    let token = await freshMerchantTokenFor(businessId);
    if (!token) {
      return jsonRes(res, 409, { ok: false, error: 'square_not_connected' });
    }
    // Location: prefer the one the offline payment was taken at; fall
    // back to the first ACTIVE location.
    let locationId = '';
    for (const p of pending) {
      if (p.location_id) { locationId = p.location_id; break; }
    }
    if (!locationId) {
      try {
        let fetched = await squareFetch('/v2/locations', token.accessToken);
        if (fetched.status === 401) {
          const retried = await refreshAccessToken(businessId, true);
          if (retried.ok && retried.accessToken) {
            token = { merchantId: retried.merchantId, accessToken: retried.accessToken };
            fetched = await squareFetch('/v2/locations', token.accessToken);
          }
        }
        if (fetched.status === 401) return jsonRes(res, 502, { ok: false, error: 'square_token_expired' });
        if (fetched.status === 200 && fetched.data && Array.isArray(fetched.data.locations) && fetched.data.locations.length) {
          const active = fetched.data.locations.find((l) => l.status === 'ACTIVE') || fetched.data.locations[0];
          locationId = String(active.id || '');
        }
      } catch (e) {
        console.error('square reconcile locations error', e.message);
        return jsonRes(res, 502, { ok: false, error: 'square unavailable' });
      }
    }
    if (!locationId) {
      return jsonRes(res, 502, { ok: false, error: 'square_no_location' });
    }
    // List Square payments from an hour before the oldest attempt
    // (phone clock skew) to now — the upload can land hours after the
    // tap when the phone stayed offline. Follow cursor pagination.
    const oldestMs = pending.reduce((min, p) => {
      const t = Date.parse(String(p.attempted_at || ''));
      return Number.isNaN(t) ? min : Math.min(min, t);
    }, Date.now());
    const beginTime = new Date(oldestMs - 3600 * 1000).toISOString();
    const endTime = new Date().toISOString();
    const squarePayments = [];
    let cursor = null;
    try {
      for (let page = 0; page < 20; page++) {
        const params = new URLSearchParams({
          location_id: locationId,
          begin_time: beginTime,
          end_time: endTime,
          limit: '100',
        });
        if (cursor) params.set('cursor', cursor);
        let fetched = await squareFetch('/v2/payments?' + params.toString(), token.accessToken);
        if (fetched.status === 401) {
          const retried = await refreshAccessToken(businessId, true);
          if (retried.ok && retried.accessToken) {
            token = { merchantId: retried.merchantId, accessToken: retried.accessToken };
            fetched = await squareFetch('/v2/payments?' + params.toString(), token.accessToken);
          }
        }
        if (fetched.status === 401) return jsonRes(res, 502, { ok: false, error: 'square_token_expired' });
        if (fetched.status !== 200 || !fetched.data || !Array.isArray(fetched.data.payments)) {
          console.error('square reconcile list failed', fetched.status);
          return jsonRes(res, 502, { ok: false, error: 'square unavailable' });
        }
        squarePayments.push(...fetched.data.payments);
        cursor = fetched.data.cursor || null;
        if (!cursor) break;
      }
    } catch (e) {
      console.error('square reconcile list error', e.message);
      return jsonRes(res, 502, { ok: false, error: 'square unavailable' });
    }
    // Match: reference_id (invoice id) + exact amount + COMPLETED.
    // Each Square payment matches at most one pending row, so a
    // double-tap offline can never record the same payment twice.
    const usedPaymentIds = new Set();
    const matched = [];
    const unmatched = [];
    for (const p of pending) {
      const hit = squarePayments.find((sp) =>
        !usedPaymentIds.has(String(sp.id || '')) &&
        String(sp.reference_id || '') === String(p.invoice_id) &&
        sp.amount_money && Number(sp.amount_money.amount) === Number(p.amount_cents) &&
        sp.status === 'COMPLETED' &&
        (!sp.merchant_id || !token.merchantId || String(sp.merchant_id) === String(token.merchantId))
      );
      if (!hit) {
        unmatched.push({
          id: String(p.id),
          invoiceId: String(p.invoice_id),
          amountCents: Number(p.amount_cents),
          attemptedAt: String(p.attempted_at),
        });
        continue;
      }
      usedPaymentIds.add(String(hit.id));
      const paymentId = String(hit.id);
      const receiptUrl = hit.receipt_url ? String(hit.receipt_url) : null;
      let alreadyRecorded = false;
      try {
        const { rows } = await pool.query(
          'SELECT 1 FROM square_charges WHERE business_id = $1 AND payment_id = $2',
          [businessId, paymentId]
        );
        alreadyRecorded = rows.length > 0;
        if (!alreadyRecorded) {
          await pool.query(
            `INSERT INTO square_charges (id, business_id, invoice_id, amount_cents, payment_id, status, receipt_url)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (business_id, payment_id) DO NOTHING`,
            [
              'sqcharge_' + crypto.randomBytes(12).toString('hex'),
              businessId,
              String(p.invoice_id),
              Number(p.amount_cents),
              paymentId,
              'COMPLETED',
              receiptUrl,
            ]
          );
        }
        await pool.query(
          "UPDATE pending_square_payments SET status = 'matched' WHERE id = $1 AND business_id = $2",
          [String(p.id), businessId]
        );
      } catch (e) {
        if (isDbFailure(e)) return jsonRes(res, 503, { ok: false, error: 'square unavailable' });
        throw e;
      }
      matched.push({
        invoiceId: String(p.invoice_id),
        amountCents: Number(p.amount_cents),
        paymentId,
        receiptUrl,
        status: 'COMPLETED',
        alreadyRecorded,
      });
    }
    return jsonRes(res, 200, {
      ok: true,
      matched,
      unmatched,
      paymentsChecked: squarePayments.length,
    });
  }

  async function squareHandler(req, res, urlPath) {
    try {
      if (req.method === 'GET' && urlPath === '/api/square/connect') {
        await handleConnect(req, res);
        return true;
      }
      if (req.method === 'GET' && urlPath === '/api/square/callback') {
        await handleCallback(req, res);
        return true;
      }
      if (req.method === 'GET' && urlPath === '/api/square/status') {
        await handleStatus(req, res);
        return true;
      }
      if (req.method === 'POST' && urlPath === '/api/square/disconnect') {
        await handleDisconnect(req, res);
        return true;
      }
      if (req.method === 'GET' && urlPath === '/api/square/authorize') {
        await handleAuthorize(req, res);
        return true;
      }
      if (req.method === 'POST' && urlPath === '/api/square/charge') {
        await handleCharge(req, res);
        return true;
      }
      if (req.method === 'POST' && urlPath === '/api/square/report-offline-payment') {
        await handleReportOfflinePayment(req, res);
        return true;
      }
      if (req.method === 'POST' && urlPath === '/api/square/reconcile') {
        await handleReconcile(req, res);
        return true;
      }
      return false;
    } catch (err) {
      console.error('square route error', err);
      if (!res.headersSent) {
        if (isDbFailure(err)) {
          jsonRes(res, 503, { ok: false, error: 'square unavailable' });
        } else {
          jsonRes(res, 500, { ok: false, error: 'square failed' });
        }
      }
      return true;
    }
  }

  // P1 §15: server.js calls this from handleAuthDeleteAccount so a
  // deleted account's Square tokens are removed with it.
  squareHandler.deleteTokensForEmail = deleteTokensForEmail;
  return squareHandler;
}

module.exports = { registerSquareRoutes, isSquareRoute, handleSquareUnavailable, createTokenCrypto };
