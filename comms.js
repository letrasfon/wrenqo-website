// Wrenqo automated customer emails — server module (Phase D, D1).
//
// The app never emails a customer itself: it calls POST /api/comms/send
// at the right moment (job finished, invoice sent, payment recorded,
// on my way, due reminders) and this module decides, sends and logs.
// Booking confirmations are different — the server already sends one
// when a booking is accepted (booking.js handleRespond); that path now
// goes through this module too (toggle + dedupe) via
// sendBookingConfirmation, wired in server.js.
//
//   POST /api/comms/send      { type, refId, variant?, customerEmail,
//                               customerName?, shopName?, jobTitle?,
//                               jobDateLabel?, jobTimeLabel?, jobAddress?,
//                               invoiceNumber?, amountCents?, balanceCents?,
//                               dueDateLabel?, portalUrl? }
//                             -> { ok, sent, alreadySent?, disabled? }
//   GET  /api/comms/settings  -> { ok, settings: { type: enabled } }
//   POST /api/comms/settings  { type, enabled } (owner only)
//   GET  /api/comms/log?limit= -> { ok, log: [...] } (owner only)
//
// Rules (the anti-spam core of D1):
// - One email per (business, type, ref, variant), enforced by a UNIQUE
//   key on comms_log. A repeat call answers alreadySent and sends
//   nothing. A send that FAILED (or crashed mid-send, 'pending' older
//   than 10 minutes) may be retried.
// - The owner turns each type on/off (comms_settings). Defaults:
//   booking_confirmed + invoice_sent ON, everything else OFF.
// - Money emails (invoice_sent, payment_received, overdue_reminder)
//   are owner-only to trigger; the other types any team member may
//   trigger (a technician finishing a job sends the thank-you).
// - No customer email, no send: the app skips silently, and the
//   server 400s a missing/invalid customerEmail.
// - Sends go through the caller's Resend-first / SMTP-fallback
//   sendMail adapter (same as booking.js) — this module never talks
//   to Resend directly.
// - Fail-safe like sync: no DATABASE_URL -> the comms paths answer
//   401 (bad token) then 503, and the app's triggers stay silent.
'use strict';

const crypto = require('crypto');

const MAX_BODY_BYTES = 100000;
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
const MAX_STR = 500;
const RETRY_AFTER_MS = 10 * 60 * 1000;

// Every automated email D1 sends. label/description are shown in the
// app's Settings toggles; defaultOn is the out-of-the-box value the
// parent task set: booking confirmation + invoice sent ON, rest OFF.
const COMMS_TYPES = {
  booking_confirmed: {
    label: 'Booking confirmed',
    description: 'Sent when a booking request is accepted.',
    defaultOn: true,
  },
  job_reminder: {
    label: 'Appointment reminder',
    description: 'Day-before and morning-of reminders for a job.',
    defaultOn: false,
  },
  on_my_way: {
    label: "I'm on my way",
    description: 'Sent when the technician heads to the job.',
    defaultOn: false,
  },
  job_completed: {
    label: 'Job completed thank-you',
    description: 'Sent when a job is finished.',
    defaultOn: false,
  },
  // Phase E: automated review requests (email only — SMS needs
  // Twilio, out of scope). One per job, after the owner's delay.
  review_request: {
    label: 'Review request',
    description: 'Asks for a Google review after a job — once, after your delay.',
    defaultOn: false,
  },
  invoice_sent: {
    label: 'Invoice sent',
    description: 'Sent when an invoice is marked sent.',
    defaultOn: true,
  },
  payment_received: {
    label: 'Payment received',
    description: 'Receipt sent when a payment is recorded.',
    defaultOn: false,
  },
  overdue_reminder: {
    label: 'Overdue reminder',
    description: 'Sent once when an invoice goes overdue.',
    defaultOn: false,
  },
  // Phase P: a nudge when a sent quote gets no reply after the
  // owner's delay (default 3 days). One per quote, ever — the
  // UNIQUE key on comms_log enforces it. Owner-only to trigger:
  // a quote is the owner's price.
  quote_follow_up: {
    label: 'Quote follow-up',
    description: 'A nudge when a sent quote gets no reply after your delay.',
    defaultOn: false,
  },
};

// Variants: only job_reminder has any. Anything else must use ''.
const TYPE_VARIANTS = {
  job_reminder: new Set(['day_before', 'morning_of']),
  // Phase G follow-up: repeat overdue reminders are distinct sends.
  // The first uses variant '' (as before); "remind again" uses
  // reminder_2, reminder_3, ... — the server dedupes on (business,
  // type, ref, variant), so without these a second reminder could
  // never go out. A RegExp (not a Set) because the count is open-ended.
  overdue_reminder: /^reminder_[0-9]+$/,
};

// Money emails are owner-only to trigger (matches the app: marking
// sent / recording a payment are owner-only there too).
const MONEY_TYPES = new Set([
  'invoice_sent',
  'payment_received',
  'overdue_reminder',
  // Phase P: a quote follow-up is about the owner's price.
  'quote_follow_up',
]);

const COMMS_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS comms_settings (
  business_id TEXT NOT NULL,
  type        TEXT NOT NULL,
  enabled     BOOLEAN NOT NULL DEFAULT true,
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (business_id, type)
);
CREATE TABLE IF NOT EXISTS comms_log (
  id             TEXT PRIMARY KEY,
  business_id    TEXT NOT NULL,
  type           TEXT NOT NULL,
  ref_id         TEXT NOT NULL,
  variant        TEXT NOT NULL DEFAULT '',
  customer_email TEXT NOT NULL DEFAULT '',
  subject        TEXT NOT NULL DEFAULT '',
  status         TEXT NOT NULL DEFAULT 'pending',
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (business_id, type, ref_id, variant)
);
CREATE INDEX IF NOT EXISTS comms_log_business_idx
  ON comms_log (business_id, created_at DESC);
`;

// ------------------------------------------------------------ http helpers
// Mirrors sync.js / media.js conventions: JSON responses, a byte-capped
// body read, and a 400 on unparseable JSON instead of a silent {}.

function jsonRes(res, status, obj) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(obj));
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

async function readJsonBody(req, res, maxBytes) {
  let raw = '';
  try {
    raw = await readBody(req, maxBytes || MAX_BODY_BYTES);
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

// ------------------------------------------------------------------- auth
// Same verifier shape as sync.js (buildVerifyToken): ctx.verifyToken
// wins, then ctx.verifyAuthToken (the live server's (token) => email),
// then a local copy keyed by ctx.authKey / env.

function bearerToken(req) {
  const header = String((req.headers && req.headers.authorization) || '');
  return header.startsWith('Bearer ') ? header.slice(7) : '';
}

function verifyTokenString(token, key) {
  if (!key || !token) return null;
  const dot = String(token).lastIndexOf('.');
  if (dot < 0) return null;
  const payload = String(token).slice(0, dot);
  const sig = String(token).slice(dot + 1);
  const expected = crypto
    .createHmac('sha256', key)
    .update(payload)
    .digest('base64url');
  const a = Buffer.from(sig, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const data = JSON.parse(
      Buffer.from(payload, 'base64url').toString('utf8'),
    );
    if (!data.email || !data.exp || data.exp < Math.floor(Date.now() / 1000)) {
      return null;
    }
    return String(data.email);
  } catch (e) {
    return null;
  }
}

function buildVerifyToken(ctx) {
  if (typeof ctx.verifyToken === 'function') return ctx.verifyToken;
  if (typeof ctx.verifyAuthToken === 'function') {
    const verifyAuthToken = ctx.verifyAuthToken;
    return (req) => verifyAuthToken(bearerToken(req));
  }
  const key = String(
    ctx.authKey ||
      process.env.AUTH_SECRET ||
      process.env.POLAR_WEBHOOK_SECRET ||
      '',
  );
  return (req) => verifyTokenString(bearerToken(req), key);
}

// Returns the caller's lowercased email, or null after sending a 401.
async function requireAuth(req, res, verifyToken) {
  const email = await verifyToken(req);
  if (!email) {
    jsonRes(res, 401, { ok: false, error: 'invalid token' });
    return null;
  }
  return String(email).trim().toLowerCase();
}

// ------------------------------------------------------- business tenancy
// Same rule as sync.js: the caller's membership wins; with no
// membership at all a business is auto-created with them as owner.

async function findMembership(db, email) {
  const out = await db.query(
    `SELECT business_id, role FROM members WHERE email = $1
     ORDER BY (role = 'technician') DESC, joined_at ASC LIMIT 1`,
    [email],
  );
  if (!out.rows.length) return null;
  return { businessId: out.rows[0].business_id, role: out.rows[0].role };
}

async function resolveBusiness(pool, email) {
  const existing = await findMembership(pool, email);
  if (existing) return existing;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const created = await client.query(
      'INSERT INTO businesses (owner_email) VALUES ($1) RETURNING id',
      [email],
    );
    const businessId = created.rows[0].id;
    await client.query(
      `INSERT INTO members (business_id, email, role) VALUES ($1, $2, 'owner')`,
      [businessId, email],
    );
    await client.query('COMMIT');
    return { businessId, role: 'owner' };
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    if (e && e.code === '23505') {
      const again = await findMembership(pool, email);
      if (again) return again;
    }
    throw e;
  } finally {
    client.release();
  }
}

// ------------------------------------------------------------ schema
// Created on first use (media.js pattern): one promise per pool, so
// concurrent first requests share a single CREATE run.

const schemaPromises = new Map();

function ensureSchema(pool) {
  if (!schemaPromises.has(pool)) {
    schemaPromises.set(
      pool,
      pool.query(COMMS_SCHEMA_SQL).catch((e) => {
        schemaPromises.delete(pool);
        throw e;
      }),
    );
  }
  return schemaPromises.get(pool);
}

// ------------------------------------------------------------ toggles + log

async function isTypeEnabled(pool, businessId, type) {
  const out = await pool.query(
    'SELECT enabled FROM comms_settings WHERE business_id = $1 AND type = $2',
    [businessId, type],
  );
  if (!out.rows.length) return COMMS_TYPES[type].defaultOn;
  return out.rows[0].enabled === true;
}

async function getAllSettings(pool, businessId) {
  const out = await pool.query(
    'SELECT type, enabled FROM comms_settings WHERE business_id = $1',
    [businessId],
  );
  const settings = {};
  for (const type of Object.keys(COMMS_TYPES)) {
    settings[type] = COMMS_TYPES[type].defaultOn;
  }
  for (const row of out.rows) {
    if (Object.prototype.hasOwnProperty.call(settings, row.type)) {
      settings[row.type] = row.enabled === true;
    }
  }
  return settings;
}

// Claims one (business, type, ref, variant) send: inserts a 'pending'
// log row and returns true when this caller won the claim. Returns
// false when the email already went out (or another send is in flight
// right now). A 'failed' row — or a 'pending' row older than
// RETRY_AFTER_MS (a crashed send) — is cleared so the email can be
// retried instead of being blocked forever.
async function claimLog(pool, businessId, type, refId, variant, email, subject) {
  const id = crypto.randomUUID();
  const inserted = await pool.query(
    `INSERT INTO comms_log
       (id, business_id, type, ref_id, variant, customer_email, subject, status)
     VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending')
     ON CONFLICT (business_id, type, ref_id, variant) DO NOTHING
     RETURNING id`,
    [id, businessId, type, refId, variant, email, subject],
  );
  if (inserted.rows.length) return true;
  const existing = await pool.query(
    `SELECT status, created_at FROM comms_log
     WHERE business_id = $1 AND type = $2 AND ref_id = $3 AND variant = $4`,
    [businessId, type, refId, variant],
  );
  if (!existing.rows.length) return false;
  const row = existing.rows[0];
  const stalePending =
    row.status === 'pending' &&
    Date.now() - new Date(row.created_at).getTime() > RETRY_AFTER_MS;
  if (row.status === 'failed' || stalePending) {
    await pool.query(
      `DELETE FROM comms_log
       WHERE business_id = $1 AND type = $2 AND ref_id = $3 AND variant = $4`,
      [businessId, type, refId, variant],
    );
    const retried = await pool.query(
      `INSERT INTO comms_log
         (id, business_id, type, ref_id, variant, customer_email, subject, status)
       VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending')
       ON CONFLICT (business_id, type, ref_id, variant) DO NOTHING
       RETURNING id`,
      [crypto.randomUUID(), businessId, type, refId, variant, email, subject],
    );
    return retried.rows.length > 0;
  }
  return false;
}

async function markLog(pool, businessId, type, refId, variant, status) {
  await pool.query(
    `UPDATE comms_log SET status = $1
     WHERE business_id = $2 AND type = $3 AND ref_id = $4 AND variant = $5`,
    [status, businessId, type, refId, variant],
  );
}

// ------------------------------------------------------------ templates
// Plain text, short, US English. Every email names the shop, the job
// or invoice, and what happens next. The app sends display strings
// (jobDateLabel etc.) computed in the customer's local time, so the
// server never does date math across time zones.

function money(cents) {
  const n = Number.isFinite(cents) ? Math.max(0, Math.trunc(cents)) : 0;
  return (n / 100).toFixed(2);
}

function portalLine(portalUrl, what) {
  if (!portalUrl) return '';
  return `\nYou can see ${what} here: ${portalUrl}\n`;
}

function renderTemplate(type, variant, p) {
  const shop = p.shopName || 'your service shop';
  const name = p.customerName || 'there';
  const job = p.jobTitle || '';
  const when =
    [p.jobDateLabel, p.jobTimeLabel].filter(Boolean).join(' at ') || '';
  const where = p.jobAddress ? ` at ${p.jobAddress}` : '';
  switch (type) {
    case 'booking_confirmed': {
      return {
        subject: 'Your booking is accepted',
        text: [
          `Hi ${name},`,
          '',
          `Good news — your booking request with ${shop} has been accepted.`,
          '',
          `Service: ${p.service || job || '-'}`,
          `Preferred date: ${p.jobDateLabel || '-'}`,
          '',
          'The business will be in touch to confirm the time.',
          '',
          'Thanks,',
          shop,
        ].join('\n'),
      };
    }
    case 'job_reminder': {
      const dayWord = variant === 'day_before' ? 'tomorrow' : 'today';
      return {
        subject: `Reminder: your "${job}" appointment ${dayWord}`,
        text: [
          `Hi ${name},`,
          '',
          `A quick reminder — ${shop} is coming for "${job}" ${dayWord}` +
            `${when ? `, ${when}` : ''}${where}.`,
          '',
          'If you need to change the time, just reply to this email.',
          '',
          'Thanks,',
          shop,
        ].join('\n'),
      };
    }
    case 'on_my_way': {
      return {
        subject: `On my way — ${job}`,
        text: [
          `Hi ${name},`,
          '',
          `This is ${shop}. I'm on my way for your "${job}" appointment${where}.`,
          portalLine(p.portalUrl, 'your jobs and invoices'),
          'See you soon.',
          '',
          'Thanks,',
          shop,
        ].join('\n'),
      };
    }
    case 'job_completed': {
      return {
        subject: `All done — ${job}`,
        text: [
          `Hi ${name},`,
          '',
          `Thanks for choosing ${shop}. Your "${job}" job is done.`,
          portalLine(p.portalUrl, 'your invoice'),
          'If anything needs a second look, just reply to this email.',
          '',
          'Thanks,',
          shop,
        ].join('\n'),
      };
    }
    case 'review_request': {
      return {
        subject: `How did we do? — ${job}`,
        text: [
          `Hi ${name},`,
          '',
          `Thanks for choosing ${shop}. Your "${job}" job is done.`,
          '',
          'If you were happy with the work, please leave us a Google review — it helps other people find us:',
          '',
          p.reviewLink,
          '',
          'Thanks,',
          shop,
        ].join('\n'),
      };
    }
    case 'invoice_sent': {
      return {
        subject: `Invoice ${p.invoiceNumber} from ${shop}`,
        text: [
          `Hi ${name},`,
          '',
          `Here is your invoice ${p.invoiceNumber} from ${shop}` +
            (job ? ` for "${job}".` : '.'),
          '',
          `Amount due: $${money(p.amountCents)}`,
          `Due: ${p.dueDateLabel || 'on receipt'}`,
          portalLine(p.portalUrl, 'it'),
          'Thanks,',
          shop,
        ].join('\n'),
      };
    }
    case 'payment_received': {
      return {
        subject: `Payment received — invoice ${p.invoiceNumber}`,
        text: [
          `Hi ${name},`,
          '',
          `Thanks — ${shop} received your payment of $${money(p.amountCents)}` +
            ` for invoice ${p.invoiceNumber}.`,
          '',
          `Balance left: $${money(p.balanceCents)}.`,
          '',
          'Thanks,',
          shop,
        ].join('\n'),
      };
    }
    case 'overdue_reminder': {
      return {
        subject: `Overdue invoice ${p.invoiceNumber} — ${shop}`,
        text: [
          `Hi ${name},`,
          '',
          `A quick note — invoice ${p.invoiceNumber} from ${shop}` +
            (job ? ` for "${job}"` : '') +
            ` was due ${p.dueDateLabel || 'recently'}. ` +
            `The amount still due is $${money(p.balanceCents)}.`,
          portalLine(p.portalUrl, 'it'),
          'If you already paid, please ignore this. Otherwise, reply to ' +
            'this email and we will sort it out.',
          '',
          'Thanks,',
          shop,
        ].join('\n'),
      };
    }
    case 'quote_follow_up': {
      return {
        subject: `Still thinking it over? — ${p.quoteTitle}`,
        text: [
          `Hi ${name},`,
          '',
          `A quick check-in from ${shop} — we sent you a quote for ` +
            `"${p.quoteTitle}"${p.amountCents > 0 ? `, ${money(p.amountCents)} in total` : ''}` +
            `${p.validUntilLabel ? `, valid until ${p.validUntilLabel}` : ''}.`,
          '',
          'No rush — but if you have any questions about the price or ' +
            'the work, just reply to this email and we will talk it through.',
          portalLine(p.portalUrl, 'your quote'),
          'Thanks,',
          shop,
        ].join('\n'),
      };
    }
    default:
      return null;
  }
}

// Per-type payload requirements (400 when missing). The app always
// sends these; the check is the backstop for any other caller.
function validatePayload(type, variant, d) {
  const needStr = (field) =>
    typeof d[field] === 'string' && d[field].trim().length > 0;
  const needInt = (field) =>
    Number.isInteger(d[field]) && d[field] >= 0;
  switch (type) {
    case 'job_reminder':
      if (!needStr('jobTitle')) return 'jobTitle is required';
      if (!needStr('jobDateLabel')) return 'jobDateLabel is required';
      break;
    case 'on_my_way':
    case 'job_completed':
      if (!needStr('jobTitle')) return 'jobTitle is required';
      break;
    case 'review_request':
      if (!needStr('jobTitle')) return 'jobTitle is required';
      if (!needStr('reviewLink')) return 'reviewLink is required';
      break;
    case 'quote_follow_up':
      if (!needStr('quoteTitle')) return 'quoteTitle is required';
      if (!needInt('amountCents')) return 'amountCents is required';
      break;
    case 'invoice_sent':
      if (!needStr('invoiceNumber')) return 'invoiceNumber is required';
      if (!needInt('amountCents')) return 'amountCents is required';
      break;
    case 'payment_received':
      if (!needStr('invoiceNumber')) return 'invoiceNumber is required';
      if (!needInt('amountCents')) return 'amountCents is required';
      if (!needInt('balanceCents')) return 'balanceCents is required';
      break;
    case 'overdue_reminder':
      if (!needStr('invoiceNumber')) return 'invoiceNumber is required';
      if (!needInt('balanceCents')) return 'balanceCents is required';
      break;
    default:
      break;
  }
  return null;
}

function cleanPayload(d) {
  const str = (field) => {
    const v = d[field];
    // node-postgres returns DATE columns as Date objects.
    if (v instanceof Date) return v.toISOString().slice(0, 10);
    if (typeof v !== 'string') return '';
    return v.trim().slice(0, MAX_STR);
  };
  const cents = (field) => {
    const v = d[field];
    return Number.isInteger(v) && v >= 0 ? v : 0;
  };
  return {
    customerName: str('customerName'),
    shopName: str('shopName'),
    jobTitle: str('jobTitle'),
    quoteTitle: str('quoteTitle'),
    validUntilLabel: str('validUntilLabel'),
    jobDateLabel: str('jobDateLabel'),
    jobTimeLabel: str('jobTimeLabel'),
    jobAddress: str('jobAddress'),
    service: str('service'),
    invoiceNumber: str('invoiceNumber'),
    dueDateLabel: str('dueDateLabel'),
    portalUrl: str('portalUrl'),
    reviewLink: str('reviewLink'),
    amountCents: cents('amountCents'),
    balanceCents: cents('balanceCents'),
  };
}

// ------------------------------------------------------------ handlers

// Shared core: toggle check, dedupe claim, render, send, log. Used by
// POST /api/comms/send and by sendBookingConfirmation below. Returns
// { sent, alreadySent, disabled } — never throws for a skipped send.
async function sendOne(pool, sendMail, businessId, type, variant, refId, email, payload) {
  if (!(await isTypeEnabled(pool, businessId, type))) {
    return { sent: false, alreadySent: false, disabled: true };
  }
  const rendered = renderTemplate(type, variant, payload);
  if (!rendered) return { sent: false, alreadySent: false, disabled: false };
  const claimed = await claimLog(
    pool, businessId, type, refId, variant, email, rendered.subject,
  );
  if (!claimed) return { sent: false, alreadySent: true, disabled: false };
  let sent = false;
  try {
    sent = !!(await sendMail({
      to: email,
      subject: rendered.subject,
      text: rendered.text,
    }));
  } catch (e) {
    console.error('comms send error', type, e);
    sent = false;
  }
  await markLog(pool, businessId, type, refId, variant, sent ? 'sent' : 'failed');
  if (!sent) console.error('comms send failed for', type, refId);
  return { sent, alreadySent: false, disabled: false };
}

async function handleCommsSend(req, res, pool, verifyToken, sendMail) {
  const email = await requireAuth(req, res, verifyToken);
  if (!email) return;
  const data = await readJsonBody(req, res);
  if (data === null) return;
  const type = String(data.type || '').trim();
  if (!Object.prototype.hasOwnProperty.call(COMMS_TYPES, type)) {
    return jsonRes(res, 400, { ok: false, error: 'unknown comms type' });
  }
  // Booking confirmations have exactly one path: the server sends
  // them when a booking is accepted (booking.js via
  // sendBookingConfirmation). The app calling this endpoint for them
  // would risk a second send, so it is refused outright.
  if (type === 'booking_confirmed') {
    return jsonRes(res, 400, {
      ok: false,
      error: 'booking confirmations are sent automatically when a booking is accepted',
    });
  }
  const variant = String(data.variant || '').trim();
  const allowed = TYPE_VARIANTS[type];
  const variantOk = allowed instanceof RegExp
    ? variant === '' || allowed.test(variant)
    : allowed
      ? allowed.has(variant)
      : variant === '';
  if (!variantOk) {
    return jsonRes(res, 400, { ok: false, error: 'invalid variant for this type' });
  }
  const refId = String(data.refId || '').trim();
  if (!refId || refId.length > 128) {
    return jsonRes(res, 400, { ok: false, error: 'refId is required' });
  }
  const customerEmail = String(data.customerEmail || '').trim().toLowerCase();
  if (!EMAIL_RE.test(customerEmail)) {
    return jsonRes(res, 400, { ok: false, error: 'valid customerEmail is required' });
  }
  const payloadError = validatePayload(type, variant, data);
  if (payloadError) {
    return jsonRes(res, 400, { ok: false, error: payloadError });
  }
  const biz = await resolveBusiness(pool, email);
  if (MONEY_TYPES.has(type) && biz.role !== 'owner') {
    return jsonRes(res, 403, {
      ok: false,
      error: 'only the business owner can send this email',
    });
  }
  const payload = cleanPayload(data);
  const result = await sendOne(
    pool, sendMail, biz.businessId, type, variant, refId, customerEmail, payload,
  );
  return jsonRes(res, 200, { ok: true, ...result });
}

async function handleCommsSettingsGet(req, res, pool, verifyToken) {
  const email = await requireAuth(req, res, verifyToken);
  if (!email) return;
  const biz = await resolveBusiness(pool, email);
  const settings = await getAllSettings(pool, biz.businessId);
  return jsonRes(res, 200, { ok: true, settings });
}

async function handleCommsSettingsSet(req, res, pool, verifyToken) {
  const email = await requireAuth(req, res, verifyToken);
  if (!email) return;
  const data = await readJsonBody(req, res);
  if (data === null) return;
  const type = String(data.type || '').trim();
  if (!Object.prototype.hasOwnProperty.call(COMMS_TYPES, type)) {
    return jsonRes(res, 400, { ok: false, error: 'unknown comms type' });
  }
  if (typeof data.enabled !== 'boolean') {
    return jsonRes(res, 400, { ok: false, error: 'enabled must be a boolean' });
  }
  const biz = await resolveBusiness(pool, email);
  if (biz.role !== 'owner') {
    return jsonRes(res, 403, {
      ok: false,
      error: 'only the business owner can change email settings',
    });
  }
  await pool.query(
    `INSERT INTO comms_settings (business_id, type, enabled, updated_at)
     VALUES ($1, $2, $3, now())
     ON CONFLICT (business_id, type) DO UPDATE
       SET enabled = EXCLUDED.enabled, updated_at = now()`,
    [biz.businessId, type, data.enabled],
  );
  return jsonRes(res, 200, { ok: true, type, enabled: data.enabled });
}

async function handleCommsLog(req, res, pool, verifyToken) {
  const email = await requireAuth(req, res, verifyToken);
  if (!email) return;
  const biz = await resolveBusiness(pool, email);
  if (biz.role !== 'owner') {
    return jsonRes(res, 403, {
      ok: false,
      error: 'only the business owner can see the send log',
    });
  }
  const url = new URL(req.url, 'http://localhost');
  let limit = parseInt(url.searchParams.get('limit') || '20', 10);
  if (!Number.isFinite(limit) || limit < 1) limit = 20;
  if (limit > 50) limit = 50;
  const out = await pool.query(
    `SELECT type, ref_id AS "refId", variant, customer_email AS "customerEmail",
            subject, status, created_at AS "createdAt"
     FROM comms_log WHERE business_id = $1
     ORDER BY created_at DESC LIMIT $2`,
    [biz.businessId, limit],
  );
  return jsonRes(res, 200, { ok: true, log: out.rows });
}

// ------------------------------------------------------------ booking
// The booking confirmation, sent from booking.js handleRespond. Same
// toggle + dedupe as the app-triggered path; the booking row carries
// the shop email (for business resolution) as shopEmail.

async function sendBookingConfirmation(pool, sendMail, booking) {
  if (!booking || !booking.email) return false;
  const email = String(booking.email).trim().toLowerCase();
  if (!EMAIL_RE.test(email)) return false;
  const shopEmail = String(booking.shopEmail || '').trim().toLowerCase();
  if (!shopEmail || !EMAIL_RE.test(shopEmail)) return false;
  try {
    await ensureSchema(pool);
    const biz = await resolveBusiness(pool, shopEmail);
    const payload = cleanPayload({
      customerName: booking.customer_name,
      shopName: booking.shop_name,
      service: booking.service || booking.trade,
      jobDateLabel: booking.preferred_date,
    });
    const result = await sendOne(
      pool, sendMail, biz.businessId, 'booking_confirmed', '',
      String(booking.id), email, payload,
    );
    return result.sent;
  } catch (e) {
    console.error('comms booking confirmation error', e);
    return false;
  }
}

// ------------------------------------------------------------ router

function isDbFailure(err) {
  const code = String((err && err.code) || '');
  return (
    code.startsWith('08') ||
    ['ECONNREFUSED', 'ECONNRESET', 'ENOTFOUND', 'ETIMEDOUT', 'EPIPE'].includes(code) ||
    /connect|connection|timeout/i.test(String((err && err.message) || ''))
  );
}

function registerCommsRoutes(ctx) {
  if (!ctx || !ctx.pool) {
    throw new Error('registerCommsRoutes: ctx.pool (a pg Pool) is required');
  }
  if (typeof ctx.sendMail !== 'function') {
    throw new Error('registerCommsRoutes: ctx.sendMail({to, subject, text}) is required');
  }
  const pool = ctx.pool;
  const sendMail = ctx.sendMail;
  const verifyToken = buildVerifyToken(ctx);
  return async function commsRouteHandler(req, res, urlPath) {
    try {
      await ensureSchema(pool);
      if (req.method === 'POST' && urlPath === '/api/comms/send') {
        await handleCommsSend(req, res, pool, verifyToken, sendMail);
        return true;
      }
      if (req.method === 'GET' && urlPath === '/api/comms/settings') {
        await handleCommsSettingsGet(req, res, pool, verifyToken);
        return true;
      }
      if (req.method === 'POST' && urlPath === '/api/comms/settings') {
        await handleCommsSettingsSet(req, res, pool, verifyToken);
        return true;
      }
      if (req.method === 'GET' && urlPath === '/api/comms/log') {
        await handleCommsLog(req, res, pool, verifyToken);
        return true;
      }
      return false;
    } catch (err) {
      console.error('comms route error', err);
      if (!res.headersSent) {
        if (isDbFailure(err)) {
          jsonRes(res, 503, { ok: false, error: 'comms unavailable' });
        } else {
          jsonRes(res, 500, { ok: false, error: 'comms failed' });
        }
      }
      return true;
    }
  };
}

function isCommsRoute(method, urlPath) {
  if (method === 'POST' && urlPath === '/api/comms/send') return true;
  if (method === 'GET' && urlPath === '/api/comms/settings') return true;
  if (method === 'POST' && urlPath === '/api/comms/settings') return true;
  if (method === 'GET' && urlPath === '/api/comms/log') return true;
  return false;
}

module.exports = {
  registerCommsRoutes,
  isCommsRoute,
  sendBookingConfirmation,
  COMMS_TYPES,
  // Exported for the node smoke test (test-review-request.js): the
  // template and validation are pure functions of their inputs.
  renderTemplate,
  validatePayload,
};
