// Wrenqo customer portal + owner web dashboard — server module
// (Postgres-backed).
//
// Two web views over the data the app already syncs
// (sync_records, written by ./sync.js):
//
//   Customer portal — the shop gives one customer a private link,
//   /portal/<code>. The customer sees their own jobs, invoices
//   (with balances), payment history and quotes — nothing else, no
//   sign-in, the unguessable code is the key, exactly like the booking
//   page. The app registers the code per customer (POST
//   /api/portal/register). Phase J1: a customer can approve or decline
//   a SENT quote from the portal (POST /api/portal/quote-decision);
//   the decision is written back onto the quote's sync record, so the
//   app sees it on the next pull. A customer who lost their link can
//   ask for it by email (POST /api/portal/request-link) — the answer
//   is the same whether or not a portal exists for that email.
//
//   Owner dashboard — /dashboard. The owner signs in with the same
//   email one-time code as the app (/api/auth/*) and sees the whole
//   business read-only: jobs, customers, invoices and what is owed.
//
// Fail-safe, mirroring booking/sync: with no DATABASE_URL (or an
// unreachable database) the API answers 503, the pages answer with a
// friendly "not available" page, and nothing else in the server is
// affected. Tables this module owns (portal_links) are created lazily.
//
// Usage:
//   const portal = require('./portal.js');
//   const portalHandler = portal.registerPortalRoutes({ pool, verifyAuthToken });
//   if (portal.isPortalRoute(req.method, urlPath)) { ... }

const MAX_BODY_BYTES = 64 * 1024;

const PORTAL_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS portal_links (
  code TEXT PRIMARY KEY,
  business_id TEXT,
  customer_id TEXT NOT NULL,
  customer_name TEXT NOT NULL DEFAULT '',
  shop_name TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
`;

// ------------------------------------------------------------ http helpers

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

// ------------------------------------------------------- pure helpers (J1)
//
// These are exported for the node smoke test (portal_smoke_test.js) —
// they carry no I/O, so the decision rules can be checked without a
// database.

/// Rolling-window per-IP limiter, same shape as the OTP limiter in
/// server.js (30/hour there). The portal link endpoint is stricter —
/// 10/hour — because it sends email to a customer inbox.
function createCountLimiter(maxPerHour) {
  const hits = new Map();
  return function allowed(req) {
    const forwarded = String((req.headers && req.headers['x-forwarded-for']) || '')
      .split(',')[0]
      .trim();
    const ip = forwarded || String((req.socket && req.socket.remoteAddress) || 'unknown');
    const now = Date.now();
    const recent = (hits.get(ip) || []).filter((t) => now - t < 3600000);
    if (recent.length >= maxPerHour) {
      hits.set(ip, recent);
      return false;
    }
    recent.push(now);
    hits.set(ip, recent);
    return true;
  };
}

/// The note a customer leaves when declining a quote in the portal.
/// Trimmed and capped at 500 characters — the app enforces the same
/// cap (Quote.cleanDecisionNote), so a long note can never desync the
/// two sides.
function cleanDecisionNote(note) {
  const trimmed = String(note || '').trim();
  if (trimmed.length <= 500) return trimmed;
  return trimmed.substring(0, 500);
}

/// Validates a portal quote decision BEFORE any write. Returns
/// {ok:true, note} or {ok:false, error} where error is one of:
/// 'approvals_off' (owner turned portal approvals off — caller maps to
/// 403), 'already_decided' (quote is not 'sent' any more — caller maps
/// to a 200 idempotent answer carrying currentStatus), 'bad_decision'
/// (decision is not 'accepted'/'declined' — caller maps to 400).
function validateQuoteDecision({ status, decision, approvalsEnabled, note }) {
  if (!approvalsEnabled) return { ok: false, error: 'approvals_off' };
  if (decision !== 'accepted' && decision !== 'declined') {
    return { ok: false, error: 'bad_decision' };
  }
  if (status !== 'sent') {
    return { ok: false, error: 'already_decided', currentStatus: status };
  }
  return {
    ok: true,
    note: decision === 'declined' ? cleanDecisionNote(note) : '',
  };
}

/// The amount the customer pays for a quote — mirrors Quote.totalCents
/// in the app: with price tiers, the selected tier's amount (first tier
/// when none is picked); without tiers, the line-item sum.
function quoteTotalCents(data) {
  const tiers = parseItems(data.tiersJson);
  if (tiers.length) {
    const selected =
      tiers.find((t) => String(t.id || '') === String(data.selectedTierId || '')) ||
      tiers[0];
    return parseInt(selected.amountCents, 10) || 0;
  }
  return parseItems(data.items).reduce(
    (sum, li) => sum + (parseInt(li && li.priceCents, 10) || 0),
    0,
  );
}

/// Quotes for one customer, as the portal shows them. Drafts are left
/// out — a quote the shop has not sent is not the customer's business
/// yet. The selected tier's name rides along so the page can say which
/// price option the total is.
function shapeQuotes(records) {
  return records
    .filter((q) => ['sent', 'accepted', 'declined'].includes(String(q.status || '')))
    .map((q) => {
      const tiers = parseItems(q.tiersJson);
      const selected =
        tiers.length === 0
          ? null
          : tiers.find((t) => String(t.id || '') === String(q.selectedTierId || '')) ||
            tiers[0];
      return {
        id: String(q.id || ''),
        title: q.title || '',
        status: q.status || '',
        totalCents: quoteTotalCents(q),
        tierName: selected ? selected.name || '' : '',
        createdAt: q.createdAt || null,
        validUntil: q.validUntil || null,
        items: parseItems(q.items).map((li) => ({
          description: li.description || '',
          priceCents: parseInt(li && li.priceCents, 10) || 0,
        })),
        declineNote: q.declineNote || '',
        decidedAt: q.decidedAt || null,
      };
    })
    .sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')));
}

/// Payment history for one customer: their payments, newest first, with
/// the invoice number each one belongs to.
function shapePayments(records, invoices) {
  const numberById = new Map();
  for (const inv of invoices || []) {
    numberById.set(String(inv.id || ''), inv.number || '');
  }
  return records
    .filter((p) => numberById.has(String(p.invoiceId || '')))
    .map((p) => ({
      id: String(p.id || ''),
      invoiceNumber: numberById.get(String(p.invoiceId || '')) || '',
      amountCents: parseInt(p.amountCents, 10) || 0,
      method: p.method || '',
      createdAt: p.createdAt || null,
    }))
    .sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')))
    .slice(0, 50);
}

/// Whether this shop lets customers approve quotes in the portal.
/// Read off the newest 'portal_settings' sync record; missing or
/// malformed data means approvals stay ON — the shop must explicitly
/// turn them off, and a bad record must never lock customers out.
function portalApprovalsEnabled(records) {
  let latest = null;
  for (const r of records || []) {
    if (!latest || String(r.updatedAt || '') > String(latest.updatedAt || '')) {
      latest = r;
    }
  }
  if (!latest) return true;
  const raw = latest.approvalsEnabled;
  if (typeof raw === 'boolean') return raw;
  if (typeof raw === 'number') return raw !== 0;
  return true;
}

// Server-side write-back for a portal decision: the same LWW upsert
// sync.js uses, so the app pulls the decided quote like any other
// sync change. The WHERE clause keeps a newer owner edit from being
// clobbered — rowCount 0 means "read again and retry once".
const QUOTE_DECISION_UPSERT_SQL = `
  INSERT INTO sync_records (business_id, entity, record_id, data, updated_at, deleted)
  VALUES ($1, 'quotes', $2, $3, $4, false)
  ON CONFLICT (business_id, entity, record_id) DO UPDATE
    SET data = EXCLUDED.data,
        updated_at = EXCLUDED.updated_at,
        deleted = EXCLUDED.deleted,
        received_at = now()
    WHERE EXCLUDED.updated_at > sync_records.updated_at`;

// ------------------------------------------------------------- lazy schema

function schemaFirstPool(rawPool) {
  let schemaPromise = null;
  function ensureSchema() {
    if (!schemaPromise) {
      schemaPromise = rawPool.query(PORTAL_SCHEMA_SQL).catch((e) => {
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

// ------------------------------------------------------------ data shaping

function parseItems(raw) {
  try {
    const arr = typeof raw === 'string' ? JSON.parse(raw) : raw;
    return Array.isArray(arr) ? arr : [];
  } catch (e) {
    return [];
  }
}

// A sync record's data as an object (pg usually hands back the parsed
// JSONB value already; a text column would hand back a string).
function asObject(raw) {
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) return raw;
  try {
    const parsed = JSON.parse(String(raw || '{}'));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? parsed
      : {};
  } catch (e) {
    return {};
  }
}

function invoiceTotals(data) {
  const items = parseItems(data.items);
  const subtotal = items.reduce(
    (sum, li) => sum + (parseInt(li && li.priceCents, 10) || 0),
    0,
  );
  const taxBps = parseInt(data.taxRateBps, 10) || 0;
  const tax = Math.round((subtotal * taxBps) / 10000);
  return { subtotal, tax, total: subtotal + tax };
}

async function loadBusinessRecords(pool, businessId) {
  const { rows } = await pool.query(
    `SELECT entity, record_id, data, deleted FROM sync_records
      WHERE business_id = $1`,
    [businessId],
  );
  const byEntity = new Map();
  for (const row of rows) {
    if (row.deleted) continue;
    if (!byEntity.has(row.entity)) byEntity.set(row.entity, []);
    byEntity.get(row.entity).push(row.data || {});
  }
  return byEntity;
}

function shapeInvoices(records, payments) {
  const paidByInvoice = new Map();
  for (const p of payments) {
    const key = String(p.invoiceId || '');
    paidByInvoice.set(key, (paidByInvoice.get(key) || 0) + (parseInt(p.amountCents, 10) || 0));
  }
  return records.map((inv) => {
    const totals = invoiceTotals(inv);
    const paid = paidByInvoice.get(String(inv.id || '')) || 0;
    return {
      number: inv.number || '',
      title: inv.title || '',
      status: inv.status || '',
      totalCents: totals.total,
      paidCents: paid,
      balanceCents: Math.max(0, totals.total - paid),
      dueDate: inv.dueDate || null,
      createdAt: inv.createdAt || null,
    };
  });
}

function shapeJobs(records) {
  return records
    .map((j) => ({
      id: j.id || '',
      title: j.title || '',
      status: j.status || '',
      scheduledAt: j.scheduledAt || null,
      address: j.address || '',
      priceCents: parseInt(j.priceCents, 10) || 0,
      customerId: j.customerId || '',
    }))
    .sort((a, b) => String(a.scheduledAt || '').localeCompare(String(b.scheduledAt || '')));
}

// ------------------------------------------------------------------- ETA
// Phase U1 — ETA math (server twin of the app's route_planner.dart:
// same 40 km/h average driving speed, same rounding, same 30-minute
// freshness window). The portal ETA is a snapshot from the tech's
// last-known location, never a live stream.

function etaHaversineMeters(lat1, lng1, lat2, lng2) {
  const r = 6371000;
  const toRad = (d) => (d * Math.PI) / 180;
  const dLat = toRad(lat2 - lat1);
  const dLng = toRad(lng2 - lng1);
  const a =
    Math.sin(dLat / 2) * Math.sin(dLat / 2) +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) *
      Math.sin(dLng / 2) * Math.sin(dLng / 2);
  return 2 * r * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

function etaMinutesFor(distanceMeters) {
  if (!(distanceMeters > 0)) return 0;
  return Math.ceil(((distanceMeters / 1000) / 40) * 60);
}

function formatEtaText(minutes) {
  if (!(minutes > 0)) return 'about 5 min';
  // Never round down to 0 — a 2-minute drive is "about 5 min", not
  // "about 0 min".
  const rounded = Math.max(5, Math.round(minutes / 5) * 5);
  if (rounded < 60) return `about ${rounded} min`;
  const hours = Math.floor(rounded / 60);
  const rest = rounded % 60;
  if (rest === 0) return `about ${hours} hr`;
  return `about ${hours} hr ${rest} min`;
}

// ------------------------------------------------------------------- pages

function pageShell(title, inner) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>${escapeHtml(title)} — Wrenqo</title>
<style>
  body { margin:0; font-family: -apple-system, 'Segoe UI', Roboto, Arial, sans-serif; background:#F5F7FA; color:#1A2A3A; }
  .wrap { max-width: 720px; margin: 0 auto; padding: 20px 16px 40px; }
  header { background:#0F2A43; color:#fff; padding: 22px 16px; }
  header .wrap { padding: 0 16px; }
  h1 { font-size: 22px; margin: 0 0 4px; }
  header p { margin: 0; color:#C7D3E0; font-size: 14px; }
  .brand { color:#E8A317; font-weight: 800; letter-spacing: .4px; font-size: 13px; text-transform: uppercase; }
  .card { background:#fff; border:1px solid #E2E8F0; border-radius: 14px; padding: 16px; margin-top: 14px; }
  .card h2 { font-size: 16px; margin: 0 0 10px; color:#0F2A43; }
  .row { display:flex; justify-content: space-between; gap: 12px; padding: 9px 0; border-top: 1px solid #EEF2F6; }
  .row:first-of-type { border-top: none; }
  .muted { color:#5A6B7C; font-size: 13px; }
  .amt { font-weight: 700; white-space: nowrap; }
  .due { color:#B3261E; font-weight: 700; }
  .ok { color:#1E7D4D; font-weight: 700; }
  .chip { display:inline-block; font-size: 12px; font-weight: 700; padding: 2px 8px; border-radius: 999px; background:#E8F0FE; color:#0F2A43; }
  input { width: 100%; box-sizing: border-box; padding: 13px; font-size: 16px; border: 1px solid #CBD5E1; border-radius: 10px; margin: 6px 0 12px; }
  button { background:#E8A317; color:#0A1E30; border: none; font-weight: 800; font-size: 16px; padding: 14px 18px; border-radius: 10px; width: 100%; cursor: pointer; }
  button.secondary { background:#fff; border: 1px solid #CBD5E1; color:#0F2A43; margin-top: 10px; }
  .err { color:#B3261E; font-size: 14px; min-height: 18px; }
  footer { text-align:center; color:#5A6B7C; font-size: 12px; margin-top: 26px; }
</style>
</head>
<body>
${inner}
</body>
</html>`;
}

function portalPage(code, shopName) {
  const inner = `
<header><div class="wrap">
  <div class="brand">Wrenqo customer portal</div>
  <h1>${escapeHtml(shopName || 'Your service shop')}</h1>
  <p>Your jobs and invoices, kept up to date by your shop.</p>
</div></header>
<div class="wrap">
  <div id="content"><div class="card"><p class="muted">Loading your information…</p></div></div>
  <footer>Powered by Wrenqo · This page only shows your own jobs, invoices and quotes.<br><a href="/portal">Lost your portal link? Get it by email</a></footer>
</div>
<script>
  var CODE = ${JSON.stringify(code)};
  function esc(s) { return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;'); }
  function showDecline(id) { var el = document.getElementById('decline-' + id); if (el) el.style.display = 'block'; }
  function decideQuote(id, decision) {
    var errEl = document.getElementById('err-' + id);
    if (errEl) errEl.textContent = '';
    var noteEl = document.getElementById('note-' + id);
    var note = noteEl ? noteEl.value : '';
    fetch('/api/portal/quote-decision', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({code: CODE, quoteId: id, decision: decision, note: note})})
      .then(function(r) { return r.json(); })
      .then(function(d) {
        if (!d.ok) { if (errEl) errEl.textContent = d.error || 'Could not save your decision.'; return; }
        // Reload the portal data so the quote shows its new status.
        location.reload();
      })
      .catch(function() { if (errEl) errEl.textContent = 'Network error — try again.'; });
  }
  function cents(c) { return '$' + (c / 100).toLocaleString('en-US', {minimumFractionDigits: 2, maximumFractionDigits: 2}); }
  function dateStr(s) { if (!s) return ''; var d = new Date(s); return isNaN(d) ? '' : d.toLocaleDateString('en-US', {weekday: 'short', month: 'short', day: 'numeric', year: 'numeric'}); }
  function statusLabel(s) { return ({scheduled: 'Scheduled', in_progress: 'In progress', completed: 'Finished', invoiced: 'Invoiced', paid: 'Paid', draft: 'Draft', sent: 'Sent', accepted: 'Accepted', declined: 'Declined', partial: 'Partially paid', overdue: 'Overdue'})[s] || s; }
  function lastSeenText(s) { if (!s) return ''; var mins = Math.floor((Date.now() - new Date(s).getTime()) / 60000); if (mins < 1) return 'just now'; if (mins < 60) return mins + ' min ago'; var h = Math.floor(mins / 60); if (h < 24) return h + ' hr ago'; var d = Math.floor(h / 24); return d + ' day' + (d === 1 ? '' : 's') + ' ago'; }
  fetch('/api/portal/data?code=' + encodeURIComponent(CODE))
    .then(function(r) { return r.json(); })
    .then(function(d) {
      var el = document.getElementById('content');
      if (!d.ok) { el.innerHTML = '<div class="card"><h2>Not available</h2><p class="muted">' + (d.error || 'This portal link is not active.') + '</p></div>'; return; }
      var html = '';
      html += '<div class="card"><h2>Your jobs</h2>';
      if (!d.jobs.length) html += '<p class="muted">No jobs on record yet.</p>';
      d.jobs.forEach(function(j) {
        html += '<div class="row"><div><div>' + j.title + '</div><div class="muted">' + dateStr(j.scheduledAt) + (j.address ? ' · ' + j.address : '') + '</div></div><span class="chip">' + statusLabel(j.status) + '</span></div>';
      });
      html += '</div>';
      // Phase U1: the ETA line for the next job lands here (one fetch
      // after the page renders; empty when no location is shared).
      html += '<div id="eta"></div>';
      html += '<div class="card"><h2>Your invoices</h2>';
      if (!d.invoices.length) html += '<p class="muted">No invoices yet.</p>';
      d.invoices.forEach(function(inv) {
        html += '<div class="row"><div><div>Invoice ' + inv.number + '</div><div class="muted">' + statusLabel(inv.status) + (inv.dueDate ? ' · Due ' + dateStr(inv.dueDate) : '') + '</div></div><div style="text-align:right"><div class="amt">' + cents(inv.totalCents) + '</div>' +
          (inv.balanceCents > 0 ? '<div class="due">Balance ' + cents(inv.balanceCents) + '</div>' : '<div class="ok">Paid in full</div>') + '</div></div>';
      });
      html += '</div>';
      html += '<div class="card"><h2>Your quotes</h2>';
      if (!d.quotes || !d.quotes.length) html += '<p class="muted">No quotes yet.</p>';
      (d.quotes || []).forEach(function(q) {
        html += '<div class="row"><div><div>' + esc(q.title) + (q.tierName ? ' · ' + esc(q.tierName) : '') + '</div><div class="muted">' + statusLabel(q.status) + (q.validUntil ? ' · Valid until ' + dateStr(q.validUntil) : '') + '</div>';
        if (q.items && q.items.length) {
          html += '<div class="muted">' + q.items.map(function(li) { return esc(li.description) + ' — ' + cents(li.priceCents); }).join('<br>') + '</div>';
        }
        if (q.status === 'declined' && q.declineNote) html += '<div class="muted">Your note: ' + esc(q.declineNote) + '</div>';
        html += '</div><div style="text-align:right"><div class="amt">' + cents(q.totalCents) + '</div></div></div>';
        if (q.status === 'sent' && d.approvalsEnabled) {
          html += '<div id="decide-' + esc(q.id) + '"><button onclick="decideQuote(\'' + esc(q.id) + '\', \'accepted\')">Approve this quote</button>' +
            '<button class="secondary" onclick="showDecline(\'' + esc(q.id) + '\')">Decline</button>' +
            '<div id="decline-' + esc(q.id) + '" style="display:none; margin-top:10px"><input id="note-' + esc(q.id) + '" placeholder="A short note for your shop (optional)" maxlength="500">' +
            '<button class="secondary" onclick="decideQuote(\'' + esc(q.id) + '\', \'declined\')">Send decline</button></div>' +
            '<p class="err" id="err-' + esc(q.id) + '"></p></div>';
        }
      });
      html += '</div>';
      if ((d.quotes || []).some(function(q) { return q.status === 'sent'; }) && !d.approvalsEnabled) {
        html += '<div class="card"><p class="muted">Your shop handles quote approvals directly — call or email them to accept a quote.</p></div>';
      }
      html += '<div class="card"><h2>Payment history</h2>';
      if (!d.payments || !d.payments.length) html += '<p class="muted">No payments on record yet.</p>';
      (d.payments || []).forEach(function(p) {
        html += '<div class="row"><div><div>Invoice ' + esc(p.invoiceNumber) + '</div><div class="muted">' + dateStr(p.createdAt) + (p.method ? ' · ' + esc(p.method) : '') + '</div></div><div class="amt ok">' + cents(p.amountCents) + '</div></div>';
      });
      html += '</div>';
      if (d.totalBalanceCents > 0) html += '<div class="card"><h2>Total balance due: ' + cents(d.totalBalanceCents) + '</h2><p class="muted">Questions about a job or an invoice? Contact ' + (d.shopName || 'your shop') + ' directly.</p></div>';
      el.innerHTML = html;
      // Phase U1: ETA for the next upcoming job — one fetch, one line.
      // A snapshot from the technician's last-known location, not a
      // live stream; a stale or missing location shows no ETA rather
      // than a made-up one.
      var upcoming = null;
      (d.jobs || []).forEach(function(j) {
        if (upcoming) return;
        if ((j.status === 'scheduled' || j.status === 'in_progress') && j.id && j.scheduledAt) {
          var when = new Date(j.scheduledAt).getTime();
          if (!isNaN(when) && when >= Date.now() - 2 * 60 * 60 * 1000) upcoming = j;
        }
      });
      if (upcoming) {
        fetch('/api/portal/eta?code=' + encodeURIComponent(CODE) + '&jobId=' + encodeURIComponent(upcoming.id))
          .then(function(r) { return r.json(); })
          .then(function(e) {
            var etaEl = document.getElementById('eta');
            if (!etaEl || !e.ok || !e.available) return;
            if (e.stale) {
              etaEl.innerHTML = '<div class="card"><h2>Technician arrival</h2><p class="muted">The last update from your technician was a while ago — the shop will update you when they are on the way.</p></div>';
            } else {
              etaEl.innerHTML = '<div class="card"><h2>Technician arrival</h2><p>Your technician is ' + esc(e.etaText) + ' away (' + e.distanceMiles + ' mi).</p><p class="muted">Last update ' + lastSeenText(e.lastSeenAt) + ' — an estimate from their last shared location, not live tracking.</p></div>';
            }
          })
          .catch(function() {});
      }
    })
    .catch(function() {
      document.getElementById('content').innerHTML = '<div class="card"><h2>Could not load</h2><p class="muted">Please check your connection and refresh.</p></div>';
    });
</script>`;
  return pageShell('Customer portal', inner);
}

function requestLinkPage() {
  const inner = `
<header><div class="wrap">
  <div class="brand">Wrenqo customer portal</div>
  <h1>Get your portal link</h1>
  <p>Enter the email address you gave your shop — we'll email you your private portal link.</p>
</div></header>
<div class="wrap">
  <div class="card">
    <h2>Your email</h2>
    <input id="email" type="email" placeholder="you@example.com" autocomplete="email">
    <button id="send">Email me my link</button>
    <p class="err" id="err"></p>
    <p class="muted" id="done" style="display:none">Done — if a portal exists for that email, the link is on its way. Check your inbox (and spam folder). If nothing arrives, ask your shop to check the email they have for you.</p>
  </div>
  <footer>Powered by Wrenqo · Your portal link is private — please don't share it.</footer>
</div>
<script>
  document.getElementById('send').onclick = function() {
    var email = document.getElementById('email').value.trim();
    var errEl = document.getElementById('err');
    errEl.textContent = '';
    if (!email) { errEl.textContent = 'Enter your email first.'; return; }
    fetch('/api/portal/request-link', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({email: email})})
      .then(function(r) { return r.json(); })
      .then(function(d) {
        if (!d.ok) { errEl.textContent = d.error || 'Could not send the link.'; return; }
        document.getElementById('done').style.display = 'block';
      })
      .catch(function() { errEl.textContent = 'Network error — try again.'; });
  };
</script>`;
  return pageShell('Get your portal link', inner);
}

function dashboardPage() {
  const inner = `
<header><div class="wrap">
  <div class="brand">Wrenqo</div>
  <h1>Your business dashboard</h1>
  <p>Jobs, customers and invoices — the same data as your app, on the big screen. Read-only.</p>
</div></header>
<div class="wrap">
  <div id="signin" class="card">
    <h2>Sign in</h2>
    <p class="muted">Use the email you sign in to the Wrenqo app with. We email you a 6-digit code — no password.</p>
    <div id="step-email">
      <input id="email" type="email" placeholder="you@yourshop.com" autocomplete="email">
      <button id="send-code">Email me a code</button>
    </div>
    <div id="step-code" style="display:none">
      <input id="code" inputmode="numeric" placeholder="6-digit code">
      <button id="verify">Sign in</button>
      <button id="back" class="secondary">Use a different email</button>
    </div>
    <p class="err" id="err"></p>
  </div>
  <div id="content"></div>
  <footer>Wrenqo dashboard · Read-only — make changes in the app.</footer>
</div>
<script>
  var token = localStorage.getItem('wrenqo_dashboard_token') || '';
  function cents(c) { return '$' + (c / 100).toLocaleString('en-US', {minimumFractionDigits: 2, maximumFractionDigits: 2}); }
  function dateStr(s) { if (!s) return ''; var d = new Date(s); return isNaN(d) ? '' : d.toLocaleDateString('en-US', {month: 'short', day: 'numeric', year: 'numeric'}); }
  function err(msg) { document.getElementById('err').textContent = msg || ''; }
  document.getElementById('send-code').onclick = function() {
    var email = document.getElementById('email').value.trim();
    if (!email) { err('Enter your email first.'); return; }
    err('');
    fetch('/api/auth/request-otp', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({email: email})})
      .then(function(r) { return r.json(); })
      .then(function(d) {
        if (!d.ok) { err(d.error || 'Could not send the code.'); return; }
        document.getElementById('step-email').style.display = 'none';
        document.getElementById('step-code').style.display = 'block';
      })
      .catch(function() { err('Network error — try again.'); });
  };
  document.getElementById('back').onclick = function() {
    document.getElementById('step-email').style.display = 'block';
    document.getElementById('step-code').style.display = 'none';
  };
  document.getElementById('verify').onclick = function() {
    var email = document.getElementById('email').value.trim();
    var code = document.getElementById('code').value.trim();
    err('');
    fetch('/api/auth/verify-otp', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({email: email, code: code})})
      .then(function(r) { return r.json(); })
      .then(function(d) {
        if (!d.ok || !d.token) { err(d.error || 'That code did not work.'); return; }
        token = d.token;
        localStorage.setItem('wrenqo_dashboard_token', token);
        load();
      })
      .catch(function() { err('Network error — try again.'); });
  };
  function load() {
    if (!token) return;
    fetch('/api/dashboard/data', {headers: {'Authorization': 'Bearer ' + token}})
      .then(function(r) { if (r.status === 401) { localStorage.removeItem('wrenqo_dashboard_token'); token = ''; throw new Error('auth'); } return r.json(); })
      .then(function(d) {
        if (!d.ok) throw new Error('load');
        document.getElementById('signin').style.display = 'none';
        var html = '';
        html += '<div class="card"><h2>Overview</h2>' +
          '<div class="row"><span>Customers</span><span class="amt">' + d.counts.customers + '</span></div>' +
          '<div class="row"><span>Jobs</span><span class="amt">' + d.counts.jobs + '</span></div>' +
          '<div class="row"><span>Invoices</span><span class="amt">' + d.counts.invoices + '</span></div>' +
          '<div class="row"><span>Owed to you</span><span class="due">' + cents(d.totalBalanceCents) + '</span></div>' +
          '<button class="secondary" id="signout">Sign out</button></div>';
        html += '<div class="card"><h2>Jobs</h2>';
        if (!d.jobs.length) html += '<p class="muted">No jobs synced yet. Jobs appear here after the app syncs.</p>';
        d.jobs.slice(0, 30).forEach(function(j) {
          html += '<div class="row"><div><div>' + j.title + '</div><div class="muted">' + (d.customerNames[j.customerId] || '') + (j.scheduledAt ? ' · ' + dateStr(j.scheduledAt) : '') + '</div></div><span class="chip">' + j.status + '</span></div>';
        });
        html += '</div>';
        html += '<div class="card"><h2>Invoices</h2>';
        if (!d.invoices.length) html += '<p class="muted">No invoices synced yet.</p>';
        d.invoices.slice(0, 30).forEach(function(inv) {
          html += '<div class="row"><div><div>Invoice ' + inv.number + '</div><div class="muted">' + inv.status + '</div></div><div style="text-align:right"><div class="amt">' + cents(inv.totalCents) + '</div>' + (inv.balanceCents > 0 ? '<div class="due">Balance ' + cents(inv.balanceCents) + '</div>' : '<div class="ok">Paid in full</div>') + '</div></div>';
        });
        html += '</div>';
        document.getElementById('content').innerHTML = html;
        document.getElementById('signout').onclick = function() { localStorage.removeItem('wrenqo_dashboard_token'); location.reload(); };
      })
      .catch(function(e) { if (String(e.message) !== 'auth') err('Could not load your data — refresh to try again.'); });
  }
  if (token) load();
</script>`;
  return pageShell('Dashboard', inner);
}

function unavailablePage(what) {
  return pageShell(
    what,
    `<div class="wrap"><div class="card"><h2>Not available right now</h2>
     <p class="muted">This page needs the Wrenqo cloud service, which is not reachable at the moment. Please try again later — your data in the app is unaffected.</p></div></div>`,
  );
}

// ------------------------------------------------------------------ routes

function isPortalRoute(method, urlPath) {
  if (method === 'POST' && urlPath === '/api/portal/register') return true;
  if (method === 'GET' && urlPath === '/api/portal/data') return true;
  // Phase U1: the customer ETA for one of their jobs.
  if (method === 'GET' && urlPath === '/api/portal/eta') return true;
  // Phase J1: portal quote decisions + "email me my link".
  if (method === 'POST' && urlPath === '/api/portal/quote-decision') return true;
  if (method === 'POST' && urlPath === '/api/portal/request-link') return true;
  if (method === 'GET' && urlPath === '/portal') return true;
  if (method === 'GET' && urlPath.startsWith('/portal/')) return true;
  if (method === 'GET' && urlPath === '/dashboard') return true;
  if (method === 'GET' && urlPath === '/api/dashboard/data') return true;
  return false;
}

function handlePortalUnavailable(req, res, urlPath) {
  if (urlPath.startsWith('/api/')) {
    return jsonRes(res, 503, { ok: false, error: 'portal unavailable' });
  }
  return htmlRes(res, 503, unavailablePage('Wrenqo'));
}

function registerPortalRoutes(ctx) {
  if (!ctx || !ctx.pool) {
    throw new Error('registerPortalRoutes: ctx.pool (a pg Pool) is required');
  }
  if (typeof ctx.verifyAuthToken !== 'function') {
    throw new Error('registerPortalRoutes: ctx.verifyAuthToken is required');
  }
  const pool = schemaFirstPool(ctx.pool);
  const verifyAuthToken = ctx.verifyAuthToken;
  // Phase J1: optional mail sender (server.js passes its Resend-first
  // adapter). Without it, request-link still answers {ok:true} — the
  // endpoint never leaks whether a portal exists, and a missing mailer
  // must not turn the page into an error.
  const sendMail = typeof ctx.sendMail === 'function' ? ctx.sendMail : null;
  // Request-link abuse guards: 10 requests per IP per hour, plus one
  // link email per address per 60 seconds — the per-address cooldown
  // only counts when a link actually exists, so an attacker can never
  // block a real customer's requests by asking for their address first.
  const portalLinkIpAllowed = createCountLimiter(10);
  const portalLinkSentAt = new Map();

  async function businessIdForEmail(email) {
    try {
      const { rows } = await pool.query(
        `SELECT business_id FROM members WHERE email = $1
          ORDER BY (role = 'owner') DESC LIMIT 1`,
        [String(email || '').toLowerCase()],
      );
      return rows.length ? rows[0].business_id : null;
    } catch (e) {
      return null; // members table may not exist until first sync
    }
  }

  return async function portalHandler(req, res, urlPath) {
    // -- portal register (the app, per customer) -------------------------
    if (req.method === 'POST' && urlPath === '/api/portal/register') {
      const body = await readJsonBody(req, res);
      if (!body) return true;
      const code = String(body.code || '').trim();
      const customerId = String(body.customerId || '').trim();
      if (!code || !customerId) {
        jsonRes(res, 400, { ok: false, error: 'code and customerId are required' });
        return true;
      }
      try {
        const businessId = await businessIdForEmail(body.email);
        await pool.query(
          `INSERT INTO portal_links (code, business_id, customer_id, customer_name, shop_name, email)
           VALUES ($1, $2, $3, $4, $5, $6)
           ON CONFLICT (code) DO UPDATE SET business_id = EXCLUDED.business_id,
             customer_id = EXCLUDED.customer_id, customer_name = EXCLUDED.customer_name,
             shop_name = EXCLUDED.shop_name, email = EXCLUDED.email`,
          [
            code,
            businessId,
            customerId,
            String(body.customerName || ''),
            String(body.shopName || ''),
            String(body.email || '').toLowerCase(),
          ],
        );
        jsonRes(res, 200, { ok: true });
      } catch (e) {
        if (isDbFailure(e)) {
          jsonRes(res, 503, { ok: false, error: 'portal unavailable' });
        } else {
          console.error('portal register error', e.message);
          jsonRes(res, 500, { ok: false, error: 'could not register portal' });
        }
      }
      return true;
    }

    // -- portal data (public, by code) ------------------------------------
    if (req.method === 'GET' && urlPath === '/api/portal/data') {
      const query = new URL(req.url, 'http://localhost').searchParams;
      const code = String(query.get('code') || '').trim();
      if (!code) {
        jsonRes(res, 400, { ok: false, error: 'code is required' });
        return true;
      }
      try {
        const { rows } = await pool.query(
          'SELECT * FROM portal_links WHERE code = $1',
          [code],
        );
        if (!rows.length) {
          jsonRes(res, 404, { ok: false, error: 'This portal link is not active.' });
          return true;
        }
        const link = rows[0];
        let jobs = [];
        let invoices = [];
        let quotes = [];
        let payments = [];
        let approvalsEnabled = true;
        if (link.business_id) {
          const records = await loadBusinessRecords(pool, link.business_id);
          jobs = shapeJobs(
            (records.get('jobs') || []).filter(
              (j) => String(j.customerId || '') === link.customer_id,
            ),
          );
          const customerInvoices = (records.get('invoices') || []).filter(
            (i) => String(i.customerId || '') === link.customer_id,
          );
          invoices = shapeInvoices(customerInvoices, records.get('payments') || []);
          quotes = shapeQuotes(
            (records.get('quotes') || []).filter(
              (q) => String(q.customerId || '') === link.customer_id,
            ),
          );
          payments = shapePayments(
            records.get('payments') || [],
            customerInvoices,
          );
          approvalsEnabled = portalApprovalsEnabled(
            records.get('portal_settings') || [],
          );
        }
        jsonRes(res, 200, {
          ok: true,
          shopName: link.shop_name,
          customerName: link.customer_name,
          jobs,
          invoices,
          quotes,
          payments,
          approvalsEnabled,
          totalBalanceCents: invoices.reduce((s, i) => s + i.balanceCents, 0),
        });
      } catch (e) {
        if (isDbFailure(e)) {
          jsonRes(res, 503, { ok: false, error: 'portal unavailable' });
        } else {
          console.error('portal data error', e.message);
          jsonRes(res, 500, { ok: false, error: 'could not load portal' });
        }
      }
      return true;
    }

    // -- portal ETA (Phase U1) ------------------------------------------
    // The customer's technician arrival time for one of their jobs:
    // distance + ETA from the tech's last-known location (synced by
    // the app when the tech opens the job). No live stream — one
    // snapshot per request, and a stale location (older than 30 min)
    // answers stale:true with no ETA rather than a made-up one. The
    // code + job id are validated together against the shop's synced
    // records, so a link never leaks another customer's jobs.
    if (req.method === 'GET' && urlPath === '/api/portal/eta') {
      const query = new URL(req.url, 'http://localhost').searchParams;
      const code = String(query.get('code') || '').trim();
      const jobId = String(query.get('jobId') || '').trim();
      if (!code || !jobId) {
        jsonRes(res, 400, { ok: false, error: 'code and jobId are required' });
        return true;
      }
      try {
        const { rows } = await pool.query(
          'SELECT * FROM portal_links WHERE code = $1',
          [code],
        );
        if (!rows.length) {
          jsonRes(res, 404, { ok: false, error: 'This portal link is not active.' });
          return true;
        }
        const link = rows[0];
        if (!link.business_id) {
          jsonRes(res, 200, { ok: true, available: false, reason: 'no jobs on record' });
          return true;
        }
        const records = await loadBusinessRecords(pool, link.business_id);
        const job = (records.get('jobs') || []).find(
          (j) => String(j.id || '') === jobId &&
            String(j.customerId || '') === link.customer_id,
        );
        if (!job) {
          jsonRes(res, 404, { ok: false, error: 'job not found' });
          return true;
        }
        const jobLat = parseFloat(job.latitude);
        const jobLng = parseFloat(job.longitude);
        const techEmail = String(job.technicianEmail || '').trim().toLowerCase();
        if (!Number.isFinite(jobLat) || !Number.isFinite(jobLng) || !techEmail) {
          jsonRes(res, 200, { ok: true, available: false, reason: 'job has no location or technician yet' });
          return true;
        }
        const loc = (records.get('technician_locations') || []).find(
          (l) => String(l.technicianEmail || l.id || '').trim().toLowerCase() === techEmail,
        );
        if (!loc) {
          jsonRes(res, 200, { ok: true, available: false, reason: 'location not shared yet' });
          return true;
        }
        const locLat = parseFloat(loc.latitude);
        const locLng = parseFloat(loc.longitude);
        const seenAt = new Date(loc.updatedAt || '');
        if (!Number.isFinite(locLat) || !Number.isFinite(locLng) ||
            Number.isNaN(seenAt.getTime())) {
          jsonRes(res, 200, { ok: true, available: false, reason: 'location not shared yet' });
          return true;
        }
        const distanceMeters = etaHaversineMeters(locLat, locLng, jobLat, jobLng);
        const stale = Date.now() - seenAt.getTime() > 30 * 60 * 1000;
        const minutes = etaMinutesFor(distanceMeters);
        jsonRes(res, 200, {
          ok: true,
          available: true,
          stale,
          techName: loc.technicianName || '',
          lastSeenAt: seenAt.toISOString(),
          distanceMiles: Math.round(distanceMeters / 160.9344) / 10,
          etaMinutes: stale ? null : minutes,
          etaText: stale ? null : formatEtaText(minutes),
        });
      } catch (e) {
        if (isDbFailure(e)) {
          jsonRes(res, 503, { ok: false, error: 'portal unavailable' });
        } else {
          console.error('portal eta error', e.message);
          jsonRes(res, 500, { ok: false, error: 'could not load ETA' });
        }
      }
      return true;
    }

    // -- portal quote decision (Phase J1) ---------------------------------
    // A customer approves or declines a SENT quote from their portal
    // link. The code + quote id are validated together against the
    // shop's synced records, the decision is written back onto the
    // quote's sync record (LWW upsert), and the app picks it up on the
    // next pull. Re-deciding an already-decided quote returns the
    // stored decision instead of flipping it again.
    if (req.method === 'POST' && urlPath === '/api/portal/quote-decision') {
      const body = await readJsonBody(req, res);
      if (!body) return true;
      const code = String(body.code || '').trim();
      const quoteId = String(body.quoteId || '').trim();
      const decision = String(body.decision || '').trim();
      if (!code || !quoteId || !decision) {
        jsonRes(res, 400, {
          ok: false,
          error: 'code, quoteId and decision are required',
        });
        return true;
      }
      try {
        const { rows } = await pool.query(
          'SELECT * FROM portal_links WHERE code = $1',
          [code],
        );
        if (!rows.length || !rows[0].business_id) {
          jsonRes(res, 404, { ok: false, error: 'This quote is not available.' });
          return true;
        }
        const link = rows[0];
        for (let attempt = 0; attempt < 2; attempt++) {
          const records = await loadBusinessRecords(pool, link.business_id);
          const enabled = portalApprovalsEnabled(
            records.get('portal_settings') || [],
          );
          const quote = (records.get('quotes') || [])
            .map(asObject)
            .find(
              (q) =>
                String(q.id || '') === quoteId &&
                String(q.customerId || '') === link.customer_id,
            );
          if (!quote) {
            jsonRes(res, 404, { ok: false, error: 'This quote is not available.' });
            return true;
          }
          const check = validateQuoteDecision({
            status: String(quote.status || ''),
            decision,
            approvalsEnabled: enabled,
            note: body.note,
          });
          if (!check.ok && check.error === 'already_decided') {
            jsonRes(res, 200, {
              ok: true,
              status: check.currentStatus,
              alreadyDecided: true,
              quoteId,
            });
            return true;
          }
          if (!check.ok && check.error === 'approvals_off') {
            jsonRes(res, 403, {
              ok: false,
              error:
                'Quote approvals are turned off for this shop. Please contact the shop directly.',
            });
            return true;
          }
          if (!check.ok) {
            jsonRes(res, 400, {
              ok: false,
              error: 'decision must be accepted or declined',
            });
            return true;
          }
          const now = new Date().toISOString();
          const next = {
            ...quote,
            status: decision,
            declineNote: check.note,
            decidedVia: 'portal',
            decidedAt: now,
            updatedAt: now,
          };
          const out = await pool.query(QUOTE_DECISION_UPSERT_SQL, [
            link.business_id,
            quoteId,
            JSON.stringify(next),
            now,
          ]);
          if (out.rowCount > 0 || attempt === 1) {
            jsonRes(res, 200, { ok: true, status: decision, quoteId });
            return true;
          }
          // rowCount 0: a newer owner edit landed between the read and
          // the write — read again and retry once with a fresh timestamp.
        }
        jsonRes(res, 409, {
          ok: false,
          error: 'This quote changed just now — please refresh and try again.',
        });
      } catch (e) {
        if (isDbFailure(e)) {
          jsonRes(res, 503, { ok: false, error: 'portal unavailable' });
        } else {
          console.error('portal quote-decision error', e.message);
          jsonRes(res, 500, { ok: false, error: 'could not save your decision' });
        }
      }
      return true;
    }

    // -- portal link by email (Phase J1) -----------------------------------
    // A customer who lost their portal link enters their email; the
    // server mails them the link — IF a portal exists for that email.
    // The answer is always {ok:true} either way: the endpoint must
    // never reveal whether an email has a portal.
    if (req.method === 'POST' && urlPath === '/api/portal/request-link') {
      const body = await readJsonBody(req, res);
      if (!body) return true;
      const email = String(body.email || '').trim().toLowerCase();
      if (
        !email ||
        email.length > 254 ||
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
      ) {
        jsonRes(res, 400, { ok: false, error: 'Enter a valid email address.' });
        return true;
      }
      if (!portalLinkIpAllowed(req)) {
        jsonRes(res, 429, {
          ok: false,
          error: 'Too many requests — please try again later.',
        });
        return true;
      }
      try {
        const { rows } = await pool.query(
          'SELECT code, shop_name, customer_name FROM portal_links WHERE LOWER(email) = $1 ORDER BY created_at DESC LIMIT 1',
          [email],
        );
        if (rows.length && sendMail) {
          const lastSent = portalLinkSentAt.get(email) || 0;
          if (Date.now() - lastSent >= 60000) {
            portalLinkSentAt.set(email, Date.now());
            const url = `https://wrenqo.com/portal/${encodeURIComponent(rows[0].code)}`;
            const shopName = rows[0].shop_name || 'your shop';
            await sendMail({
              to: email,
              subject: `Your ${shopName} customer portal link`,
              text:
                `Hi ${rows[0].customer_name || ''},\n\n` +
                `Here is your customer portal link for ${shopName}:\n${url}\n\n` +
                `Open it to see your jobs, invoices and quotes. The link is private — please don't share it.\n\n— Wrenqo`,
            }).catch((e) =>
              console.error('portal request-link mail error', e.message),
            );
          }
        }
      } catch (e) {
        // A database failure must not leak anything either — the same
        // {ok:true} goes out; the miss is only in the server log.
        console.error('portal request-link error', e.message);
      }
      jsonRes(res, 200, { ok: true });
      return true;
    }

    // -- request-link page ---------------------------------------------------
    if (req.method === 'GET' && urlPath === '/portal') {
      htmlRes(res, 200, requestLinkPage());
      return true;
    }

    // -- portal page --------------------------------------------------------
    if (req.method === 'GET' && urlPath.startsWith('/portal/')) {
      const code = decodeURIComponent(urlPath.slice('/portal/'.length));
      let shopName = '';
      try {
        const { rows } = await pool.query(
          'SELECT shop_name FROM portal_links WHERE code = $1',
          [code],
        );
        if (!rows.length) {
          htmlRes(res, 404, unavailablePage('Portal not found'));
          return true;
        }
        shopName = rows[0].shop_name;
      } catch (e) {
        htmlRes(res, 503, unavailablePage('Customer portal'));
        return true;
      }
      htmlRes(res, 200, portalPage(code, shopName));
      return true;
    }

    // -- dashboard page -----------------------------------------------------
    if (req.method === 'GET' && urlPath === '/dashboard') {
      htmlRes(res, 200, dashboardPage());
      return true;
    }

    // -- dashboard data (owner, Bearer auth) --------------------------------
    if (req.method === 'GET' && urlPath === '/api/dashboard/data') {
      const header = String(req.headers['authorization'] || '');
      const token = header.startsWith('Bearer ') ? header.slice(7) : '';
      const email = verifyAuthToken(token);
      if (!email) {
        jsonRes(res, 401, { ok: false, error: 'invalid token' });
        return true;
      }
      try {
        const businessId = await businessIdForEmail(email);
        if (!businessId) {
          jsonRes(res, 200, {
            ok: true,
            counts: { customers: 0, jobs: 0, invoices: 0 },
            jobs: [],
            invoices: [],
            customerNames: {},
            totalBalanceCents: 0,
          });
          return true;
        }
        const records = await loadBusinessRecords(pool, businessId);
        const customers = records.get('customers') || [];
        const customerNames = {};
        for (const c of customers) customerNames[String(c.id || '')] = c.name || '';
        const invoices = shapeInvoices(
          records.get('invoices') || [],
          records.get('payments') || [],
        );
        jsonRes(res, 200, {
          ok: true,
          counts: {
            customers: customers.length,
            jobs: (records.get('jobs') || []).length,
            invoices: invoices.length,
          },
          jobs: shapeJobs(records.get('jobs') || []),
          invoices,
          customerNames,
          totalBalanceCents: invoices.reduce((s, i) => s + i.balanceCents, 0),
        });
      } catch (e) {
        if (isDbFailure(e)) {
          jsonRes(res, 503, { ok: false, error: 'dashboard unavailable' });
        } else {
          console.error('dashboard data error', e.message);
          jsonRes(res, 500, { ok: false, error: 'could not load dashboard' });
        }
      }
      return true;
    }

    return false;
  };
}

module.exports = {
  registerPortalRoutes,
  isPortalRoute,
  handlePortalUnavailable,
  // Pure helpers, exported for the node smoke test (portal_smoke_test.js).
  createCountLimiter,
  cleanDecisionNote,
  validateQuoteDecision,
  quoteTotalCents,
  shapeQuotes,
  shapePayments,
  portalApprovalsEnabled,
  // Phase U1: ETA math, exported for the same smoke test.
  etaHaversineMeters,
  etaMinutesFor,
  formatEtaText,
};
