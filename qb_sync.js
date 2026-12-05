// Wrenqo QuickBooks two-way sync — mapping + reconciliation + QBO client.
//
// Phase T (Dec 2026). This module is the pure, testable half of the sync:
// every mapping between a Wrenqo record and a QuickBooks Online record,
// the duplicate-detection queries, and the push/pull conflict decisions.
// The orchestration (reading the business's synced records, keeping the
// qb_links table, writing the sync log) lives in quickbooks.js, which
// requires this file. Nothing here touches a database or a token.
//
// SANDBOX ONLY. The API base below is Intuit's sandbox host. There is
// deliberately NO production base URL in this file: production sync
// needs Intuit's app assessment + production keys (the user's call),
// and no production code path may exist before then. The sandbox
// company used for testing is ef39.
//
// What syncs, and what does NOT:
//   - Customers: name, email, phone, main address. Extra service
//     addresses, trade and notes are Wrenqo-only and never leave the
//     app (QuickBooks has no fields for them).
//   - Invoices: number (DocNumber), dates, line items, tax. Optional
//     line items are NOT sent (the customer does not owe for them);
//     cost / markup never leave the app. A paid local invoice is
//     pushed as an open QuickBooks invoice — applying the payment in
//     QuickBooks is a later phase, and the sync log says so.
//   - Draft invoices and archived customers/invoices are never pushed.
//   - A QuickBooks invoice that is already paid (Balance 0) is never
//     updated from Wrenqo — QuickBooks owns it once it is paid.
//   - Inactive QuickBooks customers are never pulled in.
//
// Numbering: the Wrenqo invoice number IS the QuickBooks DocNumber,
// both directions. Tax: Wrenqo stores a rate (taxRateBps) and computes
// taxCents; QuickBooks stores the tax total (TxnTaxDetail.TotalTax).
// The rate is re-derived on pull from total tax / subtotal.
//
// Usage:
//   const qbSync = require('./qb_sync.js');
//   const qbo = qbSync.mapInvoiceToQbo(invoiceMap, customerQbId);
//   const client = qbSync.createQboClient(); // fetch is injectable
//   const r = await client.query(accessToken, realmId, 'select ...');
'use strict';

const crypto = require('crypto');

// SANDBOX ONLY — see the header. No production host exists here on
// purpose; adding one needs the Intuit app assessment first.
const QB_API_BASE = 'https://sandbox-quickbooks.api.intuit.com';

// A sync run never makes more QBO calls than this. A shop with more
// changed records than the cap gets a 'capped' note in the summary and
// the rest sync on the next run — a runaway loop must never hammer
// Intuit.
const MAX_QBO_CALLS_PER_RUN = 100;
const MAX_RECORDS_PER_ENTITY_PER_RUN = 100;
const MAX_PULL_RECORDS_PER_RUN = 500;

// ------------------------------------------------------------- small pure helpers

function isNonEmptyString(v) {
  return typeof v === 'string' && v.trim().length > 0;
}

// 'YYYY-MM-DD' from an ISO date/datetime string; '' when unparseable.
function isoDate(value) {
  const t = Date.parse(String(value || ''));
  if (Number.isNaN(t)) return '';
  return new Date(t).toISOString().slice(0, 10);
}

function toCents(amount) {
  const n = Number(amount);
  if (!Number.isFinite(n)) return 0;
  return Math.round(n * 100);
}

function toDollars(cents) {
  return Math.round(Number(cents) || 0) / 100;
}

// QBO query strings escape a single quote by doubling it.
function qboQueryEscape(value) {
  return String(value || '').replace(/'/g, "''");
}

// The tax rate in basis points that a tax total implies, from the
// subtotal it was charged on. 0 when there is no subtotal (a tax-only
// invoice has no rate to derive).
function taxRateBpsFrom(subtotalCents, taxCents) {
  const sub = Number(subtotalCents) || 0;
  const tax = Number(taxCents) || 0;
  if (sub <= 0 || tax <= 0) return 0;
  return Math.round((tax * 10000) / sub);
}

// ------------------------------------------------------------- customer mapping

// Wrenqo customer map (the sync_records shape, i.e. Customer.toMap())
// -> QuickBooks Customer JSON. Only the fields QuickBooks has.
function mapCustomerToQbo(customer) {
  const name = String((customer && customer.name) || '').trim();
  const email = String((customer && customer.email) || '').trim();
  const phone = String((customer && customer.phone) || '').trim();
  const address = String((customer && customer.address) || '').trim();
  const qbo = { DisplayName: name };
  // GivenName/FamilyName are what QuickBooks shows on the customer
  // form; the display name is the authoritative field.
  const parts = name.split(/\s+/).filter(Boolean);
  if (parts.length > 1) {
    qbo.GivenName = parts[0];
    qbo.FamilyName = parts.slice(1).join(' ');
  } else if (parts.length === 1) {
    qbo.GivenName = parts[0];
  }
  if (email) qbo.PrimaryEmailAddr = { Address: email };
  if (phone) qbo.PrimaryPhone = { FreeFormNumber: phone };
  if (address) qbo.BillAddr = { Line1: address.slice(0, 500) };
  return qbo;
}

// QuickBooks Customer -> Wrenqo customer map (the Customer.toMap()
// shape the app's sync pull applies). extraAddresses / trade / notes
// have no QuickBooks equivalent and come back empty; archived stays 0
// — inactive QuickBooks customers are skipped before this runs.
function mapQboCustomerToWrenqo(qbo, localId) {
  const now = new Date().toISOString();
  const bill = (qbo && qbo.BillAddr) || {};
  const addressParts = [
    bill.Line1, bill.Line2, bill.Line3, bill.Line4, bill.Line5,
    bill.City, bill.CountrySubDivisionCode, bill.PostalCode, bill.Country,
  ].filter(isNonEmptyString);
  const given = String((qbo && qbo.GivenName) || '').trim();
  const family = String((qbo && qbo.FamilyName) || '').trim();
  const display = String((qbo && qbo.DisplayName) || '').trim();
  return {
    id: localId,
    name: display || [given, family].filter(Boolean).join(' '),
    phone: String((qbo && qbo.PrimaryPhone && qbo.PrimaryPhone.FreeFormNumber) || '').trim(),
    email: String((qbo && qbo.PrimaryEmailAddr && qbo.PrimaryEmailAddr.Address) || '').trim(),
    address: addressParts.join(', '),
    extraAddresses: '[]',
    trade: '',
    notes: '',
    archived: 0,
    createdAt: (qbo && qbo.MetaData && qbo.MetaData.CreateTime) || now,
    updatedAt: (qbo && qbo.MetaData && qbo.MetaData.LastUpdatedTime) || now,
  };
}

// ------------------------------------------------------------- invoice mapping

// The selling lines of a Wrenqo invoice: optional lines are excluded
// unless includeOptional is set — the customer does not owe for them,
// so they must never reach QuickBooks as a charge. The export-invoice
// endpoint passes includeOptional:true to keep its mapping identical
// to the CSV export (one line per line item); the sync push passes
// false. taxCents, when given, is used as-is (the export endpoint
// sends the app's computed value); otherwise it is computed from
// taxRateBps the same way the app's Invoice.taxCents getter does.
function mapInvoiceToQbo(invoice, customerQbId, options) {
  const opts = options || {};
  // `items` arrives as a list from the export endpoint, but as a JSON
  // string from sync_records (the app stores line items that way in
  // its local DB and cloud sync pushes the raw row). Accept both.
  let items = invoice && invoice.items;
  if (typeof items === 'string') {
    try {
      items = JSON.parse(items);
    } catch {
      items = [];
    }
  }
  if (!Array.isArray(items)) items = [];
  // The lines that are actually sold: a valid description, a price,
  // and (unless the caller asked for every line, as the export does)
  // not optional.
  const sellable = items.filter(
    (li) =>
      li &&
      typeof li === 'object' &&
      isNonEmptyString(li.description) &&
      Number.isFinite(Number(li.priceCents)) &&
      Number(li.priceCents) >= 0 &&
      (opts.includeOptional === true || li.optional !== true)
  );
  const lines = sellable.map((li) => {
    const amount = toDollars(li.priceCents);
    return {
      DetailType: 'SalesItemLineDetail',
      Amount: amount,
      Description: String(li.description).trim(),
      SalesItemLineDetail: {
        // '1' is QuickBooks' default Services item. A real item
        // mapping (each line to the shop's own QuickBooks items)
        // is a later phase; the description carries the detail.
        ItemRef: { value: '1' },
        Qty: 1,
        UnitPrice: amount,
      },
    };
  });
  const subtotalCents = sellable.reduce(
    (sum, li) => sum + (Number(li.priceCents) || 0),
    0
  );
  const taxCents = opts.taxCents != null
    ? Number(opts.taxCents) || 0
    : Math.round((subtotalCents * (Number(invoice.taxRateBps) || 0)) / 10000);
  const qbo = {
    CustomerRef: { value: String(customerQbId) },
    DocNumber: String(invoice.number || '').trim(),
    TxnDate: isoDate(invoice.createdAt) || undefined,
    DueDate: isoDate(invoice.dueDate) || undefined,
    Line: lines,
  };
  if (taxCents > 0) {
    // QuickBooks needs a matching tax code in the company file for
    // the tax to stick; the total is recorded either way.
    qbo.TxnTaxDetail = { TotalTax: toDollars(taxCents) };
  }
  return qbo;
}

// QuickBooks Invoice -> Wrenqo invoice map (the Invoice.toMap() shape
// the app's sync pull applies). Lines that are not sales lines (e.g.
// SubTotalLineDetail) are dropped — they are computed rows, not
// charges. Cost / markup / optional have no QuickBooks equivalent and
// come back as plain priced lines.
function mapQboInvoiceToWrenqo(qbo, localCustomerId, localId) {
  const now = new Date().toISOString();
  const lines = Array.isArray(qbo && qbo.Line) ? qbo.Line : [];
  const salesLines = lines.filter(
    (li) => li && li.DetailType === 'SalesItemLineDetail' && Number.isFinite(Number(li.Amount))
  );
  const items = salesLines.map((li) => ({
    description: String(li.Description || '').trim(),
    priceCents: toCents(li.Amount),
  }));
  const subtotalCents = items.reduce((sum, li) => sum + li.priceCents, 0);
  const taxCents = toCents(qbo && qbo.TxnTaxDetail && qbo.TxnTaxDetail.TotalTax);
  const balance = Number((qbo && qbo.Balance) || 0);
  return {
    id: localId,
    number: String((qbo && qbo.DocNumber) || '').trim(),
    customerId: localCustomerId,
    jobId: null,
    quoteId: null,
    title: 'Invoice ' + String((qbo && qbo.DocNumber) || '').trim(),
    items: JSON.stringify(items),
    status: balance === 0 ? 'paid' : 'sent',
    dueDate: isoDate(qbo && qbo.DueDate) || null,
    taxRateBps: taxRateBpsFrom(subtotalCents, taxCents),
    signaturePath: null,
    signerName: null,
    signedAt: null,
    mediaUrlsJson: '{}',
    reminderCount: 0,
    lastReminderSentAt: null,
    archived: 0,
    createdAt: (qbo && qbo.MetaData && qbo.MetaData.CreateTime) || now,
    updatedAt: (qbo && qbo.MetaData && qbo.MetaData.LastUpdatedTime) || now,
  };
}

// ------------------------------------------------------------- QBO queries

// Duplicate detection, customers: an existing QuickBooks customer with
// the same email is the same customer even if the name was edited;
// without an email, the display name is the only key. Either match
// links instead of creating a second customer.
function customerDedupeQuery(customer) {
  const email = String((customer && customer.email) || '').trim();
  const name = String((customer && customer.name) || '').trim();
  if (email) {
    return "select *, MetaData.LastUpdatedTime from Customer where PrimaryEmailAddr = '" +
      qboQueryEscape(email) + "'";
  }
  return "select *, MetaData.LastUpdatedTime from Customer where DisplayName = '" +
    qboQueryEscape(name) + "'";
}

// Duplicate detection, invoices: the invoice number IS the DocNumber,
// both directions — a QuickBooks invoice with the same DocNumber is
// the same invoice.
function invoiceDedupeQuery(docNumber) {
  return "select *, MetaData.LastUpdatedTime from Invoice where DocNumber = '" +
    qboQueryEscape(docNumber) + "'";
}

// Pull: everything QuickBooks changed since the last sync. Without a
// since marker this is a full pull (first sync). Paged with
// startposition/maxresults by the caller.
function changedSinceQuery(entity, sinceIso) {
  const base = 'select *, MetaData.LastUpdatedTime from ' + entity;
  if (!sinceIso) return base;
  return base + " where MetaData.LastUpdatedTime > '" + String(sinceIso) + "'";
}

function fetchByIdQuery(entity, qbId) {
  return 'select *, MetaData.LastUpdatedTime from ' + entity + " where Id = '" +
    qboQueryEscape(qbId) + "'";
}

// ------------------------------------------------------------- reconciliation

// Push decision for one local record that already exists in
// QuickBooks. 'push' = send the local version up; 'skip' = already in
// sync, or QuickBooks wins this round; 'conflict' = both sides changed
// and the rule is 'ask' — log it and touch nothing.
function decidePush({ localUpdatedAt, qbUpdatedAt, lastSyncedLocalAt, conflictRule }) {
  const local = Date.parse(String(localUpdatedAt || ''));
  const qb = Date.parse(String(qbUpdatedAt || ''));
  const last = Date.parse(String(lastSyncedLocalAt || ''));
  if (!Number.isNaN(last) && !Number.isNaN(local) && local <= last) return 'skip';
  if (Number.isNaN(qb)) return 'push';
  if (!Number.isNaN(local) && local > qb) return 'push';
  if (!Number.isNaN(local) && local < qb) {
    if (conflictRule === 'wrenqo_wins') return 'push';
    if (conflictRule === 'qb_wins') return 'skip';
    return 'conflict';
  }
  return 'skip';
}

// Pull decision for one QuickBooks record that already exists locally.
// 'pull' = bring the QuickBooks version down; 'skip' = already in
// sync, or Wrenqo wins this round; 'conflict' = both sides changed and
// the rule is 'ask'.
function decidePull({ localUpdatedAt, qbUpdatedAt, lastSyncedQbAt, conflictRule }) {
  const qb = Date.parse(String(qbUpdatedAt || ''));
  const last = Date.parse(String(lastSyncedQbAt || ''));
  if (!Number.isNaN(last) && !Number.isNaN(qb) && qb <= last) return 'skip';
  if (localUpdatedAt == null) return 'pull';
  const local = Date.parse(String(localUpdatedAt || ''));
  if (Number.isNaN(local)) return 'pull';
  if (Number.isNaN(qb)) return 'skip';
  if (qb > local) {
    if (conflictRule === 'qb_wins') return 'pull';
    if (conflictRule === 'wrenqo_wins') return 'skip';
    return 'conflict';
  }
  return 'skip';
}

// A fresh local id for a record pulled down from QuickBooks. UUIDs
// never collide with the app's own ids, and the link table remembers
// the pairing either way.
function newLocalId() {
  return crypto.randomUUID();
}

// ------------------------------------------------------------- QBO HTTP client

// The human-readable message out of a QuickBooks fault body, or null.
function qboFaultMessage(data) {
  try {
    const errors = data && data.Fault && data.Fault.Error;
    if (Array.isArray(errors) && errors.length) {
      const first = errors[0];
      const detail = String(first.Detail || first.Message || '').trim();
      if (detail) return detail;
      return String(first.Message || '').trim() || null;
    }
  } catch (e) { /* fall through */ }
  return null;
}

// Thin client over the QuickBooks Accounting API (sandbox). fetchImpl
// is injectable so the engine can be exercised without Intuit; it
// defaults to the global fetch. hooks.onRequest, when given, runs
// before every HTTP request (the sync engine counts calls against its
// per-run budget this way, including the pages a query fetches).
// Every call carries a 10 s cap, like the server's other outbound
// calls. Responses are never logged — they can contain customer data.
function createQboClient(fetchImpl, hooks) {
  const doFetch = fetchImpl || fetch;
  const onRequest = hooks && typeof hooks.onRequest === 'function' ? hooks.onRequest : null;

  async function qboRequest({ accessToken, realmId, method, path, body }) {
    if (onRequest) onRequest();
    const url = QB_API_BASE + '/v3/company/' + encodeURIComponent(String(realmId)) + path;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    try {
      const res = await doFetch(url, {
        method,
        headers: {
          Authorization: 'Bearer ' + accessToken,
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });
      let data = null;
      try {
        data = JSON.parse(await res.text());
      } catch (e) {
        data = null;
      }
      if (!res.ok) {
        return {
          ok: false,
          status: res.status,
          error: qboFaultMessage(data) || ('QuickBooks answered ' + res.status),
        };
      }
      return { ok: true, status: res.status, data };
    } catch (e) {
      return { ok: false, status: 0, error: 'QuickBooks could not be reached' };
    } finally {
      clearTimeout(timer);
    }
  }

  // Runs a QBO select and returns the rows (or {ok:false}). Pages
  // with startposition/maxresults; stops at the caller's cap.
  async function query(accessToken, realmId, select, maxRows) {
    const cap = Math.min(Number(maxRows) || 100, MAX_PULL_RECORDS_PER_RUN);
    const rows = [];
    let start = 1;
    for (;;) {
      const pageSize = Math.min(100, cap - rows.length);
      if (pageSize <= 0) break;
      const r = await qboRequest({
        accessToken,
        realmId,
        method: 'GET',
        path: '/query?query=' + encodeURIComponent(select + ' startposition ' + start + ' maxresults ' + pageSize),
      });
      if (!r.ok) return r;
      const qr = (r.data && r.data.QueryResponse) || {};
      const page = [];
      for (const key of Object.keys(qr)) {
        if (Array.isArray(qr[key])) page.push(...qr[key]);
      }
      rows.push(...page);
      if (page.length < pageSize) break;
      start += page.length;
    }
    return { ok: true, rows };
  }

  async function create(accessToken, realmId, entity, body) {
    return qboRequest({
      accessToken,
      realmId,
      method: 'POST',
      path: '/' + entity.toLowerCase(),
      body,
    });
  }

  async function sparseUpdate(accessToken, realmId, entity, body) {
    return qboRequest({
      accessToken,
      realmId,
      method: 'POST',
      path: '/' + entity.toLowerCase(),
      body: { ...body, sparse: true },
    });
  }

  return { qboRequest, query, create, sparseUpdate };
}

module.exports = {
  QB_API_BASE,
  MAX_QBO_CALLS_PER_RUN,
  MAX_RECORDS_PER_ENTITY_PER_RUN,
  MAX_PULL_RECORDS_PER_RUN,
  isoDate,
  toCents,
  toDollars,
  qboQueryEscape,
  taxRateBpsFrom,
  mapCustomerToQbo,
  mapQboCustomerToWrenqo,
  mapInvoiceToQbo,
  mapQboInvoiceToWrenqo,
  customerDedupeQuery,
  invoiceDedupeQuery,
  changedSinceQuery,
  fetchByIdQuery,
  decidePush,
  decidePull,
  newLocalId,
  qboFaultMessage,
  createQboClient,
};
