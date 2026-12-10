// Targeted test for the 10 Dec 2026 sync cursor bug (sync.js).
//
// Bug: pull filtered by the CLIENT-supplied updated_at while the app
// stored sync_cursor = serverTime after every pull — including empty
// ones. A record created before device B's first pull but pushed after
// it has an updated_at older than B's cursor and was NEVER delivered
// (Phone 1 '1 sent', Phone 2 '0 received' forever, snack 'Everything
// is already in sync').
//
// Fix under test: pull filters/orders by the SERVER receipt time
// (received_at, stamped per row with clock_timestamp() at push) and
// the cursor is the pull's as-of instant. Any record the server has
// taken in after the cursor is delivered, whatever its updated_at.
//
// Runs against the REAL sync.js module with an in-memory fake pool
// that implements the SQL the module issues (membership, business
// auto-create, upsert with last-write-wins, the pull select). No
// database, no network.
//
// Usage: node sync_cursor_test.js  (exit 0 = all scenarios pass)
'use strict';

const { registerSyncRoutes } = require('./sync.js');

let failures = 0;
function check(name, cond, extra) {
  if (cond) {
    console.log('ok   ' + name);
  } else {
    failures += 1;
    console.log('FAIL ' + name + (extra ? ' — ' + extra : ''));
  }
}

// --- fake clock: advances 1ms per read, like clock_timestamp() ---
let fakeMs = Date.parse('2026-12-10T10:00:00.000Z');
function fakeNow() {
  fakeMs += 1;
  return new Date(fakeMs);
}
function fakeTime() {
  return new Date(fakeMs);
}
function advance(ms) {
  fakeMs += ms;
}

// --- in-memory store + fake pool ------------------------------------
const store = {
  members: [], // {business_id, email, role, joined_at}
  businesses: [], // {id, owner_email}
  records: [], // {business_id, entity, record_id, data, updated_at, deleted, received_at}
};
let nextBiz = 1;

function findMember(email) {
  const rows = store.members
    .filter((m) => m.email === email)
    .sort((a, b) => {
      const rank = (r) => (r === 'technician' ? 0 : 1);
      return rank(a.role) - rank(b.role) || a.joined_at - b.joined_at;
    });
  return rows[0] || null;
}

function upsertRecord(businessId, entity, id, data, updatedAt, deleted) {
  const key = (r) =>
    r.business_id === businessId && r.entity === entity && r.record_id === id;
  const existing = store.records.find(key);
  if (existing) {
    if (new Date(updatedAt) > new Date(existing.updated_at)) {
      existing.data = data;
      existing.updated_at = updatedAt;
      existing.deleted = deleted;
      existing.received_at = fakeNow();
      return 1;
    }
    return 0; // last-write-wins kept the server copy
  }
  store.records.push({
    business_id: businessId,
    entity,
    record_id: id,
    data,
    updated_at: updatedAt,
    deleted,
    received_at: fakeNow(),
  });
  return 1;
}

async function fakeQuery(text, params) {
  const sql = String(text);
  if (sql.includes('SELECT business_id, role FROM members')) {
    const m = findMember(params[0]);
    return { rows: m ? [{ business_id: m.business_id, role: m.role }] : [] };
  }
  if (sql.startsWith('SELECT now()')) {
    return { rows: [{ as_of: fakeTime() }] };
  }
  if (sql.includes('INSERT INTO sync_records')) {
    const n = upsertRecord(
      params[0],
      params[1],
      params[2],
      params[3],
      params[4],
      params[5]
    );
    return { rowCount: n, rows: [] };
  }
  if (sql.includes('FROM sync_records')) {
    const [businessId, sinceIso, asOfIso, limit] = params;
    const since = new Date(sinceIso).getTime();
    const asOf = new Date(asOfIso).getTime();
    const rows = store.records
      .filter(
        (r) =>
          r.business_id === businessId &&
          new Date(r.received_at).getTime() > since &&
          new Date(r.received_at).getTime() <= asOf
      )
      .sort(
        (a, b) =>
          new Date(a.received_at) - new Date(b.received_at) ||
          (a.entity < b.entity ? -1 : a.entity > b.entity ? 1 : 0) ||
          (a.record_id < b.record_id ? -1 : a.record_id > b.record_id ? 1 : 0)
      )
      .slice(0, limit)
      .map((r) => ({
        entity: r.entity,
        record_id: r.record_id,
        // pg returns JSONB columns parsed; the push stores a JSON
        // string, so parse it here like the driver would.
        data: typeof r.data === 'string' ? JSON.parse(r.data) : r.data,
        updated_at: new Date(r.updated_at),
        deleted: r.deleted,
        received_at: new Date(r.received_at),
      }));
    return { rows };
  }
  throw new Error('fake pool: unexpected query: ' + sql.slice(0, 80));
}

const fakePool = {
  query: fakeQuery,
  connect: async () => ({
    query: async (text, params) => {
      const sql = String(text);
      if (sql === 'BEGIN' || sql === 'COMMIT' || sql === 'ROLLBACK') {
        return { rows: [] };
      }
      if (sql.includes('INSERT INTO businesses')) {
        const id = 'biz-' + nextBiz++;
        store.businesses.push({ id, owner_email: params[0] });
        return { rows: [{ id }] };
      }
      if (sql.includes('INSERT INTO members')) {
        store.members.push({
          business_id: params[0],
          email: params[1],
          role: params[2],
          joined_at: fakeNow().getTime(),
        });
        return { rows: [] };
      }
      return fakeQuery(text, params);
    },
    release: () => {},
  }),
};

// --- fake HTTP plumbing ----------------------------------------------
class FakeReq {
  constructor({ method, url, email, body }) {
    this.method = method;
    this.url = url;
    this.headers = { authorization: '', 'x-test-email': email || '' };
    this._body = body === undefined ? '' : JSON.stringify(body);
  }
  on(event, fn) {
    if (event === 'data') setImmediate(() => fn(this._body));
    if (event === 'end') setImmediate(fn);
    if (event === 'error') {
      /* never fires in the fake */
    }
    return this;
  }
  destroy() {}
}

class FakeRes {
  constructor() {
    this.status = 0;
    this.body = '';
    this.headersSent = false;
    this.done = new Promise((resolve) => {
      this._resolve = resolve;
    });
  }
  writeHead(status) {
    this.status = status;
    this.headersSent = true;
  }
  end(data) {
    this.body += data || '';
    this._resolve();
  }
}

const handler = registerSyncRoutes({
  pool: fakePool,
  verifyToken: (req) => req.headers['x-test-email'] || null,
});

async function callApi({ method, path, email, body }) {
  const req = new FakeReq({ method, url: path, email, body });
  const res = new FakeRes();
  const matched = await handler(req, res, path.split('?')[0]);
  await res.done;
  if (!matched) throw new Error('no route matched ' + path);
  return { status: res.status, json: JSON.parse(res.body || '{}') };
}

async function push(email, records) {
  return callApi({
    method: 'POST',
    path: '/api/sync/push',
    email,
    body: { records },
  });
}

async function pull(email, since) {
  const q = since ? '?since=' + encodeURIComponent(since) : '';
  return callApi({
    method: 'GET',
    path: '/api/sync/pull' + q,
    email,
  });
}

// ----------------------------------------------------------------------
(async () => {
  const owner = 'owner@x.com';

  // --- Scenario A: the exact 10 Dec bug ------------------------------
  // Device B pulls first (empty) and stores the cursor. Device A then
  // pushes a record whose updated_at PREDATES B's cursor (created an
  // hour before B's first pull). Old code: B never sees it.
  const bFirst = await pull(owner, null);
  check('A1 B first pull is empty', bFirst.json.records.length === 0);
  const cursorAfterEmptyPull = bFirst.json.serverTime;
  check('A2 cursor is a server time', !!cursorAfterEmptyPull);

  const createdAnHourAgo = new Date(
    new Date(cursorAfterEmptyPull).getTime() - 3600 * 1000
  ).toISOString();
  advance(5000); // the push happens 5s after B's pull
  const pushed = await push(owner, [
    {
      entity: 'customers',
      id: 'cust-sync-test',
      data: { name: 'Sync Test' },
      updated_at: createdAnHourAgo,
      deleted: false,
    },
  ]);
  check('A3 push accepted', pushed.json.accepted === 1);
  check(
    'A4 record updated_at is older than B cursor (the bug condition)',
    new Date(createdAnHourAgo) < new Date(cursorAfterEmptyPull)
  );

  const bSecond = await pull(owner, cursorAfterEmptyPull);
  check(
    'A5 B receives the late-pushed record on the next pull',
    bSecond.json.records.length === 1 &&
      bSecond.json.records[0].id === 'cust-sync-test',
    'got ' + bSecond.json.records.length + ' records'
  );
  check(
    'A6 pulled record carries received_at',
    !!bSecond.json.records[0] && !!bSecond.json.records[0].received_at
  );

  const bThird = await pull(owner, bSecond.json.serverTime);
  check('A7 next pull is empty (no duplicates)', bThird.json.records.length === 0);

  // --- Scenario B: hasMore pagination by received_at -----------------
  const N = 5001;
  const batch = [];
  for (let i = 0; i < N; i++) {
    batch.push({
      entity: 'customers',
      id: 'bulk-' + i,
      data: { name: 'Bulk ' + i },
      updated_at: createdAnHourAgo,
      deleted: false,
    });
  }
  let accepted = 0;
  for (let i = 0; i < batch.length; i += 500) {
    const r = await push(owner, batch.slice(i, i + 500));
    accepted += r.json.accepted;
  }
  check('B1 all bulk records accepted', accepted === N, 'accepted=' + accepted);
  const page1 = await pull(owner, null);
  check('B2 first page is capped at 5000', page1.json.records.length === 5000);
  check('B3 hasMore is true on a full page', page1.json.hasMore === true);
  const lastReceivedAt =
    page1.json.records[page1.json.records.length - 1].received_at;
  const page2 = await pull(owner, lastReceivedAt);
  // 1 pre-existing record (cust-sync-test from scenario A) + 5001 bulk
  // = 5002 total; page 1 took 5000, so page 2 holds the last 2.
  check('B4 second page has the 2 remaining records', page2.json.records.length === 2);
  check('B5 hasMore is false on the last page', page2.json.hasMore === false);
  const seen = new Set([
    ...page1.json.records.map((r) => r.id),
    ...page2.json.records.map((r) => r.id),
  ]);
  check(
    'B6 no record skipped or duplicated across pages',
    seen.size === 5002 && batch.every((b) => seen.has(b.id))
  );
  const cursorAfterBulk = page2.json.serverTime;

  // --- Scenario C: last-write-wins is unchanged -----------------------
  const v1 = new Date(fakeTime().getTime() - 60000).toISOString();
  const v2 = new Date(fakeTime().getTime()).toISOString();
  await push(owner, [
    { entity: 'jobs', id: 'job-1', data: { title: 'v1' }, updated_at: v1, deleted: false },
  ]);
  await push(owner, [
    { entity: 'jobs', id: 'job-1', data: { title: 'v2' }, updated_at: v2, deleted: false },
  ]);
  const stale = await push(owner, [
    { entity: 'jobs', id: 'job-1', data: { title: 'v1-again' }, updated_at: v1, deleted: false },
  ]);
  check('C1 stale re-push is not accepted', stale.json.accepted === 0);
  const afterLww = await pull(owner, cursorAfterBulk);
  const job1 = afterLww.json.records.find((r) => r.id === 'job-1');
  check('C2 stored copy is still v2', !!job1 && job1.data.title === 'v2');

  // --- Scenario D: a delete tombstone is delivered --------------------
  const cursorBeforeDelete = afterLww.json.serverTime;
  advance(1000);
  const delAt = new Date(fakeTime().getTime()).toISOString();
  await push(owner, [
    { entity: 'jobs', id: 'job-1', data: null, updated_at: delAt, deleted: true },
  ]);
  const afterDelete = await pull(owner, cursorBeforeDelete);
  const tomb = afterDelete.json.records.find((r) => r.id === 'job-1');
  check('D1 delete tombstone is delivered', !!tomb && tomb.deleted === true);

  // --- Scenario E: plan inheritance is wired (structural) -------------
  const fs = require('fs');
  const serverSrc = fs.readFileSync(__dirname + '/server.js', 'utf8');
  check(
    'E1 planForEmail falls back to membership inheritance',
    serverSrc.includes('planForBusinessMember(rawEmail)') &&
      serverSrc.includes('async function planForEmailOwn(rawEmail)')
  );
  check(
    'E2 membership lookup prefers a non-owner membership',
    serverSrc.includes("m.role <> 'owner'") &&
      serverSrc.includes('JOIN businesses b ON b.id = m.business_id')
  );
  check(
    'E3 pull orders/filters by received_at',
    fs
      .readFileSync(__dirname + '/sync.js', 'utf8')
      .includes('received_at > $2 AND received_at <= $3')
  );

  console.log(failures === 0 ? '\nALL PASS' : '\n' + failures + ' FAILURE(S)');
  process.exit(failures === 0 ? 0 : 1);
})().catch((e) => {
  console.error('test crashed:', e);
  process.exit(1);
});
