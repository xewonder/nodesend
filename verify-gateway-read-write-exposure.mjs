/*
 * GATEWAY READ / CREATE / UPDATE CROSS-ACCOUNT EXPOSURE — offline control (agent F)
 *
 * WHY THIS FILE EXISTS. `verify-game-delete-bypass.mjs` arm X1 proved, by execution, that the vendor
 * modelled as `shared_readwrite` protects no row, and that the relay's `guardCallerDelete` is therefore
 * the ONLY defense on deletes. It says nothing about read, create or update, because it does not test
 * them. This gate tests exactly those three verbs, table by table, on the six tables the shipped
 * `PLAYER_TABLE_WRITE_POLICY` still grants `full`.
 *
 * OFFLINE ONLY. The vendor is an in-process HTTP fake on 127.0.0.1 whose read/update/delete handlers
 * apply NO owner predicate when `vendorPrivate` is false — that is what `shared_readwrite` means, and it
 * is the behaviour the repo records as measured on 2026-11-17 (`ncb/gateway.js:118` of
 * verify-game-delete-bypass.mjs; `.env.example:625-636`). No live NCB, no provider call, no secret.
 * Fixture emails use the reserved `.invalid` TLD.
 *
 * EVIDENCE KIND, labelled per arm because they are not equally strong:
 *   [EXEC] runs the shipped relay and asserts what actually happened to the row.
 *   [CTRL] a control that exists to make the other arms falsifiable, not decorative.
 *   [SRC]  reads shipped source for a property this harness cannot execute.
 *
 * STATUS SINCE R5 SHIPPED. This file was written to PROVE the hole existed, and it did: 41/41 at
 * `12b1095`, with arms phrased "B CAN read/update A's row". `guardCallerRow` now ships, so those arms
 * assert the closed state under the same ids and the file is the regression guard for the fix rather
 * than the report of the defect. The list-read exposure is NOT closed and its arm is unchanged — an
 * id-less scan is still cross-account, and that needs the vendor-side policy, not a per-row check.
 * Detectability of every inverted arm is carried by `verify-guard-caller-row.mjs` variant `absent`,
 * which compiles the guard out of the shipped source in memory and reddens exactly these properties.
 */
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const ROOT = path.dirname(fileURLToPath(import.meta.url));

const USERS = {
  'a@poc.invalid': { password: 'pw-a', id: 'user-aaaa', role: 'user' },
  'b@poc.invalid': { password: 'pw-b', id: 'user-bbbb', role: 'user' },
  'c@poc.invalid': { password: 'pw-c', id: 'user-cccc', role: 'administrator' }
};
const COOKIE_NAME = '__Secure-better-auth.session_token';
const sessions = new Map();

// The six tables that still carry `full`, each with an A-owned row, a B-owned row, and one row whose
// owner column is EMPTY — because the fail-closed behaviour on an ownerless row is the part most
// designs forget and the part that decides whether an extension of guardCallerDelete is safe to ship.
const OWNER_COLUMN = {
  user_settings: 'user_id',
  llm_preferences: 'user_id',
  recorded_hands: 'user_id',
  community_games: 'user_id',
  replay_attempts: 'user_id',
  game_analysis_reports: 'user_id'
};
const TABLES = Object.fromEntries(Object.keys(OWNER_COLUMN).map((t) => [t, []]));
let nextRowId = 200;
const upstream = { creates: [], updates: [], reads: [] };

// THE VENDOR POLICY KNOB. false = shared_readwrite (the documented production fact). true = `private`
// (user_id = session_user). Flipping it is the falsification plant: every exposure arm must go quiet
// when the vendor really does isolate, which is what makes them measurements and not assertions.
let vendorPrivate = false;

function seed() {
  nextRowId = 200;
  for (const [table, col] of Object.entries(OWNER_COLUMN)) {
    TABLES[table] = [
      { id: String(nextRowId++), [col]: 'user-aaaa', marker: 'A', note: `a-${table}` },
      { id: String(nextRowId++), [col]: 'user-bbbb', marker: 'B', note: `b-${table}` },
      { id: String(nextRowId++), [col]: null, marker: 'OWNERLESS', note: `legacy-${table}` }
    ];
  }
}
seed();
const rowOf = (table, marker) => TABLES[table].find((r) => r.marker === marker);
const idOf = (table, marker) => rowOf(table, marker).id;

function handler(req, res) {
  const url = new URL(req.url, 'http://127.0.0.1');
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    let body = null;
    try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { /* none */ }
    const send = (status, payload, headers = {}) => {
      for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(payload));
    };
    const cookiePair = (req.headers.cookie ?? '').split(';').map((s) => s.trim())
      .find((s) => s.startsWith(`${COOKIE_NAME}=`)) ?? '';
    const userId = sessions.get(cookiePair.split('=').slice(1).join('='));

    if (url.pathname.startsWith('/api/user-auth/')) {
      const verb = url.pathname.slice('/api/user-auth/'.length);
      if (verb === 'sign-in/email') {
        const u = USERS[body?.email];
        if (!u || u.password !== body?.password) return send(401, { code: 'USER_NOT_FOUND' });
        const value = `fixture-cookie-${u.id}-${Math.random().toString(16).slice(2)}`;
        sessions.set(value, u.id);
        return send(200, { user: { id: u.id, email: body.email, role: u.role }, token: `vendor-${u.id}` },
          { 'Set-Cookie': `${COOKIE_NAME}=${value}; Path=/; HttpOnly; Secure` });
      }
      if (verb === 'get-session') {
        if (!userId) return send(200, null);
        const u = Object.values(USERS).find((x) => x.id === userId);
        return send(200, { user: { id: u.id, email: `${u.id}@poc.invalid`, role: u.role }, session: { userId } });
      }
      return send(404, { error: 'Auth Route Not Found' });
    }

    if (url.pathname.startsWith('/api/data/')) {
      if (!userId) return send(401, { status: 'failed', error: 'Unauthorized.' });
      const [, , verb, table, rowId] = url.pathname.split('/').filter(Boolean);
      const list = TABLES[table];
      if (!list) return send(404, { status: 'failed', error: `unknown table ${table}` });
      const col = OWNER_COLUMN[table];

      if (verb === 'read') {
        upstream.reads.push({ table, rowId: rowId ?? null, query: Object.fromEntries(url.searchParams), by: userId });
        let rows = list.slice();
        // `private` = the vendor itself refuses rows that are not yours. This is the ONLY difference
        // the plant introduces; no other branch changes.
        if (vendorPrivate) rows = rows.filter((r) => String(r[col] ?? '') === String(userId));
        for (const [key, value] of url.searchParams.entries()) {
          if (['Instance', 'limit', 'page', 'sort', 'order'].includes(key)) continue;
          rows = rows.filter((r) => String(r[key] ?? '') === value);
        }
        const limit = Number(url.searchParams.get('limit'));
        if (Number.isFinite(limit) && limit > 0) rows = rows.slice(0, limit);
        if (rowId) {
          const one = rows.filter((r) => String(r.id) === String(rowId));
          return send(200, { status: 'success', data: one });
        }
        return send(200, { status: 'success', data: rows });
      }
      if (verb === 'create') {
        upstream.creates.push({ table, body, sessionUser: userId });
        // Faithful to NCB: the vendor stamps user_id from the session. Whether a body value could
        // override the stamp is a VENDOR question, so it is NOT modelled as overridable here; what is
        // measured instead is what the RELAY forwarded.
        const row = { id: String(nextRowId++), ...(body ?? {}), user_id: userId };
        list.push(row);
        return send(201, { status: 'success', id: row.id });
      }
      if (verb === 'update') {
        upstream.updates.push({ table, rowId: rowId ?? null, body, by: userId });
        const row = list.find((r) => String(r.id) === String(rowId));
        if (!row) return send(404, { status: 'error', message: 'Record not found' });
        if (vendorPrivate && String(row[col] ?? '') !== String(userId)) {
          return send(404, { status: 'error', message: 'Record not found' });
        }
        Object.assign(row, body ?? {});
        return send(200, { status: 'success' });
      }
      if (verb === 'delete') {
        const i = list.findIndex((r) => String(r.id) === String(rowId));
        if (i === -1) return send(404, { status: 'error', message: 'Record not found' });
        list.splice(i, 1);
        return send(200, { status: 'success' });
      }
      return send(404, { status: 'failed', error: 'no such verb' });
    }
    return send(404, { status: 'failed', error: 'no such path' });
  });
}

const fake = http.createServer(handler);
await new Promise((r) => fake.listen(0, '127.0.0.1', r));
const FAKE_BASE = `http://127.0.0.1:${fake.address().port}`;

process.env = {
  ...process.env,
  BRIDGE_API_KEY: 'relay-key-not-a-secret',
  NCB_PROXY_BASE: FAKE_BASE,
  NCB_AUTH_API_URL: `${FAKE_BASE}/api/user-auth`,
  NCB_DATA_API_URL: `${FAKE_BASE}/api/data`,
  NCB_INSTANCE: '55954_bridgemind',
  NCB_ALLOW_INSECURE_UPSTREAM: '1',
  NCB_SESSION_SEAL_KEY: 'exposure-fixture-seal-key-not-a-secret-32c',
  NCB_GATEWAY_ALLOWED_ORIGINS: 'https://app.bridgemind.test',
  NCB_TABLE_ALLOWLIST: Object.keys(OWNER_COLUMN).join(','),
  NODESEND_PRIVATE_KEY_B64: '',
  AI_QUOTA_RESERVATION_TABLE: ''
};
delete process.env.NODESEND_PRIVATE_KEY_PEM;

const { app } = require(path.join(ROOT, 'bridge.js'));
const server = app.listen(0, '127.0.0.1');
await new Promise((r) => server.once('listening', r));
const BASE = `http://127.0.0.1:${server.address().port}`;
const ORIGIN = 'https://app.bridgemind.test';

const results = [];
const check = (id, pass, detail = '') => {
  results.push({ id, pass });
  console.log(`${pass ? 'PASS' : 'FAIL'}  ${id}${detail ? `   [${String(detail).slice(0, 200)}]` : ''}`);
};
const call = async (method, route, { token = '', body } = {}) => {
  const res = await fetch(`${BASE}${route}`, {
    method,
    headers: { 'Content-Type': 'application/json', Origin: ORIGIN, ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) })
  });
  const text = await res.text();
  let json = null; try { json = JSON.parse(text); } catch { /* none */ }
  return { status: res.status, json, text };
};
const signIn = async (email, pw) => (await call('POST', '/ncb/auth/sign-in/email', { body: { email, password: pw } })).json?.token ?? '';
const tokA = await signIn('a@poc.invalid', 'pw-a');
const tokB = await signIn('b@poc.invalid', 'pw-b');
const tokC = await signIn('c@poc.invalid', 'pw-c');

check('E0 [CTRL] three sealed sessions exist; the fake models a session, not a permission',
  [tokA, tokB, tokC].every((t) => typeof t === 'string' && t.includes('.') || t.startsWith('ncbs1.')),
  `${tokA.slice(0, 6)}/${tokB.slice(0, 6)}/${tokC.slice(0, 6)}`);

/* ---------------------------------------------------------------------------------------------
 * C1 — POSITIVE CONTROL. A guard this relay REALLY has. The delete path on recorded_hands is checked
 * by guardCallerDelete, so B must be refused and A's row must survive. If this arm fails, the harness
 * is broken and every "exposed" result below is meaningless — that is its whole purpose.
 * ------------------------------------------------------------------------------------------ */
{
  seed();
  const victim = idOf('recorded_hands', 'A');
  const r = await call('DELETE', `/ncb/data/delete/recorded_hands/${victim}`, { token: tokB });
  const survived = TABLES.recorded_hands.some((x) => String(x.id) === String(victim));
  check('C1 [CTRL] the harness CAN detect a guard: B is refused deleting A\'s recorded_hands row and the row survives',
    (r.status === 403 || r.status === 404) && survived === true,
    `status=${r.status} code=${r.json?.error ?? r.json?.code ?? ''} survived=${survived}`);
}

/* C2 — SECOND-ORDER CONTROL, the one that makes C1 mean what it claims. C1 could pass for the wrong
 * reason if the FAKE refused. So bypass the relay entirely and let B delete A's row at the vendor with
 * the same session cookie. It must SUCCEED and the row must really go. Together C1 + C2 locate the guard
 * precisely in the relay: same identity, same table, same id — refused through the gateway, honoured
 * straight at the vendor. That is X1's logic, applied to the harness itself. */
{
  seed();
  const victim = idOf('recorded_hands', 'A');
  const cookieValue = [...sessions.entries()].find(([, u]) => u === 'user-bbbb')?.[0];
  const raw = await new Promise((resolve, reject) => {
    const rq = http.request(`${FAKE_BASE}/api/data/delete/recorded_hands/${victim}?Instance=55954_bridgemind`, {
      method: 'DELETE', headers: { cookie: `${COOKIE_NAME}=${cookieValue}` }
    }, (rs) => {
      const b = []; rs.on('data', (c) => b.push(c));
      rs.on('end', () => resolve({
        status: rs.statusCode,
        rowGone: !TABLES.recorded_hands.some((x) => String(x.id) === String(victim))
      }));
    });
    rq.on('error', reject);
    rq.end();
  });
  check('C2 [CTRL] second-order: the SAME cross-account delete bypasses the relay and SUCCEEDS at the vendor — so the guard C1 saw is the relay\'s, not the fake\'s',
    raw.status === 200 && raw.rowGone === true, `status=${raw.status} rowGone=${raw.rowGone}`);
  seed();
}

/* ---------------------------------------------------------------------------------------------
 * THE SIX TABLES, one by one. For each: unfiltered list read, read by foreign id, cross-account update.
 * ------------------------------------------------------------------------------------------ */
const summary = [];
for (const table of Object.keys(OWNER_COLUMN)) {
  seed();
  const aId = idOf(table, 'A');

  const listRead = await call('GET', `/ncb/data/read/${table}?limit=1000`, { token: tokB });
  const listRows = listRead.json?.data ?? [];
  const sawForeignList = listRows.some((r) => String(r.user_id ?? '') === 'user-aaaa');

  const byId = await call('GET', `/ncb/data/read/${table}/${aId}`, { token: tokB });
  const byIdRows = byId.json?.data ?? [];
  const sawForeignById = byIdRows.some((r) => String(r.id) === String(aId));

  const upd = await call('PUT', `/ncb/data/update/${table}/${aId}`, {
    token: tokB, body: { note: 'written-by-B', user_id: 'user-bbbb' }
  });
  const rowAfter = rowOf(table, 'A');
  const rowChanged = rowAfter?.note === 'written-by-B';

  // An OWNERLESS row is the compatibility question: if the relay ever compares owners on this verb,
  // what happens to a legacy row whose user_id is empty? Measured, not assumed.
  const orphanId = idOf(table, 'OWNERLESS');
  const updOrphan = await call('PUT', `/ncb/data/update/${table}/${orphanId}`, { token: tokB, body: { note: 'took-the-orphan' } });
  const orphanTaken = rowOf(table, 'OWNERLESS')?.note === 'took-the-orphan';

  check(`T-${table} [EXEC] B's unfiltered list read returns A's rows (no relay owner filter on read)`,
    sawForeignList === true, `status=${listRead.status} rows=${listRows.length} sawA=${sawForeignList}`);
  // ── ARMS INVERTED BY R5 SHIPPING (disclosed old → new, same arm ids so the logs stay comparable) ──
  // These four read "…can…" / "is writable" / "forwards verbatim" at 12b1095, where they documented the
  // hole: all 41 passed because the relay performed no row-level check on read/update/create. `guardCallerRow`
  // now ships, so the exposure is gone and the same measurements must assert the CLOSED state — an
  // expectation set to the shipped behaviour, not a weakened one. Every one of these properties is
  // RE-MEASURED as still detectable by `verify-guard-caller-row.mjs`, which compiles the guard OUT of
  // the shipped source in memory and reddens exactly these arms (variant `absent`, 14/22); a mutant that
  // any gate can still catch is not a relaxed assertion.
  //
  // The list-read arm above is deliberately UNCHANGED, because it is still true: an id-less scan is
  // cross-account today and closing it needs the vendor-side policy (RLS), not a per-row check.
  check(`T-${table} [EXEC] CLOSED by R5: B cannot read A's row by id through the relay, and no row comes back`,
    sawForeignById === false && byId.status === 404, `status=${byId.status} returned=${byIdRows.length}`);
  check(`T-${table} [EXEC] CLOSED by R5: B's UPDATE of A's row by id is refused and the vendor row is unchanged`,
    rowChanged === false && upd.status === 403, `status=${upd.status} note=${rowAfter?.note}`);
  check(`T-${table} [EXEC] CLOSED by R5: an OWNERLESS row is not writable by a non-owner — the relay fails closed on it`,
    orphanTaken === false && updOrphan.status === 403, `status=${updOrphan.status} taken=${orphanTaken}`);

  // A caller-supplied owner in a CREATE body: what did the RELAY forward?
  // NOTE ON THE FAKE: this file's vendor stamps the session id on create. That is exactly why the
  // proposal's "strip user_id from a forwarded create" measured harmless here and is NOT shipped —
  // against a vendor that takes the body at face value (as ncb/gateway.js documents, and as the shipped
  // call sites in the frontend imply by writing user_id themselves) stripping would leave the new row
  // ownerless and lock its own owner out of UPDATE/DELETE. The relay therefore ASSIGNS the sealed caller
  // instead of deleting the field, and `verify-guard-caller-row.mjs` proves both halves offline against a
  // NON-stamping fake (variants `shipped` 22/22 and `strip` 19/22, where the create-ownership arms redden).
  seed();
  const cre = await call('POST', `/ncb/data/create/${table}`, { token: tokB, body: { note: 'c', user_id: 'user-aaaa' } });
  const fwd = upstream.creates[upstream.creates.length - 1];
  // The relay answers a successful create as 200, not the vendor's 201 — asserted on the forwarded
  // payload and the session identity, which are the two facts that matter here.
  check(`T-${table} [EXEC] CLOSED by R5: create never forwards a caller-chosen owner — the forwarded owner is the sealed caller`,
    (cre.status === 200 || cre.status === 201) && String(fwd?.body?.user_id ?? '') === 'user-bbbb' && String(fwd?.sessionUser) === 'user-bbbb',
    `status=${cre.status} body.user_id=${fwd?.body?.user_id} session=${fwd?.sessionUser}`);

  summary.push({ table, sawForeignList, sawForeignById, rowChanged, orphanTaken });
}

/* ---------------------------------------------------------------------------------------------
 * P1 — THE FALSIFICATION PLANT. Same arms, vendor flipped to `private`. If an exposure arm still
 * reports exposure here, it was never measuring the vendor and must not be trusted above.
 * ------------------------------------------------------------------------------------------ */
{
  vendorPrivate = true;
  seed();
  const probes = [];
  for (const table of Object.keys(OWNER_COLUMN)) {
    const aId = idOf(table, 'A');
    const l = await call('GET', `/ncb/data/read/${table}?limit=1000`, { token: tokB });
    const b = await call('GET', `/ncb/data/read/${table}/${aId}`, { token: tokB });
    const u = await call('PUT', `/ncb/data/update/${table}/${aId}`, { token: tokB, body: { note: 'plant' } });
    probes.push({
      table,
      leakedList: (l.json?.data ?? []).some((r) => String(r.user_id ?? '') === 'user-aaaa'),
      leakedById: (b.json?.data ?? []).some((r) => String(r.id) === String(aId)),
      rowChanged: rowOf(table, 'A')?.note === 'plant' && u.status === 200
    });
  }
  const clean = probes.every((p) => !p.leakedList && !p.leakedById && !p.rowChanged);
  check('P1 [CTRL] plant: with the vendor declared `private`, every leak goes quiet INCLUDING the list scan — so the fake really has two modes, and the list exposure the T-arms still report is the VENDOR\'s, not a reading artefact',
    clean === true, JSON.stringify(probes.filter((p) => p.leakedList || p.leakedById || p.rowChanged)));
  vendorPrivate = false;
}

/* ---------------------------------------------------------------------------------------------
 * R1/R2 — the by-design cross-account reads the shipped frontend DEPENDS on. These are not bugs; they
 * are the reason `user_settings` cannot simply be narrowed, and they must break loudly if it is.
 * ------------------------------------------------------------------------------------------ */
{
  seed();
  const dir = await call('GET', '/ncb/data/read/user_settings?limit=1000', { token: tokB });
  const rows = dir.json?.data ?? [];
  check('R1 [EXEC] the shipped public-profile / directory scan `read/user_settings?limit=1000` returns OTHER accounts\' rows today (greta-conv publicProfileService.js:23, aiSource.js:554, :623, recordedHandsService.js:998)',
    rows.length >= 2 && rows.some((r) => String(r.user_id ?? '') === 'user-aaaa'),
    `rows=${rows.length}`);

  const nick = await call('GET', `/ncb/data/read/user_settings?nickname_normalized=mirto`, { token: tokB });
  check('R2 [EXEC] a by-design indexed cross-account lookup (nickname availability, userProfileService.js:109, :157) is forwarded as a plain vendor filter, so it is a read of another account\'s row by intent',
    nick.status === 200, `status=${nick.status}`);

  // The asymmetry the migration must encode: these reads must keep working, the writes must not.
  vendorPrivate = true;
  seed();
  const narrowed = await call('GET', '/ncb/data/read/user_settings?limit=1000', { token: tokB });
  const narrowedRows = narrowed.json?.data ?? [];
  check('R3 [CTRL] proof that `private` RLS WOULD BREAK the shipped feature: the same directory scan returns only the caller\'s own row, so nicknames/levels/club rosters would silently empty',
    narrowedRows.every((r) => String(r.user_id ?? '') === 'user-bbbb') && narrowedRows.length <= 1,
    `rows=${narrowedRows.length} of which own=${narrowedRows.filter((r) => r.user_id === 'user-bbbb').length}`);
  vendorPrivate = false;
}

/* ---------------------------------------------------------------------------------------------
 * S1 — what the shipped source does and does not check, stated so the EXEC arms above have an owner.
 *
 * REWRITTEN WHEN R5 SHIPPED (disclosed). S1 used to read "every row-level verb check is on DELETE only —
 * there is no read/update owner comparison to extend, so P6 must add one". That assertion is now the
 * OPPOSITE of the shipped state, and — worse — the old regex only matched the literal
 * `verbName === '…'` spelling, so it would have gone on reporting "delete only" happily while the new
 * check used `[...].includes(verbName)`. An arm that cannot see the thing it polices is not an arm. The
 * verb set below is resolved through BOTH spellings, and the arm asserts the coverage that now exists.
 * ------------------------------------------------------------------------------------------ */
{
  const fs = require('node:fs');
  const gw = fs.readFileSync(path.join(ROOT, 'ncb', 'gateway.js'), 'utf8');
  const VERBS = ['read', 'create', 'update', 'delete'];
  const rowGuardCall = /await guardCallerRow\(/.test(gw);
  const guardedVerbs = new Set();
  for (const m of gw.matchAll(/verbName === '(read|create|update|delete)'/g)) guardedVerbs.add(m[1]);
  for (const m of gw.matchAll(/\[([^\]]*)\]\.includes\(verbName\)/g)) {
    const listed = m[1].split(',').map((s) => s.trim().replace(/^'|'$/g, ''));
    if (listed.every((v) => VERBS.includes(v))) listed.forEach((v) => guardedVerbs.add(v));
  }
  // `delete` appears in the blocked-table rule too, so coverage is judged on the guard itself: the verbs
  // its call site admits, not every verb string in the file.
  const callSite = /if \(([^)]*\bROW_OWNER_COLUMN\[table\][^)]*)\)[\s\S]{0,220}?await guardCallerRow\(\{[^}]*\}\)/.exec(gw)
    ?? /if \(verbName === 'delete' && CALLER_DELETE_OWNER_COLUMN\[table\]\)[\s\S]{0,220}?await guardCallerRow\(/.exec(gw);
  const admitted = (callSite?.[0] ?? '').match(/'(read|create|update|delete)'/g)?.map((s) => s.replace(/'/g, '')) ?? [];
  const admitsArray = /\[['"]read['"], ?['"]update['"], ?['"]delete['"]\]\.includes\(verbName\)/.test(callSite?.[0] ?? '');
  const guardVerbs = new Set([...(admitsArray ? ['read', 'update', 'delete'] : admitted)]);
  check('S1 [SRC] the shipped row guard covers read, update AND delete on the owner-mapped tables — and `create` is handled by owner ASSIGNMENT, not by this guard',
    rowGuardCall && ['read', 'update', 'delete'].every((v) => guardVerbs.has(v)) && !guardVerbs.has('create'),
    `guard call=${rowGuardCall} verbs covered=[${[...guardVerbs].sort().join(',')}] literal verb strings in file=[${[...guardedVerbs].sort().join(',')}]`);
  check('S2 [SRC] guardCallerRow (was guardCallerDelete) exists and derives the caller from the sealed handle, not from the request',
    /async function guardCallerRow/.test(gw) && /resolved\?\.session\?\.userId/.test(gw)
    && !/req\.(body|query|headers|url)/.test(gw.slice(gw.indexOf('async function guardCallerRow'), gw.indexOf('function dataGuard'))),
    'the guard body names no request field');
  check('S2b [SRC] the shipped owner map is exported as data and covers the six player tables',
    Object.keys(require(path.join(ROOT, 'ncb', 'gateway.js')).ROW_OWNER_COLUMN ?? {}).length === Object.keys(OWNER_COLUMN).length,
    JSON.stringify(Object.keys(require(path.join(ROOT, 'ncb', 'gateway.js')).ROW_OWNER_COLUMN ?? {})));
  check('S3 [SRC] it fails closed when the owner column is empty, which is the rule the read/update extension inherited',
    /ownership_unverifiable/.test(gw));
  const policy = gw.match(/PLAYER_TABLE_WRITE_POLICY = Object\.freeze\(\{[\s\S]*?\}\)/);
  const six = Object.keys(OWNER_COLUMN).every((t) => new RegExp(`${t}: 'full'`).test(policy?.[0] ?? ''));
  check('S4 [SRC] all six tables under test really are granted `full` in the shipped policy', six === true);
}

console.table(summary.map((s) => ({ table: s.table, 'list read still cross-account (open, needs RLS)': s.sawForeignList, 'read-by-id reaches foreign row': s.sawForeignById, 'update crosses accounts': s.rowChanged, 'ownerless writable': s.orphanTaken })));
const failed = results.filter((r) => !r.pass);
console.log(`\n===== ${results.length - failed.length}/${results.length} passed =====`);
if (failed.length) { console.log('FAILING ARMS:'); failed.forEach((f) => console.log(`  - ${f.id}`)); }
console.log(failed.length ? 'VERDICT: FAIL' : 'VERDICT: PASS');
server.close();
fake.close();
process.exitCode = failed.length ? 1 : 0;
