/*
 * guardCallerRow — the SHIPPED row-level ownership gate (successor of verify-guard-caller-row-prototype.mjs)
 *
 * WHY THIS FILE EXISTS. `guardCallerDelete` checked ownership on `delete` only. Proposal R5 generalised
 * it to `read`/`update`, and `verify-guard-caller-row-prototype.mjs` measured the shape in memory on
 * pre-fix source. R5 now SHIPS, so the shipped gateway no longer contains the needles that prototype
 * patched — a gate whose patch target is gone proves nothing and must not silently stand. The prototype
 * is therefore retired into this file, which inherits its arms and does the strictly harder job: it
 * drives the UNSHIPPED, unpatched gateway and proves the guard holds, then compiles three mutants of the
 * shipped source IN MEMORY to prove every one of those arms can still fail.
 *
 * FOUR VARIANTS, each with its failures predicted BEFORE the run and enforced by the parent:
 *   shipped — no patch. Every arm passes. This is the regression gate for the product.
 *   absent  — call site restored to delete-only (pre-R5). The row-guard arms MUST go red; if any does
 *             not, that arm was never measuring the guard.
 *   naive   — the guard kept but the three asymmetries removed (R5 as literally drafted first). Exactly
 *             the asymmetry arms MUST go red: list scan 404s, foreign read becomes a 403 existence oracle,
 *             ownerless read is denied.
 *   strip   — create removes the caller's `user_id` instead of assigning the sealed one, which is what
 *             the proposal said. The create-ownership arms MUST go red, which is how this file records
 *             that the instruction was wrong for this vendor.
 *
 * THE FAKE VENDOR MODELS THE VENDOR AS THIS GATEWAY DOCUMENTS IT: `shared_readwrite`, so ANY
 * authenticated session can read or write ANY row, query filters are honoured, and — the part a mock
 * here got wrong before — a create stores EXACTLY the body it is given and stamps NOTHING from the
 * session. A fake that fills in `user_id` itself supplies the very protection under test, so V0c proves
 * by direct call that it does not, and every create verdict below is therefore about the relay.
 *
 * OFFLINE ONLY: loopback HTTP fakes, `.invalid` fixture emails, no live NCB, no provider call, no real
 * secret, and NO tracked file is written — V0 byte-compares the gateway after the run.
 */
import http from 'node:http';
import path from 'node:path';
import fs from 'node:fs';
import Module from 'node:module';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const ROOT = path.dirname(fileURLToPath(import.meta.url));
const variant = process.argv.find((a) => a.startsWith('--variant='))?.split('=')[1] ?? null;
const GW_REL = path.join('ncb', 'gateway.js');
const GW = path.join(ROOT, 'ncb', 'gateway.js');

/* ─────────────────────────── mutants of the shipped source ─────────────────────────── */
const N = {
  callSite: [
    '      if (ROW_OWNER_COLUMN[table] && [\'read\', \'update\', \'delete\'].includes(verbName)) {',
    '        const refusal = await guardCallerRow({ table, id, ownerColumn: ROW_OWNER_COLUMN[table], resolved, verb: verbName });'
  ].join('\n'),
  callSiteAbsent: [
    '      if (verbName === \'delete\' && CALLER_DELETE_OWNER_COLUMN[table]) {',
    '        const refusal = await guardCallerRow({ table, id, ownerColumn: CALLER_DELETE_OWNER_COLUMN[table], resolved, verb: verbName });'
  ].join('\n'),
  listBypass: [
    '    if (id === \'\') {',
    '      return verb === \'read\' ? null : { status: 400, body: { status: \'error\', data: null, error: \'bad_row_id\' } };',
    '    }'
  ].join('\n'),
  ownerlessRead: [
    '      if (verb === \'read\') {',
    '        event(\'ncb_gateway_ownerless_read_allowed\', { table });',
    '        return null;',
    '      }'
  ].join('\n'),
  foreignRead404: '      if (verb === \'read\') return { status: 404, body: { status: \'error\', data: null, error: \'not_found_or_not_yours\' } };',
  assignLine: '              b[ROW_OWNER_COLUMN[table]] = callerId;'
};

function buildSource(v) {
  const raw = fs.readFileSync(GW, 'utf8');
  let src = raw.replace(/\r\n/g, '\n');
  const apply = (needle, replacement, label) => {
    if (!src.includes(needle)) throw new Error(`MUTATION NEEDLE MISSING (${label}): the shipped guard changed shape; re-read ncb/gateway.js instead of trusting this probe`);
    src = src.replace(needle, replacement);
  };
  if (v === 'absent') {
    apply(N.callSite, N.callSiteAbsent, 'absent: call site back to delete-only');
    apply(N.assignLine, '              // MUTANT: no owner assignment (pre-R5 create).', 'absent: create owner');
  }
  if (v === 'naive') {
    apply(N.listBypass, '    // MUTANT: list-read bypass removed (R5 as first drafted).', 'naive: list bypass');
    apply(N.ownerlessRead, '    // MUTANT: ownerless read allowance removed (delete rule applied verbatim).', 'naive: ownerless read');
    apply(N.foreignRead404, '      // MUTANT: 404-on-read replaced by the shared 403, so existence leaks.', 'naive: foreign read 404');
  }
  if (v === 'strip') apply(N.assignLine, '              delete b.user_id;              // MUTANT: strip instead of assign (the proposal\'s wording)', 'strip: create owner');
  return src;
}

/* ─────────────────────────── parent: run, judge, enforce the predictions ─────────────────────────── */
if (!variant) {
  // Predictions fixed BEFORE running, exactly as the prototype did them: a mutant that fails an
  // unpredicted arm, or an unpredicted arm that stays quiet, is a finding about this gate, not luck.
  const EXPECTED_RED = {
    shipped: [],
    absent: ['V1', 'V2', 'V2b', 'V6', 'V8', 'V8b', 'V9', 'V12'],
    naive: ['V1', 'V1b', 'V5', 'V7'],
    strip: ['V8', 'V8b', 'V8c']
  };
  const rows = [];
  for (const v of Object.keys(EXPECTED_RED)) {
    console.log(`\n########## VARIANT ${v} ##########`);
    let out = '';
    let childExit = 0;
    // `execFileSync` THROWS on a non-zero child, so the status has to be recovered from the error
    // object rather than lost. It is then enforced below: a variant whose content says "failures" must
    // exit 1, and a clean variant must exit 0 — otherwise the exit status is a second, untested story
    // about the same run, and any status-trusting runner gets a false green.
    try { out = execFileSync(process.execPath, [fileURLToPath(import.meta.url), `--variant=${v}`], { encoding: 'utf8', maxBuffer: 1e8 }); }
    catch (e) { out = String(e.stdout || '') + String(e.stderr || ''); childExit = typeof e.status === 'number' ? e.status : -1; }
    process.stdout.write(out);
    const red = [...out.matchAll(/^FAIL\s+\[\w+\]\s+([A-Za-z0-9]+)/gm)].map((m) => m[1]);
    const sum = /----- variant=(\w+): (\d+)\/(\d+) passed/.exec(out);
    rows.push({ v, red, sum, total: sum ? Number(sum[3]) : -1, childExit });
  }
  console.log('\n===== MUTANT ENFORCEMENT (an arm that cannot fail is an arm that proves nothing) =====');
  let bad = 0;
  for (const r of rows) {
    const want = EXPECTED_RED[r.v];
    const unexpected = r.red.filter((a) => !want.includes(a));
    const missing = want.filter((a) => !r.red.includes(a));
    const statusHonest = want.length === 0 ? r.childExit === 0 : r.childExit === 1;
    const ok = r.sum !== null && unexpected.length === 0 && missing.length === 0 && statusHonest;
    if (!ok) bad += 1;
    console.log(`${ok ? 'PASS' : 'FAIL'}  [parent] ${r.v}: ${r.sum ? `${r.sum[2]}/${r.sum[3]} green` : 'NO SUMMARY LINE'}` +
      `  child exit=${r.childExit}${statusHonest ? '' : ' (DISAGREES with the content verdict)'}` +
      `${missing.length ? `  arms predicted red but QUIET: ${missing.join(',')}` : ''}` +
      `${unexpected.length ? `  arms red but NOT predicted: ${unexpected.join(',')}` : ''}`);
  }
  console.log('\n===== RESULTS: ' + (4 - bad) + '/4 passed (' + bad + ' variant predictions unmet) =====');
  if (bad) console.log('VERDICT: FAIL'); else console.log('VERDICT: PASS');
  process.exitCode = bad ? 1 : 0;
} else {
main();
}

async function main() {
/* ─────────────────────────── the vendor fake (shared_readwrite, no stamping) ─────────────────────────── */
const USERS = {
  'a@row.invalid': { password: 'pw-a', id: 'user-aaaa', role: 'user' },
  'b@row.invalid': { password: 'pw-b', id: 'user-bbbb', role: 'user' }
};
const COOKIE_NAME = '__Secure-better-auth.session_token';
const OWNER_COLUMN = {
  user_settings: 'user_id', llm_preferences: 'user_id', recorded_hands: 'user_id',
  community_games: 'user_id', replay_attempts: 'user_id', game_analysis_reports: 'user_id'
};
const sessions = new Map();
const TABLES = Object.fromEntries(Object.keys(OWNER_COLUMN).map((t) => [t, []]));
let nextRowId = 200;
const upstream = { creates: [], updates: [], reads: [], deletes: [] };
const faults = { probeUnreadable: false };
function seed() {
  nextRowId = 200;
  for (const [table, col] of Object.entries(OWNER_COLUMN)) {
    TABLES[table] = [
      { id: String(nextRowId++), [col]: 'user-aaaa', marker: 'A', note: `a-${table}` },
      { id: String(nextRowId++), [col]: 'user-bbbb', marker: 'B', note: `b-${table}` },
      { id: String(nextRowId++), [col]: null, marker: 'OWNERLESS', note: `legacy-${table}` },
      { id: String(nextRowId++), [col]: 'user-aaaa', marker: 'POISON', note: `unreadable-storage-${table}` }
    ];
  }
}
seed();
const idOf = (table, marker) => TABLES[table].find((r) => r.marker === marker).id;
const rowOf = (table, marker) => TABLES[table].find((r) => r.marker === marker);

const fake = http.createServer((req, res) => {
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
    const pair = (req.headers.cookie ?? '').split(';').map((s) => s.trim()).find((s) => s.startsWith(`${COOKIE_NAME}=`)) ?? '';
    const userId = sessions.get(pair.split('=').slice(1).join('='));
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
        return send(200, { user: { id: u.id, email: `${u.id}@row.invalid`, role: u.role }, session: { userId } });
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
        const probe = !rowId && url.searchParams.has('id');
        // The fail-closed plant: a probe for the POISON row cannot be answered at all.
        if (probe && faults.probeUnreadable && url.searchParams.get('id') === idOf(table, 'POISON')) {
          upstream.reads.push({ table, probe: true, by: userId, poisoned: true });
          return send(500, { status: 'failed', error: 'storage exploded' });
        }
        upstream.reads.push({ table, rowId: rowId ?? null, by: userId, probe });
        let rows = list.slice();
        for (const [k, v] of url.searchParams.entries()) {
          if (['Instance', 'limit', 'page', 'sort', 'order'].includes(k)) continue;
          rows = rows.filter((r) => String(r[k] ?? '') === v);
        }
        if (rowId) return send(200, { status: 'success', data: rows.filter((r) => String(r.id) === String(rowId)) });
        const limit = Number(url.searchParams.get('limit'));
        if (Number.isFinite(limit) && limit > 0) rows = rows.slice(0, limit);
        return send(200, { status: 'success', data: rows });
      }
      if (verb === 'create') {
        upstream.creates.push({ table, body, sessionUser: userId });
        // NO session stamping, by design: the body's `user_id` is stored verbatim, exactly as this
        // gateway documents the real vendor. A fake that filled it in here would hand the relay the
        // isolation it is supposed to enforce and every create arm below would pass for the wrong reason.
        const row = { id: String(nextRowId++), ...(body ?? {}) };
        list.push(row);
        return send(201, { status: 'success', id: row.id });
      }
      if (verb === 'update') {
        upstream.updates.push({ table, rowId, by: userId, body });
        const row = list.find((r) => String(r.id) === String(rowId));
        if (!row) return send(404, { status: 'error', message: 'Record not found' });
        Object.assign(row, body ?? {});
        return send(200, { status: 'success' });
      }
      if (verb === 'delete') {
        upstream.deletes.push({ table, rowId, by: userId });
        const i = list.findIndex((r) => String(r.id) === String(rowId));
        if (i === -1) return send(404, { status: 'error', message: 'Record not found' });
        list.splice(i, 1);
        return send(200, { status: 'success' });
      }
      return send(404, { status: 'failed', error: 'no such verb' });
    }
    return send(404, { status: 'failed', error: 'no such path' });
  });
});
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
  NCB_SESSION_SEAL_KEY: 'gate-fixture-seal-key-not-a-secret-32bytesok',
  NCB_GATEWAY_ALLOWED_ORIGINS: 'https://app.bridgemind.test',
  NCB_TABLE_ALLOWLIST: Object.keys(OWNER_COLUMN).join(','),
  NODESEND_PRIVATE_KEY_B64: '',
  AI_QUOTA_RESERVATION_TABLE: ''
};
delete process.env.NODESEND_PRIVATE_KEY_PEM;

const gwBefore = fs.readFileSync(GW);
const compiled = buildSource(variant);
const mod = new Module(GW, null);
mod.filename = GW;
mod.paths = Module._nodeModulePaths(path.dirname(GW));
require.cache[GW] = mod;
mod._compile(compiled, GW);
const gwAfter = fs.readFileSync(GW);
const { app } = require(path.join(ROOT, 'bridge.js'));

const server = app.listen(0, '127.0.0.1');
await new Promise((r) => server.once('listening', r));
const BASE = `http://127.0.0.1:${server.address().port}`;

const results = [];
const check = (id, pass, detail = '') => {
  results.push({ id, pass });
  console.log(`${pass ? 'PASS' : 'FAIL'}  [${variant}] ${id}${detail ? `   [${String(detail).slice(0, 200)}]` : ''}`);
};
const call = async (method, route, { token = '', body } = {}) => {
  const res = await fetch(`${BASE}${route}`, {
    method,
    headers: { 'Content-Type': 'application/json', Origin: 'https://app.bridgemind.test', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) })
  });
  const text = await res.text();
  let json = null; try { json = JSON.parse(text); } catch { /* none */ }
  return { status: res.status, json, text };
};
const vendorDirect = async (method, route, cookieValue, body) => {
  const res = await fetch(`${FAKE_BASE}/api/data${route}`, {
    method,
    headers: { 'Content-Type': 'application/json', ...(cookieValue ? { Cookie: cookieValue } : {}) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) })
  });
  return { status: res.status, json: await res.json().catch(() => null) };
};const signIn = async (email, pw) => {
  const r = await call('POST', '/ncb/auth/sign-in/email', { body: { email, password: pw } });
  return r.json?.token ?? '';
};
const tokA = await signIn('a@row.invalid', 'pw-a');
const tokB = await signIn('b@row.invalid', 'pw-b');
const cookieOf = (email) => [...sessions.entries()].find(([, u]) => u === USERS[email].id)?.[0] ?? '';

const t = 'recorded_hands';
const aRow = idOf(t, 'A');
const bRow = idOf(t, 'B');
const oRow = idOf(t, 'OWNERLESS');
const pRow = idOf(t, 'POISON');

/* ── controls ── */
check('V0 [CTRL] no tracked file was written; the mutant exists only in the compiled module cache',
  Buffer.compare(gwBefore, gwAfter) === 0 && (variant === 'shipped' || compiled !== gwBefore.toString('utf8').replace(/\r\n/g, '\n')),
  `variant=${variant}, ${compiled.length} bytes compiled, gateway.js ${(gwAfter.length)} B unchanged`);
check('V0b [CTRL] two sealed sessions exist and they are different accounts',
  tokA.length > 10 && tokB.length > 10 && tokA !== tokB, `${tokA.slice(0, 6)}/${tokB.slice(0, 6)}`);

// The fake must not be the thing that isolates. Proven by bypassing the relay entirely.
const rawForeignRead = await vendorDirect('GET', `/read/${t}?id=${bRow}&limit=1`, `${COOKIE_NAME}=${cookieOf('a@row.invalid')}`);
check('V0c [CTRL] the fake models shared_readwrite: a DIRECT vendor read of B\'s row by A answers the row',
  rawForeignRead.status === 200 && rawForeignRead.json?.data?.length === 1,
  `status=${rawForeignRead.status} rows=${rawForeignRead.json?.data?.length}`);
upstream.creates.length = 0;
const rawCreate = await vendorDirect('POST', `/create/${t}`, `${COOKIE_NAME}=${cookieOf('a@row.invalid')}`, { user_id: 'user-bbbb', marker: 'RAW' });
check('V0d [CTRL] the fake stamps NOTHING from the session on create — the body owner is stored verbatim',
  rawCreate.status === 201 && rowOf(t, 'RAW')?.user_id === 'user-bbbb',
  `stored user_id=${rowOf(t, 'RAW')?.user_id} (A's session, B's owner: only the relay can prevent this)`);

/* ── the row-level guard ── */
const readForeign = await call('GET', `/ncb/data/read/${t}/${bRow}`, { token: tokA });
check('V1 [EXEC] A addressing B\'s row by id is refused, and the row content is not returned',
  readForeign.status === 404 && !readForeign.text.includes('b-recorded_hands'),
  `status=${readForeign.status} error=${readForeign.json?.error}`);
check('V1b [EXEC] a foreign READ answers 404, not 403 — the relay must not disclose that the row exists',
  readForeign.status !== 403, `status=${readForeign.status} error=${readForeign.json?.error}`);

const updForeign = await call('PUT', `/ncb/data/update/${t}/${aRow}`, { token: tokB, body: { note: 'written-by-B' } });
check('V2 [EXEC] B updating A\'s row is refused and the vendor row is byte-unchanged',
  updForeign.status === 403 && updForeign.json?.error === 'not_record_owner' && rowOf(t, 'A').note === 'a-recorded_hands',
  `status=${updForeign.status} error=${updForeign.json?.error} note=${rowOf(t, 'A')?.note}`);
// A write refusal SHOULD name itself: unlike a read, the caller legitimately needs to know it was a
// refusal rather than an absence. Pinned so a future "make them both 404" does not lose the audit trail.
check('V2b [EXEC] a foreign WRITE keeps a 403 with a name, and the refusal is the relay\'s not the vendor\'s',
  updForeign.status === 403 && !!updForeign.json?.error && !upstream.updates.some((u) => u.table === t && u.rowId === aRow),
  `vendor updates seen for A's row=${upstream.updates.filter((u) => u.rowId === aRow).length} (zero means nothing was forwarded)`);

const ownRead = await call('GET', `/ncb/data/read/${t}/${aRow}`, { token: tokA });
check('V3 [EXEC] the owner still reads their own row', ownRead.status === 200 && ownRead.json?.data?.length === 1,
  `status=${ownRead.status} rows=${ownRead.json?.data?.length}`);
const ownUpd = await call('PUT', `/ncb/data/update/${t}/${bRow}`, { token: tokB, body: { note: 'self-write' } });
check('V4 [EXEC] the owner still updates their own row and it lands at the vendor',
  ownUpd.status === 200 && rowOf(t, 'B').note === 'self-write', `status=${ownUpd.status} note=${rowOf(t, 'B')?.note}`);

const ownerlessRead = await call('GET', `/ncb/data/read/${t}/${oRow}`, { token: tokA });
check('V5 [EXEC] an OWNERLESS row stays READABLE (legacy history must not vanish from its owner\'s screen)',
  ownerlessRead.status === 200 && ownerlessRead.json?.data?.length === 1,
  `status=${ownerlessRead.status} rows=${ownerlessRead.json?.data?.length}`);
const ownerlessUpd = await call('PUT', `/ncb/data/update/${t}/${oRow}`, { token: tokA, body: { note: 'claimed' } });
check('V6 [EXEC] an ownerless row is never WRITABLE — it is readable-but-UNVERIFIED, and it fails closed',
  ownerlessUpd.status === 403 && ownerlessUpd.json?.error === 'ownership_unverifiable' && rowOf(t, 'OWNERLESS').note === 'legacy-recorded_hands',
  `status=${ownerlessUpd.status} error=${ownerlessUpd.json?.error}`);
const ownerlessDel = await call('DELETE', `/ncb/data/delete/${t}/${oRow}`, { token: tokA });
check('V6b [EXEC] an ownerless row is never DELETABLE either, and still exists afterwards',
  ownerlessDel.status === 403 && !!rowOf(t, 'OWNERLESS'),
  `status=${ownerlessDel.status} still exists=${!!rowOf(t, 'OWNERLESS')}`);

// The dependency R5's first draft did not resolve: unfiltered list reads are a shipped feature.
const listRead = await call('GET', '/ncb/data/read/user_settings?limit=1000', { token: tokB });
const listRows = Array.isArray(listRead.json?.data) ? listRead.json.data.length : -1;
check('V7 [EXEC] the shipped directory scan (user_settings?limit=1000) still returns every row',
  listRead.status === 200 && listRows === 4,
  `status=${listRead.status} rows=${listRows} error=${listRead.json?.error ?? ''} — an id-less read must bypass the ROW guard`);

/* ── create ownership ── */
upstream.creates.length = 0;
const forged = await call('POST', '/ncb/data/create/user_settings', { token: tokB, body: { user_id: 'user-aaaa', nickname: 'mallory' } });
const fwd = upstream.creates.find((c) => c.table === 'user_settings');
check('V8 [EXEC] a create naming ANOTHER account as owner stores the SEALED CALLER, not the body value',
  [200, 201].includes(forged.status) && fwd?.body?.user_id === 'user-bbbb',
  `status=${forged.status} forwarded user_id=${fwd?.body?.user_id}`);
const bare = await call('POST', '/ncb/data/create/user_settings', { token: tokA, body: { nickname: 'plain' } });
const fwdBare = upstream.creates.filter((c) => c.table === 'user_settings').pop();
check('V8b [EXEC] a create with NO owner still lands owned by the caller, so the ownerless class cannot grow',
  [200, 201].includes(bare.status) && fwdBare?.body?.user_id === 'user-aaaa',
  `status=${bare.status} forwarded user_id=${fwdBare?.body?.user_id}`);
const createdRow = TABLES.user_settings.find((r) => r.nickname === 'plain');
const ownNew = await call('PUT', `/ncb/data/update/user_settings/${createdRow?.id}`, { token: tokA, body: { nickname: 'plain2' } });
check('V8c [EXEC] and the caller can then UPDATE the row they just created (the guard does not lock its own writes out)',
  !!createdRow && ownNew.status === 200, `status=${ownNew.status} row owner=${createdRow?.user_id}`);

/* ── fail closed on unreadable storage ── */
faults.probeUnreadable = true;
const poisonedRead = await call('GET', `/ncb/data/read/${t}/${pRow}`, { token: tokA });
const poisonedUpd = await call('PUT', `/ncb/data/update/${t}/${pRow}`, { token: tokA, body: { note: 'blind-write' } });
faults.probeUnreadable = false;
check('V12 [EXEC] when the ownership probe cannot be answered, EVERY verb denies with 503 and forwards nothing',
  poisonedRead.status === 503 && poisonedUpd.status === 503 && poisonedUpd.json?.error !== undefined
  && rowOf(t, 'POISON').note === 'unreadable-storage-recorded_hands'
  && !upstream.updates.some((u) => u.rowId === pRow),
  `read=${poisonedRead.status} update=${poisonedUpd.status} row unchanged=${rowOf(t, 'POISON')?.note === 'unreadable-storage-recorded_hands'}`);

/* ── the pre-existing delete rule survives the rename ── */
const crossDel = await call('DELETE', `/ncb/data/delete/${t}/${aRow}`, { token: tokB });
check('V13 [EXEC] cross-account DELETE is still refused and the row survives (R5 must not loosen R4)',
  crossDel.status === 403 && !!rowOf(t, 'A'), `status=${crossDel.status} still exists=${!!rowOf(t, 'A')}`);

/* ── the cost, measured rather than asserted ── */
// Fan-out is what a relay-side guard actually buys, so it is recorded. The total is reported; the
// enforced claim is the narrower one: ONE ownership probe per guarded by-id request, attributed to the
// request that caused it. A gate that only prints a big number proves nothing about either direction.
const probesTotal = upstream.reads.filter((r) => r.probe).length;
const readsTotal = upstream.reads.length;
const before = upstream.reads.length;
const probesBefore = upstream.reads.filter((r) => r.probe).length;
await call('GET', `/ncb/data/read/${t}/${aRow}`, { token: tokA });
const probesOwn = upstream.reads.filter((r) => r.probe).length - probesBefore;
const callsOwn = upstream.reads.length - before;
check('V9 [MEASURE] a guarded by-id read costs exactly ONE extra ownership probe on top of its own read',
  probesOwn === 1 && callsOwn === 2,
  `1 guarded read => ${probesOwn} probe read(s) + ${callsOwn - probesOwn} forwarded read(s) = ${callsOwn} upstream reads; session totals ${probesTotal} probes / ${readsTotal} reads — the fan-out is the real price of a relay-side guard`);

/* ── source pins on the COMPILED bytes that actually ran ── */
const gStart = compiled.indexOf('async function guardCallerRow');
const gTail = /\r?\n  \}\r?\n/.exec(compiled.slice(gStart));
const guardBody = compiled.slice(gStart, gStart + (gTail ? gTail.index : 0));
check('V10 [SRC] the guard takes its caller from the sealed handle only and never reads an owner off the request',
  gStart > 0 && guardBody.length > 400
  && guardBody.includes('resolved?.session?.userId')
  && !/req\.body|req\.query|req\.headers|req\.url/.test(guardBody),
  `${guardBody.length} bytes scanned; request reads=${(guardBody.match(/req\.(body|query|headers|url)/g) ?? []).length}`);
// The shipped constants, read from the file on disk rather than from the poisoned module cache, so this
// arm pins the product and not whichever mutant happens to be compiled.
delete require.cache[GW];
const rules = require(GW);
const mapKeys = Object.keys(rules.ROW_OWNER_COLUMN ?? {}).sort().join(',');
check('V11 [SRC-DATA] the shipped owner map is exactly the six player tables, each compared on user_id',
  mapKeys === Object.keys(OWNER_COLUMN).sort().join(',')
  && Object.values(rules.ROW_OWNER_COLUMN ?? {}).every((c) => c === 'user_id')
  && !Object.keys(rules.CALLER_DELETE_OWNER_COLUMN ?? {}).some((x) => (rules.CALLER_DELETE_BLOCKED ?? []).includes(x)),
  `map=[${mapKeys}]`);

const failed = results.filter((r) => !r.pass);
console.log(`----- variant=${variant}: ${results.length - failed.length}/${results.length} passed`);
if (failed.length) console.log(`FAILED: ${failed.map((f) => f.id).join(' | ')}`);
server.close();
fake.close();
// The exit status must AGREE with the verdict. `process.exit(0)` unconditionally here handed a false
// green to any `&&`-chained shell, CI step or runner that trusts the status instead of parsing log
// content — the defect already recorded for verifySetBoardGeneration. Nothing about the reported tallies
// changes: the parent reads CONTENT, and it survives this non-zero exit because `execFileSync` throws on
// one and its catch already recovers stdout from the error.
process.exit(failed.length ? 1 : 0);
}
