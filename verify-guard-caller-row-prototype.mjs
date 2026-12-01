/*
 * P8 PROTOTYPE — extending guardCallerDelete to read/update, verified OFFLINE (agent F)
 *
 * WHY. `verify-gateway-read-write-exposure.mjs` (41/41) proves the shipped relay performs NO row-level
 * check on read/create/update. Its proposal (P8) was to generalise `guardCallerDelete` into
 * `guardCallerRow`. A proposal is not a result: the honest question is whether that generalisation is
 * SHIPPABLE, and what it breaks. This file answers it by compiling the patched gateway in memory — the
 * working tree is never written — and driving real sessions through it against the same vendor fake.
 *
 * TWO VARIANTS, because the literal first draft of P8 is wrong and proving that is half the result:
 *   naive    — the guard extended verbatim to the read/update verbs, no list-read branch. This is what
 *              P8 said in its first writing. It is expected to BREAK every unfiltered list read.
 *   designed — the shape that survives: skip the guard on a list read (`id === ''`), answer 404 rather
 *              than 403 for a foreign row on READ (do not leak existence), allow an ownerless row on
 *              READ, keep 403 `ownership_unverifiable` on update/delete, and strip a caller-supplied
 *              `user_id` from a create body before forwarding.
 *
 * The patch is applied by exact-string needles against the shipped source. If a needle is missing the
 * run FAILS LOUDLY rather than silently testing unpatched code — so this gate also breaks the day the
 * upstream guard moves, which is the point.
 *
 * OFFLINE ONLY: in-process HTTP fakes on 127.0.0.1, `.invalid` fixture emails, no live NCB, no
 * provider call, no secret, no write to any tracked file.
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

/* ───────────────────────────── the patch, as anchored needles ───────────────────────────── */
const NEEDLES = {
  header: '  async function guardCallerDelete({ table, id, ownerColumn, resolved }) {',
  headerPatched: '  async function guardCallerRow({ table, id, ownerColumn, resolved, verb = \'delete\' }) {',
  ownerMapAnchor: "const CALLER_DELETE_OWNER_COLUMN = Object.freeze({ recorded_hands: 'user_id', community_games: 'user_id' });",
  rowRead: "    const read = await ncb.data('read', table, { id: '', query: `id=${encodeURIComponent(id)}&limit=1`, cookie: resolved.cookie });",
  ownerEmpty: '    const owner = String(row?.[ownerColumn] ?? \' \').trim();'.replace("' '", "''"),
  foreign: '    if (owner !== callerId) {\n      event(\'ncb_gateway_delete_denied_foreign\', { table });\n      return { status: 403, body: { status: \'error\', data: null, error: \'not_record_owner\', detail: \'a player may delete only their own records\' } };\n    }',
  emptyOwnerBlock: '    if (owner === \'\') {\n      event(\'ncb_gateway_delete_owner_missing\', { table });\n      return { status: 403, body: { status: \'error\', data: null, error: \'ownership_unverifiable\', detail: \'this row carries no owner value, so the relay cannot confirm it belongs to you; it must be removed through the System Admin game route\' } };\n    }',
  callSite: '      if (verbName === \'delete\' && CALLER_DELETE_OWNER_COLUMN[table]) {\n        const refusal = await guardCallerDelete({ table, id, ownerColumn: CALLER_DELETE_OWNER_COLUMN[table], resolved });\n        if (refusal) return reply(res, refusal.status, refusal.body);\n      }',
  bodyLine: '      const body = [\'create\', \'update\'].includes(verbName) && req.body !== undefined\n        ? JSON.stringify(req.body) : undefined;'
};
const ROW_OWNER_MAP = "const ROW_OWNER_COLUMN = Object.freeze({ user_settings: 'user_id', llm_preferences: 'user_id', recorded_hands: 'user_id', community_games: 'user_id', replay_attempts: 'user_id', game_analysis_reports: 'user_id' });";

function buildPatchedSource(v) {
  const file = path.join(ROOT, 'ncb', 'gateway.js');
  let src = fs.readFileSync(file, 'utf8');
  src = src.replace(/\r\n/g, '\n');
  const apply = (needle, replacement, label) => {
    if (!src.includes(needle)) throw new Error(`PATCH NEEDLE MISSING (${label}): the shipped guard changed shape; re-read ncb/gateway.js before trusting this probe`);
    src = src.replace(needle, replacement);
  };
  apply(NEEDLES.header, NEEDLES.headerPatched, 'header');
  apply(NEEDLES.ownerMapAnchor, `${NEEDLES.ownerMapAnchor}\n${ROW_OWNER_MAP}`, 'owner map');
  apply(NEEDLES.callSite, [
    '      if (ROW_OWNER_COLUMN[table] && [\'read\', \'update\', \'delete\'].includes(verbName)) {',
    '        const refusal = await guardCallerRow({ table, id, ownerColumn: ROW_OWNER_COLUMN[table], resolved, verb: verbName });',
    '        if (refusal) return reply(res, refusal.status, refusal.body);',
    '      }'
  ].join('\n'), 'call site');
  if (v === 'designed') {
    apply(NEEDLES.rowRead, [
      '    // A list read names no row, so there is no owner to compare. Guarding it here would 404 every',
      '    // unfiltered scan the shipped app depends on; the list policy is a separate decision (P8).',
      '    if (id === \'\') return verb === \'read\' ? null : { status: 400, body: { status: \'error\', data: null, error: \'bad_row_id\' } };',
      NEEDLES.rowRead
    ].join('\n'), 'list-read branch');
    apply(NEEDLES.emptyOwnerBlock, [
      '    if (owner === \'\') {',
      '      if (verb === \'read\') { event(\'ncb_gateway_ownerless_read_allowed\', { table }); return null; }',
      '      event(\'ncb_gateway_delete_owner_missing\', { table });',
      '      return { status: 403, body: { status: \'error\', data: null, error: \'ownership_unverifiable\', detail: \'this row carries no owner value, so the relay cannot confirm it belongs to you\' } };',
      '    }'
    ].join('\n'), 'ownerless asymmetry');
    apply(NEEDLES.foreign, [
      '    if (owner !== callerId) {',
      '      event(\'ncb_gateway_row_denied_foreign\', { table, verb });',
      '      if (verb === \'read\') return { status: 404, body: { status: \'error\', data: null, error: \'not_found_or_not_yours\' } };',
      '      return { status: 403, body: { status: \'error\', data: null, error: \'not_record_owner\', detail: \'a player may read or write only their own records\' } };',
      '    }'
    ].join('\n'), 'read must not leak existence');
  }
  apply(NEEDLES.bodyLine, [
    '      const body = [\'create\', \'update\'].includes(verbName) && req.body !== undefined',
    '        ? JSON.stringify((() => {',
    '            const b = req.body && typeof req.body === \'object\' && !Array.isArray(req.body) ? { ...req.body } : req.body;',
    '            if (verbName === \'create\' && b && typeof b === \'object\') delete b.user_id;',
    '            return b;',
    '          })()) : undefined;'
  ].join('\n'), 'create body strip');
  return src;
}

if (!variant) {
  // Parent mode: run both variants in their own processes, then summarise from log CONTENT.
  for (const v of ['naive', 'designed']) {
    console.log(`\n########## VARIANT ${v} ##########`);
    try {
      const out = execFileSync(process.execPath, [fileURLToPath(import.meta.url), `--variant=${v}`], { encoding: 'utf8', maxBuffer: 1e8 });
      process.stdout.write(out);
    } catch (e) {
      process.stdout.write(String(e.stdout || '') + String(e.stderr || ''));
    }
  }
  process.exit(0);
}

/* ───────────────────────────── the vendor fake (same semantics as the exposure gate) ───────────────────────────── */
const USERS = {
  'a@poc.invalid': { password: 'pw-a', id: 'user-aaaa', role: 'user' },
  'b@poc.invalid': { password: 'pw-b', id: 'user-bbbb', role: 'user' }
};
const COOKIE_NAME = '__Secure-better-auth.session_token';
const sessions = new Map();
const OWNER_COLUMN = {
  user_settings: 'user_id', llm_preferences: 'user_id', recorded_hands: 'user_id',
  community_games: 'user_id', replay_attempts: 'user_id', game_analysis_reports: 'user_id'
};
const TABLES = Object.fromEntries(Object.keys(OWNER_COLUMN).map((t) => [t, []]));
let nextRowId = 200;
const upstream = { creates: [], updates: [], reads: [] };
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
const idOf = (table, marker) => TABLES[table].find((r) => r.marker === marker).id;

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
        upstream.reads.push({
          table, rowId: rowId ?? null, by: userId,
          // A relay ownership probe: a read carrying `id=` in the QUERY with no path row id. That shape
          // is only produced by guardCallerRow/guardCallerDelete, so counting it measures P8's fan-out.
          probe: !rowId && url.searchParams.has('id')
        });
        let rows = list.slice();
        for (const [k, v] of url.searchParams.entries()) {
          // `id` IS honoured as a filter, because that is exactly how the shipped guard probes a single
          // row (`query: id=<id>&limit=1`). A fake that ignored it would truncate the probe to whichever
          // row the limit kept first, and the guard would report a real row as missing.
          if (['Instance', 'limit', 'page', 'sort', 'order'].includes(k)) continue;
          rows = rows.filter((r) => String(r[k] ?? '') === v);
        }
        const idFilter = url.searchParams.get('id');
        if (idFilter !== null) rows = rows.filter((r) => String(r.id) === idFilter);
        if (rowId) return send(200, { status: 'success', data: rows.filter((r) => String(r.id) === String(rowId)) });
        const limit = Number(url.searchParams.get('limit'));
        if (Number.isFinite(limit) && limit > 0) rows = rows.slice(0, limit);
        return send(200, { status: 'success', data: rows });
      }
      if (verb === 'create') {
        upstream.creates.push({ table, body, sessionUser: userId });
        const row = { id: String(nextRowId++), ...(body ?? {}), user_id: userId };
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
  NCB_SESSION_SEAL_KEY: 'prototype-fixture-seal-key-not-a-secret-32c',
  NCB_GATEWAY_ALLOWED_ORIGINS: 'https://app.bridgemind.test',
  NCB_TABLE_ALLOWLIST: Object.keys(OWNER_COLUMN).join(','),
  NODESEND_PRIVATE_KEY_B64: '',
  AI_QUOTA_RESERVATION_TABLE: ''
};
delete process.env.NODESEND_PRIVATE_KEY_PEM;

/* Compile the PATCHED gateway into the module cache under the real path, then load bridge.js.
   Nothing on disk changes; the shipped file stays byte-identical (asserted below). */
const gwPath = path.join(ROOT, 'ncb', 'gateway.js');
const gwBefore = fs.readFileSync(gwPath);
const patched = buildPatchedSource(variant);
const mod = new Module(gwPath, null);
mod.filename = gwPath;
mod.paths = Module._nodeModulePaths(path.dirname(gwPath));
require.cache[gwPath] = mod;
mod._compile(patched, gwPath);
const gatewayShaAfter = fs.readFileSync(gwPath);
const { app } = require(path.join(ROOT, 'bridge.js'));

const server = app.listen(0, '127.0.0.1');
await new Promise((r) => server.once('listening', r));
const BASE = `http://127.0.0.1:${server.address().port}`;

const results = [];
const check = (id, pass, detail = '') => {
  results.push({ id, pass });
  console.log(`${pass ? 'PASS' : 'FAIL'}  [${variant}] ${id}${detail ? `   [${String(detail).slice(0, 190)}]` : ''}`);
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
const signIn = async (email, pw) => (await call('POST', '/ncb/auth/sign-in/email', { body: { email, password: pw } })).json?.token ?? '';
const tokA = await signIn('a@poc.invalid', 'pw-a');
const tokB = await signIn('b@poc.invalid', 'pw-b');

check('P0 [CTRL] the shipped gateway file was never written to disk',
  Buffer.compare(gwBefore, gatewayShaAfter) === 0 && patched !== gwBefore.toString('utf8').replace(/\r\n/g, '\n'),
  `patch applied in memory only, ${patched.length} bytes compiled`);
check('P0b [CTRL] both sessions sealed', [tokA, tokB].every((t) => t.length > 10), `${tokA.slice(0, 6)}/${tokB.slice(0, 6)}`);

const t = 'recorded_hands';
const aRow = idOf(t, 'A');
const bRow = idOf(t, 'B');
const oRow = idOf(t, 'OWNERLESS');

// The exposure property, reversed: after the guard, B must NOT reach A's row.
const readForeign = await call('GET', `/ncb/data/read/${t}/${bRow}`, { token: tokA });
check('G1 [EXEC] A reading B\'s row by id is now refused', readForeign.status === 404,
  `status=${readForeign.status} error=${readForeign.json?.error}`);
check('G1b [EXEC] and it does not leak existence on the designed shape (404, not 403)',
  readForeign.status !== 403 || variant !== 'designed', `error=${readForeign.json?.error}`);

const updForeign = await call('PUT', `/ncb/data/update/${t}/${aRow}`, { token: tokB, body: { note: 'written-by-B' } });
check('G2 [EXEC] B updating A\'s row is refused and the row is unchanged',
  updForeign.status === 403 && TABLES[t].find((r) => r.id === aRow).note !== 'written-by-B',
  `status=${updForeign.status} error=${updForeign.json?.error} note=${TABLES[t].find((r) => r.id === aRow).note}`);

const ownRead = await call('GET', `/ncb/data/read/${t}/${aRow}`, { token: tokA });
check('G3 [EXEC] the owner still reads their own row', ownRead.status === 200 && ownRead.json?.data?.length === 1,
  `status=${ownRead.status}`);
const ownUpd = await call('PUT', `/ncb/data/update/${t}/${bRow}`, { token: tokB, body: { note: 'self-write' } });
check('G4 [EXEC] the owner still updates their own row', ownUpd.status === 200 && TABLES[t].find((r) => r.id === bRow).note === 'self-write',
  `status=${ownUpd.status}`);

// The ownerless legacy row — the case that decides whether this is hardening or a regression.
const ownLessRead = await call('GET', `/ncb/data/read/${t}/${oRow}`, { token: tokA });
check('G5 [EXEC] an ownerless row: designed READ stays available, naive READ is denied',
  variant === 'designed' ? ownLessRead.status === 200 : ownLessRead.status === 403,
  `status=${ownLessRead.status} error=${ownLessRead.json?.error}`);
const ownLessUpd = await call('PUT', `/ncb/data/update/${t}/${oRow}`, { token: tokA, body: { note: 'taken' } });
check('G6 [EXEC] an ownerless row is never WRITABLE by a non-owner (fails closed)',
  ownLessUpd.status === 403 && TABLES[t].find((r) => r.id === oRow).note !== 'taken',
  `status=${ownLessUpd.status} error=${ownLessUpd.json?.error}`);

// THE DEPENDENCY P8's FIRST DRAFT DID NOT RESOLVE: unfiltered list reads. The shipped guard derives the
// row from `id`; with no id its probe query becomes `id=&limit=1`, which matches nothing, so applying
// the guard verbatim to `read` 404s every list scan the app depends on. Both variants are predicted
// BEFORE running, so the arm measures the shape rather than agreeing with whichever result appeared.
const listRead = await call('GET', '/ncb/data/read/user_settings?limit=1000', { token: tokB });
const listRows = Array.isArray(listRead.json?.data) ? listRead.json.data.length : -1;
const predicted = variant === 'naive'
  ? { ok: listRead.status === 404 && listRows === -1, why: 'naive: the id-less probe matches no row, so the scan 404s' }
  : { ok: listRead.status === 200 && listRows === 3, why: 'designed: an id-less read bypasses the row guard, scan intact' };
check('G7 [EXEC] list-read behaviour matches the prediction for this shape', predicted.ok,
  `variant=${variant} status=${listRead.status} rows=${listRows} error=${listRead.json?.error ?? ''} — ${predicted.why}`);

// create must not forward a caller-chosen owner.
upstream.creates.length = 0;
const created = await call('POST', '/ncb/data/create/user_settings', { token: tokB, body: { user_id: 'user-aaaa', nickname: 'mallory' } });
const fwd = upstream.creates.find((c) => c.table === 'user_settings');
check('G8 [EXEC] a caller-supplied user_id is stripped from a create before forwarding',
  [200, 201].includes(created.status) && fwd && fwd.body.user_id === undefined,
  `status=${created.status} forwarded body=${JSON.stringify(fwd?.body)}`);

// The cost, stated rather than hidden.
const readsForGuard = upstream.reads.filter((r) => r.probe).length;
check('G9 [MEASURE] every guarded read/update costs the relay one extra vendor probe read',
  readsForGuard >= 1, `guard probe reads=${readsForGuard}; total upstream reads=${upstream.reads.length} (fan-out is the real cost of P8)`);
/* Where the caller identity comes from, checked on the compiled source rather than asserted: the guard
   must read `resolved.session.userId` and must never consult a request field for an owner. */
const guardBody = patched.slice(patched.indexOf('async function guardCallerRow'), patched.indexOf('function dataGuard'));
check('G10 [SRC] the guard names the sealed handle as its only caller identity and never reads an owner off the request',
  guardBody.includes('resolved?.session?.userId')
  && !/req\.body|req\.query|req\.headers|req\.url/.test(guardBody)
  && guardBody.length > 400,
  `${guardBody.length} bytes of guardCallerRow scanned; request reads=${(guardBody.match(/req\.(body|query|headers|url)/g) ?? []).length}`);

const failed = results.filter((r) => !r.pass);
console.log(`----- variant=${variant}: ${results.length - failed.length}/${results.length} passed`);
if (failed.length) console.log(`FAILED: ${failed.map((f) => f.id).join(' | ')}`);
server.close();
fake.close();
process.exit(0);
