/* verify-bidding-cors.mjs — the live failure, reproduced as an assertion.
 *
 * Production symptom: GET /bidding/session?limit=20&category=opening&difficulty=medium&bidding_system=SAYC
 * from the app origin failed in the browser with
 *   "Credential is not supported if the CORS header Access-Control-Allow-Origin is '*'".
 * The relay's app-wide cors() answers '*' for every path outside /ncb, while src/api.js sends
 * credentials:'include' on every relay fetch. A wildcard plus credentials is discarded by the browser
 * before the page can read a correct body, so the fix must be in the CORS answer, not in dropping
 * credentials (which would silently un-authenticate every player request).
 *
 * Mount order here mirrors bridge.js exactly: the resolver runs as the app-wide cors options delegate,
 * then express.json(), then the bidding router — because cors writes ACAO on the way out and answers
 * every OPTIONS itself, so a handler further down can choose a status but cannot un-set that header.
 * Nothing here reaches NCB: the bidding store is left unconfigured so the router answers its named 503,
 * which is also how the error-response assertions get a real body.
 */
import { createRequire } from 'node:module';
import path from 'node:path';
import http from 'node:http';

const REPO = 'C:\\Users\\denis\\Github\\h21-ns';
const req = createRequire(path.join(REPO, 'noop.js'));
const express = req('express');
const cors = req('cors');
const { createCorsResolver, CREDENTIALED_BRIDGE_PATHS, CREDENTIALED_BRIDGE_NAMESPACES, isCredentialedCorsPath } = req(path.join(REPO, 'ncb', 'gateway.js'));
const { buildBiddingMount, BIDDING_ROUTES } = req(path.join(REPO, 'bidding', 'index.js'));

const PROD_ORIGIN = 'https://app.bridgemind.app';
const EVIL_ORIGIN = 'https://not-the-app.example';
const EXPOSED = ['X-Request-Id', 'Server-Timing', 'x-quota-reservation'];

const results = [];
const check = (name, ok, detail = '') => results.push({ name, pass: ok === true, detail: String(ok === true ? detail : (detail || 'returned ' + JSON.stringify(ok))) });

function boot({ env = {}, authenticate = async () => ({ ok: false, status: 401, code: 'invalid_session' }) } = {}) {
  const app = express();
  app.use(cors(createCorsResolver({ env: { NCB_GATEWAY_ALLOWED_ORIGINS: PROD_ORIGIN, ...env }, exposedHeaders: EXPOSED })));
  app.get('/health', (r, s) => s.json({ ok: true }));
  app.get('/ai/quota', (r, s) => s.json({ ok: true }));
  app.get('/ncb/auth/get-session', (r, s) => s.json({ ok: true }));
  app.use(buildBiddingMount({ env: { ...env }, clubAccount: null, authenticate }).router);
  const server = app.listen(0);
  return new Promise((resolve) => server.once('listening', () => resolve({
    base: `http://127.0.0.1:${server.address().port}`,
    close: () => new Promise((r) => server.close(r))
  })));
}
const call = async (base, method, p, { origin, headers = {}, body = null } = {}) => {
  const h = { ...headers };
  if (origin !== undefined) h.Origin = origin;
  if (body !== null) h['Content-Type'] = 'application/json';
  const r = await fetch(base + p, { method, headers: h, body: body === null ? undefined : JSON.stringify(body), redirect: 'manual' });
  const hh = {};
  r.headers.forEach((v, k) => { hh[k.toLowerCase()] = v; });
  let payload = '';
  try { payload = await r.text(); } catch { payload = ''; }
  return { status: r.status, headers: hh, body: payload };
};

const SESSION_PATH = '/bidding/session?limit=20&category=opening&difficulty=medium&bidding_system=SAYC';
const ACAO = 'access-control-allow-origin';
const ACC = 'access-control-allow-credentials';

/* ── 1. the production failure shape, then its absence ─────────────────── */
{
  const { base, close } = await boot();
  const pre = await call(base, 'OPTIONS', SESSION_PATH, { origin: PROD_ORIGIN, headers: { 'Access-Control-Request-Method': 'GET', 'Access-Control-Request-Headers': 'authorization,content-type' } });
  check('C1 preflight for the exact failing URL answers the ORIGIN, not the wildcard',
    pre.headers[ACAO] === PROD_ORIGIN, `got ${JSON.stringify(pre.headers[ACAO])}`);
  check('C2 preflight carries Allow-Credentials, which is what makes credentials:include legal',
    pre.headers[ACC] === 'true', `got ${JSON.stringify(pre.headers[ACC])}`);
  check('C3 preflight is a 2xx with no body (cors answers it and never reaches the router)',
    pre.status >= 200 && pre.status < 300 && pre.body === '', `${pre.status} body=${JSON.stringify(pre.body.slice(0, 40))}`);

  const act = await call(base, 'GET', SESSION_PATH, { origin: PROD_ORIGIN, headers: { Authorization: 'Bearer relay-session-token' } });
  check('C4 ACTUAL credentialed GET answers the origin with credentials',
    act.headers[ACAO] === PROD_ORIGIN && act.headers[ACC] === 'true',
    `${act.headers[ACAO]} / ${act.headers[ACC]}`);
  check('C5 the wildcard is gone from a credentialed answer (the browser rule that broke production)',
    act.headers[ACAO] !== '*', 'ACAO must never be * when ACAC is true');
  console.log(`   [info] unconfigured store answered ${act.status}: ${act.body.slice(0, 90)}`);
  await close();
}

/* ── 2. ERROR responses must carry the headers too, or the page sees only a network error ── */
{
  const { base, close } = await boot();
  const unauth = await call(base, 'GET', '/bidding/questions', { origin: PROD_ORIGIN });
  check('E1 an unauthenticated player request still answers with origin+credentials',
    unauth.status === 401 && unauth.headers[ACAO] === PROD_ORIGIN && unauth.headers[ACC] === 'true',
    `${unauth.status} ${unauth.headers[ACAO]}/${unauth.headers[ACC]}`);
  check('E2 the 401 body is the machine-readable refusal, not an HTML error page',
    /invalid_session|auth_error|unauthorized/.test(unauth.body), unauth.body.slice(0, 80));

  const svc = await call(base, 'POST', '/bidding/content/import', { origin: PROD_ORIGIN, headers: { Authorization: 'Bearer relay-session-token' }, body: {} });
  check('E3 a service-route refusal (no token) also carries origin+credentials',
    svc.headers[ACAO] === PROD_ORIGIN && svc.headers[ACC] === 'true' && /bidding_\w+/.test(svc.body),
    `${svc.status} ${svc.headers[ACAO]}/${svc.headers[ACC]} ${svc.body.slice(0, 60)}`);
  await close();
}

/* ── 3. UNTRUSTED origins gain nothing — the change is a tightening ─────── */
{
  const { base, close } = await boot();
  const bad = await call(base, 'GET', '/bidding/session', { origin: EVIL_ORIGIN, headers: { Authorization: 'Bearer x' } });
  check('U1 an unlisted origin gets NO allow-origin header at all',
    bad.headers[ACAO] === undefined, `got ${JSON.stringify(bad.headers[ACAO])}`);
  check('U2 and certainly no credentials allowance',
    bad.headers[ACC] === undefined, `got ${JSON.stringify(bad.headers[ACC])}`);
  const badPre = await call(base, 'OPTIONS', '/bidding/session', { origin: EVIL_ORIGIN, headers: { 'Access-Control-Request-Method': 'GET' } });
  check('U3 preflight from an unlisted origin is refused the same way',
    badPre.headers[ACAO] === undefined && badPre.headers[ACC] === undefined,
    `${badPre.status} ${JSON.stringify(badPre.headers[ACAO])}/${JSON.stringify(badPre.headers[ACC])}`);
  check('U4 refusal does not leak a wildcard fallback on either response',
    bad.headers[ACAO] !== '*' && badPre.headers[ACAO] !== '*', 'no * for unlisted origins');
  await close();
}

/* ── 4. non-browser callers and unrelated surfaces are untouched ───────── */
{
  const { base, close } = await boot();
  const noOrigin = await call(base, 'GET', '/bidding/session', {});
  check('N1 a server-to-server call with no Origin keeps the plain answer (no credentials granted)',
    noOrigin.headers[ACC] === undefined, JSON.stringify(noOrigin.headers[ACC]));
  const health = await call(base, 'GET', '/health', { origin: PROD_ORIGIN });
  check('N2 /health is NOT credentialed: still the wildcard it always gave',
    health.headers[ACAO] === '*' && health.headers[ACC] === undefined, `${health.headers[ACAO]}/${health.headers[ACC]}`);
  const ai = await call(base, 'GET', '/ai/quota', { origin: PROD_ORIGIN });
  check('N3 /ai is NOT credentialed either (credentials were not enabled globally)',
    ai.headers[ACAO] === '*' && ai.headers[ACC] === undefined, `${ai.headers[ACAO]}/${ai.headers[ACC]}`);
  const ncb = await call(base, 'GET', '/ncb/auth/get-session', { origin: PROD_ORIGIN });
  check('N4 the gateway namespace behaves exactly as before this change',
    ncb.headers[ACAO] === PROD_ORIGIN && ncb.headers[ACC] === 'true', `${ncb.headers[ACAO]}/${ncb.headers[ACC]}`);
  const lookalike = await call(base, 'GET', '/biddingx/session', { origin: PROD_ORIGIN });
  check('N5 a lookalike prefix /biddingx is NOT swept in',
    lookalike.headers[ACC] === undefined && (lookalike.headers[ACAO] === '*' || lookalike.headers[ACAO] === undefined),
    `${lookalike.status} ${lookalike.headers[ACAO]}/${lookalike.headers[ACAO] === undefined ? 'absent' : ''}`);
  await close();
}

/* ── 5. every shipped bidding route is covered by the predicate ────────── */
{
  const routes = BIDDING_ROUTES || [];
  check('R1 the bidding route table is exported and non-empty', Array.isArray(routes) && routes.length === 12, `routes=${Array.isArray(routes) ? routes.length : typeof routes}`);
  const sample = ['/bidding/session', '/bidding/questions', '/bidding/questions/bp-000042',
    '/bidding/banks/2026.12.06/questions', '/bidding/progress', '/bidding/history',
    '/bidding/history/bp-000042/revisions/3', '/bidding/attempts', '/bidding/content/import',
    '/bidding/content/banks/2026.12.06/publish', '/bidding/content/questions/bp-1/revisions',
    '/bidding/content/questions/bp-1/withdraw'];
  const uncovered = sample.filter((p) => !isCredentialedCorsPath(p));
  check('R2 all twelve route shapes, including identifier paths, are credentialed',
    uncovered.length === 0, 'uncovered: ' + uncovered.join(', '));
  check('R3 the exact-path list was NOT widened — /bidding went in as a namespace, so 15i stays true',
    JSON.stringify(CREDENTIALED_BRIDGE_PATHS) === JSON.stringify(['/auth/consume-invitation'])
    && JSON.stringify(CREDENTIALED_BRIDGE_NAMESPACES) === JSON.stringify(['/bidding']),
    JSON.stringify({ paths: CREDENTIALED_BRIDGE_PATHS, namespaces: CREDENTIALED_BRIDGE_NAMESPACES }));
  const negatives = ['/auth/consume-invitation-x', '/ai/quota', '/health', '/clubs/boards', '/games', '/biddingx', '/'];
  const wrong = negatives.filter((p) => isCredentialedCorsPath(p));
  check('R4 paths that must stay unchanged are all still non-credentialed',
    wrong.length === 0, 'wrongly included: ' + wrong.join(', '));
}

/* ── 6. inertness plant: prove these assertions can fail ───────────────── */
{
  // P1 establishes the shipped behaviour; P2/P3 mount the pre-fix configuration and show C1–C5 would
  // have failed under it. Without those, a passing CORS gate proves nothing about the defect.
  const app = express();
  app.use(cors(createCorsResolver({ env: { NCB_GATEWAY_ALLOWED_ORIGINS: PROD_ORIGIN }, exposedHeaders: EXPOSED })));
  app.use(buildBiddingMount({ env: {}, clubAccount: null, authenticate: async () => ({ ok: false, status: 401, code: 'invalid_session' }) }).router);
  const server = app.listen(0);
  await new Promise((r) => server.once('listening', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const before = await call(base, 'GET', '/bidding/session', { origin: PROD_ORIGIN, headers: { Authorization: 'Bearer t' } });
  // The shipped code reflects the origin. Revert the namespace and this becomes '*' with no credentials,
  // which is precisely the production defect.
  check('P1 with the shipped code the app origin is reflected (plant target — must be true)',
    before.headers[ACAO] === PROD_ORIGIN && before.headers[ACC] === 'true',
    `${before.headers[ACAO]}/${before.headers[ACC]}`);
  /* The pre-fix arrangement, simulated honestly. The first draft of this plant called the shipped
   * resolver again for /bidding paths and therefore asserted nothing — /bidding IS credentialed by the
   * code under test, which is the very outcome the plant was meant to disprove. What production
   * actually ran was bare `cors()` with no origin delegate, and that is what emitted `*` with no
   * credentials, so bare `cors()` is what is mounted here. */
  const sim = express();
  sim.use(cors());
  sim.get('/bidding/session', (r, s) => s.status(401).json({ error: 'invalid_session' }));
  const s2 = sim.listen(0);
  await new Promise((r) => s2.once('listening', r));
  const wild = await call(`http://127.0.0.1:${s2.address().port}`, 'GET', '/bidding/session', { origin: PROD_ORIGIN });
  const wildPre = await call(`http://127.0.0.1:${s2.address().port}`, 'OPTIONS', '/bidding/session', {
    origin: PROD_ORIGIN, headers: { 'Access-Control-Request-Method': 'GET' }
  });
  check('P2 the pre-fix mount really emits the wildcard-without-credentials the browser rejected',
    wild.headers[ACAO] === '*' && wild.headers[ACC] === undefined,
    `actual ${JSON.stringify(wild.headers[ACAO])}/${JSON.stringify(wild.headers[ACC])}`);
  check('P3 its preflight does the same, so C1/C2 would both have failed before this change',
    wildPre.headers[ACAO] === '*' && wildPre.headers[ACC] === undefined,
    `preflight ${JSON.stringify(wildPre.headers[ACAO])}/${JSON.stringify(wildPre.headers[ACC])}`);
  server.close(); s2.close();
}

/* ── 7. cache safety of a reflected origin ─────────────────────────────── */
{
  /* My first draft wrote that "/ncb sets no Vary either" — the run disproved that: the answer carries
   * `Vary: Origin`. So this is asserted rather than commented, because per-origin reflection without a
   * Vary would let a shared cache hand one origin's ACAO to another. */
  const { base, close } = await boot();
  const a = await call(base, 'GET', '/bidding/session', { origin: PROD_ORIGIN, headers: { Authorization: 'Bearer t' } });
  const b = await call(base, 'GET', '/bidding/session', { origin: EVIL_ORIGIN, headers: { Authorization: 'Bearer t' } });
  check('V1 a per-origin reflected answer carries Vary: Origin',
    /(^|,)\s*origin\b/i.test(String(a.headers.vary || '')), `Vary=${JSON.stringify(a.headers.vary)}`);
  check('V2 a different origin really gets a different answer, not a cached wildcard',
    a.headers[ACAO] === PROD_ORIGIN && b.headers[ACAO] === undefined,
    `${a.headers[ACAO]} vs ${JSON.stringify(b.headers[ACAO])}`);
  await close();
}

const passed = results.filter((r) => r.pass).length;
console.log('');
for (const r of results) console.log(`${r.pass ? 'PASS' : 'FAIL'}  ${r.name}${r.pass ? '' : `\n        ↳ ${r.detail}`}`);
console.log(`\nRESULTS: ${passed}/${results.length} passed, ${results.length - passed} failed (verify-bidding-cors)`);
process.exit(passed === results.length ? 0 : 1);
