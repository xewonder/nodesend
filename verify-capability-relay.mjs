// NodeSend CAPABILITY RELAY gate — authenticated, read-only Trickster capability GETs.
//
// Proves the two routes that a convention release depends on:
//   GET /trickster/bid/bidding-options        -> Bidding service  GET /bidding-options
//   GET /trickster/play/bidding-capabilities  -> Play service     GET /bidding-capabilities
//
// Everything runs in-process against a loopback mock of the two upstream services, with the
// BridgeMind session authority and the quota store mocked through global.fetch. NO production
// endpoint is contacted and no live NCB is read. The relay itself is the real exported `app`,
// served over HTTP, so the routes, the session guard, the read-only rule and the error
// sanitisation are exercised exactly as a browser would exercise them.
//
//   node verify-capability-relay.mjs              run the gate
//   node verify-capability-relay.mjs --emit-golden  (re)write the byte goldens for the
//                                                   FOUR PRE-EXISTING routes
//
// The goldens in test-fixtures/trickster-existing-routes.golden.json were captured from the
// unmodified baseline (origin/main f162df1) BEFORE the capability routes existed. Section G
// compares the live responses against them byte for byte, which is what makes "your change is
// additive and health/suggest are untouched" a measurement rather than a claim. Regenerate the
// file only from a tree whose health/suggest behaviour is already known to be correct.
import { createRequire } from 'node:module';
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const ROOT = path.dirname(fileURLToPath(import.meta.url));
const GOLDEN_PATH = path.join(ROOT, 'test-fixtures', 'trickster-existing-routes.golden.json');
const EMIT_GOLDEN = process.argv.includes('--emit-golden');

const SESSION_SECRET_SENTINEL = 'ncb-session-lookup-never-appears-in-a-response';
const UPSTREAM_SECRET = 'TRICKSTER-UPSTREAM-KEY-do-not-leak-4c7a';
const RELAY_KEY = 'relay-key-not-used-by-trickster';
const MP_SECRET = 'mp-seat-ticket-secret-for-this-run-only';
const DECOY = 'https://bid.example.invalid';

// ── env, set before bridge.js is required ─────────────────────────────────
process.env.BRIDGE_API_KEY = RELAY_KEY;
process.env.NCB_PROXY_BASE = 'https://ncb.test.invalid';
process.env.NCB_INSTANCE = '55954_bridgemind';
process.env.TRICKSTER_BID_URL = DECOY;
process.env.TRICKSTER_PLAY_URL = DECOY;
process.env.TRICKSTER_TIMEOUT_MS = '15000';
process.env.TRICKSTER_API_KEY = UPSTREAM_SECRET;
process.env.BRIDGEMIND_MP_TICKET_SECRET = MP_SECRET;

const SESSIONS = { 'tok-good': { id: 7, role: 'user' } };

// ── the mock upstream: two services on one loopback port, as the sibling gate does ──
// `mode` drives the capability endpoints, `legacyMode` drives the four pre-existing ones. The
// legacy branch is deliberately the same behaviour verify-trickster-gateway.mjs mocks, so the
// golden bytes mean "the route NodeSend already served", not "whatever this file invented".
const served = [];
let mode = 'ok';
let legacyMode = 'ok';

// The registry projection the frontend reads: tricksterClient.js (systems/conventions arrays)
// and tricksterBiddingPreferences.js (`registry.fundamentals` as the engine's own object).
const BID_CAPABILITY_PAYLOAD = {
  defaultSystem: 'TwoOverOneGameForce',
  systems: [
    { id: 'TwoOverOneGameForce', label: '2/1 Game Force', support: 'full' },
    { id: 'PrecisionClub', label: 'Precision Club', support: 'partial' }
  ],
  conventions: [
    {
      id: 'Cappelletti', label: 'Cappelletti', support: 'full',
      fundamentals: { complete: true, modelled: ['passedHand', 'openingLead'], unmodelled: [], scopeExclusions: ['jumpOvercall'] },
      variants: [
        { id: 'standard', registry: { fundamentals: { complete: true, modelled: ['passedHand'], unmodelled: [], scopeExclusions: [] } } },
        { id: 'modified', registry: { fundamentals: { complete: true, modelled: ['passedHand'], unmodelled: [], scopeExclusions: [] } } }
      ]
    },
    {
      id: 'ModifiedCappelletti', label: 'Modified Cappelletti', support: 'full',
      fundamentals: { complete: true, modelled: ['passedHand', 'openingLead'], unmodelled: [], scopeExclusions: [] },
      variants: [{ id: 'modified', registry: { fundamentals: { complete: true, modelled: ['passedHand'], unmodelled: [], scopeExclusions: [] } } }]
    }
  ],
  catalog: { explanationsOnBidResponse: true, generatedAt: '2026-12-01T00:00:00Z' }
};
const PLAY_CAPABILITY_PAYLOAD = {
  systems: ['TwoOverOneGameForce', 'PrecisionClub'],
  conventions: ['Cappelletti', 'ModifiedCappelletti'],
  aliases: { Precision: 'PrecisionClub', Hamilton: 'Cappelletti' },
  cappellettiVariants: ['standard', 'modified'],
  precisionVariants: [],
  rejectedTokens: { SAYC: 'Not a structure the bidding service implements.', 'LC-Basic': 'A legacy PBN tag value only.' }
};
// An OLDER payload: the release the relay is being cut for did not exist yet, so the claim is
// absent EVERYWHERE. The relay must hand this back UNCHANGED — the frontend derives INCOMPLETE
// from the missing claim, and a relay that "helpfully" filled it in would open a product gate
// nobody published.
const stripFundamentals = (node) => {
  if (Array.isArray(node)) return node.map(stripFundamentals);
  if (node && typeof node === 'object') {
    const out = {};
    for (const [key, value] of Object.entries(node)) if (key !== 'fundamentals') out[key] = stripFundamentals(value);
    return out;
  }
  return node;
};
const NO_FUNDAMENTALS_PAYLOAD = (() => {
  const clone = stripFundamentals(JSON.parse(JSON.stringify(BID_CAPABILITY_PAYLOAD)));
  delete clone.catalog.generatedAt;
  return clone;
})();
// The same registry one revision later: `fundamentals` present, `complete` absent.
const COMPLETE_ABSENT_PAYLOAD = (() => {
  const clone = JSON.parse(JSON.stringify(BID_CAPABILITY_PAYLOAD));
  clone.conventions.forEach((entry) => {
    if (entry.fundamentals) delete entry.fundamentals.complete;
    (entry.variants || []).forEach((v) => { if (v.registry?.fundamentals) delete v.registry.fundamentals.complete; });
  });
  return clone;
})();
const CAPABILITY_ROUTES = [
  ['/bidding-options', BID_CAPABILITY_PAYLOAD],
  ['/bidding-capabilities', PLAY_CAPABILITY_PAYLOAD]
];

function capabilityBodyFor(url) {
  const pair = CAPABILITY_ROUTES.find(([route]) => url.startsWith(route));
  if (!pair) return null;
  const [route, base] = pair;
  if (mode === 'ok') return { status: 200, body: base };
  if (mode === 'no-fundamentals') return { status: 200, body: route === '/bidding-options' ? NO_FUNDAMENTALS_PAYLOAD : { systems: PLAY_CAPABILITY_PAYLOAD.systems } };
  if (mode === 'complete-absent') return { status: 200, body: route === '/bidding-options' ? COMPLETE_ABSENT_PAYLOAD : { conventions: PLAY_CAPABILITY_PAYLOAD.conventions } };
  if (mode === 'extra-keys') return { status: 200, body: { ...base, futureField: { nested: [1, 2, 3] }, publishedBy: 'BridgeMind-Bidding' } };
  if (mode === 'empty-object') return { status: 200, body: {} };
  if (mode === 'empty-body') return { status: 200, body: '' };
  if (mode === 'html') return { status: 200, body: '<!DOCTYPE html><html><body>registry</body></html>', type: 'text/html' };
  if (mode === 'truncated') return { status: 200, body: '{"systems":[' };
  if (mode === 'array') return { status: 200, body: [base] };
  if (mode === 'hang') return { hang: true };
  if (mode === 'leak') return { status: 500, body: { error: `BridgeBidder.dll: Stack Trace at System.Parse at /app/src/deal.cs:88 secret=${UPSTREAM_SECRET}` } };
  if (mode === 'reject500') return { status: 500, body: { error: 'Internal server error.' } };
  if (mode === 'reject403') return { status: 403, body: { error: 'Forbidden: registry scope.' } };
  if (mode === 'reject404') return { status: 404, body: { error: 'no such route' } };
  if (mode === 'hang') return null;
  return { status: 500, body: { error: `unmocked mode ${mode}` } };
}

const upstream = http.createServer((req, res) => {
  let raw = '';
  req.on('data', (chunk) => { raw += chunk; });
  req.on('end', () => {
    const url = req.url;
    served.push({ url, method: req.method, body: raw, headers: req.headers });
    const json = (status, payload, headers = {}) => {
      res.writeHead(status, { 'content-type': 'application/json', ...headers });
      res.end(typeof payload === 'string' ? payload : JSON.stringify(payload));
    };
    const cap = capabilityBodyFor(url);
    if (cap) {
      // `hang` answers nothing at all, so the relay's own timeout is what decides the answer.
      if (cap.hang) return;
      return json(cap.status, cap.body, cap.type ? { 'content-type': cap.type } : {});
    }
    // ── the four pre-existing endpoints, same mock as verify-trickster-gateway.mjs ──
    if (legacyMode === 'bid-extra') return json(200, { bid: '3C', confidence: 0.9 });
    if (legacyMode === 'play-extra') return json(200, { suit: 1, rank: 13, pct: 71 });
    if (legacyMode === 'reject400') return json(400, { error: 'Vulnerable value Both is invalid.' });
    if (legacyMode === 'leak') return json(500, { error: `BridgeBidder.dll: Stack Trace at /app/src/deal.cs:88 secret=${UPSTREAM_SECRET}` });
    if (legacyMode === 'html') return json(200, '<!DOCTYPE html><html><body>ok</body></html>', { 'content-type': 'text/html' });
    if (url === '/health') return json(200, { status: 'ok' });
    if (url === '/suggest-bid') return json(200, { bid: '3C' });
    if (url === '/suggest-card') return json(200, { suit: 1, rank: 13 });
    return json(404, { error: 'not found' });
  });
});
await new Promise((resolve) => upstream.listen(0, '127.0.0.1', resolve));
const UPSTREAM_BASE = `http://127.0.0.1:${upstream.address().port}`;
process.env.TRICKSTER_BID_URL = UPSTREAM_BASE;
process.env.TRICKSTER_PLAY_URL = UPSTREAM_BASE;

// ── the mock NCB: session authority + a WORKING quota store ───────────────
// The store is real enough to charge, because a quota assertion that rests on the store being
// broken proves nothing. Section F therefore (i) snapshots the counters around capability GETs
// and (ii) runs a POSITIVE CONTROL through the metered multiplayer route, which must move them.
const ncb = {
  rows: {
    ai_quota_config: [{ id: 1, quota_enabled: 1, default_call_limit: 50, period_type: 'monthly' }],
    ai_quota_user_override: [],
    ai_quota_usage: [],
    ai_quota_reservation: [],
    user_settings: []
  },
  nextId: { ai_quota_config: 2, ai_quota_user_override: 2, ai_quota_usage: 2, ai_quota_reservation: 2, user_settings: 2 },
  requests: []
};
const externalHosts = [];
const realFetch = globalThis.fetch;
globalThis.fetch = async (url, init = {}) => {
  const target = String(url);
  const parsed = new URL(target);
  if (target.startsWith('https://ncb.test.invalid')) {
    const pathname = parsed.pathname;
    const query = Object.fromEntries(parsed.searchParams.entries());
    const body = typeof init.body === 'string' ? (() => { try { return JSON.parse(init.body); } catch { return init.body; } })() : undefined;
    const rec = { pathname, method: init.method || 'GET', table: pathname.split('/')[3] || null, body, query, status: null };
    ncb.requests.push(rec);
    // One recorder for every answer this mock gives, so a failed control says WHICH read the
    // relay was refused rather than leaving the reader to guess at the store.
    const reply = (status, payload) => { rec.status = status; return new Response(JSON.stringify(payload), { status, headers: { 'content-type': 'application/json' } }); };
    const token = String(init?.headers?.Authorization || init?.headers?.authorization || '');
    const key = token.replace(/^Bearer\s+/, '');
    if (pathname === '/auth/get-session') {
      const user = SESSIONS[key];
      return reply(user ? 200 : 401, user
        ? { status: 'success', data: { user } }
        : { status: 'error', message: SESSION_SECRET_SENTINEL });
    }
    if (pathname.startsWith('/data/read/')) {
      const table = pathname.split('/')[3];
      const stored = ncb.rows[table];
      if (!stored) return reply(404, { status: 'error', message: 'unknown table' });
      const filtered = stored.filter((row) => Object.entries(query)
        .every(([k, v]) => k === 'Instance' || ['limit', 'page', 'sort', 'order'].includes(k) || String(row[k]) === String(v)));
      return reply(200, { status: 'success', data: filtered });
    }
    if (pathname.startsWith('/data/create/')) {
      const table = pathname.split('/')[3];
      if (!ncb.rows[table]) return reply(404, { status: 'error', message: 'unknown table' });
      const row = { id: ncb.nextId[table]++, ...body };
      ncb.rows[table].push(row);
      return reply(200, { status: 'success', data: [row] });
    }
    if (pathname.startsWith('/data/update/')) {
      const parts = pathname.split('/');
      const table = parts[3];
      const id = parts[4];
      const row = (ncb.rows[table] || []).find((r) => String(r.id) === String(id));
      if (!row) return reply(404, { status: 'error', message: 'not found' });
      Object.assign(row, body);
      return reply(200, { status: 'success', data: [row] });
    }
    if (pathname.startsWith('/data/delete/')) {
      const parts = pathname.split('/');
      const table = parts[3];
      const id = parts[4];
      if (!ncb.rows[table]) return reply(404, { status: 'error', message: 'unknown table' });
      ncb.rows[table] = ncb.rows[table].filter((r) => String(r.id) !== String(id));
      return reply(200, { status: 'success', data: [] });
    }
    return reply(404, { status: 'error', message: 'no such route' });
  }
  if (target.startsWith(UPSTREAM_BASE)) return realFetch(url, init);
  // Loopback is this run's own machinery: the app server, the mock upstream, the gate client.
  // Everything below it is an outbound call this run never authorised.
  if (['127.0.0.1', 'localhost', '::1'].includes(parsed.hostname)) return realFetch(url, init);
  // Anything else is an outbound call this run never authorised: an AI provider, a different
  // relay, a live NCB. Recorded (and failed) so "no AI dispatch on this path" is a measurement.
  externalHosts.push(`${parsed.host}${parsed.pathname}`);
  return new Response(JSON.stringify({ error: 'external call refused by the gate' }), { status: 599, headers: { 'content-type': 'application/json' } });
};

const bridge = require(path.join(ROOT, 'bridge.js'));
const {
  app, proxyTrickster, tricksterShapeOk, tricksterUpstreamHeaders,
  TRICKSTER_UPSTREAMS, TRICKSTER_RESPONSE_SHAPES, TRICKSTER_CAPABILITY_ROUTES
} = bridge;
const server = await new Promise((resolve) => {
  const listening = app.listen(0, '127.0.0.1', () => resolve(listening));
});
const BASE = `http://127.0.0.1:${server.address().port}`;

const results = [];
const safeParse = (text) => { try { return JSON.parse(String(text)); } catch { return null; } };
const check = (name, pass, detail = '') => results.push({ name, pass: !!pass, detail: String(detail).slice(0, 240) });
const call = async (method, route, { token, body, headers = {} } = {}) => {
  const res = await fetch(`${BASE}${route}`, {
    method,
    headers: {
      accept: 'application/json',
      ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...headers
    },
    ...(body === undefined ? {} : { body: typeof body === 'string' ? body : JSON.stringify(body) })
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { json = null; }
  return { status: res.status, json, text, headers: res.headers };
};
const quotaSnapshot = () => ({
  callsUsed: ncb.rows.ai_quota_usage.reduce((sum, r) => sum + Number(r.calls_used || 0), 0),
  usageRows: ncb.rows.ai_quota_usage.length,
  reservationRows: ncb.rows.ai_quota_reservation.length,
  dataRequests: ncb.requests.filter((r) => r.pathname.startsWith('/data/')).length,
  processLedger: bridge.quotaProcessLedgerSize(),
  userLocks: bridge.userLockCount(),
  external: externalHosts.length
});
const HAR_FIXTURE = {
  deal: 'W:J92.84.K5.QJT853 - - -', vulnerable: 'None', auction: '',
  bidSystemNS: 'TwoOverOneGameForce', bidSystemEW: 'TwoOverOneGameForce'
};
const PLAY_FIXTURE = { trumpSuit: 3, player: { hand: 'KCQC9C' }, legalCards: [{ suit: 1, rank: 13 }] };
const CAP_GW = ['/trickster/bid/bidding-options', '/trickster/play/bidding-capabilities'];
const CAP_UP = ['/bidding-options', '/bidding-capabilities'];

// ── G: the four pre-existing routes, byte for byte ────────────────────────
// Written from the baseline, compared after. Modes cover 200, a refused 400, a wide shape and a
// leaking 500 so an error-path regression is caught too, not only the happy path.
const GOLDEN_CASES = [
  ['GET /trickster/bid/health', 'GET', '/trickster/bid/health', undefined, 'ok'],
  ['GET /trickster/play/health', 'GET', '/trickster/play/health', undefined, 'ok'],
  ['POST /trickster/bid/suggest-bid', 'POST', '/trickster/bid/suggest-bid', HAR_FIXTURE, 'ok'],
  ['POST /trickster/play/suggest-card', 'POST', '/trickster/play/suggest-card', PLAY_FIXTURE, 'ok'],
  ['bid:suggest upstream 400', 'POST', '/trickster/bid/suggest-bid', HAR_FIXTURE, 'reject400'],
  ['bid:suggest wide shape', 'POST', '/trickster/bid/suggest-bid', HAR_FIXTURE, 'bid-extra'],
  ['play:suggest wide shape', 'POST', '/trickster/play/suggest-card', PLAY_FIXTURE, 'play-extra'],
  ['bid:suggest leaking 500', 'POST', '/trickster/bid/suggest-bid', HAR_FIXTURE, 'leak'],
  ['bid:suggest HTML', 'POST', '/trickster/bid/suggest-bid', HAR_FIXTURE, 'html']
];
async function captureGolden() {
  const out = {};
  for (const [name, method, route, body, legacy] of GOLDEN_CASES) {
    mode = 'unused'; legacyMode = legacy; served.length = 0;
    const res = await call(method, route, { token: 'tok-good', body });
    out[name] = {
      status: res.status, body: res.text,
      contentType: res.headers.get('content-type'), allow: res.headers.get('allow'),
      upstreamPath: served[0]?.url ?? null, upstreamMethod: served[0]?.method ?? null
    };
  }
  legacyMode = 'ok'; mode = 'ok';
  return out;
}
if (EMIT_GOLDEN) {
  const golden = await captureGolden();
  fs.mkdirSync(path.dirname(GOLDEN_PATH), { recursive: true });
  fs.writeFileSync(GOLDEN_PATH, `${JSON.stringify({ capturedFrom: 'origin/main f162df1 (before capability routes)', golden }, null, 2)}\n`);
  console.log(`GOLDEN WRITTEN: ${GOLDEN_PATH}`);
  server.close(); upstream.close(); globalThis.fetch = realFetch;
  process.exit(0);
}
let goldenDiff = [];
let goldenAvailable = false;
try {
  const expected = JSON.parse(fs.readFileSync(GOLDEN_PATH, 'utf8')).golden;
  const actual = await captureGolden();
  goldenAvailable = true;
  for (const name of Object.keys(expected)) {
    for (const field of ['status', 'body', 'contentType', 'upstreamPath', 'upstreamMethod']) {
      if (String(expected[name]?.[field]) !== String(actual[name]?.[field])) {
        goldenDiff.push(`${name}.${field}: ${JSON.stringify(expected[name]?.[field])} -> ${JSON.stringify(actual[name]?.[field])}`);
      }
    }
  }
} catch (error) {
  goldenDiff.push(`golden unreadable: ${error?.message ?? error}`);
}
check('G1. bid/play health and both suggest routes answer byte-identically to the baseline goldens',
  goldenAvailable && goldenDiff.length === 0, goldenDiff.slice(0, 4).join(' | ') || `${GOLDEN_CASES.length} cases byte-compared`);

// ── A: existence, auth, fixed upstream path, payload intact ───────────────
const first = [];
for (const [route, upstreamPath, payload] of [[CAP_GW[0], CAP_UP[0], BID_CAPABILITY_PAYLOAD], [CAP_GW[1], CAP_UP[1], PLAY_CAPABILITY_PAYLOAD]]) {
  served.length = 0; mode = 'ok'; legacyMode = 'ok';
  const res = await call('GET', route, { token: 'tok-good' });
  first.push({
    route, status: res.status, proxied: served.length,
    upstreamPath: served[0]?.url ?? null, upstreamMethod: served[0]?.method ?? null,
    upstreamBody: served[0]?.body ?? null, intact: res.text === JSON.stringify(payload),
    text: res.text, contentType: res.headers.get('content-type')
  });
}
const parsedCap = [safeParse(first[0]?.text), safeParse(first[1]?.text)];
const keysOf = (value) => Object.keys(value ?? {}).join();
check('A1. both capability routes exist, are served with a session, and answer 200',
  first.every((r) => r.status === 200 && r.proxied === 1), JSON.stringify(first.map(({ route, status, proxied }) => `${route}=${status}/${proxied}`)));
check('A2. each is relayed as a GET to its OWN fixed upstream path, with no request body',
  first[0]?.upstreamPath === '/bidding-options' && first[1]?.upstreamPath === '/bidding-capabilities'
  && first.every((r) => r.upstreamMethod === 'GET' && r.upstreamBody === ''),
  JSON.stringify(first.map(({ route, upstreamPath, upstreamMethod, upstreamBody }) => `${route}->${upstreamMethod} ${upstreamPath} body=${JSON.stringify(upstreamBody)}`)));
check('A3. the capability JSON arrives intact — byte-identical to what the registry published',
  first.every((r) => r.intact) && parsedCap[0]?.conventions?.length === 2
  && parsedCap[1]?.systems?.join() === 'TwoOverOneGameForce,PrecisionClub',
  JSON.stringify(first.map(({ route, intact, status }) => `${route} intact=${intact} ${status}`)));
check('A4. no gateway metadata is added to a 200 body (no requestId, no service, no wrapper)',
  keysOf(parsedCap[0]) === keysOf(BID_CAPABILITY_PAYLOAD) && keysOf(parsedCap[1]) === keysOf(PLAY_CAPABILITY_PAYLOAD)
  && !keysOf(parsedCap[0]).split(',').some((k) => /requestId|wrapper|payload|gateway/i.test(k))
  && !keysOf(parsedCap[1]).split(',').some((k) => /requestId|wrapper|payload|gateway/i.test(k)),
  keysOf(parsedCap[0]));

// ── B: authentication is the existing session guard, and nothing weaker ────
const anon = [];
for (const route of CAP_GW) {
  served.length = 0; mode = 'ok';
  const noToken = await call('GET', route);
  const badToken = await call('GET', route, { token: 'tok-not-a-session' });
  const relayKeyOnly = await call('GET', route, { headers: { 'x-api-key': RELAY_KEY } });
  anon.push({
    route, anonymous: noToken.status, invalid: badToken.status, relayKeyOnly: relayKeyOnly.status,
    proxied: served.length, body: noToken.json
  });
}
check('B1. unauthenticated and invalid sessions get the existing 401 auth_error shape',
  anon.every((r) => r.anonymous === 401 && r.invalid === 401 && r.relayKeyOnly === 401
    && r.body?.success === false && r.body?.status === 'auth_error' && typeof r.body?.requestId === 'string'),
  JSON.stringify(anon.map(({ route, anonymous, invalid, relayKeyOnly }) => `${route} ${anonymous}/${invalid}/${relayKeyOnly}`)));
check('B2. auth fails closed: no upstream call is made and no capability data leaks',
  anon.every((r) => r.proxied === 0) && !JSON.stringify(anon[0]?.body).includes('Cappelletti'),
  JSON.stringify(anon[0]?.body));
check('B3. the same guard is attached, not a new one: requireBridgeSession on every capability route',
  (() => {
    const src = fs.readFileSync(path.join(ROOT, 'bridge.js'), 'utf8');
    const lines = src.split(/\r?\n/).filter((l) => /app\.(get|post|put|patch|delete)\("\/trickster\/(bid\/bidding-options|play\/bidding-capabilities)"/.test(l));
    return lines.length >= 4
      && lines.every((l) => /requireBridgeSession/.test(l))
      && lines.every((l) => !/requireApiKey/.test(l));
  })(), 'registration lines carrying the session guard');

// ── C: read-only ──────────────────────────────────────────────────────────
const verbs = ['POST', 'PUT', 'PATCH', 'DELETE'];
const nonGet = [];
for (const route of CAP_GW) {
  for (const verb of verbs) {
    served.length = 0; mode = 'ok';
    const res = await call(verb, route, { token: 'tok-good', body: { anything: 1 } });
    nonGet.push({ route, verb, status: res.status, allow: res.headers.get('allow'), proxied: served.length, body: res.json });
  }
}
check('C1. every non-GET on a capability path is refused with 405 + Allow: GET, never proxied',
  nonGet.length === 8 && nonGet.every((r) => r.status === 405 && /GET/.test(r.allow || '') && r.proxied === 0
    && r.body?.error === 'Method not allowed.'),
  JSON.stringify(nonGet.map(({ route, verb, status, proxied }) => `${verb} ${route}=${status}/p${proxied}`)));
check('C2. a refused verb never forwards the caller body upstream',
  nonGet.every((r) => r.proxied === 0) && served.length === 0 && !served.some((s) => s.body.includes('anything')),
  JSON.stringify(served.map((s) => `${s.method} ${s.url}`)));
check('C3. the read-only rule holds inside the relay too (defence in depth, not only routing)',
  typeof proxyTrickster !== 'function' ? false : await (async () => {
    const answer = {};
    const run = async (method) => {
      served.length = 0; mode = 'ok';
      let status = 0; let body = null;
      const res = {
        status(code) { status = code; return this; },
        json(payload) { body = payload; return this; },
        setHeader() { return this; }, set() { return this; }, get() { return undefined; }
      };
      await proxyTrickster('bid', 'bidding-options', { method, headers: {}, get() { return undefined; }, nodeSendRequestId: 'gate' }, res);
      return { status, body, proxied: served.length };
    };
    answer.post = await run('POST');
    answer.delete = await run('DELETE');
    answer.get = await run('GET');
    return answer.post.status === 405 && answer.post.proxied === 0
      && answer.delete.status === 405 && answer.delete.proxied === 0
      && answer.get.status === 200 && answer.get.proxied === 1
      && answer.get.body?.conventions?.length === 2;
  })(), 'POST/DELETE inside proxyTrickster refused at 405 without an upstream call');

// ── D: fail closed on a bad upstream, without leaking or inventing ────────
const bad = [];
for (const m of ['reject500', 'reject404', 'leak', 'reject403', 'html', 'truncated', 'empty-body', 'empty-object', 'array']) {
  mode = m; served.length = 0;
  const res = await call('GET', CAP_GW[0], { token: 'tok-good' });
  bad.push({ mode: m, status: res.status, body: res.json, text: res.text });
}
mode = 'ok';
const byMode = Object.fromEntries(bad.map((r) => [r.mode, r]));
check('D1. upstream 500/403/404 keep the documented shape {error, upstreamStatus} and the status',
  byMode.reject500?.status === 500 && byMode.reject500.body?.error === 'Internal server error.'
  && byMode.reject500.body?.upstreamStatus === 500
  && byMode.reject403?.status === 403 && byMode.reject403.body?.error === 'Forbidden: registry scope.'
  && byMode.reject403.body?.upstreamStatus === 403
  && byMode.reject404?.status === 404 && byMode.reject404.body?.upstreamStatus === 404
  && ![byMode.reject500, byMode.reject403, byMode.reject404].some((r) => r.status === 200 || JSON.stringify(r.body).includes('conventions')),
  JSON.stringify([byMode.reject500?.body, byMode.reject403?.body, byMode.reject404?.body]));
check('D2. an upstream stack, file path or secret never reaches the browser',
  byMode.leak?.status === 500 && byMode.leak.body?.error === 'trickster_upstream_500'
  && !/Stack|Trace|\.dll|\.cs|\/app\/|at System|BridgeBidder/.test(byMode.leak.text)
  && !bad.some((r) => String(r.text).includes(UPSTREAM_SECRET)),
  byMode.leak?.text);
check('D3. an HTML or truncated upstream answer is refused as 502 invalid_response, text never relayed',
  ['html', 'truncated'].every((m) => byMode[m]?.status === 502
    && byMode[m].body?.error === 'trickster_invalid_response')
  && !/DOCTYPE|<html>|registry|systems/.test([byMode.html, byMode.truncated].map((r) => r.text).join('')),
  JSON.stringify(bad.filter((r) => ['html', 'truncated'].includes(r.mode)).map(({ mode: m, status, body }) => `${m}=${status}:${body?.error}`)));
check('D3b. a body-less 200 and a bare array are refused with 502, never handed back as a 200',
  ['empty-body', 'array'].every((m) => byMode[m]?.status === 502
    && byMode[m].body?.error === 'trickster_unexpected_shape'
    && !JSON.stringify(byMode[m].body).includes('systems') && !JSON.stringify(byMode[m].body).includes('conventions')),
  JSON.stringify(bad.filter((r) => ['empty-body', 'array'].includes(r.mode)).map(({ mode: m, status, body }) => `${m}=${status}:${body?.error}`)));
check('D4. an empty object is never a 200 the caller could read as "no conventions" (fail closed)',
  byMode['empty-object']?.status === 502 && byMode['empty-object'].body?.error === 'trickster_unexpected_shape'
  && byMode['empty-object'].text !== '{}' && byMode['empty-object'].status !== 200,
  JSON.stringify({ status: byMode['empty-object']?.status, body: byMode['empty-object']?.body }));
check('D5. timeout answers 504 and an unreachable service 502, then a healthy one answers again',
  await (async () => {
    const previousTimeout = process.env.TRICKSTER_TIMEOUT_MS;
    process.env.TRICKSTER_TIMEOUT_MS = '700';
    mode = 'hang';
    const timedOut = await call('GET', CAP_GW[0], { token: 'tok-good' });
    process.env.TRICKSTER_TIMEOUT_MS = previousTimeout;
    mode = 'ok';
    const previousBase = process.env.TRICKSTER_BID_URL;
    process.env.TRICKSTER_BID_URL = 'http://127.0.0.1:1/unreachable';
    const unreachable = await call('GET', CAP_GW[0], { token: 'tok-good' });
    process.env.TRICKSTER_BID_URL = previousBase;
    const recovered = await call('GET', CAP_GW[0], { token: 'tok-good' });
    return timedOut.status === 504 && timedOut.json?.error === 'trickster_timeout'
      && unreachable.status === 502 && unreachable.json?.error === 'trickster_unreachable'
      && recovered.status === 200 && recovered.text === JSON.stringify(BID_CAPABILITY_PAYLOAD)
      && !('systems' in (timedOut.json ?? {})) && !('conventions' in (unreachable.json ?? {}));
  })(), `modes: 500/502/200 after a hang and an unreachable base; ${JSON.stringify(Object.keys(process.env).filter((k) => k.startsWith('TRICKSTER')))}`);

// ── E: the relay must not rewrite a payload it does not understand ────────
const passthrough = [];
const expectedFor = { 'no-fundamentals': NO_FUNDAMENTALS_PAYLOAD, 'complete-absent': COMPLETE_ABSENT_PAYLOAD, 'extra-keys': { ...BID_CAPABILITY_PAYLOAD, futureField: { nested: [1, 2, 3] }, publishedBy: 'BridgeMind-Bidding' } };
for (const m of ['no-fundamentals', 'complete-absent', 'extra-keys']) {
  mode = m; served.length = 0;
  const res = await call('GET', CAP_GW[0], { token: 'tok-good' });
  passthrough.push({
    mode: m, status: res.status,
    identical: res.text === JSON.stringify(expectedFor[m]),
    hasFundamentals: JSON.stringify(res.json).includes('fundamentals'),
    // True only if the relay MANAGED the claim: every convention answering `complete:true` for a
    // payload that never published it. That is the defect this section exists to catch.
    manufacturedComplete: (res.json?.conventions || []).length > 0
      && res.json.conventions.every((c) => c.fundamentals?.complete === true)
  });
}
mode = 'ok';
const servedTargets = () => served.map((s) => `${s.method} ${s.url}`);
check('E1. an older payload with no `fundamentals` anywhere is relayed byte-identically, not defaulted',
  passthrough[0].status === 200 && passthrough[0].identical
  && passthrough[0].hasFundamentals === false && passthrough[0].manufacturedComplete === false,
  JSON.stringify(passthrough[0]));
check('E2. a payload whose `fundamentals.complete` is absent is relayed byte-identically',
  passthrough[1].status === 200 && passthrough[1].identical
  && passthrough[1].hasFundamentals === true && passthrough[1].manufacturedComplete === false,
  JSON.stringify(passthrough[1]));
served.length = 0; mode = 'extra-keys';
const playFuture = await call('GET', CAP_GW[1], { token: 'tok-good' });
const playTargets = servedTargets();
mode = 'ok';
check('E3. keys this baseline never saw are passed through, not dropped or renamed (no rewriting at all)',
  passthrough[2].status === 200 && passthrough[2].identical
  && playFuture.status === 200 && JSON.stringify(playFuture.json.futureField) === '{"nested":[1,2,3]}'
  && playFuture.json?.publishedBy === 'BridgeMind-Bidding'
  && playTargets.join() === 'GET /bidding-capabilities',
  JSON.stringify({ bid: passthrough[2], playTargets, play: Object.keys(playFuture.json ?? {}).join() }));
check('E4. the capability shape is a pass-through contract, spelled in the source of truth',
  Object.keys(TRICKSTER_RESPONSE_SHAPES).join() === 'bid:health,play:health,bid:suggest,play:suggest,bid:bidding-options,play:bidding-capabilities'
  && tricksterShapeOk('bid:bidding-options', { systems: [] }) === true
  && tricksterShapeOk('bid:bidding-options', {}) === false
  && tricksterShapeOk('bid:bidding-options', [1]) === false
  && tricksterShapeOk('bid:bidding-options', null) === false
  && tricksterShapeOk('play:bidding-capabilities', { fundamentals: { complete: true } }) === true
  // the four pre-existing shape rules are unchanged, so "additive" is checkable here too
  && tricksterShapeOk('bid:health', { status: 'ok' }) === true
  && tricksterShapeOk('bid:health', { status: 'ok', extra: 1 }) === false
  && tricksterShapeOk('bid:suggest', { bid: '3C', confidence: 0.9 }) === false,
  JSON.stringify(Object.keys(TRICKSTER_RESPONSE_SHAPES)));

// ── F: no quota, no dispatch ──────────────────────────────────────────────
const before = quotaSnapshot();
mode = 'ok'; legacyMode = 'ok';
for (let i = 0; i < 6; i += 1) {
  await call('GET', CAP_GW[i % 2], { token: 'tok-good' });
}
const refused = [];
for (const m of ['reject500', 'leak', 'empty-object', 'hang']) {
  const prev = process.env.TRICKSTER_TIMEOUT_MS;
  if (m === 'hang') process.env.TRICKSTER_TIMEOUT_MS = '500';
  mode = m;
  refused.push((await call('GET', CAP_GW[0], { token: 'tok-good' })).status);
  if (m === 'hang') process.env.TRICKSTER_TIMEOUT_MS = prev;
}
mode = 'ok';
const afterCapability = quotaSnapshot();
check('F1. six capability GETs change every quota counter by exactly zero',
  JSON.stringify(before) === JSON.stringify(afterCapability),
  JSON.stringify({ before, after: afterCapability }));
check('F2. not one failed capability call charged or reserved either (500/502/504 included)',
  JSON.stringify(quotaSnapshot()) === JSON.stringify(before) && refused.length === 4,
  JSON.stringify({ refused, now: quotaSnapshot() }));
check('F3. no capability GET ever reached the quota store (/data/* count unchanged)',
  afterCapability.dataRequests === before.dataRequests,
  JSON.stringify(ncb.requests.map((r) => `${r.method} ${r.pathname}`).slice(-8)));
check('F4. no AI provider call is dispatched on the capability path (no external host touched)',
  externalHosts.length === 0, JSON.stringify(externalHosts));
// Positive control: the counters above are not dead. The metered multiplayer route spends a
// decision through the SAME store; if it moves them, F1/F2/F3 measure something real.
const ticket = (() => {
  const payload = Buffer.from(JSON.stringify({
    v: 1, kind: 'bid', seat: 'North', table: 'gate0001', boardNo: 1, seq: 1, host: '7',
    exp: Date.now() + 20000
  })).toString('base64url');
  const sig = crypto.createHmac('sha256', MP_SECRET).update(`v1\n${payload}`, 'utf8').digest('hex');
  return `v1.${payload}.${sig}`;
})();
const control = await call('POST', '/mp/trickster/bid/suggest', {
  token: 'tok-good', body: HAR_FIXTURE, headers: { 'x-bm-seat-ticket': ticket }
});
const afterControl = quotaSnapshot();
check('F5. CONTROL: the same counters DO move for a metered decision, so F1-F4 are not vacuous',
  control.status === 200 && control.json?.bid === '3C'
  && afterControl.callsUsed === before.callsUsed + 1 && afterControl.usageRows === before.usageRows + 1
  && afterControl.dataRequests > before.dataRequests,
  JSON.stringify({ status: control.status, body: control.json, before, after: afterControl,
    store: ncb.requests.filter((r) => r.pathname.startsWith('/data/')).map((r) => `${r.method} ${r.pathname}=${r.status}`) }));
check('F6. capability GETs after the metered control still charge nothing',
  await (async () => {
    const mark = quotaSnapshot();
    await call('GET', CAP_GW[0], { token: 'tok-good' });
    await call('GET', CAP_GW[1], { token: 'tok-good' });
    return JSON.stringify(quotaSnapshot()) === JSON.stringify(mark);
  })(), JSON.stringify(quotaSnapshot()));
check('F7. the capability routes are unmetered by construction (their handlers name no quota call)',
  (() => {
    const lines = fs.readFileSync(path.join(ROOT, 'bridge.js'), 'utf8').split(/\r?\n/)
      .filter((l) => /app\.(get|post|put|patch|delete)\("\/trickster\/(bid\/bidding-options|play\/bidding-capabilities)"/.test(l));
    return lines.length >= 4
      && lines.every((l) => /proxyTrickster|tricksterCapabilityNotAllowed/.test(l))
      && !lines.some((l) => /mpMeteredTrickster|reserveQuotaDecision|mpClaim|requireMpSeatTicket/.test(l));
  })(), 'capability registration lines delegate to proxyTrickster only');

// ── H: no arbitrary upstream, no caller-selectable target ─────────────────
const EVIL = 'evil.example.invalid';
// 'routed' probes are queries and headers, which are part of the registered path and MUST still be
// answered from the one fixed upstream path with the one fixed payload. 'unmatched' probes change
// the path itself, so they are not this route at all: they must answer without touching upstream.
const PROBES = [
  [`?url=https://${EVIL}/bidding-options`, 'routed'],
  [`?base=https://${EVIL}`, 'routed'],
  ['?service=club&endpoint=/send', 'routed'],
  ['?operation=suggest', 'routed'],
  ['..%2f..%2fadmin', 'unmatched'],
  [`/../../${EVIL}`, 'unmatched']
];
const probing = [];
for (const [suffix, expect] of PROBES) {
  served.length = 0; mode = 'ok';
  const res = await call('GET', `${CAP_GW[0]}${suffix}`, { token: 'tok-good' });
  probing.push({
    suffix, expect, status: res.status, targets: servedTargets(),
    upstreamHasEvil: served.map((s) => s.url).join().includes(EVIL),
    intact: res.text === JSON.stringify(BID_CAPABILITY_PAYLOAD)
  });
}
served.length = 0; mode = 'ok';
const headerSelect = await call('GET', CAP_GW[0], {
  token: 'tok-good',
  headers: { 'x-trickster-upstream': `https://${EVIL}`, 'x-trickster-path': '/suggest-bid', 'x-bm-seat-ticket': ticket }
});
const headerTargets = servedTargets();
const forgedTicketOnCapability = await call('GET', CAP_GW[1], { token: 'tok-good', headers: { 'x-bm-seat-ticket': ticket } });
served.length = 0;
const unknown = await call('GET', '/trickster/bid/anything-else', { token: 'tok-good' });
const unknownProxied = served.length;
check('H1. a caller-supplied url/base/service/header cannot select an upstream: the target is fixed',
  // A 'routed' probe MUST still produce exactly one upstream call, to the one fixed path, with the
  // one fixed payload — `status === 200 && targets.length === 1` is the load-bearing clause: a
  // plant that followed a caller URL would leave the mock with nothing recorded and pass a check
  // that only asked "if anything was sent, was it this?". An 'unmatched' probe must send nothing.
  probing.every((p) => !p.upstreamHasEvil && (p.expect === 'routed'
    ? (p.status === 200 && p.targets.length === 1 && p.targets[0] === 'GET /bidding-options' && p.intact)
    : (p.targets.length === 0 && p.status !== 200)))
  && !headerTargets.join().includes(EVIL) && headerTargets.length === 1 && headerTargets[0] === 'GET /bidding-options'
  && headerSelect.status === 200 && headerSelect.text === JSON.stringify(BID_CAPABILITY_PAYLOAD)
  && forgedTicketOnCapability.status === 200 && forgedTicketOnCapability.text === JSON.stringify(PLAY_CAPABILITY_PAYLOAD),
  JSON.stringify({ probing: probing.map(({ expect, targets, status }) => `${expect}:${status}:${targets.join()}`), headerTargets }));
check('H2. no path outside the fixed table is proxied (unknown capability-ish path stays unregistered)',
  unknown.status === 404 && unknownProxied === 0 && !JSON.stringify(unknown.json).includes('Cappelletti'),
  JSON.stringify({ status: unknown.status, body: unknown.json, proxied: unknownProxied }));
check('H3. the upstream table holds only the two fixed services and their fixed endpoint names',
  Object.keys(TRICKSTER_UPSTREAMS).join() === 'bid,play'
  && Object.keys(TRICKSTER_UPSTREAMS.bid.endpoints).join() === 'health,suggest,bidding-options'
  && Object.keys(TRICKSTER_UPSTREAMS.play.endpoints).join() === 'health,suggest,bidding-capabilities'
  && TRICKSTER_UPSTREAMS.bid.endpoints['bidding-options'] === '/bidding-options'
  && TRICKSTER_UPSTREAMS.play.endpoints['bidding-capabilities'] === '/bidding-capabilities'
  && Object.values(TRICKSTER_UPSTREAMS).every((s) => !/[?%]|\.\.|\/\//.test(Object.values(s.endpoints).join(''))),
  JSON.stringify(Object.fromEntries(Object.entries(TRICKSTER_UPSTREAMS).map(([k, v]) => [k, v.endpoints]))));
check('H4. every entry of the route table is a fixed [service, operation] pair and all are registered',
  Object.keys(TRICKSTER_CAPABILITY_ROUTES || {}).join() === '/trickster/bid/bidding-options,/trickster/play/bidding-capabilities'
  && Object.values(TRICKSTER_CAPABILITY_ROUTES).every((v) => Array.isArray(v) && v.length === 2)
  && Object.values(TRICKSTER_CAPABILITY_ROUTES).every(([service, operation]) =>
    Object.keys(TRICKSTER_UPSTREAMS[service]?.endpoints || {}).includes(operation))
  && first.every((r) => r.status === 200),
  JSON.stringify(TRICKSTER_CAPABILITY_ROUTES ?? null));

// ── I: the reserved server-side key ───────────────────────────────────────
served.length = 0; mode = 'ok';
await call('GET', CAP_GW[0], { token: 'tok-good' });
await call('GET', CAP_GW[1], { token: 'tok-good', headers: { 'x-api-key': 'caller-supplied-key-must-be-ignored' } });
const capResponses = [await call('GET', CAP_GW[0], { token: 'tok-good' }), await call('GET', CAP_GW[1], { token: 'tok-good' })];
check('I1. the server-held x-api-key is sent upstream on capability GETs and a caller copy is ignored',
  served[0]?.headers?.['x-api-key'] === UPSTREAM_SECRET && served[1]?.headers?.['x-api-key'] === UPSTREAM_SECRET
  && tricksterUpstreamHeaders()['x-api-key'] === UPSTREAM_SECRET,
  JSON.stringify(served.map((s) => s.headers?.['x-api-key'])));
check('I2. the key never appears in any capability response, and the session never does either',
  !capResponses.some((r) => r.text.includes(UPSTREAM_SECRET) || r.text.includes(SESSION_SECRET_SENTINEL))
  && !capResponses.some((r) => String(r.headers.get('set-cookie') || '').includes('api-key')),
  JSON.stringify(capResponses.map((r) => r.status)));

// ── J: the operator surface and the rest of the file are consistent ──────
const root = await call('GET', '/', {});
const health = await call('GET', '/health', {});
const src = fs.readFileSync(path.join(ROOT, 'bridge.js'), 'utf8');
const registrations = (src.match(/app\.(get|post|put|patch|delete)\("\/trickster\//g) || []).length;
check('J1. root and /health document the two new routes and still report no secret',
  root.json?.endpoints?.tricksterBidBiddingOptions === 'GET /trickster/bid/bidding-options'
  && root.json?.endpoints?.tricksterPlayBiddingCapabilities === 'GET /trickster/play/bidding-capabilities'
  && health.json?.trickster?.routes === 6 && root.json?.trickster?.routes === 6
  && health.json?.trickster?.apiKeyConfigured === true
  && !JSON.stringify(root.json).includes(UPSTREAM_SECRET) && !JSON.stringify(health.json).includes(UPSTREAM_SECRET)
  && !/http/.test(JSON.stringify(root.json?.trickster?.upstreams ?? {})),
  JSON.stringify({ routes: health.json?.trickster?.routes, upstreams: health.json?.trickster?.upstreams }));
check('J2. the gateway registers only its own fixed trickster paths, and nothing generic',
  registrations === 16 && !/app\.(get|post|put|patch|delete)\("\/trickster\/:|\/trickster\/\*|req\.(query|params)\.(url|base|upstream)/.test(src)
  && !/app\.all\("\/trickster/.test(src),
  `registrations=${registrations}`);
check('J3. the sibling gate was re-aimed with the change, not deleted (its route-count pin)',
  /length === 10/.test(fs.readFileSync(path.join(ROOT, 'verify-trickster-gateway.mjs'), 'utf8'))
  && /bidding-options/.test(fs.readFileSync(path.join(ROOT, 'verify-trickster-gateway.mjs'), 'utf8')),
  'verify-trickster-gateway.mjs pins the new count and names the new route');

// ── report ────────────────────────────────────────────────────────────────
server.close();
upstream.close();
globalThis.fetch = realFetch;
let failed = 0;
for (const r of results) {
  if (!r.pass) failed += 1;
  console.log(`${r.pass ? 'PASS' : 'FAIL'} ${r.name}${r.detail ? '  [' + r.detail + ']' : ''}`);
}
console.log(`\nRESULTS: ${results.length - failed}/${results.length} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
