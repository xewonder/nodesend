#!/usr/bin/env node
/* verify-bidding-session-selection.mjs — NodeSend bidding gate (loopback only, mock vendor).
 *
 * BIDDING SESSION SELECTION — the server side of the owner P0 of 2026-12-09 ("fix board selection at
 * the source"). `verify-bidding-store.mjs` freezes the relay's EXISTING selection contract (211 arms:
 * exposure gate, bounds, filters, avoidance window, revision ordering). This gate grades the three
 * things that P0 asked to add and the two things it forbade to break:
 *
 *   1. a per-session SEED that randomizes selection over the whole eligible published pool,
 *   2. a bounded recently-SHOWN list the relay honours instead of the browser walking past,
 *   3. exactly one eligible board per request, with a labelled fallback when nothing fresh is left,
 *   while (4) the absolute exposure window stays absolute, and (5) an existing caller that sends
 *   neither parameter sees the old order and the old cursor, byte for byte.
 *
 * WHY THIS GATE ALSO RUNS A SERVER (`--serve`)
 *   The acceptance for the P0 is measured in milliseconds against production-shaped latency, and the
 *   browser side of that measurement must not be graded against a paraphrase of the relay. So this file
 *   can also boot the SHIPPED mount — real router, real store, real selection code, real HTTP on
 *   loopback — with a seeded published bank and an optional artificial delay, and print
 *   `RELAY-READY http://127.0.0.1:<port>`. The client gate spawns THAT. Nothing here talks to a live
 *   backend: the vendor is the in-memory mock, so no NCB row is read or written by either mode.
 *
 * NOTHING IN THIS FILE WEAKENS A PIN. Every pre-existing arm in verify-bidding-store.mjs still has to
 * pass; run both.
 *
 *   node verify-bidding-session-selection.mjs            # the arms
 *   node verify-bidding-session-selection.mjs --serve --rows=300 --latency=1300   # the loopback relay
 */
import http from 'node:http';
import { createRequire } from 'node:module';
// The sibling gate does the same: this repository's dependencies are CommonJS, and a checkout without
// its own node_modules must still run the gate (NODE_PATH pointing at an install is enough for
// `require`, which — unlike ESM resolution — honours it).
const express = createRequire(import.meta.url)('express');
import { readBiddingSchemaConfig } from './bidding/biddingSchema.js';
import { createBiddingNcbStore } from './bidding/biddingNcbStore.js';
import { createBiddingContentService } from './bidding/biddingContentService.js';
import { createBiddingRouter } from './bidding/biddingAuthorization.js';
import { shardOf, filterSignature, buildCursor, orderShard, shardOrder, normaliseSeed, normaliseRecent } from './bidding/biddingSelection.js';
import { canonicalHand, handHcp, handShape } from './bidding/biddingPreflight.js';

const argv = Object.fromEntries(process.argv.slice(2).map((a) => {
  const m = /^--([^=]+)(?:=(.*))?$/.exec(a) || [];
  return [m[1] ?? a, m[2] ?? true];
}));
const eq = (v) => String(v ?? '').trim();

// ── the in-memory vendor (same grammar the shipped store sends: equality filters + sort + limit) ──
const SERVICE_STAMP = 'ncb_user_service_account';
const UNIQUE = {
  bidding_question_banks: [['id'], ['bank_uid', 'bank_version']],
  bidding_questions: [['id'], ['bank_id', 'active_slot'], ['bank_id', 'question_uid', 'revision']],
  bidding_question_decisions: [['id'], ['question_row_id', 'decision_uid']],
  bidding_question_attempts: [['id']]
};

function createMockVendor() {
  const tables = new Map(Object.keys(UNIQUE).map((name) => [name, []]));
  const log = { reads: 0, sessionReads: 0, unbounded: 0 };
  async function request(spec) {
    const [pathPart, queryPart] = String(spec.path).split('?');
    const [verb, table] = pathPart.split('/');
    const id = pathPart.split('/')[2] ? decodeURIComponent(pathPart.split('/')[2]) : '';
    const params = new URLSearchParams(queryPart || '');
    const rows = tables.get(table) || [];
    if (verb === 'read') {
      log.reads += 1;
      if (queryPart && /select_shard/.test(queryPart)) log.sessionReads += 1;
      let out = rows.slice();
      for (const [key, value] of params.entries()) {
        if (['sort', 'order', 'limit'].includes(key)) continue;
        out = out.filter((row) => String(row[key]) === String(value));
      }
      const sort = params.get('sort');
      if (sort) out.sort((a, b) => (params.get('order') === 'desc' ? -1 : 1) * String(a[sort] ?? '').localeCompare(String(b[sort] ?? '')));
      const limitRaw = params.get('limit');
      if (limitRaw === null) log.unbounded += 1;
      const limit = limitRaw === null ? out.length : Number(limitRaw);
      return { ok: true, body: { data: out.slice(0, limit) }, httpStatus: 200 };
    }
    if (verb === 'create') {
      const row = { ...(spec.body || {}) };
      if (row.user_id === undefined) row.user_id = SERVICE_STAMP;
      rows.push(row);
      return { ok: true, body: { data: row }, httpStatus: 201 };
    }
    if (verb === 'update') {
      const target = rows.find((row) => String(row.id) === String(id));
      if (!target) return { ok: false, reason: 'mock_not_found', detail: id };
      Object.assign(target, spec.body || {});
      return { ok: true, body: { data: target }, httpStatus: 200 };
    }
    if (verb === 'delete') {
      const index = rows.findIndex((row) => String(row.id) === String(id));
      if (index >= 0) rows.splice(index, 1);
      return { ok: true, body: { data: { deleted: id } }, httpStatus: 200 };
    }
    return { ok: false, reason: 'mock_unknown_verb', detail: verb };
  }
  return { tables, log, seed: (name, list) => tables.get(name).push(...list), rows: (name) => tables.get(name), request };
}
const asClient = (vendor) => ({
  configured: true,
  status: () => ({ configured: true, sessionActive: true, identityVerified: true, transport: 'mock' }),
  request: (spec) => vendor.request(spec)
});

// ── fixture content ─────────────────────────────────────────────────────────
const ENUMS = {
  // The app's own practice categories, because the client warms exactly these eight. A relay whose
  // vocabulary omitted one would answer that warm read with a named `unknown_enumeration` — correct
  // behaviour, but it would leave the browser-side timing arm with no content to time.
  categories: ['opening', 'response', 'rebid', 'competitive', 'doubles', 'conventions', 'mixed', 'full_auction'],
  difficulties: ['easy', 'medium', 'difficult'],
  bidding_systems: ['sayc', 'precision'],
  convention_cards: ['none', 'responsive_responses_after_double', 'negative_doubles', 'one_nt_forcing']
};
const BANK = { bank_uid: 'greta-bidding-practice', bank_version: '2026.12.0' };
const OWNER_ID = 'app_owner_content';
const STAMP = '2026-12-01 09:00:00';

function buildDeal(seedText, dealer, vulnerability, boardLabel) {
  const all = [];
  for (const suit of ['S', 'H', 'D', 'C']) for (const rank of 'AKQJT98765432'.split('')) all.push(`${rank}${suit}`);
  let h = 2166136261;
  for (let i = 0; i < seedText.length; i += 1) h = ((h ^ seedText.charCodeAt(i)) * 16777619) >>> 0;
  const deck = all.slice();
  for (let i = deck.length - 1; i > 0; i -= 1) {
    h = (h * 1103515245 + 12345) >>> 0;
    const j = h % (i + 1);
    [deck[i], deck[j]] = [deck[j], deck[i]];
  }
  const cards = {}; const hcp = {}; const shape = {};
  ['N', 'E', 'S', 'W'].forEach((seat, index) => {
    cards[seat] = canonicalHand(deck.slice(index * 13, index * 13 + 13));
    hcp[seat] = handHcp(cards[seat]); shape[seat] = handShape(cards[seat]);
  });
  return { cards, hcp, shape, dealer, vulnerability, board_label: boardLabel };
}

/** One published, validated, reviewed question row (+ its decision row) in the columns the schema names. */
function questionRows(schema, bankId, index, { status = 'validated', difficulty, category, system, card = 'none' }) {
  const QC = schema.questionColumns; const DC = schema.decisionColumns;
  const uid = `bs-${String(index + 1).padStart(6, '0')}`;
  const rowId = `${bankId}#${uid}@1`;
  const dealer = ['N', 'E', 'S', 'W'][index % 4];
  const deal = buildDeal(`${uid}-seed`, dealer, ['NONE', 'NS', 'EW', 'ALL'][index % 4], String((index % 16) + 1));
  const band = {
    recommended: [{ call: 'PASS', why: 'core' }], acceptable_alternatives: [], reviewable: [],
    legal_not_preferred: [], illegal: [{ call: 'REDOUBLE', why: 'structural' }]
  };
  const narrative = { en: { core: `Seeded fixture ${uid}: pass is the graded call.` }, el: { core: `Συσκευή δοκιμής ${uid}: πάσο.` } };
  return {
    uid,
    question: {
      [QC.id]: rowId, [QC.bankId]: bankId, [QC.owner]: OWNER_ID, [QC.questionUid]: uid,
      [QC.revision]: 1, [QC.activeSlot]: status === 'validated' ? uid : null, [QC.status]: status,
      [QC.difficulty]: difficulty, [QC.biddingSystem]: system, [QC.categoriesCsv]: category,
      [QC.conventionCard]: card, [QC.dealJson]: JSON.stringify(deal),
      [QC.branchGraphJson]: JSON.stringify({ entry: 'd1', nodes: [{ decision_uid: 'd1', seq: 1, learner_seat: dealer, next: null }] }),
      [QC.metaJson]: JSON.stringify({
        teaching_point: { en: `Seeded fixture ${uid}.`, el: `Συσκευή ${uid}.` },
        convention_requirement: { card, requires_card: card !== 'none', if_absent: 'disclose' },
        provenance: { generated_by: 'gate-fixture', engine: null, verified_on: '2026-12-08' },
        grading_authority: 'bank'
      }),
      [QC.structureDigest]: 's'.repeat(64), [QC.contentDigest]: `${uid.padEnd(64, '0').slice(0, 64)}`,
      [QC.digestAlg]: 'sha256', [QC.reviewBy]: 'owner', [QC.reviewedOn]: '2026-12-02 00:00:00',
      [QC.publishedAt]: status === 'validated' ? STAMP : null, [QC.withdrawnAt]: null,
      [QC.selectShard]: shardOf(uid, schema.limits.shard_count),
      [QC.createdAt]: STAMP, [QC.updatedAt]: STAMP, user_id: SERVICE_STAMP
    },
    decision: {
      [DC.id]: `${rowId}#d1`, [DC.questionRowId]: rowId, [DC.decisionUid]: 'd1', [DC.seq]: 1,
      [DC.learnerSeat]: dealer, [DC.dealer]: dealer, [DC.auctionJson]: JSON.stringify([]),
      [DC.bandsJson]: JSON.stringify(band), [DC.explanationJson]: JSON.stringify(narrative),
      [DC.promptJson]: JSON.stringify({ en: 'You are dealer. What do you open?', el: 'Τι ανοίγεις;' }),
      [DC.nextJson]: null, [DC.createdAt]: STAMP, [DC.updatedAt]: STAMP, user_id: SERVICE_STAMP
    }
  };
}

/** The filter combinations the client actually asks for, evenly represented. A bank that left one combo
 *  sparse would make a bounded 8-shard walk return nothing for it — a fixture artefact that reads exactly
 *  like the production case worth measuring, so the fixture is explicit instead: 48 combos, and a total
 *  near the live bank's size (4,151 published questions at the 2026-12-09 measurement) so rows-per-shard
 *  and therefore the walk's hit rate are production-shaped rather than 1/8 of it.
 *
 *  Every row requires NO convention card. That is deliberate, not an omission: a row that requires one is
 *  withheld by the CLIENT's own layer-1 admission when the profile does not play that agreement, and a
 *  bank where half the rows are withholdable turns a warm/buffer read into a rejection — which measures
 *  the client's admission rule (already covered by W5/W5b on the Greta side), not the selection. Card
 *  filtering is graded here through the relay's own filter arms (S1, and 5d in verify-bidding-store). */
const COMBOS = [];
for (const category of ENUMS.categories) {
  for (const difficulty of ENUMS.difficulties) {
    for (const system of ENUMS.bidding_systems) COMBOS.push({ category, difficulty, system, card: 'none' });
  }
}
const BANK_ROWS = COMBOS.length * 84;

const SCHEMA_JSON = {
  tables: {
    banks: 'bidding_question_banks', questions: 'bidding_questions',
    decisions: 'bidding_question_decisions', attempts: 'bidding_question_attempts'
  },
  columns: { owner: 'owner_user_id' },
  bank: { bank_uid: BANK.bank_uid, owner_user_id: OWNER_ID },
  enumerations: ENUMS,
  limits: {}
};

/** Assembled relay: mock vendor + shipped mount + loopback listener, with the CORS answer a browser
 *  gate needs (loopback only; the real relay answers its own trusted origins). */
async function buildRelay({ rows = 1152, latencyMs = 0, limits = {}, ownerAttempt = null } = {}) {
  const env = {
    CLUB_NCB_EMAIL: 'svc@example.invalid', CLUB_NCB_PASSWORD: 'not-a-real-secret',
    NCB_PROXY_BASE: 'http://127.0.0.1:9/ncb', NCB_INSTANCE: 'mock_instance',
    BIDDING_SERVICE_TOKEN: 'svc-token',
    BIDDING_NCB_SCHEMA_JSON: JSON.stringify({ ...SCHEMA_JSON, limits })
  };
  let clock = Date.UTC(2026, 11, 8, 12, 0, 0);
  const vendor = createMockVendor();
  const schema = readBiddingSchemaConfig(env);
  if (!schema.ok) throw new Error(`gate schema refused: ${schema.problems.join('; ')}`);
  const store = createBiddingNcbStore({ client: asClient(vendor), schema: schema.schema, now: () => clock });
  const service = createBiddingContentService({ store, schema: schema.schema, now: () => clock });
  const bankId = `${BANK.bank_uid}-${BANK.bank_version}`;
  vendor.seed('bidding_question_banks', [{
    id: bankId, owner_user_id: OWNER_ID, bank_uid: BANK.bank_uid, bank_version: BANK.bank_version,
    channel: 'published', contract_version: 2, digest_alg: 'sha256', content_digest: 'b'.repeat(64),
    item_count: rows, coverage_json: '{}', published_at: STAMP, created_at: STAMP, updated_at: STAMP,
    user_id: SERVICE_STAMP
  }]);
  for (let i = 0; i < rows; i += 1) {
    const combo = COMBOS[i % COMBOS.length];
    const { question, decision } = questionRows(schema.schema, bankId, i, {
      difficulty: combo.difficulty,
      category: combo.category,
      system: combo.system,
      card: combo.card
    });
    vendor.seed('bidding_questions', [question]);
    vendor.seed('bidding_question_decisions', [decision]);
  }
  // One learner with one ANSWERED row, so the absolute exposure window is live in the fixture and an
  // arm can prove the client list cannot defeat it.
  if (ownerAttempt) {
    vendor.seed('bidding_question_attempts', [{
      id: ownerAttempt.id, owner_user_id: ownerAttempt.owner, question_uid: ownerAttempt.uid, revision: 1,
      content_digest: `${ownerAttempt.uid.padEnd(64, '0').slice(0, 64)}`, decision_uid: 'd1',
      chosen_call: 'PASS', band: 'recommended', verdict: ownerAttempt.verdict ?? 'recommended',
      grading_authority: 'bank', answered_at: STAMP, created_at: STAMP, updated_at: STAMP,
      user_id: SERVICE_STAMP
    }]);
  }
  const authenticate = async (req) => {
    const named = eq(req.headers?.['x-test-user']);
    if (named !== '') return { ok: true, id: named, role: 'player' };
    const bearer = /^Bearer\s+(.+)$/i.exec(eq(req.headers?.authorization));
    if (bearer) return { ok: true, id: bearer[1], role: 'player' };
    return null;
  };
  const app = express();
  app.use(express.json());
  app.use((req, res, next) => {
    const origin = eq(req.headers.origin);
    if (origin !== '') {
      res.setHeader('access-control-allow-origin', origin);
      res.setHeader('access-control-allow-credentials', 'true');
      res.setHeader('access-control-allow-headers', eq(req.headers['access-control-request-headers']) || 'authorization,content-type');
      res.setHeader('access-control-allow-methods', 'GET,POST,OPTIONS');
      res.setHeader('vary', 'origin');
    }
    if (req.method === 'OPTIONS') return void res.sendStatus(204);
    // The artificial wide-area delay, applied to the served read only. The owner's production HAR
    // recorded ~1.3 s per served route; the client gate measures Start/Next against THIS, so the
    // number is a round trip, not a loopback answer.
    if (latencyMs > 0 && /^\/bidding\/(session|questions)/.test(req.path)) {
      const finish = res.json.bind(res);
      res.json = (body) => setTimeout(() => finish(body), latencyMs);
    }
    return next();
  });
  app.use(createBiddingRouter({ store, service, authenticate, env, schema: schema.schema }));
  app.get('/__lab/state', (req, res) => res.json({
    rows: vendor.rows('bidding_questions').length, reads: vendor.log.reads,
    shardReads: vendor.log.sessionReads, unbounded: vendor.log.unbounded,
    pool: vendor.rows('bidding_questions').map((row) => ({ uid: row.question_uid, shard: row.select_shard, category: row.categories_csv }))
  }));
  app.get('/__lab/attempt', (req, res) => {
    // Lab-only: file an attempt with a back-dated stamp, so an arm can open the absolute window.
    const AC = schema.schema.attemptColumns;
    const row = vendor.rows('bidding_question_attempts').find((r) => String(r[AC.id]) === eq(req.query.id));
    if (!row) return res.status(404).json({ error: 'no such attempt' });
    row[AC.answeredAt] = eq(req.query.answeredAt) || STAMP;
    res.json({ ok: true });
  });
  const server = await new Promise((resolve) => {
    const listener = app.listen(Number(argv.port) || 0, '127.0.0.1', () => resolve(listener));
  });
  const port = server.address().port;
  const call = (method, url, { token = null, session = null, body = null } = {}) => new Promise((resolve) => {
    const payload = body == null ? null : JSON.stringify(body);
    const req = http.request({
      host: '127.0.0.1', port, method, path: url, agent: false,
      headers: {
        connection: 'close',
        ...(payload ? { 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(payload)) } : {}),
        ...(token ? { 'x-bidding-service-token': token } : {}),
        ...(session ? { 'x-test-user': session } : {})
      }
    }, (res) => {
      let text = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => { text += chunk; });
      res.on('end', () => { try { resolve({ status: res.statusCode, json: JSON.parse(text) }); } catch { resolve({ status: res.statusCode, json: null, text }); } });
    });
    req.on('error', (error) => resolve({ status: 0, json: null, text: String(error?.name) }));
    if (payload) req.write(payload);
    req.end();
  });
  return { port, base: `http://127.0.0.1:${port}`, call, vendor, clock: () => clock, close: () => new Promise((r) => { try { server.closeAllConnections?.(); } catch { /* older node */ } server.close(() => r()); }) };
}

// ── serve mode: the loopback relay the browser gate measures against ────────
if (argv.serve) {
  const relay = await buildRelay({ rows: Number(argv.rows) || BANK_ROWS, latencyMs: Number(argv.latency) || 0 });
  console.log(`RELAY-READY ${relay.base} rows=${relay.vendor.rows('bidding_questions').length} latency=${Number(argv.latency) || 0}`);
  process.on('SIGTERM', () => { void relay.close().then(() => process.exit(0)); });
  process.on('SIGINT', () => { void relay.close().then(() => process.exit(0)); });
  // Stay up until the parent kills us.
  await new Promise(() => {});
  process.exit(0);
}

// ── arms ────────────────────────────────────────────────────────────────────
let passed = 0;
const failures = [];
async function arm(id, claim, check) {
  let ok = false; let detail = '';
  try {
    const outcome = await check();
    if (outcome === true) ok = true;
    else if (typeof outcome === 'string') detail = outcome;
    else if (outcome && typeof outcome === 'object') detail = outcome.detail || JSON.stringify(outcome);
  } catch (error) { detail = `threw ${error?.name}: ${String(error?.message).slice(0, 240)}`; }
  if (ok) passed += 1; else failures.push(`  FAILED: ${id} — ${claim}${detail ? ` (${detail})` : ''}`);
  console.log(`${ok ? 'PASS' : 'FAIL'} ${id} ${claim}${ok || !detail ? '' : `\n       -> ${detail}`}`);
}
const one = (json) => json?.data?.items?.[0] || null;
const uids = (json) => (json?.data?.items || []).map((row) => row.question_uid);
const SEEDS = Array.from({ length: 40 }, (_, i) => `sess-${i + 1}`);
const RECENT = (list) => `recent=${list.join(',')}`;

const relay = await buildRelay({ rows: BANK_ROWS, limits: {} });
// A three-row bank spread over the default 64 shards is a fixture where almost every shard is empty, so
// an 8-read walk cannot reach the rows that matter. These two worlds shrink the shard space, which is
// what `limits.shard_count` exists for (the sibling gate does the same at 12a–12k).
const tiny = await buildRelay({ rows: 3, limits: { shard_count: 4 } });
const narrow = await buildRelay({ rows: BANK_ROWS, limits: { recent_list_max: 8 } });
const windowed = await buildRelay({ rows: 4, limits: { shard_count: 4 }, ownerAttempt: { id: 'at-abs-1', owner: 'learner_a', uid: 'bs-000001', verdict: 'reviewable' } });
await windowed.call('GET', `/__lab/attempt?id=at-abs-1&answeredAt=${encodeURIComponent(new Date(windowed.clock()).toISOString().slice(0, 19).replace('T', ' '))}`);

// ── requirement 3 + 7: one eligible board, and not one wasted browser rejection ──
await arm('S1', 'a seeded limit=1 read returns EXACTLY ONE item, drawn from the filtered pool', async () => {
  const res = await relay.call('GET', '/bidding/session?limit=1&seed=sess-1&category=opening&difficulty=easy', { session: 'learner_a' });
  const items = res.json?.data?.items || [];
  if (res.status !== 200) return `status ${res.status} ${JSON.stringify(res.json).slice(0, 160)}`;
  if (items.length !== 1) return `items=${items.length}`;
  const row = items[0];
  return row.categories.includes('opening') && row.difficulty === 'easy'
    ? true : `served ${row.question_uid} outside the filters (${row.categories.join('.')}|${row.difficulty})`;
});

await arm('S2', 'the recency ledger is honoured SERVER-SIDE: ONE request yields an unseen board (the P0 defect)', async () => {
  const pool = (await relay.call('GET', '/__lab/state')).json.pool;
  // The shape of the owner's populated ledger: the last 24 boards this profile displayed, oldest first,
  // against a pool that still holds hundreds of rows he has not seen.
  const shown = pool.slice(-24).map((r) => r.uid);
  const res = await relay.call('GET', `/bidding/session?limit=1&seed=sess-9&${RECENT(shown)}`, { session: 'learner_a' });
  const row = one(res.json);
  if (!row) return `no item served: ${JSON.stringify(res.json).slice(0, 200)}`;
  if (shown.includes(row.question_uid)) return `the relay re-served a board in the ledger (${row.question_uid})`;
  if (row.repeat === true) return 'an unseen board existed and the relay still answered with a repeat';
  // The client's round trip is one HTTP request; the shard reads inside it are the relay's own bounded
  // budget, which the sibling gate already pins (4b/4h). Naming the number keeps this arm falsifiable if
  // the budget is ever widened past what the deployment config allows.
  const reads = res.json.data.page.reads;
  return reads >= 1 && reads <= 8 ? true : `the exclusion cost ${reads} shard reads, outside the configured 8`;
});

await arm('S3', 'every uid named in `recent` is absent from what is served while fresh content exists', async () => {
  const pool = (await relay.call('GET', '/__lab/state')).json.pool;
  const shown = pool.map((r) => r.uid).slice(0, 40);
  const res = await relay.call('GET', `/bidding/session?limit=20&seed=sess-3&${RECENT(shown)}`, { session: 'learner_a' });
  const served = uids(res.json);
  const clash = served.filter((uid) => shown.includes(uid));
  return clash.length === 0 ? true : `served ledger uids ${clash.slice(0, 5).join(',')}`;
});

await arm('S4', 'the newest entry of the ledger is never the answer (no immediate repetition)', async () => {
  for (const seed of SEEDS.slice(0, 12)) {
    const res = await relay.call('GET', `/bidding/session?limit=1&seed=${seed}&${RECENT(['bs-000005', 'bs-000006', 'bs-000007'])}`, { session: 'learner_a' });
    const row = one(res.json);
    if (row && row.question_uid === 'bs-000007') return `seed ${seed} served the board shown last`;
    if (row && row.repeat === true) return `seed ${seed} fell back to a repeat while two other uids were excluded of 120`;
  }
  return true;
});

// ── requirement 1: the ENTIRE eligible pool, not a fixed head ──
await arm('S5', 'unseeded selection is unchanged: the head for a filter set is the same deterministic row every time', async () => {
  const heads = [];
  for (let i = 0; i < 3; i += 1) {
    const res = await relay.call('GET', '/bidding/session?limit=1&category=opening', { session: 'learner_a' });
    heads.push(one(res.json)?.question_uid);
  }
  return heads[0] && heads.every((uid) => uid === heads[0]) ? true : `unseeded heads differed: ${heads.join(',')}`;
});

await arm('S6', 'different session seeds receive different first boards across the eligible pool', async () => {
  const heads = new Set();
  for (const seed of SEEDS) {
    const res = await relay.call('GET', `/bidding/session?limit=1&seed=${seed}`, { session: 'learner_a' });
    const row = one(res.json);
    if (!row) return `seed ${seed} served nothing: ${JSON.stringify(res.json).slice(0, 160)}`;
    heads.add(row.question_uid);
  }
  return heads.size >= 20 ? true : `only ${heads.size} distinct first boards across ${SEEDS.length} seeds`;
});

await arm('S7', 'seeded reach spans the whole shard range, not the first shards forever (pool-wide, not window-wide)', async () => {
  const pool = (await relay.call('GET', '/__lab/state')).json.pool;
  const shardOf = new Map(pool.map((r) => [r.uid, Number(r.shard)]));
  const seen = new Set();
  for (const seed of SEEDS) {
    const res = await relay.call('GET', `/bidding/session?limit=1&seed=${seed}`, { session: 'learner_a' });
    for (const uid of uids(res.json)) seen.add(shardOf.get(uid));
  }
  const low = [...seen].filter((s) => s < 8).length;
  return seen.size >= 12 && low < seen.size ? true : `visited ${seen.size} shards, ${low} of them the first eight only`;
});

await arm('S8', 'within one seed the walk still never repeats a row across pages, and stays inside the read budget', async () => {
  let cursor = null; const all = []; const readTotals = [];
  for (let page = 0; page < 6; page += 1) {
    const url = `/bidding/session?limit=5&seed=sess-7${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`;
    const res = await relay.call('GET', url, { session: 'learner_a' });
    const batch = uids(res.json);
    all.push(...batch);
    readTotals.push(res.json?.data?.page?.reads ?? -1);
    cursor = res.json?.data?.nextCursor || null;
    if (!cursor) break;
  }
  const dupes = all.filter((uid, i) => all.indexOf(uid) !== i);
  return all.length >= 20 && dupes.length === 0 && readTotals.every((n) => n >= 1 && n <= 8)
    ? true : `${all.length} rows, ${dupes.length} repeats, per-page shard reads ${readTotals.join(',')}`;
});

await arm('S9', 'a seeded cursor refuses to resume under a different seed (no silent order switch mid-session)', async () => {
  const first = await relay.call('GET', '/bidding/session?limit=5&seed=sess-11', { session: 'learner_a' });
  const cursor = first.json?.data?.nextCursor;
  if (!cursor) return 'no cursor issued for a filled page';
  const clash = await relay.call('GET', `/bidding/session?limit=5&seed=sess-12&cursor=${encodeURIComponent(cursor)}`, { session: 'learner_a' });
  return clash.status === 400 && clash.json?.error === 'cursor_filter_mismatch'
    ? true : `status ${clash.status} ${JSON.stringify(clash.json).slice(0, 140)}`;
});

// ── requirement 5 + 8: nothing that guarded this route stops guarding it ──
await arm('S10', 'strict admission survives seeding: draft/needs_review/withdrawn rows are never served under any seed', async () => {
  const extra = await buildRelay({ rows: BANK_ROWS, limits: {} });
  const QC = SCHEMA_JSON.tables.questions;
  const targets = extra.vendor.rows(QC).slice(0, 12);
  targets.forEach((row, i) => { row.status = ['draft', 'needs_review', 'withdrawn'][i % 3]; row.active_slot = null; });
  const seen = new Set();
  for (const seed of SEEDS.slice(0, 10)) {
    const res = await extra.call('GET', `/bidding/session?limit=20&seed=${seed}`, { session: 'learner_a' });
    for (const uid of uids(res.json)) seen.add(uid);
  }
  const leaked = targets.filter((row) => seen.has(row.question_uid));
  await extra.close();
  return leaked.length === 0 ? true : `served ${leaked.length} unpublished rows`;
});

await arm('S11', 'the absolute exposure window beats the client list: naming a just-answered uid cannot buy it back', async () => {
  const pool = (await windowed.call('GET', '/__lab/state')).json.pool;
  // Every row in the bank is named in `recent`, so the only thing left to serve is the card the learner
  // ANSWERED inside the window. If the shown list could reach it, this is where it would appear.
  const res = await windowed.call('GET', `/bidding/session?limit=4&seed=sess-1&avoid_minutes=1440&${RECENT(pool.map((r) => r.uid))}`, { session: 'learner_a' });
  const served = uids(res.json);
  const sel = res.json?.data?.selection || {};
  if (served.includes('bs-000001')) return `the relay served the card answered inside the window: ${served.join(',')}`;
  return (served.length === 3 && sel.avoided >= 1 && (sel.recentHeldBackRows ?? -1) >= 1 && sel.repeatServed === 3)
    ? true : `served=${served.join(',')} sel=${JSON.stringify(sel)}`;
});

await arm('S12', 'an unknown selection parameter is still refused by name (the allow-list did not widen past seed/recent)', async () => {
  const res = await relay.call('GET', '/bidding/session?limit=1&shuffle=1&random=7&offset=20', { session: 'learner_a' });
  return res.status === 400 && /query\.shuffle/.test(res.json?.detail || '') && /query\.random/.test(res.json?.detail || '')
    ? true : `status ${res.status} ${JSON.stringify(res.json).slice(0, 160)}`;
});

await arm('S13', 'a malformed seed is a named 400; a non-uid token inside `recent` is dropped and counted, not refused', async () => {
  const bad = await relay.call('GET', '/bidding/session?limit=1&seed=nonsense%20token%20with%20spaces', { session: 'learner_a' });
  const ok = await relay.call('GET', '/bidding/session?limit=1&seed=sess-2&recent=not%20a%20uid,bs-000002', { session: 'learner_a' });
  const sel = ok.json?.data?.selection || {};
  return (bad.status === 400 && bad.json?.error === 'invalid_seed' && ok.status === 200 && sel.recentMalformed === 1 && sel.recentConsulted === 1)
    ? true : `bad=${bad.status}/${bad.json?.error} ok=${ok.status}/${JSON.stringify(sel)}`;
});

await arm('S14', 'an over-long ledger is CLAMPED at the newest entries and the cut is reported, never silently honoured', async () => {
  const pool = (await narrow.call('GET', '/__lab/state')).json.pool;
  // Forty names against a ceiling of eight. Not the whole bank: a 4,000-uid query string is a 48 KB URL,
  // which the transport refuses before the route ever sees it — a real limit worth stating, and the
  // reason the client trims to `RECENT_WIRE_LIMIT` (60) rather than shipping its entire ledger.
  const long = pool.slice(0, 40).map((r) => r.uid);
  const res = await narrow.call('GET', `/bidding/session?limit=1&seed=sess-5&${RECENT(long)}`, { session: 'learner_a' });
  const sel = res.json?.data?.selection || {};
  const lastEight = long.slice(-8);
  const served = one(res.json)?.question_uid;
  return (sel.recentConsulted === 8 && sel.recentDropped === long.length - 8 && (!served || !lastEight.includes(served)))
    ? true : `consulted=${sel.recentConsulted} dropped=${sel.recentDropped} served=${served}`;
});

await arm('S15', 'an existing caller (no seed, no recent) resumes a PRE-change cursor format unchanged', async () => {
  // A cursor built the way the pre-2026-12-09 relay built it: shard 0, ordinal 5, unseeded signature.
  const filters = { difficulties: [], categories: [], biddingSystems: [], conventionCards: [] };
  const legacy = buildCursor({ shard: 0, ordinal: 5, signature: filterSignature(filters) });
  const res = await relay.call('GET', `/bidding/session?limit=10&cursor=${encodeURIComponent(legacy)}`, { session: 'learner_a' });
  if (res.status !== 200) return `legacy cursor refused: ${res.status} ${JSON.stringify(res.json).slice(0, 160)}`;
  const unseeded = uids(res.json);
  const again = uids((await relay.call('GET', `/bidding/session?limit=10&cursor=${encodeURIComponent(legacy)}`, { session: 'learner_a' })).json);
  return unseeded.length === 10 && unseeded.join() === again.join() ? true : 'legacy resume is not reproducible';
});

// ── requirement 4: genuine exhaustion, and the labelled fallback ──
await arm('S16', 'a pool the learner has seen THROUGHOUT delivers the LEAST recently shown board, labelled, in one read', async () => {
  const pool = (await tiny.call('GET', '/__lab/state')).json.pool;
  const shown = pool.map((r) => r.uid);                 // oldest first, exactly like practiceRecency
  const res = await tiny.call('GET', `/bidding/session?limit=1&seed=sess-4&${RECENT(shown)}`, { session: 'learner_a' });
  const row = one(res.json);
  const data = res.json?.data || {};
  const served = row;
  if (!served) return `nothing delivered: ${JSON.stringify(data).slice(0, 220)}`;
  if (served.question_uid !== shown[0]) return `served ${served.question_uid}, expected the oldest shown ${shown[0]}`;
  if (served.repeat !== true) return 'the repeat was not labelled';
  if (data.page?.repeatServed !== 1 || data.page?.exhausted !== true) return `report wrong: ${JSON.stringify(data.page)}`;
  const httpReads = 1;                                  // the learner waited on ONE request; the shard
  const shardReads = data.page?.reads ?? 0;             // budget underneath it stays inside the ceiling
  return shardReads >= 1 && shardReads <= 8 ? true : `${shardReads} shard reads for ${httpReads} round trip`;
});

await arm('S17', 'a filter set with NOTHING behind it is still the empty-selection class, not a repeat and not an outage', async () => {
  // Every fixture row requires no convention card, so this vocabulary-valid filter matches nothing —
  // the genuine-empty case, which must never be dressed up as a repeat or as an outage.
  const res = await tiny.call('GET', '/bidding/session?limit=1&seed=sess-4&convention_card=one_nt_forcing', { session: 'learner_a' });
  const data = res.json?.data || {};
  return (res.status === 200 && (data.items || []).length === 0 && data.page?.exhausted === true && (data.selection?.repeatServed ?? 0) === 0)
    ? true : `status ${res.status} ${JSON.stringify({ items: (data.items || []).length, page: data.page, sel: data.selection })}`;
});

await arm('S18', 'naming a uid in `recent` only ever EXCLUDES: the windowed card stays unserved and the rest still deliver in one request', async () => {
  const res = await windowed.call('GET', `/bidding/session?limit=4&seed=sess-4&avoid_minutes=1440&${RECENT(['no-such-uid'])}`, { session: 'learner_a' });
  const data = res.json?.data || {};
  const sel = data.selection || {};
  const served = uids(res.json);
  // A token that is not in the bank cannot suppress anything: the page must still hold the three rows
  // that are neither published-blocked nor inside the learner's own exposure window.
  if (served.includes('bs-000001')) return `the card answered inside the window was served anyway: ${served.join(',')}`;
  return (served.length === 3 && sel.avoided === 1 && sel.recentConsulted === 1 && sel.recentMalformed === 0 && (data.page?.repeatServed ?? 0) === 0)
    ? true : `items=${served.join(',')} contentErrors=${JSON.stringify(data.contentErrors || null)} sel=${JSON.stringify(sel)} page=${JSON.stringify(data.page)}`;
});

await arm('S22', 'a SHORT page still carries a cursor that moves the walk forward (no dead end on windowSpent)', async () => {
  // 1,152 rows over 64 shards, and a combo narrow enough (24 rows) that eight reads cannot satisfy a
  // 50-row page: exactly the state where "exhausted, no cursor" strands a caller re-issuing its own head
  // request.
  const Q = '/bidding/session?limit=50&seed=sess-22&category=full_auction&difficulty=easy&bidding_system=sayc';
  const first = await relay.call('GET', Q, { session: 'learner_a' });
  const data = first.json?.data || {};
  if (!(data.items || []).length) return `the fixture served nothing at all: ${JSON.stringify(data.page)}`;
  if (data.page?.exhausted !== true) return `the fixture did not produce a short page (items=${(data.items || []).length})`;
  if (data.page?.windowSpent !== true) return `short page not reported as a spent window: ${JSON.stringify(data.page)}`;
  if (!data.nextCursor) return 'a short page with shards remaining issued no cursor — the caller cannot advance';
  const again = await relay.call('GET', `${Q}&cursor=${encodeURIComponent(data.nextCursor)}`, { session: 'learner_a' });
  const overlap = (again.json?.data?.items || []).map((r) => r.question_uid).filter((uid) => (data.items || []).map((r) => r.question_uid).includes(uid));
  return overlap.length === 0 && (again.json?.data?.items || []).length > 0
    ? true : `resumed page overlapped on ${overlap.length} row(s) or served nothing: ${JSON.stringify(again.json?.data?.page || again.json)}`;
});

await arm('S23', 'when the walk really has seen every shard, it stops issuing a cursor (the spent pool is terminal)', async () => {
  // tiny: 3 rows, shard_count 4, so eight reads cover the whole shard space. A filter that matches
  // nothing must be terminal, not resumable forever.
  const res = await tiny.call('GET', '/bidding/session?limit=5&seed=sess-23&convention_card=one_nt_forcing', { session: 'learner_a' });
  const data = res.json?.data || {};
  return (data.nextCursor === null && data.page?.poolSeenEntirely === true && data.page?.windowSpent === false)
    ? true : `cursor=${JSON.stringify(data.nextCursor)} page=${JSON.stringify(data.page)}`;
});

await arm('S24', 'a page that is still EMPTY keeps walking (bounded by max_fill_reads) instead of answering nothing', async () => {
  // max_scan_reads forced to 1: one shard read cannot satisfy a filtered `limit=1` request most of the
  // time, which is the false-empty shape the browser's warm path hit. The fill budget must carry it.
  const thin = await buildRelay({ rows: BANK_ROWS, limits: { max_scan_reads: 1, max_fill_reads: 24 } });
  const delivered = []; const readCounts = [];
  for (let i = 0; i < 8; i += 1) {
    const res = await thin.call('GET', `/bidding/session?limit=1&seed=sess-24-${i}&category=rebid&difficulty=medium&bidding_system=precision`, { session: 'learner_a' });
    const data = res.json?.data || {};
    delivered.push((data.items || []).length);
    readCounts.push(data.page?.reads ?? -1);
  }
  const filled = delivered.filter((n) => n === 1).length;
  const bounded = readCounts.every((n) => n >= 1 && n <= 24);
  await thin.close();
  return filled === 8 && bounded && readCounts.some((n) => n > 1)
    ? true : `delivered ${filled}/8, shard reads ${readCounts.join(',')} — a one-read budget alone cannot fill these, so walking past it is the claim`;
});

// ── purity of the new primitives, graded directly (no transport) ────────────
await arm('S19', 'normaliseSeed/normaliseRecent are total: empty, oversized, duplicated and hostile input all answered', () => {
  const cases = [
    [normaliseSeed(''), (r) => r.seed === null && !r.error],
    [normaliseSeed('x'.repeat(33)), (r) => r.seed === null && r.error === 'invalid_seed'],
    [normaliseRecent('', 5), (r) => r.uids.length === 0 && r.malformed === 0],
    [normaliseRecent('a,a,b,,!!', 5), (r) => r.uids.join() === 'a,b' && r.malformed === 1],
    [normaliseRecent(Array.from({ length: 20 }, (_, i) => `u${i}`).join(','), 5), (r) => r.uids.join() === 'u15,u16,u17,u18,u19' && r.dropped === 15]
  ];
  for (const [got, test] of cases) if (!test(got)) return `wrong: ${JSON.stringify(got)}`;
  return true;
});

/* A PRODUCTION-SHAPED servable row: a row the published bank serves carries active_slot equal to its
   * own question_uid, a published_at stamp and no withdrawn_at — read off live NCB on 2026-12-10. The
   * inline literals below omitted all three, so under the 2026-12-10 active-revision gate every tier
   * came back empty and S20/S21 were passing on nothing (S21 threw outright). Section 17 of
   * verify-bidding-store.mjs is where the RETIRED shape is proven refused on purpose. */
const liveRow = (o) => ({
  bank_id: 'bm-x', convention_card: 'none', withdrawn_at: null,
  published_at: '2026-12-06T22:03:54.000Z', ...o,
  active_slot: o.active_slot === undefined ? o.question_uid : o.active_slot
});

await arm('S20', 'shardOrder is a permutation (unseeded = identity) and orderShard tiers are disjoint', () => {
  const perm = shardOrder(64, 'sess-1');
  if (new Set(perm).size !== 64 || perm.some((v, i) => v < 0 || v > 63)) return 'not a permutation';
  if (shardOrder(64, null).join() !== Array.from({ length: 64 }, (_, i) => i).join()) return 'unseeded order changed';
  const rows = ['a', 'b', 'c', 'd'].map((uid) => liveRow({ question_uid: uid, status: 'validated', categories_csv: 'opening', difficulty: 'easy', bidding_system: 'sayc', revision: 1, id: uid }));
  const out = orderShard(rows, {
    bankChannel: 'published', avoid: new Set(['a']), recent: new Set(['b']), classes: {}, seed: 's', filters: null, categories: ENUMS.categories
  });
  const all = [...out.ordered, ...out.deferred, ...out.heldBack].map((e) => e.row.question_uid);
  // gateRejected must be 0, or the tiers are empty for the wrong reason and the arm proves nothing
  return out.ordered.length === 2 && out.deferred.length === 1 && out.heldBack.length === 1
    && new Set(all).size === 4 && out.gateRejected === 0
    ? true : `tiers wrong: ${JSON.stringify({ o: out.ordered.length, d: out.deferred.length, h: out.heldBack.length, rejected: out.gateRejected })}`;
});

await arm('S21', 'the seeded key is stable per (seed,uid), differs per seed, and is zero when unseeded', async () => {
  const pool = (await relay.call('GET', '/__lab/state')).json.pool;
  const u = pool[0].uid;
  const a = normaliseSeed('sess-1').seed;
  const rows = [liveRow({ question_uid: u, status: 'validated', categories_csv: 'opening', difficulty: 'easy', bidding_system: 'sayc', revision: 1, id: 'x' })];
  const rank = (seed) => JSON.stringify(orderShard(rows, { bankChannel: 'published', avoid: new Set(), recent: new Set(), classes: {}, seed, filters: null, categories: ENUMS.categories }).ordered[0].rank);
  return rank(a) === rank(a) && rank('sess-2') !== rank(a) && Number(rank(null).match(/"shuffle":(\d+)/)[1]) === 0
    ? true : `seeded rank unstable: ${rank(a)} / ${rank('sess-2')} / ${rank(null)}`;
});

await relay.close(); await tiny.close(); await narrow.close(); await windowed.close();

console.log(`\narms executed: ${passed + failures.length}  passed: ${passed}  failed: ${failures.length}`);
if (failures.length) { console.log(failures.join('\n')); process.exitCode = 1; }
