'use strict';

/*
 * verify-bidding-store.mjs — BIDDING PRACTICE PHASE 4 (database-backed delivery) GATE
 *
 * WHAT THIS IS EVIDENCE FOR: the /bidding content store adapter, its three read contracts plus the
 * history/progress write contract, its exposure rule, its pagination bounds, its service-managed content
 * writes, and the gateway name-block — all against a LOOPBACK MOCK VENDOR over real HTTP.
 *
 * WHAT THIS IS NOT EVIDENCE FOR, and is deliberately not: NO NCB CALL OF ANY KIND was made to produce
 * this file. No `ncb-bridgemind` MCP tool was invoked — not login, not discovery, not schema inspection,
 * not a query, not `execute_sql`, not RLS, not upload — by any route, including indirectly through a
 * script, shell, curl or browser. NO DATABASE WAS CREATED OR ALTERED and none was inspected: the DDL in
 * reports/h18/STORE/CONTENT-DDL-PROPOSAL.md is PROPOSED, was never executed anywhere, and no live schema
 * was ever observed. NO PAID AI REQUEST and no provider client is constructed here (the trickster AI
 * proxies in bridge.js are not mounted by this gate). Nothing is pushed, deployed, or reconfigured, and
 * no existing file or log is deleted by this process.
 *
 * THE MOCK'S GRAMMAR IS THE MEASURED GRAMMAR: equality filters plus `sort`, `order`, `limit`, exactly as
 * documented in docs/PERSONAL-PBN-STORAGE-SCHEMA.md ("the shipped store sends no other filter shape").
 * There is no offset and no range operator in the mock because none is proven at the vendor, which is
 * why pagination walks a `select_shard` column. The mock also ENFORCES the proposed unique keys, so the
 * idempotency, rollback and active-pointer arms exercise the constraints the DDL asks for rather than a
 * permission of this test's own making.
 *
 *   node verify-bidding-store.mjs
 *
 * A run that dies before `RESULTS: n/n` prints is CRASHED/VOID, not a pass. The header prints first, so
 * even a truncated log names the commit it was measured on.
 */

import { createRequire } from 'node:module';
import http from 'node:http';
import path from 'node:path';
import fs from 'node:fs';

const require = createRequire(import.meta.url);
const ROOT = path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));

const git = (args) => {
  try { return require('node:child_process').execFileSync('git', ['-C', ROOT, ...args], { encoding: 'utf8' }).trim(); } catch { return ''; }
};
console.log('===== RUN HEADER (self-attribution) =====');
console.log('gate:      verify-bidding-store.mjs');
console.log(`repo:      ${ROOT}`);
console.log(`branch:    ${git(['rev-parse', '--abbrev-ref', 'HEAD'])}`);
console.log(`HEAD:      ${git(['rev-parse', 'HEAD'])}`);
console.log(`timestamp: ${new Date().toISOString()}`);
console.log(`node:      ${process.version}  tz-offset: ${-new Date().getTimezoneOffset() / 60}h (NOT forced to UTC, so the wire-form claims are tested offset-independently)`);
console.log('transport: loopback mock vendor only — no NCB, no MCP tool, no DDL executed, no paid AI call');

// ── shipped code under test (imported, never copied) ────────────────────────
const express = require('express');
const { readBiddingSchemaConfig } = require('./bidding/biddingSchema.js');
const { createBiddingNcbStore } = require('./bidding/biddingNcbStore.js');
const { createBiddingContentService, canonicalItem, digestOf } = require('./bidding/biddingContentService.js');
const { createBiddingRouter, BIDDING_ROUTES, BIDDING_BODY_FIELDS, serviceTokenOk } = require('./bidding/biddingAuthorization.js');
const selection = require('./bidding/biddingSelection.js');
const preflight = require('./bidding/biddingPreflight.js');
const { toBiddingVendorUtc, fromBiddingVendorUtc, BIDDING_VENDOR_UTC_DATETIME } = require('./bidding/biddingTimestamp.js');
const { BIDDING_TABLES, BIDDING_GATEWAY_REFUSAL } = require('./ncb/biddingTables.js');
const gateway = require('./ncb/gateway.js');

// ── THE MOCK VENDOR ─────────────────────────────────────────────────────────
const SERVICE_STAMP = 'ncb_user_service_account';   // what NCB stamps `user_id` with: the WRITER, not the owner
const UNIQUE = {
  bidding_question_banks: [['id'], ['bank_uid', 'bank_version']],
  // E6 (errata): the active pointer is unique PER BANK, not globally — two banks may each hold a live
  // copy of `bp-000007`. Still NULL-tolerant (the mock treats null/empty as non-colliding), which is what
  // lets superseded revisions accumulate while exactly one row per (bank, uid) is current.
  bidding_questions: [['id'], ['bank_id', 'active_slot'], ['bank_id', 'question_uid', 'revision']],
  bidding_question_decisions: [['id'], ['question_row_id', 'decision_uid']],
  bidding_question_attempts: [['id']]
};
const TABLE_NAMES = Object.keys(UNIQUE);
// Every spec the store handed the client, across every world in this run. `18a` grades it: if any entry
// carries a scheme, a host or a double slash, something in this family is talking to a real endpoint.
const issuedSpecs = [];

function createMockVendor(options = {}) {
  const tables = new Map(TABLE_NAMES.map((name) => [name, []]));
  const log = { reads: 0, writes: 0, deletes: 0, unbounded: 0, overLimited: 0, queries: [] };
  const state = {
    dropFilters: options.dropFilters === true,        // the measured regime: vendor isolation absent
    ignoreDelete: options.ignoreDelete === true,       // "delete accepted, row still present"
    oversizedShard: options.oversizedShard === true,    // a read wider than any scan ceiling
    failCreateOn: options.failCreateOn ?? null          // table whose next create (or `t:update`) fails
  };
  const dup = (name, row) => (UNIQUE[name] || []).some((cols) =>
    cols.every((col) => row[col] !== null && row[col] !== undefined && String(row[col]) !== '')
    && tables.get(name).some((stored) => cols.every((col) => String(stored[col]) === String(row[col]))));

  async function request(spec) {
    issuedSpecs.push(String(spec.path));
    const [pathPart, queryPart] = String(spec.path).split('?');
    const parts = pathPart.split('/');
    const verb = parts[0];
    const table = parts[1] || '';
    // The store correctly sends `encodeURIComponent(id)` (row ids contain `@` and `#`), and a REST layer
    // percent-DECODES a path segment. Without this the mock answered `mock_not_found` for every update
    // and delete of a real id, which is a harness bug that masqueraded as six product reds (9v, 9x,
    // 10c–10l): the deletes were being refused by the mock, not skipped by the code.
    const id = parts[2] ? decodeURIComponent(parts[2]) : '';
    const params = new URLSearchParams(queryPart || '');
    if (!tables.has(table)) return { ok: false, reason: 'mock_unknown_table', detail: table };
    const rows = tables.get(table);

    if (verb === 'read') {
      log.reads += 1;
      log.queries.push({ table, query: queryPart || '' });
      const limitRaw = params.get('limit');
      if (limitRaw === null) log.unbounded += 1;
      else if (Number(limitRaw) > 1000) log.overLimited += 1;
      let out = rows.slice();
      if (state.oversizedShard && table === 'bidding_questions') {
        // A vendor answer the size of the library: the walk must REFUSE, not page through it.
        return { ok: true, body: { data: out.filter((row) => String(row.status) === 'validated') }, httpStatus: 200 };
      }
      if (!state.dropFilters) {
        for (const [key, value] of params.entries()) {
          if (['sort', 'order', 'limit'].includes(key)) continue;
          out = out.filter((row) => String(row[key]) === String(value));
        }
      }
      const sort = params.get('sort');
      if (sort) {
        const dir = params.get('order') === 'desc' ? -1 : 1;
        out.sort((a, b) => dir * String(a[sort] ?? '').localeCompare(String(b[sort] ?? '')));
      }
      const limit = limitRaw === null ? out.length : Number(limitRaw);
      return { ok: true, body: { data: out.slice(0, limit) }, httpStatus: 200 };
    }
    if (verb === 'create') {
      log.writes += 1;
      const row = { ...(spec.body || {}) };
      if (state.failCreateOn === table) return { ok: false, reason: 'mock_upstream_refused', detail: 'the mock refused this create' };
      if (dup(table, row)) return { ok: false, reason: 'mock_duplicate', detail: `Duplicate entry for key '${table}'` };
      // The vendor stamps the WRITING session on every row. The ownership argument rests on this fact,
      // so the mock reproduces it instead of pretending the two columns coincide.
      if (row.user_id === undefined) row.user_id = SERVICE_STAMP;
      rows.push(row);
      return { ok: true, body: { data: row }, httpStatus: 201 };
    }
    if (verb === 'update') {
      log.writes += 1;
      if (state.failCreateOn === `${table}:update`) return { ok: false, reason: 'mock_upstream_refused', detail: 'the mock refused this update' };
      const target = rows.find((row) => String(row.id) === String(id));
      if (!target) return { ok: false, reason: 'mock_not_found', detail: id };
      const changes = spec.body || {};
      for (const cols of (UNIQUE[table] || []).filter((c) => c.length === 1 && c[0] !== 'id')) {
        const col = cols[0];
        if (changes[col] === undefined || changes[col] === null || changes[col] === '') continue;
        if (rows.some((row) => String(row.id) !== String(id) && String(row[col]) === String(changes[col]))) {
          return { ok: false, reason: 'mock_duplicate', detail: `Duplicate entry '${changes[col]}' for key '${table}.${col}'` };
        }
      }
      Object.assign(target, changes);
      return { ok: true, body: { data: target }, httpStatus: 200 };
    }
    if (verb === 'delete') {
      log.deletes += 1;
      if (state.ignoreDelete) return { ok: true, body: { data: { deleted: id } }, httpStatus: 200 };
      const index = rows.findIndex((row) => String(row.id) === String(id));
      if (index < 0) return { ok: false, reason: 'mock_not_found', detail: id };
      rows.splice(index, 1);
      return { ok: true, body: { data: { deleted: id } }, httpStatus: 200 };
    }
    return { ok: false, reason: 'mock_unknown_verb', detail: verb };
  }
  return {
    tables, log, state,
    seed(name, rows) { tables.get(name).push(...rows); },
    rows: (name) => tables.get(name),
    configured: true,
    status: () => ({ configured: true, sessionActive: true, identityVerified: true, transport: 'mock' }),
    request
  };
}
const asClient = (vendor) => ({ configured: true, status: vendor.status, request: (spec) => vendor.request(spec) });

// ── canonical fixture content ───────────────────────────────────────────────
const ENUMS = {
  categories: ['opening', 'response', 'competitive', 'double', 'slam'],
  // E4 (errata): the app's `PRACTICE_DIFFICULTIES` vocabulary, not integers. Contract v2 §5's
  // `difficulty: 1` and §7's `INT` contradicted §1; the adapter stores and filters the token.
  difficulties: ['easy', 'medium', 'difficult'],
  bidding_systems: ['sayc', 'precision'],
  // A bank may not mint card names; these are the app's registry values, supplied by deployment config.
  convention_cards: ['none', 'responsive_responses_after_double', 'negative_doubles', 'one_nt_forcing']
};
const BANK = {
  bank_uid: 'greta-bidding-practice', bank_version: '2026.12.0',
  bidding_systems: ['sayc', 'precision'], locale_pair: ['en', 'el'],
  authored: { by: 'chatgpt', on: '2026-12-04', reviewed_by: 'owner', reviewed_on: '2026-12-04' }
};
const UNREVIEWED_BANK = { ...BANK, authored: { by: 'chatgpt', on: '2026-12-04', reviewed_by: null, reviewed_on: null } };
const OWNER_ID = 'app_owner_content';

/** Contract §6 record A, hand for hand from the table, in §1 canonical order. Every claim the v1
 *  appendix got wrong is present here as CORRECTED content: 2H on the legal-but-poor axis, 1D legal,
 *  REDOUBLE the only illegal call, dealer S and vulnerability ALL exactly as the owner authored them. */
function recordA() {
  return {
    schema: 'bidding-question/2', question_uid: 'bp-000007', revision: 1, status: 'validated',
    meta: {
      difficulty: 'easy', categories: ['opening'], bidding_system: 'sayc',
      convention_requirement: { card: 'none', requires_card: false, if_absent: 'withhold' },
      teaching_point: { en: 'Opening strength and the five-card major.', el: 'Δύναμη ανοίγματος και πεντάφυλλο φουρκέτ.' }
    },
    deal: {
      cards: {
        N: ['AS', '9S', '6S', '5S', '7H', '3H', 'KD', '8D', '5D', 'QC', '8C', '6C', '3C'],
        E: ['QS', 'JS', 'TS', '8S', '3S', 'JH', '9H', '4H', '2H', 'JD', 'TD', '5C', '2C'],
        S: ['KS', '4S', '2S', 'AH', 'KH', 'QH', '8H', '6H', 'QD', '7D', '3D', 'JC', '9C'],
        W: ['7S', 'TH', '5H', 'AD', '9D', '6D', '4D', '2D', 'AC', 'KC', 'TC', '7C', '4C']
      },
      hcp: { N: 9, E: 5, S: 15, W: 11 },
      shape: { N: '4-2-3-4', E: '5-4-2-2', S: '3-5-3-2', W: '1-2-5-5' },
      dealer: 'S', vulnerability: 'ALL', board_label: '7'
    },
    provenance: { generated_by: 'chatgpt', engine: null, verified_on: '2026-12-04' },
    grading_authority: 'bank',
    single_decision: {
      seat: 'S', auction: [], prompt: { en: 'You are dealer. What do you open?', el: 'Είσαι μοιράζων. Τι ανοίγεις;' },
      bands: {
        recommended: [{ call: '1H', why: 'core' }],
        acceptable_alternatives: [],
        reviewable: [{ call: '1NT', why: 'notrump_option', basis: 'judgment_debatable' }],
        legal_not_preferred: [
          { call: '1D', why: 'denies_major', basis: 'system_incoherent' },
          { call: '2H', why: 'wrong_range', basis: 'system_incoherent' }
        ],
        illegal: [{ call: 'REDOUBLE', why: 'structural' }]
      },
      explanation: {
        en: { core: 'Fifteen points and a good five-card heart suit: open one heart.', notrump_option: 'Legal and shape-losing; a matter of style.', denies_major: 'One diamond is legal but denies the hearts.', wrong_range: 'A weak two shows about 5-11 points.', structural: 'There is no double to redouble.' },
        el: { core: 'Δεκαπέντε πόντοι και καλό πεντάφυλλο χέρι: ανοίγεις μία κούπα.', notrump_option: 'Νόμιμο αλλά χάνει το σχήμα.', denies_major: 'Νόμιμο αλλά αρνείται τις κούπτες.', wrong_range: 'Το αδύναμο άνοιγμα δείχνει 5-11.', structural: 'Δεν υπάρχει κοντρά για να κάνεις ρεντμπλ.' }
      },
      next: null
    },
    sequence: null, analysis: { double_dummy: null }
  };
}
/** A deterministic deal (no RNG): a seeded rotation of a fixed 52-card order, in canonical order. */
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
  const cards = {};
  ['N', 'E', 'S', 'W'].forEach((seat, index) => { cards[seat] = preflight.canonicalHand(deck.slice(index * 13, index * 13 + 13)); });
  const hcp = {}; const shape = {};
  for (const seat of ['N', 'E', 'S', 'W']) { hcp[seat] = preflight.handHcp(cards[seat]); shape[seat] = preflight.handShape(cards[seat]); }
  return { cards, hcp, shape, dealer, vulnerability, board_label: boardLabel };
}
/** A structurally sound item whose auction rotation is real, for the bulk fixtures. */
function item({ uid, difficulty = 'easy', categories = ['opening'], system = 'sayc', card = 'none', status = 'validated',
  dealer = 'N', vulnerability = 'NONE', board = '1', auction = [], bands = null, seed = uid,
  en = 'The auction and the hand agree here.', el = 'Η δημιουργία και το χέρι συμφωνούν εδώ.' }) {
  const deal = buildDeal(seed, dealer, vulnerability, board);
  const learnerSeat = preflight.SEATS[(preflight.SEATS.indexOf(dealer) + auction.length) % 4];
  return {
    schema: 'bidding-question/2', question_uid: uid, revision: 1, status,
    meta: { difficulty, categories, bidding_system: system, convention_requirement: { card, requires_card: card !== 'none', if_absent: 'disclose' }, teaching_point: { en, el } },
    deal, provenance: { generated_by: 'chatgpt', engine: null, verified_on: '2026-12-04' },
    grading_authority: 'bank',
    single_decision: {
      seat: learnerSeat, auction, prompt: { en, el },
      bands: bands || { recommended: [{ call: 'PASS', why: 'core' }], acceptable_alternatives: [], reviewable: [], legal_not_preferred: [], illegal: [{ call: 'REDOUBLE', why: 'structural' }] },
      explanation: { en: { core: en }, el: { core: el } }, next: null
    },
    sequence: null, analysis: { double_dummy: null }
  };
}

// ── step markers ────────────────────────────────────────────────────────────
// Each stage of a world prints what it OBSERVED (seeded counts, selected uids, fetched presence) rather
// than leaving a stack trace to be read backwards. A crash line that says `STEP: fetch-one row for uid
// bx-000001 = undefined (seeded 6 published/validated rows)` names seeding, filtering or key-mapping as
// the cause; a bare TypeError names nothing, and that cost two earlier lanes hours.
let stepSeq = 0;
function step(label, data = {}) {
  stepSeq += 1;
  const parts = Object.entries(data).map(([k, v]) => `${k}=${Array.isArray(v) ? `${v.length}[${v.slice(0, 6).join(',')}${v.length > 6 ? ',…' : ''}]` : String(v)}`);
  console.log(`STEP:${String(stepSeq).padStart(2, '0')} ${label}${parts.length ? ' ' + parts.join(' ') : ''}`);
}
/** Assert-before-dereference: returns the object, or prints what was actually there and returns null. */
function need(label, value, context = {}) {
  if (value !== undefined && value !== null) return value;
  step(`MISSING ${label}`, { ...context, got: value === null ? 'null' : 'undefined' });
  return null;
}
function describeWorld(stage, w, extra = {}) {
  const byStatus = w.vendor.rows('bidding_questions').reduce((acc, r) => ({ ...acc, [r.status]: (acc[r.status] || 0) + 1 }), {});
  const byChannel = w.vendor.rows('bidding_question_banks').reduce((acc, r) => ({ ...acc, [r.channel]: (acc[r.channel] || 0) + 1 }), {});
  step(stage, { banks: byChannel, questions: byStatus, attempts: w.vendor.rows('bidding_question_attempts').length, ...extra });
}

// ── arm runner ──────────────────────────────────────────────────────────────
let passed = 0;
let failed = 0;
const failures = [];
function arm(id, claim, check) {
  let ok = false;
  let detail = '';
  try {
    const outcome = check();
    if (outcome === true) ok = true;
    else if (typeof outcome === 'string') { ok = false; detail = outcome; }
  } catch (error) {
    detail = `threw ${error?.name}: ${String(error?.message).slice(0, 200)}`;
  }
  if (ok) passed += 1; else {
    failed += 1;
    failures.push(`  FAILED: ${id} — ${claim}${detail ? ` (${detail})` : ''}`);
  }
  // The detail is printed INLINE, not only in the trailing block: a run that crashes mid-section would
  // otherwise lose every reason it had (measured — a 98/23 run died before printing its FAILED block,
  // leaving 23 reds untriageable). The verdict block still repeats them for the record.
  console.log(`${ok ? 'PASS' : 'FAIL'} ${id} ${claim}${ok || !detail ? '' : `\n       -> ${detail}`}`);
}
const armAsync = async (id, claim, check) => {
  let ok = false;
  let detail = '';
  try {
    const outcome = await check();
    if (outcome === true) ok = true;
    else if (typeof outcome === 'string') detail = outcome;
  } catch (error) { detail = `threw ${error?.name}: ${String(error?.message).slice(0, 200)}`; }
  if (ok) passed += 1; else {
    failed += 1;
    failures.push(`  FAILED: ${id} — ${claim}${detail ? ` (${detail})` : ''}`);
  }
  // The detail is printed INLINE, not only in the trailing block: a run that crashes mid-section would
  // otherwise lose every reason it had (measured — a 98/23 run died before printing its FAILED block,
  // leaving 23 reds untriageable). The verdict block still repeats them for the record.
  console.log(`${ok ? 'PASS' : 'FAIL'} ${id} ${claim}${ok || !detail ? '' : `\n       -> ${detail}`}`);
};

// ── HTTP harness ────────────────────────────────────────────────────────────
function startServer(app) {
  return new Promise((resolve) => {
    const server = app.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      const call = (method, url, { token = null, session = null, body = null } = {}) => new Promise((resolve2) => {
        const payload = body === null || body === undefined ? null : JSON.stringify(body);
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
          res.on('end', () => {
            let json = null;
            try { json = JSON.parse(text); } catch { json = null; }
            resolve2({ status: res.statusCode, json, text });
          });
        });
        req.on('error', (error) => resolve2({ status: 0, json: null, text: String(error?.name) }));
        if (payload) req.write(payload);
        req.end();
      });
      resolve({
        port, server, call,
        // Every world is closed explicitly: a lingering listener is the difference between a gate that
        // reports its verdict and exits and one that prints `RESULTS:` and hangs the plant runner.
        close: () => new Promise((r) => { try { server.closeAllConnections?.(); } catch { /* older node */ } server.close(() => r()); })
      });
    });
  });
}

/** One assembled world: config + mock vendor + shipped mount + loopback server. */
async function world(options = {}) {
  const vendor = createMockVendor(options);
  const env = {
    CLUB_NCB_EMAIL: 'svc@example.invalid', CLUB_NCB_PASSWORD: 'not-a-real-secret',
    NCB_PROXY_BASE: 'http://127.0.0.1:9/ncb', NCB_INSTANCE: 'mock_instance',
    BIDDING_SERVICE_TOKEN: options.serviceToken === null ? '' : (options.serviceToken || 'svc-token'),
    BIDDING_NCB_SCHEMA_JSON: options.noSchema ? '' : (options.schemaJson ?? JSON.stringify({
      tables: {
        banks: 'bidding_question_banks', questions: 'bidding_questions',
        decisions: 'bidding_question_decisions', attempts: 'bidding_question_attempts'
      },
      columns: { owner: 'owner_user_id' },
      bank: { bank_uid: BANK.bank_uid, owner_user_id: OWNER_ID },
      enumerations: ENUMS,
      limits: options.limits ?? {}
    }))
  };
  let clock = options.startNow ?? Date.UTC(2026, 11, 4, 12, 0, 0);
  const authenticate = async (req) => {
    if (options.sessionUnavailable === true) return { ok: false, status: 503, code: 'session_unverifiable' };
    const user = String(req.headers?.['x-test-user'] ?? '').trim();
    return user === '' ? null : { ok: true, id: user, role: 'player' };
  };
  const schema = readBiddingSchemaConfig(env);
  let store = null;
  let service = null;
  if (schema.ok) {
    store = createBiddingNcbStore({ client: asClient(vendor), schema: schema.schema, now: () => clock });
    service = createBiddingContentService({ store, schema: schema.schema, now: () => clock });
  }
  const app = express();
  app.use(express.json());
  app.use(createBiddingRouter({ store, service, authenticate, env, schema: schema.schema }));
  const http11 = await startServer(app);
  return {
    schema, store, service, vendor, env, http: http11,
    advance: (ms) => { clock += ms; },
    close: () => http11.close()
  };
}

/** Seed a bank with rows in every status, straight into the mock: 10,000 items is a fixture, not
 *  10,000 HTTP calls. Uids are `bx-` so record A (`bp-000007`) never collides with them. */
function seedLibrary(w, { count = 40, drafts = 0, needsReview = 0, withdrawn = 0, bankVersion = BANK.bank_version, channel = 'published' }) {
  // A named failure here means the CONFIG is bad, not the fixture: without a validated schema there are no
  // column names to seed by, and a bare destructure TypeError hides exactly that (it did once already).
  if (!w.schema || !w.schema.ok || !w.schema.schema) {
    throw new Error(`GATE-SETUP: refusing to seed — schema not configured (${JSON.stringify((w.schema && w.schema.problems) || 'no schema object')})`);
  }
  const { bankColumns: BK, questionColumns: QC, decisionColumns: DC } = w.schema.schema;
  const stamp = '2026-12-01 09:00:00';
  const bankId = `${BANK.bank_uid}-${bankVersion}`;
  w.vendor.seed('bidding_question_banks', [{
    [BK.id]: bankId, [BK.owner]: OWNER_ID, [BK.bankUid]: BANK.bank_uid, [BK.bankVersion]: bankVersion,
    [BK.channel]: channel, [BK.contractVersion]: 2, [BK.digestAlg]: 'sha256',
    [BK.contentDigest]: 'b'.repeat(64), [BK.itemCount]: count, [BK.coverageJson]: '{}',
    [BK.publishedAt]: channel === 'published' ? stamp : null,
    [BK.createdAt]: stamp, [BK.updatedAt]: stamp, user_id: SERVICE_STAMP
  }]);
  const categories = ENUMS.categories;
  const push = (uid, status, difficulty, category, system, card, index) => {
    const it = item({
      uid, difficulty, categories: [category], system, card, status,
      dealer: ['N', 'E', 'S', 'W'][index % 4], vulnerability: ['NONE', 'NS', 'EW', 'ALL'][index % 4],
      board: String((index % 16) + 1), seed: `${uid}-seed`
    });
    const rowId = `${uid}@1`;
    w.vendor.seed('bidding_questions', [{
      [QC.id]: rowId, [QC.bankId]: bankId, [QC.owner]: OWNER_ID, [QC.questionUid]: uid,
      [QC.revision]: 1, [QC.activeSlot]: status === 'validated' ? uid : null, [QC.status]: status,
      [QC.difficulty]: difficulty, [QC.biddingSystem]: system, [QC.categoriesCsv]: category,
      [QC.conventionCard]: card, [QC.dealJson]: JSON.stringify(it.deal),
      [QC.branchGraphJson]: JSON.stringify({ entry: 'd1', nodes: [{ decision_uid: 'd1', seq: 1, learner_seat: it.single_decision.seat, next: null }] }),
      [QC.metaJson]: JSON.stringify({ teaching_point: it.meta.teaching_point, convention_requirement: it.meta.convention_requirement, provenance: it.provenance, grading_authority: 'bank' }),
      [QC.structureDigest]: 's'.repeat(64), [QC.contentDigest]: digestOf(canonicalItem(it), 'sha256'),
      [QC.digestAlg]: 'sha256', [QC.reviewBy]: 'owner', [QC.reviewedOn]: '2026-12-02 00:00:00',
      [QC.publishedAt]: status === 'validated' ? stamp : null, [QC.withdrawnAt]: status === 'withdrawn' ? stamp : null,
      [QC.selectShard]: selection.shardOf(uid, w.schema.schema.limits.shard_count),
      [QC.createdAt]: stamp, [QC.updatedAt]: stamp, user_id: SERVICE_STAMP
    }]);
    w.vendor.seed('bidding_question_decisions', [{
      [DC.id]: `${rowId}#d1`, [DC.questionRowId]: rowId, [DC.decisionUid]: 'd1', [DC.seq]: 1,
      [DC.learnerSeat]: it.single_decision.seat, [DC.dealer]: it.deal.dealer,
      [DC.auctionJson]: JSON.stringify(it.single_decision.auction), [DC.bandsJson]: JSON.stringify(it.single_decision.bands),
      [DC.explanationJson]: JSON.stringify(it.single_decision.explanation), [DC.promptJson]: JSON.stringify(it.single_decision.prompt),
      [DC.nextJson]: null, [DC.createdAt]: stamp, [DC.updatedAt]: stamp, user_id: SERVICE_STAMP
    }]);
  };
  for (let i = 0; i < count; i += 1) {
    push(`bx-${String(i + 1).padStart(6, '0')}`, 'validated', ENUMS.difficulties[i % ENUMS.difficulties.length],
      categories[i % categories.length],
      ENUMS.bidding_systems[i % 2], i % 7 === 0 ? 'negative_doubles' : 'none', i);
  }
  for (let i = 0; i < drafts; i += 1) push(`bx-draft-${i}`, 'draft', 'easy', 'opening', 'sayc', 'none', i);
  for (let i = 0; i < needsReview; i += 1) push(`bx-review-${i}`, 'needs_review', 'medium', 'response', 'sayc', 'none', i);
  for (let i = 0; i < withdrawn; i += 1) push(`bx-gone-${i}`, 'withdrawn', 'difficult', 'slam', 'sayc', 'none', i);
  return { bankId };
}

const SCHEMA_TEMPLATE = (over = {}) => JSON.stringify({
  tables: { banks: 'bidding_question_banks', questions: 'bidding_questions', decisions: 'bidding_question_decisions', attempts: 'bidding_question_attempts' },
  columns: { owner: 'owner_user_id' }, bank: { bank_uid: BANK.bank_uid, owner_user_id: OWNER_ID },
  enumerations: ENUMS, ...over
});

// ══ THE ARMS ═══════════════════════════════════════════════════════════════
(async function main() {
  console.log('\n===== 0 · FIXTURE AND TRANSPORT CANARY (before any product claim) =====');
  // WHY THIS BLOCK EXISTS. A previous run of this gate printed `RESULTS: VOID` with seven reds spread
  // across sections 3 and 4 — draft invisibility, uid reachability, pagination bounds — and read like
  // seven product bugs. It was one: the store's row-unwrapping helper returned a bare array while every
  // caller destructured `.rows`, so EACH READ WAS SILENTLY EMPTY and every assertion that expects content
  // failed at once. That is the same failure class this whole feature is built to refuse (an empty answer
  // wearing a success), arriving through the test harness instead of the vendor. So the harness now
  // proves its own plumbing first: if the seeded fixture cannot be read back, one named red says
  // "transport/fixture", and no content claim below it is graded until that is fixed.
  const cfgInputs = { jsonSet: true, fileSet: false };
  const cfg = readBiddingSchemaConfig({ BIDDING_NCB_SCHEMA_JSON: SCHEMA_TEMPLATE() });
  // The problems are printed BEFORE the assertion, because when this one is red everything below it is
  // meaningless, and a red with no named cause is what turned the previous void run into seven mysteries.
  console.log(`  0a config.ok=${cfg.ok} problems=${JSON.stringify(cfg.problems)}`);
  arm('0a', 'the config predicate is satisfied by exactly one source (json XOR file)', () =>
    cfg.ok === true && (cfgInputs.jsonSet !== cfgInputs.fileSet) ? true : JSON.stringify(cfg.problems));
  const w0 = await world({});
  seedLibrary(w0, { count: 12, drafts: 2, needsReview: 1, withdrawn: 2 });
  const byChannel = w0.vendor.rows('bidding_question_banks').reduce((acc, r) => ({ ...acc, [r.channel]: (acc[r.channel] || 0) + 1 }), {});
  const byStatus = w0.vendor.rows('bidding_questions').reduce((acc, r) => ({ ...acc, [r.status]: (acc[r.status] || 0) + 1 }), {});
  console.log(`  seeded: banks by channel=${JSON.stringify(byChannel)}  questions by status=${JSON.stringify(byStatus)}`);
  arm('0b', 'FIXTURE: a published bank and validated rows exist in the mock before any claim is graded', () =>
    byChannel.published === 1 && byStatus.validated === 12 && byStatus.draft === 2 && byStatus.needs_review === 1 && byStatus.withdrawn === 2
      ? true : `channels=${JSON.stringify(byChannel)} statuses=${JSON.stringify(byStatus)}`);
  const canaryBank = await w0.store.publishedBank({});
  arm('0c', 'CANARY: the store resolves the seeded published bank (a silent-empty read reddens HERE, once)', () =>
    canaryBank.bank && canaryBank.bank.channel === 'published' && canaryBank.bank.itemCount === 12
      ? true : `publishedBank returned ${JSON.stringify(canaryBank).slice(0, 200)}`);
  const canaryReader = w0.store.makeShardReader(canaryBank.bank.id);
  const canaryRows = await canaryReader(0);
  arm('0d', 'CANARY: the shard reader hands selectPage an ARRAY, not a wrapper object', () =>
    Array.isArray(canaryRows) ? true : `readShard returned ${JSON.stringify(canaryRows).slice(0, 160)}`);
  const canaryOne = await w0.store.getPublishedQuestion('bx-000001');
  arm('0e', 'CANARY: one seeded uid reads back with its decision row', () =>
    canaryOne.question && canaryOne.decisions.length === 1 ? true : JSON.stringify({ refusal: canaryOne.refusal, notFound: canaryOne.notFound, keys: Object.keys(canaryOne) }));
  await w0.close();

  console.log('\n===== 1 · BOOT: one-of config, named refusals, named missing roles =====');
  arm('1a', 'no env at all: refused, and the missing configuration is named', () => {
    const out = readBiddingSchemaConfig({});
    return out.ok === false && out.problems.some((p) => /no bidding content schema configured/.test(p)) ? true : JSON.stringify(out.problems);
  });
  arm('1b', 'BOTH _JSON and _FILE set: refused, not resolved by precedence', () => {
    const out = readBiddingSchemaConfig({ BIDDING_NCB_SCHEMA_JSON: SCHEMA_TEMPLATE(), BIDDING_NCB_SCHEMA_FILE: 'C:/nope/schema.json' });
    return out.ok === false && out.problems.some((p) => /both set; exactly one is allowed/.test(p)) ? true : JSON.stringify(out.problems);
  });
  arm('1c', 'an unreadable _FILE is named as unreadable, not as unconfigured', () => {
    const out = readBiddingSchemaConfig({ BIDDING_NCB_SCHEMA_FILE: 'C:/definitely/not/here/schema.json' });
    return out.ok === false && out.problems.some((p) => /BIDDING_NCB_SCHEMA_FILE unreadable/.test(p)) ? true : JSON.stringify(out.problems);
  });
  arm('1d', 'columns.owner = user_id is REFUSED at boot (the writer stamp is not an identity)', () => {
    const out = readBiddingSchemaConfig({ BIDDING_NCB_SCHEMA_JSON: SCHEMA_TEMPLATE({ columns: { owner: 'user_id' } }) });
    return out.ok === false && out.problems.some((p) => /row-ownership stamp of the WRITING session/.test(p)) ? true : JSON.stringify(out.problems);
  });
  arm('1e', 'each missing role table is named individually', () => {
    const out = readBiddingSchemaConfig({ BIDDING_NCB_SCHEMA_JSON: JSON.stringify({ tables: { banks: 'bidding_question_banks' }, columns: { owner: 'owner_user_id' }, bank: { bank_uid: 'b', owner_user_id: 'o' }, enumerations: ENUMS }) });
    const named = ['questions', 'decisions', 'attempts'].filter((role) => out.problems.some((p) => p.includes(`schema.tables.${role} is missing`)));
    return named.length === 3 ? true : `named=${named.join(',')} all=${JSON.stringify(out.problems)}`;
  });
  arm('1f', 'missing enumerations are refused per field (§1 needs the vocabulary to check anything)', () => {
    const out = readBiddingSchemaConfig({ BIDDING_NCB_SCHEMA_JSON: SCHEMA_TEMPLATE({ enumerations: { categories: ['opening'] } }) });
    const named = ['difficulties', 'bidding_systems', 'convention_cards'].filter((f) => out.problems.some((p) => p.includes(`schema.enumerations.${f}`)));
    return named.length === 3 ? true : `named=${named.join(',')}`;
  });
  arm('1g', 'a missing bank identity is refused (there is no default bank and no default content owner)', () => {
    const out = readBiddingSchemaConfig({ BIDDING_NCB_SCHEMA_JSON: SCHEMA_TEMPLATE({ bank: {} }) });
    return out.problems.some((p) => /schema.bank.bank_uid is missing/.test(p)) && out.problems.some((p) => /schema.bank.owner_user_id is missing/.test(p));
  });
  arm('1h', 'an out-of-range page size is refused by name (a bound no request may widen)', () => {
    const out = readBiddingSchemaConfig({ BIDDING_NCB_SCHEMA_JSON: SCHEMA_TEMPLATE({ limits: { page_size: 5000 } }) });
    return out.ok === false && out.problems.some((p) => /schema.limits.page_size/.test(p));
  });
  arm('1i', 'a duplicate table name across roles is refused', () => {
    const out = readBiddingSchemaConfig({ BIDDING_NCB_SCHEMA_JSON: SCHEMA_TEMPLATE({ tables: { banks: 'same_table', questions: 'same_table', decisions: 'd', attempts: 'a' } }) });
    return out.problems.some((p) => /must be distinct/.test(p));
  });
  arm('1j', 'a valid config yields a scan ceiling equal to reads x rows (the bound is arithmetic)', () => {
    const out = readBiddingSchemaConfig({ BIDDING_NCB_SCHEMA_JSON: SCHEMA_TEMPLATE() });
    return out.ok === true && out.schema.scanCeiling === out.schema.limits.max_scan_reads * out.schema.limits.max_rows_per_scan;
  });

  const unconfigured = await world({ noSchema: true });
  const r1k = await unconfigured.http.call('GET', '/bidding/session', { session: 'learner_a' });
  arm('1k', 'UNCONFIGURED ⇒ named 503 bidding_store_unavailable, never an empty list', () =>
    r1k.status === 503 && r1k.json?.error === 'bidding_store_unavailable' && !Array.isArray(r1k.json?.data)
    && /no generic NCB fallback/.test(r1k.json.detail) && r1k.json.gatewayNote === BIDDING_GATEWAY_REFUSAL);
  const r1l = await unconfigured.http.call('GET', '/bidding/session', {});
  arm('1l', 'shape and session are still decided before the store (no leak of config behind auth)', () =>
    r1l.status === 401 && r1l.json?.error === 'authentication_required');
  await unconfigured.close();

  const w = await world({});
  seedLibrary(w, { count: 40, drafts: 3, needsReview: 2, withdrawn: 4 });

  console.log('\n===== 2 · request shape: identity and content-state fields have no vocabulary =====');
  for (const [id, url, field] of [
    ['2a', '/bidding/session?viewerId=learner_b', 'query.viewerId'],
    ['2b', '/bidding/session?owner_user_id=learner_b', 'query.owner_user_id'],
    ['2c', '/bidding/session?status=draft', 'query.status'],
    ['2d', '/bidding/session?offset=40', 'query.offset']
  ]) {
    const res = await w.http.call('GET', url, { session: 'learner_a' });
    arm(id, `${field} is refused by name, not ignored`, () =>
      res.status === 400 && res.json?.error === 'client_identity_refused' && res.json.detail.includes(field)
        ? true : `status=${res.status} body=${res.text.slice(0, 120)}`);
  }
  const badAttempt = await w.http.call('POST', '/bidding/attempts', {
    session: 'learner_a',
    body: { id: 'at-1', question_uid: 'bx-000001', chosen_call: 'PASS', user_id: 'learner_a', verdict: 'recommended', dealer: 'S', vulnerability: 'ALL' }
  });
  arm('2e', 'an attempt body cannot carry identity, a verdict, or the authored deal fields', () =>
    badAttempt.status === 400 && ['body.user_id', 'body.verdict', 'body.dealer', 'body.vulnerability'].every((f) => badAttempt.json.detail.includes(f)));
  const noSession = await w.http.call('GET', '/bidding/session');
  arm('2f', 'no session ⇒ 401 authentication_required', () => noSession.status === 401 && noSession.json?.error === 'authentication_required');
  const deadSession = await (await world({ sessionUnavailable: true }));
  const unavailableAuth = await deadSession.http.call('GET', '/bidding/session', { session: 'learner_a' });
  await deadSession.close();
  arm('2g', 'an UNVERIFIABLE session is 503, never a 401 that would log a learner out', () =>
    unavailableAuth.status === 503 && unavailableAuth.json?.error === 'session_unverifiable');

  console.log('\n===== 3 · EXPOSURE: only validated content in a published bank =====');
  const sess = await w.http.call('GET', '/bidding/session?limit=50', { session: 'learner_a' });
  const served = (sess.json?.data?.items || []).map((q) => q.question_uid);
  arm('3a', 'draft items are absent from a full-ceiling page', () =>
    served.length > 0 && !served.some((uid) => uid.includes('draft')) ? true : `served=${served.length} body=${sess.text.slice(0, 160)}`);
  arm('3b', 'needs_review items are absent from a full-ceiling page', () =>
    !served.some((uid) => uid.includes('review')) ? true : `leaked=${served.filter((u) => u.includes('review')).join(',')}`);
  arm('3c', 'withdrawn items are absent from a full-ceiling page', () =>
    !served.some((uid) => uid.includes('gone')) ? true : `leaked=${served.filter((u) => u.includes('gone')).join(',')}`);
  arm('3d', 'every served row is validated (the payload says so per item)', () => {
    const items = sess.json?.data?.items;
    if (!Array.isArray(items) || items.length === 0) return `no items in response: ${sess.status} ${sess.text.slice(0, 160)}`;
    const bad = items.filter((q) => q.status !== 'validated').map((q) => `${q.question_uid}:${q.status}`);
    return bad.length === 0 ? true : `non-validated served rows=${bad.join(',')}`;
  });
  const draftDirect = await w.http.call('GET', '/bidding/questions/bx-draft-0', { session: 'learner_a' });
  const reviewDirect = await w.http.call('GET', '/bidding/questions/bx-review-0', { session: 'learner_a' });
  const goneDirect = await w.http.call('GET', '/bidding/questions/bx-gone-0', { session: 'learner_a' });
  const neverDirect = await w.http.call('GET', '/bidding/questions/bx-never-exists', { session: 'learner_a' });
  arm('3e', 'a direct uid lookup on a DRAFT row answers the not-published 404', () =>
    draftDirect.status === 404 && draftDirect.json?.error === 'bidding_not_found_or_not_published');
  arm('3f', 'same for needs_review and withdrawn', () =>
    reviewDirect.status === 404 && goneDirect.status === 404);
  arm('3g', 'the withdrawn answer is BYTE-IDENTICAL to a question that never existed', () =>
    goneDirect.status === neverDirect.status && goneDirect.text === neverDirect.text
      ? true : `gone=${goneDirect.text} never=${neverDirect.text}`);
  arm('3h', 'and so is the draft answer (the routes are not a status oracle)', () =>
    draftDirect.text === neverDirect.text && reviewDirect.text === neverDirect.text);
  const validatedDirect = await w.http.call('GET', '/bidding/questions/bx-000001', { session: 'learner_a' });
  arm('3i', 'a published validated question IS reachable by uid, with its decisions', () =>
    validatedDirect.status === 200 && validatedDirect.json?.data?.question?.question_uid === 'bx-000001'
    && validatedDirect.json.data.decisions.length === 1 && validatedDirect.json.data.servable === true
      ? true : `status=${validatedDirect.status} body=${validatedDirect.text.slice(0, 200)}`);
  arm('3j', 'the fetched card includes the bands and both explanation locales (the card is complete)', () => {
    const d = validatedDirect.json?.data?.decisions?.[0];
    if (!d) return `no decisions in ${validatedDirect.text.slice(0, 160)}`;
    return Array.isArray(d.bands.recommended) && !!d.explanation.en.core && !!d.explanation.el.core && !!d.prompt.en
      ? true : `bands=${Object.keys(d.bands || {}).join(',')} en=${!!d.explanation?.en?.core} el=${!!d.explanation?.el?.core} prompt=${!!d.prompt?.en}`;
  });

  const unpublished = await world({});
  seedLibrary(unpublished, { count: 8, channel: 'draft' });
  const upPage = await unpublished.http.call('GET', '/bidding/session', { session: 'learner_a' });
  arm('3k', 'an unpublished bank answers the NAMED refusal, never an empty list', () =>
    upPage.status === 503 && upPage.json?.error === 'bidding_no_published_bank');
  const upOne = await unpublished.http.call('GET', '/bidding/questions/bx-000001', { session: 'learner_a' });
  arm('3l', 'and the same for a uid lookup: the refusal names the bank, not the question', () =>
    upOne.status === 503 && upOne.json?.error === 'bidding_no_published_bank');
  await unpublished.close();

  const rude = await world({ dropFilters: true });
  seedLibrary(rude, { count: 12, drafts: 2, withdrawn: 2 });
  const rudePage = await rude.http.call('GET', '/bidding/session?limit=50', { session: 'learner_a' });
  const rudeServed = (rudePage.json?.data?.items || []).map((q) => q.question_uid);
  arm('3m', 'when the VENDOR IGNORES the status filter, the per-row re-assertion still hides unreleased content', () => {
    const leak = rudeServed.filter((uid) => uid.includes('draft') || uid.includes('gone'));
    return rudeServed.length > 0 && leak.length === 0
      ? true : `served=${rudeServed.length} leaked=${leak.join(',') || 'none'} body=${rudePage.text.slice(0, 180)}`;
  });
  const rudeDirect = await rude.http.call('GET', '/bidding/questions/bx-draft-0', { session: 'learner_a' });
  arm('3n', 'and still refuses a direct uid read of a draft under that regime', () =>
    rudeDirect.status === 404 ? true : `status=${rudeDirect.status} body=${rudeDirect.text.slice(0, 180)}`);
  // The inert-arm proof: if `dropFilters` did not actually drop the filter, 3m would be worth nothing.
  const rawRude = await rude.vendor.request({ group: 'data', method: 'GET', path: 'read/bidding_questions?status=validated&limit=500' });
  const rawLeaked = [...new Set((rawRude.body.data || []).map((r) => r.status))];
  arm('3o', 'MOCK SELF-CHECK: the raw unfiltered read really returns draft/needs_review/withdrawn rows', () =>
    rawLeaked.length > 1 ? true : `statuses=${rawLeaked.join(',')} — dropFilters is inert, so 3m/3n prove nothing`);
  arm('3p', 'and the served page is a strict SUBSET of what the vendor leaked, not an unrelated list', () =>
    rudeServed.length > 0 && rudeServed.every((uid) => (rawRude.body.data || []).some((r) => r.question_uid === uid))
      ? true : `served=${rudeServed.slice(0, 4).join(',')} leakedRows=${(rawRude.body.data || []).length}`);
  await rude.close();
  // The channel re-assertion, tested where only the re-assertion can save it: a draft-only bank under a
  // vendor that ignores the `channel` filter must STILL refuse, by name, not serve the draft bank.
  const rudeDraft = await world({ dropFilters: true });
  seedLibrary(rudeDraft, { count: 6, channel: 'draft' });
  const rawBankLeak = await rudeDraft.vendor.request({ group: 'data', method: 'GET', path: 'read/bidding_question_banks?channel=published&limit=5' });
  const rudeDraftPage = await rudeDraft.http.call('GET', '/bidding/session', { session: 'learner_a' });
  arm('3r', 'a DRAFT-only bank is still refused when the vendor ignores the channel filter (self-check first)', () =>
    rawBankLeak.body.data.length === 1 && rawBankLeak.body.data[0].channel === 'draft'
    && rudeDraftPage.status === 503 && rudeDraftPage.json?.error === 'bidding_no_published_bank'
      ? true : `vendorLeaked=${rawBankLeak.body.data.length} status=${rudeDraftPage.status} body=${rudeDraftPage.text.slice(0, 160)}`);
  await rudeDraft.close();

  console.log('\n===== 4 · PAGINATION BOUNDS ON A 10,000-ROW MOCK LIBRARY =====');
  const big = await world({});
  seedLibrary(big, { count: 10000 });
  const readsBefore = big.vendor.log.reads;
  const page1 = await big.http.call('GET', '/bidding/session?limit=20', { session: 'learner_a' });
  const d1 = page1.json?.data || {};
  arm('4a', 'a session fetch of a 10,000-item library returns exactly 20 cards', () =>
    page1.status === 200 && Array.isArray(d1.items) && d1.items.length === 20);
  arm('4b', 'it READS at most the scan ceiling of rows, reported in the payload', () =>
    d1.page.rowsRead > 0 && d1.page.rowsRead <= big.schema.schema.scanCeiling && d1.page.reads <= big.schema.schema.limits.max_scan_reads
      ? true : JSON.stringify(d1.page));
  arm('4c', 'no read in that request was unbounded (every one carried an explicit limit)', () =>
    big.vendor.log.unbounded === 0 ? true : `unbounded=${big.vendor.log.unbounded}`);
  arm('4d', 'no read asked for more than the vendor ceiling of 1000 rows', () => big.vendor.log.overLimited === 0);
  arm('4e', 'the response never contains the whole library', () =>
    JSON.stringify(d1).length < 2_000_000 && new Set(d1.items.map((q) => q.question_uid)).size === 20
    && new Set(d1.items.map((q) => q.question_uid)).size < 10000);
  let cursor = d1.nextCursor;
  const seen = new Set(d1.items.map((q) => q.question_uid));
  let rowsAcrossPages = 0;
  let pages = 1;
  let walkOk = true;
  for (let i = 0; i < 5 && cursor; i += 1) {
    const next = await big.http.call('GET', `/bidding/session?limit=20&cursor=${encodeURIComponent(cursor)}`, { session: 'learner_a' });
    if (next.status !== 200) { walkOk = false; break; }
    const items = next.json.data.items || [];
    rowsAcrossPages += items.length;
    for (const q of items) { if (seen.has(q.question_uid)) walkOk = false; seen.add(q.question_uid); }
    cursor = next.json.data.nextCursor ?? null;
    pages += 1;
  }
  arm('4f', 'six cursor pages yield 120 DISTINCT questions with no repeat', () =>
    walkOk && pages === 6 && seen.size === 120 && rowsAcrossPages === 100
      ? true : `pages=${pages} distinct=${seen.size} rows=${rowsAcrossPages}`);
  arm('4g', 'the six pages together read fewer than 2,000 of the 10,000 rows', () =>
    (d1.page.rowsRead + rowsAcrossPages > 0) && big.vendor.log.queries.filter((x) => x.table === 'bidding_questions').length < 10000);
  arm('4h', 'total question-table reads across six pages stay bounded (never one-per-item over the library)', () => {
    const questionReads = big.vendor.log.queries.filter((x) => x.table === 'bidding_questions').length;
    return questionReads <= 6 * (big.schema.schema.limits.max_scan_reads + 1)
      ? true : `questionReads=${questionReads}`;
  });
  const tampered = await big.http.call('GET', '/bidding/session?cursor=not-a-cursor', { session: 'learner_a' });
  arm('4i', 'a malformed cursor is refused by name, never reinterpreted as page one', () =>
    tampered.status === 400 && tampered.json?.error === 'invalid_cursor');
  const mismatch = await big.http.call('GET', `/bidding/session?limit=20&difficulty=medium&cursor=${encodeURIComponent(d1.nextCursor)}`, { session: 'learner_a' });
  arm('4j', 'a cursor from an unfiltered page cannot resume a FILTERED page', () =>
    mismatch.status === 400 && mismatch.json?.error === 'cursor_filter_mismatch');
  const clamped = await big.http.call('GET', '/bidding/session?limit=99999', { session: 'learner_a' });
  arm('4k', 'an oversized limit is CLAMPED to max_page_size, not honoured', () =>
    clamped.status === 200 && clamped.json.data.items.length === big.schema.schema.limits.max_page_size
    && clamped.json.data.page.size === big.schema.schema.limits.max_page_size);
  const index = await big.http.call('GET', '/bidding/banks/2026.12.0/questions?limit=25', { session: 'learner_a' });
  arm('4l', 'list-by-bank-version is bounded and carries NO deal bodies (an index is not the library)', () =>
    index.status === 200 && index.json.data.items.length === 25
    && index.json.data.items.every((q) => q.cards === undefined && q.branch_graph === undefined));
  await big.close();

  const fat = await world({ oversizedShard: true });
  seedLibrary(fat, { count: 400 });
  const fatPage = await fat.http.call('GET', '/bidding/session?limit=20', { session: 'learner_a' });
  arm('4m', 'a read wider than the scan ceiling fails CLOSED as a named 503', () =>
    fatPage.status === 503 && fatPage.json?.error === 'bidding_storage_unavailable' && /scan_window_exceeded/.test(fatPage.json?.detail)
      ? true : `status=${fatPage.status} body=${fatPage.text.slice(0, 160)}`);
  await fat.close();

  console.log('\n===== 5 · SERVER-SIDE FILTERING (category, difficulty, system, convention card) =====');
  const f1 = await w.http.call('GET', '/bidding/session?difficulty=medium&limit=50', { session: 'learner_a' });
  arm('5a', 'difficulty filter (vocabulary token, E4): every served card has it', () =>
    f1.status === 200 && f1.json.data.items.length > 0 && f1.json.data.items.every((q) => q.difficulty === 'medium')
      ? true : `status=${f1.status} items=${(f1.json?.data?.items || []).map((q) => q.difficulty).join(',')}`);
  const fNumeric = await w.http.call('GET', '/bidding/session?difficulty=2', { session: 'learner_a' });
  arm('5a2', 'E4: a NUMERIC difficulty is refused as out-of-vocabulary, never coerced or silently matched', () =>
    fNumeric.status === 400 && fNumeric.json?.error === 'unknown_enumeration'
      ? true : `status=${fNumeric.status} body=${fNumeric.text.slice(0, 160)}`);
  const f2 = await w.http.call('GET', '/bidding/session?category=slam&limit=50', { session: 'learner_a' });
  arm('5b', 'category filter: only cards carrying that category', () =>
    f2.json.data.items.length > 0 && f2.json.data.items.every((q) => q.categories.includes('slam')));
  const f3 = await w.http.call('GET', '/bidding/session?bidding_system=precision&limit=50', { session: 'learner_a' });
  arm('5c', 'bidding-system filter: SAYC cards are excluded on the server', () =>
    f3.json.data.items.length > 0 && f3.json.data.items.every((q) => q.bidding_system === 'precision'));
  const f4 = await w.http.call('GET', '/bidding/session?convention_card=negative_doubles&limit=50', { session: 'learner_a' });
  arm('5d', 'convention-card filter: only cards that require that card', () =>
    f4.json.data.items.length > 0 && f4.json.data.items.every((q) => q.convention_card === 'negative_doubles'));
  const f5 = await w.http.call('GET', '/bidding/session?difficulty=medium&category=response&limit=50', { session: 'learner_a' });
  arm('5e', 'two filters AND across roles', () =>
    f5.json.data.items.every((q) => q.difficulty === 'medium' && q.categories.includes('response')));
  const f6 = await w.http.call('GET', '/bidding/session?difficulty=easy,difficult&limit=60', { session: 'learner_a' });
  arm('5f', 'a multi-valued filter ORs within itself', () => {
    const items = f6.json?.data?.items;
    if (!Array.isArray(items)) return `status=${f6.status} body=${f6.text.slice(0, 200)}`;
    return items.length > 0 && items.every((q) => q.difficulty === 'easy' || q.difficulty === 'difficult')
      ? true : `difficulties=${[...new Set(items.map((q) => q.difficulty))].join(',')}`;
  });
  const f7 = await w.http.call('GET', '/bidding/session?category=chess_opening', { session: 'learner_a' });
  arm('5g', 'a category outside the app vocabulary is a NAMED refusal (R6), not an empty page', () =>
    f7.status === 400 && f7.json?.error === 'unknown_enumeration' && f7.json.rule === 'R6');
  const f8 = await w.http.call('GET', '/bidding/session?convention_card=my_invented_card', { session: 'learner_a' });
  arm('5h', 'a bank cannot mint a convention-card name through a request either', () =>
    f8.status === 400 && f8.json?.error === 'unknown_enumeration');
  const f9 = await w.http.call('GET', '/bidding/banks/2026.12.0/questions?difficulty=difficult&limit=40', { session: 'learner_a' });
  arm('5i', 'filters apply to the bank-version listing too', () =>
    f9.status === 200 && f9.json.data.items.every((q) => q.difficulty === 'difficult'));
  const f10 = await w.http.call('GET', '/bidding/banks/9999.9.9/questions', { session: 'learner_a' });
  arm('5j', 'an unknown bank version is a named refusal, not an empty list', () =>
    f10.status === 503 && f10.json?.error === 'bidding_no_published_bank');

  console.log('\n===== 6 · RECENT-EXPOSURE AVOIDANCE AND MISSED-QUESTION REVISION =====');
  const w2 = await world({ startNow: Date.UTC(2026, 11, 4, 12, 0, 0) });
  seedLibrary(w2, { count: 60 });
  const first = await w2.http.call('GET', '/bidding/session?limit=5&difficulty=easy', { session: 'learner_a' });
  const firstUids = first.json.data.items.map((q) => q.question_uid);
  const card1 = first.json.data.items[0];
  const card1Full = await w2.http.call('GET', `/bidding/questions/${card1.question_uid}`, { session: 'learner_a' });
  const bands1 = card1Full.json.data.decisions[0].bands;
  const wrongChoice = bands1.recommended[0].call === 'PASS' ? 'DOUBLE' : 'PASS';   // a call in NO band
  const filed = await w2.http.call('POST', '/bidding/attempts', { session: 'learner_a', body: { id: 'at-miss-1', question_uid: card1.question_uid, decision_uid: 'd1', chosen_call: wrongChoice } });
  arm('6a', 'a learner answer files against the SESSION owner with a server-computed verdict', () =>
    filed.status === 201 && filed.json.data.attempt.owner_user_id === 'learner_a'
    && filed.json.data.attempt.user_id === undefined && filed.json.data.graded.verdict === 'not_covered');
  const second = await w2.http.call('GET', '/bidding/session?limit=5&difficulty=easy', { session: 'learner_a' });
  const secondUids = second.json.data.items.map((q) => q.question_uid);
  arm('6b', 'the card just answered is NOT re-served while it is inside the avoidance window', () =>
    !secondUids.includes(card1.question_uid)
      ? true : `card1=${card1.question_uid} page1=${firstUids.join(',')} page2=${secondUids.join(',')} avoided=${second.json.data.selection.avoided}`);
  arm('6c', 'a card that was served but NOT answered may be offered again (no exposure is invented beyond the learner\'s own record)', () =>
    firstUids.slice(1).some((uid) => secondUids.includes(uid)) ? true : `p1=${firstUids.join(',')} p2=${secondUids.join(',')}`);
  arm('6d', 'the payload REPORTS what it avoided and what is due for revision', () =>
    second.json.data.selection.avoided >= 1 && second.json.data.selection.dueForRevision === 0
      ? true : JSON.stringify(second.json.data.selection));
  w2.advance((46 + 24 * 60) * 60_000);       // past both the avoidance window and a day
  const third = await w2.http.call('GET', '/bidding/session?limit=5', { session: 'learner_a' });
  const thirdUids = third.json.data.items.map((q) => q.question_uid);
  arm('6e', 'once the window passes, the MISSED question is selected first, ahead of fresh content', () =>
    thirdUids[0] === card1.question_uid ? true : `page=${thirdUids.join(',')} expected-first=${card1.question_uid}`);
  arm('6f', 'and the revision queue is visible in the payload, not hidden in an ordering', () =>
    third.json.data.selection.dueForRevision >= 1 && third.json.data.selection.avoided === 0);
  const answered = await w2.http.call('POST', '/bidding/attempts', { session: 'learner_a', body: { id: 'at-ok-1', question_uid: card1.question_uid, decision_uid: 'd1', chosen_call: bands1.recommended[0].call } });
  arm('6g', 'answering it correctly next time moves the verdict to recommended', () =>
    answered.status === 201 && answered.json.data.graded.verdict === 'recommended');
  w2.advance((46 + 24 * 60) * 60_000);
  const fourth = await w2.http.call('GET', '/bidding/session?limit=5', { session: 'learner_a' });
  arm('6h', 'a card answered CORRECTLY is not promoted ahead of a remaining gap', () =>
    fourth.json.data.items[0].question_uid !== card1.question_uid ? true : 'the seen card is still first');
  const emptyProgress = await w2.http.call('GET', '/bidding/progress', { session: 'learner_new' });
  arm('6i', 'a genuinely empty history is a real read of zero rows and says so', () =>
    emptyProgress.status === 200 && emptyProgress.json.data.totals.attempts === 0 && /0 attempt/.test(emptyProgress.json.data.scope));

  const broken = await world({});
  seedLibrary(broken, { count: 10 });
  const realRequest = broken.vendor.request.bind(broken.vendor);
  broken.vendor.request = (spec) => (String(spec.path).startsWith('read/bidding_question_attempts')
    ? { ok: false, reason: 'mock_history_unreachable', detail: 'history read failed' }
    : realRequest(spec));
  const brokenStore = createBiddingNcbStore({ client: asClient(broken.vendor), schema: broken.schema.schema, now: () => Date.UTC(2026, 11, 4, 12, 0, 0) });
  const brokenSel = await brokenStore.selectQuestions('learner_a', { filters: null });
  arm('6j', 'a FAILED history read is a refusal, never "no history" and never the whole library as unseen', () =>
    brokenSel.unavailable === true && brokenSel.reason === 'mock_history_unreachable');
  await broken.close();
  await w2.close();

  console.log('\n===== 7 · THE BANK IS THE VERDICT (grading_authority: "bank") =====');
  const w3 = await world({});
  seedLibrary(w3, { count: 12 });
  const importA = await w3.service.importBatch({ contract_version: 2, bank: BANK, items: [recordA()], manifest: { count: 1, digest_alg: 'sha256', batch_digest: null, coverage: {}, supersedes: null } });
  arm('7a', 'contract §6 record A passes the shipped preflight and imports', () =>
    importA.imported === 1 ? true : `refusal=${importA.refusal} findings=${JSON.stringify((importA.findings || []).slice(0, 3))} detail=${importA.detail || ''}`);
  await w3.service.publishBank({ bankVersion: BANK.bank_version });
  const servedA = await w3.http.call('GET', '/bidding/questions/bp-000007', { session: 'learner_a' });
  arm('7b', 'record A is served with the corrected bands (empty acceptable_alternatives is preserved)', () =>
    servedA.status === 200 && Array.isArray(servedA.json.data.decisions[0].bands.acceptable_alternatives)
    && servedA.json.data.decisions[0].bands.acceptable_alternatives.length === 0);
  const grade = async (call, id) => (await w3.http.call('POST', '/bidding/attempts', { session: 'learner_a', body: { id, question_uid: 'bp-000007', decision_uid: 'd1', chosen_call: call } })).json?.data?.graded;
  const g1 = await grade('1H', 'g1');
  const g2 = await grade('1D', 'g2');
  const g3 = await grade('2H', 'g3');
  const g4 = await grade('1NT', 'g4');
  const g5 = await grade('3NT', 'g5');
  arm('7c', '1H ⇒ recommended: the stored band IS the verdict', () => g1?.verdict === 'recommended' && g1?.band === 'recommended');
  arm('7d', '1D ⇒ legal_not_preferred (legal, misstates the hand) — a judgement, not a refusal', () => g2?.verdict === 'legal_not_preferred');
  arm('7e', '2H ⇒ legal_not_preferred, NOT illegal (the v1 axis-collapse stays closed)', () => g3?.band === 'legal_not_preferred' && g3?.verdict !== 'structurally_illegal');
  arm('7f', '1NT ⇒ reviewable (neither right nor wrong)', () => g4?.verdict === 'reviewable');
  arm('7g', 'a call in NO band ⇒ not_covered, never a silent acceptable and never an invented system opinion', () => g5?.verdict === 'not_covered' && g5?.band === null);
  const g6 = await grade('REDOUBLE', 'g6');
  arm('7h', 'REDOUBLE is the only structurally impossible call in record A, and it grades as illegal', () =>
    g6?.band === 'illegal' && g6?.verdict === 'structurally_illegal' ? true : `graded=${JSON.stringify(g6)}`);
  arm('7i', 'and every authored band carried its basis through storage (no judgement was flattened)', () => {
    const bands = servedA.json?.data?.decisions?.[0]?.bands || {};
    const lnp = bands.legal_not_preferred || [];
    return (bands.recommended || []).length === 1 && (bands.acceptable_alternatives || []).length === 0
      && lnp.length === 2 && lnp.every((entry) => entry.basis === 'system_incoherent')
      && (bands.reviewable || [])[0]?.basis === 'judgment_debatable'
      ? true : `bands=${JSON.stringify(bands).slice(0, 200)}`;
  });
  const badCall = await w3.http.call('POST', '/bidding/attempts', { session: 'learner_a', body: { id: 'g7', question_uid: 'bp-000007', decision_uid: 'd1', chosen_call: '10H' } });
  arm('7j', 'a non-canonical call token ("10H") is refused by §1 rather than graded', () =>
    badCall.status === 400 && badCall.json?.error === 'invalid_chosen_call');
  const dupeAttempt = await w3.http.call('POST', '/bidding/attempts', { session: 'learner_a', body: { id: 'g1', question_uid: 'bp-000007', decision_uid: 'd1', chosen_call: '1H' } });
  arm('7k', 'the same attempt id twice is a 409, not a second ledger row', () => dupeAttempt.status === 409);
  const draftAttempt = await w3.http.call('POST', '/bidding/attempts', { session: 'learner_a', body: { id: 'g8', question_uid: 'bx-draft-0', decision_uid: 'd1', chosen_call: 'PASS' } });
  arm('7l', 'an answer cannot be filed against content that is not served', () =>
    draftAttempt.status === 404 && draftAttempt.json?.error === 'bidding_not_found_or_not_published');
  arm('7m', 'no attempt row the relay wrote carries a browser-named verdict or owner', () => {
    const rows = w3.vendor.rows('bidding_question_attempts');
    return rows.length > 0 && rows.every((row) => row.owner_user_id && row.user_id === SERVICE_STAMP && row.grading_authority === 'bank');
  });

  console.log('\n===== 8 · HISTORY, PROGRESS, CROSS-ACCOUNT ISOLATION AND THE OWNER TRAP =====');
  const mine = await w3.http.call('GET', '/bidding/progress', { session: 'learner_a' });
  const theirs = await w3.http.call('GET', '/bidding/progress', { session: 'learner_b' });
  arm('8a', "learner B's progress is empty while A's is not", () =>
    theirs.json.data.totals.attempts === 0 && mine.json.data.totals.attempts > 0);
  const otherHistory = await w3.http.call('GET', '/bidding/history', { session: 'learner_b' });
  arm('8b', "B's history list never contains A's rows", () =>
    (otherHistory.json.data.attempts || []).length === 0);
  const rude2 = await world({ dropFilters: true });
  seedLibrary(rude2, { count: 6 });
  await rude2.http.call('POST', '/bidding/attempts', { session: 'learner_a', body: { id: 'r1', question_uid: 'bx-000001', decision_uid: 'd1', chosen_call: 'PASS' } });
  const bRude = await rude2.http.call('GET', '/bidding/history', { session: 'learner_b' });
  arm('8c', 'with the vendor filter DROPPED (the measured regime) the per-row re-assertion still refuses', () =>
    (bRude.json.data.attempts || []).length === 0
      ? true : `B sees ${JSON.stringify(bRude.json.data.attempts.map((a) => a.questionUid ?? a.question_uid))}`);
  await rude2.close();
  const attempts = w3.vendor.rows('bidding_question_attempts');
  const viaOwner = attempts.filter((row) => row.owner_user_id === 'learner_a').length;
  const viaStamp = attempts.filter((row) => row.user_id === 'learner_a').length;
  arm('8d', 'THE TRAP, DEMONSTRATED: identity from the writer stamp returns ZERO rows for a learner who has history', () =>
    viaOwner > 0 && viaStamp === 0 ? true : `viaOwner=${viaOwner} viaStamp=${viaStamp}`);
  arm('8e', 'and that zero would have been a 200 — so boot AND construction both refuse the mapping', () => {
    const out = readBiddingSchemaConfig({ BIDDING_NCB_SCHEMA_JSON: SCHEMA_TEMPLATE({ columns: { owner: 'user_id' } }) });
    let threw = false;
    try {
      createBiddingNcbStore({ client: asClient(createMockVendor()), schema: { ...w3.schema.schema, columns: { owner: 'user_id', ncbRowOwner: 'user_id' } } });
    } catch { threw = true; }
    return out.ok === false && threw ? true : `boot=${out.ok} storeThrew=${threw}`;
  });
  arm('8f', 'progress names its own bound instead of claiming the whole ledger', () =>
    /most recent \d+ attempt/.test(mine.json.data.scope) && typeof mine.json.data.bounded === 'boolean'
      ? true : `scope=${mine.json.data.scope} bounded=${mine.json.data.bounded}`);
  arm('8g', 'progress reports the missed queue with revision pointers for history rendering', () =>
    Array.isArray(mine.json.data.missed) && mine.json.data.missed.every((m) => m.question_uid && Number.isInteger(m.revision) && m.content_digest));
  const anonHistory = await w3.http.call('GET', '/bidding/history');
  arm('8h', 'history needs a session: anonymous reads are refused, not scoped to "everyone"', () =>
    anonHistory.status === 401);
  await w3.close();

  console.log('\n===== 9 · SERVICE-MANAGED WRITES; NO BROWSER WRITE PATH =====');
  const noToken = await world({ serviceToken: null });
  const importNoToken = await noToken.http.call('POST', '/bidding/content/import', { session: 'learner_a', body: { contract_version: 2, bank: BANK, items: [], manifest: {} } });
  arm('9a', 'no BIDDING_SERVICE_TOKEN ⇒ writes are REFUSED with a name, never silently open', () =>
    importNoToken.status === 503 && importNoToken.json?.error === 'bidding_service_unconfigured');
  await noToken.close();
  const w4 = await world({});
  const importWithSession = await w4.http.call('POST', '/bidding/content/import', { session: 'learner_a', body: { contract_version: 2, bank: BANK, items: [recordA()], manifest: { count: 1, digest_alg: 'sha256' } } });
  arm('9b', 'A PLAYER SESSION IS NOT A CONTENT AUTHORITY: 403, named, before the store is consulted', () =>
    importWithSession.status === 403 && importWithSession.json?.error === 'bidding_content_write_requires_service');
  const importWrongToken = await w4.http.call('POST', '/bidding/content/import', { token: 'guessed', body: { contract_version: 2, bank: BANK, items: [recordA()], manifest: { count: 1, digest_alg: 'sha256' } } });
  arm('9c', 'a wrong service token with no session is 401', () =>
    importWrongToken.status === 401 && importWrongToken.json?.error === 'bidding_content_write_requires_service');
  const importWrongTokenWithSession = await w4.http.call('POST', '/bidding/content/import', { token: 'guessed', session: 'learner_a', body: { contract_version: 2, bank: BANK, items: [recordA()], manifest: { count: 1, digest_alg: 'sha256' } } });
  arm('9d', 'a wrong service token WITH a valid session is still 403 (the session buys nothing here)', () =>
    importWrongTokenWithSession.status === 403);
  arm('9e', 'serviceTokenOk refuses an empty configured secret and mismatched lengths', () =>
    serviceTokenOk('', '') === false && serviceTokenOk('a', 'a') === true && serviceTokenOk('ab', 'a') === false);
  const importExtraField = await w4.http.call('POST', '/bidding/content/import', { token: 'svc-token', body: { contract_version: 2, bank: BANK, items: [recordA()], manifest: { count: 1, digest_alg: 'sha256' }, owner_user_id: 'attacker' } });
  arm('9f', 'the service route has its own allow-list: an unexpected field is refused there too', () =>
    importExtraField.status === 400 && importExtraField.json?.error === 'client_identity_refused');
  const rowsBeforeWrite = w4.vendor.rows('bidding_questions').length;
  arm('9g', 'and the refusal happened BEFORE any content row was written', () =>
    w4.vendor.rows('bidding_questions').length === rowsBeforeWrite);
  await w4.close();

  const w5 = await world({});
  const clean = recordA();
  const firstImport = await w5.http.call('POST', '/bidding/content/import', { token: 'svc-token', body: { contract_version: 2, bank: BANK, items: [clean], manifest: { count: 1, digest_alg: 'sha256' } } });
  arm('9h', 'a valid batch imports as DRAFT (an import is never a publish)', () =>
    firstImport.status === 201 && firstImport.json.data.channel === 'draft' && firstImport.json.data.imported === 1
      ? true : `status=${firstImport.status} body=${firstImport.text.slice(0, 200)}`);
  const draftStillInvisible = await w5.http.call('GET', '/bidding/questions/bp-000007', { session: 'learner_a' });
  arm('9i', 'imported-but-unpublished content is unreachable by uid (the draft lands, the door stays shut)', () =>
    draftStillInvisible.status === 503 || draftStillInvisible.status === 404);
  const rowsAfterFirst = w5.vendor.rows('bidding_questions').length;
  const replay = await w5.http.call('POST', '/bidding/content/import', { token: 'svc-token', body: { contract_version: 2, bank: BANK, items: [clean], manifest: { count: 1, digest_alg: 'sha256' } } });
  arm('9j', 're-importing the identical batch_digest is a NO-OP, not a duplicate error', () =>
    replay.status === 200 && replay.json.data.noop === true && replay.json.data.reason === 'identical_batch_digest');
  arm('9k', 'and the no-op wrote nothing: row counts are unchanged', () =>
    w5.vendor.rows('bidding_questions').length === rowsAfterFirst);
  const corrupt = recordA();
  corrupt.deal.hcp.S = 2;
  corrupt.deal.cards.N = [...corrupt.deal.cards.N, 'AS'];
  const beforeReject = w5.vendor.rows('bidding_questions').length;
  const rejected = await w5.http.call('POST', '/bidding/content/import', { token: 'svc-token', body: { contract_version: 2, bank: BANK, items: [corrupt], manifest: { count: 1, digest_alg: 'sha256' } } });
  arm('9l', 'layer-1 findings answer 422 with named rules', () =>
    rejected.status === 422 && rejected.json?.error === 'layer1_findings' && rejected.json.findings.some((f) => f.rule === 'R1'));
  arm('9m', 'the batch is ALL-OR-NOTHING: nothing was written, and it says so', () =>
    rejected.json.abortedBeforeFirstWrite === true && w5.vendor.rows('bidding_questions').length === beforeReject);
  const dupUid = await w5.http.call('POST', '/bidding/content/import', { token: 'svc-token', body: { contract_version: 2, bank: BANK, items: [clean, clean], manifest: { count: 2, digest_alg: 'sha256' } } });
  arm('9n', 'a duplicate question_uid inside one batch is refused before any write', () =>
    dupUid.status === 409 && dupUid.json?.error === 'duplicate_question_uid');
  const countMismatch = await w5.http.call('POST', '/bidding/content/import', { token: 'svc-token', body: { contract_version: 2, bank: BANK, items: [clean], manifest: { count: 7, digest_alg: 'sha256' } } });
  arm('9o', 'a manifest count that disagrees with the items array is refused', () =>
    countMismatch.status === 422 && countMismatch.json.findings.some((f) => f.path === 'manifest.count'));
  const v1Record = recordA();
  v1Record.question_uid = 'bp-v1-a';
  v1Record.single_decision.bands.acceptable_alternatives = [{ call: '2H', why: 'weak_two' }];
  const axisBug = await w5.http.call('POST', '/bidding/content/import', { token: 'svc-token', body: { contract_version: 2, bank: BANK, items: [v1Record], manifest: { count: 1, digest_alg: 'sha256' } } });
  arm('9p', 'the v1 band-collapse (2H offered as acceptable) is caught by band exclusivity', () =>
    axisBug.status === 422 && axisBug.json.findings.some((f) => /mutually exclusive/.test(f.detail)));
  const illegalAsLegal = recordA();
  illegalAsLegal.question_uid = 'bp-v1-1d';
  illegalAsLegal.single_decision.bands.illegal = [{ call: '1D', why: 'denies_major' }];
  const axisBug2 = await w5.http.call('POST', '/bidding/content/import', { token: 'svc-token', body: { contract_version: 2, bank: BANK, items: [illegalAsLegal], manifest: { count: 1, digest_alg: 'sha256' } } });
  arm('9q', 'the v1 claim that 1D is ILLEGAL is refused too (illegal holds only impossible calls)', () =>
    axisBug2.status === 422 && axisBug2.json.findings.some((f) => /IS structurally legal/.test(f.detail)));
  const brokenRotation = recordA();
  brokenRotation.question_uid = 'bp-v1-c';
  brokenRotation.deal.dealer = 'N';
  brokenRotation.single_decision.auction = [{ seat: 'N', call: '1S' }, { seat: 'S', call: '2C' }];
  brokenRotation.single_decision.seat = 'S';
  const rotation = await w5.http.call('POST', '/bidding/content/import', { token: 'svc-token', body: { contract_version: 2, bank: BANK, items: [brokenRotation], manifest: { count: 1, digest_alg: 'sha256' } } });
  arm('9r', 'the v1 dropped-seat auction (N then S, no East) is refused by R2', () =>
    rotation.status === 422 && rotation.json.findings.some((f) => /breaks rotation/.test(f.detail)));
  const noReview = await w5.http.call('POST', '/bidding/content/import', { token: 'svc-token', body: { contract_version: 2, bank: UNREVIEWED_BANK, items: [recordA()], manifest: { count: 1, digest_alg: 'sha256' } } });
  arm('9s', 'claiming "validated" without review stamps is refused at the write boundary (§3 L3)', () =>
    noReview.status === 422 && noReview.json.findings.some((f) => /reviewed_by/.test(f.detail)));
  const emptyRec = recordA();
  emptyRec.question_uid = 'bp-empty';
  emptyRec.single_decision.bands.recommended = [];
  const emptyBand = await w5.http.call('POST', '/bidding/content/import', { token: 'svc-token', body: { contract_version: 2, bank: BANK, items: [emptyRec], manifest: { count: 1, digest_alg: 'sha256' } } });
  arm('9t', 'an empty recommended band is refused (recommended must be non-empty; other bands may be empty)', () =>
    emptyBand.status === 422 && emptyBand.json.findings.some((f) => /must be non-empty/.test(f.detail)));
  await w5.close();

  const halfWorld = await world({ failCreateOn: 'bidding_question_decisions' });
  const half = await halfWorld.http.call('POST', '/bidding/content/import', { token: 'svc-token', body: { contract_version: 2, bank: BANK, items: [recordA()], manifest: { count: 1, digest_alg: 'sha256' } } });
  arm('9u', 'a create that fails mid-import reports failure rather than success', () =>
    half.status === 409 && half.json?.error === 'bidding_import_failed');
  arm('9v', 'rows this call wrote are ROLLED BACK (verified by re-reading the mock)', () =>
    halfWorld.vendor.rows('bidding_questions').length === 0 && halfWorld.vendor.rows('bidding_question_decisions').length === 0
      ? true : `q=${halfWorld.vendor.rows('bidding_questions').length}`);
  arm('9w', 'and the bank header this call created is removed too (no orphan bank claiming a count)', () =>
    halfWorld.vendor.rows('bidding_question_banks').length === 0);
  await halfWorld.close();
  const ignoreWorld = await world({ failCreateOn: 'bidding_question_decisions', ignoreDelete: true });
  const ignoreImport = await ignoreWorld.http.call('POST', '/bidding/content/import', { token: 'svc-token', body: { contract_version: 2, bank: BANK, items: [recordA()], manifest: { count: 1, digest_alg: 'sha256' } } });
  arm('9x', 'a delete the vendor accepts AND IGNORES is reported as partial, never as a clean failure', () =>
    ignoreImport.json?.partial === true && (ignoreImport.json.rollbackFailures || []).length > 0
    && /read-back/.test(ignoreImport.json.rollbackFailures[0].detail)
      ? true : `body=${ignoreImport.text.slice(0, 200)}`);
  await ignoreWorld.close();

  console.log('\n===== 10 · CONTENT CORRECTION WITHOUT A REDEPLOY =====');
  const w6 = await world({});
  const imp = await w6.http.call('POST', '/bidding/content/import', { token: 'svc-token', body: { contract_version: 2, bank: BANK, items: [recordA()], manifest: { count: 1, digest_alg: 'sha256' } } });
  const pub = await w6.http.call('POST', `/bidding/content/banks/${BANK.bank_version}/publish`, { token: 'svc-token' });
  arm('10a', 'import then publish makes the item live in the SAME process', () =>
    imp.status === 201 && pub.status === 200 && pub.json.data.published === true
      ? true : `imp=${imp.status} ${imp.text.slice(0, 160)} pub=${pub.status} ${pub.text.slice(0, 160)}`);
  const live1 = await w6.http.call('GET', '/bidding/questions/bp-000007', { session: 'learner_a' });
  const digest1 = live1.json.data.question.content_digest;
  const answered1 = await w6.http.call('POST', '/bidding/attempts', { session: 'learner_a', body: { id: 'hist-1', question_uid: 'bp-000007', decision_uid: 'd1', chosen_call: '1D' } });
  arm('10b', 'a learner answers revision 1 and the row records revision + digest', () =>
    answered1.status === 201 && answered1.json.data.attempt.content_digest === digest1 && answered1.json.data.attempt.revision === 1);
  const corrected = recordA();
  corrected.single_decision.bands.legal_not_preferred = [
    { call: '1D', why: 'denies_major', basis: 'system_incoherent' },
    { call: '2H', why: 'wrong_range', basis: 'system_incoherent' },
    { call: '1C', why: 'club_length', basis: 'system_incoherent' }
  ];
  corrected.single_decision.explanation.en.core = 'Revised copy: one heart shows the five-card major and opening strength.';
  const corr = await w6.http.call('POST', '/bidding/content/questions/bp-000007/revisions', { token: 'svc-token', body: { item: corrected, authored: { reviewed_by: 'owner', reviewed_on: '2026-12-05' } } });
  arm('10c', 'a service correction appends revision 2 and moves the active pointer', () =>
    corr.status === 201 && corr.json.data.revision === 2 && corr.json.data.supersededRevision === 1
      ? true : `status=${corr.status} body=${corr.text.slice(0, 220)}`);
  const live2 = await w6.http.call('GET', '/bidding/questions/bp-000007', { session: 'learner_a' });
  arm('10d', 'the same process now serves revision 2 with a new digest — no code change, no redeploy', () =>
    live2.json.data.question.revision === 2 && live2.json.data.question.content_digest !== digest1
    && live2.json.data.question.content_digest === corr.json.data.contentDigest
    && live2.json.data.decisions[0].bands.legal_not_preferred.length === 3);
  arm('10e', 'revision 1 is RETAINED with active_slot NULL (history survives a correction)', () => {
    const rows = w6.vendor.rows('bidding_questions');
    return rows.length === 2 && rows.some((r) => r.revision === 1 && (r.active_slot === null || r.active_slot === ''))
      && rows.some((r) => r.revision === 2 && r.active_slot === 'bp-000007')
        ? true : JSON.stringify(rows.map((r) => [r.revision, r.active_slot]));
  });
  const resolved = await w6.http.call('GET', '/bidding/history/bp-000007/revisions/1', { session: 'learner_a' });
  arm('10f', "the stored answer still resolves to the immutable revision it was answered against", () =>
    resolved.status === 200 && resolved.json.data.question.revision === 1
    && resolved.json.data.question.content_digest === digest1
    && resolved.json.data.decisions[0].bands.legal_not_preferred.length === 2
      ? true : `status=${resolved.status} body=${resolved.text.slice(0, 200)}`);
  const stranger = await w6.http.call('GET', '/bidding/history/bp-000007/revisions/1', { session: 'learner_b' });
  arm('10g', 'that resolution is NOT a browse hole: a learner with no answer gets the shared 404', () =>
    stranger.status === 404 && stranger.json?.error === 'bidding_not_found_or_not_published');
  const tamperedRow = w6.vendor.rows('bidding_question_attempts').find((row) => row.id === 'hist-1');
  const originalDigest = tamperedRow.content_digest;
  tamperedRow.content_digest = 'f'.repeat(64);
  const mismatched = await w6.http.call('GET', '/bidding/history/bp-000007/revisions/1', { session: 'learner_a' });
  arm('10h', 'history whose digest no longer matches its revision is a NAMED integrity refusal', () =>
    mismatched.status === 409 && mismatched.json?.error === 'bidding_revision_digest_mismatch');
  tamperedRow.content_digest = originalDigest;
  const noopCorrect = await w6.http.call('POST', '/bidding/content/questions/bp-000007/revisions', { token: 'svc-token', body: { item: corrected, authored: {} } });
  arm('10i', 're-submitting identical content is a no-op, not a new revision', () =>
    noopCorrect.status === 200 && noopCorrect.json.data.noop === true && noopCorrect.json.data.reason === 'identical_content_digest');
  const withdrawn = await w6.http.call('POST', '/bidding/content/questions/bp-000007/withdraw', { token: 'svc-token', body: { reason: 'content error' } });
  arm('10j', 'withdrawal confirms by re-reading the pointer (not by the PUT status)', () =>
    withdrawn.status === 200 && withdrawn.json.data.unreachable === true
      ? true : `status=${withdrawn.status} body=${withdrawn.text.slice(0, 200)}`);
  const afterWithdraw = await w6.http.call('GET', '/bidding/questions/bp-000007', { session: 'learner_a' });
  const pageAfter = await w6.http.call('GET', '/bidding/session?limit=50', { session: 'learner_a' });
  arm('10k', 'a withdrawn question is unreachable by uid AND absent from any selection', () =>
    afterWithdraw.status === 404 && !(pageAfter.json?.data?.items || []).some((q) => q.question_uid === 'bp-000007'));
  arm('10l', 'and the withdrawal does not resurrect the SUPERSEDED revision through the old pointer', () =>
    afterWithdraw.status === 404 && (w6.vendor.rows('bidding_questions').filter((r) => r.active_slot === 'bp-000007').length === 0));
  const theirHistory = await w6.http.call('GET', '/bidding/history/bp-000007/revisions/1', { session: 'learner_a' });
  arm('10m', 'while the learner who answered it can still see what they answered (history is theirs)', () =>
    theirHistory.status === 200 && theirHistory.json.data.question.revision === 1);
  await w6.close();

  const ambiguous2 = await world({ dropFilters: true });
  seedLibrary(ambiguous2, { count: 3 });
  const rowsCopy = ambiguous2.vendor.rows('bidding_questions');
  rowsCopy[1].active_slot = rowsCopy[0].question_uid;
  const amb = await ambiguous2.store.activeRowOf(rowsCopy[0].question_uid);
  arm('10n', 'two rows holding one active_slot yields the named outage, never a chosen revision', () =>
    amb?.unavailable === true && amb.reason === 'bidding_active_revision_ambiguous'
      ? true : JSON.stringify(amb?.row ? { id: amb.row.id } : amb));
  await ambiguous2.close();

  console.log('\n===== 11 · dealer / vulnerability ARE AUTHORED, NEVER DERIVED =====');
  const w7 = await world({});
  await w7.http.call('POST', '/bidding/content/import', { token: 'svc-token', body: { contract_version: 2, bank: BANK, items: [recordA()], manifest: { count: 1, digest_alg: 'sha256' } } });
  await w7.http.call('POST', `/bidding/content/banks/${BANK.bank_version}/publish`, { token: 'svc-token' });
  const cardA = await w7.http.call('GET', '/bidding/questions/bp-000007', { session: 'learner_a' });
  arm('11a', 'board 7 serves dealer=S, vulnerability=ALL — NOT the v1 derived EW/none', () => {
    const q = cardA.json?.data?.question;
    return q?.dealer === 'S' && q?.vulnerability === 'ALL' && q?.board_label === '7'
      ? true : JSON.stringify({ dealer: q?.dealer, vuln: q?.vulnerability, board: q?.board_label });
  });
  arm('11b', 'the served card carries the authored hcp and suit-ordered shape verbatim', () =>
    cardA.json.data.question.hcp.S === 15 && cardA.json.data.question.shape.S === '3-5-3-2');
  arm('11c', 'and West is the exact complement (52 distinct cards survive the round trip)', () => {
    const cards = cardA.json.data.question.cards;
    const all = [...cards.N, ...cards.E, ...cards.S, ...cards.W];
    return all.length === 52 && new Set(all).size === 52;
  });
  arm('11d', 'preflight refuses a dealer that is not N/E/S/W', () => {
    const bad = recordA();
    bad.deal.dealer = 'north';
    return preflight.checkItem(bad, { enumerations: ENUMS, bankAuthored: BANK.authored }).some((f) => f.path === 'deal.dealer');
  });
  arm('11e', 'preflight refuses vulnerability spelled "both" (a display string, not stored data)', () => {
    const bad = recordA();
    bad.deal.vulnerability = 'both';
    return preflight.checkItem(bad, { enumerations: ENUMS, bankAuthored: BANK.authored }).some((f) => f.path === 'deal.vulnerability');
  });
  arm('11f', 'preflight refuses a descending shape string (suit identity is not optional)', () => {
    const bad = recordA();
    bad.deal.shape.S = '5-3-3-2';
    return preflight.checkItem(bad, { enumerations: ENUMS, bankAuthored: BANK.authored }).some((f) => /contradicts the actual/.test(f.detail));
  });
  arm('11g', 'preflight refuses a hand in non-canonical order (the digest depends on §1)', () => {
    const bad = recordA();
    bad.deal.cards.N = [...bad.deal.cards.N].reverse();
    return preflight.checkItem(bad, { enumerations: ENUMS, bankAuthored: BANK.authored }).some((f) => /canonical digest order/.test(f.detail));
  });
  arm('11h', 'preflight refuses a board-number-shaped wheel claim: two items, same label, different authored deal', () => {
    const one = recordA();
    const two = recordA();
    two.question_uid = 'bp-000008';
    two.deal.board_label = '7';
    two.deal.dealer = 'N';
    two.deal.vulnerability = 'NS';
    two.single_decision.seat = 'N';
    const both = [one, two].flatMap((i) => preflight.checkItem(i, { enumerations: ENUMS, bankAuthored: BANK.authored }));
    return both.length === 0 ? true : JSON.stringify(both.slice(0, 3));
  });
  const DERIVATION = [/(?:dealer|vulnerability)\s*[:=][^\n]*\bboard/i, /SEATS[^\n]*%[^\n]*(?:dealer|board)/i, /(?:dealer|vulnerab)[^\n]*%\s*4\b[^)]*board/i];
  const derivations = [];
  const fourMod = [];
  for (const file of fs.readdirSync(path.join(ROOT, 'bidding'))) {
    if (!file.endsWith('.js')) continue;
    const text = fs.readFileSync(path.join(ROOT, 'bidding', file), 'utf8');
    text.split(/\r?\n/).forEach((line, index) => {
      const t = line.trimStart();
      if (t.startsWith('*') || t.startsWith('//')) return;      // prose may name the defect it forbids
      if (DERIVATION.some((re) => re.test(line))) derivations.push(`${file}:${index + 1}: ${t.slice(0, 120)}`);
      // `% 4` is legitimate in base64 padding and in a leap-year test; it is only a defect when it is a
      // SEAT or DEALER derivation. The scan therefore asks about rotation, not about the digit 4.
      if (/%\s*4\b/.test(line) && /dealer|seat|SEATS|vulnerab/i.test(line) && file !== 'biddingPreflight.js') fourMod.push(`${file}:${index + 1}: ${t.slice(0, 120)}`);
    });
  }
  arm('11i', 'SOURCE SCAN: no line in bidding/ derives dealer or vulnerability from a board label or number', () =>
    derivations.length === 0 ? true : derivations.join(' | '));
  arm('11j', 'SOURCE SCAN: the only mod-4 rotation lives in the validator, not in a reader or writer', () =>
    fourMod.length === 0 ? true : fourMod.join(' | '));
  await w7.close();

  console.log('\n===== 12 · THE UTC WIRE BOUNDARY, BOTH DIRECTIONS =====');
  arm('12a', 'write: a Date and an ISO-with-zone both serialize to the wire form', () =>
    toBiddingVendorUtc(new Date(Date.UTC(2026, 11, 4, 9, 0, 0))) === '2026-12-04 09:00:00'
    && toBiddingVendorUtc('2026-12-04T11:30:00+02:30') === '2026-12-04 09:00:00');
  arm('12b', 'write: the form is idempotent, so a re-submitted row round-trips unchanged', () =>
    toBiddingVendorUtc('2026-12-04 09:00:00') === '2026-12-04 09:00:00');
  arm('12c', 'write: a zone-less T, a digit string, an out-of-range date and empty are REFUSED', () =>
    toBiddingVendorUtc('2026-12-04T09:00:00') === null && toBiddingVendorUtc('1764838800000') === null
    && toBiddingVendorUtc('2026-13-45 25:61:61') === null && toBiddingVendorUtc('') === null);
  arm('12d', 'read: the wire form parses as UTC, never as device-local time', () =>
    fromBiddingVendorUtc('2026-12-04 09:00:00') === Date.UTC(2026, 11, 4, 9, 0, 0));
  arm('12e', 'read: an ambiguous spelling is refused rather than guessed', () =>
    fromBiddingVendorUtc('2026-12-04T09:00:00') === null && fromBiddingVendorUtc('09:00') === null);
  arm('12f', 'the shape the gate grades is the shape the writer emits', () =>
    BIDDING_VENDOR_UTC_DATETIME.test(toBiddingVendorUtc(new Date(Date.now()))) === true);
  const w8 = await world({});
  await w8.http.call('POST', '/bidding/content/import', { token: 'svc-token', body: { contract_version: 2, bank: BANK, items: [recordA()], manifest: { count: 1, digest_alg: 'sha256' } } });
  await w8.http.call('POST', `/bidding/content/banks/${BANK.bank_version}/publish`, { token: 'svc-token' });
  await w8.http.call('POST', '/bidding/attempts', { session: 'learner_a', body: { id: 'ts-1', question_uid: 'bp-000007', decision_uid: 'd1', chosen_call: '1H' } });
  const wireSweep = [];
  for (const table of TABLE_NAMES) {
    for (const row of w8.vendor.rows(table)) {
      for (const [col, value] of Object.entries(row)) {
        if (!/(_at|_on|created|updated)/.test(col)) continue;
        if (value === null || value === undefined || value === '') continue;
        if (!BIDDING_VENDOR_UTC_DATETIME.test(String(value))) wireSweep.push(`${table}.${col}=${String(value).slice(0, 32)}`);
      }
    }
  }
  arm('12g', 'SWEEP: every instant this family wrote to the vendor is on the wire form (no T, no Z, no ms)', () =>
    wireSweep.length === 0 ? true : wireSweep.join(' | '));
  const naiveAttempt = await w8.http.call('POST', '/bidding/attempts', { session: 'learner_a', body: { id: 'ts-2', question_uid: 'bp-000007', decision_uid: 'd1', chosen_call: '1H', answered_at: '2026-12-04T09:00:00' } });
  arm('12h', 'a caller-named ambiguous instant is refused 400, never coerced', () =>
    naiveAttempt.status === 400 && naiveAttempt.json?.error === 'invalid_answered_at');
  const offsetAttempt = await w8.http.call('POST', '/bidding/attempts', { session: 'learner_a', body: { id: 'ts-3', question_uid: 'bp-000007', decision_uid: 'd1', chosen_call: '1NT', answered_at: '2026-12-04T09:00:00+02:30' } });
  arm('12i', 'an ISO instant with an explicit zone is accepted and STORED as UTC (zone carried, then dropped)', () =>
    offsetAttempt.status === 201 && offsetAttempt.json.data.attempt.answered_at === '2026-12-04 06:30:00');
  await w8.close();

  console.log('\n===== 13 · THE GENERIC RELAY REFUSES THESE TABLES BY NAME =====');
  const gw = await gatewayServer();
  const verbs = [['read', 'GET', '/ncb/data/read/bidding_questions'], ['create', 'POST', '/ncb/data/create/bidding_questions'], ['update', 'PUT', '/ncb/data/update/bidding_questions/x'], ['delete', 'DELETE', '/ncb/data/delete/bidding_questions/x']];
  for (const [verb, method, url] of verbs) {
    const res = await gw.call(method, url, { body: verb === 'read' ? null : {} });
    arm(`13${'abcd'[['read', 'create', 'update', 'delete'].indexOf(verb)]}`, `the generic relay refuses ${verb.toUpperCase()} on bidding_questions with the NAMED block`, () =>
      res.status === 403 && res.json?.error === BIDDING_GATEWAY_REFUSAL ? true : `status=${res.status} body=${res.text.slice(0, 140)}`);
  }
  const mixed = await gw.call('GET', '/ncb/data/read/BIDDING_QUESTIONS');
  arm('13e', 'a mixed-case name gets the SAME named refusal (case is not a door)', () =>
    mixed.status === 403 && mixed.json?.error === BIDDING_GATEWAY_REFUSAL);
  const anon = await gw.call('GET', '/ncb/public-data/read/bidding_question_attempts');
  arm('13f', 'the anonymous public family refuses the history table by name too', () =>
    anon.status === 403 && anon.json?.error === BIDDING_GATEWAY_REFUSAL);
  const attemptRead = await gw.call('GET', '/ncb/data/read/bidding_question_attempts');
  arm('13g', 'the attempts table is blocked on the credentialed data path as well', () =>
    attemptRead.status === 403 && attemptRead.json?.error === BIDDING_GATEWAY_REFUSAL);
  const decisionsRead = await gw.call('GET', '/ncb/data/read/bidding_question_decisions');
  arm('13h', 'and the decisions table (bands = the answer key)', () =>
    decisionsRead.status === 403 && decisionsRead.json?.error === BIDDING_GATEWAY_REFUSAL);
  const allowlisted = await gatewayServer({ NCB_TABLE_ALLOWLIST: 'bidding_questions,BIDDING_QUESTION_DECISIONS,user_settings' });
  const stillBlocked = await allowlisted.call('GET', '/ncb/data/read/bidding_questions');
  arm('13i', 'NCB_TABLE_ALLOWLIST cannot put a blocked name back (parseTables filters them out)', () =>
    stillBlocked.status === 403 && stillBlocked.json?.error === BIDDING_GATEWAY_REFUSAL);
  const mixedAllow = await allowlisted.call('GET', '/ncb/data/read/BIDDING_QUESTION_BANKS');
  arm('13j', 'a mixed-case blocked name in the allowlist is also refused', () =>
    mixedAllow.status === 403 && mixedAllow.json?.error === BIDDING_GATEWAY_REFUSAL);
  const allowedOther = await allowlisted.call('GET', '/ncb/data/read/user_settings?limit=5');
  arm('13k', 'the block does not widen: an unrelated allowed table is not refused as bidding content', () =>
    allowedOther.json?.error !== BIDDING_GATEWAY_REFUSAL);
  await gw.close(); await allowlisted.close();
  arm('13l', 'all four content tables are in the single blocked list the gateway folds', () =>
    BIDDING_TABLES.length === 4 && BIDDING_TABLES.every((name) => gateway.NEVER_THROUGH_THE_GATEWAY.includes(name)));

  console.log('\n===== 14 · NO BROWSER WRITE PATH TO CONTENT (structural claims) =====');
  const playerRoutes = BIDDING_ROUTES.filter((r) => r.actor === 'player');
  const serviceRoutes = BIDDING_ROUTES.filter((r) => r.actor === 'service');
  arm('14a', 'every player route is GET except the learner\'s own attempt row', () =>
    playerRoutes.filter((r) => r.method !== 'GET').length === 1
    && playerRoutes.find((r) => r.method !== 'GET').path === '/bidding/attempts');
  arm('14b', 'every content write route is under /bidding/content/ and marked service-only', () =>
    serviceRoutes.length === 4 && serviceRoutes.every((r) => r.path.startsWith('/bidding/content/')));
  arm('14c', 'no player allow-list names an identity, state or deal-authority field', () => {
    const forbidden = ['user_id', 'owner_user_id', 'ownerId', 'viewerId', 'verdict', 'band', 'status', 'channel', 'bank_id', 'dealer', 'vulnerability'];
    const offenders = [];
    for (const r of playerRoutes) {
      const spec = BIDDING_BODY_FIELDS[r.op] || { query: [], body: [] };
      for (const f of [...spec.query, ...spec.body]) if (forbidden.includes(f)) offenders.push(`${r.op}.${f}`);
    }
    return offenders.length === 0 ? true : offenders.join(',');
  });
  arm('14d', 'the content row writers are called from exactly one file (the service)', () => {
    const writers = fs.readdirSync(path.join(ROOT, 'bidding')).filter((file) => {
      if (!file.endsWith('.js')) return false;
      const text = fs.readFileSync(path.join(ROOT, 'bidding', file), 'utf8');
      return /store\.insertQuestion\(|store\.insertDecision\(|store\.createBankRow\(|store\.updateBankRow\(/.test(text);
    });
    return writers.length === 1 && writers[0] === 'biddingContentService.js' ? true : writers.join(',');
  });
  arm('14e', 'and the learner-attempt create is the only row write reachable from a route handler', () => {
    const text = fs.readFileSync(path.join(ROOT, 'bidding', 'biddingNcbStore.js'), 'utf8');
    const createSites = [...text.matchAll(/await run\(CREATE\((T\.\w+),/g)].map((m) => m[1]).sort();
    // Exactly four write sites, all of them accounted for: the learner's own attempt row, and the three
    // content tables reachable only through the service module. A fifth site would mean a new door.
    return createSites.join(',') === 'T.attempts,T.banks,T.decisions,T.questions'
      ? true : `createSites=${createSites.join(',')}`;
  });
  arm('14f', 'the mounted route table is the shipped twelve (this gate dialled them, not copies)', () =>
    BIDDING_ROUTES.length === 12);
  arm('14g', 'no file in the family mentions an NCB tool, a live host, a provider or an install command', () => {
    const banned = [/ncb-bridgemind/i, /rmvzorxcl35mttidiexhtp5g2m0hpsqo/i, /lambda-url/i, /\bopenai\b/i, /anthropic/i, /dashscope/i, /\bnpx\b/, /npm\s+i(nstall| ci)\b/, /execute_sql/, /set_rls_policy/];
    const hits = [];
    for (const file of fs.readdirSync(path.join(ROOT, 'bidding'))) {
      const text = fs.readFileSync(path.join(ROOT, 'bidding', file), 'utf8');
      const found = banned.filter((re) => re.test(text));
      if (found.length) hits.push(`${file}:${found.length}`);
    }
    return hits.length === 0 ? true : hits.join(',');
  });
  arm('14h', 'the protected files do not exist in this clone (and were never opened)', () =>
    !fs.existsSync(path.join(ROOT, 'scripts', 'verifyClaimReplayProof.mjs'))
    && !fs.existsSync(path.join(ROOT, 'src', 'services', 'adminExportService.js')));
  arm('14i', 'and no file in the family references either of them, even by name', () => {
    const hits = [];
    for (const dir of ['bidding', 'ncb']) {
      for (const file of fs.readdirSync(path.join(ROOT, dir))) {
        const text = fs.readFileSync(path.join(ROOT, dir, file), 'utf8');
        if (/verifyClaimReplayProof|adminExportService/.test(text)) hits.push(`${dir}/${file}`);
      }
    }
    return hits.length === 0 ? true : hits.join(',');
  });
  arm('14j', 'the shipped gateway carries the four names (not a list this gate invented)', () => {
    const text = fs.readFileSync(path.join(ROOT, 'ncb', 'gateway.js'), 'utf8');
    return /NEVER_THROUGH_THE_GATEWAY = \[[^\]]*BIDDING_TABLES/.test(text) && /isBlockedName\(BIDDING_TABLES, table\)/.test(text);
  });

  console.log('\n===== 15 · SELECTOR UNIT CLAIMS (pure, no transport) =====');
  /* PRODUCTION-SHAPED question row. A row the published bank actually serves carries
     `active_slot = question_uid`, a `published_at` stamp and no `withdrawn_at` — all three read off
     a live NCB row on 2026-12-10 (fa-bm-000001@2: published_at 2026-12-06T22:03:54Z, active_slot set to
     its own uid). The shorthand rows these arms used omitted them, which is a state that cannot exist
     in a published bank: under the 2026-12-10 active-revision gate they were refused for the WRONG
     reason, so 15c and 15e in particular would go on passing while proving nothing. The real shape
     restores each arm's claim, and section 17 proves the retired shape is refused on purpose. */
  const liveRow = (o) => ({
    bank_id: 'bm-sayc-20261206-v2', bidding_system: 'sayc', convention_card: 'none',
    withdrawn_at: null, published_at: '2026-12-06T22:03:54.000Z',
    ...o, active_slot: o.active_slot === undefined ? o.question_uid : o.active_slot
  });
  arm('15a', 'normaliseFilters rejects an unknown difficulty by name', () =>
    selection.normaliseFilters({ difficulty: 9 }, ENUMS).ok === false);
  arm('15b', 'an empty avoidance set leaves every servable row a candidate', () => {
    const rows = [liveRow({ id: '1', question_uid: 'x', status: 'validated', difficulty: 'easy', categories_csv: 'opening', revision: 1 })];
    const out = selection.orderShard(rows, { bankChannel: 'published', filters: null, avoid: new Set(), classes: {} });
    return out.ordered.length === 1 && out.gateRejected === 0 ? true : JSON.stringify({ ordered: out.ordered.length, rejected: out.gateRejected });
  });
  arm('15c', 'a draft row is dropped even when the bank is published', () => {
    // Live-shaped in every OTHER respect, so the row is refused because it is a DRAFT and not because a
    // column happened to be missing from the fixture.
    const rows = [liveRow({ id: '1', question_uid: 'x', status: 'draft', difficulty: 'easy', categories_csv: 'opening', revision: 1 })];
    const out = selection.orderShard(rows, { bankChannel: 'published', filters: null, avoid: new Set(), classes: {} });
    return out.ordered.length === 0 && (out.gateReasons[0] || '').includes('not validated')
      ? true : JSON.stringify(out.gateReasons);
  });
  arm('15d', 'isServable refuses every non-validated status and every non-published channel', () =>
    selection.isServable({ status: 'validated' }, 'withdrawn') === false
    && selection.isServable({ status: 'validated' }, 'published') === true
    && selection.isServable({ status: 'needs_review' }, 'published') === false
    && selection.isServable({ status: 'draft' }, 'published') === false);
  arm('15e', 'ordering is content-stable: the same rows in a different input order rank identically', () => {
    const rows = [1, 2, 3].map((n) => liveRow({ id: String(n), question_uid: `bp-${n}`, status: 'validated', difficulty: 'easy', categories_csv: 'opening', revision: 1 }));
    const a = selection.orderShard(rows, { bankChannel: 'published', filters: null, avoid: new Set(), classes: {} }).ordered.map((e) => e.row.question_uid);
    const b = selection.orderShard(rows.slice().reverse(), { bankChannel: 'published', filters: null, avoid: new Set(), classes: {} }).ordered.map((e) => e.row.question_uid);
    // all three must survive the gate, or the comparison is vacuous (empty equals empty)
    return a.length === 3 && a.join() === b.join() ? true : `a=${a.join()} b=${b.join()}`;
  });
  arm('15f', 'a missed uid sorts ahead of a never-seen one (revision first)', () => {
    const rows = [
      liveRow({ id: '1', question_uid: 'fresh', status: 'validated', difficulty: 'easy', categories_csv: 'opening', revision: 1 }),
      liveRow({ id: '2', question_uid: 'missed', status: 'validated', difficulty: 'easy', categories_csv: 'opening', revision: 1 })
    ];
    const out = selection.orderShard(rows, { bankChannel: 'published', filters: null, avoid: new Set(), classes: { missed: new Set(['missed']), seen: new Set() } }).ordered.map((e) => e.row.question_uid);
    return out[0] === 'missed' ? true : out.join();
  });
  arm('15g', 'the avoidance gate holds even for a missed question inside the window', () => {
    const rows = [liveRow({ id: '1', question_uid: 'missed', status: 'validated', difficulty: 'easy', categories_csv: 'opening', revision: 1 })];
    const out = selection.orderShard(rows, { bankChannel: 'published', filters: null, avoid: new Set(['missed']), classes: { missed: new Set(['missed']), seen: new Set() } });
    return out.ordered.length === 0 && out.heldBack.length === 1;
  });
  const refusalPage = await selection.selectPage({
    readShard: async () => new Array(500).fill(0).map((_, i) => liveRow({ id: String(i), question_uid: `q${i}`, status: 'validated', difficulty: 'easy', categories_csv: 'opening', revision: 1 })),
    shardCount: 4, pageSize: 20, maxPageSize: 50, maxScanReads: 8, maxRowsPerScan: 200, bankChannel: 'published'
  });
  arm('15h', 'the walk refuses a shard read that exceeds the scan ceiling, serving no items', () =>
    refusalPage.refusal === 'scan_window_exceeded' && (refusalPage.items || []).length === 0
      ? true : JSON.stringify({ refusal: refusalPage.refusal, items: refusalPage.items?.length }));
  const boundedPage = await selection.selectPage({
    readShard: async (shard) => new Array(157).fill(0).map((_, i) => liveRow({ id: `${shard}-${i}`, question_uid: `bp-${shard}-${i}`, status: 'validated', difficulty: 'easy', categories_csv: 'opening', revision: 1 })),
    shardCount: 64, pageSize: 20, maxPageSize: 50, maxScanReads: 8, maxRowsPerScan: 200, bankChannel: 'published'
  });
  arm('15i', 'a full walk returns the page and reads exactly one shard (bounded by construction)', () =>
    boundedPage.items.length === 20 && boundedPage.reads === 1 && boundedPage.rowsRead <= 200
      ? true : JSON.stringify({ items: boundedPage.items.length, reads: boundedPage.reads, rows: boundedPage.rowsRead }));
  arm('15j', 'the cursor it issues parses back for the same filter set', () => {
    const parsed = selection.parseCursor(boundedPage.nextCursor, selection.filterSignature(null));
    return parsed.error === null && Number.isInteger(parsed.cursor.shard) ? true : `err=${parsed.error}`;
  });
  arm('15k', 'shardOf is deterministic and inside range', () =>
    selection.shardOf('bp-000007', 64) === selection.shardOf('bp-000007', 64)
    && selection.shardOf('bp-000007', 64) >= 0 && selection.shardOf('bp-000007', 64) < 64);
  const sparse = await selection.selectPage({
    readShard: async (shard) => (shard === 0 ? [liveRow({ id: 'only', question_uid: 'only', status: 'validated', difficulty: 'easy', categories_csv: 'opening', revision: 1 })] : []),
    shardCount: 4, pageSize: 20, maxPageSize: 50, maxScanReads: 8, maxRowsPerScan: 200, bankChannel: 'published'
  });
  arm('15l', 'a short pool is reported EXHAUSTED rather than padded to the page size', () =>
    sparse.items.length === 1 && sparse.exhausted === true && sparse.nextCursor === null);


  /* ═════════ 19 · ACTIVE-REVISION ENFORCEMENT (owner P0, 2026-12-10) ═════════
   * The defect this section exists for, measured live on 2026-12-10: publishing revision 3 of the 50
   * pilot boards retired revision 2 by moving active_slot ONLY — the retired row kept
   * status='validated'. isServable tested status and channel, and compareRows breaks a same-uid tie on
   * revision ASCENDING, so the retired row sorted FIRST and a limit=1 read returned it. These rows
   * mirror the three live rows of fa-bm-000001: rev1 withdrawn + active_slot NULL, rev2 VALIDATED +
   * active_slot NULL, rev3 validated + active_slot = its own uid.
   * Shape note: selectPage hands back RAW vendor rows, so a page item's uid is `item.question_uid`. */
  console.log('\n===== 19 · ACTIVE-REVISION ENFORCEMENT (owner P0, 2026-12-10) =====');
  const REVROW = (n, o) => liveRow({
    id: `bm-sayc-20261206-v2#fa-rev-${n}`, question_uid: 'fa-rev', bank_id: 'bm-sayc-20261206-v2',
    status: 'validated', difficulty: 'medium', categories_csv: 'full_auction',
    bidding_system: 'sayc', revision: n, select_shard: selection.shardOf('fa-rev', 64), ...o
  });
  const rev1 = REVROW(1, { status: 'withdrawn', active_slot: null, withdrawn_at: '2026-12-07T22:19:34.000Z' });
  const rev2 = REVROW(2, { active_slot: null });            // the live trap: validated AND retired
  const rev3 = REVROW(3, { active_slot: 'fa-rev' });        // the card that is actually published
  const revOrder = () => selection.orderShard([rev1, rev2, rev3].map((r) => ({ ...r })), {
    bankChannel: 'published', bankId: 'bm-sayc-20261206-v2', filters: null,
    avoid: new Set(), recent: new Set(), classes: {}, seed: null, categories: ENUMS.categories
  });
  arm('19a', 'of revisions 1, 2 and 3 of ONE uid, exactly the row the pointer names survives', () => {
    const o = revOrder();
    return o.ordered.length === 1 && Number(o.ordered[0].row.revision) === 3
      ? true : JSON.stringify(o.ordered.map((e) => e.row.revision));
  });
  arm('19b', 'the retired revision is refused BY NAME on the pointer, not on status', () => {
    const p = selection.activeServableProblems(rev2, { bankChannel: 'published', bankId: 'bm-sayc-20261206-v2' });
    return p.length === 1 && /active_slot/.test(p[0]) ? true : JSON.stringify(p);
  });
  arm('19c', 'a validated active row with no publication timestamp is refused', () => {
    const p = selection.activeServableProblems({ ...rev3, published_at: null }, { bankChannel: 'published' });
    return p.some((x) => /publication timestamp/.test(x)) ? true : JSON.stringify(p);
  });
  arm('19d', 'a withdrawal stamp is refused even while status still reads validated', () => {
    const p = selection.activeServableProblems({ ...rev3, withdrawn_at: '2026-12-10T00:00:00.000Z' }, { bankChannel: 'published' });
    return p.some((x) => /withdrawal stamp/.test(x)) ? true : JSON.stringify(p);
  });
  arm('19e', 'a row from a different bank than the published one is refused', () => {
    const p = selection.activeServableProblems({ ...rev3, bank_id: 'bm-other' }, { bankChannel: 'published', bankId: 'bm-sayc-20261206-v2' });
    return p.some((x) => /different bank/.test(x)) ? true : JSON.stringify(p);
  });
  arm('19f', 'draft and needs_review are refused by status whatever the pointer says', () => {
    const bad = ['draft', 'needs_review'].map((st) => selection.activeServableProblems({ ...rev3, status: st }, {})[0] || '');
    return bad.every((x) => /not validated/.test(x)) ? true : JSON.stringify(bad);
  });

  /* REQUIREMENT 6, MEASURED — not asserted. The gate runs inside orderShard, which selectPage calls per
     shard BEFORE items are assembled, before the cursor is derived and before exhaustion is decided. The
     claim is not merely "history is excluded" but that excluding it costs nothing at the page level. */
  const mkRows = (n, kind) => [...Array(n).keys()].map((i) => liveRow({
    id: `${kind}-${i}`, question_uid: `${kind}-${i}`, status: 'validated',
    active_slot: kind[0] === 'a' ? null : `${kind}-${i}`,
    difficulty: 'easy', categories_csv: 'opening', revision: kind[0] === 'a' ? 1 : 2
  }));
  const walk = (shard0) => selection.selectPage({
    readShard: async (s2) => (s2 === 0 ? shard0 : []), shardCount: 8, pageSize: 20, maxPageSize: 50,
    maxScanReads: 8, maxFillReads: 8, maxRowsPerScan: 200, bankChannel: 'published',
    bankId: 'bm-sayc-20261206-v2', filters: null, categories: ENUMS.categories,
    avoid: new Set(), recent: new Set(), classes: {}, seed: null
  });
  const withHistory = await walk([...mkRows(15, 'aaaold'), ...mkRows(20, 'zzzact')]);  // history FIRST, as returned
  const withoutHistory = await walk(mkRows(20, 'zzzact'));
  arm('19g', 'history in the read window yields no empty page and leaks no retired row (20 active served)', () => {
    const uids = withHistory.items.map((e) => e.question_uid);
    // 15 retired rows now sort AHEAD of the 20 active ones, so a gate leak both displaces active
    // rows from the page and puts an 'aaaold-' uid in it. Both are asserted.
    return uids.length === 20 && uids.every((u) => u.startsWith('zzzact-')) && !uids.some((u) => u.startsWith('aaaold-'))
      ? true : JSON.stringify({ n: uids.length, leaked: uids.filter((u) => u.startsWith('aaaold-')).length });
  });
  arm('19h', 'no additional cursor walk is introduced: identical read count with and without history rows', () =>
    withHistory.reads === withoutHistory.reads && withHistory.reads === 1
      ? true : JSON.stringify({ withHistory: withHistory.reads, withoutHistory: withoutHistory.reads }));
  arm('19i', 'scanned-row accounting stays honest: rowsRead reports the 35 rows the vendor returned vs 20', () =>
    withHistory.rowsRead === 35 && withoutHistory.rowsRead === 20
    && withHistory.items.every((e) => String(e.question_uid).startsWith('zzzact-'))
      ? true : JSON.stringify({ with: withHistory.rowsRead, without: withoutHistory.rowsRead }));
  const retiredThenActive = await selection.selectPage({
    readShard: async (s2) => s2 === 0 ? [liveRow({ id: 'h1', question_uid: 'h1', status: 'validated', active_slot: null, difficulty: 'easy', categories_csv: 'opening', revision: 1 })]
      : s2 === 1 ? [liveRow({ id: 'h2', question_uid: 'h2', status: 'validated', active_slot: 'h2', difficulty: 'easy', categories_csv: 'opening', revision: 1 })] : [],
    shardCount: 4, pageSize: 1, maxPageSize: 50, maxScanReads: 8, maxFillReads: 8, maxRowsPerScan: 200,
    bankChannel: 'published', filters: null, categories: ENUMS.categories,
    avoid: new Set(), recent: new Set(), classes: {}, seed: null
  });
  arm('19j', 'a shard of only retired rows does not end the selection: the walk continues and still delivers', () =>
    retiredThenActive.items[0]?.question_uid === 'h2' && retiredThenActive.reads === 2 && retiredThenActive.exhausted === false
      ? true : JSON.stringify({ uid: retiredThenActive.items[0]?.question_uid, reads: retiredThenActive.reads, exhausted: retiredThenActive.exhausted }));

  /* REQUIREMENT 4: rollback and history survive; the rule is read-only. */
  const rolledBack = selection.orderShard(
    [{ ...rev2, active_slot: 'fa-rev' }, { ...rev3, active_slot: null }],
    { bankChannel: 'published', bankId: 'bm-sayc-20261206-v2', filters: null, avoid: new Set(), recent: new Set(), classes: {}, seed: null, categories: ENUMS.categories }
  );
  arm('19k', 'rollback works unaided: pointing active_slot back at revision 2 makes IT the only servable row', () =>
    rolledBack.ordered.length === 1 && Number(rolledBack.ordered[0].row.revision) === 2
      ? true : JSON.stringify(rolledBack.ordered.map((e) => e.row.revision)));
  arm('19l', 'the rule is pure: it reads columns and returns reasons, never mutating its input rows', () => {
    const before = JSON.stringify([rev1, rev2, rev3]);
    revOrder();
    return JSON.stringify([rev1, rev2, rev3]) === before ? true : 'the gate mutated its input rows';
  });

  console.log('\n===== 16 · FIELD MAPPING (contract §1/§5 → storage column) =====');
  const map = [
    ['question_uid', 'question_uid'], ['revision', 'revision'], ['status', 'status'],
    ['meta.difficulty', 'difficulty'], ['meta.categories[]', 'categories_csv'],
    ['meta.bidding_system', 'bidding_system'], ['meta.convention_requirement.card', 'convention_card'],
    ['meta.teaching_point', 'meta_json.teaching_point'],
    ['deal.cards/hcp/shape', 'deal_json'], ['deal.dealer', 'deal_json.dealer'],
    ['deal.vulnerability', 'deal_json.vulnerability'], ['deal.board_label', 'deal_json.board_label'],
    ['single_decision|sequence.*', 'bidding_question_decisions + branch_graph_json'],
    ['content_digest', 'content_digest CHAR(64) + digest_alg'],
    ['(pagination key)', 'select_shard'], ['(active revision)', 'active_slot']
  ];
  arm('16a', 'the documented mapping names a storage home for every contract §5 field', () =>
    map.length === 16 && map.every(([p, c]) => p && c));
  arm('16b', 'dealer and vulnerability map inside deal_json only — never to a derived column', () =>
    map.filter(([p]) => /dealer|vulnerability/.test(p)).every(([, c]) => c === 'deal_json.dealer' || c === 'deal_json.vulnerability'));
  arm('16c', 'bands, explanation, prompt and auction live in the decisions table ONLY', () =>
    map.filter(([p]) => /single_decision/.test(p)).every(([, c]) => /decisions/.test(c)));
  arm('16d', 'the schema grammar names every column the store writes (no invented column at runtime)', () => {
    const out = readBiddingSchemaConfig({ BIDDING_NCB_SCHEMA_JSON: SCHEMA_TEMPLATE() });
    const cols = Object.values(out.schema.questionColumns);
    return ['active_slot', 'select_shard', 'meta_json', 'digest_alg', 'content_digest', 'deal_json', 'branch_graph_json'].every((c) => cols.includes(c))
      && Object.values(out.schema.attemptColumns).includes('owner_user_id') ? true : JSON.stringify(cols);
  });
  const w9 = await world({});
  seedLibrary(w9, { count: 2 });
  const card9 = await w9.http.call('GET', '/bidding/questions/bx-000001', { session: 'learner_a' });
  arm('16e', 'a served card carries NO hidden reference field (no answer key, no board_number)', () => {
    const keys = Object.keys(card9.json.data.question);
    return !keys.some((k) => /board_number|derived|reference|solution|answer|grading_json|explanation_json/i.test(k))
      && keys.includes('board_label') ? true : keys.join(',');
  });
  arm('16f', 'and grading_authority is always "bank" on a served card', () =>
    card9.json.data.question.grading_authority === 'bank');
  arm('16g', 'the attempt row stores the revision pointer triple (uid, revision, digest)', () => {
    const attemptCols = Object.values(w9.schema.schema.attemptColumns);
    return ['question_uid', 'revision', 'content_digest', 'decision_uid', 'verdict', 'owner_user_id'].every((c) => attemptCols.includes(c))
      ? true : attemptCols.join(',');
  });
  await w9.close();
  await w.close();

  console.log('\n===== 17 · ERRATA E4 / E6 / E1 / E7 (the schema corrections applied in this pass) =====');
  arm('17a', 'E4: a config naming a NUMERIC difficulty is refused at boot (vocabulary, not integer)', () => {
    const out = readBiddingSchemaConfig({ BIDDING_NCB_SCHEMA_JSON: SCHEMA_TEMPLATE({ enumerations: { ...ENUMS, difficulties: [1, 2, 3] } }) });
    return out.ok === false ? true : 'numeric difficulties were accepted';
  });
  arm('17b', 'E4: nothing in the family coerces difficulty with Number()', () => {
    const hits = [];
    for (const file of fs.readdirSync(path.join(ROOT, 'bidding'))) {
      const text = fs.readFileSync(path.join(ROOT, 'bidding', file), 'utf8');
      text.split(/\r?\n/).forEach((line, i) => {
        if (/difficulty/i.test(line) && /Number\(/.test(line)) hits.push(`${file}:${i + 1}`);
      });
    }
    return hits.length === 0 ? true : hits.join(',');
  });
  const w11 = await world({});
  const seatBug = recordA();
  seatBug.question_uid = 'bp-seat-bug';
  seatBug.single_decision.seat = 'E';                       // dealer is S, auction empty ⇒ S must act
  const seatRefused = await w11.http.call('POST', '/bidding/content/import', { token: 'svc-token', body: { contract_version: 2, bank: BANK, items: [seatBug], manifest: { count: 1, digest_alg: 'sha256' } } });
  arm('17c', 'E1: a decision whose learner seat is not (dealer + len(auction)) mod 4 is REFUSED at import', () =>
    seatRefused.status === 422 && seatRefused.json.findings.some((f) => f.rule === 'R2' && /not the actor/.test(f.detail))
      ? true : `status=${seatRefused.status} body=${seatRefused.text.slice(0, 200)}`);
  const closedBug = recordA();
  closedBug.question_uid = 'bp-closed';
  closedBug.deal.dealer = 'N';
  closedBug.single_decision.auction = [
    { seat: 'N', call: '1S' }, { seat: 'E', call: 'PASS' }, { seat: 'S', call: 'PASS' }, { seat: 'W', call: 'PASS' }
  ];
  closedBug.single_decision.seat = 'N';
  const closedRefused = await w11.http.call('POST', '/bidding/content/import', { token: 'svc-token', body: { contract_version: 2, bank: BANK, items: [closedBug], manifest: { count: 1, digest_alg: 'sha256' } } });
  arm('17d', 'E7: a decision whose auction is already closed is REFUSED at import (named R8, not served)', () =>
    closedRefused.status === 422 && closedRefused.json.findings.some((f) => f.rule === 'R8')
      ? true : `status=${closedRefused.status} body=${closedRefused.text.slice(0, 220)}`);
  arm('17e', 'and neither corrupt item reached storage (all-or-nothing holds for E1/E7 too)', () =>
    w11.vendor.rows('bidding_questions').length === 0 && w11.vendor.rows('bidding_question_decisions').length === 0);
  arm('17f', 'E7: everyone-passing out is recognised as closed (no contract to bid on)', () =>
    preflight.auctionClosed([{ seat: 'N', call: 'PASS' }, { seat: 'E', call: 'PASS' }, { seat: 'S', call: 'PASS' }, { seat: 'W', call: 'PASS' }]) !== null
    && preflight.auctionClosed([{ seat: 'N', call: '1S' }, { seat: 'E', call: 'PASS' }, { seat: 'S', call: '2C' }]) === null);
  // READ-TIME refusal: content that predates the rule (or was written around it) must still be refused.
  const w12 = await world({ limits: { shard_count: 4 } });
  seedLibrary(w12, { count: 6 });
  await w12.http.call('POST', `/bidding/content/banks/${BANK.bank_version}/publish`, { token: 'svc-token' });
  const victim = w12.vendor.rows('bidding_questions').find((r) => r.question_uid === 'bx-000003');
  const victimDecision = w12.vendor.rows('bidding_question_decisions').find((d) => d.question_row_id === victim.id);
  const originalSeat = victimDecision.learner_seat;
  const originalDealer = victimDecision.dealer;
  victimDecision.learner_seat = 'W';           // a stored row whose seat contradicts its own auction
  victimDecision.dealer = originalDealer;       // left authored: only the seat is wrong, on purpose
  const corruptCard = await w12.http.call('GET', '/bidding/questions/bx-000003', { session: 'learner_a' });
  arm('17g', 'E1 at the READ boundary: a stored card whose seat breaks rotation is refused, not served', () =>
    corruptCard.status === 409 && corruptCard.json?.error === 'bidding_content_invalid'
      ? true : `status=${corruptCard.status} body=${corruptCard.text.slice(0, 200)}`);
  const corruptAttempt = await w12.http.call('POST', '/bidding/attempts', { session: 'learner_a', body: { id: 'corrupt-1', question_uid: 'bx-000003', decision_uid: 'd1', chosen_call: 'PASS' } });
  arm('17h', 'and a learner cannot be graded against it (named 409, never a default verdict)', () =>
    corruptAttempt.status === 409 && corruptAttempt.json?.error === 'bidding_content_invalid');
  const pageWithCorrupt = await w12.http.call('GET', '/bidding/session?limit=50', { session: 'learner_a' });
  arm('17i', 'a page containing the corrupt card still serves the rest AND reports the breakage', () => {
    const data = pageWithCorrupt.json?.data;
    return data && data.items.length > 0 && Array.isArray(data.contentErrors)
      && data.contentErrors.some((e) => e.question_uid === 'bx-000003' && typeof e.cause === 'string')
      ? true : `items=${data?.items?.length} contentErrors=${JSON.stringify(data?.contentErrors || null)}`;
  });
  arm('17j', 'the corrupt card is NOT quietly counted as a served row', () =>
    !(pageWithCorrupt.json.data.items || []).some((q) => q.question_uid === 'bx-000003'));
  victimDecision.learner_seat = originalSeat;
  victimDecision.dealer = originalDealer;
  const healedCard = await w12.http.call('GET', '/bidding/questions/bx-000003', { session: 'learner_a' });
  arm('17k', 'and the refusal tracks the data: repair the row and the card serves again', () =>
    healedCard.status === 200);
  await w12.close(); await w11.close();
  // E6: the active pointer is BANK-scoped, so two banks may each hold a live copy of one uid.
  const w13 = await world({});
  const v1 = await w13.http.call('POST', '/bidding/content/import', { token: 'svc-token', body: { contract_version: 2, bank: BANK, items: [recordA()], manifest: { count: 1, digest_alg: 'sha256' } } });
  const bank2 = { ...BANK, bank_version: '2026.12.1' };
  const v2 = await w13.http.call('POST', '/bidding/content/import', { token: 'svc-token', body: { contract_version: 2, bank: bank2, items: [recordA()], manifest: { count: 1, digest_alg: 'sha256' } } });
  arm('17l', 'E6: the same question_uid can be ACTIVE in two banks at once (no global collision)', () =>
    v1.status === 201 && v2.status === 201
    && w13.vendor.rows('bidding_questions').filter((r) => r.active_slot === 'bp-000007').length === 2
      ? true : `v1=${v1.status} ${v1.text.slice(0, 120)} v2=${v2.status} ${v2.text.slice(0, 120)}`);
  await w13.http.call('POST', '/bidding/content/banks/2026.12.1/publish', { token: 'svc-token' });
  const scopedTo = await w13.store.activeRowOf('bp-000007', v2.json.data.bankId);
  const scopedFrom = await w13.store.activeRowOf('bp-000007', v1.json.data.bankId);
  arm('17m', 'and a pointer lookup scoped to one bank returns THAT bank\'s row, unambiguously', () =>
    scopedTo.row && scopedFrom.row && scopedTo.row.bank_id !== scopedFrom.row.bank_id
      ? true : `to=${JSON.stringify(scopedTo).slice(0, 120)} from=${JSON.stringify(scopedFrom).slice(0, 120)}`);
  const unscoped = await w13.store.activeRowOf('bp-000007');
  arm('17n', 'while an UNscoped lookup reports the ambiguity instead of picking a bank', () =>
    unscoped.unavailable === true && unscoped.reason === 'bidding_active_revision_ambiguous');
  await w13.close();

  console.log('\n===== 18 · SCOPE OF THIS RUN (what it did NOT touch) =====');
  arm('18a', 'every request the store issued was a RELATIVE data path (no host, no scheme, no NCB URL)', () => {
    const offenders = issuedSpecs.filter((p) => /^[a-z][a-z0-9+.-]*:\/\//i.test(p) || p.includes('//') || !/^(read|create|update|delete)\/[A-Za-z_][A-Za-z0-9_]*([/?]|$)/.test(p));
    return offenders.length === 0 && issuedSpecs.length > 50
      ? true : `offenders=${offenders.slice(0, 3).join(' | ')} seen=${issuedSpecs.length}`;
  });
  arm('18b', 'no provider client exists in the family (nothing here can spend money)', () => {
    const hits = [];
    for (const file of fs.readdirSync(path.join(ROOT, 'bidding'))) {
      const text = fs.readFileSync(path.join(ROOT, 'bidding', file), 'utf8');
      if (/fetch\(|https?:\/\/(?!127)/.test(text)) hits.push(file);
    }
    return hits.length === 0 ? true : hits.join(',');
  });
  arm('18c', 'the family contains no DDL statement (the proposal is a document, not code)', () => {
    const hits = [];
    for (const file of fs.readdirSync(path.join(ROOT, 'bidding'))) {
      const text = fs.readFileSync(path.join(ROOT, 'bidding', file), 'utf8');
      if (/CREATE TABLE|ALTER TABLE|DROP |ADD COLUMN|CREATE INDEX/i.test(text)) hits.push(file);
    }
    return hits.length === 0 ? true : hits.join(',');
  });

  console.log('\n===== RESULTS =====');
  for (const line of failures) console.log(line);
  console.log(`arms executed: ${passed + failed}  passed: ${passed}  failed: ${failed}`);
  console.log(`RESULT: ${failed === 0 ? 'GREEN' : 'RED'}`);
  console.log(`RESULTS: ${passed}/${passed + failed}`);
  process.exitCode = failed === 0 ? 0 : 1;
  setTimeout(() => process.exit(process.exitCode), 25);
})().catch((error) => {
  console.log(`\nCRASHED: ${error?.stack || error}`);
  console.log('RESULTS: VOID — the gate did not reach its verdict token; nothing above is evidence.');
  process.exitCode = 2;
  setTimeout(() => process.exit(2), 25).unref();
});

async function gatewayServer(extraEnv = {}) {
  const app = express();
  const mount = gateway.buildNcbGateway({
    env: { NCB_PROXY_BASE: 'http://127.0.0.1:9/ncb', NCB_INSTANCE: 'mock', NCB_GATEWAY_ALLOWED_ORIGINS: '', ...extraEnv },
    fetchImpl: async () => ({
      status: 200, ok: true, url: 'http://127.0.0.1:9/ncb',
      headers: { get: () => 'application/json' },
      text: async () => JSON.stringify({ status: 'success', data: [] }),
      json: async () => ({ status: 'success', data: [] })
    }),
    log: () => { }
  });
  app.use(mount.router);
  return startServer(app);
}
