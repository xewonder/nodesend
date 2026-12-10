#!/usr/bin/env node
/* verify-bidding-review-pilot.mjs — NodeSend bidding gate (loopback only, recording store).
 *
 * REVIEW PILOT — the owner-only read of the 50 corrected full-auction boards (revision 3). This gate
 * grades the two things the owner spec demands and the three it forbids breaking:
 *
 *   1. owner authorization is enforced SERVER-SIDE on the validated session identity, never by hiding
 *      a control (P2/P3/P4: a non-owner, an anonymous caller and an unconfigured deployment are all
 *      refused, and in every one of those the store is never reached at all);
 *   2. the pilot read is pinned to ONE revision of the ACTIVE row (P11/P15), so it cannot serve a
 *      retired revision or widen to another category;
 *   while (3) a caller that does not ask for the pilot sees the identical selection it saw before
 *      (P8, P12, P13), (4) the parameter is refused BY NAME on the routes that do not offer it (P9),
 *      and (5) a cursor cannot cross between the two modes (P14).
 *
 * Nothing here talks to a live backend. The store is a recorder: the arms assert what the router
 * DECIDED and what it handed down, which is the authorization question, not the vendor's.
 *
 *   NODE_PATH=<an install with express> node verify-bidding-review-pilot.mjs
 */
import http from 'node:http';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const express = require('express');
import { createBiddingRouter } from './bidding/biddingAuthorization.js';
import { rowMatchesFilters, filterSignature, normaliseFilters, selectPage, orderShard, isActiveServable, activeServableProblems } from './bidding/biddingSelection.js';

const OWNER = 'owner-user-id-0DWBJlKL';
const LEARNER = 'learner-user-id-abc123';
const BANK_OWNER = 'bank-owner-from-schema';
const ENUMS = {
  categories: ['opening', 'response', 'conventions', 'rebid', 'competitive', 'doubles', 'mixed', 'full_auction'],
  difficulties: ['easy', 'medium', 'difficult'],
  bidding_systems: ['sayc'],
  convention_cards: ['none', 'negative_doubles']
};

const results = [];
const arm = (id, what, ok, detail = '') => {
  results.push({ id, what, ok, detail });
  console.log(`${ok ? 'PASS' : 'FAIL'} ${id} ${what}${ok ? '' : ` — ${detail}`}`);
};

function recordingStore() {
  const store = {
    limits: { page_size: 20, max_page_size: 50, recent_list_max: 60, shard_count: 64 },
    calls: [],
    async selectQuestions(ownerId, opts) {
      store.calls.push({ ownerId, opts });
      return {
        items: [], nextCursor: null,
        page: { size: opts.limit, exhausted: true, heldBackRows: 0, reads: 1, rowsRead: 0 },
        selection: { seedHonoured: Boolean(opts.seed), recentHonoured: false },
        bank: { bankUid: 'greta-bidding-practice', bankVersion: '2026.12.2-draft', contentDigest: 'b'.repeat(64) }
      };
    },
    async listByBankVersion(opts) { store.calls.push({ ownerId: null, opts, via: 'bankQuestions' }); return { items: [], nextCursor: null, page: { exhausted: true } }; }
  };
  return store;
}

async function bootRouter({ env = {}, bankOwner = BANK_OWNER } = {}) {
  const store = recordingStore();
  const authenticate = async (req) => {
    const named = String(req.headers?.['x-test-user'] ?? '').trim();
    if (named !== '') return { ok: true, id: named, role: 'player' };
    return null;
  };
  const app = express();
  app.use(express.json());
  app.use(createBiddingRouter({
    store, service: null, authenticate,
    env: { BIDDING_SERVICE_TOKEN: 'svc', ...env },
    schema: { enumerations: ENUMS, bank: { bank_uid: 'greta-bidding-practice', owner_user_id: bankOwner } }
  }));
  const server = http.createServer(app);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const get = async (path, user) => {
    const res = await fetch(base + path, { headers: user ? { 'x-test-user': user } : {} });
    let body = null;
    try { body = await res.json(); } catch { body = null; }
    return { status: res.status, body };
  };
  return { store, get, close: () => new Promise((r) => server.close(r)) };
}

const row = (uid, revision, activeSlot, extra = {}) => ({
  question_uid: uid, revision, active_slot: activeSlot, status: 'validated',
  difficulty: 'medium', bidding_system: 'sayc', convention_card: 'none',
  categories_csv: 'full_auction', ...extra
});
const FILTERS = { difficulties: [], categories: ['full_auction'], biddingSystems: [], conventionCards: [] };
const pilotFilters = (rev) => ({ ...FILTERS, pilot: { revision: rev } });

/* ── P1..P10: the HTTP authorization surface ─────────────────────────────── */
{
  const { store, get, close } = await bootRouter({ env: { BIDDING_PILOT_OWNER_ID: OWNER } });

  const ok = await get('/bidding/session?limit=1&review_pilot=1', OWNER);
  const call = store.calls[0];
  arm('P1', 'the configured owner is authorized: 200, and the store received the pinned pilot filter',
    ok.status === 200 && call?.opts?.filters?.pilot?.revision === 3 && String(call?.opts?.filters?.categories) === 'full_auction',
    `status=${ok.status} filters=${JSON.stringify(call?.opts?.filters)}`);

  store.calls.length = 0;
  const denied = await get('/bidding/session?limit=1&review_pilot=1', LEARNER);
  arm('P2', 'a non-owner is refused 403 by NAME and the store is never reached',
    denied.status === 403 && denied.body?.error === 'bidding_review_pilot_requires_owner' && store.calls.length === 0,
    `status=${denied.status} error=${denied.body?.error} storeCalls=${store.calls.length}`);

  store.calls.length = 0;
  const anon = await get('/bidding/session?limit=1&review_pilot=1');
  arm('P3', 'an unauthenticated caller is refused and the store is never reached',
    anon.status === 401 && store.calls.length === 0,
    `status=${anon.status} storeCalls=${store.calls.length}`);

  store.calls.length = 0;
  const spoof = await get('/bidding/session?limit=1&review_pilot=1&owner_id=' + OWNER, OWNER);
  arm('P4', 'a caller-supplied identity field is refused BY NAME, not read (allow-list held)',
    spoof.status === 400 && spoof.body?.error === 'client_identity_refused' && /query\.owner_id/.test(String(spoof.body?.detail || '')),
    `status=${spoof.status} detail=${spoof.body?.detail}`);

  store.calls.length = 0;
  const bad = await get('/bidding/session?limit=1&review_pilot=ture', OWNER);
  arm('P5', 'a malformed review_pilot value is a named 400, never silently read as "off"',
    bad.status === 400 && /review_pilot/.test(String(bad.body?.detail || '')) && store.calls.length === 0,
    `status=${bad.status} detail=${bad.body?.detail}`);

  store.calls.length = 0;
  const pinned = await get('/bidding/session?limit=1&review_pilot=1&category=opening&difficulty=easy', OWNER);
  const pinnedCall = store.calls[0];
  arm('P6', 'category and revision are pinned SERVER-SIDE: naming category=opening cannot widen the pilot',
    pinned.status === 200 && String(pinnedCall?.opts?.filters?.categories) === 'full_auction' && pinnedCall?.opts?.filters?.pilot?.revision === 3,
    `filters=${JSON.stringify(pinnedCall?.opts?.filters)}`);

  store.calls.length = 0;
  const normal = await get('/bidding/session?limit=1&category=full_auction', LEARNER);
  const normalCall = store.calls[0];
  arm('P7', 'a learner who does not ask for the pilot gets the UNCHANGED selection: no pilot filter at all',
    normal.status === 200 && normalCall?.opts?.filters?.pilot === undefined && store.calls.length === 1,
    `filters=${JSON.stringify(normalCall?.opts?.filters)}`);

  store.calls.length = 0;
  const idx = await get('/bidding/questions?review_pilot=1', OWNER);
  const bankQ = await get('/bidding/banks/2026.12.2-draft/questions?review_pilot=1', OWNER);
  arm('P8', 'review_pilot is refused BY NAME on the two routes that do not offer it',
    idx.status === 400 && /query\.review_pilot/.test(String(idx.body?.detail || ''))
    && bankQ.status === 400 && /query\.review_pilot/.test(String(bankQ.body?.detail || '')) && store.calls.length === 0,
    `questions=${idx.status}/${idx.body?.detail} banks=${bankQ.status}/${bankQ.body?.detail}`);

  store.calls.length = 0;
  const pinnedBank = await bootRouter({ env: { BIDDING_PILOT_OWNER_ID: OWNER, BIDDING_PILOT_BANK_VERSION: '2026.12.2-draft', BIDDING_PILOT_REVISION: '3' } });
  await pinnedBank.get('/bidding/session?limit=1&review_pilot=1', OWNER);
  arm('P9', 'BIDDING_PILOT_BANK_VERSION pins the bank the pilot reads',
    pinnedBank.store.calls[0]?.opts?.bankVersion === '2026.12.2-draft',
    `bankVersion=${pinnedBank.store.calls[0]?.opts?.bankVersion}`);
  await pinnedBank.close();

  store.calls.length = 0;
  const badRev = await bootRouter({ env: { BIDDING_PILOT_OWNER_ID: OWNER, BIDDING_PILOT_REVISION: 'latest' } });
  const badRevRes = await badRev.get('/bidding/session?limit=1&review_pilot=1', OWNER);
  arm('P10', 'a malformed BIDDING_PILOT_REVISION is a named 503, never a silent fallback to another revision',
    badRevRes.status === 503 && badRevRes.body?.error === 'bidding_review_pilot_unconfigured' && badRev.store.calls.length === 0,
    `status=${badRevRes.status} error=${badRevRes.body?.error}`);
  await badRev.close();
  await close();
}

/* ── P11..P13: identity source and the unconfigured refusal ─────────────── */
{
  const byBank = await bootRouter({ env: {}, bankOwner: BANK_OWNER });
  const r1 = await byBank.get('/bidding/session?limit=1&review_pilot=1', BANK_OWNER);
  const r2 = await byBank.get('/bidding/session?limit=1&review_pilot=1', LEARNER);
  arm('P11', 'with no env list, the schema bank owner_user_id is the authority: it is allowed, another id is not',
    r1.status === 200 && r2.status === 403 && byBank.store.calls.length === 1,
    `owner=${r1.status} other=${r2.status} calls=${byBank.store.calls.length}`);
  await byBank.close();

  const precedence = await bootRouter({ env: { BIDDING_PILOT_OWNER_ID: OWNER }, bankOwner: BANK_OWNER });
  const p1 = await precedence.get('/bidding/session?limit=1&review_pilot=1', OWNER);
  const p2 = await precedence.get('/bidding/session?limit=1&review_pilot=1', BANK_OWNER);
  arm('P12', 'an explicit BIDDING_PILOT_OWNER_ID list takes precedence over the bank owner',
    p1.status === 200 && p2.status === 403, `envOwner=${p1.status} bankOwner=${p2.status}`);
  await precedence.close();

  const none = await bootRouter({ env: {}, bankOwner: '' });
  const n1 = await none.get('/bidding/session?limit=1&review_pilot=1', OWNER);
  arm('P13', 'an unconfigured deployment REFUSES the pilot with a named 503 rather than opening it to any session',
    n1.status === 503 && n1.body?.error === 'bidding_review_pilot_unconfigured' && none.store.calls.length === 0,
    `status=${n1.status} error=${n1.body?.error} calls=${none.store.calls.length}`);
  await none.close();
}

/* ── P14..P18: the selection gate itself (pure) ─────────────────────────── */
{
  const UID = 'fa-bm-000001';
  const rev3 = row(UID, 3, UID);
  const rev2 = row(UID, 2, null);            // retired by the pointer swap, still status='validated'
  const rev1 = row(UID, 1, null, { status: 'withdrawn' });
  const rev3Inactive = row(UID, 3, null);

  arm('P14', 'the pilot gate accepts the ACTIVE revision-3 row',
    rowMatchesFilters(rev3, pilotFilters(3)) === true, 'rev3 active rejected');
  arm('P15', 'the pilot gate REJECTS the retired revision-2 row that normal selection would rank first',
    rowMatchesFilters(rev2, pilotFilters(3)) === false, 'rev2 accepted by the pilot gate');
  // Consolidated: the pointer rule now lives once, in activeServableProblems, applied by orderShard —
  // rowMatchesFilters only pins the revision. Asserted against the authority, plus the tier effect.
  arm('P16', 'the rule rejects a revision-3 row whose active_slot pointer is not set, and a withdrawn one',
    isActiveServable(rev3Inactive, { bankChannel: 'published' }) === false
      && isActiveServable(rev1, { bankChannel: 'published' }) === false
      && orderShard([rev3Inactive, rev1], { bankChannel: 'published', filters: pilotFilters(3), avoid: new Set(), recent: new Set(), classes: {}, seed: null, categories: ['full_auction'] }).ordered.length === 0,
    'an inactive or withdrawn row was still accepted');

  /* Documents the pre-existing behaviour this cycle is forbidden to change: with NO pilot filter a
     retired-but-validated older revision still passes the normal gate. Reported, not silently fixed. */
  arm('P17', 'normal selection is UNCHANGED by this work: without a pilot filter the retired row still passes the gate',
    rowMatchesFilters(rev2, FILTERS) === true && rowMatchesFilters(rev3, FILTERS) === true,
    'the normal gate changed — that would alter what learners are served');

  const sigNormal = filterSignature(FILTERS, null);
  const sigPilot = filterSignature(pilotFilters(3), null);
  const sigNormalRecomputed = filterSignature(normaliseFilters({ category: 'full_auction' }, ENUMS).filters, null);
  arm('P18', 'the pilot joins the cursor signature, and a non-pilot signature is byte-identical to before',
    sigNormal !== sigPilot && sigNormal === sigNormalRecomputed,
    `normal=${sigNormal} pilot=${sigPilot} recomputed=${sigNormalRecomputed}`);
}

/* ── P19..P23: pilot exhaustion with a POPULATED recency ledger (requirement 8) ─────────────
 * Each of the 50 boards also carries its RETIRED revision 2 in the same shard, and that retired row
 * sorts ahead of the published one by uid, so the walk is tested against the exact shape that caused
 * the 2026-12-10 defect. The ledger is grown with every board actually delivered — what the shipped
 * client does — so "no repeats until all 50" is measured, not assumed. */
{
  const SHARD = 3;
  const mk = (uid, rev, active) => ({
    id: uid + '@' + rev, bank_id: 'bm-x', question_uid: uid, revision: rev, status: 'validated',
    active_slot: active ? uid : null, published_at: '2026-12-06T22:03:54.000Z', withdrawn_at: null,
    difficulty: 'medium', bidding_system: 'sayc', convention_card: 'none',
    categories_csv: 'full_auction', select_shard: SHARD
  });
  const rows = [];
  for (let i = 0; i < 50; i += 1) {
    const uid = 'z-pilot-' + String(i).padStart(2, '0');
    rows.push(mk(uid, 2, false));   // retired: validated, pointer moved away
    rows.push(mk(uid, 3, true));    // published
  }
  const readShard = async (s) => (s === SHARD ? rows.slice() : []);
  const walkOne = async (ledger, seed) => selectPage({
    readShard,
    filters: { difficulties: [], categories: ['full_auction'], biddingSystems: [], conventionCards: [], pilot: { revision: 3 } },
    bankChannel: 'published', bankId: 'bm-x', categories: ['full_auction'], avoid: new Set(),
    classes: { missed: new Set(), seen: new Set() }, seed, recent: ledger,
    recentOrder: new Map(Array.from(ledger).map((u, i) => [u, i])),
    shardCount: 16, pageSize: 1, maxPageSize: 20, maxScanReads: 32, maxFillReads: 32, maxRowsPerScan: 400
  });

  const runWalk = async (seed) => {
    const order = [];                 // FRESH boards, in delivery order
    const ledger = new Set();
    let badRevision = null;
    let firstRepeatAt = null;         // the read index at which a already-shown board came back
    let repeatLabelled = null;        // and whether the page SAID so
    for (let i = 0; i < 90; i += 1) {
      const page = await walkOne(ledger, seed);
      const item = (page.items || [])[0];
      if (!item) { firstRepeatAt = i; repeatLabelled = 'no-item'; break; }
      if (Number(item.revision) !== 3) { badRevision = item.question_uid + '@' + item.revision; break; }
      if (ledger.has(item.question_uid)) {
        firstRepeatAt = i;
        repeatLabelled = (page.repeatUids || []).includes(item.question_uid) ? 'labelled' : 'UNLABELLED';
        break;
      }
      order.push(item.question_uid);
      ledger.add(item.question_uid);
    }
    return { order, firstRepeatAt, repeatLabelled, badRevision };
  };

  const first = await runWalk('pilot-session-1');
  arm('P19', 'with a populated ledger the pilot delivers EXACTLY 50 unique boards before anything repeats',
    first.order.length === 50 && new Set(first.order).size === 50 && first.firstRepeatAt === 50,
    'fresh=' + first.order.length + ' unique=' + new Set(first.order).size + ' firstRepeatAt=' + first.firstRepeatAt);
  arm('P20', 'no superseded revision is ever eligible during the walk',
    first.badRevision === null, 'served ' + first.badRevision);
  arm('P21', 'completion is EXPLICIT: the 51st read is either no board or a LABELLED repeat, never a silent duplicate',
    first.repeatLabelled === 'labelled' || first.repeatLabelled === 'no-item',
    'repeatLabelled=' + first.repeatLabelled);

  const second = await runWalk('pilot-session-2');
  arm('P22', 'restart works: all 50 boards are fresh again from an empty ledger',
    second.order.length === 50 && new Set(second.order).size === 50 && second.badRevision === null
      && second.firstRepeatAt === 50,
    'after restart fresh=' + second.order.length + ' firstRepeatAt=' + second.firstRepeatAt);
  arm('P23', 'the restarted walk is a different order, not the same sequence replayed',
    second.order.join('|') !== first.order.join('|'), 'identical order across two session seeds');
}

const failed = results.filter((r) => !r.ok);
console.log(`\narms executed: ${results.length}  passed: ${results.length - failed.length}  failed: ${failed.length}`);
process.exit(failed.length ? 1 : 0);
