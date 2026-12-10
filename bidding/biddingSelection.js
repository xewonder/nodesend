'use strict';

/*
 * BIDDING SELECTION — the pure half of "server-side filtering and pagination".
 *
 * Everything here is deterministic and I/O-free: the store hands it a `readShard(shard)` function and
 * this module decides what a page is. That split is what makes the two claims the deliverable asks for
 * testable rather than asserted: (1) a page is bounded by CONSTRUCTION, and (2) resuming a page is
 * reproducible, so the same cursor on the same content yields the same items.
 *
 * WHY A SHARD WALK AND NOT AN OFFSET. The proven read grammar of this vendor, as used by every store in
 * this repository, is equality filters plus `sort`, `order` and `limit` (docs/PERSONAL-PBN-STORAGE-SCHEMA.md
 * §"the shipped store sends no other filter shape"). There is no measured `offset`, no `>` and no `NOT
 * IN`. A `?offset=` cursor would therefore be a guess about the vendor, and a guess here fails in the
 * worst available way: it returns a plausible-looking page. So pagination is expressed in the one shape
 * equality filters DO reach — a shard number, written at import time into `select_shard` (PROPOSED
 * column, CONTENT-DDL-PROPOSAL.md §5). With `shard_count` shards and a per-shard scan ceiling chosen so
 * one shard fits inside one bounded read, the walk is exact: read shard `s`, take its rows in
 * deterministic order, continue at the next shard in this session's shard ORDER. Nothing is skipped,
 * nothing is repeated, and NO REQUEST CAN ASK FOR MORE THAN `max_fill_reads * max_rows_per_scan` ROWS
 * (`max_scan_reads` once the page has anything in it) — which is the arithmetic that makes "no endpoint
 * ever returns the whole library" a property of the code rather than a hope.
 *
 * SEEDED ORDER (owner P0, 2026-12-09: "select from the entire eligible published pool"). Two things a
 * fixed order could not give: a different head row per session, and coverage of the pool rather than of
 * shards 0..7 forever. Both come from one input, an opaque per-session `seed`: it joins the uid inside
 * the ordering key (`shuffleKeyOf`) and it permutes the shard visit order (`shardOrder`). Both are pure,
 * so the walk stays reproducible for a cursor and the exposure window stays auditable; and both
 * collapse to constants when no seed is sent, so a caller that does not opt in sees the old order
 * byte-for-byte.
 *
 * THE EXPOSURE GATE IS NOT A FILTER, IT IS A REFUSAL. `matches()` below applies
 * `status === 'validated' AND channel === 'published'` before any other predicate, and it is applied
 * TWICE: once on the query the store sends and once on every row that comes back (the vendor filter is
 * not trusted — `1b3759b` measured why). A row that fails it cannot enter a page, cannot enter the
 * repeat pass, and cannot be fetched by direct uid lookup: `biddingNcbStore.getPublishedQuestion`
 * answers null, and the route turns that into the same 404 as a question that never existed, so an
 * unreleased draft is not distinguishable from a fiction.
 *
 * THE THREE SELECTION RULES AND HOW THEY CANNOT CONTRADICT EACH OTHER:
 *   · recent-exposure avoidance (ANSWERED inside the window) is a GATE: such a uid is not a candidate at
 *     all, however good a teaching pick it is;
 *   · the caller's recently-SHOWN list is a TIER, not a gate: those rows are skipped while anything fresh
 *     is reachable and consulted — an EMPTY page only, never a short one — oldest-shown first and labelled
 *     in `repeatUids`, because the alternative was the browser rejecting them one GET at a time;
 *   · missed-question revision is an ORDERING inside the gate: a uid the learner answered wrongly and is
 *     now outside the window sorts ahead of fresh content, because the point of practice is the miss.
 *   · when the gate leaves too few candidates to fill a page, the page is SHORT and `exhausted` is
 *     reported TOGETHER WITH `heldBackRows`, the count of already-read rows the window refused, plus
 *     `deferredRows` for what the shown-tier held back. Nothing refused by the ABSOLUTE window is ever
 *     re-served — the window is absolute (the second-pass note in `selectPage` explains why padding was
 *     the defect and not the feature). The store never buys a bigger page with more reads, and never buys
 *     one with the card the learner just answered.
 */

const canonical = (value) => String(value ?? '')
  .trim().toLowerCase();
const eq = (value) => String(value ?? '').trim();

const SERVABLE_QUESTION_STATUSES = Object.freeze(['validated']);
const SERVABLE_BANK_CHANNELS = Object.freeze(['published']);
const CURSOR_VERSION = 'v1';
const B64 = /^[A-Za-z0-9_-]+$/;
const SEED_TOKEN = /^[A-Za-z0-9_-]{1,32}$/;
const UID_TOKEN = /^[A-Za-z0-9_-]{1,64}$/;

// ── shard identity (pure: the store needs it to START a walk at a due revision) ──

/** FNV-1a, 32-bit. The one hash this module orders by: identity-stable, cheap, no dependency. */
function fnv1a(text) {
  let h = 0x811c9dc5;
  const s = String(text ?? '');
  for (let i = 0; i < s.length; i += 1) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

/** FNV-1a over the uid. Derived from IDENTITY, not content, so a correction does not relocate an item
 *  to another shard mid-walk and silently skip or repeat a card. */
function shardOf(questionUid, shardCount) {
  return fnv1a(eq(questionUid)) % Math.max(1, Number(shardCount) || 64);
}

// ── seeded selection inputs (owner P0, 2026-12-09: randomization belongs at the source) ──

/**
 * The session seed is an OPAQUE CLIENT TOKEN, not a number to interpret. Absent or empty means
 * "answer exactly as before", which is what keeps an existing caller byte-for-byte unchanged: every
 * seeded key below collapses to a constant, and the shard order collapses to the identity walk.
 */
function normaliseSeed(raw) {
  const text = eq(raw);
  if (text === '') return { seed: null, error: null };
  if (!SEED_TOKEN.test(text)) return { seed: null, error: 'invalid_seed' };
  return { seed: text, error: null };
}

/**
 * The caller's bounded recently-shown list, OLDEST FIRST (the shape `practiceRecency.recentShown`
 * keeps). Two rules, both deliberate:
 *   · a token that cannot be a question uid is DROPPED AND COUNTED, never matched — a withdrawn or
 *     renamed card in a stale ledger must not turn the learner's own history into a 400;
 *   · an over-long list is CLAMPED at the tail (the newest entries) and the cut is REPORTED, never
 *     silently honoured in part — `selection.recentDropped` says how much was not consulted.
 * `max` comes from `schema.limits.recent_list_max`, so the ceiling is deployment config, not a
 * constant a client can outgrow by accident.
 */
function normaliseRecent(raw, max = 60) {
  const list = raw === null || raw === undefined ? []
    : Array.isArray(raw) ? raw.flatMap((v) => String(v ?? '').split(','))
    : String(raw).split(',');
  const accepted = [];
  let malformed = 0;
  for (const value of list) {
    const text = eq(value);
    if (text === '') continue;
    if (!UID_TOKEN.test(text)) { malformed += 1; continue; }
    if (!accepted.includes(text)) accepted.push(text);
  }
  const cap = Math.max(1, Number(max) || 1);
  return {
    uids: accepted.slice(-cap),
    malformed,
    dropped: Math.max(0, accepted.length - cap)
  };
}

/** Order key for one row under one seed. 0 when unseeded, so the unseeded comparison falls through to
 *  the pre-existing (category rotation, uid, revision) order unchanged. */
function shuffleKeyOf(seed, questionUid) {
  return seed ? fnv1a(`${seed}|${eq(questionUid)}`) : 0;
}

/**
 * The shard visit order. Unseeded this is `0,1,2,…` — the walk every existing cursor was issued
 * against. Seeded it is a Fisher–Yates permutation of the same indices driven by the seed, so two
 * sessions read two DIFFERENT slices of the bank. That is what makes the pool-wide claim true inside a
 * bounded budget: `max_scan_reads` shards of a permuted order cover the library across sessions, where
 * a fixed order would only ever cover shards 0..max_scan_reads-1. The permutation is a pure function of
 * (seed, shard_count), so resuming a cursor re-derives the identical order and nothing is skipped or
 * repeated.
 */
function shardOrder(shardCount, seed) {
  const n = Math.max(1, Number(shardCount) || 64);
  const order = Array.from({ length: n }, (_, i) => i);
  if (!seed) return order;
  let state = (fnv1a(`order|${seed}`) | 0) || 1;
  for (let i = n - 1; i > 0; i -= 1) {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    const j = state % (i + 1);
    const swap = order[i];
    order[i] = order[j];
    order[j] = swap;
  }
  return order;
}

// ── exposure gate ───────────────────────────────────────────────────────────

/** Kept as the narrow status/channel question it always was, so a caller asking "is this row's STATE
 *  servable" still gets a truthful answer. The ACTIVE-REVISION rule below is what delivery enforces. */
function isServable(row, bankChannel) {
  return SERVABLE_QUESTION_STATUSES.includes(canonical(row?.status))
    && SERVABLE_BANK_CHANNELS.includes(canonical(bankChannel));
}

/* ── ACTIVE-REVISION ENFORCEMENT (owner P0, 2026-12-10) ─────────────────────
 * ONE rule, consulted by every path that can put a question in front of a player. A question is
 * servable only when ALL of these hold:
 *   · it belongs to the published bank (channel re-asserted per row, plus bank_id when the caller
 *     knows it — a filter the vendor ignored must not decide what a learner sees);
 *   · its status is `validated`, which excludes draft, needs_review and withdrawn outright;
 *   · it carries a publication timestamp;
 *   · it carries NO withdrawal stamp;
 *   · `active_slot === question_uid`, i.e. the pointer names THIS revision.
 *
 * WHY THE LAST CLAUSE EXISTS. Publishing revision 3 retires revision 2 by moving `active_slot`, but it
 * does NOT change revision 2's status: the retired row stays `validated`. A gate that reads status alone
 * therefore still serves it, and because `compareRows` breaks a same-uid tie on revision ASCENDING, the
 * retired row sorts FIRST — measured on the shipped code with live-shaped rows, a `limit=1` read returns
 * revision 2 while revision 3 is the published card. Ordering can never be the guard, so identity is.
 *
 * Nothing here touches stored history: no row is deleted or re-stamped, every revision keeps its rows,
 * and flipping the pointer back to an older revision makes it servable again, so rollback still works.
 * The one path that legitimately reads an out-of-exposure revision is a learner's own answer history,
 * which does NOT go through this rule — it is bounded by that learner's attempt, not by browsing. */
function activeServableProblems(row, { bankChannel = null, bankId = null } = {}) {
  const problems = [];
  const status = canonical(row?.status);
  if (status !== 'validated') problems.push(`status "${status || '(blank)'}" is not validated`);
  else if (!SERVABLE_QUESTION_STATUSES.includes(status)) problems.push(`status "${status}" is outside the servable set`);
  if (bankChannel !== null && !SERVABLE_BANK_CHANNELS.includes(canonical(bankChannel))) {
    problems.push(`bank channel "${canonical(bankChannel) || '(blank)'}" is not published`);
  }
  if (bankId !== null && eq(row?.bank_id) !== eq(bankId)) problems.push('row belongs to a different bank than the published one');
  if (eq(row?.withdrawn_at) !== '') problems.push('row carries a withdrawal stamp');
  if (eq(row?.published_at) === '') problems.push('row has no publication timestamp');
  const uid = eq(row?.question_uid);
  if (uid === '') problems.push('row names no question_uid');
  else if (eq(row?.active_slot) !== uid) {
    problems.push(`active_slot "${eq(row?.active_slot) || '(null)'}" does not name this row "${uid}"`);
  }
  return problems;
}

/** The boolean form of the rule above. */
function isActiveServable(row, opts = {}) {
  return activeServableProblems(row, opts).length === 0;
}

// ── filters ─────────────────────────────────────────────────────────────────

/**
 * Normalise a request filter object against the configured enumerations. An unknown value is a
 * REFUSAL (`unknown_enumeration`), not a silent no-match: contract §1 makes an out-of-vocabulary
 * category a layer-1 failure, and a filter that quietly matches nothing would answer page one with
 * "no questions for you" on what is really a client bug.
 */
function normaliseFilters(filters = {}, enumerations = {}) {
  const problems = [];
  const out = { difficulties: [], categories: [], biddingSystems: [], conventionCards: [] };
  // A scalar value is split on commas too, so `?difficulty=easy,difficult` means the same thing whether
  // the client sends one parameter or two. (Measured the other way: an unsplit scalar reached the
  // enumeration test as the single token "easy,difficult" and the request was refused as unknown.)
  const grab = (raw) => raw === null || raw === undefined ? []
    : Array.isArray(raw) ? raw.flatMap((v) => String(v ?? '').split(',')) : String(raw).split(',');

  const listRole = (key, raw, enumKey, label) => {
    for (const value of grab(raw)) {
      const text = canonical(value);
      if (text === '') continue;
      const allowed = enumerations[enumKey];
      if (Array.isArray(allowed) && allowed.length && !allowed.includes(text)) {
        problems.push(`${label} "${text}" is outside the configured enumeration`);
        continue;
      }
      if (!out[key].includes(text)) out[key].push(text);
    }
  };
  // E4 (errata): difficulty is a vocabulary token, so it is validated exactly like category and system —
  // a member test, never a numeric parse. `difficulty=2` is an unknown value and is refused by name,
  // because coercing it would make the column a second authority for the frontend's own list.
  listRole('difficulties', filters.difficulty, 'difficulties', 'difficulty');
  listRole('categories', filters.category, 'categories', 'category');
  listRole('biddingSystems', filters.bidding_system, 'bidding_systems', 'bidding_system');
  listRole('conventionCards', filters.convention_card, 'convention_cards', 'convention_card');

  const bankVersion = eq(filters.bank_version);
  if (bankVersion !== '' && !/^[A-Za-z0-9._-]{1,32}$/.test(bankVersion)) problems.push('bank_version is not a safe token');
  return { ok: problems.length === 0, problems, filters: out, bankVersion };
}

/** Does one question row satisfy the (already normalised) filter set? Multi-valued filters OR within
 *  themselves and AND across roles, which is the reading a player expects from "difficulty 2 or 3,
 *  category opening". */
function rowMatchesFilters(row, filters) {
  if (!filters) return true;
  if (filters.difficulties.length && !filters.difficulties.includes(canonical(row?.difficulty))) return false;
  if (filters.biddingSystems.length && !filters.biddingSystems.includes(canonical(row?.bidding_system))) return false;
  if (filters.conventionCards.length && !filters.conventionCards.includes(canonical(row?.convention_card ?? 'none'))) return false;
  if (filters.categories.length) {
    const held = String(row?.categories_csv ?? '').split(',').map(canonical).filter(Boolean);
    if (!filters.categories.some((c) => held.includes(c))) return false;
  }
  /* REVIEW PILOT (owner-only, 2026-12-10). The pilot additionally pins ONE revision. Being an ACTIVE
     row is NOT decided here — `activeServableProblems` is the single authority, applied in `orderShard`
     before any tiering, so this clause cannot be bypassed by sorting or by a revision number. */
  if (filters.pilot) {
    if (Number(row?.revision) !== Number(filters.pilot.revision)) return false;
  }
  return true;
}

// ── deterministic order ─────────────────────────────────────────────────────

/**
 * Presentation rank inside one shard. Four keys, all reproducible, so a re-read of the same bank under
 * the same seed returns the same order and a cursor means the same thing on the next request:
 *   1. selection class — 0 = a question this learner missed and is due to see again, 1 = never seen,
 *      2 = seen-and-correct (only reachable on the repeat pass);
 *   2. category rotation — the row's first category's position in the configured list, so a page
 *      interleaves categories instead of being twenty openers;
 *   3. the SEEDED key — `fnv1a(seed|question_uid)`, 0 when no seed was sent. This is the owner P0 of
 *      2026-12-09: without it every session walked to the same head row, so two profiles opened on the
 *      same board. It is entropy over IDENTITY joined with a per-session token, never `updated_at` and
 *      never a per-request `Math.random()` — a clock- or call-dependent order would make a page
 *      unreproducible, which is why the original comment forbade it and why that ban still holds;
 *   4. question_uid, then revision — the final tie-break, so rows that collide in the hash keep a total
 *      order and a page is still deterministic.
 */
function rankOf(row, context = {}) {
  const uid = eq(row?.question_uid);
  const classes = context.classes || {};
  const missed = classes.missed instanceof Set ? classes.missed : new Set(classes.missed || []);
  const seen = classes.seen instanceof Set ? classes.seen : new Set(classes.seen || []);
  // CLASS ORDER (measured, an earlier version had 1 and 2 swapped and served a learner's solved cards
  // ahead of fresh ones): 0 = a due gap, 1 = never attempted, 2 = already answered well. A card the bank
  // has already accepted is the LAST thing a practice page should re-offer, and it is only reachable at
  // all on the repeat pass once the fresh pool is spent. Seeding reorders INSIDE a class; it never
  // promotes a solved card over an open gap.
  const cls = missed.has(uid) ? 0 : (seen.has(uid) ? 2 : 1);
  const rotation = Array.isArray(context.categories) ? context.categories : [];
  const held = String(row?.categories_csv ?? '').split(',').map(canonical).filter(Boolean);
  const first = held.map((c) => rotation.indexOf(c)).filter((i) => i >= 0).sort((a, b) => a - b)[0];
  const cat = first === undefined ? rotation.length : first;
  return { cls, cat, shuffle: shuffleKeyOf(context.seed, uid), uid, revision: Number(row?.revision) || 1 };
}

function compareRows(a, b) {
  if (a.cls !== b.cls) return a.cls - b.cls;
  if (a.cat !== b.cat) return a.cat - b.cat;
  if (a.shuffle !== b.shuffle) return a.shuffle - b.shuffle;
  if (a.uid !== b.uid) return a.uid < b.uid ? -1 : 1;
  return a.revision - b.revision;
}

/**
 * Ordered, exposure-clean rows of one shard, split into the THREE tiers a page is built from.
 *   · `ordered`   — servable, matches the filters, inside neither window. This is what a page is made of.
 *   · `deferred`  — servable and filter-matched, but the caller already SHOWN it. Not a candidate while
 *                   anything fresh is reachable; the last resort when nothing fresh is, ordered
 *                   least-recently-shown first. Shown is a weaker claim than answered, and the exposure
 *                   window below is absolute, so the two tiers are disjoint by construction.
 *   · `heldBack`  — inside the absolute exposure window (the learner ANSWERED it there). Never served,
 *                   on this pass or any other; counted so a short page names its cause.
 */
function orderShard(rows, context = {}) {
  const avoid = context.avoid instanceof Set ? context.avoid : new Set(context.avoid || []);
  const recent = context.recent instanceof Set ? context.recent : new Set(context.recent || []);
  const classes = context.classes || {};
  const fresh = [];
  const deferred = [];
  const heldBack = [];
  let gateRejected = 0;
  const gateReasons = [];
  for (const row of rows || []) {
    // Gate per row, never trusting the vendor filter, and never trusting ordering: the active-revision
    // rule below is what keeps a retired revision out of the page no matter how it sorts.
    const why = activeServableProblems(row, { bankChannel: context.bankChannel, bankId: context.bankId ?? null });
    if (why.length) {
      gateRejected += 1;
      if (gateReasons.length < 3) gateReasons.push(`${eq(row?.question_uid)}@${row?.revision}: ${why[0]}`);
      continue;
    }
    if (!rowMatchesFilters(row, context.filters)) continue;
    const uid = eq(row.question_uid);
    const entry = { row, uid, rank: rankOf(row, { ...context, classes }) };
    // A missed question is due again only once the avoidance window has released it — the gate holds
    // even for the revision queue, so the two rules cannot fight. Ordering alone is `rankOf`'s class.
    if (avoid.has(uid)) heldBack.push(entry);
    else if (recent.has(uid)) deferred.push(entry);
    else fresh.push(entry);
  }
  fresh.sort((x, y) => compareRows(x.rank, y.rank));
  deferred.sort((x, y) => compareRows(x.rank, y.rank));
  heldBack.sort((x, y) => compareRows(x.rank, y.rank));
  return { ordered: fresh, deferred, heldBack, gateRejected, gateReasons };
}

// ── cursor ──────────────────────────────────────────────────────────────────

function b64url(text) {
  return Buffer.from(String(text), 'utf8').toString('base64')
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function unb64url(text) {
  const pad = text.length % 4 === 0 ? '' : '='.repeat(4 - (text.length % 4));
  return Buffer.from(text.replace(/-/g, '+').replace(/_/g, '/') + pad, 'base64').toString('utf8');
}

/** A cursor binds shard + ordinal + the filter signature it was issued for, so page 2 of a filtered
 *  request cannot be answered as page 2 of an unfiltered one.
 *
 *  The seed rides INSIDE that signature rather than as a new cursor field, which is what keeps the
 *  cursor envelope unchanged for every caller already holding one: unseeded, this string is byte-for
 *  byte the pre-2026-12-09 signature, so a cursor issued before this deploy still resumes. Seeded, a
 *  page-2 request under a different seed is refused `cursor_filter_mismatch` instead of silently
 *  switching order mid-walk — the defect that would read to a learner as skipped or repeated boards. */
function filterSignature(filters, seed = null) {
  const f = filters || { difficulties: [], categories: [], biddingSystems: [], conventionCards: [] };
  const base = [f.difficulties.join('.'), f.categories.join('.'), f.biddingSystems.join('.'), f.conventionCards.join('.')]
    .map(b64url).join('|');
  /* The pilot marker joins the signature so a cursor issued for a pilot walk can never resume a normal
     walk, or the reverse. Absent `filters.pilot` the string is byte-for-byte what it was before, so every
     cursor a learner already holds still resumes. */
  const scoped = f.pilot ? `${base}|${b64url(`pilot:${f.pilot.revision}`)}` : base;
  return seed ? `${scoped}|${b64url(`seed:${seed}`)}` : scoped;
}

function buildCursor({ shard, ordinal, signature }) {
  return `${CURSOR_VERSION}.${b64url(JSON.stringify({ s: shard, o: ordinal, f: signature }))}`;
}

function parseCursor(text, expectedSignature) {
  const raw = eq(text);
  if (raw === '') return { cursor: null, error: null };                 // page one
  const [version, payload] = raw.split('.');
  if (version !== CURSOR_VERSION || !payload || !B64.test(payload)) return { cursor: null, error: 'invalid_cursor' };
  let body = null;
  try { body = JSON.parse(unb64url(payload)); } catch { return { cursor: null, error: 'invalid_cursor' }; }
  const shard = Number(body?.s);
  const ordinal = Number(body?.o);
  if (!Number.isInteger(shard) || shard < 0 || !Number.isInteger(ordinal) || ordinal < 0) {
    return { cursor: null, error: 'invalid_cursor' };
  }
  if (expectedSignature !== undefined && String(body?.f ?? '') !== expectedSignature) {
    // Refusing beats re-interpreting: silently ignoring the mismatch would answer "page 2 of the
    // filters you did not ask for", which reads to the client as duplicated or skipped questions.
    return { cursor: null, error: 'cursor_filter_mismatch' };
  }
  return { cursor: { shard, ordinal }, error: null };
}

// ── the page walk ───────────────────────────────────────────────────────────

/**
 * @param {object} options
 *   readShard(shard) -> Promise<rows>   the store's bounded read; refused above max_rows_per_scan
 *   shardCount, pageSize, maxScanReads, maxRowsPerScan
 *   filters  (normalised),  bankChannel,  categories (enum order for the rotation)
 *   avoid    Set of uids inside the ABSOLUTE exposure window (answered there) — never served;
 *   recent   Set of uids the caller merely SHOWN, plus recentOrder (Map uid -> age index, 0 = oldest)
 *            and seed (per-session entropy). Both optional; absent = the pre-2026-12-09 walk exactly.
 *   classes  {missed:Set, seen:Set} for the revision-first ordering
 *   cursor   {shard, ordinal} | null
 * @returns {object} { items, repeatUids, nextCursor, exhausted, reads, rowsRead, heldBackRows, refusal }
 */
async function selectPage(options = {}) {
  const {
    readShard, filters = null, bankChannel = null, categories = [],
    avoid = new Set(), recent = new Set(), recentOrder = null,
    classes = { missed: new Set(), seen: new Set() }, cursor = null, seed = null, bankId = null,
    shardCount = 64, pageSize = 20, maxPageSize = 50, maxScanReads = 8, maxRowsPerScan = 200, maxFillReads = maxScanReads
  } = options;
  if (typeof readShard !== 'function') return { refusal: 'selection_transport_missing' };
  const size = Math.max(1, Math.min(Number(pageSize) || 1, Number(maxPageSize) || 50));
  // The read budget has two values, and the difference IS the delivery question. A page that has already
  // served something stops at `maxScanReads` — that is the bound that keeps a wide page from turning into
  // a library scan (arms 4b/4g/4h). A page that has served NOTHING keeps walking, up to `maxFillReads`,
  // because stopping early there is not "bounded", it is a false empty: the caller is handed
  // `windowSpent` and must come back, and the learner who asked for one board gets none. Measured
  // 2026-12-09: a warm sweep for a learner with attempt history hit exactly this, and Next went inert on
  // LIBRARY_BANK_INCOMPLETE.
  const fillCeiling = Math.max(Number(maxScanReads) || 8, Number(maxFillReads) || Number(maxScanReads) || 8);
  const reads = { count: 0, rows: 0 };
  const items = [];                 // fresh-tier selections: { row, shard, index }
  const cache = new Map();          // shard -> { ordered, deferred, heldBack }
  const held = [];                  // refused by the ABSOLUTE window — counted, never served
  const deferredPool = [];          // shown-only candidates — the labelled last resort
  const visited = new Set();
  // The visit order is a pure function of (seed, shard_count), so resuming a cursor re-derives the
  // identical sequence. Unseeded it is `0,1,2,…`, which is the walk every cursor in the wild was
  // issued against.
  const order = shardOrder(shardCount, seed);
  const ageOf = recentOrder instanceof Map ? recentOrder : new Map(Array.from(recent || []).map((uid, i) => [uid, i]));
  let pos = 0;
  let ordinal = 0;
  if (cursor) {
    pos = order.indexOf(cursor.shard);
    if (pos < 0) return { refusal: 'invalid_cursor' };
    ordinal = cursor.ordinal;
  }
  let shard = order[pos];

  const contextOf = () => ({ filters, bankChannel, categories, classes, avoid, recent, seed, bankId });

  while (items.length < size && reads.count < (items.length ? maxScanReads : fillCeiling) && visited.size < order.length) {
    if (!cache.has(shard)) {
      const rows = await readShard(shard);
      reads.count += 1;
      if (Array.isArray(rows?.refusal)) return { refusal: 'selection_transport_failed', reads, rowsRead: reads.rows };
      if (rows?.refusal) return { refusal: rows.refusal, detail: rows.detail, reads: reads.count, rowsRead: reads.rows };
      const list = Array.isArray(rows) ? rows : [];
      if (list.length > maxRowsPerScan) {
        // The bound is enforced, not decorated. A vendor answer wider than the scan ceiling means the
        // read was not the bounded read this design claims, and continuing would be a whole-library
        // fetch wearing a page's clothes.
        return {
          refusal: 'scan_window_exceeded', reads: reads.count, rowsRead: reads.rows,
          detail: `shard ${shard} returned ${list.length} rows; the scan ceiling is ${maxRowsPerScan}`
        };
      }
      reads.rows += list.length;
      cache.set(shard, orderShard(list, contextOf()));
    }
    visited.add(shard);
    const { ordered, deferred, heldBack } = cache.get(shard);
    for (let i = ordinal; i < ordered.length && items.length < size; i += 1) {
      items.push({ row: ordered[i].row, shard, index: i });
    }
    for (const entry of heldBack) {
      if (!held.some((h) => eq(h.row.id) === eq(entry.row.id))) held.push({ ...entry, shard });
    }
    for (const entry of deferred) {
      if (!deferredPool.some((d) => d.uid === entry.uid)) deferredPool.push({ ...entry, shard });
    }
    ordinal = 0;
    pos = (pos + 1) % order.length;
    shard = order[pos];
  }

  /* THE ABSOLUTE WINDOW STILL HAS NO SECOND PASS (gate arm 6b names that defect), and nothing here
   * reopens it: `held` is fed only from `orderShard`'s `heldBack`, which is only ever a uid the learner
   * ANSWERED inside `avoid_minutes`, and a row cannot be in both buckets because `avoid` is tested
   * first. A card the learner just answered is still unservable on this pass and on every later one.
   *
   * What is new is a DIFFERENT tier: `deferred` holds rows the caller only SHOWN (its recency ledger)
   * that are outside the absolute window. They are skipped entirely while a fresh row is reachable — the
   * page is built from `ordered` first, and only a short page consults them — and the one that wins is
   * the LEAST recently shown, so an immediate repetition is still impossible. Before this tier existed
   * the walk answered nothing at all and the browser walked past those same rows one GET at a time,
   * which is the seven-round-trip start this change exists to remove (owner HAR 2026-12-09).
   *
   * The fallback is LABELLED, never hidden: `repeatUids` names the rows served from it and `exhausted`
   * keeps its old meaning — the FRESH walk could not fill the page from what it was allowed to read — so
   * a client can say "nothing new is left in what I could reach" without claiming the library is empty,
   * and `deferredRows`/`heldBackRows` together name why. */
  const heldBackRows = held.length;
  let repeats = [];
  /* The fallback fires on an EMPTY fresh tier, never on a SHORT one. The difference is the whole point:
   * a page of twenty that filled fifteen rows from the read budget is short because the BUDGET ran out,
   * and padding it with already-shown cards would hand a learner their last five boards again while
   * unseen content sits in shards this request was not allowed to read. An empty fresh tier is the only
   * state where "nothing new is reachable" is the actual observation — and that is exactly the case the
   * practice path (limit=1) lives in, where one row either arrives unseen or the window is genuinely
   * covered by the caller's own ledger. */
  if (items.length === 0 && deferredPool.length) {
    const byAge = [...deferredPool].sort((a, b) => {
      const age = (ageOf.get(a.uid) ?? -1) - (ageOf.get(b.uid) ?? -1);
      return age !== 0 ? age : compareRows(a.rank, b.rank);
    });
    for (const entry of byAge) {
      if (items.length >= size) break;
      items.push({ row: entry.row, shard: entry.shard, index: -1 });
      repeats.push(entry.uid);
    }
  }

  const lastFresh = items.filter((entry) => entry.index >= 0).pop();
  const freshServed = items.length - repeats.length;
  const atShardEnd = lastFresh ? lastFresh.index + 1 >= (cache.get(lastFresh.shard)?.ordered.length ?? 0) : false;
  const lastPos = lastFresh ? Math.max(0, order.indexOf(lastFresh.shard)) : pos;
  const shardsRemain = visited.size < order.length;
  /* A cursor is issued whenever the walk could go further, not only when the page was filled. Without
   * that a short page is a dead end: the caller holds `exhausted:true` with no way on, re-issues the
   * identical head request, and gets the identical answer — the shape of the 2026-12-09 false-exhaustion
   * complaint (the store reported unseen rows remained, the UI said the library was spent).
   * `page.windowSpent` together with this cursor is what lets a caller advance in ONE bounded extra
   * request instead of guessing. When no fresh row was served at all, the cursor names the shard the
   * walk stopped at, at ordinal 0. */
  const nextCursor = (freshServed >= size || shardsRemain)
    ? buildCursor(lastFresh
      // The next request resumes one row after the last FRESH item served — or at the head of the next
      // shard in this session's order when that shard is spent — so a resumed page never re-offers the
      // last card it saw, and a page padded with repeats never advances the fresh walk past rows a later
      // request could still serve as new.
      ? { shard: atShardEnd ? order[(lastPos + 1) % order.length] : lastFresh.shard, ordinal: atShardEnd ? 0 : lastFresh.index + 1, signature: filterSignature(filters, seed) }
      : { shard: order[pos % order.length], ordinal: 0, signature: filterSignature(filters, seed) })
    : null;

  return {
    items: items.map((entry) => entry.row),
    repeatUids: repeats,
    heldBackRows,
    deferredRows: deferredPool.length,
    freshServed,
    nextCursor,
    // `exhausted` means this walk could not fill the page from FRESH content inside the read budget. It
    // is reported, never hidden behind a short page that looks like the end of the library — and never
    // cured by re-serving a row the absolute window refused.
    exhausted: freshServed < size,
    allShardsVisited: visited.size >= order.length,
    scanStoppedByReads: reads.count >= (freshServed ? maxScanReads : fillCeiling) && freshServed < size,
    reads: reads.count,
    rowsRead: reads.rows
  };
}

module.exports = {
  SERVABLE_QUESTION_STATUSES, SERVABLE_BANK_CHANNELS,
  isServable,
  isActiveServable,
  activeServableProblems, normaliseFilters, rowMatchesFilters, rankOf, orderShard,
  buildCursor, parseCursor, filterSignature, selectPage, shardOf,
  fnv1a, normaliseSeed, normaliseRecent, shuffleKeyOf, shardOrder
};
