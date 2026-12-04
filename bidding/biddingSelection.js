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
 * deterministic order, continue at `s+1`. Nothing is skipped, nothing is repeated, and NO REQUEST CAN
 * ASK FOR MORE THAN `max_scan_reads * max_rows_per_scan` ROWS — which is the arithmetic that makes
 * "no endpoint ever returns the whole library" a property of the code rather than a hope.
 *
 * THE EXPOSURE GATE IS NOT A FILTER, IT IS A REFUSAL. `matches()` below applies
 * `status === 'validated' AND channel === 'published'` before any other predicate, and it is applied
 * TWICE: once on the query the store sends and once on every row that comes back (the vendor filter is
 * not trusted — `1b3759b` measured why). A row that fails it cannot enter a page, cannot enter the
 * repeat pass, and cannot be fetched by direct uid lookup: `biddingNcbStore.getPublishedQuestion`
 * answers null, and the route turns that into the same 404 as a question that never existed, so an
 * unreleased draft is not distinguishable from a fiction.
 *
 * THE TWO SELECTION RULES AND HOW THEY CANNOT CONTRADICT EACH OTHER:
 *   · recent-exposure avoidance is a GATE: a uid the learner saw inside the avoidance window is not a
 *     candidate at all, however good a teaching pick it is.
 *   · missed-question revision is an ORDERING inside that gate: a uid the learner answered wrongly and
 *     is now outside the window sorts ahead of fresh content, because the point of practice is the miss.
 *   · when the gate leaves too few candidates to fill a page, the page is SHORT and `exhausted` is
 *     reported TOGETHER WITH `heldBackRows`, the count of already-read rows the window refused. Nothing
 *     refused by the window is ever re-served — the window is absolute (the second-pass note in
 *     `selectPage` explains why padding was the defect and not the feature). The store never buys a
 *     bigger page with more reads, and never buys one with the card the learner just answered.
 */

const canonical = (value) => String(value ?? '')
  .trim().toLowerCase();
const eq = (value) => String(value ?? '').trim();

const SERVABLE_QUESTION_STATUSES = Object.freeze(['validated']);
const SERVABLE_BANK_CHANNELS = Object.freeze(['published']);
const CURSOR_VERSION = 'v1';
const B64 = /^[A-Za-z0-9_-]+$/;

// ── shard identity (pure: the store needs it to START a walk at a due revision) ──

/** FNV-1a over the uid. Derived from IDENTITY, not content, so a correction does not relocate an item
 *  to another shard mid-walk and silently skip or repeat a card. */
function shardOf(questionUid, shardCount) {
  let h = 0x811c9dc5;
  const text = eq(questionUid);
  for (let i = 0; i < text.length; i += 1) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h % Math.max(1, Number(shardCount) || 64);
}

// ── exposure gate ───────────────────────────────────────────────────────────

/** The only content a player-facing route may serve. */
function isServable(row, bankChannel) {
  return SERVABLE_QUESTION_STATUSES.includes(canonical(row?.status))
    && SERVABLE_BANK_CHANNELS.includes(canonical(bankChannel));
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
  return true;
}

// ── deterministic order ─────────────────────────────────────────────────────

/**
 * Presentation rank inside one shard. Three keys, all stable content, so a re-read of the same bank
 * returns the same order and a cursor means the same thing on the next request:
 *   1. selection class — 0 = a question this learner missed and is due to see again, 1 = never seen,
 *      2 = seen-and-correct (only reachable on the repeat pass);
 *   2. category rotation — the row's first category's position in the configured list, so a page
 *      interleaves categories instead of being twenty openers;
 *   3. question_uid, then revision — the final tie-break is identity, never a random seed and never
 *      `updated_at`, because a clock-dependent order makes a page unreproducible and an exposure window
 *      unauditable.
 */
function rankOf(row, context = {}) {
  const uid = eq(row?.question_uid);
  const classes = context.classes || {};
  const missed = classes.missed instanceof Set ? classes.missed : new Set(classes.missed || []);
  const seen = classes.seen instanceof Set ? classes.seen : new Set(classes.seen || []);
  // CLASS ORDER (measured, an earlier version had 1 and 2 swapped and served a learner's solved cards
  // ahead of fresh ones): 0 = a due gap, 1 = never attempted, 2 = already answered well. A card the bank
  // has already accepted is the LAST thing a practice page should re-offer, and it is only reachable at
  // all on the repeat pass once the fresh pool is spent.
  const cls = missed.has(uid) ? 0 : (seen.has(uid) ? 2 : 1);
  const rotation = Array.isArray(context.categories) ? context.categories : [];
  const held = String(row?.categories_csv ?? '').split(',').map(canonical).filter(Boolean);
  const first = held.map((c) => rotation.indexOf(c)).filter((i) => i >= 0).sort((a, b) => a - b)[0];
  const cat = first === undefined ? rotation.length : first;
  return { cls, cat, uid, revision: Number(row?.revision) || 1 };
}

function compareRows(a, b) {
  if (a.cls !== b.cls) return a.cls - b.cls;
  if (a.cat !== b.cat) return a.cat - b.cat;
  if (a.uid !== b.uid) return a.uid < b.uid ? -1 : 1;
  return a.revision - b.revision;
}

/** Ordered, exposure-clean rows of one shard, with the avoidance gate already applied. */
function orderShard(rows, context = {}) {
  const avoid = context.avoid instanceof Set ? context.avoid : new Set(context.avoid || []);
  const classes = context.classes || {};
  const fresh = [];
  const heldBack = [];
  for (const row of rows || []) {
    if (!isServable(row, context.bankChannel)) continue;               // gate, per row, not trusted
    if (!rowMatchesFilters(row, context.filters)) continue;
    const entry = { row, rank: rankOf(row, { ...context, classes }) };
    // A missed question is due again only once the avoidance window has released it — the gate holds
    // even for the revision queue, so the two rules cannot fight. Ordering alone is `rankOf`'s class.
    if (avoid.has(eq(row.question_uid))) heldBack.push(entry);
    else fresh.push(entry);
  }
  fresh.sort((x, y) => compareRows(x.rank, y.rank));
  heldBack.sort((x, y) => compareRows(x.rank, y.rank));
  return { ordered: fresh, heldBack };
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
 *  request cannot be answered as page 2 of an unfiltered one. */
function filterSignature(filters) {
  const f = filters || { difficulties: [], categories: [], biddingSystems: [], conventionCards: [] };
  return [f.difficulties.join('.'), f.categories.join('.'), f.biddingSystems.join('.'), f.conventionCards.join('.')]
    .map(b64url).join('|');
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
 *   avoid    Set of uids inside the exposure window,  classes {missed:Set, seen:Set}
 *   cursor   {shard, ordinal} | null
 * @returns {object} { items, nextCursor, exhausted, reads, rowsRead, repeatPass, refusal }
 */
async function selectPage(options = {}) {
  const {
    readShard, filters = null, bankChannel = null, categories = [],
    avoid = new Set(), classes = { missed: new Set(), seen: new Set() }, cursor = null,
    shardCount = 64, pageSize = 20, maxPageSize = 50, maxScanReads = 8, maxRowsPerScan = 200
  } = options;
  if (typeof readShard !== 'function') return { refusal: 'selection_transport_missing' };
  const size = Math.max(1, Math.min(Number(pageSize) || 1, Number(maxPageSize) || 50));
  const reads = { count: 0, rows: 0 };
  const items = [];                 // { row, shard, index, repeat? }
  const cache = new Map();          // shard -> { ordered, heldBack }, reused by the repeat pass
  const held = [];                  // candidates refused by the avoidance gate, for the second pass only
  const visited = new Set();
  let shard = cursor?.shard ?? 0;
  let ordinal = cursor?.ordinal ?? 0;
  if (shard >= shardCount) return { refusal: 'invalid_cursor' };

  const contextOf = (avoidSet) => ({ filters, bankChannel, categories, classes, avoid: avoidSet });

  while (items.length < size && reads.count < maxScanReads && visited.size < shardCount) {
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
      cache.set(shard, orderShard(list, contextOf(avoid)));
    }
    visited.add(shard);
    const { ordered, heldBack } = cache.get(shard);
    for (let i = ordinal; i < ordered.length && items.length < size; i += 1) {
      items.push({ row: ordered[i].row, shard, index: i });
    }
    for (const entry of heldBack) {
      if (!held.some((h) => eq(h.row.id) === eq(entry.row.id))) held.push({ ...entry, shard });
    }
    ordinal = 0;
    shard = (shard + 1) % shardCount;
  }

  /* NO SECOND PASS — the avoidance window is absolute (gate arm 6b names this defect).
   *
   * This function used to finish a short page by re-serving `held`. But `held` is populated ONLY from
   * `orderShard`'s `heldBack`, and a row enters `heldBack` exactly when its uid is inside the window — so
   * the padding pass could fire on nothing else. It re-served the card the learner had just answered,
   * which is what the contract forbids in words: "a uid the learner answered inside `avoid_minutes` is not
   * a candidate at all" (docs/BIDDING-CONTENT-STORE-CONTRACT.md §6). Measured before the fix, a filtered
   * pool of two cards answered one and got page 2 back as [other, just-answered].
   *
   * Nothing legitimately repeatable is lost. A row OUTSIDE the window never enters `held` at all — it
   * stays in `ordered` and the fresh pass already reaches it (rank class 2), which is where a
   * seen-and-answered card belongs. The pass was the bug, not a feature.
   *
   * A short page is now REPORTED with its cause — `exhausted` plus `heldBackRows`, the already-read rows
   * the window refused. Every held row is in-window by construction, so that length IS the refused count.
   * No extra read is issued, so the cost property that motivated the pass (a learner with nothing fresh
   * left costs the same bounded scan as one with a full library) still holds. */
  const heldBackRows = held.length;

  const last = items[items.length - 1];
  const atShardEnd = last ? last.index + 1 >= (cache.get(last.shard)?.ordered.length ?? 0) : false;
  const nextShard = last ? (last.shard + 1) % shardCount : shard;
  const nextCursor = items.length >= size
    // The next request resumes one row after the last item served — or at the head of the following
    // shard when this shard is spent, so a resumed page never re-offers the last card it saw.
    ? buildCursor({ shard: atShardEnd ? nextShard : last.shard, ordinal: atShardEnd ? 0 : last.index + 1, signature: filterSignature(filters) })
    : null;

  return {
    items: items.map((entry) => entry.row),
    heldBackRows,
    nextCursor,
    // `exhausted` means this walk could not fill the page from what it was allowed to read. It is
    // reported, never hidden behind a short page that looks like the end of the library — and never
    // cured by re-serving a row the window refused.
    exhausted: items.length < size,
    allShardsVisited: visited.size >= shardCount,
    scanStoppedByReads: reads.count >= maxScanReads && items.length < size,
    reads: reads.count,
    rowsRead: reads.rows
  };
}

module.exports = {
  SERVABLE_QUESTION_STATUSES, SERVABLE_BANK_CHANNELS,
  isServable, normaliseFilters, rowMatchesFilters, rankOf, orderShard,
  buildCursor, parseCursor, filterSignature, selectPage, shardOf
};
