'use strict';

/*
 * BIDDING CONTENT STORE — schema-driven NCB reads for published bidding questions, plus the learner's
 * own history. Shaped deliberately like `personal/personalNcbStore.js` (same client seam, same refusal
 * vocabulary, same re-assertion rule) so a reviewer who has read one can audit this one.
 *
 * RULES EVERY METHOD OBEYS
 * 1. IDENTITY IS AN ARGUMENT FROM THE SESSION, never a row's stamping column. Every history read
 *    carries the configured owner column (`owner_user_id`), which `biddingSchema.js` refuses to let
 *    anyone point at `user_id`; every returned history row is RE-ASSERTED against that value, because
 *    vendor row isolation is absent on this deployment (`1b3759b`) and a filter the backend ignored is
 *    the exact way one account receives another's record of what they got wrong.
 * 2. CONTENT IS SHARED AND STILL NEVER UNAUTHORED. Content rows are not owner-filtered (a bank belongs
 *    to the deployment, not to a learner), so their authority is the EXPOSURE GATE: `status='validated'`
 *    inside a `channel='published'` bank, applied to the query AND to every row that comes back.
 *    draft / needs_review / withdrawn cannot be selected, cannot be counted, and cannot be fetched by
 *    direct uid — `getPublishedQuestion` answers the same null a nonexistent uid answers.
 * 3. A REFUSAL NEVER COLLAPSES INTO AN EMPTY LIST. `{ unavailable: true, reason }` is a distinct answer
 *    from `[]`. "The vendor did not answer" and "you have no history" are different facts, and the
 *    second one is a claim this relay may only make when it has actually read the first.
 * 4. NO READ IS UNBOUNDED. Every request carries an explicit `limit`; the selection walk issues at most
 *    `max_scan_reads` of them; materialisation is capped by the page size. `docs/` records that this
 *    vendor's proven grammar is equality filters + sort + order + limit, so that is the whole vocabulary
 *    this file uses — no offset, no range operator, no `NOT IN`, nothing unproven.
 * 5. VERDICTS COME FROM THE STORED BANDS. `grading_authority: "bank"` (contract §2) means the stored
 *    band IS the verdict: `gradeAttempt` reads the decision row and maps the chosen call to its band.
 *    The AI/reference path is not consulted, and a call absent from every band is `not_covered` —
 *    never a silent `acceptable`, never an invented system opinion.
 * 6. EVERY INSTANT CROSSES ONE BOUNDARY (`bidding/biddingTimestamp.js`): `YYYY-MM-DD HH:MM:SS` UTC both
 *    directions, refused rather than coerced.
 *
 * NO BROWSER WRITE PATH TO CONTENT EXISTS IN THIS FILE. The write methods below are `importBank`,
 * `insertQuestion`, `insertDecision` and the pointer swaps, and their ONLY callers are
 * `bidding/biddingContentService.js`, which sits behind a service credential
 * (`bidding/biddingAuthorization.js` refuses a session-authenticated content write outright).
 */

const { toBiddingVendorUtc, fromBiddingVendorUtc } = require('./biddingTimestamp.js');
const {
  normaliseFilters, filterSignature, parseCursor, selectPage, isServable, isActiveServable, shardOf
} = require('./biddingSelection.js');
const { canonical } = require('./biddingSchema.js');
// ONE definition of the auction rules, imported from the preflight rather than restated here: the write
// boundary and the read boundary must refuse the same content for the same reason, or a card that could
// never have been imported can still be served.
const { auctionClosed, expectedSeat, CALL_TOKEN } = require('./biddingPreflight.js');

const ID = /^[A-Za-z0-9_-]{1,64}$/;
const eq = (value) => String(value ?? '').trim();
const BANDS = ['recommended', 'acceptable_alternatives', 'reviewable', 'legal_not_preferred', 'illegal'];
const VERDICT_BY_BAND = Object.freeze({
  recommended: 'recommended',
  acceptable_alternatives: 'acceptable',
  reviewable: 'reviewable',
  legal_not_preferred: 'legal_not_preferred',
  illegal: 'structurally_illegal'
});

function rowsOf(body) {
  const rows = body?.data ?? body?.rows ?? (Array.isArray(body) ? body : null);
  return Array.isArray(rows) ? rows : null;
}
const asJson = (value, fallback = null) => {
  if (value === null || value === undefined || value === '') return fallback;
  if (typeof value === 'object') return value;
  try { return JSON.parse(String(value)); } catch { return fallback; }
};

/** @param {object} options { client, schema, now } — a configured account client and a validated schema. */
function createBiddingNcbStore({ client, schema, now = Date.now }) {
  if (!client?.configured) throw new TypeError('createBiddingNcbStore needs a configured account client');
  if (!schema?.tables || !schema?.columns?.owner) throw new TypeError('createBiddingNcbStore needs a validated schema');
  if (schema.columns.owner === schema.columns.ncbRowOwner) {
    // Belt for the boot refusal: a store built from a config that names the writer stamp as identity
    // would answer "no history" for every learner, with a 200. It is refused HERE as well as at boot.
    throw new TypeError('createBiddingNcbStore refuses an owner column equal to the NCB row-ownership stamp');
  }

  const T = schema.tables;
  const OWNER = schema.columns.owner;
  const BK = schema.bankColumns;
  const QC = schema.questionColumns;
  const DC = schema.decisionColumns;
  const AC = schema.attemptColumns;
  const L = schema.limits;

  const READ = (table, query) => ({ group: 'data', path: `read/${table}${query ? `?${query}` : ''}`, method: 'GET' });
  const CREATE = (table, body) => ({ group: 'data', path: `create/${table}`, method: 'POST', body });
  const UPDATE = (table, id, body) => ({ group: 'data', path: `update/${table}/${encodeURIComponent(id)}`, method: 'PUT', body });
  const q = (pairs) => pairs
    .filter(([, value]) => value !== null && value !== undefined && String(value) !== '')
    .map(([key, value]) => `${encodeURIComponent(key)}=${encodeURIComponent(String(value))}`)
    .join('&');

  async function run(spec) {
    const answer = await client.request(spec);
    if (!answer.ok) {
      return {
        ok: false,
        reason: answer.reason ?? 'bidding_account_request_failed',
        detail: answer.detail ?? '',
        duplicate: /duplicate entry|unique/i.test(String(answer.detail ?? ''))
      };
    }
    return { ok: true, body: answer.body };
  }

  /** `{ rows }` on success, `{ refusal, detail }` on failure. The wrapper is deliberate: a bare array
   *  return makes `if (found.refusal)` and `found.rows || []` read as "the vendor returned nothing",
   *  which is the empty-success class this file exists to refuse — a storage outage that looks like an
   *  empty library. Every caller here destructures `.rows`, so the shape is asserted in one place. */
  async function rowsOrRefusal(table, query) {
    const result = await run(READ(table, query));
    if (!result.ok) return { refusal: result.reason, detail: result.detail };
    const rows = rowsOf(result.body);
    if (rows === null) return { refusal: 'bidding_read_unreadable', detail: 'the read returned a body that is not a row set' };
    return { rows };
  }

  // ── banks: which content is released at all ───────────────────────────────

  /**
   * The published bank for a uid, optionally pinned to a version. `channel` is re-asserted per row for
   * the same reason the owner column is: a filter the vendor ignored must not decide what a learner sees.
   */
  async function publishedBank({ bankUid = null, bankVersion = null } = {}) {
    const uid = eq(bankUid || schema.bank.bankUid);
    const found = await rowsOrRefusal(T.banks, `${q([
      [BK.bankUid, uid], [BK.channel, 'published'], [BK.bankVersion, bankVersion]
    ])}&sort=${encodeURIComponent(BK.publishedAt)}&order=desc&limit=5`);
    if (found.refusal) return { unavailable: true, reason: found.refusal, detail: found.detail };
    const rows = (found.rows || [])
      .filter((row) => eq(row[BK.bankUid]) === uid && canonical(row[BK.channel]) === 'published')
      .filter((row) => bankVersion ? eq(row[BK.bankVersion]) === eq(bankVersion) : true)
      .sort((a, b) => String(b[BK.publishedAt] ?? '').localeCompare(String(a[BK.publishedAt] ?? '')));
    if (rows.length === 0) return { bank: null };
    const row = rows[0];
    return {
      bank: {
        id: eq(row[BK.id]), bankUid: eq(row[BK.bankUid]), bankVersion: eq(row[BK.bankVersion]),
        channel: canonical(row[BK.channel]), contractVersion: Number(row[BK.contractVersion]) || 2,
        digestAlg: eq(row[BK.digestAlg]) || 'sha256', contentDigest: eq(row[BK.contentDigest]),
        itemCount: Number(row[BK.itemCount]) || 0, coverage: asJson(row[BK.coverageJson], null),
        publishedAt: eq(row[BK.publishedAt]),
        // The stamping column is carried for ONE purpose: it is named in the refusal text when a
        // deployment points ownership at it. It is never a filter, never an identity.
        ncbWriterStamp: eq(row[schema.columns.ncbRowOwner])
      }
    };
  }

  // ── learner history: exposure avoidance + revision queue inputs ───────────

  /** The owner's recent attempts, newest first, bounded. Never a cross-account read. */
  async function listAttempts(ownerId, { questionUid = null, limit = L.recent_window } = {}) {
    const owner = eq(ownerId);
    if (owner === '') return { unavailable: true, reason: 'bidding_owner_missing' };
    const size = Math.max(1, Math.min(Number(limit) || L.recent_window, L.recent_window));
    const found = await rowsOrRefusal(T.attempts, `${q([[AC.owner, owner], [AC.questionUid, questionUid]])}&sort=${AC.answeredAt}&order=desc&limit=${size}`);
    if (found.refusal) return { unavailable: true, reason: found.refusal, detail: found.detail };
    return (found.rows || [])
      .filter((row) => eq(row[AC.owner]) === owner)  // re-assert: the vendor filter is not authority
      .filter((row) => questionUid ? eq(row[AC.questionUid]) === eq(questionUid) : true)
      .sort((a, b) => String(b[AC.answeredAt]).localeCompare(String(a[AC.answeredAt])))
      .map((row) => ({
        id: eq(row[AC.id]), questionUid: eq(row[AC.questionUid]), revision: Number(row[AC.revision]) || 1,
        contentDigest: eq(row[AC.contentDigest]), decisionUid: eq(row[AC.decisionUid]),
        chosenCall: eq(row[AC.chosenCall]), band: eq(row[AC.band]), verdict: eq(row[AC.verdict]),
        gradingAuthority: eq(row[AC.gradingAuthority]) || 'bank', answeredAt: eq(row[AC.answeredAt]),
        answeredAtMs: fromBiddingVendorUtc(row[AC.answeredAt])
      }));
  }

  /**
   * Selection context derived from the learner's own history: which uids are inside the avoidance window
   * (gate) and which are missed-and-due (ordering). Both are bounded by `recent_window` rows and both
   * parse their instants through the documented-UTC reader, so an avoidance window means the same
   * duration on every device instead of drifting by the operator's offset.
   */
  async function selectionContext(ownerId, { avoidMinutes = 45 } = {}) {
    const attempts = await listAttempts(ownerId, { limit: L.recent_window });
    if (attempts?.unavailable) {
      // A history read that failed is NOT read as "no history". Serving the whole library as if the
      // learner had never seen it would re-drill the card they just missed.
      return { unavailable: true, reason: attempts.reason, detail: attempts.detail };
    }
    const cutoff = Number(now()) - Math.max(0, Number(avoidMinutes) || 0) * 60_000;
    const avoid = new Set();
    const missed = new Set();
    const seen = new Set();
    /* ONE CLASS PER UID, DECIDED BY THE LATEST ATTEMPT (gate arm 6h names this defect).
     * `listAttempts` returns newest-first — it asks the vendor for `sort=answered_at&order=desc` and then
     * re-sorts on the `YYYY-MM-DD HH:MM:SS` wire form, which is lexicographically chronological — so the
     * FIRST sighting of a uid is its most recent verdict. (Equal-second attempts keep the vendor's order;
     * the sort is stable, so the classification is still deterministic.)
     *
     * The previous loop classified EVERY attempt, so a learner who missed a card and later answered it
     * correctly stayed in both sets, and `rankOf` — which tests `missed` first — promoted the solved card
     * ahead of a gap that is still open. That is the ordering inversion: revision-of-mistakes is a promise
     * about still-open mistakes, not about history, and gap coverage must outrank a card the bank has
     * already accepted. `progress` already decides the missed queue from `last_verdict` (see
     * `getProgress` below), so this rule is the same one the progress screen uses — two authorities for one
     * field is exactly what contract §5 forbids. */
    const latest = new Map();
    for (const attempt of attempts) {
      if (!attempt.questionUid) continue;
      const instant = attempt.answeredAtMs ?? Number.NaN;
      if (Number.isFinite(instant) && instant >= cutoff) avoid.add(attempt.questionUid);
      if (!latest.has(attempt.questionUid)) latest.set(attempt.questionUid, attempt);
    }
    for (const [uid, attempt] of latest) {
      if (attempt.verdict === 'recommended' || attempt.verdict === 'acceptable') seen.add(uid);
      else missed.add(uid);                                        // includes not_covered: a gap is worth revisiting
    }
    for (const uid of missed) if (avoid.has(uid)) missed.delete(uid);
    // The due misses, OLDEST first: the walk starts at the shard holding the learner's longest-standing
    // gap, because "revision first" is a promise about the whole queue, not about whichever shard
    // happens to be read first. `shardOf` is pure identity, so this is arithmetic, not a second read.
    const dueMisses = [...missed]
      .map((uid) => ({ uid, oldest: Math.min(...attempts.filter((a) => a.questionUid === uid && missed.has(uid) && a.verdict !== 'recommended' && a.verdict !== 'acceptable').map((a) => a.answeredAtMs ?? Number.POSITIVE_INFINITY)) }))
      .sort((a, b) => a.oldest - b.oldest)
      .map((entry) => entry.uid);
    return { avoid, missed, seen, dueMisses, attempts, recentCount: attempts.length };
  }

  // ── the shard read the selection walks ────────────────────────────────────

  /** One bounded equality-filtered read of one shard of one bank's validated rows. */
  function makeShardReader(bankId, statusFilter = 'validated') {
    return async (shard) => {
      const found = await rowsOrRefusal(T.questions, `${q([
        [QC.bankId, bankId], [QC.status, statusFilter], [QC.selectShard, shard]
      ])}&limit=${L.max_rows_per_scan}`);
      // `selectPage` takes an array (or a `{refusal}`); the wrapper is unwrapped HERE so the shard walk
      // can never mistake `{rows: [...]}` for an empty shard, which is the same silent-empty class.
      if (found.refusal) return { refusal: found.refusal, detail: found.detail };
      return found.rows;
    };
  }

  // ── READ CONTRACT 1 — select-by-filters (bounded page) ────────────────────

  /**
   * @returns {object} { items, nextCursor, page, totals, bank } | { unavailable }
   * `items` are CARD SUMMARIES (see docs/BIDDING-CONTENT-STORE-CONTRACT.md §3): enough to render the
   * deal and the prompt shell, never the whole library and never the bands of a card nobody opened yet.
   */
  async function selectQuestions(ownerId, { filters = {}, cursor = null, limit = L.page_size, bankVersion = null, avoidMinutes = 45, materialise = true, seed = null, recent = null, recentReport = null } = {}) {
    const bank = await publishedBank({ bankVersion, bankUid: null });
    if (bank?.unavailable) return { unavailable: true, reason: bank.reason, detail: bank.detail };
    if (!bank.bank) return { refusal: 'bidding_no_published_bank', detail: 'no channel=published bank is configured for this content store' };

    const size = Math.max(1, Math.min(Number(limit) || L.page_size, L.max_page_size));
    const context = await selectionContext(ownerId, { avoidMinutes });
    if (context?.unavailable) return { unavailable: true, reason: context.reason, detail: context.detail };

    // The caller's recently-shown list is a TIER, never a gate, and it is consulted only after the
    // absolute exposure window: a uid the learner ANSWERED inside `avoidMinutes` stays unservable however
    // long the list is, so a client cannot buy a repeat of the card it just answered by naming it here.
    const recentList = Array.isArray(recent) ? recent : [];
    const recentSet = new Set(recentList);
    const recentOrder = new Map(recentList.map((uid, index) => [uid, index]));   // 0 = shown longest ago

    const page = await selectPage({
      readShard: makeShardReader(bank.bank.id),
      filters, cursor: cursor || (context.dueMisses?.length
        // No cursor yet and something is due: begin the walk where the oldest miss lives, so the first
        // bounded scan is the one that can honour the revision promise.
        ? { shard: shardOf(context.dueMisses[0], L.shard_count), ordinal: 0 }
        : null),
      bankChannel: 'published', bankId: bank.bank.id, categories: schema.enumerations.categories,
      avoid: context.avoid, classes: { missed: context.missed, seen: context.seen },
      seed, recent: recentSet, recentOrder,
      shardCount: L.shard_count, pageSize: size, maxPageSize: L.max_page_size,
      maxScanReads: L.max_scan_reads, maxRowsPerScan: L.max_rows_per_scan, maxFillReads: L.max_fill_reads
    });
    if (page.refusal) {
      return page.refusal === 'invalid_cursor' || page.refusal === 'cursor_filter_mismatch'
        ? { badRequest: page.refusal }
        : { unavailable: true, reason: page.refusal, detail: page.detail };
    }
    const repeatUids = new Set(page.repeatUids || []);

    const items = [];
    const contentErrors = [];
    for (const row of page.items) {
      const summary = summarise(row, bank.bank);
      if (repeatUids.has(eq(summary.question_uid))) summary.repeat = true;
      if (materialise) {
        const decisions = await decisionsFor(row, summary);
        if (decisions?.unavailable) return { unavailable: true, reason: decisions.reason };
        // A broken card is SKIPPED AND REPORTED. Dropping it silently is the empty-success class; failing
        // the whole page because one row is corrupt would hide the identity of the bad row.
        if (decisions?.contentError) { contentErrors.push({ question_uid: summary.question_uid, revision: summary.revision, cause: decisions.contentError, detail: decisions.detail }); continue; }
        summary.decisions = decisions;
      }
      items.push(summary);
    }
    return {
      items,
      ...(contentErrors.length ? { contentErrors } : {}),
      nextCursor: page.nextCursor,
      page: {
        size, exhausted: page.exhausted, heldBackRows: page.heldBackRows,
        reads: page.reads, rowsRead: page.rowsRead,
        scanCeiling: schema.scanCeiling,
        // The worst case that was actually in force: `scanCeiling` once the page held anything,
        // `fillCeiling` while it was still empty. Reported so a bound is read off the payload, not
        // reconstructed from deployment config.
        fillCeiling: schema.fillCeiling,
        // Which of the two very different "nothing fresh" facts this is: the bounded window ran out of
        // reads while unread shards remained, or the walk really did see every shard. A client that
        // conflates them is the false-exhaustion defect the owner reported on 2026-12-09 — a learner
        // told the library is spent when the selection merely stopped where its read budget stopped.
        windowSpent: page.scanStoppedByReads === true && page.allShardsVisited !== true,
        poolSeenEntirely: page.allShardsVisited === true,
        deferredRows: page.deferredRows ?? 0,
        repeatServed: page.repeatUids?.length ?? 0
      },
      selection: {
        avoided: [...context.avoid].length, dueForRevision: [...context.missed].length,
        seenCount: [...context.seen].length, recentAttempts: context.recentCount,
        // What this selection actually consulted, named so a client can tell "the relay honoured my
        // list" from "the relay is an older build that ignored it" — the difference that decides whether
        // the caller still needs its own cursor-hopping fallback.
        seedHonoured: Boolean(seed), recentHonoured: recentSet.size > 0,
        recentConsulted: recentSet.size, recentDeferredRows: page.deferredRows ?? 0,
        recentHeldBackRows: page.heldBackRows ?? 0, repeatServed: page.repeatUids?.length ?? 0,
        recentMalformed: recentReport?.malformed ?? 0, recentDropped: recentReport?.dropped ?? 0,
        freshServed: page.freshServed ?? items.length
      },
      bank: { bankUid: bank.bank.bankUid, bankVersion: bank.bank.bankVersion, contentDigest: bank.bank.contentDigest },
      /* Echoed only for an owner-authorised pilot read, so the client can tell "the relay pinned the
         revision I asked for" from "an older relay ignored the parameter" — the same capability-answer
         discipline `selection.seedHonoured` / `recentHonoured` already follow. Never present otherwise. */
      ...(filters?.pilot ? { pilot: { active: true, revision: Number(filters.pilot.revision), bankVersion: bank.bank.bankVersion } } : {})
    };
  }

  /** Row -> the player-facing card summary. `dealer`/`vulnerability` are READ FROM THE DEAL. */
  function summarise(row, bank) {
    const deal = asJson(row[QC.dealJson], {}) ?? {};
    // Contract §5 puts `teaching_point` and `convention_requirement` in `meta`, and §7's proposed table
    // gives them no column — the gap CONTENT-DDL-PROPOSAL.md §4 names as PROPOSED-NEW. Until the owner
    // provisions it, `meta_json` is absent and the summary reports the ABSENCE (`meta: null`) rather
    // than inventing a teaching point: an invented one is the v1 defect this contract was written to end.
    const meta = asJson(row[QC.metaJson], null);
    const branch = asJson(row[QC.branchGraphJson], null);
    return {
      question_uid: eq(row[QC.questionUid]),
      revision: Number(row[QC.revision]) || 1,
      row_id: eq(row[QC.id]),
      status: canonical(row[QC.status]),
      // E4 (errata): the difficulty VOCABULARY token, verbatim from the column. No number is produced
      // anywhere on this path, so there is no second authority for the frontend's list.
      difficulty: canonical(row[QC.difficulty]),
      categories: String(row[QC.categoriesCsv] ?? '').split(',').map(canonical).filter(Boolean),
      bidding_system: canonical(row[QC.biddingSystem]),
      convention_card: canonical(row[QC.conventionCard] || 'none'),
      content_digest: eq(row[QC.contentDigest]),
      digest_alg: eq(row[QC.digestAlg]) || 'sha256',
      structure_digest: eq(row[QC.structureDigest]) || null,
      bank_version: eq(bank?.bankVersion),
      // CONTRACT §1/§5: these two are AUTHORED content on the deal. No board-number → dealer/vulnerability
      // formula exists anywhere in this file, and none may be added — the gate's absence scan checks
      // that, because the v1 defect (7=EW, 5=none, 13=none from a wheel) is exactly a formula.
      dealer: eq(deal.dealer),
      vulnerability: eq(deal.vulnerability),
      board_label: eq(deal.board_label),
      hcp: deal.hcp ?? null,
      shape: deal.shape ?? null,
      cards: deal.cards ?? null,
      teaching_point: meta?.teaching_point ?? null,
      convention_requirement: meta?.convention_requirement ?? { card: canonical(row[QC.conventionCard] || 'none'), requires_card: false, if_absent: 'withhold' },
      reviewed_by: eq(row[QC.reviewBy]) || null,
      reviewed_on: eq(row[QC.reviewedOn]) || null,
      published_at: eq(row[QC.publishedAt]) || null,
      grading_authority: 'bank',
      branch_graph: branch
    };
  }

  /**
   * E1/E7 (errata) at the READ boundary, not only at import: a decision whose declared learner seat is
   * not `(dealer + len(auction)) mod 4`, or whose auction is already closed, is not a question — it is a
   * broken record. Content can reach storage that predates this rule (or was written by a route that
   * skipped it), and serving either would put an unanswerable card in front of a learner and a verdict
   * nobody can justify behind it. So it is REFUSED with a named cause, and the refusal is not allowed to
   * look like an empty card list.
   */
  function decisionIntegrity(decision) {
    // NOTE the field names: `decisionsFor` hands back the PLAYER-FACING shape (`learner_seat`,
    // `decision_uid`), not the internal column roles. Reading `decision.learnerSeat` here looked
    // correct and refused EVERY published card as corrupt — an outage that reads exactly like a strict
    // gate working. The canary arm (0e) is what catches it, and it did.
    const seat = eq(decision.learner_seat).toUpperCase();
    const dealer = eq(decision.dealer).toUpperCase();
    const expected = expectedSeat(dealer, (decision.auction || []).length);
    if (expected && seat !== expected) {
      return `${decision.decision_uid || '(unnamed)'}: learner seat ${seat || '(none)'} is not the actor after ${(decision.auction || []).length} call(s) from dealer ${dealer || '(none)'} (expected ${expected})`;
    }
    const closed = auctionClosed(decision.auction);
    if (closed) return `${decision.decision_uid || '(unnamed)'}: ${closed}`;
    return null;
  }

  async function decisionsFor(questionRow, summary) {
    const found = await rowsOrRefusal(T.decisions, `${q([[DC.questionRowId, eq(questionRow[QC.id])]])}&sort=${DC.seq}&order=asc&limit=${16}`);
    if (found.refusal) return { unavailable: true, reason: found.refusal };
    const decisions = (found.rows || [])
      .filter((row) => eq(row[DC.questionRowId]) === eq(questionRow[QC.id]))
      .sort((a, b) => (Number(a[DC.seq]) || 0) - (Number(b[DC.seq]) || 0))
      .map((row) => ({
        decision_uid: eq(row[DC.decisionUid]), seq: Number(row[DC.seq]) || 0,
        learner_seat: eq(row[DC.learnerSeat]), dealer: eq(row[DC.dealer]),
        auction: asJson(row[DC.auctionJson], []) ?? [],
        bands: asJson(row[DC.bandsJson], {}) ?? {},
        explanation: asJson(row[DC.explanationJson], {}) ?? {},
        prompt: asJson(row[DC.promptJson], {}) ?? {},
        next: asJson(row[DC.nextJson], null)
      }));
    for (const decision of decisions) {
      const problem = decisionIntegrity(decision);
      if (problem) {
        return {
          contentError: 'bidding_content_invalid',
          detail: `${eq(questionRow[QC.questionUid])} r${eq(questionRow[QC.revision])} — ${problem}`
        };
      }
    }
    return decisions;
  }

  // ── READ CONTRACT 2 — fetch-one-by-uid ────────────────────────────────────

  /**
   * The ONLY uid lookup a player-facing route gets. It is exposure-gated twice: the row must be
   * `validated` AND its bank must be `channel='published'`. A draft, a needs_review item, a withdrawn
   * item and a question that does not exist all answer `null`, so the route gives one 404 body and an
   * unauthored caller cannot probe which of the four it found.
   */
  async function getPublishedQuestion(questionUid, { revision = null, bankVersion = null } = {}) {
    const uid = eq(questionUid);
    if (!ID.test(uid)) return { badRequest: 'invalid_question_uid' };
    const bank = await publishedBank({ bankVersion });
    if (bank?.unavailable) return { unavailable: true, reason: bank.reason, detail: bank.detail };
    if (!bank.bank) return { refusal: 'bidding_no_published_bank' };

    const found = await rowsOrRefusal(T.questions, `${q([
      [QC.questionUid, uid], [QC.status, 'validated'], [QC.bankId, bank.bank.id],
      [QC.revision, revision]
    ])}&limit=4`);
    if (found.refusal) return { unavailable: true, reason: found.refusal, detail: found.detail };

    /* The POINTER is the authority for every read, including one that names a revision: `?revision=N` is
       a MATCHER on the active row, never a way to fetch a superseded card. A learner who needs the exact
       revision they answered uses the history route, which is bounded by that learner's own attempt and
       deliberately still resolves retired rows — so history and rollback are preserved untouched. */
    const active = await activeRowOf(uid, bank.bank.id);
    if (active?.unavailable) return { unavailable: true, reason: active.reason };
    const row = active.row || null;
    if (!row) return { notFound: true };
    if (revision && Number(revision) !== Number(row[QC.revision])) return { notFound: true };
    // Re-assert the whole rule per row rather than trusting the pointer query alone: a filter the
    // vendor ignored must not decide what a learner sees.
    if (!isActiveServable(row, { bankChannel: bank.bank.channel, bankId: bank.bank.id })) return { notFound: true };
    const decisions = await decisionsFor(row, summarise(row, bank.bank));
    if (decisions?.unavailable) return { unavailable: true, reason: decisions.reason };
    if (decisions?.contentError) return { refusal: decisions.contentError, detail: decisions.detail };
    return { question: summarise(row, bank.bank), decisions, servable: isServable(row, bank.bank.channel) };
  }

  /** The current revision of a uid: the row holding `active_slot`, i.e. exactly one or none. */
  async function activeRowOf(questionUid, bankId = null) {
    const uid = eq(questionUid);
    const found = await rowsOrRefusal(T.questions, `${q([[QC.activeSlot, uid], [QC.bankId, bankId]])}&limit=2`);
    if (found.refusal) return { unavailable: true, reason: found.refusal };
    const rows = (found.rows || []).filter((row) => eq(row[QC.activeSlot]) === uid
      && (bankId ? eq(row[QC.bankId]) === eq(bankId) : true));
    if (rows.length > 1) {
      // Two active revisions is a storage invariant breach, and guessing which one to serve is the
      // silent-authority drift this design exists to avoid. It is an outage, named.
      return { unavailable: true, reason: 'bidding_active_revision_ambiguous', detail: `${rows.length} rows hold active_slot ${uid}` };
    }
    return { row: rows[0] ?? null };
  }

  /** Any revision of a uid, gated on the caller having ANSWERED that exact revision. Player-visible
   *  history must still explain itself after a correction or a withdrawal, and this is the one place
   *  an out-of-exposure row may be read — bounded by the learner's own attempt, never by browsing. */
  async function resolveRevisionForHistory(ownerId, { questionUid, revision, contentDigest }) {
    const uid = eq(questionUid);
    const owner = eq(ownerId);
    if (!ID.test(uid) || !Number.isInteger(Number(revision))) return { badRequest: 'invalid_revision_pointer' };
    const attempts = await listAttempts(owner, { questionUid: uid, limit: L.recent_window });
    if (attempts?.unavailable) return { unavailable: true, reason: attempts.reason };
    const mine = attempts.filter((a) => Number(a.revision) === Number(revision));
    if (mine.length === 0) return { notFound: true };  // no answer of yours against it: the row stays unreachable
    const found = await rowsOrRefusal(T.questions, `${q([[QC.questionUid, uid], [QC.revision, revision]])}&limit=2`);
    if (found.refusal) return { unavailable: true, reason: found.refusal };
    const row = (found.rows || []).find((r) => eq(r[QC.questionUid]) === uid && Number(r[QC.revision]) === Number(revision));
    if (!row) return { notFound: true };
    const bank = await publishedBank({});
    if (bank?.unavailable) return { unavailable: true, reason: bank.reason };
    const summary = summarise(row, bank.bank || { bankVersion: eq(row[QC.bankId]) });
    // IMMUTABILITY PROOF, server-side and with nothing the client supplied: the attempt row recorded the
    // digest it was graded against, so if the revision row now reads differently, the "immutable"
    // revision moved under the learner's own history. That is corruption, and it is named — not history
    // quietly re-rendered against new content, which is the drift this whole design fears.
    const recorded = mine.map((a) => eq(a.contentDigest)).filter((digest) => digest !== '');
    if (recorded.length && !recorded.includes(eq(summary.content_digest))) {
      return {
        refusal: 'bidding_revision_digest_mismatch',
        detail: `history names ${recorded[0].slice(0, 16)}…, revision ${revision} reads ${eq(summary.content_digest).slice(0, 16)}…`
      };
    }
    if (contentDigest && eq(contentDigest) !== eq(summary.content_digest)) {
      return { refusal: 'bidding_revision_digest_mismatch', detail: 'the caller-named digest does not match the revision row' };
    }
    const decisions = await decisionsFor(row, summary);
    if (decisions?.unavailable) return { unavailable: true, reason: decisions.reason };
    if (decisions?.contentError) return { refusal: decisions.contentError, detail: decisions.detail };
    return { question: summary, decisions, servable: isServable(row, bank.bank?.channel), attempts };
  }

  // ── READ CONTRACT 3 — list-by-bank-version (index walk, summaries only) ───

  /** The coverage-preserving index listing: one bounded shard walk, ids and meta, no content bodies. */
  async function listByBankVersion({ bankVersion, cursor = null, limit = L.page_size, filters = {} } = {}) {
    const bank = await publishedBank({ bankVersion });
    if (bank?.unavailable) return { unavailable: true, reason: bank.reason, detail: bank.detail };
    if (!bank.bank) return { refusal: 'bidding_no_published_bank' };
    const size = Math.max(1, Math.min(Number(limit) || L.page_size, L.max_page_size));
    const page = await selectPage({
      readShard: makeShardReader(bank.bank.id),
      filters: filters ?? null, cursor, bankChannel: 'published', bankId: bank.bank.id,
      categories: schema.enumerations.categories,
      avoid: new Set(), classes: { missed: new Set(), seen: new Set() },
      shardCount: L.shard_count, pageSize: size, maxPageSize: L.max_page_size,
      maxScanReads: L.max_scan_reads, maxRowsPerScan: L.max_rows_per_scan
    });
    if (page.refusal) return { badRequest: page.refusal };
    return {
      items: page.items.map((row) => {
        const s = summarise(row, bank.bank);
        delete s.cards; delete s.branch_graph;             // an index never carries the deal bodies
        return s;
      }),
      nextCursor: page.nextCursor,
      page: { size, exhausted: page.exhausted, reads: page.reads, rowsRead: page.rowsRead, scanCeiling: schema.scanCeiling },
      bank: { bankUid: bank.bank.bankUid, bankVersion: bank.bank.bankVersion, itemCount: bank.bank.itemCount }
    };
  }

  // ── history/progress WRITE CONTRACT — the learner's own rows ──────────────

  /**
   * File one answer. Identity is the SESSION owner; `user_id` is never sent, so the vendor stamps what
   * it stamps and nothing here reads it back as identity. The verdict is computed from the STORED bands
   * of the decision row the learner answered, so a browser cannot name its own verdict and an AI
   * suggestion cannot overrule the bank (contract §2, `grading_authority: "bank"`).
   */
  async function recordAttempt(ownerId, attempt) {
    const owner = eq(ownerId);
    if (owner === '') return { error: 'bidding_owner_missing' };
    const uid = eq(attempt.question_uid);
    if (!ID.test(uid)) return { error: 'invalid_question_uid' };
    const call = eq(attempt.chosen_call).toUpperCase();
    if (!CALL_TOKEN.test(call)) return { error: 'invalid_chosen_call', detail: `chosen_call "${call.slice(0, 16)}" is not a canonical call token (contract §1: PASS | DOUBLE | REDOUBLE | <1-7><C|D|H|S|NT>)` };
    const answeredAt = toBiddingVendorUtc(attempt.answered_at ? eq(attempt.answered_at) : new Date(now()));
    if (answeredAt === null) return { error: 'invalid_answered_at', detail: 'answered_at must name an unambiguous UTC instant' };

    // The learner may only be graded against content they could legitimately have been served: the
    // ACTIVE revision of a published, validated question.
    const bank = await publishedBank({});
    if (bank?.unavailable) return { error: 'bidding_storage_unavailable', detail: bank.reason };
    if (!bank.bank) return { error: 'bidding_no_published_bank' };
    const active = await activeRowOf(uid, bank.bank.id);
    if (active?.unavailable) return { error: 'bidding_storage_unavailable', detail: active.reason };
    const row = active.row;
    if (!row || canonical(row[QC.status]) !== 'validated') return { error: 'bidding_question_not_servable', detail: 'no published validated revision for this question' };

    const decisions = await decisionsFor(row, null);
    if (decisions?.unavailable) return { error: 'bidding_storage_unavailable', detail: decisions.reason };
    // A learner cannot be graded against a decision that asks for a call in a position that does not
    // exist, or after the auction has closed. The answer is refused with its cause, not defaulted.
    if (decisions?.contentError) return { error: 'bidding_content_invalid', detail: decisions.detail };
    const decision = decisions.find((d) => d.decision_uid === eq(attempt.decision_uid)) ?? decisions[0];
    if (!decision) return { error: 'bidding_decision_not_found' };
    const graded = gradeFromBands(decision.bands, call);

    const id = eq(attempt.id);
    if (!ID.test(id)) return { error: 'invalid_attempt_id' };
    const body = {
      [AC.id]: id, [AC.owner]: owner, [AC.bankId]: eq(row[QC.bankId]),
      [AC.questionRowId]: eq(row[QC.id]), [AC.questionUid]: uid,
      [AC.revision]: Number(row[QC.revision]) || 1, [AC.contentDigest]: eq(row[QC.contentDigest]),
      [AC.decisionUid]: eq(decision.decision_uid), [AC.learnerSeat]: eq(decision.learnerSeat),
      [AC.chosenCall]: call, [AC.band]: graded.band, [AC.verdict]: graded.verdict,
      [AC.gradingAuthority]: 'bank', [AC.answeredAt]: answeredAt,
      [AC.createdAt]: answeredAt, [AC.updatedAt]: answeredAt
      // NO owner-from-caller, NO `user_id`, NO `bank_id` from the body beyond the stored row's own.
    };
    const created = await run(CREATE(T.attempts, body));
    if (!created.ok) {
      return { error: created.duplicate ? 'duplicate_attempt' : 'bidding_write_failed', detail: created.detail };
    }
    return { attempt: { id, owner_user_id: owner, ...body }, graded };
  }

  /**
   * The bank-authoritative verdict. Bands are mutually exclusive by contract; a call found in two of
   * them is a content defect and is reported as one, not resolved by preference order.
   */
  function gradeFromBands(bands = {}, call) {
    const hits = BANDS.filter((band) => (Array.isArray(bands?.[band]) ? bands[band] : [])
      .some((entry) => canonical(entry?.call ?? entry) === canonical(call)));
    if (hits.length > 1) return { band: 'ambiguous', verdict: 'content_defect', detail: `call appears in ${hits.join(',')}` };
    if (hits.length === 1) return { band: hits[0], verdict: VERDICT_BY_BAND[hits[0]] };
    // `not_covered` is the contract's third runtime answer: not acceptable, not problematic, and the
    // deterministic system facts travel with it from the frontend's legality layer.
    return { band: null, verdict: 'not_covered' };
  }

  /**
   * Aggregate progress for one owner. Bounded by the recent-window read, so the answer is honest about
   * its own scope instead of pretending to be the whole ledger.
   */
  async function progressOf(ownerId) {
    const attempts = await listAttempts(ownerId, { limit: L.recent_window });
    if (attempts?.unavailable) return { unavailable: true, reason: attempts.reason, detail: attempts.detail };
    const byVerdict = {};
    const byQuestion = new Map();
    for (const attempt of attempts) {
      byVerdict[attempt.verdict || 'unknown'] = (byVerdict[attempt.verdict || 'unknown'] || 0) + 1;
      const held = byQuestion.get(attempt.questionUid) || { question_uid: attempt.questionUid, attempts: 0, last_verdict: null, last_answered_at: null, revision: attempt.revision };
      held.attempts += 1;
      if (!held.last_answered_at || String(attempt.answeredAt) > String(held.last_answered_at)) {
        held.last_verdict = attempt.verdict; held.last_answered_at = attempt.answeredAt; held.revision = attempt.revision;
        held.content_digest = attempt.contentDigest; held.decision_uid = attempt.decisionUid;
      }
      byQuestion.set(attempt.questionUid, held);
    }
    const missed = [...byQuestion.values()].filter((q1) => q1.last_verdict && q1.last_verdict !== 'recommended' && q1.last_verdict !== 'acceptable');
    return {
      scope: `most recent ${attempts.length} attempt(s), newest first`,
      bounded: attempts.length >= L.recent_window,
      totals: { attempts: attempts.length, questions: byQuestion.size, byVerdict },
      missed: missed.map((q1) => ({ question_uid: q1.question_uid, revision: q1.revision, content_digest: q1.content_digest, last_verdict: q1.last_verdict, last_answered_at: q1.last_answered_at })),
      recent: attempts.slice(0, 20).map((a) => ({ question_uid: a.questionUid, revision: a.revision, content_digest: a.contentDigest, chosen_call: a.chosenCall, verdict: a.verdict, answered_at: a.answeredAt }))
    };
  }

  // ── service-managed content writes (the ONLY callers live in biddingContentService.js) ──

  async function createBankRow(row) {
    const stamp = toBiddingVendorUtc(new Date(now()));
    const body = { ...row, [BK.createdAt]: stamp, [BK.updatedAt]: stamp };
    const created = await run(CREATE(T.banks, body));
    if (!created.ok) return { error: created.duplicate ? 'duplicate_bank_version' : 'bidding_write_failed', detail: created.detail };
    return { row: body };
  }
  async function updateBankRow(id, changes) {
    const stamp = toBiddingVendorUtc(new Date(now()));
    const result = await run(UPDATE(T.banks, eq(id), { ...changes, [BK.updatedAt]: stamp }));
    if (!result.ok) return { error: 'bidding_write_failed', detail: result.detail };
    return { ok: true };
  }
  async function insertQuestion(row) {
    const stamp = toBiddingVendorUtc(new Date(now()));
    const body = { [QC.owner]: eq(row[QC.owner]), [QC.createdAt]: stamp, [QC.updatedAt]: stamp, ...row };
    const created = await run(CREATE(T.questions, body));
    if (!created.ok) return { error: created.duplicate ? 'duplicate_question_revision' : 'bidding_write_failed', detail: created.detail };
    return { row: body };
  }
  async function insertDecision(row) {
    const stamp = toBiddingVendorUtc(new Date(now()));
    const body = { [DC.createdAt]: stamp, [DC.updatedAt]: stamp, ...row };
    const created = await run(CREATE(T.decisions, body));
    if (!created.ok) return { error: created.duplicate ? 'duplicate_decision' : 'bidding_write_failed', detail: created.detail };
    return { row: body };
  }
  async function patchQuestion(id, changes) {
    const stamp = toBiddingVendorUtc(new Date(now()));
    const result = await run(UPDATE(T.questions, eq(id), { ...changes, [QC.updatedAt]: stamp }));
    if (!result.ok) return { error: 'bidding_write_failed', detail: result.detail };
    return { ok: true };
  }
  // The service rollback path: remove one row THIS CALL created, then RE-READ it. An HTTP 200 on a
  // delete proves the request arrived, not that the row is gone — the club-publish lesson this
  // repository already paid for, so `delete accepted, row still present on read-back` is a real
  // returned detail rather than a hypothetical one.
  const REMOVE = (table, id) => ({ group: 'data', path: `delete/${table}/${encodeURIComponent(id)}`, method: 'DELETE' });
  async function removeQuestionRow(id) {
    const gone = await run(REMOVE(T.questions, eq(id)));
    return gone.ok ? { ok: true } : { ok: false, error: gone.reason, detail: gone.detail };
  }
  async function removeBankRow(id) {
    const gone = await run(REMOVE(T.banks, eq(id)));
    return gone.ok ? { ok: true } : { ok: false, error: gone.reason, detail: gone.detail };
  }
  async function removeDecisionRow(id) {
    const gone = await run(REMOVE(T.decisions, eq(id)));
    return gone.ok ? { ok: true } : { ok: false, error: gone.reason, detail: gone.detail };
  }
  async function readQuestionRow(id) {
    const found = await rowsOrRefusal(T.questions, `${q([[QC.id, id]])}&limit=1`);
    if (found.refusal) return { unavailable: true, reason: found.refusal };
    return { row: (found.rows || []).find((row) => eq(row[QC.id]) === eq(id)) ?? null };
  }
  async function readDecisionRow(id) {
    const found = await rowsOrRefusal(T.decisions, `${q([[DC.id, id]])}&limit=1`);
    if (found.refusal) return { unavailable: true, reason: found.refusal };
    return { row: (found.rows || []).find((row) => eq(row[DC.id]) === eq(id)) ?? null };
  }
  /** Owner-scoped read of every revision row of one uid — a SERVICE view, not a player view. */
  async function revisionsOf(questionUid, bankId = null) {
    const uid = eq(questionUid);
    if (!ID.test(uid)) return { badRequest: 'invalid_question_uid' };
    const found = await rowsOrRefusal(T.questions, `${q([[QC.questionUid, uid], [QC.bankId, bankId]])}&limit=${50}`);
    if (found.refusal) return { unavailable: true, reason: found.refusal };
    return (found.rows || []).filter((row) => eq(row[QC.questionUid]) === uid)
      .sort((a, b) => (Number(a[QC.revision]) || 0) - (Number(b[QC.revision]) || 0));
  }
  async function findBankRow({ bankUid = null, bankVersion }) {
    const uid = eq(bankUid || schema.bank.bankUid);
    const found = await rowsOrRefusal(T.banks, `${q([[BK.bankUid, uid], [BK.bankVersion, bankVersion]])}&limit=2`);
    if (found.refusal) return { unavailable: true, reason: found.refusal };
    const row = (found.rows || []).find((r) => eq(r[BK.bankUid]) === uid && eq(r[BK.bankVersion]) === eq(bankVersion));
    return { row: row ?? null };
  }
  async function bankQuestions(bankId, { limit = L.max_rows_per_scan } = {}) {
    const found = await rowsOrRefusal(T.questions, `${q([[QC.bankId, bankId]])}&limit=${Math.min(Number(limit) || limit, L.max_rows_per_scan)}`);
    if (found.refusal) return { unavailable: true, reason: found.refusal };
    return (found.rows || []).filter((row) => eq(row[QC.bankId]) === eq(bankId));
  }

  return {
    limits: L, ownerColumn: OWNER, scanCeiling: schema.scanCeiling,
    publishedBank, selectQuestions, getPublishedQuestion, listByBankVersion,
    resolveRevisionForHistory, activeRowOf, revisionsOf, decisionsFor, summarise,
    listAttempts, recordAttempt, progressOf, gradeFromBands, selectionContext,
    createBankRow, updateBankRow, insertQuestion, insertDecision, patchQuestion, findBankRow, bankQuestions,
    removeQuestionRow, removeDecisionRow, readQuestionRow, readDecisionRow, removeBankRow,
    makeShardReader
  };
}

module.exports = { createBiddingNcbStore, BANDS, VERDICT_BY_BAND, rowsOf, asJson };
