'use strict';

/*
 * BIDDING ROUTES — the authorisation surface for `/bidding/...`, always mounted.
 *
 * TWO CREDENTIAL FAMILIES, AND THEY DO NOT INTERCHANGE.
 *   · Player routes take the relay SESSION (`resolveSessionUser`), are GET-only except for the learner's
 *     own attempt row, and never name an owner: identity comes from the session, exactly as
 *     `personal/personalAuthorization.js` does it, for the same measured reason (vendor row isolation is
 *     absent, `1b3759b`).
 *   · Content routes (import, publish, correct, withdraw) take a SERVICE CREDENTIAL and refuse a session.
 *     This is deliverable 5's mechanism: there is no request a browser can make that writes content,
 *     because the only verbs that write content require a credential a browser does not hold. A session
 *     that calls one is refused `bidding_content_write_requires_service` (403) BEFORE the store is built
 *     or consulted — refusing with a session present is the case that matters, because that is the case
 *     a careless implementation would answer 200 to.
 *
 * ORDER OF EVERY GUARD, and why it is the order: request SHAPE → CREDENTIAL → STORE. An unexpected field
 * is refused before any credential is read, so the answer describes the caller's request rather than the
 * deployment's configuration. `validateShape` below is a positive allow-list per operation: `user_id`,
 * `owner_user_id`, `viewerId`, `dealer`, `vulnerability`, `status`, `channel`, `content_digest` are not in
 * any vocabulary, so there is no field to stamp — the identity-smuggling path that the generic relay
 * exposed for `full` tables has no analogue here.
 *
 * THE 503 IS NAMED, AND IT IS NOT AN EMPTY LIST. Unconfigured store ⇒ `bidding_store_unavailable`;
 * store present but the vendor did not answer ⇒ `bidding_storage_unavailable`; a bank that exists but is
 * not published ⇒ `bidding_no_published_bank`. Each is a different sentence about a different fact, and
 * collapsing any of them into `[]` would tell a learner "there is nothing for you" on a day the storage
 * was merely unreachable. `docs/BIDDING-CONTENT-STORE-CONTRACT.md` §2 is the contract the frontend mirrors.
 */

const Router = require('express');
const crypto = require('node:crypto');
const { BIDDING_GATEWAY_REFUSAL } = require('../ncb/biddingTables.js');
const { normaliseFilters, filterSignature, parseCursor, normaliseSeed, normaliseRecent } = require('./biddingSelection.js');
const { canonical } = require('./biddingSchema.js');
const { toBiddingVendorUtc } = require('./biddingTimestamp.js');

const ID = /^[A-Za-z0-9_-]{1,64}$/;
const eq = (v) => String(v ?? '').trim();
const isId = (value) => ID.test(eq(value));
const BOUNDED_INT = /^[0-9]{1,4}$/;

/** Positive field allow-lists. Anything outside the named set is refused, by name. */
const BIDDING_BODY_FIELDS = Object.freeze({
  // Player reads. `cursor` is opaque; `limit` is bounded and clamped, never a window size the caller picks.
  // `seed` and `recent` (2026-12-09 owner P0) are SELECTION INPUTS, not identity: a seed is an opaque
  // per-session token that reorders the already-filtered pool, and `recent` is the caller's bounded list
  // of uids it has already SHOWN. Neither names a user, a verdict, an owner or a content state, so
  // neither widens what a player may read — the exposure gate and the filter enumerations are applied
  // before either is consulted. `banks/:bankVersion/questions` deliberately does NOT accept them: a
  // selection parameter that was read and ignored would read as honoured, so it is refused by name.
  session: { query: ['category', 'difficulty', 'bidding_system', 'convention_card', 'bank_version', 'limit', 'cursor', 'avoid_minutes', 'seed', 'recent', 'review_pilot'], body: [] },
  questionIndex: { query: ['category', 'difficulty', 'bidding_system', 'convention_card', 'limit', 'cursor', 'seed', 'recent'], body: [] },
  question: { query: ['revision', 'bank_version'], body: [] },
  bankQuestions: { query: ['category', 'difficulty', 'bidding_system', 'convention_card', 'limit', 'cursor'], body: [] },
  progress: { query: [], body: [] },
  history: { query: ['limit'], body: [] },
  historyRevision: { query: [], body: [] },
  // The learner's own history row. NOTE what is absent: no owner, no verdict, no band, no dealer, no
  // vulnerability, no bank id, no status. The verdict is computed from the STORED bands in the store.
  recordAttempt: { query: [], body: ['id', 'question_uid', 'decision_uid', 'chosen_call', 'answered_at'] },
  // Service writes. The item bodies are the contract §4/§5 objects, validated in biddingPreflight.js.
  importBatch: { query: [], body: ['contract_version', 'bank', 'items', 'manifest'] },
  publishBank: { query: [], body: [] },
  correctQuestion: { query: [], body: ['item', 'authored'] },
  withdrawQuestion: { query: [], body: ['reason'] }
});

const BIDDING_ROUTES = Object.freeze([
  { op: 'session', method: 'GET', path: '/bidding/session', actor: 'player' },
  { op: 'questionIndex', method: 'GET', path: '/bidding/questions', actor: 'player' },
  { op: 'question', method: 'GET', path: '/bidding/questions/:questionUid', actor: 'player' },
  { op: 'bankQuestions', method: 'GET', path: '/bidding/banks/:bankVersion/questions', actor: 'player' },
  { op: 'recordAttempt', method: 'POST', path: '/bidding/attempts', actor: 'player' },
  { op: 'progress', method: 'GET', path: '/bidding/progress', actor: 'player' },
  { op: 'history', method: 'GET', path: '/bidding/history', actor: 'player' },
  { op: 'historyRevision', method: 'GET', path: '/bidding/history/:questionUid/revisions/:revision', actor: 'player' },
  { op: 'importBatch', method: 'POST', path: '/bidding/content/import', actor: 'service' },
  { op: 'publishBank', method: 'POST', path: '/bidding/content/banks/:bankVersion/publish', actor: 'service' },
  { op: 'correctQuestion', method: 'POST', path: '/bidding/content/questions/:questionUid/revisions', actor: 'service' },
  { op: 'withdrawQuestion', method: 'POST', path: '/bidding/content/questions/:questionUid/withdraw', actor: 'service' }
]);

function refuseFields(list) {
  return {
    status: 400,
    body: {
      error: 'client_identity_refused',
      detail: `Ownership and content state are derived server-side; unexpected or identity-bearing fields (${list.join(', ')}) are refused rather than ignored.`
    }
  };
}

function validateShape(op, { query = {}, body = {} } = {}) {
  const spec = BIDDING_BODY_FIELDS[op];
  if (!spec) return { status: 400, body: { error: 'unknown_operation' } };
  const extraBody = Object.keys(body ?? {}).filter((key) => !spec.body.includes(key));
  const extraQuery = Object.keys(query ?? {}).filter((key) => !spec.query.includes(key));
  if (extraBody.length || extraQuery.length) {
    return refuseFields([...extraBody.map((k) => `body.${k}`), ...extraQuery.map((k) => `query.${k}`)]);
  }
  return null;
}

/** Constant-time compare of a caller-named secret against the configured one, with no early exit on
 *  length and no comparison against an empty secret. */
function serviceTokenOk(provided, configured) {
  const want = eq(configured);
  const got = eq(provided);
  if (want === '') return false;
  const a = Buffer.from(got, 'utf8');
  const b = Buffer.from(want, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

/* ── REVIEW PILOT authorization (owner-only, 2026-12-10) ─────────────────────
 *
 * The pilot serves ONE revision of a small set of corrected boards so the owner can review them
 * before anything changes for learners. That is a content-authority read, not a player read, so it is
 * gated on identity HERE: hiding the control in the UI would be the whole vulnerability, because the
 * route — not the button — is what answers.
 *
 * Who the owner is comes from deployment config and never from the request:
 *   1. `BIDDING_PILOT_OWNER_ID` — a comma-separated list of authenticated user ids; else
 *   2. the bank's configured application owner, `schema.bank.owner_user_id`.
 * Neither being configured is a NAMED refusal, mirroring how `BIDDING_SERVICE_TOKEN` refuses rather
 * than opening content writes to whoever asks. The id compared is the one `authenticate` already put
 * in the validated session; no caller-supplied id, role or verdict is consulted.
 *
 * `BIDDING_PILOT_REVISION` pins which revision the pilot reads (default 3). A malformed value is a
 * named 503, not a silent fallback to a different revision's content. */
const PILOT_CATEGORY = 'full_auction';

function reviewPilotConfig({ env = {}, schema = null } = {}) {
  const configured = eq(env.BIDDING_PILOT_OWNER_ID).split(',').map((v) => v.trim()).filter(Boolean);
  const ownerIds = configured.length ? configured : (() => {
    const bankOwner = eq(schema?.bank?.owner_user_id);
    return bankOwner === '' ? [] : [bankOwner];
  })();
  const revRaw = eq(env.BIDDING_PILOT_REVISION);
  const revision = revRaw === '' ? 3 : (/^[1-9][0-9]{0,5}$/.test(revRaw) ? Number(revRaw) : null);
  return { ownerIds, source: configured.length ? 'env' : (ownerIds.length ? 'bank_owner' : 'none'), revision };
}

function reviewPilotAuthorized({ ownerId, env = {}, schema = null } = {}) {
  const cfg = reviewPilotConfig({ env, schema });
  if (cfg.revision === null) {
    return { authorized: false, status: 503, source: cfg.source, error: 'bidding_review_pilot_unconfigured',
      detail: 'BIDDING_PILOT_REVISION is not a positive integer; the pilot was not decided against some other revision' };
  }
  if (!cfg.ownerIds.length) {
    return { authorized: false, status: 503, source: cfg.source, error: 'bidding_review_pilot_unconfigured',
      detail: 'BIDDING_PILOT_OWNER_ID is not set and the schema names no bank owner_user_id; the owner pilot review is refused rather than open to any session' };
  }
  const id = eq(ownerId);
  if (id === '' || !cfg.ownerIds.includes(id)) {
    return { authorized: false, status: 403, source: cfg.source, error: 'bidding_review_pilot_requires_owner',
      detail: 'the pilot review serves pre-release corrected boards and is restricted to the configured owner identity; this session is not it' };
  }
  return { authorized: true, status: 200, source: cfg.source, revision: cfg.revision };
}

/** Truthy parsing that refuses to guess: only `1`, `true`, `yes`, `on` (any case) turn the mode on.
 *  Any other non-empty value is a malformed request, so it is refused by name rather than read as off —
 *  a silently-ignored `review_pilot=ture` would look like the pilot working and serve normal content. */
function parseReviewPilotFlag(raw) {
  const v = eq(raw).toLowerCase();
  if (v === '') return { requested: false, error: null };
  if (['1', 'true', 'yes', 'on'].includes(v)) return { requested: true, error: null };
  return { requested: false, error: 'review_pilot must be 1, true, yes or on' };
}

function unavailable(res, reason, detail) {  return res.status(503).json({
    error: 'bidding_storage_unavailable',
    detail: `the bidding content store could not be consulted (${reason}); nothing was written and nothing was assumed${detail ? `: ${String(detail).slice(0, 200)}` : ''}`,
    gatewayNote: BIDDING_GATEWAY_REFUSAL
  });
}
function notFound(res) {
  // One body for "no such question", "not published", "withdrawn" and "never existed": an unreleased
  // item must not be distinguishable from a fiction, or the routes become a draft-probe oracle.
  return res.status(404).json({ error: 'bidding_not_found_or_not_published', detail: 'no published content answers that name' });
}

function createBiddingRouter({ store = null, service = null, authenticate, env = {}, schema = null }) {
  if (typeof authenticate !== 'function') throw new TypeError('createBiddingRouter needs the relay session authenticator');
  const router = Router();
  // The vocabulary comes from the validated schema, not from a copy: contract §1 makes the frontend's
  // lists authoritative, and a second list inside the relay is a second authority that drifts.
  const ENUMS = schema?.enumerations || { categories: [], difficulties: [], bidding_systems: [], convention_cards: [] };

  async function sessionOf(req) {
    try { return await authenticate(req); } catch { return null; }
  }

  async function playerGuard(op, req, res, dispatch) {
    const shape = validateShape(op, { query: req.query, body: req.body ?? {} });
    if (shape) return void res.status(shape.status).json(shape.body);
    const session = await sessionOf(req);
    if (!session || session.ok === false) {
      const status = session?.status === 503 ? 503 : 401;
      return void res.status(status).json({
        error: session?.code || 'authentication_required',
        detail: status === 503 ? 'The session could not be verified; the bidding request was not decided.' : 'A validated session is required.'
      });
    }
    const ownerId = String(session.id ?? '');
    if (ownerId === '') return void res.status(401).json({ error: 'handle_names_no_account', detail: 'the session named no user; nothing was decided' });
    if (!store) {
      return void res.status(503).json({
        error: 'bidding_store_unavailable',
        detail: 'No bidding content store adapter is configured; the operation was not performed and no generic NCB fallback was attempted.',
        gatewayNote: BIDDING_GATEWAY_REFUSAL
      });
    }
    try { return void await dispatch(ownerId, req, res); } catch (error) {
      return void res.status(503).json({ error: 'bidding_operation_failed', detail: String(error?.name || 'Error') });
    }
  }

  /** The service family: a token, or nothing. A valid SESSION is explicitly not sufficient. */
  async function serviceCall(op, req, res, dispatch) {
    const shape = validateShape(op, { query: req.query, body: req.body ?? {} });
    if (shape) return void res.status(shape.status).json(shape.body);
    const configured = eq(env.BIDDING_SERVICE_TOKEN);
    if (configured === '') {
      // Not "deny with a generic 403": an operator must be able to tell "nobody configured this" from
      // "the caller was wrong", and a deployment that silently accepts writes with an empty secret
      // would be worse than one that refuses to accept any.
      return void res.status(503).json({ error: 'bidding_service_unconfigured', detail: 'BIDDING_SERVICE_TOKEN is not set; content writes are refused rather than open to whoever asks' });
    }
    const provided = eq(req.headers?.['x-bidding-service-token']);
    if (!serviceTokenOk(provided, configured)) {
      // A session-authenticated caller reaches this same line, which is the proof deliverable 5 asks
      // for: a player token buys a 403 here, never a content write.
      const session = await sessionOf(req);
      return void res.status(session && session.ok !== false && session.id ? 403 : 401).json({
        error: 'bidding_content_write_requires_service',
        detail: 'content import, publication, correction and withdrawal are service-managed; a player session is not a content authority'
      });
    }
    if (!store || !service) {
      return void res.status(503).json({ error: 'bidding_store_unavailable', detail: 'No bidding content store is configured; nothing was written.' });
    }
    try { return void await dispatch(req, res); } catch (error) {
      return void res.status(503).json({ error: 'bidding_operation_failed', detail: String(error?.name || 'Error') });
    }
  }

  // ── shared request parsing ────────────────────────────────────────────────

  function readSelectionRequest(req, res, ownerId = '') {
    const normalised = normaliseFilters({
      category: req.query?.category, difficulty: req.query?.difficulty,
      bidding_system: req.query?.bidding_system, convention_card: req.query?.convention_card,
      bank_version: req.query?.bank_version
    }, schemaEnums(store));
    if (!normalised.ok) {
      res.status(400).json({ error: 'unknown_enumeration', detail: normalised.problems.join('; '), rule: 'R6' });
      return null;
    }
    let limit = store.limits.page_size;
    if (eq(req.query?.limit) !== '') {
      // Any digit string is CLAMPED, not refused: a client asking for 99,999 is asking for "as much as
      // you will give me", and the honest answer is the ceiling, not a 400 about the size of its number.
      // A non-numeric limit is refused, because that is a malformed request rather than a wide one.
      if (!/^\d{1,9}$/.test(eq(req.query.limit))) { res.status(400).json({ error: 'bad_request', detail: 'limit must be a digit string; it is clamped to the configured ceiling' }); return null; }
      limit = Math.min(Number(req.query.limit) || 1, store.limits.max_page_size);   // clamped, never honoured blindly
    }
    let avoidMinutes = 45;
    if (eq(req.query?.avoid_minutes) !== '') {
      if (!/^\d{1,5}$/.test(eq(req.query.avoid_minutes))) { res.status(400).json({ error: 'bad_request', detail: 'avoid_minutes must be a digit string; it is clamped to one day' }); return null; }
      avoidMinutes = Math.min(Number(req.query.avoid_minutes), 24 * 60);   // a window may be widened, not unbounded
    }
    // Selection entropy and recency (owner P0 2026-12-09). A malformed seed is a malformed REQUEST and is
    // refused by name; a long recent LIST is clamped at the newest entries and the cut is reported in the
    // response, because refusing would turn the learner's own history into an outage.
    const seeded = normaliseSeed(req.query?.seed);
    if (seeded.error) { res.status(400).json({ error: seeded.error, detail: 'seed must be an opaque token of 1-32 characters from [A-Za-z0-9_-]' }); return null; }
    const recents = normaliseRecent(req.query?.recent, store.limits.recent_list_max);
    /* REVIEW PILOT (owner-only) is resolved BEFORE the cursor is checked, because the pilot marker is
       part of the filter signature: a cursor minted for a normal walk must not resume a pilot walk, or
       page 2 of a review would silently be answered from the learner pool. */
    let reviewPilot = null;
    const pilotFlag = parseReviewPilotFlag(req.query?.review_pilot);
    if (pilotFlag.error) { res.status(400).json({ error: 'bad_request', detail: pilotFlag.error }); return null; }
    let pilotBankVersion = null;
    if (pilotFlag.requested) {
      const authz = reviewPilotAuthorized({ ownerId, env, schema });
      if (!authz.authorized) {
        res.status(authz.status).json({
          error: authz.error, detail: authz.detail,
          ...(authz.status === 503 ? { gatewayNote: BIDDING_GATEWAY_REFUSAL } : {})
        });
        return null;
      }
      // Pinned SERVER-SIDE: category, revision and bank are not caller-chosen, so naming a different
      // category alongside review_pilot cannot widen what the pilot reads.
      normalised.filters.categories = [PILOT_CATEGORY];
      normalised.filters.pilot = { revision: authz.revision };
      pilotBankVersion = eq(env.BIDDING_PILOT_BANK_VERSION) || null;
      reviewPilot = { revision: authz.revision, category: PILOT_CATEGORY, ownerSource: authz.source };
    }
    const parsed = parseCursor(req.query?.cursor, filterSignature(normalised.filters, seeded.seed));
    if (parsed.error === 'invalid_cursor') { res.status(400).json({ error: 'invalid_cursor', detail: 'the page cursor is not one this selection issued' }); return null; }
    if (parsed.error === 'cursor_filter_mismatch') { res.status(400).json({ error: 'cursor_filter_mismatch', detail: 'the page cursor belongs to a different filter set or seed; resuming it would mix two selections' }); return null; }
    return {
      filters: normalised.filters, bankVersion: pilotBankVersion || normalised.bankVersion || null, limit, avoidMinutes,
      cursor: parsed.cursor, seed: seeded.seed, recent: recents.uids,
      recentReport: { malformed: recents.malformed, dropped: recents.dropped },
      reviewPilot
    };
  }

  const schemaEnums = () => ENUMS;

  // ── player read contracts ─────────────────────────────────────────────────

  // READ CONTRACT 1 — select-by-filters, bounded, exposure-gated, avoidance-aware, revision-first.
  router.get('/bidding/session', (req, res) => playerGuard('session', req, res, async (ownerId) => {
    const request = readSelectionRequest(req, res, ownerId);
    if (!request) return undefined;
    const page = await store.selectQuestions(ownerId, { ...request, materialise: true });
    if (page.unavailable) return unavailable(res, page.reason, page.detail);
    if (page.badRequest) return res.status(400).json({ error: page.badRequest });
    if (page.refusal) return res.status(503).json({ error: page.refusal, detail: page.detail });
    return res.status(200).json({ status: 'success', data: page });
  }));

  // The same selection without the card bodies — the index a client can prefetch against.
  router.get('/bidding/questions', (req, res) => playerGuard('questionIndex', req, res, async (ownerId) => {
    const request = readSelectionRequest(req, res, ownerId);
    if (!request) return undefined;
    const page = await store.selectQuestions(ownerId, { ...request, materialise: false });
    if (page.unavailable) return unavailable(res, page.reason, page.detail);
    if (page.badRequest) return res.status(400).json({ error: page.badRequest });
    if (page.refusal) return res.status(503).json({ error: page.refusal, detail: page.detail });
    return res.status(200).json({ status: 'success', data: page });
  }));

  // READ CONTRACT 2 — fetch-one-by-uid. Published+validated only; everything else is the 404 above.
  router.get('/bidding/questions/:questionUid', (req, res) => playerGuard('question', req, res, async (ownerId) => {
    const uid = eq(req.params.questionUid);
    if (!isId(uid)) return res.status(400).json({ error: 'bad_request', detail: 'questionUid is invalid' });
    const revision = eq(req.query?.revision);
    if (revision !== '' && !/^[1-9][0-9]{0,5}$/.test(revision)) return res.status(400).json({ error: 'bad_request', detail: 'revision must be a positive integer' });
    const found = await store.getPublishedQuestion(uid, { revision: revision ? Number(revision) : null, bankVersion: eq(req.query?.bank_version) || null });
    if (found.unavailable) return unavailable(res, found.reason, found.detail);
    // A corrupt card is a CONTENT fault (409 with its cause), not a storage outage (503) and not a 404:
    // "this item is published and broken" is a fact the operator must be able to see.
    if (found.refusal === 'bidding_content_invalid') return res.status(409).json({ error: found.refusal, detail: found.detail });
    if (found.refusal) return res.status(503).json({ error: found.refusal, detail: found.detail });
    if (found.badRequest) return res.status(400).json({ error: found.badRequest });
    if (found.notFound || !found.question) return notFound(res);
    if (found.servable !== true) return notFound(res);      // the gate, asserted a third time at the door
    return res.status(200).json({ status: 'success', data: found });
  }));

  // READ CONTRACT 3 — list-by-bank-version (summaries; no deal bodies, no bands).
  router.get('/bidding/banks/:bankVersion/questions', (req, res) => playerGuard('bankQuestions', req, res, async (ownerId) => {
    const bankVersion = eq(req.params.bankVersion);
    if (!/^[A-Za-z0-9._-]{1,32}$/.test(bankVersion)) return res.status(400).json({ error: 'bad_request', detail: 'bankVersion is invalid' });
    const request = readSelectionRequest(req, res, ownerId);
    if (!request) return undefined;
    const listing = await store.listByBankVersion({ ...request, bankVersion });
    if (listing.unavailable) return unavailable(res, listing.reason, listing.detail);
    if (listing.refusal) return res.status(503).json({ error: listing.refusal, detail: listing.detail });
    if (listing.badRequest) return res.status(400).json({ error: listing.badRequest });
    return res.status(200).json({ status: 'success', data: listing });
  }));

  // WRITE CONTRACT 1 — the learner's own attempt. The verdict is computed from the stored bands.
  router.post('/bidding/attempts', (req, res) => playerGuard('recordAttempt', req, res, async (ownerId, req2) => {
    const body = req2.body ?? {};
    if (!isId(eq(body.id))) return res.status(400).json({ error: 'bad_request', detail: 'attempt id is invalid' });
    if (!isId(eq(body.question_uid))) return res.status(400).json({ error: 'bad_request', detail: 'question_uid is invalid' });
    if (eq(body.answered_at) !== '' && toBiddingVendorUtc(body.answered_at) === null) {
      return res.status(400).json({ error: 'invalid_answered_at', detail: 'answered_at must be "YYYY-MM-DD HH:MM:SS" (documented UTC) or ISO-8601 with an explicit zone' });
    }
    const made = await store.recordAttempt(ownerId, body);
    if (made?.error === 'bidding_content_invalid') return res.status(409).json({ error: made.error, detail: made.detail });
    if (made?.error === 'bidding_storage_unavailable') return unavailable(res, made.detail);
    if (made?.error === 'bidding_question_not_servable' || made?.error === 'bidding_decision_not_found') return notFound(res);
    if (made?.error === 'duplicate_attempt') return res.status(409).json({ error: made.error, detail: 'an attempt with that id is already filed' });
    if (made?.error) return res.status(400).json({ error: made.error, detail: made.detail });
    return res.status(201).json({ status: 'success', data: made });
  }));

  router.get('/bidding/progress', (req, res) => playerGuard('progress', req, res, async (ownerId) => {
    const progress = await store.progressOf(ownerId);
    if (progress?.unavailable) return unavailable(res, progress.reason, progress.detail);
    return res.status(200).json({ status: 'success', data: progress });
  }));

  router.get('/bidding/history', (req, res) => playerGuard('history', req, res, async (ownerId) => {
    const limit = Math.min(Number(eq(req.query?.limit)) || store.limits.recent_window, store.limits.recent_window);
    const attempts = await store.listAttempts(ownerId, { limit: Number.isFinite(limit) ? limit : store.limits.recent_window });
    if (attempts?.unavailable) return unavailable(res, attempts.reason, attempts.detail);
    return res.status(200).json({ status: 'success', data: { attempts, scope: `most recent ${attempts.length}` } });
  }));

  // HISTORY INTEGRITY — the immutable revision a stored answer was made against. Reachable only because
  // the caller has an attempt against that exact (uid, revision, digest); it is not a content browse.
  router.get('/bidding/history/:questionUid/revisions/:revision', (req, res) => playerGuard('historyRevision', req, res, async (ownerId) => {
    const uid = eq(req.params.questionUid);
    const revision = Number(eq(req.params.revision));
    if (!isId(uid) || !Number.isInteger(revision) || revision < 1) return res.status(400).json({ error: 'bad_request', detail: 'questionUid/revision is invalid' });
    const found = await store.resolveRevisionForHistory(ownerId, { questionUid: uid, revision });
    if (found.unavailable) return unavailable(res, found.reason, found.detail);
    if (found.refusal) return res.status(409).json({ error: found.refusal, detail: found.detail });
    if (found.badRequest) return res.status(400).json({ error: found.badRequest });
    if (found.notFound) return notFound(res);
    return res.status(200).json({ status: 'success', data: found });
  }));

  // ── service-managed content writes ────────────────────────────────────────

  router.post('/bidding/content/import', (req, res) => serviceCall('importBatch', req, res, async (req2) => {
    const outcome = await service.importBatch(req2.body ?? {});
    if (outcome.refusal) {
      // The rollback evidence TRAVELS with the refusal. `partial` and `rollbackFailures` are the whole
      // sentence "this import failed, and here is whether the bank is clean afterwards" — reporting the
      // failure while dropping them would be exactly the "half-imported collection presented as a clean
      // failure" defect the personal store documents. Measured: the route was forwarding only `detail`.
      return res.status(outcome.refusal === 'layer1_findings' ? 422 : 409).json({
        status: 'error', error: outcome.refusal, detail: outcome.detail, findings: outcome.findings,
        abortedBeforeFirstWrite: outcome.abortedBeforeFirstWrite === true,
        attempted: outcome.attempted ?? null, rolledBack: outcome.rolledBack ?? null,
        rollbackFailures: outcome.rollbackFailures ?? null, partial: outcome.partial === true
      });
    }
    if (outcome.noop) return res.status(200).json({ status: 'success', data: outcome });
    return res.status(201).json({ status: 'success', data: outcome });
  }));

  router.post('/bidding/content/banks/:bankVersion/publish', (req, res) => serviceCall('publishBank', req, res, async (req2) => {
    const bankVersion = eq(req2.params.bankVersion);
    if (!/^[A-Za-z0-9._-]{1,32}$/.test(bankVersion)) return res.status(400).json({ error: 'bad_request', detail: 'bankVersion is invalid' });
    const outcome = await service.publishBank({ bankVersion });
    if (outcome.refusal) return res.status(outcome.refusal === 'bidding_bank_not_found' ? 404 : 409).json({ status: 'error', error: outcome.refusal, detail: outcome.detail });
    return res.status(200).json({ status: 'success', data: outcome });
  }));

  router.post('/bidding/content/questions/:questionUid/revisions', (req, res) => serviceCall('correctQuestion', req, res, async (req2) => {
    const uid = eq(req2.params.questionUid);
    if (!isId(uid)) return res.status(400).json({ error: 'bad_request', detail: 'questionUid is invalid' });
    const body = req2.body ?? {};
    if (!body.item || typeof body.item !== 'object') return res.status(400).json({ error: 'invalid_item', detail: 'item must be a question object (contract §5)' });
    const outcome = await service.correctQuestion(uid, body.item, { authored: body.authored ?? {} });
    if (outcome.refusal) return res.status(outcome.refusal === 'layer1_findings' ? 422 : 409).json({ status: 'error', error: outcome.refusal, detail: outcome.detail, findings: outcome.findings });
    if (outcome.noop) return res.status(200).json({ status: 'success', data: outcome });
    return res.status(201).json({ status: 'success', data: outcome });
  }));

  router.post('/bidding/content/questions/:questionUid/withdraw', (req, res) => serviceCall('withdrawQuestion', req, res, async (req2) => {
    const uid = eq(req2.params.questionUid);
    if (!isId(uid)) return res.status(400).json({ error: 'bad_request', detail: 'questionUid is invalid' });
    const outcome = await service.withdrawQuestion(uid, { reason: eq(req2.body?.reason) });
    if (outcome.refusal) return res.status(outcome.refusal === 'bidding_question_not_found' ? 404 : 409).json({ status: 'error', error: outcome.refusal, detail: outcome.detail });
    return res.status(200).json({ status: 'success', data: outcome });
  }));

  return router;
}

module.exports = { createBiddingRouter, BIDDING_ROUTES, BIDDING_BODY_FIELDS, validateShape, serviceTokenOk, canonical, reviewPilotAuthorized, reviewPilotConfig, parseReviewPilotFlag, PILOT_CATEGORY };
