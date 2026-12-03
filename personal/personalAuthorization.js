'use strict';

/*
 * PERSONAL LIBRARY ROUTES — the authorisation surface. Mounted at `/personal/...`, always registered.
 *
 * The design rule `1b3759b` established for tournaments applies here verbatim and for the same
 * measured reason (vendor row isolation is absent): identity comes from the validated SESSION, the
 * row's owner is read FROM STORAGE before any decision, and the request body has no vocabulary for
 * identity at all. The per-operation field allow-lists below make that mechanical: an unexpected
 * field — `user_id`, `owner_user_id`, `ownerId`, `viewerId`, `visibility` — is refused with
 * `client_identity_refused` BEFORE the store is consulted, so the generic-relay attack agent F
 * proved (stamp any `user_id` on create through the `full` tables) has no analogue here: there is no
 * field to stamp into.
 *
 * PROVENANCE IS IDENTITY'S SIBLING, AND GETS THE SAME TREATMENT (NOCB ruling M12). The play ledger
 * used to accept `recorded_hand_id` and `outcome` from the body, check them by SHAPE, and persist
 * them verbatim — so a direct API caller could file a play pointing at a hand nothing verified and
 * carrying an outcome nothing recorded. That is the tournament attempt defect in a different column.
 * Neither field is in the vocabulary any more: a caller that still sends one meets the same
 * `client_identity_refused` the identity fields meet, and the values the ledger row needs are derived
 * in the store from the stored board row — the rule the collection id already followed — or persisted
 * NULL when storage holds no legitimate linkage. `personal/` has no FE caller for `recordPlay`
 * (measured: reports/h9-docs/PERSONAL-PBN-DECISION2-VERIFICATION.md §2.2), so nothing shipped relied
 * on the closed door.
 *
 * A foreign id answers 404 with the SAME body as a missing id (`personal_not_found_or_not_yours`),
 * never 403: on a private-by-default object, confirming that an id exists is itself a leak. The
 * refusal is still SERVER-side — the row is fetched owner-scoped, and no mutation dispatches when
 * that read misses.
 *
 * DELETE is two-gated: the typed collection name must match the STORED name (server-side, not only a
 * UI dialog), so a scripted caller cannot delete a library by guessing an id alone.
 */

const { Router } = require('express');
const { validateBoardSubmission, MAX_BOARDS_PER_COLLECTION } = require('../tournaments/tournamentBoardValidator.js');
const { PERSONAL_GATEWAY_REFUSAL } = require('../ncb/personalTables.js');
const { toPersonalVendorUtc } = require('./personalTimestamp.js');

const ID = /^[A-Za-z0-9_-]{1,64}$/;
const NAME_MAX = 120;
/** D7 (docs/PERSONAL-PBN-STORAGE-SCHEMA.md §3 `:123`, §7 `:260`): the column is VARCHAR(255) and the
 * code that writes it was unbounded, so an over-width name either failed the insert or was silently
 * truncated by the vendor. Bound at the route, refused — never truncated. */
const SOURCE_FILENAME_MAX = 255;
const isId = (value) => ID.test(eqOr(value));
const eqOr = (value) => String(value ?? '').trim();

/** Positive field allow-lists per operation. Anything not named here is refused, named. */
const PERSONAL_BODY_FIELDS = Object.freeze({
  listCollections: { query: [], body: [] },
  createCollection: { query: [], body: ['id', 'name'] },
  readCollection: { query: [], body: [] },
  renameCollection: { query: [], body: ['name'] },
  deleteCollection: { query: [], body: ['confirm_name'] },
  listBoards: { query: [], body: [] },
  listAllBoards: { query: ['limit'], body: [] },
  addBoards: { query: [], body: ['boards'] },
  readBoard: { query: [], body: [] },
  // M12: `recorded_hand_id` and `outcome` are OUT of the play vocabulary — see the header. What is left
  // is the row's own id and an optional instant; everything the ledger needs to be truthful is read
  // from storage in personalNcbStore.addPlay.
  recordPlay: { query: [], body: ['id', 'played_at'] },
  listPlays: { query: ['board_id', 'collection_id'], body: [] }
});

const PERSONAL_ROUTES = Object.freeze([
  { op: 'listCollections', method: 'GET', path: '/personal/collections' },
  { op: 'createCollection', method: 'POST', path: '/personal/collections' },
  { op: 'listAllBoards', method: 'GET', path: '/personal/boards' },
  { op: 'readBoard', method: 'GET', path: '/personal/boards/:boardId' },
  { op: 'recordPlay', method: 'POST', path: '/personal/boards/:boardId/plays' },
  { op: 'listPlays', method: 'GET', path: '/personal/plays' },
  { op: 'readCollection', method: 'GET', path: '/personal/collections/:collectionId' },
  { op: 'renameCollection', method: 'PATCH', path: '/personal/collections/:collectionId' },
  { op: 'deleteCollection', method: 'DELETE', path: '/personal/collections/:collectionId' },
  { op: 'listBoards', method: 'GET', path: '/personal/collections/:collectionId/boards' },
  { op: 'addBoards', method: 'POST', path: '/personal/collections/:collectionId/boards' }
]);

function refuseFields(list) {
  return {
    status: 400,
    body: {
      error: 'client_identity_refused',
      detail: `Ownership is derived from the session by this route; unexpected or identity-bearing fields (${list.join(', ')}) are refused rather than ignored.`
    }
  };
}

function validateShape(op, { query = {}, body = {} } = {}) {
  const spec = PERSONAL_BODY_FIELDS[op];
  if (!spec) return { status: 400, body: { error: 'unknown_operation' } };
  const extraBody = Object.keys(body ?? {}).filter((key) => !spec.body.includes(key));
  const extraQuery = Object.keys(query ?? {}).filter((key) => !spec.query.includes(key));
  if (extraBody.length || extraQuery.length) {
    return refuseFields([...extraBody.map((k) => `body.${k}`), ...extraQuery.map((k) => `query.${k}`)]);
  }
  return null;
}

function notYours(res) {
  // One body for "does not exist" and "is not yours", for the whole battery, so the answers are
  // byte-identical and an existence probe has nothing to compare.
  return res.status(404).json({ error: 'personal_not_found_or_not_yours', detail: 'no such object for this session' });
}

function unavailable(res, reason) {
  return res.status(503).json({
    error: 'personal_storage_unavailable',
    detail: `the personal store could not be consulted (${reason}); nothing was written and nothing was assumed`,
    gatewayNote: PERSONAL_GATEWAY_REFUSAL
  });
}

function createPersonalRouter({ store = null, authenticate }) {
  if (typeof authenticate !== 'function') throw new TypeError('createPersonalRouter needs the relay session authenticator');
  const router = Router();

  async function sessionOf(req) {
    let session = null;
    try { session = await authenticate(req); } catch { session = null; }
    return session;
  }

  /** shape → session → store, in that order: the table-name and field refusals precede any credential. */
  async function guard(op, req, res, dispatch) {
    const shape = validateShape(op, { query: req.query, body: req.body ?? {} });
    if (shape) return void res.status(shape.status).json(shape.body);

    const session = await sessionOf(req);
    if (!session || session.ok === false) {
      const status = session && session.status === 503 ? 503 : 401;
      return void res.status(status).json({
        error: session?.code || 'authentication_required',
        detail: status === 503
          ? 'The session could not be verified; the personal request was not decided.'
          : 'A validated session is required.'
      });
    }
    const ownerId = String(session.id);
    if (ownerId === '') {
      return void res.status(401).json({ error: 'handle_names_no_account', detail: 'the session named no user; nothing was decided' });
    }
    if (!store) {
      return void res.status(503).json({
        error: 'personal_store_unavailable',
        detail: 'No personal-library store adapter is configured; the operation was not performed and no generic NCB fallback was attempted.'
      });
    }
    try {
      return void await dispatch(ownerId, req, res);
    } catch (error) {
      // An uncaught throw would hang the socket (Express 4); nothing may propagate out of a route.
      return void res.status(503).json({ error: 'personal_operation_failed', detail: String(error?.name || 'Error') });
    }
  }

  const collectionIdOf = (req, res) => {
    const id = eqOr(req.params.collectionId);
    if (!isId(id)) { res.status(400).json({ error: 'bad_request', detail: 'collectionId is invalid.' }); return null; }
    return id;
  };
  const boardIdOf = (req, res) => {
    const id = eqOr(req.params.boardId);
    if (!isId(id)) { res.status(400).json({ error: 'bad_request', detail: 'boardId is invalid.' }); return null; }
    return id;
  };

  // ── collections ───────────────────────────────────────────────────────────

  router.get('/personal/collections', (req, res) => guard('listCollections', req, res, async (ownerId) => {
    const rows = await store.listCollections(ownerId);
    if (rows?.unavailable) return unavailable(res, rows.reason);
    return res.status(200).json({ status: 'success', data: rows });
  }));

  router.post('/personal/collections', (req, res) => guard('createCollection', req, res, async (ownerId, req2) => {
    const body = req2.body ?? {};
    const name = eqOr(body.name);
    if (name === '' || name.length > NAME_MAX) {
      return res.status(400).json({ error: 'invalid_collection_name', detail: `the name must be 1-${NAME_MAX} characters` });
    }
    if (body.id !== undefined && !isId(body.id)) {
      return res.status(400).json({ error: 'bad_request', detail: 'collection id is invalid' });
    }
    const made = await store.createCollection(ownerId, { id: eqOr(body.id), name });
    if (made?.error === 'personal_storage_unavailable') return unavailable(res, made.detail);
    if (made?.error) return res.status(made.error === 'quota_exceeded' ? 409 : 400).json({ error: made.error, detail: made.detail });
    return res.status(201).json({ status: 'success', data: made.row });
  }));

  router.get('/personal/collections/:collectionId', (req, res) => guard('readCollection', req, res, async (ownerId) => {
    const id = collectionIdOf(req, res);
    if (id === null) return undefined;
    const row = await store.getCollection(ownerId, id);
    if (row?.unavailable) return unavailable(res, row.reason);
    if (!row) return notYours(res);
    return res.status(200).json({ status: 'success', data: row });
  }));

  router.patch('/personal/collections/:collectionId', (req, res) => guard('renameCollection', req, res, async (ownerId, req2) => {
    const id = collectionIdOf(req, res);
    if (id === null) return undefined;
    const name = eqOr((req2.body ?? {}).name);
    if (name === '' || name.length > NAME_MAX) {
      return res.status(400).json({ error: 'invalid_collection_name', detail: `the name must be 1-${NAME_MAX} characters` });
    }
    const renamed = await store.renameCollection(ownerId, id, name);
    if (renamed?.error === 'personal_storage_unavailable') return unavailable(res, renamed.detail);
    if (renamed?.error) return res.status(400).json({ error: renamed.error, detail: renamed.detail });
    if (!renamed) return notYours(res);
    return res.status(200).json({ status: 'success', data: renamed });
  }));

  router.delete('/personal/collections/:collectionId', (req, res) => guard('deleteCollection', req, res, async (ownerId, req2) => {
    const id = collectionIdOf(req, res);
    if (id === null) return undefined;
    const row = await store.getCollection(ownerId, id);
    if (row?.unavailable) return unavailable(res, row.reason);
    if (!row) return notYours(res);
    // The confirmation is checked against the STORED name, server-side. The UI dialog is a courtesy;
    // this is the gate.
    const confirmName = eqOr((req2.body ?? {}).confirm_name);
    if (confirmName === '') {
      return res.status(400).json({ error: 'confirmation_required', detail: 'send confirm_name with the collection name to authorise the deletion' });
    }
    if (confirmName !== eqOr(row.name)) {
      return res.status(400).json({ error: 'confirmation_mismatch', detail: 'the confirmation does not match the stored collection name' });
    }
    const done = await store.deleteCollection(ownerId, id);
    if (done?.error === 'personal_storage_unavailable') return unavailable(res, done.detail);
    if (done?.error === 'personal_delete_incomplete') {
      return res.status(500).json({ error: done.error, detail: done.detail, failures: done.failures });
    }
    if (!done) return notYours(res);
    return res.status(200).json({ status: 'success', data: { deletedCollectionId: id, ...done } });
  }));

  // ── boards ────────────────────────────────────────────────────────────────

  router.get('/personal/boards', (req, res) => guard('listAllBoards', req, res, async (ownerId) => {
    const rows = await store.listBoardsByOwner(ownerId);
    if (rows?.unavailable) return unavailable(res, rows.reason);
    return res.status(200).json({ status: 'success', data: rows });
  }));

  router.get('/personal/collections/:collectionId/boards', (req, res) => guard('listBoards', req, res, async (ownerId) => {
    const id = collectionIdOf(req, res);
    if (id === null) return undefined;
    const collection = await store.getCollection(ownerId, id);
    if (collection?.unavailable) return unavailable(res, collection.reason);
    if (!collection) return notYours(res);
    const rows = await store.listBoards(ownerId, id);
    if (rows?.unavailable) return unavailable(res, rows.reason);
    return res.status(200).json({ status: 'success', data: rows });
  }));

  router.post('/personal/collections/:collectionId/boards', (req, res) => guard('addBoards', req, res, async (ownerId, req2) => {
    const id = collectionIdOf(req, res);
    if (id === null) return undefined;
    const boards = (req2.body ?? {}).boards;
    if (!Array.isArray(boards) || boards.length === 0) {
      return res.status(400).json({ error: 'invalid_board_set', detail: 'boards must be a non-empty array' });
    }
    if (boards.length > MAX_BOARDS_PER_COLLECTION) {
      return res.status(400).json({ error: 'invalid_board_set', detail: `one upload carries at most ${MAX_BOARDS_PER_COLLECTION} boards` });
    }
    // THE SERVER'S COPY OF THE DEAL IS TRUTH: the same primitives the tournament import validates
    // with (one definition of a card, re-exported by tournaments/tournamentBoardValidator.js).
    const checked = validateBoardSubmission(boards);
    if (!checked.ok) {
      return res.status(400).json({ error: checked.reason, detail: checked.detail, rejected: checked.rejected });
    }
    for (const board of boards) {
      if (!isId(eqOr(board.id))) {
        return res.status(400).json({ error: 'bad_request', detail: 'every board needs a valid internal id (plb_…)' });
      }
      if (!/^[A-Fa-f0-9]{8,32}$/.test(eqOr(board.deal_fingerprint))) {
        return res.status(400).json({ error: 'bad_request', detail: 'every board needs the canonical deal fingerprint' });
      }
      // §6.2 boundary, route half: an imported_at that is not an unambiguous UTC instant is refused
      // by name before dispatch — refused, not truncated, not guessed (the store refuses again below
      // the route, the same belt-and-braces shape as the D7 width bound).
      if (eqOr(board.imported_at) !== '' && toPersonalVendorUtc(board.imported_at) === null) {
        return res.status(400).json({ error: 'invalid_imported_at', detail: `board ${eqOr(board.id)} carries an unparseable imported_at; expected "YYYY-MM-DD HH:MM:SS" (documented UTC) or ISO-8601 with explicit zone` });
      }
      // D7: the same field the store writes (`personalNcbStore.js` `[BC.sourceFilename]`), bounded to
      // the declared column before it is stored. Refused, not truncated — a silently shortened filename
      // is a search field that no longer names the file the owner uploaded.
      if (eqOr(board.source?.filename ?? board.source_filename).length > SOURCE_FILENAME_MAX) {
        return res.status(400).json({ error: 'bad_request', detail: `source_filename is at most ${SOURCE_FILENAME_MAX} characters (board ${eqOr(board.id)})` });
      }
    }
    const ids = new Set(boards.map((board) => eqOr(board.id)));
    if (ids.size !== boards.length) {
      return res.status(400).json({ error: 'duplicate_board_id', detail: 'two boards in one batch share an internal id' });
    }
    const made = await store.addBoards(ownerId, id, boards);
    if (made?.error === 'personal_storage_unavailable') return unavailable(res, made.error);
    if (made?.error === 'duplicate_board_number') return res.status(409).json({ error: made.error, detail: made.detail });
    if (made?.error === 'quota_exceeded') return res.status(409).json({ error: made.error, detail: made.detail });
    if (made?.error === 'invalid_imported_at') return res.status(400).json({ error: made.error, detail: made.detail });
    if (made?.error === 'personal_import_failed') {
      return res.status(made.partial ? 500 : 502).json({
        error: made.error, detail: made.detail, rolledBack: made.rolledBack,
        rollbackFailures: made.rollbackFailures, partial: made.partial
      });
    }
    if (!made) return notYours(res);
    return res.status(201).json({ status: 'success', data: made.rows });
  }));

  router.get('/personal/boards/:boardId', (req, res) => guard('readBoard', req, res, async (ownerId) => {
    const id = boardIdOf(req, res);
    if (id === null) return undefined;
    const row = await store.getBoard(ownerId, id);
    if (row?.unavailable) return unavailable(res, row.reason);
    if (!row) return notYours(res);
    return res.status(200).json({ status: 'success', data: row });
  }));

  // ── play ledger ───────────────────────────────────────────────────────────

  router.post('/personal/boards/:boardId/plays', (req, res) => guard('recordPlay', req, res, async (ownerId, req2) => {
    const boardId = boardIdOf(req, res);
    if (boardId === null) return undefined;
    const body = req2.body ?? {};
    // M12: there is no longer a shape check for `recorded_hand_id`/`outcome`, because there is no
    // longer a request field with those names to check — `validateShape` refused the call before this
    // line ran (`guard` → shape → session → store, in that order). What survives is the authorisation
    // this route was always for.
    //
    // PLAY authorisation lives here: the ledger row can only be written against a board the SESSION
    // owns. The board's collection id is read from storage, never from the request, and M12 put the
    // hand linkage and the outcome under the same rule (they are derived in personalNcbStore.addPlay,
    // or persisted NULL).
    //
    // `id` and `played_at` keep their handling, with §6.2 now CLOSED at a single wire boundary:
    // every instant this family writes to the vendor — the default below and every store site
    // (personalNcbStore.js createCollection / renameCollection / addBoards / addPlay) — serializes
    // through ONE helper, personal/personalTimestamp.js `toPersonalVendorUtc`, to
    // `YYYY-MM-DD HH:MM:SS` UTC: no `T`, no fractional seconds, no `Z`, the column documented UTC
    // (the wire-format remedy §6.2 named, taken relay-side, no schema impact, no live probe). A
    // caller value that is not an unambiguous instant is refused 400 `invalid_played_at`, never
    // coerced, and the read-side consequence — a naive `new Date(spaceForm)` reads LOCAL, so the
    // frontend must apply the documented UTC convention on both the device-local and the
    // server-backed parse paths — travels with the Greta-side parse decision of the same
    // cross-repo step; PERSONAL-PBN-SCHEMA-DELTA.md records it for the schema lane.
    const made = await store.addPlay(ownerId, {
      id: eqOr(body.id), board_id: boardId,
      played_at: eqOr(body.played_at) || toPersonalVendorUtc(new Date())
    });
    if (made?.error === 'personal_storage_unavailable') return unavailable(res, made.detail);
    if (made?.error) return res.status(400).json({ error: made.error, detail: made.detail });
    if (!made) return notYours(res);
    return res.status(201).json({ status: 'success', data: made.row });
  }));

  router.get('/personal/plays', (req, res) => guard('listPlays', req, res, async (ownerId, req2) => {
    const boardId = eqOr(req2.query?.board_id);
    const collectionId = eqOr(req2.query?.collection_id);
    if (boardId !== '' && !isId(boardId)) return res.status(400).json({ error: 'bad_request', detail: 'board_id is invalid' });
    if (collectionId !== '' && !isId(collectionId)) return res.status(400).json({ error: 'bad_request', detail: 'collection_id is invalid' });
    const rows = await store.listPlays(ownerId, { boardId: boardId || null, collectionId: collectionId || null });
    if (rows?.unavailable) return unavailable(res, rows.reason);
    return res.status(200).json({ status: 'success', data: rows });
  }));

  return router;
}

module.exports = { createPersonalRouter, PERSONAL_ROUTES, PERSONAL_BODY_FIELDS, validateShape };
