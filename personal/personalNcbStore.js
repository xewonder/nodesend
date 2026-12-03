'use strict';

/*
 * PERSONAL LIBRARY STORE — schema-driven NCB reads and writes for the three personal tables.
 *
 * THE ONE RULE EVERY METHOD OBEYS: the caller's identity is an ARGUMENT derived from the session by
 * the route (`resolveSessionUser` in bridge.js), never a value read from a row's stamping column or
 * from a request body, and NO query for another person's rows is ever built. Concretely:
 *   · every read carries the owner-column filter;
 *   · every returned row is RE-ASSERTED against that filter before it leaves this file — the vendor
 *     filter is not trusted (measured: NCB runtime isolation is absent on this deployment,
 *     `1b3759b` states it for exactly these table families);
 *   · every mutation reads the row owner-scoped FIRST and answers not-found when that read misses,
 *     so a foreign id cannot even be probed for existence;
 *   · writes stamp the owner column HERE, from the session id. A body field named `owner_user_id` or
 *     `user_id` never reaches this store — the route's positive field list refuses it before dispatch.
 *     The same list refuses play PROVENANCE (NOCB M12): `addPlay` derives the hand linkage and the
 *     outcome from the stored board row, or persists NULL. See the note above `serverDerivedPlayProvenance`.
 *
 * A refusal never collapses into an empty list, and an unreadable row never becomes `null`:
 * `{ unavailable: true }` is a separate answer so the route can 503 rather than publish "you have no
 * collections" on a bad day at the vendor. That is the club store's rule, inherited verbatim.
 *
 * THE §6.2 WIRE BOUNDARY: every instant written to the vendor — collections `created_at`/
 * `updated_at`, boards `imported_at`, plays `played_at` including the relay-side default —
 * goes through ONE serializer (`personal/personalTimestamp.js`, `toPersonalVendorUtc`) and lands
 * as `YYYY-MM-DD HH:MM:SS` UTC: no `T`, no fractional seconds, no `Z`, the column documented UTC.
 * An input that is not an unambiguous instant is REFUSED (`invalid_played_at`/`invalid_imported_at`),
 * never coerced. Scope is personal/-family writes only; other families keep their own writers.
 *
 * BATCH ATOMICITY: `addBoards` is the one multi-row write, and a half-imported collection is the
 * failure this feature must not have. Boards are written one at a time and ANY failure rolls back
 * exactly the rows this call created (their ids are known; no sweep of the owner's other rows). If a
 * rollback row cannot be removed either, the answer says so with the ids — it never reports success.
 */

const { toPersonalVendorUtc, PERSONAL_VENDOR_UTC_DATETIME } = require('./personalTimestamp.js');
const MAX_COLLECTIONS_PER_OWNER = 200;
const MAX_BOARDS_PER_COLLECTION = 512;
const MAX_PLAYS_PER_OWNER = 5000;
const READ_LIMIT = 1000;

const eq = (value) => String(value ?? '').trim();
const ID = /^[A-Za-z0-9_-]{1,64}$/;

function rowsOf(body) {
  const rows = body?.data ?? body?.rows ?? (Array.isArray(body) ? body : null);
  return Array.isArray(rows) ? rows : null;
}

/** @param {object} options { client, schema } — a configured account client and a validated schema. */
function createPersonalNcbStore({ client, schema }) {
  if (!client?.configured) throw new TypeError('createPersonalNcbStore needs a configured account client');
  if (!schema?.tables || !schema?.columns?.owner) throw new TypeError('createPersonalNcbStore needs a validated schema');

  const T = schema.tables;
  const OWNER = schema.columns.owner;
  const BC = schema.boardColumns;
  const CC = schema.collectionColumns;
  const PC = schema.playColumns;

  const READ = (table, query) => ({ group: 'data', path: `read/${table}${query ? `?${query}` : ''}`, method: 'GET' });
  const CREATE = (table, body) => ({ group: 'data', path: `create/${table}`, method: 'POST', body });
  const UPDATE = (table, id, body) => ({ group: 'data', path: `update/${table}/${encodeURIComponent(id)}`, method: 'PUT', body });
  const REMOVE = (table, id) => ({ group: 'data', path: `delete/${table}/${encodeURIComponent(id)}`, method: 'DELETE' });

  async function run(spec) {
    const answer = await client.request(spec);
    if (!answer.ok) {
      return {
        ok: false,
        reason: answer.reason ?? 'personal_account_request_failed',
        detail: answer.detail ?? '',
        duplicate: DUPLICATE_KEY.test(String(answer.detail ?? ''))
      };
    }
    return { ok: true, body: answer.body };
  }
  const DUPLICATE_KEY = /duplicate entry|unique/i;

  async function rowsOrRefusal(table, query) {
    const result = await run(READ(table, query));
    if (!result.ok) return { refusal: result.reason, detail: result.detail };
    const rows = rowsOf(result.body);
    if (rows === null) return { refusal: 'personal_read_unreadable', detail: 'the read returned a body that is not a row set' };
    return { rows };
  }

  const ownerFilter = (ownerId) => `${encodeURIComponent(OWNER)}=${encodeURIComponent(eq(ownerId))}`;

  /** Read one row BY OWNER. A miss is `null`; an unreadable storage is `{unavailable:true}`. */
  async function ownedRow(table, ownerId, extraFilter) {
    const found = await rowsOrRefusal(table, `${ownerFilter(ownerId)}${extraFilter ? `&${extraFilter}` : ''}&limit=2`);
    if (found.refusal) return { unavailable: true, reason: found.refusal };
    const row = found.rows?.[0] ?? null;
    if (row && eq(row[OWNER]) !== eq(ownerId)) return null; // re-assert; foreign row is a non-event
    return row;
  }

  // ── collections ───────────────────────────────────────────────────────────

  async function listCollections(ownerId) {
    const found = await rowsOrRefusal(T.collections, `${ownerFilter(ownerId)}&sort=${CC.createdAt}&order=asc&limit=${READ_LIMIT}`);
    if (found.refusal) return { unavailable: true, reason: found.refusal };
    return found.rows.filter((row) => eq(row[OWNER]) === eq(ownerId));
  }

  async function getCollection(ownerId, collectionId) {
    if (!ID.test(eq(collectionId))) return null;
    return ownedRow(T.collections, ownerId, `${encodeURIComponent(CC.id)}=${encodeURIComponent(eq(collectionId))}`);
  }

  async function createCollection(ownerId, { id, name }) {
    const count = await listCollections(ownerId);
    if (count?.unavailable) return { error: 'personal_storage_unavailable', detail: count.reason };
    if (count.length >= MAX_COLLECTIONS_PER_OWNER) return { error: 'quota_exceeded', detail: `${MAX_COLLECTIONS_PER_OWNER} collections is the per-owner ceiling` };
    const stamp = toPersonalVendorUtc(new Date());
    const row = {
      [CC.id]: id, [CC.name]: name,
      // One legal value, and the route never lets a caller choose: the CHECK in the proposed table
      // is the storage-side half of the same rule.
      [CC.visibility]: 'private', [CC.contractVersion]: 1,
      [CC.createdAt]: stamp, [CC.updatedAt]: stamp,
      [OWNER]: eq(ownerId)
    };
    const created = await run(CREATE(T.collections, row));
    if (!created.ok) return { error: created.duplicate ? 'duplicate_collection' : 'personal_write_failed', detail: created.detail };
    return { row };
  }

  async function renameCollection(ownerId, collectionId, name) {
    const existing = await getCollection(ownerId, collectionId);
    if (existing?.unavailable) return { error: 'personal_storage_unavailable', detail: existing.reason };
    if (!existing) return null;
    const updated = await run(UPDATE(T.collections, eq(collectionId), { [CC.name]: name, [CC.updatedAt]: toPersonalVendorUtc(new Date()) }));
    if (!updated.ok) return { error: 'personal_write_failed', detail: updated.detail };
    return { ...existing, [CC.name]: name };
  }

  /**
   * The destructive path, children first: plays, boards, then the collection row. Reads are
   * owner-scoped, so a foreign id answers `null` (the route turns it into 404) and nothing on the
   * other person's rows is touched. A delete the vendor accepts but ignores is REPORTED (the mock
   * proves the arm can fail), and an owner-blind sweep is impossible because every id removed here
   * came from an owner-filtered read.
   */
  async function deleteCollection(ownerId, collectionId) {
    const existing = await getCollection(ownerId, collectionId);
    if (existing?.unavailable) return { error: 'personal_storage_unavailable', detail: existing.reason };
    if (!existing) return null;

    const boards = await listBoards(ownerId, collectionId);
    if (boards?.unavailable) return { error: 'personal_storage_unavailable', detail: boards.reason };
    const plays = await listPlays(ownerId, { collectionId });
    if (plays?.unavailable) return { error: 'personal_storage_unavailable', detail: plays.reason };

    const failures = [];
    for (const play of plays) {
      const gone = await run(REMOVE(T.plays, eq(play[PC.id] ?? play.id)));
      if (!gone.ok) failures.push({ table: T.plays, id: eq(play[PC.id] ?? play.id), detail: gone.detail });
    }
    for (const board of boards) {
      const gone = await run(REMOVE(T.boards, eq(board[BC.id] ?? board.id)));
      if (!gone.ok) failures.push({ table: T.boards, id: eq(board[BC.id] ?? board.id), detail: gone.detail });
    }
    const header = await run(REMOVE(T.collections, eq(collectionId)));
    if (!header.ok) failures.push({ table: T.collections, id: eq(collectionId), detail: header.detail });

    // READ-BACK VERIFICATION — the club-publish lesson ("a delete the backend accepts AND IGNORES"
    // is testable only by re-reading). An HTTP 200 here proves the request was received, not that
    // the row is gone; the only honest completion evidence is the owner-scoped re-read. Anything
    // still present is reported, with counts, as an INCOMPLETE delete.
    const leftBoards = await listBoards(ownerId, collectionId);
    const leftPlays = await listPlays(ownerId, { collectionId });
    const leftHeader = await getCollection(ownerId, collectionId);
    if (!leftBoards?.unavailable) for (const row of leftBoards) failures.push({ table: T.boards, id: eq(row[BC.id] ?? row.id), detail: 'delete accepted, row still present on read-back' });
    if (!leftPlays?.unavailable) for (const row of leftPlays) failures.push({ table: T.plays, id: eq(row[PC.id] ?? row.id), detail: 'delete accepted, row still present on read-back' });
    if (leftHeader && !leftHeader.unavailable) failures.push({ table: T.collections, id: eq(collectionId), detail: 'delete accepted, collection still present on read-back' });

    if (failures.length) {
      return {
        error: 'personal_delete_incomplete',
        detail: `${failures.length} row(s) could not be confirmed removed`,
        failures,
        remainingBoards: Array.isArray(leftBoards) ? leftBoards.length : null,
        remainingPlays: Array.isArray(leftPlays) ? leftPlays.length : null
      };
    }
    return { removedBoards: boards.length, removedPlays: plays.length };
  }

  // ── boards ────────────────────────────────────────────────────────────────

  async function listBoards(ownerId, collectionId) {
    const found = await rowsOrRefusal(T.boards, `${ownerFilter(ownerId)}&${encodeURIComponent(BC.collectionId)}=${encodeURIComponent(eq(collectionId))}&limit=${READ_LIMIT}`);
    if (found.refusal) return { unavailable: true, reason: found.refusal };
    return found.rows.filter((row) => eq(row[OWNER]) === eq(ownerId));
  }

  async function listBoardsByOwner(ownerId) {
    const found = await rowsOrRefusal(T.boards, `${ownerFilter(ownerId)}&limit=${READ_LIMIT}`);
    if (found.refusal) return { unavailable: true, reason: found.refusal };
    return found.rows.filter((row) => eq(row[OWNER]) === eq(ownerId));
  }

  async function getBoard(ownerId, boardId) {
    if (!ID.test(eq(boardId))) return null;
    return ownedRow(T.boards, ownerId, `${encodeURIComponent(BC.id)}=${encodeURIComponent(eq(boardId))}`);
  }

  /**
   * Batch import with pre-checks and rollback. The caller (the route) has ALREADY validated every
   * board against the deck contract; what is checked here is the storage truth: the label must not
   * already exist in THIS collection (the composite UNIQUE(collection_id, board_number) the proposal
   * requires, enforced at the relay too because a pre-read race is not an authorization), the batch
   * must fit the per-collection ceiling, and the collection must be the caller's.
   */
  async function addBoards(ownerId, collectionId, boards) {
    const collection = await getCollection(ownerId, collectionId);
    if (collection?.unavailable) return { error: 'personal_storage_unavailable', detail: collection.reason };
    if (!collection) return null; // not yours / not there — the route answers 404

    const held = await listBoards(ownerId, collectionId);
    if (held?.unavailable) return { error: 'personal_storage_unavailable', detail: held.reason };
    const heldLabels = new Set(held.map((row) => eq(row[BC.boardNumber])));
    for (const board of boards) {
      if (eq(board.imported_at) !== '' && toPersonalVendorUtc(board.imported_at) === null) {
        // §6.2 boundary: an unparseable or ambiguous instant is refused BEFORE the first write, so a
        // batch never half-imports around a timestamp the relay would have to guess.
        return { error: 'invalid_imported_at', detail: `board "${eq(board.board_number)}" carries an imported_at this relay will not guess: expected "YYYY-MM-DD HH:MM:SS" (documented UTC) or an ISO-8601 instant with explicit zone` };
      }
      if (heldLabels.has(eq(board.board_number))) {
        // Duplicate BEFORE any write: nothing half-imported exists, because nothing was written.
        return { error: 'duplicate_board_number', detail: `board "${eq(board.board_number)}" is already in this collection` };
      }
      heldLabels.add(eq(board.board_number));
    }
    if (held.length + boards.length > MAX_BOARDS_PER_COLLECTION) {
      return { error: 'quota_exceeded', detail: `this collection holds ${held.length}; the ceiling is ${MAX_BOARDS_PER_COLLECTION}` };
    }

    const written = [];
    for (const board of boards) {
      const row = {
        [BC.id]: eq(board.id), [BC.collectionId]: eq(collectionId),
        [BC.boardNumber]: eq(board.board_number), [BC.boardNumberSource]: eq(board.board_number_source) || null,
        [BC.sourceOrdinal]: Number(board.source_ordinal) || 0,
        [BC.dealer]: eq(board.dealer), [BC.vulnerability]: eq(board.vulnerability),
        [BC.vulnerabilitySource]: eq(board.vulnerability_source) || null,
        [BC.handsJson]: JSON.stringify(board.hands ?? null),
        [BC.dealFingerprint]: eq(board.deal_fingerprint),
        [BC.sourceJson]: board.source ? JSON.stringify(board.source) : null,
        [BC.sourceFilename]: eq(board.source?.filename ?? board.source_filename) || null,
        [BC.importedAt]: eq(board.imported_at) !== '' ? toPersonalVendorUtc(board.imported_at) : toPersonalVendorUtc(new Date()),
        [OWNER]: eq(ownerId)
      };
      const created = await run(CREATE(T.boards, row));
      if (!created.ok) {
        const rolledBack = [];
        const rollbackFailures = [];
        for (const id of written) {
          const gone = await run(REMOVE(T.boards, id));
          // Same read-back rule as the delete path: an accepted-and-ignored rollback must not be
          // reported as a clean one, or the owner is told the import failed cleanly while stray
          // boards sit in their collection.
          const still = gone.ok ? await getBoard(ownerId, id) : { unavailable: true };
          if (gone.ok && !still) rolledBack.push(id);
          else rollbackFailures.push({ id, detail: gone.ok ? 'rollback delete accepted, board still present on read-back' : gone.detail });
        }
        return {
          error: 'personal_import_failed',
          detail: created.detail,
          attempted: boards.length,
          rolledBack,
          rollbackFailures,
          // The honest sentence: with a rollback failure the collection is NOT clean, and pretending
          // otherwise is how a half-imported collection becomes visible later.
          partial: rollbackFailures.length > 0
        };
      }
      written.push(eq(board.id));
    }
    return { rows: boards.map((board) => ({ ...board, [OWNER]: eq(ownerId), [BC.collectionId]: eq(collectionId) })) };
  }

  // ── play ledger ───────────────────────────────────────────────────────────

  /**
   * NOCB M12 — the provenance columns are WRITTEN FROM THE STORED BOARD ROW, never from the request,
   * on exactly the rule `collection_id` already followed (`board[BC.collectionId]` below, and the
   * comment at the route). The route no longer hands a caller's `recorded_hand_id` or `outcome` down
   * at all, and this function does not read them even if some future caller does: the values are
   * derived here from `board`, and today the honest derivation is NULL for both, because
   *   · `personal_boards` names no recorded hand — its canonical identity is `deal_fingerprint`, a
   *     content digest of the DEAL, not a `recorded_hands` row id, and `recorded_hands` is not one of
   *     this store's three table roles (`personalSchema.js` `ROLE_TABLES`, `boardColumns`); mapping a
   *     fingerprint onto a hand id would need a new role and a cross-family read, i.e. the recording
   *     redesign this ruling explicitly excludes;
   *   · `outcome_json` is a DISPLAY copy whose authoritative record stays in `recorded_hands`
   *     (docs/PERSONAL-PBN-STORAGE-SCHEMA.md §4), which this store cannot consult. The board's
   *     `source_json` carries the CONTRACT/RESULT of the imported fixture, not of the play being
   *     filed, so copying it would invent a result the session never recorded.
   * A nullable column the relay fills with NULL is a known unknown the client renders as "hand no
   * longer kept"; a column it fills from the browser is the defect. When a server-observed recording
   * event establishes the link, the mapping belongs in `serverDerivedPlayProvenance`, and nowhere else.
   */
  function serverDerivedPlayProvenance(board) {
    // `board` is the only authority this function may read. It is consulted by name so that adding a
    // legitimate linkage column later cannot slip past the decision recorded above.
    void board;
    return { recordedHandId: null, outcome: null };
  }

  async function addPlay(ownerId, play) {
    const board = await getBoard(ownerId, play.board_id);
    if (board?.unavailable) return { error: 'personal_storage_unavailable', detail: board.reason };
    if (!board) return null; // the board is not the caller's — no ledger row for a stranger's deal
    const provenance = serverDerivedPlayProvenance(board);
    // §6.2 boundary, the path the recordPlay comment used to name as OPEN: a caller-named instant and
    // the relay default serialize through ONE helper to `YYYY-MM-DD HH:MM:SS` UTC; an ambiguous or
    // invalid spelling answers an error the route turns into 400 — refused, never coerced.
    const playedAtInput = eq(play.played_at);
    const playedAt = toPersonalVendorUtc(playedAtInput === '' ? new Date() : playedAtInput);
    if (playedAt === null) return { error: 'invalid_played_at', detail: 'played_at must name an unambiguous UTC instant: "YYYY-MM-DD HH:MM:SS" (documented UTC) or ISO-8601 with explicit zone' };
    const row = {
      [PC.id]: eq(play.id), [PC.boardId]: eq(play.board_id),
      [PC.collectionId]: eq(board[BC.collectionId]),
      [PC.recordedHandId]: provenance.recordedHandId,
      [PC.outcomeJson]: provenance.outcome === null || provenance.outcome === undefined ? null : JSON.stringify(provenance.outcome),
      [PC.playedAt]: playedAt,
      [OWNER]: eq(ownerId)
    };
    const created = await run(CREATE(T.plays, row));
    if (!created.ok) return { error: created.duplicate ? 'duplicate_play' : 'personal_write_failed', detail: created.detail };
    return { row };
  }

  async function listPlays(ownerId, { boardId = null, collectionId = null } = {}) {
    let query = `${ownerFilter(ownerId)}`;
    if (eq(boardId) !== '') query += `&${encodeURIComponent(PC.boardId)}=${encodeURIComponent(eq(boardId))}`;
    if (eq(collectionId) !== '') query += `&${encodeURIComponent(PC.collectionId)}=${encodeURIComponent(eq(collectionId))}`;
    const found = await rowsOrRefusal(T.plays, `${query}&limit=${READ_LIMIT}`);
    if (found.refusal) return { unavailable: true, reason: found.refusal };
    return found.rows
      .filter((row) => eq(row[OWNER]) === eq(ownerId))
      // Uniform-width `YYYY-MM-DD HH:MM:SS` (the §6.2 boundary) makes lexicographic order ==
      // chronological order, newest first; no per-row Date parse enters the read path.
      .sort((a, b) => String(b[PC.playedAt]).localeCompare(String(a[PC.playedAt])));
  }

  return {
    limits: { MAX_COLLECTIONS_PER_OWNER, MAX_BOARDS_PER_COLLECTION, MAX_PLAYS_PER_OWNER },
    ownerColumn: OWNER,
    listCollections, getCollection, createCollection, renameCollection, deleteCollection,
    listBoards, listBoardsByOwner, getBoard, addBoards,
    addPlay, listPlays
  };
}

module.exports = { createPersonalNcbStore, MAX_COLLECTIONS_PER_OWNER, MAX_BOARDS_PER_COLLECTION, toPersonalVendorUtc, PERSONAL_VENDOR_UTC_DATETIME };
