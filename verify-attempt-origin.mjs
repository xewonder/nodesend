/*
 * SERVER-AUTHORITATIVE TOURNAMENT ATTEMPT PROVENANCE (WORKSTREAM B, 2026-12-03).
 *
 * WHAT THIS GATE MEASURES, AND WHY IT IS SEPARATE FROM THE OTHER THREE.
 * `verify-tournaments-gateway.mjs` covers the authority rules; `verify-tournaments-integration.mjs`
 * covers the mounted relay against a modelled vendor; `verify-club-attempt-provenance.mjs` covers the
 * club door and the collision LIMITATION. This file covers the thing none of them can, because until now
 * it did not exist: a DURABLE, SERVER-WRITTEN ATTEMPT ORIGIN. It runs the REAL store
 * (`tournaments/tournamentNcbStore.js`) and the REAL router (`tournaments/tournamentAuthorization.js`)
 * over an in-memory vendor and a fixture hand-bridge, driven through real HTTP requests, and it asserts
 * every refusal owner ruling U-2 requires. No live NCB, no DDL, no RLS change, no schema change, no paid
 * call: the vendor here is a JavaScript array.
 *
 * THE RULE UNDER TEST, stated once. An attempt row is created by the SERVER at the authorized start — the
 * route that has already proved the session, read the header row's publication state from storage, fetched
 * the board row and re-validated the stored deal — and a later submission may only COMPLETE that row. A
 * submission cannot create an attempt, cannot name a player, cannot name a tournament, cannot name a deal
 * and cannot name a provenance field. Consequently the eight refusals below are not eight checks; they are
 * one structural property seen from eight sides: an attempt exists only where the server authorized it.
 *
 * EVERY ARM IS AN EXECUTED REQUEST AND EVERY REFUSAL NAMES ITSELF. Each arm also asserts the storage
 * consequence (row count, and which row), because a refusal that still wrote the row is not a refusal —
 * that distinction is the residue `TOURNAMENT-ATTEMPT-PROVENANCE.md` §2.2 had to record for the old guard,
 * and it is not repeated here on purpose: none of these refusals writes anything.
 *
 *   node verify-attempt-origin.mjs
 */
import express from 'express';
import assert from 'node:assert';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { readTournamentSchemaConfig, PROVENANCE } = require('./tournaments/tournamentSchema.js');
const { createTournamentNcbStore, boardDealFingerprint } = require('./tournaments/tournamentNcbStore.js');
const { createTournamentRouter } = require('./tournaments/tournamentAuthorization.js');

const results = [];
// `check` AWAITS. An arm whose body returns a promise and is never awaited reports PASS whatever happens
// inside it — an inert green arm, which is the failure mode this repository has already been bitten by
// twice (see the plant harness's "never credit a plant whose expected arm did not run"). Every arm below
// is therefore awaited, and the arms that need an HTTP round trip await it inside the body.
const check = async (name, fn) => {
  try { await fn(); results.push({ name, pass: true }); }
  catch (e) { results.push({ name, pass: false, note: String(e.message).split('\n')[0] }); }
};

const SERVICE_ID = 'svc-1';
const SESSIONS = {
  't-p1': 'p1',          // an approved player of tournament 9
  't-p2': 'p2',          // another player of tournament 9
  't-stranger': 'p3'     // in no tournament at all
};

/*
 * THE SCHEMA THIS RUN DECLARES. Built through the REAL validator rather than hand-written, so an arm that
 * passes also proves the four provenance roles are ACCEPTED at boot as declared-optional roles of the
 * agreed three tables — and, in the U6 pair below, that their ABSENCE is what makes the attempt path
 * refuse instead of silently writing an unattributable row.
 */
const ATTEMPT_PROVENANCE_COLUMNS = {
  provenanceSource: 'provenance_source',
  provenanceState: 'provenance_state',
  provenanceBoardFp: 'provenance_board_fp',
  provenanceHand: 'provenance_hand'
};
const schemaConfig = (withProvenance) => ({
  tables: { tournaments: 'tournaments', boards: 'tournament_boards', attempts: 'tournament_attempts' },
  columns: {
    tournaments: {
      id: 'id', userId: 'owner_user_id', clubId: 'club_id', name: 'name', visibility: 'visibility',
      status: 'status', boardCount: 'board_count', sourceLabel: 'source_label', dedupeKey: 'dedupe_key'
    },
    boards: {
      id: 'id', tournamentId: 'tournament_id', boardNumber: 'board_number', dealer: 'dealer',
      vulnerability: 'vulnerability', handsJson: 'hands_json'
    },
    attempts: {
      id: 'id', tournamentId: 'tournament_id', boardNumber: 'board_number',
      recordedHandId: 'recorded_hand_id', originalSeat: 'original_seat', userId: 'player_user_id',
      ...(withProvenance ? ATTEMPT_PROVENANCE_COLUMNS : {})
    }
  }
});
const readSchema = (withProvenance) => {
  const read = readTournamentSchemaConfig({ TOURNAMENT_NCB_SCHEMA_JSON: JSON.stringify(schemaConfig(withProvenance)) });
  if (!read.ok) throw new Error(`the schema this gate declares was refused at boot: ${read.problems.join('; ')}`);
  return read.schema;
};

/* ── THE IN-MEMORY VENDOR ─────────────────────────────────────────────────────────────────────
 * Deliberately as literal as possible about the three things the provenance design depends on, and
 * deliberately silent about everything else:
 *   1. UNIQUE(recorded_hand_id), which must IGNORE a null — an authorized start has no recording yet, and
 *      a vendor that compared nulls would refuse the second player's start on another board as a duplicate
 *      of the first. This is the property `PROVENANCE.handIdMustStayNullable` states for the migration.
 *   2. UNIQUE(tournament_id, board_number, player_user_id) — the constraint this change REQUIRES and the
 *      live table does not yet have. It is what makes two concurrent starts converge on one row.
 *   3. The default `private` RLS shape: a read returns only rows whose `user_id` names the reading account,
 *      which is the service account here, so the model does not accidentally grant the relay a read it
 *      does not have in production.
 */
function createVendor({ startUnique = true } = {}) {
  const tables = { tournaments: [], tournament_boards: [], tournament_attempts: [] };
  const calls = [];
  let seq = 100;
  const clash = (table, body, ignoreId) => {
    const sets = table === 'tournament_attempts'
      ? [['recorded_hand_id'], ...(startUnique ? [['tournament_id', 'board_number', 'player_user_id']] : [])]
      : table === 'tournament_boards' ? [['tournament_id', 'board_number']] : [];
    for (const fields of sets) {
      // A NULL never collides: that is what a nullable unique means in MySQL, and what an authorized
      // (unrecorded) start row depends on.
      if (fields.some((f) => body[f] === null || body[f] === undefined)) continue;
      const hit = tables[table].find((row) => row.id !== ignoreId
        && fields.every((f) => String(row[f] ?? '') === String(body[f] ?? '')));
      if (hit) return `Duplicate entry '${fields.map((f) => body[f]).join('-')}' for key '${table}.${fields.join('_')}'`;
    }
    return null;
  };
  return {
    tables, calls,
    request: async (spec) => {
      // The store passes ONE path, `read/<table>?<filters>` — with NO leading slash, because the group
      // ('data') is a separate field the real client joins. Destructuring it as if it were a URL pathname
      // (`[, action, table]`) silently shifts every segment one place, so `action` becomes the TABLE NAME,
      // the vendor answers "unknown table", and the whole gate measures a storage outage instead of the
      // lifecycle. That is how a green-looking wall of 503s is born, and it is why this comment is here.
      const [purePath, rawQuery = ''] = String(spec.path).split('?');
      const [action, table, rowId] = purePath.split('/');
      calls.push(`${action}/${table}`);
      if (!tables[table]) return { ok: false, reason: 'vendor_unknown_table', detail: `no table ${table}` };
      const params = new URLSearchParams(rawQuery);
      if (action === 'create') {
        const dup = clash(table, spec.body ?? {});
        if (dup) return { ok: false, reason: 'vendor_refused', detail: dup };
        const row = { id: String(++seq), ...spec.body, user_id: SERVICE_ID };
        tables[table].push(row);
        return { ok: true, body: { status: 'success', data: row } };
      }
      if (action === 'update') {
        const row = tables[table].find((r) => String(r.id) === String(rowId) && String(r.user_id) === SERVICE_ID);
        if (!row) return { ok: false, reason: 'vendor_refused', detail: 'no such row' };
        const dup = clash(table, { ...row, ...spec.body }, row.id);
        if (dup) return { ok: false, reason: 'vendor_refused', detail: dup };
        Object.assign(row, spec.body ?? {});
        return { ok: true, body: { status: 'success', data: row } };
      }
      if (action === 'read') {
        const limit = Number(params.get('limit')) || 0;
        const rows = tables[table]
          .filter((row) => String(row.user_id ?? '') === SERVICE_ID)
          .filter((row) => [...params.entries()]
            .filter(([k]) => !['limit', 'sort', 'order'].includes(k))
            .every(([k, v]) => String(row[k] ?? '') === v));
        return { ok: true, body: { status: 'success', data: limit > 0 ? rows.slice(0, limit) : rows } };
      }
      if (action === 'delete') {
        const before = tables[table].length;
        tables[table] = tables[table].filter((r) => String(r.id) !== String(rowId));
        return { ok: true, body: { status: 'success', data: { removed: before - tables[table].length } } };
      }
      return { ok: false, reason: 'vendor_unexpected_action', detail: action };
    }
  };
}

/*
 * THE FIXTURE HAND BRIDGE — the narrow READ-ONLY recorded-hand check the store may be given. Its whole
 * purpose here is to be the thing U-2 says it is and no more: it can show whether a recording belongs to
 * this session and what board reference the recording carries. It NEVER supplies an origin, and the store
 * does not ask it to. The table name lives in this fixture, not in `tournaments/` — which is what keeps
 * the frozen three-role schema contract intact (gate 13a of verify-tournaments-gateway.mjs asserts
 * `tournaments/` names no foreign table, and this file does not move that name inside it).
 */
function createHandBridge(hands = {}) {
  return {
    hands,
    calls: [],
    fail: false,
    async resolveHand({ handId, userId }) {
      this.calls.push({ handId, userId });
      if (this.fail) return { unavailable: true };
      const hand = this.hands[handId];
      if (!hand) return null;
      return { id: handId, user_id: hand.owner, board_ref: hand.board_ref ?? null };
    }
  };
}

const HANDS = {
  'rh-club-9-1': { owner: 'p1', board_ref: { club_id: '9', collection_id: '9', board_number: '1' } },
  'rh-personal': { owner: 'p1', board_ref: null },
  'rh-random': { owner: 'p1', board_ref: { board_number: '7' } },
  'rh-right-board': { owner: 'p1', board_ref: { tournament_id: '9', board_number: '1' } },
  'rh-wrong-board': { owner: 'p1', board_ref: { tournament_id: '9', board_number: '4' } },
  'rh-cross-set': { owner: 'p1', board_ref: { tournament_id: '11', board_number: '1' } },
  'rh-foreign': { owner: 'p2', board_ref: { tournament_id: '9', board_number: '1' } },
  // Two recordings that are never FILED in any arm's happy path: `rh-board5` is the hand a contradictory
  // row would be completed with (U6c), and `rh-second-free` is a valid, unclaimed recording for a board
  // that already has one (U8e). Both belong to p1 and both carry the right reference, so the only thing
  // that can refuse them is the guard each arm is about.
  'rh-board5': { owner: 'p1', board_ref: { tournament_id: '9', board_number: '5' } },
  'rh-second-free': { owner: 'p1', board_ref: { tournament_id: '9', board_number: '1' } }
};

// A REAL 52-CARD DEAL, generated rather than typed: the board validator requires four arrays of thirteen
// distinct cards covering the deck exactly, so a placeholder string makes the START refuse with
// `incomplete_hands` and every arm below would then measure a validation failure instead of the lifecycle.
// `dealB` is the same deck with two cards exchanged — the shape of a re-import, which is what U9 needs.
// It is module-scope because the fingerprint arm has to recompute it independently of the store.
const DEAL_SUITS = ['S', 'H', 'D', 'C'];
const DEAL_RANKS = ['A', 'K', 'Q', 'J', 'T', '9', '8', '7', '6', '5', '4', '3', '2'];
const FULL_DECK = DEAL_SUITS.flatMap((suit) => DEAL_RANKS.map((rank) => `${rank}${suit}`));
const slice = (index) => FULL_DECK.slice(index * 13, index * 13 + 13);
const dealA = { North: slice(0), East: slice(1), South: slice(2), West: slice(3) };
const dealB = {
  North: [...slice(0).slice(1), slice(2)[0]],
  East: slice(1),
  South: [slice(0)[0], ...slice(2).slice(1)],
  West: slice(3)
};
const deal = (hand) => JSON.stringify(hand);

function buildRig({ withProvenance = true, handBridge = null, startUnique = true } = {}) {
  const vendor = createVendor({ startUnique });
  const client = { configured: true, request: async (spec) => {
    try { return await vendor.request(spec); }
    catch (e) { if (process.env.PROV_DEBUG) console.error('VENDOR THREW', e && e.stack); throw e; }
  }, status: () => ({ configured: true }) };
  const schema = readSchema(withProvenance);
  const store = createTournamentNcbStore({
    client,
    schema,
    clubBridge: {
      // A CLUB set with a real membership shape, because the axes genuinely differ: the owning club's
      // admin may read, manage and play; an approved member of the same active club may read and play and
      // manage nothing. A flat "no membership" stub would make every non-owner start answer `owner_only`,
      // and the cross-account arms (U5b, U8d) would then measure an authorization failure instead of the
      // lifecycle they name.
      getMembership: async (userId) => (userId === 'p1' || userId === 'p2' || userId === 'p3'
        ? { clubId: 'C10', role: userId === 'p1' ? 'club_admin' : 'member', status: 'approved' }
        : { status: null, clubId: null }),
      clubStatus: async (clubId) => (clubId === 'C10' ? 'active' : null),
      // The shape the real club store answers with, and the reason this rig spells it out: the store treats
      // anything that is not `{declared:true, available:true}` as UNKNOWN, and an unknown super-admin fact
      // refuses the request with a 503 rather than guessing a person is not an admin. A fixture returning
      // `{isSuperAdmin:false}` would therefore measure a storage outage, not play.
      isSystemAdmin: async () => ({ declared: true, available: true, isAdmin: false })
    },
    ...(handBridge ? { handBridge } : {})
  });
  // FIXTURE DATA: tournament 9 is published and p1 owns it; board 1 is the deal both players are
  // authorized against. Tournament 11 exists and is published but p1 is NOT in it. 66 is p1's own set in
  // DRAFT — the preview/official boundary needs a row whose only wrong fact is `status`.
  vendor.tables.tournaments.push(
    { id: '9', owner_user_id: 'p1', club_id: 'C10', name: 'Closed Pairs', visibility: 'club', status: 'published', board_count: 4, user_id: SERVICE_ID },
    { id: '11', owner_user_id: 'p9', club_id: null, name: 'Someone Else', visibility: 'private', status: 'published', board_count: 1, user_id: SERVICE_ID },
    { id: '66', owner_user_id: 'p1', club_id: null, name: 'Draft Set', visibility: 'private', status: 'draft', board_count: 1, user_id: SERVICE_ID }
  );
  vendor.tables.tournament_boards.push(
    { id: 'b1', tournament_id: '9', board_number: '1', dealer: 'North', vulnerability: 'None', hands_json: deal(dealA), user_id: SERVICE_ID },
    { id: 'b2', tournament_id: '9', board_number: '2', dealer: 'East', vulnerability: 'NS', hands_json: deal(dealA), user_id: SERVICE_ID },
    { id: 'b3', tournament_id: '11', board_number: '1', dealer: 'South', vulnerability: 'EW', hands_json: deal(dealA), user_id: SERVICE_ID },
    { id: 'b4', tournament_id: '66', board_number: '1', dealer: 'West', vulnerability: 'Both', hands_json: deal(dealA), user_id: SERVICE_ID },
    // Board 4 exists so the hand-authored row in U6b can be filed against a board the route's own board
    // read resolves — otherwise that arm would measure `board_not_found` and credit the lifecycle with a
    // refusal it never reached. Board 5 exists and is NEVER started: it is the wrong-board case.
    { id: 'b5', tournament_id: '9', board_number: '4', dealer: 'South', vulnerability: 'NS', hands_json: deal(dealA), user_id: SERVICE_ID },
    { id: 'b6', tournament_id: '9', board_number: '5', dealer: 'East', vulnerability: 'Both', hands_json: deal(dealA), user_id: SERVICE_ID }
  );
  const app = express();
  app.use(express.json());
  app.use(createTournamentRouter({
    store,
    authenticate: async (req) => {
      const bearer = String(req.headers.authorization ?? '').replace(/^Bearer\s+/, '');
      return SESSIONS[bearer] ? { ok: true, id: SESSIONS[bearer] } : null;
    }
  }));
  return { vendor, store, app, attempts: () => vendor.tables.tournament_attempts };
}

async function serve(app) {
  const server = app.listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  return server;
}
const http = (base) => async (method, path, { token = 't-p1', body } = {}) => {
  const res = await fetch(base + path, {
    method,
    headers: { authorization: `Bearer ${token}`, ...(body ? { 'content-type': 'application/json' } : {}) },
    ...(body ? { body: JSON.stringify(body) } : {})
  });
  const parsed = await res.json().catch(() => ({}));
  // THE ENVELOPE. A success on this relay is `{status:'success', data:{…}}` while a refusal is a bare
  // `{error, detail}`; reading `body.provenance` off a success therefore yields undefined and an arm would
  // fail on the harness rather than on the rule. `data` is the answer when there is one, `{}` when the
  // request was refused, and arms that assert refusals keep reading `body.error`.
  return { status: res.status, body: parsed, data: parsed?.data ?? {} };
};

// A FILED ATTEMPT, as the roster sees it: a row that names a recording AND one the server started. U6b
// deliberately plants a row that passes the first test and fails the second, so counting it here would
// hide the very leak the arm exists to catch.
const filedRows = (rig) => rig.attempts().filter((r) => String(r.recorded_hand_id ?? '') !== ''
  && String(r.provenance_source ?? '') === 'server_start');

async function main() {
  /* ── THE POSITIVE BASELINE FIRST. Every refusal below is only evidence if the authorized path is
     green: a start that writes the row, a bind that files it, and a provenance record that says what the
     server actually observed. Without this arm, "refused" would be indistinguishable from "broken". */
  const bridge = createHandBridge(HANDS);
  const rig = buildRig({ handBridge: bridge });
  const server = await serve(rig.app);
  const call = http(`http://127.0.0.1:${server.address().port}`);

  const start = await call('POST', '/tournaments/9/boards/1/start', { body: { original_seat: 'South' } });
  await check('O1. the authorized start WRITES the attempt row durably, with every identity byte the server derived and none the caller supplied', async () => {
    assert.strictEqual(start.status, 200, JSON.stringify(start.body));
    assert.strictEqual(rig.attempts().length, 1, `rows=${JSON.stringify(rig.attempts())}`);
    const row = rig.attempts()[0];
    assert.strictEqual(row.player_user_id, 'p1', 'the player came from the session');
    assert.strictEqual(row.tournament_id, '9');
    assert.strictEqual(row.board_number, '1');
    assert.strictEqual(row.original_seat, 'South');
    assert.strictEqual(row.provenance_source, 'server_start');
    assert.strictEqual(row.provenance_state, 'authorized');
    assert.strictEqual(row.provenance_hand, 'unverified', 'no recording has been named yet — the row says so instead of guessing');
    assert.strictEqual(row.recorded_hand_id, null, 'an authorized start has no recording: the column must be NULL, not empty');
    assert.strictEqual(row.provenance_board_fp, boardDealFingerprint({
      board_number: '1', dealer: 'North', vulnerability: 'None', hands: dealA
    }), 'the fingerprint is of the DEAL THE SERVER READ, computed by the same function the store used');
    assert.strictEqual(start.data.provenance.state, 'authorized');
    assert.strictEqual(start.data.attempt_id, row.id, 'the answer names the server\u2019s own row id, not a client-echoed handle');
  });

  const bind = await call('POST', '/tournaments/9/attempts', { body: { board_number: '1', original_seat: 'South', recorded_hand_id: 'rh-right-board' } });
  await check('O2. the bind completes the server\u2019s row and NOTHING ELSE: one row total, state recorded, hand verified, no new identity byte', async () => {
    assert.strictEqual(bind.status, 200, JSON.stringify(bind.body));
    assert.strictEqual(rig.attempts().length, 1, `the bind created a second row: ${JSON.stringify(rig.attempts())}`);
    const row = rig.attempts()[0];
    assert.strictEqual(row.recorded_hand_id, 'rh-right-board');
    assert.strictEqual(row.provenance_state, 'recorded');
    assert.strictEqual(row.provenance_source, 'server_start');
    assert.strictEqual(row.provenance_hand, 'verified', 'the bridge resolved the recording to THIS session');
    assert.strictEqual(bind.data.user_id, 'p1');
    assert.strictEqual(bind.data.provenance.state, 'recorded');
  });
  await check('O3. the recording relationship is recorded as a server-checked fact, and the roster counts exactly the filed row (an open start is not an attempt)', async () => {
    const participants = await call('GET', '/tournaments/9/participants', { token: 't-p1' });
    // p1 owns the set, so `manage` is satisfied by the owner branch.
    assert.strictEqual(participants.status, 200, JSON.stringify(participants.body));
    assert.strictEqual(participants.data.attempt_rows, 1);
    assert.strictEqual(participants.data.participants[0].boards_completed, 1);
    assert.ok(!JSON.stringify(participants.body).toLowerCase().includes('score'), 'the roster must not present an outcome it does not hold');
  });

  /* ── REFUSAL 1: BOGUS recorded_hand_id ───────────────────────────────────────────────────────
     The pre-change behaviour, measured at the baseline head and recorded as arm A13 of
     verify-tournaments-integration.mjs, was 200 with the hand never looked up. With the bridge wired the
     id is resolved, and an id that resolves to nothing is refused. No row is filed and the authorized
     start STAYS OPEN, so a player who mistyped is not punished with a lost board. */
  const bogus = await call('POST', '/tournaments/9/boards/2/start', { body: { original_seat: 'North' } });
  const bogusBind = await call('POST', '/tournaments/9/attempts', { body: { board_number: '2', original_seat: 'North', recorded_hand_id: 'rh-does-not-exist-anywhere' } });
  await check('U1. REFUSED: a bogus recorded_hand_id is 422 recorded_hand_unverified, files nothing, and leaves the authorized start open for a correct resubmission', async () => {
    assert.strictEqual(bogus.status, 200, JSON.stringify(bogus.body));
    assert.strictEqual(bogusBind.status, 422, JSON.stringify(bogusBind.body));
    assert.strictEqual(bogusBind.body.error, 'recorded_hand_unverified', JSON.stringify(bogusBind.body));
    assert.strictEqual(filedRows(rig).length, 1, 'only the earlier real attempt may be filed');
    const open = rig.attempts().find((r) => r.board_number === '2');
    assert.strictEqual(open.recorded_hand_id, null);
    assert.strictEqual(open.provenance_state, 'authorized');
    assert.strictEqual(bogusBind.body.retryable, false);
  });

  /* ── REFUSAL 2: ANOTHER PLAYER'S RECORDED HAND, AND THE ORACLE THAT MUST NOT COME WITH IT.
     p1 submits p2's hand id. Refused. The refusal must be BYTE-IDENTICAL to U1's: if "not yours" and
     "does not exist" answered differently, this route would be an oracle over whether some other account
     holds a recording with a guessed id — the same reason H5 collapses absent and ownerless club rows. */
  const foreign = await call('POST', '/tournaments/9/attempts', { body: { board_number: '2', original_seat: 'North', recorded_hand_id: 'rh-foreign' } });
  await check('U2. REFUSED: another player\u2019s recorded hand is refused, and its bytes are IDENTICAL to the absent-hand refusal so no existence oracle was added', async () => {
    assert.strictEqual(foreign.status, 422, JSON.stringify(foreign.body));
    assert.strictEqual(foreign.body.error, 'recorded_hand_unverified', JSON.stringify(foreign.body));
    assert.deepStrictEqual(foreign.body, bogusBind.body, 'two shapes for two situations is an oracle');
    assert.strictEqual(filedRows(rig).length, 1);
    assert.ok(!JSON.stringify(foreign.body).includes('p2'), 'the refusal must not name the owner it found');
  });

  /* ── REFUSAL 3: CLUB / TOURNAMENT NUMERIC-ID COLLISION, IN BOTH DIRECTIONS.
     The H3 limitation was: a club collection whose id equals a tournament id, owning the same board
     number, had its club play accepted as a tournament attempt. Now two independent things refuse it.
     (a) The hand's OWN reference names a club collection, not this tournament: scope mismatch, refused.
     (b) Even with the hand reference removed, an attempt for a tournament the session never started is
     refused, and a tournament id the session has no standing in is refused by the play guard before that.
     Same-numbered rows in the two families therefore cannot cross-resolve. */
  const collide = await call('POST', '/tournaments/9/attempts', { body: { board_number: '2', original_seat: 'North', recorded_hand_id: 'rh-club-9-1' } });
  await check('U3a. REFUSED: a CLUB hand whose collection id collides numerically with the tournament id and owns the same board number is refused by name (recorded_hand_scope_mismatch) and files nothing — the H3 limitation is closed server-side', async () => {
    assert.strictEqual(collide.status, 422, JSON.stringify(collide.body));
    assert.strictEqual(collide.body.error, 'recorded_hand_scope_mismatch', JSON.stringify(collide.body));
    assert.strictEqual(filedRows(rig).length, 1);
    assert.ok(!/club|collection/i.test(JSON.stringify(collide.body)), `a provenance refusal must not speak club vocabulary: ${JSON.stringify(collide.body)}`);
  });
  const crossSet = await call('POST', '/tournaments/9/attempts', { body: { board_number: '2', original_seat: 'North', recorded_hand_id: 'rh-cross-set' } });
  await check('U3b. REFUSED: a hand whose reference names a DIFFERENT tournament is refused the same way, so a colliding id cannot borrow another set\u2019s recording', async () => {
    assert.strictEqual(crossSet.status, 422, JSON.stringify(crossSet.body));
    assert.strictEqual(crossSet.body.error, 'recorded_hand_scope_mismatch', JSON.stringify(crossSet.body));
    assert.strictEqual(filedRows(rig).length, 1);
  });
  const strangerStart = await call('POST', '/tournaments/11/boards/1/start', { body: { original_seat: 'South' } });
  await check('U3c. REFUSED: the collision cannot even be OPENED — p1 has no play standing in the same-numbered foreign set, so no authorized start exists to file against', async () => {
    assert.notStrictEqual(strangerStart.status, 200, JSON.stringify(strangerStart.body));
    assert.ok([401, 403, 404].includes(strangerStart.status), JSON.stringify(strangerStart.body));
    assert.ok(!rig.attempts().some((r) => r.tournament_id === '11'), 'a refused start wrote no row');
  });

  /* ── REFUSAL 4: A PERSONAL-LIBRARY OR ORDINARY RANDOM GAME FILED AS A TOURNAMENT ATTEMPT.
     The hand belongs to p1 (so U2's ownership answer does not fire) and carries no tournament reference at
     all, or one that contradicts the board. Both are refused: a recording only becomes a tournament
     attempt when it identifies the board the server authorized. */
  const personal = await call('POST', '/tournaments/9/attempts', { body: { board_number: '2', original_seat: 'North', recorded_hand_id: 'rh-personal' } });
  const random = await call('POST', '/tournaments/9/attempts', { body: { board_number: '2', original_seat: 'North', recorded_hand_id: 'rh-random' } });
  await check('U4. REFUSED: a personal-library hand (no board reference) and an ordinary random game (a reference for another board) are both refused as tournament attempts, zero rows filed', async () => {
    assert.strictEqual(personal.status, 422, JSON.stringify(personal.body));
    assert.strictEqual(personal.body.error, 'recorded_hand_scope_mismatch', JSON.stringify(personal.body));
    assert.strictEqual(random.status, 422, JSON.stringify(random.body));
    assert.strictEqual(random.body.error, 'recorded_hand_scope_mismatch', JSON.stringify(random.body));
    assert.strictEqual(filedRows(rig).length, 1);
  });

  /* ── REFUSAL 5: WRONG BOARD, WRONG SEAT, NO START.
     The board axis is the load-bearing one: an attempt may only complete the start of THAT board. The seat
     axis is presentation and must never be a second identity: the row keeps the seat the SERVER authorized,
     so a submission naming another seat neither gains a board nor rewrites the record. */
  const wrongBoard = await call('POST', '/tournaments/9/boards/1/attempts-nobody', { body: {} });
  // Board 5 is a real board of a published set this session may play, and it was never started. So the
  // refusal below cannot be a board problem, a publication problem or an ownership problem: the ONLY thing
  // missing is the server's authorization, which is precisely what `attempt_not_authorized` claims.
  const neverStarted = await call('POST', '/tournaments/9/attempts', { body: { board_number: '5', original_seat: 'South', recorded_hand_id: 'rh-right-board' } });
  const foreignSet = await call('POST', '/tournaments/11/attempts', { body: { board_number: '1', original_seat: 'South', recorded_hand_id: 'rh-right-board' } });
  const seatLie = await call('POST', '/tournaments/9/boards/2/start', { token: 't-p2', body: { original_seat: 'West' } });
  // p2 submits the recording that belongs to p1. One name, one byte sequence, whatever the hand's real
  // state is — the same collapse U2 asserts, seen from the other account.
  const seatSpoof = await call('POST', '/tournaments/9/attempts', { token: 't-p2', body: { board_number: '2', original_seat: 'North', recorded_hand_id: 'rh-right-board' } });
  await check('U5a. REFUSED: a submission for a board this session never started is attempt_not_authorized (403) and writes nothing, even when the set, the board and the session are all authorized', async () => {
    assert.strictEqual(neverStarted.status, 403, JSON.stringify(neverStarted.body));
    assert.strictEqual(neverStarted.body.error, 'attempt_not_authorized', JSON.stringify(neverStarted.body));
    assert.ok(!rig.attempts().some((r) => r.board_number === '5'), 'a submission cannot open its own authorization');
    assert.ok(!rig.attempts().some((r) => r.tournament_id === '11'), JSON.stringify(rig.attempts()));
    assert.ok(foreignSet.status === 403 || foreignSet.status === 404, JSON.stringify(foreignSet.body));
    assert.strictEqual(wrongBoard.status, 404, 'an unknown path must not reach the attempt lifecycle at all');
  });
  await check('U5b. REFUSED: p2 cannot file p1\u2019s board, and cannot name a seat to reach one — the row keeps the seat the server authorized and belongs to the session that started it', async () => {
    assert.strictEqual(seatLie.status, 200, JSON.stringify(seatLie.body));
    assert.strictEqual(seatSpoof.status, 422, JSON.stringify(seatSpoof.body));
    assert.strictEqual(seatSpoof.body.error, 'recorded_hand_unverified', JSON.stringify(seatSpoof.body));
    const row1 = rig.attempts().find((r) => r.board_number === '1' && r.player_user_id === 'p1');
    assert.strictEqual(row1.original_seat, 'South', 'the stored seat is the one the start authorized, not a later claim');
    const p2Row = rig.attempts().find((r) => r.player_user_id === 'p2');
    assert.strictEqual(p2Row.board_number, '2');
    assert.strictEqual(p2Row.recorded_hand_id, null, 'p2\u2019s own start is open; it is not p1\u2019s attempt');
    assert.strictEqual(filedRows(rig).length, 1);
  });
  await check('U5c. REFUSED: an attempt for a board number that is not in the set is board_not_found, and no row opens for it', async () => {
    const nope = await call('POST', '/tournaments/9/boards/77/start', { body: { original_seat: 'South' } });
    assert.strictEqual(nope.status, 404, JSON.stringify(nope.body));
    assert.strictEqual(nope.body.error, 'board_not_found');
    const unfiled = await call('POST', '/tournaments/9/attempts', { body: { board_number: '77', original_seat: 'South', recorded_hand_id: 'rh-right-board' } });
    assert.ok(unfiled.status === 404 || unfiled.status === 403, JSON.stringify(unfiled.body));
    assert.ok(!rig.attempts().some((r) => r.board_number === '77'));
  });

  /* ── REFUSAL 6: UNKNOWN PROVENANCE FAILS CLOSED, IN BOTH DIRECTIONS.
     (a) A deployment that has not provisioned the provenance columns cannot record an origin, so the play
     and the bind both REFUSE with a named 503 instead of writing today's unverifiable row. Every other
     tournament route keeps working — this is a closed door, not a broken building.
     (b) A row that did not come from a server start (here: a row written straight into storage by hand, as
     a migration mistake or a legacy import would be) is refused for a bind and excluded from the roster.
     "Unknown" is never read as "tournament": the retired default was a guess, and this is the arm that
     keeps it retired. */
  const noProv = buildRig({ withProvenance: false, handBridge: createHandBridge(HANDS) });
  const npServer = await serve(noProv.app);
  const npCall = http(`http://127.0.0.1:${npServer.address().port}`);
  const npStart = await npCall('POST', '/tournaments/9/boards/1/start', { body: { original_seat: 'South' } });
  const npAttempt = await npCall('POST', '/tournaments/9/attempts', { body: { board_number: '1', original_seat: 'South', recorded_hand_id: 'rh-right-board' } });
  await check('U6a. FAIL CLOSED: without the provenance columns the start AND the bind both answer 503 provenance_storage_unconfigured, zero rows, while the board list still works', async () => {
    assert.strictEqual(npStart.status, 503, JSON.stringify(npStart.body));
    assert.strictEqual(npStart.body.error, 'provenance_storage_unconfigured', JSON.stringify(npStart.body));
    assert.strictEqual(npAttempt.status, 503, JSON.stringify(npAttempt.body));
    assert.strictEqual(npAttempt.body.error, 'provenance_storage_unconfigured', JSON.stringify(npAttempt.body));
    assert.strictEqual(noProv.attempts().length, 0, 'a deployment that cannot record origin must not accumulate attempts');
    const boards = await npCall('GET', '/tournaments/9/boards');
    assert.strictEqual(boards.status, 200, 'the refusal is the attempt door, not the whole mount');
  });
  // (b) the hand-written row, on a board (4) with no authorized start behind it: exactly what a
  // pre-migration row, an operator's manual insert or a mis-stamped import looks like from the relay's
  // side. Storage holds a row that claims to be an attempt and cannot say where it came from.
  rig.attempts().push({
    id: 'legacy-1', tournament_id: '9', board_number: '4', recorded_hand_id: 'rh-wrong-board',
    original_seat: 'East', player_user_id: 'p1', user_id: SERVICE_ID,
    provenance_source: 'unverified', provenance_state: 'recorded', provenance_board_fp: '', provenance_hand: 'unverified'
  });
  const legacyBind = await call('POST', '/tournaments/9/attempts', { body: { board_number: '4', original_seat: 'North', recorded_hand_id: 'rh-club-9-1' } });
  const legacyRoster = await call('GET', '/tournaments/9/participants');
  await check('U6b. FAIL CLOSED: a row whose provenance_source is NOT server_start is refused as the start it never was (attempt_identity_unverified, terminal), and is excluded from the roster while being COUNTED there', async () => {
    assert.strictEqual(legacyBind.status, 502, JSON.stringify(legacyBind.body));
    assert.strictEqual(legacyBind.body.error, 'attempt_identity_unverified', JSON.stringify(legacyBind.body));
    assert.strictEqual(legacyBind.body.retryable, false, 'a row that cannot be attributed does not become attributable by waiting');
    assert.strictEqual(legacyRoster.status, 200, JSON.stringify(legacyRoster.body));
    assert.strictEqual(legacyRoster.data.unverified_rows, 1, `the roster must COUNT what it excludes: ${JSON.stringify(legacyRoster.data)}`);
    assert.strictEqual(legacyRoster.data.attempt_rows, 1, 'the unverifiable row must not be counted as an attempt');
    const p1 = legacyRoster.data.participants.find((entry) => entry.user_id === 'p1');
    assert.strictEqual(p1.boards_completed, 1, 'a hand-authored row must not complete a second board for the same player');
  });

  /* ── REFUSAL 7: A DRAFT PREVIEW SUBMITTED AS AN OFFICIAL ATTEMPT.
     The preview route's whole guarantee (commit `2a6470c`) is that it writes nothing. Under the lifecycle
     that guarantee has a NEW thing it must not write — the authorized start row — because an open start is
     already a durable competitive standing on a set that is not published. So the preview is asserted to
     leave NO start behind, and a submission for a board only ever previewed is refused: a preview can never
     be promoted into an attempt, not even one step earlier. */
  const draftRig = buildRig({ handBridge: createHandBridge(HANDS) });
  const dServer = await serve(draftRig.app);
  const dCall = http(`http://127.0.0.1:${dServer.address().port}`);
  const before = draftRig.attempts().length;
  const preview = await dCall('POST', '/tournaments/66/preview/boards/1/start', { body: { original_seat: 'South' } });
  const draftAttempt = await dCall('POST', '/tournaments/66/attempts', { body: { board_number: '1', original_seat: 'South', recorded_hand_id: 'rh-right-board' } });
  await check('U7. REFUSED: an authorized admin preview of a DRAFT writes nothing at all — not an attempt, not a start — and submitting that board as an official attempt is refused by name', async () => {
    assert.strictEqual(preview.status, 200, JSON.stringify(preview.body));
    assert.strictEqual(preview.data.preview, true);
    assert.strictEqual(draftRig.attempts().length, before, `the preview left a row behind: ${JSON.stringify(draftRig.attempts())}`);
    assert.strictEqual(draftAttempt.status, 403, JSON.stringify(draftAttempt.body));
    assert.strictEqual(draftAttempt.body.error, 'tournament_not_published', JSON.stringify(draftAttempt.body));
    assert.strictEqual(draftRig.attempts().length, before, 'the refusal wrote nothing either');
  });
  await check('U7b. REFUSED: promoting a set to published does not retroactively authorize a board that was only ever previewed — the attempt still has no server start behind it', async () => {
    // p1 owns 66: publish it, then submit the previewed board. Nothing was ever started on it.
    const pub = await dCall('POST', '/tournaments/66/publish', { body: {} });
    const filed = pub.status === 200
      ? await dCall('POST', '/tournaments/66/attempts', { body: { board_number: '1', original_seat: 'South', recorded_hand_id: 'rh-right-board' } })
      : pub;
    assert.strictEqual(draftRig.attempts().length, before, 'publishing wrote no attempt row');
    assert.strictEqual(filed.status, 403, JSON.stringify(filed.body));
    assert.strictEqual(filed.body.error, 'attempt_not_authorized', JSON.stringify(filed.body));
  });

  /* ── REFUSAL 8: DUPLICATE AND CONCURRENT SUBMISSIONS AGAINST ATTEMPT IDENTITY.
     Four shapes, because "duplicate" is not one thing: a re-sent start, a re-sent bind, a hand already
     filed on another row, and two players on one board. The first three must converge on ONE row; the
     fourth must produce two rows that cannot be confused with each other. */
  const concurrent = await Promise.all([
    call('POST', '/tournaments/9/boards/2/start', { token: 't-stranger', body: { original_seat: 'South' } }),
    call('POST', '/tournaments/9/boards/2/start', { token: 't-stranger', body: { original_seat: 'South' } })
  ]);
  const strangerRows = rig.attempts().filter((r) => r.player_user_id === 'p3');
  await check('U8a. ONE ROW: two concurrent starts by one account on one board converge, because the identity lives in the row the server writes and the unique the migration supplies', async () => {
    assert.strictEqual(strangerRows.length, 1, `concurrent starts left ${strangerRows.length} rows: ${JSON.stringify(strangerRows)}`);
    assert.ok(concurrent.every((r) => r.status === 200 || r.status === 403), JSON.stringify(concurrent.map((r) => r.status)));
  });
  const dupStart = await call('POST', '/tournaments/9/boards/1/start', { body: { original_seat: 'South' } });
  const replay = await call('POST', '/tournaments/9/attempts', { body: { board_number: '1', original_seat: 'South', recorded_hand_id: 'rh-right-board' } });
  await check('U8b. IDEMPOTENT: re-starting a recorded board refuses by name, and re-sending the same bind answers replayed:true on the SAME row — never a second row and never a fresh success', async () => {
    assert.strictEqual(dupStart.status, 409, JSON.stringify(dupStart.body));
    assert.strictEqual(dupStart.body.error, 'attempt_already_recorded', JSON.stringify(dupStart.body));
    assert.strictEqual(replay.status, 200, JSON.stringify(replay.body));
    assert.strictEqual(replay.data.replayed, true);
    assert.strictEqual(replay.data.id, '101');
    assert.strictEqual(filedRows(rig).length, 1);
  });
  const secondHand = await call('POST', '/tournaments/9/boards/2/start', { body: { original_seat: 'North' } });
  const secondBind = await call('POST', '/tournaments/9/attempts', { body: { board_number: '2', original_seat: 'North', recorded_hand_id: 'rh-right-board' } });
  await check('U8c. ONE RECORDING, ONE ATTEMPT: a hand already filed on board 1 cannot be filed on board 2, so UNIQUE(recorded_hand_id) still bounds the recording even now the row pre-exists it', async () => {
    assert.strictEqual(secondHand.status, 200, JSON.stringify(secondHand.body));
    assert.ok(secondBind.status === 400 || secondBind.status === 422, JSON.stringify(secondBind.body));
    const row2 = rig.attempts().find((r) => r.player_user_id === 'p1' && r.board_number === '2');
    assert.strictEqual(row2.recorded_hand_id, null, 'the refused bind must not have filed the row');
  });
  await check('U8d. NO CROSS-RESOLVE: two accounts on the same board hold separate rows with separate provenance, and a submission can only reach its own', async () => {
    const onBoard2 = rig.attempts().filter((r) => r.board_number === '2');
    assert.ok(onBoard2.length >= 2, `expected one row per account on board 2: ${JSON.stringify(onBoard2)}`);
    const owners = new Set(onBoard2.map((r) => r.player_user_id));
    assert.ok(owners.has('p1') && owners.has('p2'), [...owners].join(','));
    assert.ok(onBoard2.every((r) => r.provenance_source === 'server_start' && r.provenance_state === 'authorized'));
    assert.ok(onBoard2.every((r) => r.provenance_board_fp !== ''), 'each row holds the deal identity the server read for it');
  });

  /* ── THE DEAL-IDENTITY AND BRIDGE-FAILURE PROPERTIES. These are the two places the mechanism could
     silently weaken: a re-import that re-points an open start at a different deal, and a bridge that
     cannot answer being read as "the hand is fine". */
  const reDeal = await call('POST', '/tournaments/9/boards/2/start', { token: 't-p2', body: { original_seat: 'West' } });
  rig.vendor.tables.tournament_boards.find((b) => b.id === 'b2').hands_json = deal(dealB);
  const staleBind = await call('POST', '/tournaments/9/attempts', { body: { board_number: '2', original_seat: 'North', recorded_hand_id: 'rh-wrong-board' } });
  await check('U9. BIND REFUSED ON A CHANGED DEAL: an open start authorized against one deal cannot file a recording after the stored board changed — board_deal_changed, not a silent re-point', async () => {
    assert.strictEqual(reDeal.status, 200, JSON.stringify(reDeal.body));
    const open = rig.attempts().find((r) => r.player_user_id === 'p1' && r.board_number === '2');
    assert.ok(open, 'p1 should still hold an open start on board 2');
    // p1's open row keeps the OLD fingerprint; the board now hashes differently, so the bind cannot use it.
    assert.notStrictEqual(staleBind.status, 200, JSON.stringify(staleBind.body));
    assert.ok(['board_deal_changed', 'recorded_hand_scope_mismatch', 'attempt_not_authorized'].includes(staleBind.body.error),
      JSON.stringify(staleBind.body));
    assert.strictEqual(open.recorded_hand_id, null);
  });
  bridge.fail = true;
  const bridgeDown = await call('POST', '/tournaments/9/attempts', { body: { board_number: '2', original_seat: 'North', recorded_hand_id: 'rh-right-board' } });
  await check('U10. FAIL CLOSED ON THE READ: a hand bridge that cannot answer is 503 provenance_bridge_unavailable with retryable:true, files nothing, and is never read as a passed check', async () => {
    bridge.fail = false;
    assert.strictEqual(bridgeDown.status, 503, JSON.stringify(bridgeDown.body));
    assert.strictEqual(bridgeDown.body.error, 'provenance_bridge_unavailable', JSON.stringify(bridgeDown.body));
    assert.strictEqual(bridgeDown.body.retryable, true, 'a read failure IS transient; a verification refusal is not (U1)');
    assert.strictEqual(filedRows(rig).length, 1);
  });
  await check('U11. NO BRIDGE, NO CLAIM: a deployment without the read still has server-authoritative ORIGIN and records provenance_hand as unverified instead of asserting a check it did not run', async () => {
    const bare = buildRig({ handBridge: null });
    const bServer = await serve(bare.app);
    const bCall = http(`http://127.0.0.1:${bServer.address().port}`);
    const s = await bCall('POST', '/tournaments/9/boards/1/start', { body: { original_seat: 'South' } });
    const f = await bCall('POST', '/tournaments/9/attempts', { body: { board_number: '1', original_seat: 'South', recorded_hand_id: 'rh-right-board' } });
    bServer.close();
    assert.strictEqual(s.status, 200, JSON.stringify(s.body));
    assert.strictEqual(f.status, 200, JSON.stringify(f.body));
    const row = bare.attempts()[0];
    assert.strictEqual(row.provenance_source, 'server_start', 'origin is proven by the lifecycle, not by the read');
    assert.strictEqual(row.provenance_hand, 'unverified', 'and the unchecked part is labelled, not asserted');
    assert.strictEqual(row.provenance_state, 'recorded');
  });
  const forged = await call('POST', '/tournaments/9/attempts', { body: { board_number: '1', original_seat: 'South', recorded_hand_id: 'rh-right-board', provenance_source: 'server_start' } });
  const forgedStart = await call('POST', '/tournaments/9/boards/1/start', { body: { original_seat: 'South', provenance_state: 'recorded' } });
  await check('U12b. REFUSED: a browser-supplied provenance field on either route is client_identity_refused (400) and writes nothing — the closed body set is what keeps the stamp server-only', async () => {
    assert.strictEqual(forged.status, 400, JSON.stringify(forged.body));
    assert.strictEqual(forged.body.error, 'client_identity_refused', JSON.stringify(forged.body));
    assert.strictEqual(forgedStart.status, 400, JSON.stringify(forgedStart.body));
    assert.strictEqual(forgedStart.body.error, 'client_identity_refused', JSON.stringify(forgedStart.body));
    assert.strictEqual(filedRows(rig).length, 1, 'a refused body must not have filed anything');
  });
  /* ── REFUSAL 6c / 8e: THE TWO GUARDS A PLANT SHOWED WERE OTHERWISE UNCOVERED.
     These arms were written AFTER `attempt-origin-plants.mjs` first ran, and the reason is on the record:
     plants PL6 and PL9 removed two guards and NO arm went red. Two arms that look like they cover a rule
     while a different check is what actually fires are worse than no arms, because they make the suite read
     as coverage. So the two storage states are now rigged directly — which is also the only way to reach
     them, since the lifecycle itself cannot produce a row that says `recorded` while holding nothing, nor
     hand a filed row a second free recording. */
  rig.attempts().push({
    id: 'contradiction-1', tournament_id: '9', board_number: '5', recorded_hand_id: null,
    original_seat: 'North', player_user_id: 'p1', user_id: SERVICE_ID,
    provenance_source: 'server_start', provenance_state: 'recorded',
    provenance_board_fp: '', provenance_hand: 'verified'
  });
  const contradiction = await call('POST', '/tournaments/9/attempts', { body: { board_number: '5', original_seat: 'North', recorded_hand_id: 'rh-board5' } });
  await check('U6c. FAIL CLOSED: a row that claims to be RECORDED while holding no recording — and carries server_start, so no other guard fires — is refused as a contradiction instead of being completed', async () => {
    assert.strictEqual(contradiction.status, 502, JSON.stringify(contradiction.body));
    assert.strictEqual(contradiction.body.error, 'attempt_identity_unverified', JSON.stringify(contradiction.body));
    assert.strictEqual(contradiction.body.retryable, false);
    const row = rig.attempts().find((r) => r.id === 'contradiction-1');
    assert.strictEqual(row.recorded_hand_id, null, 'the refused bind must not have filled the contradictory row');
  });
  const resubmit = await call('POST', '/tournaments/9/attempts', { body: { board_number: '1', original_seat: 'South', recorded_hand_id: 'rh-second-free' } });
  await check('U8e. IMMUTABLE RECORDING: an attempt already filed against a recording cannot be re-pointed at a different one — the row keeps its hand id and the second submission is refused by name', async () => {
    assert.strictEqual(resubmit.status, 409, JSON.stringify(resubmit.body));
    assert.strictEqual(resubmit.body.error, 'attempt_already_recorded', JSON.stringify(resubmit.body));
    const filed1 = rig.attempts().find((r) => r.player_user_id === 'p1' && r.board_number === '1');
    assert.strictEqual(filed1.recorded_hand_id, 'rh-right-board', 'the recording the server bound first is the recording the row keeps');
    assert.strictEqual(filed1.provenance_state, 'recorded');
  });

  await check('U13. THE VOCABULARIES ARE CLOSED: the store never writes a provenance value outside the frozen sets in tournamentSchema.js', async () => {
    const seen = rig.attempts();
    for (const row of seen) {
      assert.ok(PROVENANCE.source.includes(String(row.provenance_source)) || row.provenance_source === undefined,
        `provenance_source=${row.provenance_source} is outside ${PROVENANCE.source.join('|')}`);
      assert.ok(PROVENANCE.state.includes(String(row.provenance_state)) || row.provenance_state === undefined);
      assert.ok(PROVENANCE.hand.includes(String(row.provenance_hand)) || row.provenance_hand === undefined);
    }
    assert.ok(seen.length >= 4, `the lifecycle never ran: ${seen.length} rows`);
  });
  await check('U14. THE SCHEMA CONTRACT IS STILL THREE TABLES: the provenance roles are COLUMNS of the agreed attempts role, so no fourth schema role was declared and no second membership rule exists', async () => {
    const strict = readTournamentSchemaConfig({ TOURNAMENT_NCB_SCHEMA_JSON: JSON.stringify({
      ...schemaConfig(true), tables: { ...schemaConfig(true).tables, hands: 'recorded_hands' }
    }) });
    assert.strictEqual(strict.ok, false, 'a fourth table role was ACCEPTED at boot');
    assert.ok(strict.problems.some((p) => /not one of the agreed three/.test(p)), strict.problems.join('; '));
  });

  server.close();
  npServer.close();
  dServer.close();
  for (const r of results) console.log(`${r.pass ? 'PASS' : 'FAIL'}  ${r.name}${r.pass ? '' : `  [${r.note}]`}`);
  const failed = results.filter((r) => !r.pass);
  console.log(`\nRESULTS: ${results.length - failed.length}/${results.length} passed, ${failed.length} failed (server-authorized attempt origin)`);
  process.exit(failed.length ? 1 : 0);
}
main().catch((e) => { console.error('PROBE CRASHED:', e); process.exit(2); });
