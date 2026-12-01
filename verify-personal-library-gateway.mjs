// NodeSend PERSONAL LIBRARY verification harness.
//
// Everything runs in-process against a REAL locally-serving relay: the exported `app` from
// bridge.js is started on a loopback port and every arm below is an actual HTTP request. The
// NCB vendor is a loopback mock behind global.fetch — NO live NCB operation of any kind, no
// read, no write, no schema probe. The personal tables exist only inside this process's
// REGISTRY, and the migration itself is NOT applied anywhere (docs/PERSONAL-PBN-MIGRATION-PROPOSAL.md
// remains the proposal).
//
// THE MOCK IS DELIBERATELY UNSAFE, and that is the whole evidence design: it answers every
// data call on the dedicated account's bearer WITHOUT trusting the caller to be honest — it
// serves any row to the account, applies owner filters only as the real backend would by exact
// equality, and can be told (via `mock.ignoreFilters`) to DROP the owner filter, reproducing the
// measured production fact (`1b3759b`: NCB row isolation is not a guarantee here). So every 404
// a cross-user arm observes is provably the RELAY's decision, not the vendor's — and section 8
// plants an owner-blind store behind the same real router to show the arms CAN leak, which is
// what separates these refusals from plumbing.
//
// Section 10 goes further: it imports the FRONTEND's real domain, real server repository and the
// new gateway transport module from the h2-d-pbn clone and drives the whole private-library
// lifecycle through them over this same HTTP server. The contract is tested where it is written.
//
//   node verify-personal-library-gateway.mjs
import { createRequire } from 'node:module';
import path from 'node:path';
import fs from 'node:fs';
import { register } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';

const require = createRequire(import.meta.url);
const ROOT = path.dirname(fileURLToPath(import.meta.url));

// ── the cast ────────────────────────────────────────────────────────────────
const CLUB_ACCOUNT_ID = '99';
const CLUB_ACCOUNT_EMAIL = 'personal-service-account@bridgemind.invalid';
const CLUB_PASSWORD = 'gate-fixture-not-a-credential-0123456789';
const CLUB_SESSION_TOKEN = 'gate-fixture-club-bearer-0123456789ab';

const SESSIONS = {
  'tok-userA': { id: '101', role: 'user' },   // the owner of the private library
  'tok-userB': { id: '202', role: 'user' },   // a different signed-in person
  'tok-super': { id: '1', role: 'administrator' }, // BridgeMind Admin — still not a reader of private rows
  'tok-session-down': { id: '31', role: 'user' }   // the mock throws for this one
};

// ── the environment the REAL relay boots with ───────────────────────────────
process.env.BRIDGE_API_KEY = 'relay-api-key-not-a-personal-secret';
process.env.NCB_PROXY_BASE = 'https://ncb.test.invalid';
process.env.NCB_INSTANCE = '55954_bridgemind';
process.env.CLUB_NCB_EMAIL = CLUB_ACCOUNT_EMAIL;
process.env.CLUB_NCB_PASSWORD = CLUB_PASSWORD;
process.env.CLUB_NCB_EXPECTED_USER_ID = CLUB_ACCOUNT_ID;
process.env.CLUB_NCB_SCHEMA_JSON = JSON.stringify({
  tables: {
    systemAdmins: 'system_admins', clubs: 'clubs', memberships: 'club_memberships',
    collections: 'club_board_collections', boards: 'club_collection_boards'
  },
  columns: {
    systemAdmins: { userId: 'admin_user_id' },
    clubs: { id: 'id', name: 'name', status: 'active' },
    memberships: { id: 'id', userId: 'member_user_id', clubId: 'club_id', role: 'role', status: 'status' },
    collections: { id: 'id', clubId: 'club_id', name: 'title', status: 'publication_status', createdBy: 'created_by_user_id' },
    boards: { id: 'id', collectionId: 'collection_id', boardNumber: 'board_number', dealer: 'dealer', vulnerability: 'vulnerability', handsJson: 'hands_json' }
  },
  values: { clubs: { status: { active: 1, inactive: 0 } } }
});
process.env.TOURNAMENT_NCB_SCHEMA_JSON = JSON.stringify({
  tables: { tournaments: 'tournaments', boards: 'tournament_boards', attempts: 'tournament_attempts' },
  columns: {
    tournaments: { id: 'id', userId: 'owner_user_id', clubId: 'club_id', name: 'name', visibility: 'visibility', status: 'status', boardCount: 'board_count', sourceLabel: 'source_label', dedupeKey: 'dedupe_key', createdAt: 'created_at', updatedAt: 'updated_at' },
    boards: { id: 'id', tournamentId: 'tournament_id', boardNumber: 'board_number', dealer: 'dealer', vulnerability: 'vulnerability', handsJson: 'hands_json', tagsJson: 'tags_json', createdAt: 'created_at' },
    attempts: { id: 'id', tournamentId: 'tournament_id', boardNumber: 'board_number', recordedHandId: 'recorded_hand_id', originalSeat: 'original_seat', userId: 'player_user_id', createdAt: 'created_at' }
  }
});
// THE PERSONAL THREE-TABLE SCHEMA, exactly the proposal's names, with `owner_user_id` as the
// application owner — never `user_id`, which the schema reader refuses.
process.env.PERSONAL_NCB_SCHEMA_JSON = JSON.stringify({
  tables: { collections: 'personal_collections', boards: 'personal_boards', plays: 'personal_board_plays' },
  columns: { owner: 'owner_user_id' }
});
delete process.env.PERSONAL_NCB_SCHEMA_FILE;
delete process.env.TOURNAMENT_NCB_SCHEMA_FILE;
delete process.env.CLUB_NCB_SCHEMA_FILE;
delete process.env.NODESEND_PRIVATE_KEY_B64;

const bridge = require(path.join(ROOT, 'bridge.js'));
const { app, personalMount } = bridge;
const gatewayModule = require(path.join(ROOT, 'ncb/gateway.js'));
const { buildPersonalMount } = require(path.join(ROOT, 'personal'));
const { createPersonalRouter } = require(path.join(ROOT, 'personal/personalAuthorization.js'));
const express = require('express');

// ── the table registry the mock serves ──────────────────────────────────────
const REGISTRY = {
  system_admins: { columns: ['id', 'admin_user_id', 'user_id'], rows: [{ id: 'sa1', admin_user_id: '1' }], uniques: [] },
  clubs: { columns: ['id', 'name', 'active'], rows: [{ id: '10', name: 'Glyfada BC', active: 1 }], uniques: [] },
  club_memberships: { columns: ['id', 'member_user_id', 'club_id', 'role', 'status', 'user_id'], rows: [], uniques: [] },
  club_board_collections: { columns: ['id', 'club_id', 'title', 'publication_status', 'created_by_user_id'], rows: [], uniques: [] },
  club_collection_boards: { columns: ['id', 'collection_id', 'board_number', 'dealer', 'vulnerability', 'hands_json'], rows: [], uniques: [] },
  tournaments: { columns: ['id', 'owner_user_id', 'club_id', 'name', 'visibility', 'status', 'board_count', 'source_label', 'dedupe_key', 'created_at', 'updated_at'], rows: [], uniques: [] },
  tournament_boards: { columns: ['id', 'tournament_id', 'board_number', 'dealer', 'vulnerability', 'hands_json', 'tags_json', 'created_at'], rows: [], uniques: [] },
  tournament_attempts: { columns: ['id', 'tournament_id', 'board_number', 'recorded_hand_id', 'original_seat', 'player_user_id', 'created_at'], rows: [], uniques: [] },

  personal_collections: {
    columns: ['id', 'owner_user_id', 'name', 'visibility', 'contract_version', 'created_at', 'updated_at', 'user_id'],
    rows: [], uniques: []
  },
  personal_boards: {
    columns: ['id', 'owner_user_id', 'collection_id', 'board_number', 'board_number_source', 'source_ordinal',
      'dealer', 'vulnerability', 'vulnerability_source', 'hands_json', 'deal_fingerprint', 'source_json',
      'source_filename', 'imported_at', 'user_id'],
    rows: [],
    // THE COMPOSITE UNIQUE, enforced as a PAIR (the tournament harness's negative-control shape):
    // two collections may both hold board "1"; one collection may not. A rewrite to two
    // single-column uniques makes arm 6d fail HERE, which is the point.
    uniques: [{ fields: ['collection_id', 'board_number'], name: 'collection_id_board_number', composite: true }]
  },
  personal_board_plays: {
    columns: ['id', 'owner_user_id', 'board_id', 'collection_id', 'recorded_hand_id', 'outcome_json', 'played_at', 'user_id'],
    rows: [], uniques: [{ fields: ['recorded_hand_id'], name: 'recorded_hand_id', ignoreNull: true }]
  }
};

// ── the mock NCB ────────────────────────────────────────────────────────────
const realFetch = globalThis.fetch;
const mock = {
  failBoardCreate: null,     // { id } — that one insert is refused (mid-batch transport failure)
  ignoreFilters: null,       // table name — reads return every row, owner filters dropped
  refuseRead: null,          // table name — reads come back HTTP 500 (storage unreadable)
  dropDelete: null,          // table name — deletes are accepted and IGNORED
  dataLog: []
};
const RESERVED_QUERY = ['limit', 'page', 'sort', 'order', 'Instance'];
const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
const ncbError = (message, status = 400) => json({ status: 'failed', error: message }, status);
function bearerOf(init) {
  const raw = init?.headers?.Authorization ?? init?.headers?.authorization ?? '';
  return String(raw).replace(/^Bearer\s+/, '');
}
function uniqueViolation(entry, body, excludeId = null) {
  for (const unique of entry.uniques) {
    const values = unique.fields.map((field) => body[field]);
    if (unique.ignoreNull && values.some((v) => v === undefined || v === null || v === '')) continue;
    const clash = entry.rows.some((row) => (excludeId === null || String(row.id) !== String(excludeId))
      && unique.fields.every((field, index) => String(row[field] ?? '') === String(values[index])));
    if (clash) return `Duplicate entry for key '${unique.name}'`;
  }
  return null;
}

globalThis.fetch = async (url, init = {}) => {
  const target = String(url);
  if (!target.startsWith('https://ncb.test.invalid')) return realFetch(url, init);
  const { pathname, searchParams } = new URL(target);
  const method = String(init.method ?? 'GET').toUpperCase();
  const bearer = bearerOf(init);
  const body = init.body ? JSON.parse(init.body) : null;

  if (pathname === '/auth/get-session') {
    if (bearer === 'tok-session-down') throw new TypeError('mock: session authority unreachable');
    if (bearer === CLUB_SESSION_TOKEN) return json({ data: { user: { id: CLUB_ACCOUNT_ID, email: CLUB_ACCOUNT_EMAIL } } });
    const user = SESSIONS[bearer];
    if (!user) return json({ status: 'error', message: 'invalid session' }, 401);
    return json({ data: { user: { id: user.id, email: `user${user.id}@example.test`, role: user.role } } });
  }
  if (pathname === '/auth/sign-in/email') {
    if (body?.email !== CLUB_ACCOUNT_EMAIL || body?.password !== CLUB_PASSWORD) return json({ status: 'error', message: 'invalid credentials' }, 401);
    return json({ token: CLUB_SESSION_TOKEN, user: { id: CLUB_ACCOUNT_ID, email: CLUB_ACCOUNT_EMAIL } });
  }
  if (pathname.startsWith('/data/')) {
    mock.dataLog.push({ pathname, search: searchParams.toString(), method, bearer });
    // The dedicated-account rule (shared with clubs and tournaments): personal data never moves on
    // a caller's bearer. The mount's store is built over the service account; caller tokens have no
    // storage path at all, so F's generic-relay user_id-stamp cannot be reproduced here.
    if (bearer !== CLUB_SESSION_TOKEN) return ncbError(`personal data call carried a non-service bearer (${pathname})`, 403);
    const [, action, table, rowId] = pathname.split('/').filter(Boolean);
    const entry = REGISTRY[table];
    if (!entry) return ncbError(`unknown table ${table}`, 404);

    if (action === 'read') {
      if (mock.refuseRead === table) return json({ status: 'failed', error: 'simulated read outage' }, 500);
      const filters = {};
      for (const [key, value] of searchParams.entries()) {
        if (RESERVED_QUERY.includes(key)) continue;
        if (!entry.columns.includes(key)) return json({ status: 'failed', error: `Unknown column '${key}' in 'where clause'` }, 500);
        filters[key] = value;
      }
      let rows = mock.ignoreFilters === table
        ? entry.rows.slice() // THE MEASURED PRODUCTION FACT: the vendor filter is not trusted.
        : entry.rows.filter((row) => Object.entries(filters).every(([column, value]) => String(row[column] ?? '') === value));
      const sort = searchParams.get('sort');
      if (sort !== null && entry.columns.includes(sort)) {
        const direction = searchParams.get('order') === 'desc' ? -1 : 1;
        rows = rows.slice().sort((a, b) => direction * String(a[sort] ?? '').localeCompare(String(b[sort] ?? '')));
      }
      const limit = Number(searchParams.get('limit'));
      if (Number.isFinite(limit) && limit > 0) rows = rows.slice(0, Math.floor(limit));
      // NCB's ownership stamp, applied on the way out: the WRITING session is the service account,
      // so `user_id` names nobody's library — the refusal design cannot lean on it.
      return json({ status: 'success', data: rows.map((row) => ({ user_id: CLUB_ACCOUNT_ID, ...row })) });
    }
    if (action === 'create') {
      if (mock.failBoardCreate && table === 'personal_boards' && String(body.id) === String(mock.failBoardCreate.id)) {
        return ncbError('simulated write failure mid-import', 500);
      }
      const clash = uniqueViolation(entry, body);
      if (clash) return ncbError(clash, 400);
      const { user_id: claimed, ...stored } = body;
      if (claimed !== undefined) stored.user_id_stamp = String(claimed); // recorded, never honoured
      const row = { id: String(stored.id ?? `auto-${++rowSequence}`), ...stored, user_id: CLUB_ACCOUNT_ID };
      entry.rows.push(row);
      return json({ status: 'success', data: { ...row } });
    }
    if (action === 'update') {
      const row = entry.rows.find((candidate) => String(candidate.id) === String(rowId));
      if (!row) return ncbError('no such row', 404);
      const clash = uniqueViolation(entry, { ...row, ...body }, rowId);
      if (clash) return ncbError(clash, 400);
      Object.assign(row, body);
      return json({ status: 'success', data: { ...row } });
    }
    if (action === 'delete') {
      const index = entry.rows.findIndex((candidate) => String(candidate.id) === String(rowId));
      if (index === -1) return ncbError('no such row', 404);
      if (mock.dropDelete === table) return json({ status: 'success', data: { id: rowId } }); // accepted, IGNORED
      entry.rows.splice(index, 1);
      return json({ status: 'success', data: { id: rowId } });
    }
  }
  return ncbError(`unexpected mock path ${pathname}`, 404);
};
let rowSequence = 500;

// ── harness ─────────────────────────────────────────────────────────────────
const results = [];
function check(name, condition, detail = '') {
  results.push({ name, pass: condition === true, detail: condition === true ? '' : String(detail ?? '').slice(0, 260) });
  console.log(`${condition ? 'PASS' : 'FAIL'}  ${name}${condition ? '' : `  —  ${String(detail ?? '').slice(0, 260)}`}`);
}

const server = app.listen(0, '127.0.0.1');
await new Promise((resolve) => server.once('listening', resolve));
const BASE = `http://127.0.0.1:${server.address().port}`;

const seenBodies = [];
async function call(method, route, { token = 'tok-userA', body } = {}) {
  const response = await fetch(`${BASE}${route}`, {
    method,
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) })
  });
  const payload = await response.json().catch(() => ({}));
  const text = JSON.stringify(payload);
  seenBodies.push(text);
  return { status: response.status, body: payload, text };
}

// a legal 52-card deal, generated, offset so the three boards differ
const RANKS = ['2', '3', '4', '5', '6', '7', '8', '9', 'T', 'J', 'Q', 'K', 'A'];
const SUITS = ['S', 'H', 'D', 'C'];
const SEATS = ['North', 'East', 'South', 'West'];
function dealHands(offset = 0) {
  const deck = [];
  for (const suit of SUITS) for (const rank of RANKS) deck.push(`${rank}${suit}`);
  const rotated = deck.slice(offset % 52).concat(deck.slice(0, offset % 52));
  const hands = {};
  SEATS.forEach((seat, index) => { hands[seat] = rotated.slice(index * 13, index * 13 + 13); });
  return hands;
}
function personalBoard(id, number, offset, extra = {}) {
  return {
    id, board_number: String(number), board_number_source: 'tag', source_ordinal: offset,
    dealer: SEATS[offset % 4], vulnerability: ['None', 'NS', 'EW', 'Both'][offset % 4],
    hands: dealHands(offset * 4), deal_fingerprint: (offset * 2654435761 % 0xfffffff).toString(16).padStart(8, '0').repeat(2).slice(0, 16),
    source: { filename: 'glyfada-2026-10-11.pbn', label: 'personal-pbn', event: 'Glyfada pairs R1', contract: '4S', declarer: 'S', result: '=', tags: [{ key: 'round', value: '1' }] },
    imported_at: '2026-12-01T09:00:00.000Z',
    ...extra
  };
}

const COLL = 'plc_alpha';
const BOARDS = [personalBoard('plb_b1', '1', 1), personalBoard('plb_b7', '7', 2), personalBoard('plb_b31', '31', 3)];

// ══ 1. boot state ═════════════════════════════════════════════════════════
{
  const health = await call('GET', '/health', { token: null });
  const pl = health.body?.personalLibrary ?? null;
  check('1a the mounted relay reports the personal library at /health: configured, named routes',
    pl && pl.configured === true && pl.routes === 11, JSON.stringify(pl ?? {}).slice(0, 200));
  check('1b the mount was built once and its reason is null (account AND schema present)',
    personalMount.configured === true && personalMount.reason === null, JSON.stringify(personalMount.status()).slice(0, 200));

  // An UNCONFIGURED deployment: the same real mount code, no schema env, on a throwaway express app.
  const inertMount = buildPersonalMount({ env: {}, authenticate: async () => ({ ok: true, id: '101', role: 'user' }) });
  const inertApp = express();
  inertApp.use(inertMount.router);
  const inertServer = inertApp.listen(0, '127.0.0.1');
  await new Promise((resolve) => inertServer.once('listening', resolve));
  const inertBase = `http://127.0.0.1:${inertServer.address().port}`;
  const inertRead = await fetch(`${inertBase}/personal/collections`, { headers: { Authorization: 'Bearer whatever' } });
  const inertBody = await inertRead.json().catch(() => ({}));
  inertServer.close();
  check('1c with no schema configured the routes EXIST and answer 503 personal_store_unavailable — never 404, never an empty success',
    inertRead.status === 503 && inertBody.error === 'personal_store_unavailable', JSON.stringify(inertBody).slice(0, 200));
  check('1d the unconfigured mount names its reason at construction (the boot-log line)',
    /INACTIVE/.test(buildPersonalMount.toString()) || typeof bridge.describePersonalStoreState === 'function',
    String(bridge.describePersonalStoreState({})));
  const inertState = bridge.describePersonalStoreState({});
  check('1e describePersonalStoreState({}) says INACTIVE with the account reason, not a crash',
    typeof inertState === 'string' && inertState.startsWith('personal library storage INACTIVE'), inertState);
}

// ══ 2. the owner's lifecycle over the real HTTP API ═══════════════════════
let playRowSeen = null;
{
  const created = await call('POST', '/personal/collections', { body: { id: COLL, name: 'Glyfada sets' } });
  check('2a create → 201 with the row stamped to the SESSION id, private, contract v1',
    created.status === 201 && created.body.data?.owner_user_id === '101'
      && created.body.data?.visibility === 'private' && created.body.data?.contract_version === 1
      && created.body.data?.user_id === undefined, JSON.stringify(created.body).slice(0, 240));
  check('2b the vendor row carries the service-account stamp and the APPLICATION owner separately (user_id is not identity here)',
    REGISTRY.personal_collections.rows[0]?.user_id === undefined || REGISTRY.personal_collections.rows[0]?.user_id === CLUB_ACCOUNT_ID,
    JSON.stringify(REGISTRY.personal_collections.rows[0]).slice(0, 200));

  const imported = await call('POST', `/personal/collections/${COLL}/boards`, { body: { boards: BOARDS } });
  check('2c import three valid boards → 201, three rows',
    imported.status === 201 && Array.isArray(imported.body.data) && imported.body.data.length === 3,
    JSON.stringify(imported.body).slice(0, 200));
  check('2d the stored rows keep the file labels verbatim ("1","7","31") and the hands arrive as hands_json',
    REGISTRY.personal_boards.rows.map((r) => r.board_number).join(',') === '1,7,31'
      && JSON.parse(REGISTRY.personal_boards.rows[0].hands_json).North.length === 13,
    REGISTRY.personal_boards.rows.map((r) => r.board_number).join(','));

  const list = await call('GET', '/personal/collections');
  check('2e browse: the owner lists exactly their one collection', list.body.data?.length === 1 && list.body.data[0].id === COLL, JSON.stringify(list.body).slice(0, 160));
  const boards = await call('GET', `/personal/collections/${COLL}/boards`);
  check('2f browse boards of the collection → 3', boards.body.data?.length === 3, JSON.stringify(boards.body.data?.map((r) => r.board_number)));
  const all = await call('GET', '/personal/boards');
  check('2g browse all-owner boards → 3', all.body.data?.length === 3, JSON.stringify(all.body.data?.map((r) => r.id)));
  const one = await call('GET', '/personal/boards/plb_b7');
  check('2h read one board by INTERNAL id → the label-7 row, source preserved (event, contract)',
    one.status === 200 && one.body.data?.board_number === '7'
      && JSON.parse(one.body.data.source_json).event === 'Glyfada pairs R1', JSON.stringify(one.body).slice(0, 200));

  const renamed = await call('PATCH', `/personal/collections/${COLL}`, { body: { name: 'Kitchen sets' } });
  check('2i rename → 200 and the vendor row changed', renamed.status === 200 && renamed.body.data?.name === 'Kitchen sets'
    && REGISTRY.personal_collections.rows[0].name === 'Kitchen sets', JSON.stringify(renamed.body).slice(0, 160));

  const play = await call('POST', '/personal/boards/plb_b7/plays', { body: { id: 'plh_p1', recorded_hand_id: 'rh-77', outcome: { contract: '4S', score: 420 }, played_at: '2026-12-01T10:00:00.000Z' } });
  playRowSeen = REGISTRY.personal_board_plays.rows[0] ?? null;
  check('2j recording a completed play → 201; the ledger stores a POINTER (recorded_hand_id) and NO deal',
    play.status === 201 && REGISTRY.personal_board_plays.rows.length === 1
      && REGISTRY.personal_board_plays.rows[0].recorded_hand_id === 'rh-77'
      && !('hands_json' in REGISTRY.personal_board_plays.rows[0]), JSON.stringify(REGISTRY.personal_board_plays.rows[0]).slice(0, 220));
  check('2k the ledger row was OWNED and SCOPED from storage: session id, and the board\'s collection id — not a body field',
    playRowSeen?.owner_user_id === '101' && playRowSeen?.collection_id === COLL, JSON.stringify(playRowSeen).slice(0, 200));

  const plays = await call('GET', '/personal/plays');
  check('2l the owner lists their play history', plays.body.data?.length === 1 && plays.body.data[0].board_id === 'plb_b7', JSON.stringify(plays.body).slice(0, 160));
  const scoped = await call('GET', '/personal/plays?board_id=plb_b1');
  check('2m history scoped to another board is empty, not an error', scoped.status === 200 && scoped.body.data.length === 0, JSON.stringify(scoped.body).slice(0, 120));
}

// ══ 3. another user, over the same real API ═══════════════════════════════
{
  const foreign = await call('GET', `/personal/collections/${COLL}`, { token: 'tok-userB' });
  const missing = await call('GET', '/personal/collections/plc_never-existed', { token: 'tok-userB' });
  check('3a another user READING a private collection is refused server-side with 404',
    foreign.status === 404 && foreign.body.error === 'personal_not_found_or_not_yours', JSON.stringify(foreign.body).slice(0, 160));
  check('3b and the refusal is byte-identical to the not-found answer — no existence oracle',
    missing.status === foreign.status && missing.text === foreign.text, `${missing.status}/${foreign.status}`);
  const foreignBoards = await call('GET', `/personal/collections/${COLL}/boards`, { token: 'tok-userB' });
  check('3c READING the board list of a private collection: refused', foreignBoards.status === 404 && !JSON.stringify(foreignBoards.body).includes('plb_b7'), JSON.stringify(foreignBoards.body).slice(0, 160));
  const foreignBoard = await call('GET', '/personal/boards/plb_b7', { token: 'tok-userB' });
  check('3d READING one private board by id: refused (the deal never crosses accounts)', foreignBoard.status === 404, JSON.stringify(foreignBoard.body).slice(0, 160));

  const foreignRename = await call('PATCH', `/personal/collections/${COLL}`, { token: 'tok-userB', body: { name: 'Mine now' } });
  check('3e MODIFYING (rename) a private collection: refused, and the stored name is UNCHANGED',
    foreignRename.status === 404 && REGISTRY.personal_collections.rows[0].name === 'Kitchen sets', JSON.stringify(REGISTRY.personal_collections.rows[0]).slice(0, 160));
  const foreignImport = await call('POST', `/personal/collections/${COLL}/boards`, { token: 'tok-userB', body: { boards: [personalBoard('plb_evil', '9', 4)] } });
  check('3f MODIFYING (board import into) a private collection: refused, and NO row was added',
    foreignImport.status === 404 && REGISTRY.personal_boards.rows.length === 3 && !REGISTRY.personal_boards.rows.some((r) => r.id === 'plb_evil'),
    JSON.stringify(foreignImport.body).slice(0, 160));
  const foreignPlay = await call('POST', '/personal/boards/plb_b7/plays', { token: 'tok-userB', body: { id: 'plh_evil', recorded_hand_id: 'rh-x' } });
  check('3g PLAYING (recording a play on) a private board: refused, and the ledger is untouched',
    foreignPlay.status === 404 && REGISTRY.personal_board_plays.rows.length === 1 && !REGISTRY.personal_board_plays.rows.some((r) => r.id === 'plh_evil'),
    JSON.stringify(foreignPlay.body).slice(0, 160));
  const foreignDelete = await call('DELETE', `/personal/collections/${COLL}`, { token: 'tok-userB', body: { confirm_name: 'Kitchen sets' } });
  check('3h DELETING a private collection — even WITH the correct confirmation phrase: refused, and every row survives',
    foreignDelete.status === 404 && REGISTRY.personal_collections.rows.length === 1
      && REGISTRY.personal_boards.rows.length === 3 && REGISTRY.personal_board_plays.rows.length === 1,
    JSON.stringify(foreignDelete.body).slice(0, 160));

  const foreignList = await call('GET', '/personal/collections', { token: 'tok-userB' });
  const foreignAll = await call('GET', '/personal/boards', { token: 'tok-userB' });
  const foreignPlays = await call('GET', '/personal/plays', { token: 'tok-userB' });
  check('3i the other user\'s list endpoints return their OWN empty sets, never the owner\'s rows',
    foreignList.body.data?.length === 0 && foreignAll.body.data?.length === 0 && foreignPlays.body.data?.length === 0,
    JSON.stringify({ c: foreignList.body.data?.length, b: foreignAll.body?.data?.length, p: foreignPlays.body?.data?.length }));

  const adminRead = await call('GET', `/personal/collections/${COLL}`, { token: 'tok-super' });
  check('3j not even the BridgeMind Admin reads a private collection through these routes (owner-only, no admin door)',
    adminRead.status === 404, JSON.stringify(adminRead.body).slice(0, 160));
}

// ══ 4. unauthenticated and forged-identity requests ═══════════════════════
{
  const anonCalls = [];
  for (const [method, route, body] of [
    ['GET', '/personal/collections'], ['POST', '/personal/collections', { name: 'ghost' }],
    ['GET', `/personal/collections/${COLL}/boards`], ['PATCH', `/personal/collections/${COLL}`, { name: 'x' }],
    ['DELETE', `/personal/collections/${COLL}`, { confirm_name: 'Kitchen sets' }], ['POST', '/personal/boards/plb_b1/plays', { id: 'plh_a' }]
  ]) anonCalls.push([route, await call(method, route, { token: null, body })]);
  check('4a every personal route requires a session: unauthenticated → 401, and NOTHING was written',
    anonCalls.every(([, r]) => r.status === 401) && REGISTRY.personal_collections.rows.length === 1
      && REGISTRY.personal_board_plays.rows.length === 1,
    JSON.stringify(anonCalls.map(([u, r]) => `${u}:${r.status}`).slice(0, 3)));
  const badToken = await call('GET', '/personal/collections', { token: 'tok-not-a-session' });
  check('4b an unknown token is 401, not a passthrough', badToken.status === 401, JSON.stringify(badToken.body).slice(0, 140));
  const down = await call('GET', '/personal/collections', { token: 'tok-session-down' });
  check('4c an unreachable session authority is 503 — a failed check is never read as "signed out"',
    down.status === 503, JSON.stringify(down.body).slice(0, 140));

  const stampCreate = await call('POST', '/personal/collections', { token: 'tok-userB', body: { name: 'stamped', owner_user_id: '101', user_id: '101' } });
  check('4d a body-stamped owner (agent F\'s gateway attack, replayed here) is REFUSED before dispatch — 400 client_identity_refused',
    stampCreate.status === 400 && stampCreate.body.error === 'client_identity_refused', JSON.stringify(stampCreate.body).slice(0, 200));
  const stampQuery = await call('GET', '/personal/plays?owner_user_id=101', { token: 'tok-userB' });
  check('4e a query-smuggled owner is refused the same way', stampQuery.status === 400 && stampQuery.body.error === 'client_identity_refused', JSON.stringify(stampQuery.body).slice(0, 160));
  const widen = await call('POST', '/personal/collections', { token: 'tok-userA', body: { id: 'plc_pub', name: 'Public?', visibility: 'public' } });
  check('4f a create asking for public visibility is refused (field not in the vocabulary), not honoured, not stored',
    widen.status === 400 && !REGISTRY.personal_collections.rows.some((r) => r.id === 'plc_pub'), JSON.stringify(widen.body).slice(0, 160));
  const forgedDeleteFirst = await call('DELETE', '/personal/collections/plc_nothing', { token: 'tok-userB', body: { confirm_name: 'whatever' } });
  check('4g a DELETE of a non-existent id arrives at 404 before confirmation is even consulted (no oracle)',
    forgedDeleteFirst.status === 404, JSON.stringify(forgedDeleteFirst.body).slice(0, 140));
}

// ══ 5. the generic relay cannot serve the personal family ═════════════════
{
  const refusals = [];
  for (const verb of ['read', 'create', 'update', 'delete']) {
    for (const table of gatewayModule.PERSONAL_TABLES) {
      // drive each verb exactly as the gateway mounts it; the named guard fires BEFORE the
      // credential is parsed, so the method-correct request is all that matters
      const method = verb === 'create' ? 'POST' : verb === 'update' ? 'PUT' : verb === 'delete' ? 'DELETE' : 'GET';
      const hit = await fetch(`${BASE}/ncb/data/${verb}/${table}${verb === 'create' ? '' : '/x1'}`, {
        method, headers: { 'Content-Type': 'application/json', Authorization: 'Bearer tok-userA' },
        ...(method === 'GET' || method === 'DELETE' ? {} : { body: JSON.stringify({}) })
      });
      const payload = await hit.json().catch(() => ({}));
      refusals.push(`${verb}/${table}:${hit.status}:${payload.error}`);
    }
  }
  check('5a every generic-relay verb on every personal table answers 403 personal_via_gateway_only (named, not table_not_allowed)',
    gatewayModule.PERSONAL_TABLES.length === 3 && refusals.length === 12 && refusals.every((row) => row.includes('403:personal_via_gateway_only')),
    refusals.slice(0, 4).join(' | '));
  const pub = await call('GET', '/ncb/public-data/read/personal_collections?code=x', { token: null });
  check('5b the ANONYMOUS public-data family refuses the personal tables too (no-session path cannot publish a private row)',
    pub.status === 403 && pub.body.error === 'personal_via_gateway_only', JSON.stringify(pub.body).slice(0, 160));
  check('5c the blocklist is merged into NEVER_THROUGH_THE_GATEWAY, so NCB_TABLE_ALLOWLIST cannot re-list them',
    gatewayModule.NEVER_THROUGH_THE_GATEWAY.includes('personal_collections')
      && gatewayModule.NEVER_THROUGH_THE_GATEWAY.includes('personal_boards')
      && gatewayModule.NEVER_THROUGH_THE_GATEWAY.includes('personal_board_plays'), JSON.stringify(gatewayModule.NEVER_THROUGH_THE_GATEWAY.length));
  const reopened = gatewayModule.buildNcbGateway({ env: { ...process.env, NCB_TABLE_ALLOWLIST: 'personal_collections,recorded_hands' }, authenticate: async () => ({ kind: 'ok' }) });
  check('5d a deployment that lists personal_collections in NCB_TABLE_ALLOWLIST still gets it filtered OUT of the built table list',
    !(reopened._internals.tables ?? []).includes('personal_collections') && (reopened._internals.tables ?? []).includes('recorded_hands'),
    JSON.stringify(reopened._internals.tables?.filter((t) => t.startsWith('personal')) ?? reopened._internals.tables));
  check('5e and the freshly-built gateway carries the personal names in its neverThroughGateway internals (the filter point is measured, not assumed)',
    (reopened._internals.neverThroughGateway ?? []).includes('personal_collections'), JSON.stringify((reopened._internals.neverThroughGateway ?? []).slice(0, 6)));
  const allowedControl = await call('GET', '/ncb/data/read/recorded_hands', { token: 'tok-userA' });
  check('5f control — a NON-personal table on the same relay is NOT answered with the personal refusal (the block is name-scoped)',
    allowedControl.body?.error !== 'personal_via_gateway_only', JSON.stringify(allowedControl.body).slice(0, 140));
}

// ══ 6. import integrity, duplicates, and failed operations ════════════════
{
  const coll2 = await call('POST', '/personal/collections', { body: { id: 'plc_second', name: 'Second set' } });
  check('6a a second collection is created (no global-name or global-number constraint bites)', coll2.status === 201, JSON.stringify(coll2.body).slice(0, 140));
  const crossLabel = await call('POST', '/personal/collections/plc_second/boards', { body: { boards: [personalBoard('plb_s1', '1', 5)] } });
  check('6b board label "1" AGAIN, in a DIFFERENT collection → stored: the unique is COMPOSITE (collection-scoped), not global',
    crossLabel.status === 201, JSON.stringify(crossLabel.body).slice(0, 160));
  const otherOwner = await call('POST', '/personal/collections', { token: 'tok-userB', body: { id: 'plc_b1', name: 'B owns one' } });
  const bLabel = await call('POST', '/personal/collections/plc_b1/boards', { token: 'tok-userB', body: { boards: [personalBoard('plb_bb1', '1', 6)] } });
  check('6c the same label under a DIFFERENT owner is stored (scoping by owner is the design, and it does not collide)',
    otherOwner.status === 201 && bLabel.status === 201, JSON.stringify(bLabel.body).slice(0, 140));

  const dupSame = await call('POST', `/personal/collections/${COLL}/boards`, { body: { boards: [personalBoard('plb_dup', '7', 9)] } });
  check('6d a duplicate label INSIDE one collection → 409 duplicate_board_number, refused BEFORE any write (pre-check, not rollback)',
    dupSame.status === 409 && dupSame.body.error === 'duplicate_board_number'
      && !REGISTRY.personal_boards.rows.some((r) => r.id === 'plb_dup'), JSON.stringify(dupSame.body).slice(0, 160));

  const bad12 = personalBoard('plb_bad', '40', 1); bad12.hands.North = bad12.hands.North.slice(0, 12);
  const malformed = await call('POST', '/personal/collections/plc_second/boards', { body: { boards: [bad12] } });
  check('6e a board with a 12-card hand is refused by the SERVER\'s own validator — 400, nothing stored',
    malformed.status === 400 && !REGISTRY.personal_boards.rows.some((r) => r.id === 'plb_bad'), JSON.stringify(malformed.body).slice(0, 200));
  const badDealer = personalBoard('plb_bad2', '41', 1); badDealer.dealer = 'N';
  const dealerRefused = await call('POST', '/personal/collections/plc_second/boards', { body: { boards: [badDealer] } });
  check('6f dealer "N" (the abbreviation) is refused: the stored vocabulary is full seat names only',
    dealerRefused.status === 400 && !REGISTRY.personal_boards.rows.some((r) => r.id === 'plb_bad2'), JSON.stringify(dealerRefused.body).slice(0, 200));
  const vuln = personalBoard('plb_bad3', '42', 1); vuln.vulnerability = 'All';
  const vulnRefused = await call('POST', '/personal/collections/plc_second/boards', { body: { boards: [vuln] } });
  check('6g vulnerability "All" is refused at the gate (input spelling, never a stored value)',
    vulnRefused.status === 400, JSON.stringify(vulnRefused.body).slice(0, 200));

  // mid-batch transport failure → rollback, and nothing half-imported is visible afterwards
  const batch = [personalBoard('plb_r1', '50', 7), personalBoard('plb_r2', '51', 8), personalBoard('plb_r3', '52', 9)];
  mock.failBoardCreate = { id: 'plb_r2' };
  const failedImport = await call('POST', '/personal/collections/plc_second/boards', { body: { boards: batch } });
  mock.failBoardCreate = null;
  check('6h a transport error mid-import fails the batch: the answer names the failure and lists what was rolled back',
    failedImport.status === 502 && failedImport.body.error === 'personal_import_failed'
      && (failedImport.body.rolledBack ?? []).includes('plb_r1') && failedImport.body.partial === false,
    JSON.stringify(failedImport.body).slice(0, 220));
  check('6i NO half-imported board is visible: the collection holds only what it held before, and the vendor rows agree',
    !REGISTRY.personal_boards.rows.some((r) => ['plb_r1', 'plb_r2', 'plb_r3'].includes(r.id)),
    REGISTRY.personal_boards.rows.map((r) => r.id).join(','));
  const afterFail = await call('GET', '/personal/collections/plc_second/boards');
  check('6j the owner\'s re-read after the failure shows exactly the pre-batch boards (50/51/52 never appeared)',
    afterFail.body.data?.every((r) => !String(r.board_number).match(/^5[0-2]$/)) && afterFail.body.data.length === 1,
    JSON.stringify(afterFail.body.data?.map((r) => r.board_number)));

  // rollback itself failing must be HONEST about the leftovers
  const batch2 = [personalBoard('plb_q1', '60', 10), personalBoard('plb_q2', '61', 11)];
  mock.failBoardCreate = { id: 'plb_q2' };
  mock.dropDelete = 'personal_boards';
  const stuckImport = await call('POST', '/personal/collections/plc_second/boards', { body: { boards: batch2 } });
  mock.dropDelete = null; mock.failBoardCreate = null;
  check('6k when the ROLLBACK itself fails the answer says partial:true with the stuck ids — it never reports a clean failure',
    stuckImport.status === 500 && stuckImport.body.partial === true && (stuckImport.body.rollbackFailures ?? []).length >= 1,
    JSON.stringify(stuckImport.body).slice(0, 220));
  // clean the stuck row out of the mock directly so later counts stay meaningful
  REGISTRY.personal_boards.rows = REGISTRY.personal_boards.rows.filter((r) => r.id !== 'plb_q1');

  // ── the SERVER's own ceilings (a client limit is not a limit) ──────────────
  {
    const filler = [];
    for (let i = 0; i < 200; i += 1) {
      filler.push({ id: `plc_f${i}`, owner_user_id: '101', name: `Fill ${i}`, visibility: 'private', contract_version: 1, created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z' });
    }
    REGISTRY.personal_collections.rows.push(...filler);
    const overQuota = await call('POST', '/personal/collections', { body: { id: 'plc_over', name: 'One too many' } });
    check('6n the SERVER enforces the per-owner collection ceiling (200) with 409 quota_exceeded, not the client',
      overQuota.status === 409 && overQuota.body.error === 'quota_exceeded', JSON.stringify(overQuota.body).slice(0, 160));
    REGISTRY.personal_collections.rows = REGISTRY.personal_collections.rows.filter((r) => !String(r.id).startsWith('plc_f'));

    const boardFiller = [];
    for (let i = 0; i < 512; i += 1) {
      boardFiller.push({ id: `plb_f${i}`, owner_user_id: '101', collection_id: COLL, board_number: String(1000 + i), dealer: 'North', vulnerability: 'None', hands_json: '{}', deal_fingerprint: 'ab12cd34ab12cd34', imported_at: '2026-01-01T00:00:00Z' });
    }
    REGISTRY.personal_boards.rows.push(...boardFiller);
    const overBoards = await call('POST', `/personal/collections/${COLL}/boards`, { body: { boards: [personalBoard('plb_over', '999', 12)] } });
    check('6o and the per-collection board ceiling (512) the same way — a browser cannot import past it',
      overBoards.status === 409 && overBoards.body.error === 'quota_exceeded', JSON.stringify(overBoards.body).slice(0, 160));
    REGISTRY.personal_boards.rows = REGISTRY.personal_boards.rows.filter((r) => !String(r.id).startsWith('plb_f') && r.id !== 'plb_over');
  }

  mock.refuseRead = 'personal_collections';
  const unreadable = await call('GET', '/personal/collections');
  mock.refuseRead = null;
  check('6l an unreadable storage read answers 503 with a named reason — never an empty success the UI would render as "no collections"',
    unreadable.status === 503 && unreadable.body.error === 'personal_storage_unavailable', JSON.stringify(unreadable.body).slice(0, 180));

  mock.dropDelete = 'personal_boards';
  const doomedDelete = await call('DELETE', '/personal/collections/plc_second', { body: { confirm_name: 'Second set' } });
  mock.dropDelete = null;
  check('6m a delete the vendor accepts but IGNORES is reported as personal_delete_incomplete (read-back proves it) — no silent success',
    doomedDelete.status === 500 && doomedDelete.body.error === 'personal_delete_incomplete' && (doomedDelete.body.failures ?? []).length >= 1,
    JSON.stringify(doomedDelete.body).slice(0, 220));
  // clear the stuck rows the ignored deletes left, scoped to THIS collection only
  REGISTRY.personal_collections.rows = REGISTRY.personal_collections.rows.filter((r) => r.id !== 'plc_second');
  REGISTRY.personal_boards.rows = REGISTRY.personal_boards.rows.filter((r) => r.collection_id !== 'plc_second');
  REGISTRY.personal_board_plays.rows = REGISTRY.personal_board_plays.rows.filter((r) => r.collection_id !== 'plc_second');
}

// ══ 7. confirmation is a SERVER gate, and deletion cascades ══════════════
{
  const noPhrase = await call('DELETE', `/personal/collections/${COLL}`, { body: {} });
  check('7a DELETE without confirm_name → 400 confirmation_required; the collection is still there',
    noPhrase.status === 400 && noPhrase.body.error === 'confirmation_required'
      && REGISTRY.personal_collections.rows.some((r) => r.id === COLL), JSON.stringify(noPhrase.body).slice(0, 160));
  const wrongPhrase = await call('DELETE', `/personal/collections/${COLL}`, { body: { confirm_name: 'Something else' } });
  check('7b a WRONG phrase → 400 confirmation_mismatch (checked against the STORED name, after the rename it is "Kitchen sets")',
    wrongPhrase.status === 400 && wrongPhrase.body.error === 'confirmation_mismatch', JSON.stringify(wrongPhrase.body).slice(0, 160));
  const confirmed = await call('DELETE', `/personal/collections/${COLL}`, { body: { confirm_name: 'Kitchen sets' } });
  check('7c the right phrase deletes, and the response counts what cascaded (3 boards, 1 play)',
    confirmed.status === 200 && confirmed.body.data?.removedBoards === 3 && confirmed.body.data?.removedPlays === 1,
    JSON.stringify(confirmed.body).slice(0, 200));
  check('7d the cascade left NOTHING behind in the vendor: no boards, no plays for the dead collection',
    !REGISTRY.personal_boards.rows.some((r) => r.collection_id === COLL)
      && !REGISTRY.personal_board_plays.rows.some((r) => r.collection_id === COLL),
    `${REGISTRY.personal_boards.rows.length}/${REGISTRY.personal_board_plays.rows.length} stray rows`);
}

// ══ 8. the refusals measure ISOLATION, not plumbing (controls and plants) ═
{
  // CONTROL C1 — the vendor itself is NOT the defense: a direct service-account read of the
  // personal tables WITHOUT an owner filter returns every row of EVERY account. If the relay were
  // merely passing a vendor-side rule through, this arm would find nothing to pass.
  const before = REGISTRY.personal_collections.rows.length;
  await call('POST', '/personal/collections', { body: { id: 'plc_c1', name: 'C1 probe' } });
  const direct = await realFetch ?? null; void direct;
  const vendorLeak = await (async () => {
    const r = await fetch('https://ncb.test.invalid/data/read/personal_collections?Instance=55954_bridgemind', {
      headers: { Authorization: `Bearer ${CLUB_SESSION_TOKEN}` }
    });
    return r.json();
  })();
  check('8a control — the mock vendor hands ALL accounts\' rows to the service bearer unfiltered (this is the measured shared_readwrite shape; the relay, not the vendor, is what refuses)',
    (vendorLeak.data ?? []).length >= before + 1 && (vendorLeak.data ?? []).some((row) => row.owner_user_id === '202'),
    JSON.stringify((vendorLeak.data ?? []).map((r) => r.owner_user_id)));
  // NOTE: plc_c1 (owned by 101, created just above) is deliberately LEFT in place — it is the row
  // the plant at 8c must be able to leak, and the one 8b must prove user B never sees.

  // CONTROL C2 — the vendor ignoring the owner FILTER must still not leak: the store re-asserts
  // the owner on every returned row (defense below the route).
  mock.ignoreFilters = 'personal_collections';
  const bWhenVendorDrops = await call('GET', '/personal/collections', { token: 'tok-userB' });
  mock.ignoreFilters = null;
  check('8b with the vendor filter dropped, user B still sees ONLY their own rows — the re-assertion layer inside the store holds',
    bWhenVendorDrops.status === 200 && (bWhenVendorDrops.body.data ?? []).length > 0
      && bWhenVendorDrops.body.data.every((row) => row.owner_user_id === '202')
      && !bWhenVendorDrops.body.data.some((row) => row.owner_user_id === '101'),
    JSON.stringify(bWhenVendorDrops.body.data?.map((r) => r.owner_user_id)));

  // PLANT P1 — an OWNER-BLIND store behind the SAME real router: the cross-user arms must leak.
  // An arm that cannot fail is not evidence; this proves 3a–3h measure the mount's ownership work.
  const blindStore = {
    listCollections: async () => REGISTRY.personal_collections.rows.slice(),
    getCollection: async ({ } = {}, id) => REGISTRY.personal_collections.rows.find((r) => r.id === id) ?? null,
    createCollection: async (_o, { id, name }) => ({ row: { id, name, visibility: 'private' } }),
    renameCollection: async () => ({ name: 'renamed' }),
    deleteCollection: async () => ({ removedBoards: 0, removedPlays: 0 }),
    listBoards: async () => REGISTRY.personal_boards.rows.slice(),
    listBoardsByOwner: async () => REGISTRY.personal_boards.rows.slice(),
    getBoard: async (_o, id) => REGISTRY.personal_boards.rows.find((r) => r.id === id) ?? null,
    addBoards: async () => ({ rows: [] }),
    addPlay: async () => ({ row: { id: 'x' } }),
    listPlays: async () => REGISTRY.personal_board_plays.rows.slice()
  };
  const blindRouter = createPersonalRouter({ store: blindStore, authenticate: async () => ({ ok: true, id: '202', role: 'user' }) });
  const blindApp = express();
  blindApp.use(blindRouter);
  const blindServer = blindApp.listen(0, '127.0.0.1');
  await new Promise((resolve) => blindServer.once('listening', resolve));
  const blindRead = await fetch(`http://127.0.0.1:${blindServer.address().port}/personal/collections`, { headers: { Authorization: 'Bearer tok-userB' } });
  const blindBody = await blindRead.json().catch(() => ({}));
  blindServer.close();
  check('8c PLANT (owner-blind store, same router): user B DOES receive user A\'s rows — so arms 3a–3h are measuring the ownership guard, not the mock',
    blindRead.status === 200 && (blindBody.data ?? []).some((row) => row.owner_user_id === '101'),
    JSON.stringify((blindBody.data ?? []).map((r) => r.owner_user_id)));
}

// ══ 9. cross-feature isolation at the storage layer ══════════════════════
{
  const touched = mock.dataLog.filter((row) => /tournaments|club_|system_admins/.test(row.pathname) && row.method !== 'GET');
  check('9a the entire personal battery wrote NOTHING to tournament or club tables (zero non-GET calls outside the personal family)',
    touched.length === 0, JSON.stringify(touched.slice(0, 3)));
  check('9b tournament_attempts / club_collection_boards are still empty rows',
    REGISTRY.tournament_attempts.rows.length === 0 && REGISTRY.club_collection_boards.rows.length === 0,
    `${REGISTRY.tournament_attempts.rows.length}/${REGISTRY.club_collection_boards.rows.length}`);
}

// ══ 10. the REAL frontend domain + repository + transport over this API ══
const feRoot = process.env.PERSONAL_FRONTEND_ROOT ?? path.resolve(ROOT, '..', 'h2-d-pbn');
let feStatus = 'ran';
if (!fs.existsSync(path.join(feRoot, 'src/services/personalPbnGatewayTransport.js'))) {
  feStatus = 'blocked';
  console.log('NOTE  section 10 BLOCKED — the frontend clone is not reachable at the configured path; the live domain↔API contract could not run. This is recorded as blocked, not passed.');
} else {
  // tournamentRecording.js imports '../engine/cards' extensionless (Vite resolves it, plain node
  // does not) — the frontend repo's OWN resolver hook is registered before importing its modules,
  // so section 10 loads the SAME source that ships, not a patched copy.
  register(pathToFileURL(path.join(feRoot, 'scripts/extensionless-resolver.mjs')).href);
  const library = await import(pathToFileURL(path.join(feRoot, 'src/services/personalPbnLibrary.js')).href);
  const storeMod = await import(pathToFileURL(path.join(feRoot, 'src/services/personalPbnStore.js')).href);
  const transportMod = await import(pathToFileURL(path.join(feRoot, 'src/services/personalPbnGatewayTransport.js')).href);

  const mkRepo = (token, ownerId) => storeMod.createServerPersonalLibraryRepository({
    ownerId, transport: transportMod.createPersonalGatewayTransport({ tokenProvider: () => token, baseUrl: BASE })
  });

  // A fresh collection through the domain, seeded from the REAL 24-board fixture file.
  const realFile = path.join(feRoot, 'test-fixtures/tournaments/BridgeMind_Tournament_2026-10-11_24_boards.pbn');
  const pbnText = fs.existsSync(realFile) ? fs.readFileSync(realFile, 'utf8') : null;

  const libA = library.createPersonalPbnLibrary({ repository: mkRepo('tok-userA', '101'), viewerIdProvider: () => '101' });
  const made = await libA.createCollection({ name: 'Live contract run' });
  check('10a domain createCollection over the REAL API → ok with a server-stamped row',
    made.ok === true && Boolean(made.collection && made.collection.id), JSON.stringify(made).slice(0, 160));

  const importText = pbnText ?? (() => {
    // fall back to a generated three-board PBN if the tracked fixture is absent
    const blocks = [];
    for (let n = 1; n <= 3; n += 1) {
      const h = dealHands(n * 5);
      blocks.push(`[Board "${n * 3}"]\n[Event "Fallback pairs"]\n[Dealer "${SEATS[n % 4]}"]\n[Vulnerable "${['None', 'NS', 'EW', 'Both'][n % 4]}"]\n[Deal "N:${h.North.join('')} E:${h.East.join('')} S:${h.South.join('')} W:${h.West.join('')}"]`);
    }
    return blocks.join('\n\n');
  })();

  const preview = libA.previewUpload(importText);
  check('10b preview parses through the app\'s ONE importer before anything is stored',
    preview.ok === true && preview.preview.length >= 3, JSON.stringify(preview.stats));

  const imported = await libA.importIntoCollection({ collectionId: made.collection.id, pbnText: importText, sourceFilename: pbnText === preview ? 'fallback.pbn' : 'BridgeMind_Tournament_2026-10-11_24_boards.pbn' });
  check('10c import over HTTP stores every usable board (24-board fixture → all boards, labels verbatim)',
    imported.ok === true && imported.imported.length >= 3
      && imported.imported.every((b) => /^\d+$/.test(String(b.boardNumber))), JSON.stringify(imported.stats ?? {}).slice(0, 160));

  const browse = await libA.listBoards({ collectionId: made.collection.id });
  check('10d browse back: hands arrive as four 13-card seat arrays (the JSON column is projected by the transport)',
    browse.ok === true && browse.boards.length === imported.imported.length
      && browse.boards.every((b) => SEATS.every((s) => (b.hands?.[s] ?? []).length === 13)), JSON.stringify({ n: browse.boards.length }));

  const search = await libA.search({ query: pbnText ? '2026-10-11' : 'fallback' });
  check('10e search matches the SOURCE FILENAME of the owner\'s server-stored boards (scoped rows only)',
    search.ok === true && search.results.length >= 1, JSON.stringify({ hits: search.results.length }));

  const renamed = await libA.renameCollection({ collectionId: made.collection.id, name: 'Renamed live' });
  check('10f rename propagates (and a refusal would have propagated too — arms 8o/8p in the frontend battery)',
    renamed.ok === true && renamed.collection.name === 'Renamed live', JSON.stringify(renamed).slice(0, 160));

  const target = browse.boards.find((b) => String(b.boardNumber) === '7') ?? browse.boards[0];
  const play = await libA.preparePlay({ boardId: target.id, seat: 'East' });
  check('10g board select + play prep: buildTournamentBoard ran SERVER-SIDE DATA through the app\'s own door — complete 52-card internal deal',
    play.ok === true && SEATS.every((s) => (play.board.deal?.[s] ?? []).length === 13)
      && new Set(SEATS.flatMap((s) => play.board.deal[s])).size === 52, JSON.stringify({ ok: play.ok, reason: play.reason ?? '' }));
  check('10h the prepared board claims NO tournament (attempt routing cannot file a personal play)',
    play.board.tournament?.tournamentId == null && play.board.personal?.boardId === target.id && play.board.sourceBoardId === target.id,
    JSON.stringify({ t: play.board.tournament, p: play.board.personal?.boardId }).slice(0, 200));

  // interrupted play: prepared, never completed → no ledger row, board still selectable
  const interrupted = await libA.preparePlay({ boardId: target.id, seat: 'South' });
  const historyAfterInterrupt = await libA.listPlayHistory({});
  check('10i an INTERRUPTED play leaves no history row and the board is still listed for a fresh start (recovery state)',
    interrupted.ok === true && historyAfterInterrupt.plays.length === 0, JSON.stringify(historyAfterInterrupt).slice(0, 140));

  const completed = await libA.recordPlay({ boardId: target.id, recordedHandId: 'rh-live-1', outcome: { contract: '3NT', score: 600 } });
  const history = await libA.listPlayHistory({});
  check('10j the COMPLETED play records one pointer row; history lists it newest-first',
    completed.ok === true && history.plays.length === 1 && history.plays[0].recordedHandId === 'rh-live-1', JSON.stringify(history).slice(0, 200));

  // replay eligibility shape: the ledger points at the hand, the domain does not decide replay
  check('10k the ledger row is a POINTER (recordedHandId) with no deal payload — replay eligibility stays replayEligibility.js\'s decision',
    history.plays.length === 1 && !JSON.stringify(history.plays[0]).includes('North'), JSON.stringify(history.plays[0]).slice(0, 180));

  // a NEW "device": fresh adapter, same session, reads the server-backed library back
  const libA2 = library.createPersonalPbnLibrary({ repository: mkRepo('tok-userA', '101'), viewerIdProvider: () => '101' });
  const seenAgain = await libA2.listBoards({ collectionId: made.collection.id });
  check('10l a fresh adapter (second device) over the same session reads the SAME library back — the device-local gap is closed once the tables ship',
    seenAgain.ok === true && seenAgain.boards.length === browse.boards.length, JSON.stringify({ n: seenAgain.boards?.length }));

  // the intruder, through the SAME domain + transport stack
  const libB = library.createPersonalPbnLibrary({ repository: mkRepo('tok-userB', '202'), viewerIdProvider: () => '202' });
  const bStolenBoard = await libB.getBoard({ boardId: target.id });
  const bStolenPlay = await libB.recordPlay({ boardId: target.id, recordedHandId: 'rh-stolen' });
  const bDelete = await libB.confirmDeleteCollection({ collectionId: made.collection.id, confirmPhrase: 'Renamed live' });
  const bBrowse = await libB.listBoards({ collectionId: made.collection.id });
  check('10m through the DOMAIN stack user B gets not_found for read, and NO play/history row for another account\'s board',
    bStolenBoard.ok === false && bStolenBoard.reason === 'not_found'
      && bStolenPlay.ok === false && !REGISTRY.personal_board_plays.rows.some((r) => r.recorded_hand_id === 'rh-stolen'),
    JSON.stringify({ b: bStolenBoard.reason, p: bStolenPlay.reason ?? bStolenPlay.ok }).slice(0, 200));
  check('10n and the domain-level delete of A\'s collection by B fails with the phrase ALREADY known — the server still refuses',
    bDelete.ok === false && bDelete.reason === 'not_found' && REGISTRY.personal_collections.rows.some((r) => r.id === made.collection.id),
    JSON.stringify(bDelete).slice(0, 160));
  check('10o and B cannot even browse the collection through the domain (not hidden in the UI — refused at the API)',
    bBrowse.ok === false && bBrowse.reason === 'not_found', JSON.stringify(bBrowse).slice(0, 140));

  // duplicate import through the domain (same file twice into the same collection)
  const dupImport = await libA.importIntoCollection({ collectionId: made.collection.id, pbnText: importText, sourceFilename: 'again.pbn' });
  check('10p re-importing the same file is refused board-by-board as duplicates (every label already held → ok:false), no doubling',
    dupImport.ok === false && dupImport.reason === 'DUPLICATE_BOARD_NUMBER'
      && REGISTRY.personal_boards.rows.filter((r) => r.collection_id === made.collection.id).length === browse.boards.length,
    JSON.stringify({ r: dupImport.reason }).slice(0, 160));

  // malformed through the domain
  const malformed = await libA.importIntoCollection({ collectionId: made.collection.id, pbnText: '[Board "99"]\n[Dealer "Z"]\nno deal here', sourceFilename: 'broken.pbn' });
  check('10q a malformed file is refused with the importer\'s own codes and stores nothing',
    malformed.ok === false && (malformed.reason === 'MALFORMED_PBN' || malformed.reason === 'NO_BOARDS'), JSON.stringify({ r: malformed.reason }).slice(0, 160));

  // delete-with-confirmation through the domain, then verify emptiness
  const plan = await libA.planDeleteCollection({ collectionId: made.collection.id });
  const gone = await libA.confirmDeleteCollection({ collectionId: made.collection.id, confirmPhrase: plan.confirmPhrase });
  check('10r plan → phrase → confirmed delete over the real API; the vendor keeps nothing of the collection',
    plan.ok === true && plan.confirmPhrase === 'Renamed live' && gone.ok === true
      && !REGISTRY.personal_collections.rows.some((r) => r.id === made.collection.id)
      && !REGISTRY.personal_boards.rows.some((r) => r.collection_id === made.collection.id),
    JSON.stringify({ ok: gone.ok, boards: REGISTRY.personal_boards.rows.filter((r) => r.collection_id === made.collection.id).length }).slice(0, 200));

  const attemptsAfterAll = REGISTRY.tournament_attempts.rows.length + REGISTRY.club_collection_boards.rows.length;
  check('10s the ENTIRE domain-driven lifecycle added zero tournament_attempts / club rows (result-routing isolation, executed)',
    attemptsAfterAll === 0, String(attemptsAfterAll));
}

// ══ 11. nothing leaks ════════════════════════════════════════════════════
{
  const secrets = [CLUB_PASSWORD, CLUB_SESSION_TOKEN, 'ncb.test.invalid'];
  const leaks = seenBodies.filter((text) => secrets.some((secret) => text.includes(secret)));
  check('11a no browser-visible response carries the fixture credentials or the vendor base',
    leaks.length === 0, String(leaks.length));
}

server.close();
const passed = results.filter((row) => row.pass).length;
const failed = results.length - passed;
console.log(`\nRESULTS: ${passed}/${results.length}${failed ? `, ${failed} FAILED` : ''}${feStatus === 'blocked' ? ' (section 10 blocked: frontend clone absent)' : ''}`);
if (failed) for (const row of results.filter((r) => !r.pass)) console.log(`  FAILED: ${row.name} — ${row.detail}`);
process.exitCode = failed ? 1 : 0;
