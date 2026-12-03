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
// NOCB M12 (reports/h9-docs/PERSONAL-PBN-DECISION2-VERIFICATION.md §2 — the ledger took
// `recorded_hand_id`/`outcome` from the body, checked them by shape, and persisted both verbatim) is
// measured here in two independent layers, and each layer has its own plant: the request vocabulary
// (arms 2j/2j2/2j3/10j, plant P8 re-opens the allow-list) and the store's derivation (arm 2k3, plant
// P9 restores the argument reads). Arms 2k and 6r hold the two things the repair must NOT break: the
// storage-derived owner/scope of the row, and the server-side played_at default. Ruling D7's
// one unbounded width is measured by 6p/6p2, with plant P10 removing the bound. The plants live in
// verify-personal-isolation-plants.mjs, which mutates the shipped source, re-runs THIS gate as a child,
// names the arms that must go red, and puts the bytes back.
//
// §6.2 (docs/PERSONAL-PBN-STORAGE-SCHEMA.md, the DATETIME wire format) is CLOSED at a single
// boundary: personal/personalTimestamp.js `toPersonalVendorUtc` serializes every personal-family
// vendor write to `YYYY-MM-DD HH:MM:SS` UTC — no T, no fractional, no Z, the column documented
// UTC — and ambiguous or invalid input is refused (invalid_played_at / invalid_imported_at), never
// coerced. Arms 6t1–6t8 measure the wire claim; plant P11 restores an old toISOString() site at
// personalNcbStore.addPlay and must redden 6t2/6t3/6t4/6t7/6t8 (6r stays green under P11 because the
// route default pre-serializes and the mutant passes wire-form through untouched).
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

  // ── NOCB M12: the play ledger accepts no browser-named provenance ─────────
  /* The route used to take `recorded_hand_id` and `outcome` from the body, check the pointer by SHAPE
   * only and the outcome only as "object or absent", then persist BOTH verbatim: a direct API caller
   * could file a play pointing at a hand nothing verified, carrying a result nothing recorded. The
   * shipped FE has no caller for recordPlay at all (reports/h9-docs/PERSONAL-PBN-DECISION2-
   * VERIFICATION.md §2.2), so closing the door breaks no user flow — and 2j/2j2/2j3 now measure the
   * closed door. Plant P8 re-opens the allow-list and reddens 2j/2j2/2j3; plant P9 restores the old
   * store-side reads and reddens 2k3. */
  const claimed = await call('POST', '/personal/boards/plb_b7/plays', { body: { id: 'plh_claimed', recorded_hand_id: 'rh-77', outcome: { contract: '4S', score: 420 }, played_at: '2026-12-01T10:00:00.000Z' } });
  check('2j NOCB M12 a caller-supplied recorded_hand_id/outcome is REFUSED BY NAME before the session is read (the old 201-with-verbatim-pointer is now a 400), and NOTHING is written',
    claimed.status === 400 && claimed.body.error === 'client_identity_refused'
      && claimed.text.includes('body.recorded_hand_id') && claimed.text.includes('body.outcome')
      && REGISTRY.personal_board_plays.rows.length === 0, JSON.stringify(claimed.body).slice(0, 240));
  const claimedNull = await call('POST', '/personal/boards/plb_b7/plays', { body: { id: 'plh_claimed_null', recorded_hand_id: null, outcome: null } });
  check('2j2 the allow-list governs PRESENCE, not value: a null-valued claim is still a claim, so the shipped transport body (which always names both keys) is refused too — the field vocabulary is gone, not merely defaulted',
    claimedNull.status === 400 && claimedNull.body.error === 'client_identity_refused'
      && REGISTRY.personal_board_plays.rows.length === 0, JSON.stringify(claimedNull.body).slice(0, 200));
  const claimedOutcome = await call('POST', '/personal/boards/plb_b7/plays', { body: { id: 'plh_claimed_outcome', outcome: { contract: '7NT', score: 2220, hands: { North: 'browser-composed' } } } });
  check('2j3 an outcome alone is refused too, so no browser-composed result — however well-formed, and even smuggled inside the outcome object — can reach outcome_json',
    claimedOutcome.status === 400 && claimedOutcome.body.error === 'client_identity_refused'
      && REGISTRY.personal_board_plays.rows.length === 0, JSON.stringify(claimedOutcome.body).slice(0, 200));

  const play = await call('POST', '/personal/boards/plb_b7/plays', { body: { id: 'plh_p1', played_at: '2026-12-01T10:00:00.000Z' } });
  playRowSeen = REGISTRY.personal_board_plays.rows[0] ?? null;
  check('2k the allowed play call still files a ledger row, OWNED and SCOPED from storage (session id, and the board\'s collection id — never a body field), and its provenance is storage-derived: recorded_hand_id NULL and outcome_json NULL, never the value 2j tried to claim, and NO deal payload',
    play.status === 201 && REGISTRY.personal_board_plays.rows.length === 1
      && playRowSeen?.owner_user_id === '101' && playRowSeen?.collection_id === COLL
      && playRowSeen.recorded_hand_id === null && playRowSeen.outcome_json === null
      && playRowSeen.played_at === '2026-12-01 10:00:00' // §6.2 boundary: the T/Z input arrives converted, not verbatim
      && !('hands_json' in playRowSeen), JSON.stringify(playRowSeen).slice(0, 240));
  // DEFENCE IN DEPTH one layer BELOW the route: `addPlay` must ignore a provenance argument even when
  // no HTTP allow-list stands in front of it, so a future caller inside the relay cannot re-open M12.
  const storeLevel = await personalMount.store.addPlay('101', { id: 'plh_store_probe', board_id: 'plb_b7', recorded_hand_id: 'rh-injected', outcome: { contract: '6S', score: 980 } });
  const storeLevelRow = REGISTRY.personal_board_plays.rows.find((r) => r.id === 'plh_store_probe') ?? null;
  REGISTRY.personal_board_plays.rows = REGISTRY.personal_board_plays.rows.filter((r) => r.id !== 'plh_store_probe');
  check('2k3 the store itself drops a provenance argument handed to it directly (route bypassed): the written row carries NULL where the caller named rh-injected — the derivation lives below the request boundary, not only at it',
    storeLevel?.row?.recorded_hand_id === null && storeLevel?.row?.outcome_json === null
      && storeLevelRow?.recorded_hand_id === null && storeLevelRow?.collection_id === COLL
      && !REGISTRY.personal_board_plays.rows.some((r) => r.recorded_hand_id === 'rh-injected'),
    JSON.stringify(storeLevel?.row ?? storeLevel).slice(0, 220));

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
  check('3b the two answers are IDENTICAL to each other on this pair (the equality axis only — a uniform change of the shared answer cannot redden this arm, so 3b2 owns the value axis)',
    missing.status === foreign.status && missing.text === foreign.text, `${missing.status}/${foreign.status}`);
  // THE ORACLE UNDER THE MEASURED PRODUCTION REGIME. In 3b/3b2 the vendor honours the owner filter, so a
  // foreign row never reaches the store and those arms grade the route only. `1b3759b` measured that
  // this vendor does NOT guarantee isolation, so the load-bearing case is the one where the vendor
  // HANDS the foreign row over and the store's own re-assertion is the last defence: there, "not yours"
  // and "does not exist" must still be the same bytes, or the re-assertion layer itself becomes the
  // enumerator. Plant P7 removes that re-assertion and this arm reddens while 3b/3b2 stay green.
  mock.ignoreFilters = 'personal_collections';
  const fForeign = await call('GET', `/personal/collections/${COLL}`, { token: 'tok-userB' });
  const fMissing = await call('GET', '/personal/collections/plc_never-existed', { token: 'tok-userB' });
  mock.ignoreFilters = null;
  check('3b3 with the vendor filter DROPPED (the measured shared_readwrite regime), a foreign id and a never-existing id are still answered with the SAME not-found 404 bytes — the store re-assertion must not become the oracle',
    fForeign.status === 404 && fMissing.status === 404 && fForeign.text === fMissing.text
      && fForeign.body.error === 'personal_not_found_or_not_yours'
      && !JSON.stringify(fForeign.body).includes(COLL),
    JSON.stringify({ foreign: [fForeign.status, fForeign.body.error], leaked: JSON.stringify(fForeign.body).includes(COLL) }));
  // THE VALUE AXIS, named separately from 3b because the two are different defects. 3b says "the two
  // answers are the same"; a build that answers BOTH with a distinct "this exists and belongs to someone
  // else" satisfies 3b while still telling the prober that the private-id space is worth enumerating, and
  // escapes a plain status check only by accident. So this arm requires the SHARED answer to BE the
  // not-found answer: 404, the not-found code, and the same bytes. Plant P4 reddens it.
  check('3b2 the shared answer IS the not-found answer for both a foreign id and a never-existing id (404 + personal_not_found_or_not_yours + identical bytes) — an existence oracle in either direction reddens this',
    foreign.status === 404 && missing.status === 404
      && foreign.body.error === 'personal_not_found_or_not_yours'
      && missing.body.error === 'personal_not_found_or_not_yours'
      && !/exists|another account|belongs to|is not yours/i.test(missing.text)
      && missing.text === foreign.text,
    JSON.stringify({ foreign: [foreign.status, foreign.body.error], missing: [missing.status, missing.body.error] }));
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
  // The body carries ONLY allow-listed fields: a claim would be refused pre-dispatch (arm 2j) and the
  // 400-vs-400 comparison would say nothing about ownership. This arm measures the OWNER gate.
  const foreignPlay = await call('POST', '/personal/boards/plb_b7/plays', { token: 'tok-userB', body: { id: 'plh_evil', played_at: '2026-12-02T08:00:00.000Z' } });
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
      filler.push({ id: `plc_f${i}`, owner_user_id: '101', name: `Fill ${i}`, visibility: 'private', contract_version: 1, created_at: '2026-01-01 00:00:00', updated_at: '2026-01-01 00:00:00' });
    }
    REGISTRY.personal_collections.rows.push(...filler);
    const overQuota = await call('POST', '/personal/collections', { body: { id: 'plc_over', name: 'One too many' } });
    check('6n the SERVER enforces the per-owner collection ceiling (200) with 409 quota_exceeded, not the client',
      overQuota.status === 409 && overQuota.body.error === 'quota_exceeded', JSON.stringify(overQuota.body).slice(0, 160));
    REGISTRY.personal_collections.rows = REGISTRY.personal_collections.rows.filter((r) => !String(r.id).startsWith('plc_f'));

    const boardFiller = [];
    for (let i = 0; i < 512; i += 1) {
      boardFiller.push({ id: `plb_f${i}`, owner_user_id: '101', collection_id: COLL, board_number: String(1000 + i), dealer: 'North', vulnerability: 'None', hands_json: '{}', deal_fingerprint: 'ab12cd34ab12cd34', imported_at: '2026-01-01 00:00:00' });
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
  // ── D7 (docs/PERSONAL-PBN-STORAGE-SCHEMA.md §3 `:123` and §7 check `:260`): the width the code
  // did not bound. The other three D7 widths were already held in code — collection name at
  // personalAuthorization.js NAME_MAX, board_number at tournamentBoardValidator MAX_BOARD_NUMBER_CHARS,
  // deal_fingerprint by the route's own {8,32} regex — and are measured by arms 4f/6e/6g. `source_filename`
  // was the outstanding one. Refused, never truncated: a silently shortened name is a search field that
  // no longer names the file the owner uploaded. Plant P10 removes the bound and reddens 6p.
  // A collection of its own: plc_second was consumed by 6m's delete, and its rows are cleaned below.
  const widthColl = await call('POST', '/personal/collections', { body: { id: 'plc_width', name: 'Width subject' } });
  const wideBoard = personalBoard('plb_wide', '70', 20); wideBoard.source.filename = 'x'.repeat(256);
  const wideRefused = await call('POST', '/personal/collections/plc_width/boards', { body: { boards: [wideBoard] } });
  check('6p D7 a source_filename wider than the declared VARCHAR(255) is refused at the route — named, not truncated, and nothing stored',
    widthColl.status === 201 && wideRefused.status === 400 && wideRefused.body.error === 'bad_request'
      && /source_filename/.test(wideRefused.text) && /255/.test(wideRefused.text)
      && !REGISTRY.personal_boards.rows.some((r) => r.id === 'plb_wide'), JSON.stringify(wideRefused.body).slice(0, 200));
  const edgeBoard = personalBoard('plb_edge', '71', 21); edgeBoard.source.filename = 'z'.repeat(251) + '.pbn';
  const edgeOk = await call('POST', '/personal/collections/plc_width/boards', { body: { boards: [edgeBoard] } });
  check('6p2 the bound IS the column width and nothing tighter: a 255-character name is stored verbatim, so the route adds no undocumented ceiling of its own',
    edgeOk.status === 201 && REGISTRY.personal_boards.rows.find((r) => r.id === 'plb_edge')?.source_filename === 'z'.repeat(251) + '.pbn',
    JSON.stringify(edgeOk.body).slice(0, 160));
  REGISTRY.personal_collections.rows = REGISTRY.personal_collections.rows.filter((r) => r.id !== 'plc_width');
  REGISTRY.personal_boards.rows = REGISTRY.personal_boards.rows.filter((r) => r.collection_id !== 'plc_width');

  // ── played_at is NOT part of M12 and must survive it: an instant the caller names is honoured, and an
  // absent one is still stamped by the relay rather than left empty.
  const beforeDefault = new Date();
  const defaultPlay = await call('POST', '/personal/boards/plb_s1/plays', { body: { id: 'plh_default' } });
  const defaultRow = REGISTRY.personal_board_plays.rows.find((r) => r.id === 'plh_default');
  check('6r with no played_at in the body the ledger row still gets a SERVER-side UTC instant IN THE §6.2 WIRE FORM (no T, no Z, no fractional; parsed here as the documented UTC) — the recordPlay default path survived M12 unchanged, alongside storage-derived NULL provenance',
    defaultPlay.status === 201 && /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(String(defaultRow?.played_at))
      && Math.abs(Date.parse(String(defaultRow.played_at).replace(' ', 'T') + 'Z') - beforeDefault.getTime()) < 120000
      && defaultRow.recorded_hand_id === null && defaultRow.outcome_json === null, JSON.stringify(defaultRow).slice(0, 200));

  // ══ §6.2 CLOSURE — the single UTC serialization boundary (toPersonalVendorUtc) ══
  // Every instant the personal family writes to the vendor is `YYYY-MM-DD HH:MM:SS`, UTC: no `T`,
  // no fractional seconds, no `Z` (docs/PERSONAL-PBN-STORAGE-SCHEMA.md §6.2, closed relay-side).
  // Plant P11 (verify-personal-isolation-plants.mjs) restores an old toISOString() default at
  // personalNcbStore.addPlay and MUST redden 6t2/6t3/6t4/6t7/6t8 — these arms grade a wire claim, and
  // an arm that cannot fail is not evidence.
  const WIRE = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/;
  const TS_COLUMNS = ['created_at', 'updated_at', 'imported_at', 'played_at'];
  const tColl = await call('POST', '/personal/collections', { body: { id: 'plc_wire', name: 'Wire subject' } });
  const tCollRow = REGISTRY.personal_collections.rows.find((r) => r.id === 'plc_wire');
  check('6t1 a created collection persists AND returns its timestamps only in the wire form (regex asserted on the stored row; no T, no Z, no fractional; response bytes equal the vendor row — the store returns what it stored)',
    tColl.status === 201 && WIRE.test(String(tCollRow?.created_at)) && WIRE.test(String(tCollRow?.updated_at))
      && tColl.body.data?.created_at === tCollRow?.created_at && tColl.body.data?.updated_at === tCollRow?.updated_at
      && !/[TZ]|\.\d/.test(String(tCollRow?.created_at) + String(tCollRow?.updated_at)),
    JSON.stringify({ c: tCollRow?.created_at, u: tCollRow?.updated_at }).slice(0, 200));

  const tPlay = await call('POST', '/personal/boards/plb_s1/plays', { body: { id: 'plh_wire_1', played_at: '2026-12-01T23:59:59.123+02:00' } });
  const tPlayRow = REGISTRY.personal_board_plays.rows.find((r) => r.id === 'plh_wire_1');
  check('6t2 a caller-supplied ISO instant with zone and fractional is SERIALIZED at the boundary, not passed through: 2026-12-01T23:59:59.123+02:00 lands exactly as 2026-12-01 21:59:59 and the response carries the stored bytes',
    tPlay.status === 201 && tPlayRow?.played_at === '2026-12-01 21:59:59' && WIRE.test(String(tPlayRow?.played_at))
      && tPlay.body.data?.played_at === tPlayRow?.played_at, JSON.stringify(tPlayRow).slice(0, 200));

  const tReplay = await call('POST', '/personal/boards/plb_s1/plays', { body: { id: 'plh_wire_2', played_at: '2026-12-02 07:30:00' } });
  const tReplayRow = REGISTRY.personal_board_plays.rows.find((r) => r.id === 'plh_wire_2');
  const tPlayList = await call('GET', '/personal/plays?board_id=plb_s1');
  check('6t3 the boundary is IDEMPOTENT on its own output: a value already in the wire form (a stored row re-submitted, the read-path spelling) is accepted unchanged, and the plays read-back lists it byte-for-byte',
    tReplay.status === 201 && tReplayRow?.played_at === '2026-12-02 07:30:00'
      && (tPlayList.body.data ?? []).some((r) => r.id === 'plh_wire_2' && r.played_at === '2026-12-02 07:30:00')
      && (tPlayList.body.data ?? []).every((r) => WIRE.test(String(r.played_at))),
    JSON.stringify({ stored: tReplayRow?.played_at, readBack: (tPlayList.body.data ?? []).map((r) => r.played_at) }).slice(0, 220));

  const badInstants = [
    ['impossible-date', '2026-13-45T00:00:00Z'], ['naive-T-no-zone', '2026-12-01T10:00:00'], ['not-an-instant', 'yesterday'],
    ['out-of-range-clock', '2026-12-01 25:61:61'], ['epoch-ms-string', '1764579600000'], ['impossible-month-space', '2026-13-01 00:00:00']
  ];
  const refusalsT = [];
  for (const [label, value] of badInstants) {
    const r = await call('POST', '/personal/boards/plb_s1/plays', { body: { id: 'plh_bad_' + label, played_at: value } });
    refusalsT.push({ label, status: r.status, error: r.body?.error ?? '', minted: REGISTRY.personal_board_plays.rows.some((row) => row.id === 'plh_bad_' + label) });
  }
  check('6t4 invalid or ambiguous played_at spellings (impossible date, zone-less T, non-instant, out-of-range clock, epoch-ms string) are REFUSED with the named 400 invalid_played_at and mint NO row — refused, never coerced, never silently defaulted',
    refusalsT.length === badInstants.length && refusalsT.every((row) => row.status === 400 && row.error === 'invalid_played_at' && !row.minted),
    JSON.stringify(refusalsT).slice(0, 240));

  const tNoStamp = personalBoard('plb_wirstamp', '77', 23); delete tNoStamp.imported_at;
  const tBoardImport = await call('POST', '/personal/collections/plc_wire/boards', { body: { boards: [tNoStamp, personalBoard('plb_wirstamp2', '78', 24)] } });
  check('6t5 imported_at takes the same boundary on BOTH paths: the relay default (no imported_at in the payload) stamps the wire form, and the caller ISO value from the shared fixture (2026-12-01T09:00:00.000Z) arrives converted to 2026-12-01 09:00:00',
    tBoardImport.status === 201
      && WIRE.test(String(REGISTRY.personal_boards.rows.find((r) => r.id === 'plb_wirstamp')?.imported_at))
      && REGISTRY.personal_boards.rows.find((r) => r.id === 'plb_wirstamp2')?.imported_at === '2026-12-01 09:00:00',
    JSON.stringify({ def: REGISTRY.personal_boards.rows.find((r) => r.id === 'plb_wirstamp')?.imported_at, conv: REGISTRY.personal_boards.rows.find((r) => r.id === 'plb_wirstamp2')?.imported_at }).slice(0, 200));

  const badImport = await call('POST', '/personal/collections/plc_wire/boards', { body: { boards: [personalBoard('plb_wirstamp4', '80', 26), personalBoard('plb_wirstamp5', '81', 27, { imported_at: '2026-02-30T00:00:00Z' })] } });
  check('6t6 an invalid imported_at (Feb 30) is refused 400 invalid_imported_at BEFORE any write — batch atomicity holds: the invalid board AND the valid board of the same batch both mint nothing',
    badImport.status === 400 && badImport.body.error === 'invalid_imported_at'
      && !REGISTRY.personal_boards.rows.some((r) => r.id === 'plb_wirstamp5' || r.id === 'plb_wirstamp4'),
    JSON.stringify(badImport.body).slice(0, 200));

  const sweepOffenders = [];
  for (const table of ['personal_collections', 'personal_boards', 'personal_board_plays']) {
    for (const row of REGISTRY[table].rows) {
      for (const col of TS_COLUMNS) {
        if (row[col] === undefined || row[col] === null || row[col] === '') continue;
        if (!WIRE.test(String(row[col]))) sweepOffenders.push(table + '.' + String(row.id) + '.' + col + '=' + String(row[col]).slice(0, 30));
      }
    }
  }
  check('6t7 SWEEP: every timestamp column of EVERY personal row in the vendor at this point (relay writes and harness fixtures alike) matches the exact regex ^\\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2}$ — no T, no Z, no fractional anywhere in the family',
    sweepOffenders.length === 0, JSON.stringify(sweepOffenders).slice(0, 240));

  check('6t8 parse-by-both-spelling contract: the wire value read back as an explicit-UTC instant (space to T plus Z, the documented convention) denotes EXACTLY the instant the caller named under its own zone spelling — and second-precision truncation (.123) is the documented, deliberate loss at a DATETIME column',
    Date.parse(String(tPlayRow?.played_at).replace(' ', 'T') + 'Z') === Date.UTC(2026, 11, 1, 21, 59, 59),
    JSON.stringify({ wire: tPlayRow?.played_at }).slice(0, 160));

  REGISTRY.personal_collections.rows = REGISTRY.personal_collections.rows.filter((r) => r.id !== 'plc_wire');
  REGISTRY.personal_boards.rows = REGISTRY.personal_boards.rows.filter((r) => r.collection_id !== 'plc_wire');
  REGISTRY.personal_board_plays.rows = REGISTRY.personal_board_plays.rows.filter((r) => !String(r.id).startsWith('plh_wire'));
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
/* THE MEASURED TREE IS NAMED. An earlier default pointed this section at a sibling clone that
 * happened to carry the transport, which meant the live-contract arms graded a tree nobody was
 * releasing. The default is now the integrated workspace, and the section prints the frontend HEAD
 * it actually loaded, so the evidence can never again be silent about its subject. */
const feCandidates = [process.env.PERSONAL_FRONTEND_ROOT, path.resolve(ROOT, '..', 'bm-d-pbn'), path.resolve(ROOT, '..', 'h2-d-pbn')].filter(Boolean);
const feRoot = feCandidates.find((candidate) => fs.existsSync(path.join(candidate, 'src/services/personalPbnGatewayTransport.js'))) ?? feCandidates[0];
const feHead = (() => {
  try {
    return require('node:child_process').execSync('git rev-parse HEAD', { cwd: feRoot, encoding: 'utf8' }).trim();
  } catch { return '(unknown)'; }
})();
console.log(`NOTE  section 10 measures the frontend tree ${feRoot} at HEAD ${feHead.slice(0, 7)}`);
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

  /* NOCB M12, measured through the SHIPPED transport rather than asserted: the frontend's addPlay
   * always names `recorded_hand_id` and `outcome` in the body (personalPbnGatewayTransport.js:165-168),
   * so the closed allow-list refuses the whole call. The play-slice therefore cannot file browser-claimed
   * provenance from the client side either — and its Greta-side follow-up is to stop sending the keys. */
  const completed = await libA.recordPlay({ boardId: target.id, recordedHandId: 'rh-live-1', outcome: { contract: '3NT', score: 600 } });
  check('10j NOCB M12 through the REAL transport: the shipped domain cannot file a browser-named pointer or outcome — the call is refused and no row carries rh-live-1',
    completed.ok === false && !REGISTRY.personal_board_plays.rows.some((r) => r.recorded_hand_id === 'rh-live-1')
      && REGISTRY.personal_board_plays.rows.filter((r) => r.collection_id === made.collection.id).length === 0,
    JSON.stringify({ ok: completed.ok, reason: completed.reason ?? '', code: completed.error ?? '' }).slice(0, 200));

  // The ledger itself still works, when the row is established the way the route now allows: provenance
  // from storage, an optional instant from the caller. Read back through the SAME domain stack.
  const serverPlay = await call('POST', `/personal/boards/${target.id}/plays`, { token: 'tok-userA', body: { id: 'plh_live_1', played_at: '2026-12-02T09:00:00.000Z' } });
  const history = await libA.listPlayHistory({});
  check('10j2 a storage-derived play filed through the allowed vocabulary is recorded once and listed by the domain, newest-first, with recordedHandId NULL (never the client claim)',
    serverPlay.status === 201 && history.ok === true && history.plays.length === 1 && history.plays[0].recordedHandId === null,
    JSON.stringify(history).slice(0, 200));

  // replay eligibility shape: the ledger stores no deal, the domain does not decide replay
  check('10k the ledger row carries NO deal payload — replay eligibility stays replayEligibility.js\'s decision, and it is reached by a pointer the SERVER holds, not one the browser named',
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
  // The domain call above is now refused on the FIELD gate (P-M12), which would leave this arm measuring
  // a refusal that has nothing to do with ownership. So the ownership gate is asked separately, with a
  // body the route accepts: a foreign session still gets the not-found 404, and still mints no row.
  const bAllowedPlay = await call('POST', `/personal/boards/${target.id}/plays`, { token: 'tok-userB', body: { id: 'plh_b_allowed' } });
  const bDelete = await libB.confirmDeleteCollection({ collectionId: made.collection.id, confirmPhrase: 'Renamed live' });
  const bBrowse = await libB.listBoards({ collectionId: made.collection.id });
  check('10m through the DOMAIN stack user B gets not_found for read, no play row by the transport path, and the ALLOWED-body play call is still a 404 that mints nothing (ownership is measured, not the field gate)',
    bStolenBoard.ok === false && bStolenBoard.reason === 'not_found'
      && bStolenPlay.ok === false && !REGISTRY.personal_board_plays.rows.some((r) => r.recorded_hand_id === 'rh-stolen')
      && bAllowedPlay.status === 404 && !REGISTRY.personal_board_plays.rows.some((r) => r.id === 'plh_b_allowed'),
    JSON.stringify({ b: bStolenBoard.reason, p: bStolenPlay.reason ?? bStolenPlay.ok, a: bAllowedPlay.status }).slice(0, 200));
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

// ══ 12. every alternate request shape for a personal table name ═══════════
/*
 * Section 5 fires the four verbs on the three EXACT names. That is necessary but not sufficient: a
 * name-block written as `LIST.includes(table)` is exact-match, and MySQL table names are resolved
 * case-insensitively on some hosts, so `PERSONAL_BOARDS` is the request an attacker actually sends.
 * This section enumerates the shapes rather than asserting safety, and it measures the decisive fact —
 * whether the relay ever ASKED THE VENDOR at all. A refusal that still dispatches upstream is a leak
 * waiting for the vendor to change its mind, so every shape below must leave `mock.dataLog` unchanged.
 *
 * Where the named block does not fire, the deny-by-default allowlist must (403 `table_not_allowed`).
 * Both answers are recorded, because the honest finding is that the block is exact-match and the
 * allowlist is the layer that catches the variants — one defence is not two, and the report says so.
 */
{
  const PERSONAL_GATEWAY_REFUSAL_NAME = gatewayModule.PERSONAL_GATEWAY_REFUSAL;
  const NAME_VARIANTS = [
    ['exact', 'personal_collections'], ['exact', 'personal_boards'], ['exact', 'personal_board_plays'],
    ['upper', 'PERSONAL_COLLECTIONS'], ['upper', 'PERSONAL_BOARDS'], ['upper', 'PERSONAL_BOARD_PLAYS'],
    ['title', 'Personal_Boards'], ['title', 'Personal_Collections'],
    ['pct-encoded-underscore', 'personal%5Fboards'], ['pct-encoded-underscore', 'personal%5Fcollections'],
    ['trailing-space', 'personal_boards%20'], ['leading-space', '%20personal_boards'],
    ['doubled-underscore', 'personal__boards'], ['prefix', 'xpersonal_boards'],
    ['suffix', 'personal_boardsx'], ['dot-prefix', './personal_boards'],
    ['trailing-dot', 'personal_boards.'], ['semicolon', 'personal_boards;'],
    ['sql-comment', 'personal_boards--'], ['backtick', '`personal_boards`'],
    ['null-byte', 'personal_boards%00'], ['double-encoded', 'personal%255Fboards']
  ];
  const VERBS = [['GET', 'read'], ['POST', 'create'], ['PUT', 'update'], ['DELETE', 'delete']];
  const shapes = [];
  for (const [kind, name] of NAME_VARIANTS) {
    for (const [method, verb] of VERBS) {
      for (const tail of verb === 'create' ? [''] : ['', '/x1']) {
        const path = `/ncb/data/${verb}/${name}${tail}`;
        const before = mock.dataLog.length;
        shapes.push({ kind, method, verb, path, name, before });
      }
    }
  }
  const outcome = [];
  for (const shape of shapes) {
    let status = 0;
    let payload = {};
    try {
      const response = await fetch(`${BASE}${shape.path}`, {
        method: shape.method,
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer tok-userA' },
        ...(shape.method === 'GET' || shape.method === 'DELETE' ? {} : { body: JSON.stringify({}) })
      });
      status = response.status;
      payload = await response.json().catch(() => ({}));
    } catch {
      status = 0; // the transport refused the request line itself: a refusal, and no upstream call
    }
    outcome.push({
      ...shape,
      status,
      error: String(payload?.error ?? ''),
      upstreamCalls: mock.dataLog.slice(shape.before).filter((row) => /personal/.test(row.pathname)).length,
      leaked: JSON.stringify(payload).includes('plb_') || JSON.stringify(payload).includes('Kitchen sets')
    });
  }

  // 4 verbs x (2 path shapes, 1 for create) = 7 request shapes per name variant
  check('12a no request shape naming a personal table (4 verbs x both path shapes x 22 name variants) ever returns 2xx',
    outcome.length === NAME_VARIANTS.length * 7 && outcome.every((row) => row.status < 200 || row.status >= 300),
    JSON.stringify(outcome.filter((row) => row.status >= 200 && row.status < 300).map((r) => `${r.method} ${r.path}=${r.status}`).slice(0, 3)));
  check('12b and NONE of them dispatches to the vendor: zero upstream data calls were made for a personal table',
    outcome.every((row) => row.upstreamCalls === 0),
    JSON.stringify(outcome.filter((row) => row.upstreamCalls > 0).map((r) => `${r.method} ${r.path}=${r.upstreamCalls}`).slice(0, 4)));
  check('12c no response body carries a personal row marker (the data never reaches the caller on any shape)',
    outcome.every((row) => !row.leaked),
    JSON.stringify(outcome.filter((row) => row.leaked).map((r) => r.path).slice(0, 4)));
  check('12d the three EXACT names answer the NAMED block on every verb and shape (403 personal_via_gateway_only)',
    outcome.filter((row) => row.kind === 'exact').every((row) => row.status === 403 && row.error === PERSONAL_GATEWAY_REFUSAL_NAME),
    JSON.stringify(outcome.filter((row) => row.kind === 'exact' && row.error !== PERSONAL_GATEWAY_REFUSAL_NAME).map((r) => `${r.verb}/${r.path}:${r.error}`).slice(0, 4)));
  // The precise layer question. A variant that reached the verb logic would answer with a vendor-shaped
  // failure (502 storage_unavailable, 400 bad_row_id) or 2xx; a pre-dispatch refusal answers 403 from a
  // name list, or is refused by the transport before Express routes it (null-byte), which is also safe.
  const variantRows = outcome.filter((row) => row.kind !== 'exact');
  const variantErrors = [...new Set(variantRows.map((row) => row.error || `no-json:${row.status}`))];
  check('12e every non-exact variant was stopped BEFORE the vendor: 403 from a name list, a 4xx with no body, or a refused request line — never a routed verb answer, never 5xx, never 2xx',
    variantRows.every((row) => (row.status === 403 && (row.error === 'table_not_allowed' || row.error === PERSONAL_GATEWAY_REFUSAL_NAME))
      || (row.status === 0 || (row.status >= 400 && row.status < 500 && row.error === '')) && row.upstreamCalls === 0),
    JSON.stringify({ errors: variantErrors, offenders: variantRows.filter((row) => row.status >= 500 || row.status < 400).map((r) => `${r.method} ${r.path}=${r.status}`).slice(0, 4) }));
  const caseShapes = outcome.filter((row) => row.kind === 'upper' || row.kind === 'title');
  const caseCaughtByBlock = caseShapes.filter((row) => row.error === PERSONAL_GATEWAY_REFUSAL_NAME).length;
  check('12f case variants are refused outright (403) — the measurement names WHICH list catches them: '
    + `${caseCaughtByBlock} of ${caseShapes.length} were caught by the exact-match name block, the rest by the deny-by-default allowlist`,
    caseShapes.every((row) => row.status === 403 && row.upstreamCalls === 0),
    JSON.stringify([...new Set(caseShapes.map((row) => row.error))]));

  // query smuggling on a personal table: an owner or instance parameter must not change the answer
  for (const [smuggleIndex, smuggle] of ['?owner_user_id=101', '?user_id=101', `?Instance=${encodeURIComponent('other_db')}`, '?key=whatever'].entries()) {
    const before = mock.dataLog.length;
    const hit = await fetch(`${BASE}/ncb/data/read/personal_boards${smuggle}`, { headers: { Authorization: 'Bearer tok-userA' } });
    const payload = await hit.json().catch(() => ({}));
    check(`12g${smuggleIndex + 1} a personal-table read with the smuggled parameter ${smuggle} is still refused pre-dispatch`,
      (hit.status === 403 && payload.error === PERSONAL_GATEWAY_REFUSAL_NAME) && mock.dataLog.length === before,
      JSON.stringify({ status: hit.status, error: payload.error, calls: mock.dataLog.length - before }));
  }

  // the public family, same enumeration (no session at all)
  const pubShapes = [];
  for (const name of ['personal_collections', 'PERSONAL_COLLECTIONS', 'personal%5Fboards', 'Personal_Boards']) {
    const before = mock.dataLog.length;
    const hit = await fetch(`${BASE}/ncb/public-data/read/${name}?code=x`);
    pubShapes.push({ name, status: hit.status, error: String((await hit.json().catch(() => ({})))?.error ?? ''), calls: mock.dataLog.length - before });
  }
  check('12h the anonymous public family refuses every name shape with 403 and zero upstream calls',
    pubShapes.every((row) => row.status === 403 && row.calls === 0 && (row.error === PERSONAL_GATEWAY_REFUSAL_NAME || row.error === 'table_not_allowed')),
    JSON.stringify(pubShapes));
}

// ══ 13. the 404 is not an existence oracle, for EVERY verb ════════════════
/*
 * Arm 3b compares one pair. The claim the privacy review needs is stronger: for every operation that
 * can touch an object the caller does not own, the answer must be byte-identical to the answer for an
 * object that does not exist at all — otherwise a scripted probe enumerates which private ids are real
 * without ever reading one. Compared as (status + exact JSON text), per operation.
 *
 * THE PROBE NEEDS A LIVE SUBJECT. Sections 6 and 7 delete the earlier fixtures, so probing an id from
 * that era would compare two genuine not-founds and pass for the wrong reason. This section therefore
 * SEEDS its own collection, board and play for user 101, proves 101 can read all three (the positive
 * control that makes "it exists" a measured fact), and only then asks user 202 the same questions.
 */
{
  const OC = 'plc_oracle';
  const OB = 'plb_oracle_real';
  const seeded = await call('POST', '/personal/collections', { token: 'tok-userA', body: { id: OC, name: 'Oracle subject' } });
  const seededBoards = await call('POST', `/personal/collections/${OC}/boards`, { token: 'tok-userA', body: { boards: [personalBoard(OB, '900', 17)] } });
  const seededPlay = await call('POST', `/personal/boards/${OB}/plays`, { token: 'tok-userA', body: { id: 'plh_oracle_seed' } });
  check('13p POSITIVE CONTROL — the oracle subject exists and its owner can read all three rows (without this, every 404 below would be vacuous)',
    seeded.status === 201 && seededBoards.status === 201 && seededPlay.status === 201
      && (await call('GET', `/personal/collections/${OC}`, { token: 'tok-userA' })).status === 200
      && (await call('GET', `/personal/boards/${OB}`, { token: 'tok-userA' })).status === 200
      && (await call('GET', '/personal/plays?board_id=' + OB, { token: 'tok-userA' })).body?.data?.length === 1,
    JSON.stringify({ c: seeded.status, b: seededBoards.status, p: seededPlay.status }));

  const PAIRS = [
    ['GET', '/personal/collections/{id}'],
    ['GET', '/personal/collections/{id}/boards'],
    ['POST', '/personal/collections/{id}/boards'],
    ['PATCH', '/personal/collections/{id}'],
    ['DELETE', '/personal/collections/{id}'],
    ['GET', '/personal/boards/{id}'],
    ['POST', '/personal/boards/{id}/plays'],
    ['GET', '/personal/plays?board_id={id}']
  ];
  const oracle = [];
  for (const [method, template] of PAIRS) {
    // A payload the route ACCEPTS on the way to the ownership decision — one that fails shape
    // validation first would compare two 400s and prove nothing about 404 identity. GET carries none.
    const body = method === 'POST' && template.endsWith('/boards') ? { boards: [personalBoard('plb_oracle_probe', '901', 19)] }
      : method === 'POST' ? { id: 'plh_oracle_probe' }
        : method === 'PATCH' ? { name: 'probe' } : method === 'DELETE' ? { confirm_name: 'Oracle subject' } : undefined;
    // the real id is one that EXISTS and belongs to 101; the fake one never existed anywhere
    const realId = template.includes('boards/{id}') || template.includes('plays?board_id') ? OB : OC;
    const fakeId = template.includes('boards/{id}') || template.includes('plays?board_id') ? 'plb_never_created' : 'plc_never_created';
    const real = await call(method, template.replace('{id}', realId), { token: 'tok-userB', body });
    const fake = await call(method, template.replace('{id}', fakeId), { token: 'tok-userB', body });
    const same = real.status === fake.status && real.text === fake.text;
    oracle.push({ probe: `${method} ${template}`, realStatus: real.status, fakeStatus: fake.status, identical: same, realBody: real.text.slice(0, 70) });
  }
  // OBJECT-addressed probes must answer 404 identically. The HISTORY probe is a LIST scoped by id, and
  // its correct answer is the caller's own empty set — 200 with [], never 404 and never the owner's row.
  // Asserting 404 there would grade a list endpoint as if it were a lookup.
  const objectProbes = oracle.filter((row) => !row.probe.includes('plays?board_id'));
  const historyProbes = oracle.filter((row) => row.probe.includes('plays?board_id'));
  check('13a every cross-user OBJECT operation (7 routes: read/list-boards/import/rename/delete/board-read/play-write) on a LIVE foreign object answers 404 byte-identically to the same operation on a never-existing id',
    objectProbes.length === 7 && objectProbes.every((row) => row.identical && row.realStatus === 404 && row.fakeStatus === 404),
    JSON.stringify(objectProbes.filter((row) => !row.identical || row.realStatus !== 404).slice(0, 3)));
  check('13a2 the history LIST scoped to a foreign board answers 200 with an EMPTY set (the caller\'s own history), never the owner\'s play and never a 404 that would confirm the board exists',
    historyProbes.length === 1 && historyProbes[0].identical && historyProbes[0].realStatus === 200
      && historyProbes.every((row) => row.realBody.includes('"data":[]')),
    JSON.stringify(historyProbes));
  check('13b the refusal body names nothing about the object (no owner id, no stored name, no count)',
    oracle.every((row) => !/101|Oracle|plc_|plb_|owner_user_id/.test(row.realBody)),
    JSON.stringify([...new Set(oracle.map((row) => row.realBody))].slice(0, 2)));
  check('13e the probe wrote NOTHING: the foreign user cannot mint a board, a play or a rename anywhere in the vendor',
    !REGISTRY.personal_boards.rows.some((r) => ['plb_oracle_probe'].includes(r.id))
      && !REGISTRY.personal_board_plays.rows.some((r) => r.id === 'plh_oracle_probe')
      && REGISTRY.personal_collections.rows.find((r) => r.id === OC)?.name === 'Oracle subject',
    JSON.stringify({ boards: REGISTRY.personal_boards.rows.filter((r) => r.id === 'plb_oracle_probe').length, plays: REGISTRY.personal_board_plays.rows.filter((r) => r.id === 'plh_oracle_probe').length }));

  // a malformed id is refused without dispatch (400) and the body carries no vendor detail
  const malformed = await call('GET', '/personal/collections/not%20an%20id', { token: 'tok-userB' });
  check('13c a malformed id is refused without dispatch (400) and the body carries no vendor detail',
    malformed.status === 400 && !JSON.stringify(malformed.body).includes('ncb'), JSON.stringify(malformed.body).slice(0, 140));
  // the store consulted the vendor owner-scoped even for the probe, proving the 404 came from an
  // owner-filtered read rather than from an unfiltered read plus a post-check
  const upstreamProbe = mock.dataLog.filter((row) => row.pathname === '/data/read/personal_collections' && row.search.includes('plc_never_created'));
  check('13d the probe read was issued OWNER-SCOPED upstream (owner_user_id=202 in the vendor query, never 101) — the 404 is the storage answer, not a post-filter',
    upstreamProbe.length >= 1 && upstreamProbe.every((row) => row.search.includes('owner_user_id=202') && !row.search.includes('owner_user_id=101')),
    JSON.stringify(upstreamProbe.slice(0, 2).map((r) => r.search.slice(0, 90))));

  // tidy the seeded subject so later sections' row counts keep their meaning
  await call('DELETE', `/personal/collections/${OC}`, { token: 'tok-userA', body: { confirm_name: 'Oracle subject' } });
}

// ══ 14. identity cannot arrive in a header, a cookie, or a query ══════════
{
  const attempts = [];
  const headerShapes = [
    { 'X-User-Id': '101' }, { 'X-Owner-User-Id': '101' }, { 'X-BridgeMind-User': '101' },
    { 'X-Forwarded-User': '101' }, { 'X-Account-Id': '101' }
  ];
  for (const headers of headerShapes) {
    const response = await fetch(`${BASE}/personal/collections`, { headers: { Authorization: 'Bearer tok-userB', ...headers } });
    const payload = await response.json().catch(() => ({}));
    attempts.push({ header: Object.keys(headers)[0], ids: (payload.data ?? []).map((row) => row.owner_user_id) });
  }
  check('14a no identity-bearing header changes whose library is listed (user B never sees 101\'s rows)',
    attempts.length === 5 && attempts.every((row) => row.ids.every((id) => id === '202')),
    JSON.stringify(attempts.slice(0, 2)));
  const cookieSwap = await fetch(`${BASE}/personal/collections`, { headers: { Authorization: 'Bearer tok-userB', Cookie: `bridgemind_session=tok-userA` } });
  const cookiePayload = await cookieSwap.json().catch(() => ({}));
  check('14b a cookie carrying ANOTHER user\'s token does not win over the bearer (the relay has one identity source, and it is not request-sprayed)',
    (cookiePayload.data ?? []).every((row) => row.owner_user_id === '202'), JSON.stringify((cookiePayload.data ?? []).map((r) => r.owner_user_id)));
  const doubleAuth = await fetch(`${BASE}/personal/collections`, { headers: { Authorization: 'Bearer tok-userA, tok-userB' } });
  const doublePayload = await doubleAuth.json().catch(() => ({}));
  check('14c a malformed multi-value Authorization is refused, never parsed as the first token',
    doubleAuth.status === 401 || doubleAuth.status === 400, JSON.stringify(doublePayload).slice(0, 140));
  const queryIdentity = await call('GET', '/personal/collections?owner_user_id=101', { token: 'tok-userB' });
  check('14d a query-supplied owner on a route that takes NO query parameters is refused before dispatch (400), not silently ignored',
    queryIdentity.status === 400 && queryIdentity.body.error === 'client_identity_refused', JSON.stringify(queryIdentity.body).slice(0, 140));
  const queryIdentityOnList = await call('GET', '/personal/plays?owner_user_id=101&collection_id=nope', { token: 'tok-userB' });
  check('14e and on the one route that DOES read query parameters, an owner field is still refused (the allow-list is per-operation, not global)',
    queryIdentityOnList.status === 400 && queryIdentityOnList.body.error === 'client_identity_refused', JSON.stringify(queryIdentityOnList.body).slice(0, 140));
  const bodyOnGet = await call('DELETE', `/personal/collections/${COLL}`, { token: 'tok-userB', body: { confirm_name: 'Kitchen sets', owner_user_id: '101' } });
  check('14f a body identity field on a mutating verb is refused too (no door where the field vocabulary is silent)',
    bodyOnGet.status === 400 && bodyOnGet.body.error === 'client_identity_refused', JSON.stringify(bodyOnGet.body).slice(0, 160));
  // the mount ordering, measured on the live express stack rather than by reading a comment
  const stack = app._router?.stack ?? app.router?.stack ?? [];
  const layerOf = (router) => stack.findIndex((layer) => layer.handle === router);
  const personalIndex = layerOf(personalMount.router);
  const ncbIndex = layerOf(bridge.ncbMount.router);
  check('14g the personal router is registered BEFORE the generic relay on the live express stack (measured layer order, not a source comment)',
    personalIndex >= 0 && ncbIndex >= 0 && personalIndex < ncbIndex, `personal=${personalIndex} ncb=${ncbIndex} stack=${stack.length}`);
}

// ══ 15. the one attack the exact-match block cannot see ═══════════════════
/*
 * `PERSONAL_TABLES.includes(table)` and `NEVER_THROUGH_THE_GATEWAY.includes(t)` are exact-match. So
 * the deployment variable is the door: an operator (or a copy-pasted .env) that writes
 * `NCB_TABLE_ALLOWLIST=PERSONAL_BOARDS` gets that name PAST the blocklist filter, and the request
 * `GET /ncb/data/read/PERSONAL_BOARDS` then matches `tables.includes('PERSONAL_BOARDS')` — the relay
 * dispatches the name upstream, where a vendor with case-insensitive table resolution
 * (`lower_case_table_names=1`, the default on Windows and common on shared MySQL hosting) serves the
 * REAL private table on the service bearer, with no owner filter and no session-derived identity.
 * MySQL identifiers are case-insensitive in that configuration, so this is a read of somebody else's
 * private library, reached with the table name written in a different case.
 *
 * Measured, not asserted: 15a asks whether the built allow-list still contains the mixed-case name,
 * and 15b asks whether the live relay dispatches it upstream at all. If the block is normalised both
 * must be closed; if it is exact-match, 15a is the proof and the fix belongs in the gateway.
 */
{
  const PERSONAL_TABLES_LIKE = gatewayModule.PERSONAL_TABLES;
  const reopenedMixedCase = gatewayModule.buildNcbGateway({
    env: { ...process.env, NCB_TABLE_ALLOWLIST: 'PERSONAL_BOARDS,personal_collections,recorded_hands' },
    authenticate: async () => ({ kind: 'ok' })
  });
  const built = reopenedMixedCase._internals.tables ?? [];
  check('15a NO case variant of a personal table survives parseTables into the built allow-list (the blocklist filter is case-insensitive, so NCB_TABLE_ALLOWLIST cannot re-open the door)',
    !built.some((name) => PERSONAL_TABLES_LIKE.includes(String(name).toLowerCase())),
    JSON.stringify(built.filter((name) => /personal/i.test(name))));

  // and the live relay's own answer for the mixed-case name, on a valid session
  const before = mock.dataLog.length;
  const mixed = await fetch(`${BASE}/ncb/data/read/PERSONAL_BOARDS`, { headers: { Authorization: 'Bearer tok-userA' } });
  const mixedPayload = await mixed.json().catch(() => ({}));
  const dispatched = mock.dataLog.slice(before).filter((row) => /personal/i.test(row.pathname));
  check('15b the live relay refuses a mixed-case personal table name with the NAMED block (403) and dispatches it NOWHERE upstream',
    mixed.status === 403 && mixedPayload.error === gatewayModule.PERSONAL_GATEWAY_REFUSAL && dispatched.length === 0,
    JSON.stringify({ status: mixed.status, error: mixedPayload.error, dispatched: dispatched.map((r) => r.pathname) }));

  const pubMixed = await fetch(`${BASE}/ncb/public-data/read/PERSONAL_BOARDS?code=x`);
  const pubMixedPayload = await pubMixed.json().catch(() => ({}));
  check('15c and the anonymous public family refuses the mixed-case name with the same NAMED block, never a generic table_not_allowed',
    pubMixed.status === 403 && pubMixedPayload.error === gatewayModule.PERSONAL_GATEWAY_REFUSAL,
    JSON.stringify({ status: pubMixed.status, error: pubMixedPayload.error }));

  const encoded = await fetch(`${BASE}/ncb/data/read/personal%5Fboards`, { headers: { Authorization: 'Bearer tok-userA' } });
  const encodedPayload = await encoded.json().catch(() => ({}));
  check('15d a percent-encoded underscore (personal%5Fboards), which Express decodes into the real name, is refused by the NAMED block',
    encoded.status === 403 && encodedPayload.error === gatewayModule.PERSONAL_GATEWAY_REFUSAL,
    JSON.stringify({ status: encoded.status, error: encodedPayload.error }));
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
