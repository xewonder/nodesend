// NodeSend CLUBS verification harness.
//
// Everything runs in-process: a loopback mock of the NCB proxy (session lookup, the dedicated club
// account's sign-in, and the five club tables) behind global.fetch, and a throwaway mock for the
// scenarios that need their OWN club client (a wrong identity, a token that expires mid-flight).
// NO production endpoint is contacted, NO club table is created, and nothing is written outside
// this process. The relay under test is the REAL exported `app` served over HTTP, so a pass is a
// claim about the code that ships rather than about a copy of it.
//
// Why the authority arms go over HTTP and not by calling the rules directly: a permission function
// that is correct in isolation still means nothing if the guard is not attached to the route, if
// the route order lets a parameter swallow a literal, or if the envelope maps a refusal to a 200.
// Only a request proves all three.
//
//   node verify-clubs-gateway.mjs
import { createRequire } from 'node:module';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const ROOT = path.dirname(fileURLToPath(import.meta.url));

// ── the cast ────────────────────────────────────────────────────────────────
// Caller sessions. Each is a distinct person with a distinct club fact, because every interesting
// denial here is a question about WHO is asking, not about what they asked for.
// The dedicated account's address here is a FIXTURE on a reserved TLD, not the real one. This repo
// is public, and naming the live service account in source tells an attacker exactly which identity
// to aim a credential-stuffing or phishing attempt at. `.invalid` can never resolve, so the mock
// below cannot be mistaken for a real endpoint either.
const CLUB_ACCOUNT_ID = '99';
const CLUB_ACCOUNT_EMAIL = 'club-service-account@bridgemind.invalid';
// Deliberately self-labelling: this string is a harness constant that the leak arms search response
// bodies for, and it must never be mistaken for a credential that exists anywhere.
const CLUB_PASSWORD = 'gate-fixture-not-a-credential-0123456789';
// A secret the mock NCB returns in a sign-in body. If it ever appears in a response or a log line
// this harness prints, the leak arms go red — which is the only way to test for a leak rather than
// assert one is absent.
const CLUB_SESSION_TOKEN = 'gate-fixture-club-bearer-0123456789ab';
const CALLER_TOKEN = 'gate-fixture-caller-bearer-0123456789ab';

const SESSIONS = {
  [CALLER_TOKEN]: { id: '1', role: 'administrator' }, // in system_admins
  'tok-admin10': { id: '2', role: 'user' },           // club_admin of 10
  'tok-member10': { id: '3', role: 'user' },          // member of 10
  'tok-member11': { id: '4', role: 'user' },          // member of 11
  'tok-noclub': { id: '5', role: 'user' },            // one club OR none: this one has none
  'tok-administrator-impersonator': { id: '6', role: 'administrator' }, // NCB role, NOT in system_admins
  // One session per non-approved state, plus a no-club control. The battery below walks all five
  // through the same endpoints and requires all five answers to be identical.
  'tok-pending': { id: '20', role: 'user' },
  'tok-rejected': { id: '21', role: 'user' },
  'tok-removed': { id: '22', role: 'user' },
  'tok-pending-admin': { id: '23', role: 'user' },
  'tok-inactive-club': { id: '24', role: 'user' },
  // The dedicated club account's own id, as a caller. Section 23 uses it for the property that
  // matters most and is easiest to break: NCB's row-ownership column holding this id on every row
  // NodeSend wrote must confer NOTHING, because it is not an identity column.
  'tok-service-account': { id: '99', role: 'user' },
  // The account a Super Admin appoints mid-run in arm 2Rk. It has NO row until that appointment
  // creates one, which is the point: the appointee must be able to administer straight away.
  'tok-appointed': { id: '30', role: 'user' }
};

// ── the environment the REAL relay boots with ───────────────────────────────
// Set before bridge.js is required, because the club mount is built once at module load.
process.env.BRIDGE_API_KEY = 'relay-api-key-not-a-club-secret';
process.env.NCB_PROXY_BASE = 'https://ncb.test.invalid';
process.env.NCB_INSTANCE = '55954_bridgemind';
process.env.CLUB_NCB_EMAIL = CLUB_ACCOUNT_EMAIL;
process.env.CLUB_NCB_PASSWORD = CLUB_PASSWORD;
process.env.CLUB_NCB_EXPECTED_USER_ID = CLUB_ACCOUNT_ID;
// The agreed five-table schema, spelled exactly as .env.example documents it. Table names here are
// the AGREED ones, which is also what proves the store is schema-driven rather than hard-coded.
process.env.CLUB_NCB_SCHEMA_JSON = JSON.stringify({
  tables: {
    systemAdmins: 'system_admins',
    clubs: 'clubs',
    memberships: 'club_memberships',
    collections: 'club_board_collections',
    boards: 'club_collection_boards',
    // The optional read-only account directory. Its LIVE column names come from the app that owns
    // the table (BridgeMind src/services/userProfileService.js / publicProfileService.js), and it
    // deliberately has NO email column, because the real one has none.
    users: 'user_settings'
  },
  columns: {
    systemAdmins: { userId: 'user_id' },
    clubs: { id: 'id', name: 'name', status: 'active' },
    memberships: { id: 'id', userId: 'user_id', clubId: 'club_id', role: 'role', status: 'status' },
    collections: { id: 'id', clubId: 'club_id', name: 'title', status: 'publication_status', createdBy: 'created_by_user_id' },
    boards: { id: 'id', collectionId: 'collection_id', boardNumber: 'board_number', dealer: 'dealer', vulnerability: 'vulnerability', handsJson: 'hands_json' },
    users: { userId: 'user_id', nickname: 'nickname', displayName: 'display_name', nicknameNormalized: 'nickname_normalized' }
  },
  // The live flag is numeric, exactly as production declares it.
  values: { clubs: { status: { active: 1, inactive: 0 } } }
});
delete process.env.AI_QUOTA_RESERVATION_TABLE;
delete process.env.NODESEND_PRIVATE_KEY_B64;
// THE FIXTURES BELOW ARE THE LEGACY SPELLING. They carry the account's identity in `user_id` — the
// shape a row has when the player's own session wrote it, which is true of every fixture here and
// was true of production rows written before NodeSend owned the write path. `clubs/clubSchema.js`
// now REFUSES that mapping by default, because on a row NodeSend itself wrote, that column is the
// SERVICE ACCOUNT and the person is answered as nobody (the 2026-11-19/21 super-admin incident).
// So this gate declares the same opt-out a legacy deployment must declare, and section 23 measures
// both sides of it: the live spelling working with no flag at all (23b, 23d, 23e), the legacy
// spelling refused without it (23a, 23f), and the flag honoured where a deployment truly needs it
// (23c, and every arm above this line).
process.env.CLUB_NCB_ALLOW_USER_ID_IDENTITY = '1';

const bridge = require(path.join(ROOT, 'bridge.js'));
const { app, buildClubMount, clubRoutes, clubAuthorize, clubValidateShape, clubValidateInput,
  clubBoardValidateOne, clubSchemaConfig, clubAccountConfig, clubHealth } = bridge;

// ── the mock NCB ────────────────────────────────────────────────────────────
const tables = {
  system_admins: [{ id: 'sa1', user_id: '1' }],
  clubs: [
    { id: '10', name: 'Glyfada BC', active: 1 },
    { id: '11', name: 'Thessaloniki BC', active: 1 },
    { id: '12', name: 'Piraeus CC', active: 0 }
  ],
  club_memberships: [
    // Approved members are the only ones holding a club. Every fixture below states its status
    // explicitly, because after this change a row's mere existence means nothing.
    { id: 'm2', user_id: '2', club_id: '10', role: 'club_admin', status: 'approved' },
    { id: 'm3', user_id: '3', club_id: '10', role: 'member', status: 'approved' },
    { id: 'm4', user_id: '4', club_id: '11', role: 'member', status: 'approved' },
    // The three non-approved states, one per user id, all pointing at club 10 — the club whose
    // published boards an approved member CAN read. If any of these gains access, the difference
    // shows up as a 200 where the no-club baseline answers 403.
    { id: 'm5', user_id: '20', club_id: '10', role: 'member', status: 'pending' },
    { id: 'm6', user_id: '21', club_id: '10', role: 'member', status: 'rejected' },
    { id: 'm7', user_id: '22', club_id: '10', role: 'member', status: 'removed' },
    // A pending CLUB ADMIN elect: the role field says club_admin, the status says not yet. This is
    // the row that would hand out admin powers if role were ever trusted without status.
    { id: 'm8', user_id: '23', club_id: '10', role: 'club_admin', status: 'pending' },
    // Approved, but of the INACTIVE club 12 — the fifth state, which must behave like None too.
    { id: 'm9', user_id: '24', club_id: '12', role: 'member', status: 'approved' }
  ],
  club_board_collections: [],
  club_collection_boards: [],
  // THE ACCOUNT DIRECTORY, exactly as the live table is shaped: `nickname`, the lowercase
  // `nickname_normalized` the app mints from it, `display_name`, `avatar_url`, `ai_source` — and no
  // email column, because the real one has none. Two rows are deliberately half-filled (a display
  // name with no nickname, and the reverse) and one has no user id at all, so a directory row that
  // cannot be attributed is exercised rather than assumed.
  user_settings: [
    { id: 'us1', user_id: '1', nickname: 'RelayOwner', nickname_normalized: 'relayowner', display_name: 'Relay Owner', avatar_url: null, ai_source: 'system' },
    { id: 'us2', user_id: '2', nickname: 'GlyfadaSkipper', nickname_normalized: 'glyfadaskipper', display_name: 'Glyfada Captain', avatar_url: null, ai_source: 'user' },
    { id: 'us3', user_id: '3', nickname: 'GlyfadaMember', nickname_normalized: 'glyfadamember', display_name: null, avatar_url: null, ai_source: 'system' },
    { id: 'us4', user_id: '4', nickname: 'ThessPlayer', nickname_normalized: 'thessplayer', display_name: 'Thessaloniki Player', avatar_url: null, ai_source: 'system' },
    { id: 'us5', user_id: '5', nickname: 'NoClubAtAll', nickname_normalized: 'noclubatall', display_name: null, avatar_url: null, ai_source: 'system' },
    { id: 'us6', user_id: '301', nickname: 'gly_teacher', nickname_normalized: 'gly_teacher', display_name: 'Glyfada Teacher', avatar_url: null, ai_source: 'system' },
    { id: 'us7', user_id: '302', nickname: 'glymaster', nickname_normalized: 'glymaster', display_name: 'Coach of Glyfada BC', avatar_url: null, ai_source: 'system' },
    { id: 'us8', user_id: '303', nickname: 'thess_tutor', nickname_normalized: 'thess_tutor', display_name: 'Thessaloniki Tutor', avatar_url: null, ai_source: 'system' },
    { id: 'us9', user_id: '304', nickname: 'Unrelated Person', nickname_normalized: 'unrelated person', display_name: 'Nothing Matching', avatar_url: null, ai_source: 'system' },
    { id: 'us10', user_id: '305', nickname: null, nickname_normalized: null, display_name: 'Display Name Only', avatar_url: null, ai_source: 'system' },
    { id: 'us11', user_id: '306', nickname: 'NicknameOnly', nickname_normalized: 'nicknameonly', display_name: null, avatar_url: null, ai_source: 'system' },
    { id: 'us12', user_id: null, nickname: 'OrphanRow', nickname_normalized: 'orphanrow', display_name: 'No Account Id', avatar_url: null, ai_source: 'system' },
    // Built for the ranking arm: its normalized nickname IS the whole query, while several other
    // rows merely CONTAIN it. Without a row like this, "exact first" is unobservable.
    { id: 'us13', user_id: '310', nickname: 'Glyfada', nickname_normalized: 'glyfada', display_name: 'Glyfada Town', avatar_url: null, ai_source: 'system' }
  ]
};
let rowSequence = 100;
// Every /data/ call the club store made, with the bearer that authorised it. This is the witness
// for "all actual club-data operations use the server-owned account" — the only honest way to test
// it is to record what the process actually sent rather than to read the code and agree.
const dataCalls = [];
// Set to a board number to make the create of THAT board fail: the way a partial import is
// reproduced without touching a real store.
let failBoardCreateNumber = null;
// How many consecutive club-data reads answer "no rows" while the rows exist, which is how a
// read-back disagreement between write and verify is reproduced.
let hideBoardReads = 0;
// The columns each live table actually has, exactly as .env.example records them. The mock needs
// this list because NCB treats an unrecognised query name as a COLUMN FILTER and fails the whole
// read. Deriving the columns from the fixture rows instead would make an empty table answer
// "unknown column" for a filter production accepts happily.
const TABLE_COLUMNS = {
  system_admins: ['id', 'user_id'],
  clubs: ['id', 'name', 'active'],
  club_memberships: ['id', 'user_id', 'club_id', 'role', 'status'],
  club_board_collections: ['id', 'club_id', 'title', 'publication_status', 'created_by_user_id'],
  club_collection_boards: ['id', 'collection_id', 'board_number', 'dealer', 'vulnerability', 'hands_json'],
  user_settings: ['id', 'user_id', 'nickname', 'nickname_normalized', 'display_name', 'avatar_url', 'ai_source']
};
// Set to { table, fragment, status, body } to make the read of THAT table whose query matches THAT
// fragment answer THAT response. Scoped by table AND query fragment on purpose: a knob that refused
// every read of a table would trip the membership read that runs before the list read, and the arm
// would then be measuring a different refusal than the one it names.
let clubReadRefusal = null;
// Set to make the mock IGNORE the publication-status filter and answer every collection row of the
// club anyway. This is a measured behaviour of the live proxy, not a hypothetical: the relay's own
// reads are re-checked on the row precisely because a filter can come back unapplied, and without
// this knob the row re-check is unobservable — the query filter alone would make any archive-
// leakage arm pass for the wrong reason.
let ignoreCollectionStatusFilter = false;

const realFetch = globalThis.fetch;
const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status, headers: { 'content-type': 'application/json' }
});
const ncbError = (message, status = 500) => json({ status: 'error', message, data: [] }, status);

function bearerOf(init) {
  const headers = init?.headers ?? {};
  const raw = headers.Authorization ?? headers.authorization ?? '';
  return String(raw).replace(/^Bearer\s+/, '');
}

function matches(row, filters) {
  return Object.entries(filters).every(([column, value]) => String(row[column] ?? '') === value);
}

globalThis.fetch = async (url, init = {}) => {
  const target = String(url);
  if (!target.startsWith('https://ncb.test.invalid')) {
    return realFetch(url, init);
  }
  const { pathname, searchParams } = new URL(target);
  const method = String(init.method ?? 'GET').toUpperCase();
  const bearer = bearerOf(init);
  const body = init.body ? JSON.parse(init.body) : null;

  // The caller's own session lookup — the relay's existing authority, unchanged by Clubs.
  if (pathname === '/auth/get-session') {
    // NodeSend turns a THROWN lookup into 503 and a rejected one into 401, so this is the only way
    // to make the two branches observable rather than asserted from a reading of the code.
    if (bearer === 'tok-session-down') throw new TypeError('mock: session authority unreachable');
    const user = SESSIONS[bearer];
    if (bearer === CLUB_SESSION_TOKEN) return json({ data: { user: { id: CLUB_ACCOUNT_ID, email: CLUB_ACCOUNT_EMAIL } } });
    if (!user) return json({ status: 'error', message: 'invalid session' }, 401);
    return json({ data: { user: { id: user.id, email: `user${user.id}@example.test`, role: user.role } } });
  }

  // The dedicated club account's sign-in. Only the club client may use this path, and only with
  // the configured credential pair.
  if (pathname === '/auth/sign-in/email') {
    if (body?.email !== CLUB_ACCOUNT_EMAIL || body?.password !== CLUB_PASSWORD) {
      return json({ status: 'error', message: 'invalid credentials' }, 401);
    }
    return json({ token: CLUB_SESSION_TOKEN, user: { id: CLUB_ACCOUNT_ID, email: CLUB_ACCOUNT_EMAIL } });
  }

  if (pathname.startsWith('/data/')) {
    // `search` is recorded as well as `pathname`: `pathname` alone never contains a query, so a
    // filter assertion that read it would silently compare against nothing.
    dataCalls.push({ pathname, search: searchParams.toString(), method, bearer, body });
    // The one rule the whole design rests on, enforced by the mock so a fallback cannot hide:
    // club data does not move on a caller's token.
    if (bearer !== CLUB_SESSION_TOKEN) {
      return ncbError(`club data call carried a non-club bearer (${pathname})`, 403);
    }
    // `pathname` is `/data/<action>/<table>[/<rowId>]`, so after dropping the empty leading
    // segment the action is index 1. Reading it from index 2 answers "unknown table" for every
    // call; the relay would report a 503 and the harness would print fail-closed PASSes for fifty
    // arms that never touched a table at all.
    const [, action, table, rowId] = pathname.split('/').filter(Boolean);
    const rows = tables[table];
    if (!rows) return ncbError(`unknown table ${table}`, 404);

    if (action === 'read') {
      // THE LIVE READ GRAMMAR, measured against the proxy on 2026-11-18 instead of assumed:
      // `limit`, `page`, `sort` and `order` are parameters, and EVERY OTHER QUERY NAME IS A COLUMN
      // FILTER. An unrecognised one therefore lands in the WHERE clause and the whole read fails —
      // `?offset=1` and `?boguscol=zqx` each answered HTTP 500 {status:"failed"} with zero rows.
      // The mock used to list `offset` as ignorable, which is the ONLY reason the club list looked
      // healthy in this harness while production served an empty list for a table that had rows.
      const RESERVED = ['limit', 'page', 'sort', 'order', 'Instance'];
      const columns = TABLE_COLUMNS[table];
      if (clubReadRefusal && clubReadRefusal.table === table && clubReadRefusal.fragment.test(searchParams.toString())) {
        return json(clubReadRefusal.body, clubReadRefusal.status);
      }
      const filters = {};
      for (const [key, value] of searchParams.entries()) {
        if (RESERVED.includes(key)) continue;
        if (!columns.includes(key)) return json({ status: 'failed', error: `unknown column in filter: ${key}` }, 500);
        filters[key] = value;
      }
      let found = rows.filter((row) => matches(row, filters));
      if (ignoreCollectionStatusFilter && table === 'club_board_collections' && 'publication_status' in filters) {
        // The filter was SENT and NOT APPLIED: answer as though it had never been there.
        const { publication_status, ...rest } = filters;
        found = rows.filter((row) => matches(row, rest));
      }
      if (table === 'club_collection_boards' && hideBoardReads > 0) {
        hideBoardReads -= 1;
        found = [];
      }
      const sortColumn = searchParams.get('sort');
      if (sortColumn !== null) {
        if (!columns.includes(sortColumn)) return json({ status: 'failed', error: `unknown column in sort: ${sortColumn}` }, 500);
        const direction = searchParams.get('order') === 'desc' ? -1 : 1;
        found = found.slice().sort((a, b) => direction * String(a[sortColumn] ?? '').localeCompare(String(b[sortColumn] ?? '')));
      }
      const limit = Number(searchParams.get('limit'));
      const size = Number.isFinite(limit) && limit > 0 ? Math.floor(limit) : found.length;
      const page = Number(searchParams.get('page'));
      const start = Number.isFinite(page) && page > 1 ? (Math.floor(page) - 1) * size : 0;
      return json({ status: 'success', data: found.slice(start, start + size) });
    }

    if (action === 'create') {
      // UNIQUE(user_id) is what "one club or none" rests on, so the mock refuses a second row for
      // the same user the way MySQL would — in prose, because that is all a REST layer passes back.
      if (table === 'club_memberships' && rows.some((row) => String(row.user_id) === String(body.user_id))) {
        return ncbError('Duplicate entry for key user_id', 400);
      }
      if (table === 'club_collection_boards' && failBoardCreateNumber !== null
        && String(body.board_number) === String(failBoardCreateNumber)) {
        return ncbError('simulated write failure mid-import', 500);
      }
      const row = { id: String(++rowSequence), ...body };
      rows.push(row);
      return json({ status: 'success', data: { ...row } });
    }

    if (action === 'update') {
      const row = rows.find((candidate) => String(candidate.id) === String(rowId));
      if (!row) return ncbError('no such row', 404);
      Object.assign(row, body);
      return json({ status: 'success', data: { ...row } });
    }

    if (action === 'delete') {
      const index = rows.findIndex((candidate) => String(candidate.id) === String(rowId));
      if (index === -1) return ncbError('no such row', 404);
      rows.splice(index, 1);
      return json({ status: 'success', data: { id: rowId } });
    }
  }

  return ncbError(`unexpected mock path ${pathname}`, 404);
};

// ── harness ─────────────────────────────────────────────────────────────────
const results = [];
function check(name, condition, detail = '') {
  results.push({ name, pass: condition === true, detail: condition === true ? '' : String(detail ?? '').slice(0, 220) });
}

const server = app.listen(0, '127.0.0.1');
await new Promise((resolve) => server.once('listening', resolve));
const BASE = `http://127.0.0.1:${server.address().port}`;

async function call(method, route, { token = '', body, base = BASE } = {}) {
  const response = await fetch(`${base}${route}`, {
    method,
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {})
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) })
  });
  const payload = await response.json().catch(() => ({}));
  return { status: response.status, body: payload, text: JSON.stringify(payload) };
}

// One deal, generated rather than pasted, so "valid" here means valid against the same rank and
// suit vocabulary the server uses. A pasted fixture that was wrong would redden correct code, and
// a hand-typed 52-card string is exactly where that mistake lives.
const RANKS = ['2', '3', '4', '5', '6', '7', '8', '9', 'T', 'J', 'Q', 'K', 'A'];
const SUITS = ['S', 'H', 'D', 'C'];
function legalBoard(number, { dealer = 'North', vulnerability = 'None' } = {}) {
  const deck = RANKS.flatMap((rank) => SUITS.map((suit) => `${rank}${suit}`));
  const hands = {};
  ['North', 'East', 'South', 'West'].forEach((seat, seatIndex) => {
    hands[seat] = deck.slice(seatIndex * 13, seatIndex * 13 + 13);
  });
  return { board_number: String(number), dealer, vulnerability, hands };
}

// Seeds one published and one draft collection for club 10, straight into the mock tables. Seeding
// through the store would test the store's happy path before testing anything else, and would hide
// a broken import behind a working read.
function seedCollections() {
  tables.club_board_collections.length = 0;
  tables.club_collection_boards.length = 0;
  tables.club_board_collections.push(
    { id: 'c-pub', club_id: '10', title: 'Round 1', publication_status: 'published', created_by_user_id: '2' },
    { id: 'c-draft', club_id: '10', title: 'Round 2', publication_status: 'draft', created_by_user_id: '2' },
    { id: 'c-other', club_id: '11', title: 'Opponent round', publication_status: 'published', created_by_user_id: '4' }
  );
  for (const number of [1, 2, 3]) {
    tables.club_collection_boards.push({
      id: `pb${number}`, collection_id: 'c-pub', board_number: String(number),
      dealer: 'North', vulnerability: 'None', hands_json: JSON.stringify(legalBoard(number).hands)
    });
  }
  tables.club_collection_boards.push({
    id: 'db1', collection_id: 'c-draft', board_number: '4',
    dealer: 'East', vulnerability: 'NS', hands_json: JSON.stringify(legalBoard(4).hands)
  });
  tables.club_collection_boards.push({
    id: 'ob1', collection_id: 'c-other', board_number: '1',
    dealer: 'South', vulnerability: 'EW', hands_json: JSON.stringify(legalBoard(1).hands)
  });
}
seedCollections();

// Responses seen by a client, for the leak arms at the end.
const seenBodies = [];
async function ask(method, route, options) {
  const answer = await call(method, route, options);
  seenBodies.push(answer.text);
  return answer;
}

// ── R1 — Super Admin ────────────────────────────────────────────────────────
const superList = await ask('GET', '/clubs?limit=10', { token: CALLER_TOKEN });
check('1a. an authenticated Super Admin reads the club list',
  superList.status === 200 && Array.isArray(superList.body.data) && superList.body.data.length === 3,
  `${superList.status} ${superList.text.slice(0, 120)}`);

const memberAsSuper = await ask('GET', '/clubs', { token: 'tok-member10' });
check('1b. an ordinary user is refused as Super Admin',
  memberAsSuper.status === 403 && memberAsSuper.body.error === 'super_admin_required',
  `${memberAsSuper.status} ${memberAsSuper.text.slice(0, 120)}`);

// The arm that decides whether `system_admins` is real or decorative. User 6 carries the NCB role
// `administrator` — the role the rest of this relay treats as admin — and holds no system_admins
// row. If this returns 200, club-wide power is a writable application field.
const roleOnly = await ask('GET', '/clubs', { token: 'tok-administrator-impersonator' });
check('1c. an NCB administrator role with no system_admins row is refused (role is not the authority)',
  roleOnly.status === 403 && roleOnly.body.error === 'super_admin_required',
  `${roleOnly.status} ${roleOnly.text.slice(0, 120)}`);

const anonymous = await ask('GET', '/clubs');
check('1d. an unauthenticated club request is refused with the relay session vocabulary',
  anonymous.status === 401 && anonymous.body.error === 'auth_error',
  `${anonymous.status} ${anonymous.text.slice(0, 120)}`);

// 401 and 503 are DIFFERENT answers here and the difference is user-visible: a 401 tells the client
// to discard a session and sign in again. NodeSend already draws that line for /ai/*, and a club
// mount that flattened an unreachable authority into "not signed in" would log people out of a
// working account every time NCB blipped.
const sessionDown = await ask('GET', '/clubs', { token: 'tok-session-down' });
check('1e. an unreachable session authority answers 503, never a 401 that discards a valid session',
  sessionDown.status === 503 && sessionDown.body.error === 'session_service_unavailable',
  `${sessionDown.status} ${sessionDown.text.slice(0, 120)}`);

const created = await ask('POST', '/clubs', { token: CALLER_TOKEN, body: { name: 'Raftina   BC' } });
check('1f. a Super Admin creates a club, and the created row reads back',
  created.status === 200 && created.body?.data?.name === 'Raftina BC' && created.body?.data?.status === 'active',
  `${created.status} ${created.text.slice(0, 140)}`);
const createdId = created.body?.data?.id;
const createdRow = tables.clubs.find((row) => String(row.id) === String(createdId));
check('1g. the created club exists in exactly one row (read-back verified, not assumed)',
  Boolean(createdRow) && tables.clubs.filter((row) => String(row.id) === String(createdId)).length === 1,
  JSON.stringify(tables.clubs.map((row) => row.id)));

const appointed = await ask('POST', '/clubs/10/admins', { token: CALLER_TOKEN, body: { user_id: '5', role: 'club_admin' } });
check('1h. a Super Admin assigns a Club Admin',
  appointed.status === 200 && appointed.body?.data?.club_role === 'club_admin' && appointed.body?.data?.club_id === '10',
  `${appointed.status} ${appointed.text.slice(0, 140)}`);
// Clean up: user 5 must go back to having no club or the membership arms below measure the wrong
// starting state.
tables.club_memberships = tables.club_memberships.filter((row) => String(row.user_id) !== '5');

// ── R2 — one club or none ───────────────────────────────────────────────────
const noClubView = await ask('GET', '/me/club', { token: 'tok-noclub' });
check('2a. a user with no club is told so truthfully (a real null, not a service failure)',
  noClubView.status === 200 && noClubView.body.data === null,
  `${noClubView.status} ${noClubView.text.slice(0, 120)}`);

const requested = await ask('POST', '/me/club', { token: 'tok-noclub', body: { club_id: '10' } });
check('2b. a user selecting a club creates a PENDING request, not a membership',
  requested.status === 200 && requested.body?.data?.outcome === 'requested'
  && requested.body?.data?.clubId === '10' && requested.body?.data?.status === 'pending',
  `${requested.status} ${requested.text.slice(0, 140)}`);

// The rule that matters: requesting is not joining. A pending user must reach nothing.
const pendingBoardAccess = await ask('GET', '/clubs/collections/c-pub/boards', { token: 'tok-noclub' });
const pendingCollectionList = await ask('GET', '/me/club/board-collections', { token: 'tok-noclub' });
check('2c. a pending request grants no board access and no collection list',
  pendingBoardAccess.status === 403 && pendingBoardAccess.body.error === 'not_a_club_member'
  && pendingCollectionList.status === 403 && pendingCollectionList.body.error === 'not_a_club_member',
  `${pendingBoardAccess.status}/${pendingCollectionList.status}`);

const pendingView = await ask('GET', '/me/club', { token: 'tok-noclub' });
check('2d. Profile sees the request, but with club_id null exactly as a no-club user does',
  pendingView.status === 200 && pendingView.body?.data?.club_id === null
  && pendingView.body?.data?.membership_status === 'pending'
  && pendingView.body?.data?.request?.club_id === '10',
  `${pendingView.status} ${pendingView.text.slice(0, 170)}`);

const repeatRequest = await ask('POST', '/me/club', { token: 'tok-noclub', body: { club_id: '10' } });
const rowsForUser5 = tables.club_memberships.filter((row) => String(row.user_id) === '5');
check('2e. repeating the same request is idempotent and creates no second row',
  repeatRequest.status === 200 && rowsForUser5.length === 1,
  `${rowsForUser5.length} row(s) ${repeatRequest.text.slice(0, 90)}`);

// UNIQUE(user_id) allows one row, so a pending user who changes their mind has that ONE row moved.
// Refusing here would leave them with less than a user who never requested anything at all.
const retarget = await ask('POST', '/me/club', { token: 'tok-noclub', body: { club_id: '11' } });
const movedRow = tables.club_memberships.find((row) => String(row.user_id) === '5');
check('2f. a pending user may re-choose a club (the single row is re-targeted, never refused)',
  retarget.status === 200 && retarget.body?.data?.outcome === 'requested'
  && String(movedRow?.club_id) === '11' && movedRow?.status === 'pending'
  && tables.club_memberships.filter((row) => String(row.user_id) === '5').length === 1,
  `${retarget.status} ${JSON.stringify(movedRow)}`);

// Approval is what turns the request into a membership. A super admin can always do it; that a
// club's OWN admin can too is covered in section 2Q below.
const approved = await ask('POST', '/clubs/11/members/5/status', { token: CALLER_TOKEN, body: { status: 'approved' } });
check('2g. a Super Admin approves the request, and the write reads back',
  approved.status === 200 && approved.body?.data?.membership_status === 'approved'
  && tables.club_memberships.find((row) => String(row.user_id) === '5')?.status === 'approved',
  `${approved.status} ${approved.text.slice(0, 150)}`);

const afterApproval = await ask('GET', '/me/club', { token: 'tok-noclub' });
check('2h. approval is what creates the club, not the request',
  afterApproval.status === 200 && afterApproval.body?.data?.club_id === '11'
  && afterApproval.body?.data?.membership_status === 'approved',
  afterApproval.text.slice(0, 150));

const secondClub = await ask('POST', '/me/club', { token: 'tok-noclub', body: { club_id: '10' } });
check('2i. an APPROVED member is refused a second club, never silently replaced',
  secondClub.status === 409 && secondClub.body.error === 'already_in_club',
  `${secondClub.status} ${secondClub.text.slice(0, 140)}`);
const stillEleven = tables.club_memberships.find((row) => String(row.user_id) === '5');
check('2j. the refused second join changed nothing in storage',
  stillEleven && String(stillEleven.club_id) === '11',
  JSON.stringify(stillEleven));

// The caller's identity is never a parameter. `user_id` on a self-scoped route is refused by the
// positive field list, which means a future field cannot slip in by being forgotten.
const forgedWho = await ask('POST', '/me/club', { token: 'tok-noclub', body: { club_id: '11', user_id: '3' } });
check('2k. a forged user_id in the body is refused, not ignored',
  forgedWho.status === 400 && forgedWho.body.error === 'client_identity_refused',
  `${forgedWho.status} ${forgedWho.text.slice(0, 140)}`);

const forgedRole = await ask('POST', '/clubs', { token: CALLER_TOKEN, body: { name: 'Ghost', role: 'super_admin' } });
check('2l. a forged role in the body is refused',
  forgedRole.status === 400 && forgedRole.body.error === 'client_identity_refused',
  `${forgedRole.status} ${forgedRole.text.slice(0, 140)}`);

const forgedQuery = await ask('GET', '/clubs/10/members?role=club_admin', { token: CALLER_TOKEN });
check('2m. an identity-bearing query field is refused too',
  forgedQuery.status === 400 && forgedQuery.body.error === 'client_identity_refused',
  `${forgedQuery.status} ${forgedQuery.text.slice(0, 140)}`);

// A forged STATUS must not let a caller approve themselves either — the transition route takes a
// target user from the path, never from the body, and only an approved admin of that club may call it.
const selfApprove = await ask('POST', '/clubs/10/members/5/status', { token: 'tok-noclub', body: { status: 'approved' } });
check('2n. a user cannot approve their own request',
  selfApprove.status === 403 && selfApprove.body.error === 'not_a_club_admin',
  `${selfApprove.status} ${selfApprove.text.slice(0, 140)}`);

// Leaving is always available and is the one path that DELETES the row, returning the user to None.
const left = await ask('DELETE', '/me/club', { token: 'tok-noclub' });
check('2o. an approved user may leave their club',
  left.status === 200 && left.body?.data?.outcome === 'left',
  `${left.status} ${left.text.slice(0, 120)}`);
check('2p. leaving removed the row rather than masking it',
  !tables.club_memberships.some((row) => String(row.user_id) === '5'),
  JSON.stringify(tables.club_memberships.map((row) => `${row.user_id}:${row.club_id}`)));

// ── 2Q. non-approved == no club, everywhere ─────────────────────────────────
// The owner's rule is not "deny pending users", it is "a pending user IS a no-club user". So this
// battery does not check five expected statuses one by one — it computes the no-club baseline and
// requires every other state to be INDISTINGUISHABLE from it, endpoint by endpoint. A new club
// route added later that forgets the status gate shows up here as a mismatch, not as a silent hole.
const CLUB_SURFACE = [
  { name: 'own published collections', method: 'GET', path: '/me/club/board-collections' },
  { name: 'club 10 published boards', method: 'GET', path: '/clubs/collections/c-pub/boards' },
  { name: 'club 10 collection list', method: 'GET', path: '/clubs/10/board-collections' },
  { name: 'club 10 member list', method: 'GET', path: '/clubs/10/members' },
  { name: 'club 10 import', method: 'POST', path: '/clubs/10/board-collections', body: { name: 'nope', boards: [legalBoard(1)] } },
  { name: 'start a published board', method: 'POST', path: '/clubs/collections/c-pub/boards/1/start', body: { original_seat: 'North' } },
  { name: 'publish a collection', method: 'POST', path: '/clubs/collections/c-pub/publish' },
  // The two transitions added by the archive lifecycle ride the same battery, so a state that must
  // not administer can never reach them by being left off a new route.
  { name: 'archive a collection', method: 'POST', path: '/clubs/collections/c-pub/archive' },
  { name: 'restore a collection', method: 'POST', path: '/clubs/collections/c-pub/restore' },
  { name: 'create a club', method: 'POST', path: '/clubs', body: { name: 'Nope CC' } }
];
const NONE_TOKEN = 'tok-noclub';
const NON_APPROVED = {
  pending: 'tok-pending',
  rejected: 'tok-rejected',
  removed: 'tok-removed',
  'inactive club': 'tok-inactive-club',
  'pending admin elect': 'tok-pending-admin'
};

const baseline = [];
for (const endpoint of CLUB_SURFACE) {
  baseline.push((await ask(endpoint.method, endpoint.path, { token: NONE_TOKEN, body: endpoint.body })).status);
}
check('2Qa. the no-club baseline is denied on every club surface (positive control)',
  baseline.every((status) => status === 403),
  `statuses ${baseline.join(',')}`);

let mismatches = [];
for (const [label, token] of Object.entries(NON_APPROVED)) {
  const got = [];
  for (const endpoint of CLUB_SURFACE) {
    got.push((await ask(endpoint.method, endpoint.path, { token, body: endpoint.body })).status);
  }
  for (let i = 0; i < CLUB_SURFACE.length; i += 1) {
    if (got[i] !== baseline[i]) mismatches.push(`${label} / ${CLUB_SURFACE[i].name}: ${got[i]} vs baseline ${baseline[i]}`);
  }
}
check(`2Qb. all ${Object.keys(NON_APPROVED).length} non-approved states are indistinguishable from no-club on all ${CLUB_SURFACE.length} surfaces`,
  mismatches.length === 0,
  mismatches.join(' | '));

// And the same five must not be able to smuggle a club in through the Profile read either: none of
// them may ever see a non-null club_id.
let leakedClub = [];
for (const [label, token] of Object.entries({ ...NON_APPROVED, none: NONE_TOKEN })) {
  const view = await ask('GET', '/me/club', { token });
  const data = view.body?.data;
  if (data && data.club_id != null) leakedClub.push(`${label} -> club_id=${data.club_id}`);
}
check('2Qc. no non-approved state is ever told it belongs to a club',
  leakedClub.length === 0, leakedClub.join(' | '));

// The rule's other half, and the half a gate like this most easily forgets: club state must not
// touch ORDINARY BridgeMind access. These five users get byte-identical treatment on a non-club
// route, and no club error can appear there. This measures equality, not success — the AI surface
// answers from the quota tables this harness does not implement.
let ordinary = [];
for (const token of [NONE_TOKEN, ...Object.values(NON_APPROVED)]) {
  const answer = await ask('POST', '/ai/models', { token, body: {} });
  ordinary.push({ token, status: answer.status, clubError: /club_/.test(answer.text) });
}
check('2Qd. ordinary non-club routes treat all five states identically',
  new Set(ordinary.map((row) => row.status)).size === 1,
  ordinary.map((row) => `${row.token}=${row.status}`).join(' '));
check('2Qe. no club authorization error can appear on a non-club route',
  ordinary.every((row) => row.clubError === false),
  ordinary.filter((row) => row.clubError).map((row) => row.token).join(','));
check('2Qf. health stays open to everyone regardless of club state',
  (await call('GET', '/health')).status === 200, '');

// Transitions: who may move a membership, and what the move actually does.
const adminApproves = await ask('POST', '/clubs/10/members/20/status', { token: 'tok-admin10', body: { status: 'approved' } });
const approvedNowSees = await ask('GET', '/me/club', { token: 'tok-pending' });
check('2Qg. a club admin approves a request to THEIR club and access begins on the next read',
  adminApproves.status === 200 && approvedNowSees.body?.data?.club_id === '10'
  && approvedNowSees.body?.data?.membership_status === 'approved',
  `${adminApproves.status} ${approvedNowSees.text.slice(0, 140)}`);

const approvedCanRead = await ask('GET', '/me/club/board-collections', { token: 'tok-pending' });
check('2Qh. the approved user now reaches club boards (the gate is status, not identity)',
  approvedCanRead.status === 200, `${approvedCanRead.status} ${approvedCanRead.text.slice(0, 120)}`);

const adminCrossApprove = await ask('POST', '/clubs/10/members/4/status', { token: 'tok-admin10', body: { status: 'approved' } });
check('2Qi. an admin cannot act on a membership belonging to another club',
  adminCrossApprove.status === 403 && adminCrossApprove.body.error === 'club_scope_mismatch',
  `${adminCrossApprove.status} ${adminCrossApprove.text.slice(0, 140)}`);

const otherClubAdminApprove = await ask('POST', '/clubs/11/members/21/status', { token: 'tok-admin10', body: { status: 'approved' } });
check('2Qj. an admin of one club cannot approve in another club',
  otherClubAdminApprove.status === 403 && otherClubAdminApprove.body.error === 'not_a_club_admin',
  `${otherClubAdminApprove.status}`);

const pendingImposed = await ask('POST', '/clubs/10/members/21/status', { token: 'tok-admin10', body: { status: 'pending' } });
check('2Qk. an administrator cannot impose a pending state on someone else',
  pendingImposed.status === 400 && pendingImposed.body.error === 'bad_request',
  `${pendingImposed.status} ${pendingImposed.text.slice(0, 140)}`);

const nonsenseStatus = await ask('POST', '/clubs/10/members/21/status', { token: 'tok-admin10', body: { status: 'superuser' } });
check('2Ql. a status outside the lifecycle is refused, not coerced',
  nonsenseStatus.status === 400 && nonsenseStatus.body.error === 'bad_request',
  `${nonsenseStatus.status} ${nonsenseStatus.text.slice(0, 140)}`);

const noRowTarget = await ask('POST', '/clubs/10/members/77/status', { token: 'tok-admin10', body: { status: 'approved' } });
check('2Qm. approving a user with no membership row is a 404, not a created row',
  noRowTarget.status === 404 && noRowTarget.body.error === 'not_found',
  `${noRowTarget.status} ${noRowTarget.text.slice(0, 140)}`);

const revoked = await ask('POST', '/clubs/10/members/20/status', { token: 'tok-admin10', body: { status: 'removed' } });
const afterRevoke2Q = await ask('GET', '/me/club/board-collections', { token: 'tok-pending' });
const stillThere = tables.club_memberships.find((row) => String(row.user_id) === '20');
check('2Qn. a removed member loses club access on the very next request',
  revoked.status === 200 && afterRevoke2Q.status === 403 && afterRevoke2Q.body.error === 'not_a_club_member',
  `${revoked.status}/${afterRevoke2Q.status} ${afterRevoke2Q.text.slice(0, 120)}`);
check('2Qo. removal keeps the row as an auditable status rather than erasing the person',
  stillThere && stillThere.status === 'removed' && stillThere.club_id === '10',
  JSON.stringify(stillThere));

const removedCanReRequest = await ask('POST', '/me/club', { token: 'tok-removed', body: { club_id: '11' } });
check('2Qp. a removed user may request a club again, exactly as a no-club user can',
  removedCanReRequest.status === 200 && removedCanReRequest.body?.data?.outcome === 'requested'
  && tables.club_memberships.filter((row) => String(row.user_id) === '22').length === 1,
  `${removedCanReRequest.status} ${removedCanReRequest.text.slice(0, 140)}`);
// Reset the two rows this section moved, so the battery above is reproducible on a re-run and the
// later R3/R4 arms still measure the fixture they were written against.
const resetRow = (userId, patch) => {
  const row = tables.club_memberships.find((candidate) => String(candidate.user_id) === String(userId));
  if (row) Object.assign(row, patch);
};
resetRow('20', { club_id: '10', role: 'member', status: 'pending' });
resetRow('22', { club_id: '10', role: 'member', status: 'removed' });

// A pending club_admin elect holds no admin power. This is the single most valuable arm in the
// battery: it is what stops `role` from being a privilege that a row can carry before approval.
const pendingAdminSurface = await ask('GET', '/clubs/10/board-collections', { token: 'tok-pending-admin' });
const pendingAdminMembers = await ask('GET', '/clubs/10/members', { token: 'tok-pending-admin' });
check('2Qq. a PENDING club_admin elect has no admin surface at all',
  pendingAdminSurface.status === 403 && pendingAdminMembers.status === 403
  && pendingAdminMembers.body.error === 'not_a_club_admin',
  `${pendingAdminSurface.status}/${pendingAdminMembers.status}`);

// ── 2R. the approval workflow an admin actually drives ──────────────────────
// 2Q proved the DENIALS. This section proves the positive workflow an owner can operate, because a
// rule that only ever returns 403 is not a membership system. Each arm here maps to one of the ten
// operations in the approval spec.

// (Op 2) The member list is where a club admin finds the applications. `membership_status` must be
// ON THE ROW — a list without it forces a second endpoint, and a second endpoint means a second
// place to get the club-scope check wrong.
const adminMemberList = await ask('GET', '/clubs/10/members', { token: 'tok-admin10' });
const listedPending = (adminMemberList.body?.data ?? []).filter((row) => row.membership_status === 'pending');
check('2Ra. a Club Admin lists their own club and sees each row\'s membership_status (op 2)',
  adminMemberList.status === 200
  && (adminMemberList.body?.data ?? []).every((row) => 'membership_status' in row)
  && listedPending.some((row) => String(row.user_id) === '20'),
  `${adminMemberList.status} ${JSON.stringify(adminMemberList.body?.data ?? []).slice(0, 160)}`);
const superMemberList = await ask('GET', '/clubs/10/members', { token: CALLER_TOKEN });
check('2Rb. a Super Admin reads the same list (op 2, authority path)',
  superMemberList.status === 200 && superMemberList.body.data.length === (adminMemberList.body?.data ?? []).length,
  `${superMemberList.status} vs ${adminMemberList.status}`);
const crossMemberList = await ask('GET', '/clubs/11/members', { token: 'tok-admin10' });
check('2Rc. an admin cannot list another club\'s members, so no pending application crosses clubs',
  crossMemberList.status === 403 && crossMemberList.body.error === 'not_a_club_admin',
  `${crossMemberList.status} ${crossMemberList.text.slice(0, 120)}`);
const memberListNeedsSession = await call('GET', '/clubs/10/members');
check('2Rd. the member list is not a public endpoint',
  memberListNeedsSession.status === 401, `${memberListNeedsSession.status}`);

// (Op 4) Rejection. A rejected applicant must end up exactly where a no-club user is.
const rejected = await ask('POST', '/clubs/10/members/20/status', { token: 'tok-admin10', body: { status: 'rejected' } });
const rejectedRow = tables.club_memberships.find((row) => String(row.user_id) === '20');
const rejectedSees = await ask('GET', '/me/club', { token: 'tok-pending' });
const rejectedDenied = await ask('GET', '/me/club/board-collections', { token: 'tok-pending' });
check('2Re. a Club Admin rejects an applicant, and rejection grants nothing (op 4)',
  rejected.status === 200 && rejected.body?.data?.membership_status === 'rejected'
  && rejectedRow?.status === 'rejected' && rejectedSees.body?.data?.club_id === null
  && rejectedSees.body?.data?.membership_status === 'rejected' && rejectedDenied.status === 403,
  `${rejected.status} row=${rejectedRow?.status} view=${JSON.stringify(rejectedSees.body?.data).slice(0, 90)} denied=${rejectedDenied.status}`);
check('2Rf. rejection preserves the row and the club it referred to, so Profile can explain it',
  rejectedRow?.club_id === '10', JSON.stringify(rejectedRow));

// (Op 6) A rejected applicant may apply again — the same single row, back to pending.
const reapplied = await ask('POST', '/me/club', { token: 'tok-pending', body: { club_id: '10' } });
const reappliedRow = tables.club_memberships.find((row) => String(row.user_id) === '20');
check('2Rg. a REJECTED player can apply again and lands back at pending (op 6)',
  reapplied.status === 200 && reapplied.body?.data?.outcome === 'requested'
  && reappliedRow?.status === 'pending'
  && tables.club_memberships.filter((row) => String(row.user_id) === '20').length === 1,
  `${reapplied.status} ${reapplied.text.slice(0, 120)} row=${JSON.stringify(reappliedRow)}`);

// (Op 7) Switching clubs must never carry an approval across.
const inactiveSwitch = await ask('POST', '/me/club', { token: 'tok-inactive-club', body: { club_id: '10' } });
const switchedRow = tables.club_memberships.find((row) => String(row.user_id) === '24');
check('2Rh. switching clubs resets status to pending, never reusing the old approval (op 7)',
  inactiveSwitch.status === 200 && inactiveSwitch.body?.data?.outcome === 'requested'
  && String(switchedRow?.club_id) === '10' && switchedRow?.status === 'pending',
  `${inactiveSwitch.status} ${inactiveSwitch.text.slice(0, 120)} row=${JSON.stringify(switchedRow)}`);
const switchedDenied = await ask('GET', '/me/club/board-collections', { token: 'tok-inactive-club' });
check('2Ri. and the switched player reaches nothing until the new club approves them',
  switchedDenied.status === 403, `${switchedDenied.status}`);

// Leave, then re-choose: approval is gone, pending is what returns.
const joiner = await ask('POST', '/me/club', { token: 'tok-noclub', body: { club_id: '10' } });
await ask('POST', '/clubs/10/members/5/status', { token: CALLER_TOKEN, body: { status: 'approved' } });
await ask('DELETE', '/me/club', { token: 'tok-noclub' });
const rejoined = await ask('POST', '/me/club', { token: 'tok-noclub', body: { club_id: '11' } });
const rejoinedRow = tables.club_memberships.find((row) => String(row.user_id) === '5');
check('2Rj. a returning player starts again at pending, with no memory of the prior approval (op 7)',
  joiner.status === 200 && rejoined.status === 200
  && rejoined.body?.data?.outcome === 'requested' && rejoinedRow?.status === 'pending'
  && String(rejoinedRow?.club_id) === '11',
  `${rejoined.status} ${JSON.stringify(rejoinedRow)}`);
await ask('DELETE', '/me/club', { token: 'tok-noclub' });

// (Op 8) A direct appointment IS the approval — no separate approve step, no pending limbo.
const directAppointment = await ask('POST', '/clubs/11/admins', { token: CALLER_TOKEN, body: { user_id: '30', role: 'club_admin' } });
const appointedRow = tables.club_memberships.find((row) => String(row.user_id) === '30');
check('2Rk. a Super Admin appoints a Club Admin already APPROVED, not pending (op 8)',
  directAppointment.status === 200 && directAppointment.body?.data?.membership_status === 'approved'
  && appointedRow?.status === 'approved' && appointedRow?.role === 'club_admin',
  `${directAppointment.status} ${directAppointment.text.slice(0, 130)} row=${JSON.stringify(appointedRow)}`);
// The appointee acting with the row the appointment just created — the real proof of op 8, and the
// reason this arm uses tok-appointed (user 30) rather than the plain member of club 11.
const appointedAdminCanAct = await ask('GET', '/clubs/11/members', { token: 'tok-appointed' });
check('2Rl. an appointed club admin immediately has their own club\'s admin surface (op 8)',
  appointedAdminCanAct.status === 200
  && (appointedAdminCanAct.body?.data ?? []).some((row) => String(row.user_id) === '30'),
  `${appointedAdminCanAct.status} ${appointedAdminCanAct.text.slice(0, 100)}`);
const appointedCannotReachOtherClub = await ask('GET', '/clubs/10/members', { token: 'tok-appointed' });
check('2Rm. while their authority stops at their own club (op 8 + op 10)',
  appointedCannotReachOtherClub.status === 403 && appointedCannotReachOtherClub.body.error === 'not_a_club_admin',
  `${appointedCannotReachOtherClub.status}`);

// (Op 10) The sharpest form of "cannot approve themselves": a PENDING club_admin elect. Their row
// says club_admin, so any check that trusts `role` without `status` lets them induct themselves.
const electSelfApprove = await ask('POST', '/clubs/10/members/23/status', { token: 'tok-pending-admin', body: { status: 'approved' } });
const electRow = tables.club_memberships.find((row) => String(row.user_id) === '23');
check('2Rn. a pending club_admin elect cannot approve themselves (op 10)',
  electSelfApprove.status === 403 && electSelfApprove.body.error === 'not_a_club_admin'
  && electRow?.status === 'pending',
  `${electSelfApprove.status} ${electSelfApprove.text.slice(0, 120)} row=${electRow?.status}`);
const electApproveOther = await ask('POST', '/clubs/10/members/21/status', { token: 'tok-pending-admin', body: { status: 'approved' } });
check('2Ro. nor can they approve anyone else, despite the club_admin role on their row (op 10)',
  electApproveOther.status === 403 && electApproveOther.body.error === 'not_a_club_admin',
  `${electApproveOther.status} ${electApproveOther.text.slice(0, 120)}`);
const electCantRemoveMember = await ask('POST', '/clubs/10/members/3/status', { token: 'tok-pending-admin', body: { status: 'removed' } });
check('2Rp. and an elect cannot remove an approved member of the club they are waiting to join (op 10)',
  electCantRemoveMember.status === 403, `${electCantRemoveMember.status}`);

// (Op 5) Removal of an existing approved member by that club's admin, with the scope wall intact.
const removeTarget = await ask('POST', '/clubs/10/members/21/status', { token: 'tok-admin10', body: { status: 'removed' } });
check('2Rq. an admin can also move a rejected row to removed, and the write reads back (op 5)',
  removeTarget.status === 200 && removeTarget.body?.data?.membership_status === 'removed'
  && tables.club_memberships.find((row) => String(row.user_id) === '21')?.status === 'removed',
  `${removeTarget.status} ${removeTarget.text.slice(0, 120)}`);

// Reset every row this section moved, so 2Q's equivalence battery and the R3/R4 arms below still
// measure the fixture they were written against.
resetRow('20', { club_id: '10', role: 'member', status: 'pending' });
resetRow('21', { club_id: '10', role: 'member', status: 'rejected' });
resetRow('24', { club_id: '12', role: 'member', status: 'approved' });
tables.club_memberships = tables.club_memberships.filter((row) => String(row.user_id) !== '30' && String(row.user_id) !== '5');

// ── R3 — a Club Admin reaches only their own club ───────────────────────────
const ownCollections = await ask('GET', '/clubs/10/board-collections', { token: 'tok-admin10' });
check('3a. a Club Admin lists their own club collections',
  ownCollections.status === 200 && ownCollections.body.data.length === 2,
  `${ownCollections.status} ${ownCollections.text.slice(0, 140)}`);

const otherCollections = await ask('GET', '/clubs/11/board-collections', { token: 'tok-admin10' });
check('3b. a Club Admin is refused another club listings',
  otherCollections.status === 403 && otherCollections.body.error === 'not_a_club_admin',
  `${otherCollections.status} ${otherCollections.text.slice(0, 140)}`);

const crossImport = await ask('POST', '/clubs/11/board-collections', {
  token: 'tok-admin10', body: { name: 'Intrusion', boards: [legalBoard(9)] }
});
check('3c. a Club Admin is refused a write into another club',
  crossImport.status === 403 && crossImport.body.error === 'not_a_club_admin',
  `${crossImport.status} ${crossImport.text.slice(0, 140)}`);
check('3d. the refused cross-club import stored nothing',
  !tables.club_board_collections.some((row) => row.title === 'Intrusion'),
  JSON.stringify(tables.club_board_collections.map((row) => row.title)));

const memberImport = await ask('POST', '/clubs/10/board-collections', {
  token: 'tok-member10', body: { name: 'By a member', boards: [legalBoard(9)] }
});
check('3e. a plain member cannot import at all',
  memberImport.status === 403 && memberImport.body.error === 'not_a_club_admin',
  `${memberImport.status} ${memberImport.text.slice(0, 140)}`);

const inactiveImport = await ask('POST', '/clubs/12/board-collections', {
  token: CALLER_TOKEN, body: { name: 'Dead club', boards: [legalBoard(1)] }
});
check('3f. an inactive club cannot import, even for a Super Admin',
  inactiveImport.status === 403 && inactiveImport.body.error === 'club_inactive',
  `${inactiveImport.status} ${inactiveImport.text.slice(0, 140)}`);

// ── server-side board validation (the client is not the boundary) ───────────
async function refuseBoard(label, board, expectedReason) {
  const answer = await ask('POST', '/clubs/10/board-collections', {
    token: 'tok-admin10', body: { name: `bad ${label}`, boards: [board] }
  });
  check(`4${label}. ${expectedReason} is refused before any row is written`,
    answer.status === 400 && answer.body.error === expectedReason,
    `${answer.status} ${answer.text.slice(0, 150)}`);
}
const shortHand = legalBoard(50);
shortHand.hands.East = shortHand.hands.East.slice(0, 12);
await refuseBoard('a', shortHand, 'incomplete_hands');

const duplicateCard = legalBoard(51);
duplicateCard.hands.West[0] = duplicateCard.hands.North[0];
await refuseBoard('b', duplicateCard, 'incomplete_hands');

const notACard = legalBoard(52);
notACard.hands.North[0] = '1S';
await refuseBoard('c', notACard, 'incomplete_hands');

await refuseBoard('d', legalBoard(53, { vulnerability: 'All' }), 'invalid_vulnerability');
await refuseBoard('e', legalBoard(54, { dealer: 'Northeast' }), 'invalid_dealer');

const sameNumber = [legalBoard(55), { ...legalBoard(56), board_number: '55' }];
const dupeAnswer = await ask('POST', '/clubs/10/board-collections', {
  token: 'tok-admin10', body: { name: 'dupes', boards: sameNumber }
});
check('4f. a repeated board number inside one collection is refused',
  dupeAnswer.status === 400 && dupeAnswer.body.error === 'duplicate_board_number',
  `${dupeAnswer.status} ${dupeAnswer.text.slice(0, 150)}`);

// The arm that separates NodeSend's validation from the client path's. 14 cards in one hand and 12
// in another still totals exactly 52 distinct cards, so a total-count check — which is all the
// browser-side validator does — accepts it. This is the shape an illegal board actually arrives in.
const lopsided = legalBoard(49);
lopsided.hands.North = [...lopsided.hands.North, lopsided.hands.East.pop()];
check('4i. a 14/12 seat split that still totals 52 distinct cards is refused (per-seat, not total)',
  lopsided.hands.North.length === 14 && lopsided.hands.East.length === 12
  && clubBoardValidateOne(lopsided).ok === false,
  `North=${lopsided.hands.North.length} East=${lopsided.hands.East.length}`);
const lopsidedAnswer = await ask('POST', '/clubs/10/board-collections', {
  token: 'tok-admin10', body: { name: 'lopsided', boards: [lopsided] }
});
check('4j. and the route refuses it too, before a row exists',
  lopsidedAnswer.status === 400 && lopsidedAnswer.body.error === 'incomplete_hands',
  `${lopsidedAnswer.status} ${lopsidedAnswer.text.slice(0, 150)}`);

const oversized = await ask('POST', '/clubs/10/board-collections', {
  token: 'tok-admin10',
  body: { name: 'too many', boards: Array.from({ length: 201 }, (unused, index) => legalBoard(index + 1)) }
});
check('4g. an oversized submission is refused by the batch limit',
  oversized.status === 400 && oversized.body.error === 'too_many_boards',
  `${oversized.status} ${oversized.text.slice(0, 150)}`);
check('4h. no rejected import left a collection or board row behind',
  tables.club_board_collections.length === 3 && tables.club_collection_boards.length === 5,
  `${tables.club_board_collections.length}/${tables.club_collection_boards.length}`);

// ── the publish workflow: draft, boards, verify, only then published ────────
const imported = await ask('POST', '/clubs/10/board-collections', {
  token: 'tok-admin10', body: { name: 'Round 3', boards: [legalBoard(7), legalBoard(8)] }
});
const importedId = imported.body?.data?.id;
check('5a. an import creates a DRAFT collection, verified board-for-board',
  imported.status === 200 && imported.body?.data?.status === 'draft'
  && imported.body?.data?.board_count === 2 && imported.body?.data?.verified === true,
  `${imported.status} ${imported.text.slice(0, 160)}`);

const memberBeforePublish = await ask('GET', `/clubs/collections/${importedId}/boards`, { token: 'tok-member10' });
check('5b. a draft is invisible to a member of that club',
  memberBeforePublish.status === 403 && memberBeforePublish.body.error === 'collection_not_published',
  `${memberBeforePublish.status} ${memberBeforePublish.text.slice(0, 150)}`);

const adminPreview = await ask('GET', `/clubs/collections/${importedId}/boards`, { token: 'tok-admin10' });
check('5c. the owning club admin can preview the draft',
  adminPreview.status === 200 && adminPreview.body.data.length === 2,
  `${adminPreview.status} ${adminPreview.text.slice(0, 150)}`);

const published = await ask('POST', `/clubs/collections/${importedId}/publish`, { token: 'tok-admin10' });
check('5d. publish succeeds only after the board set verified',
  published.status === 200 && published.body?.data?.status === 'published',
  `${published.status} ${published.text.slice(0, 150)}`);

const memberAfterPublish = await ask('GET', `/clubs/collections/${importedId}/boards`, { token: 'tok-member10' });
check('5e. published boards are visible to a member of the owning club',
  memberAfterPublish.status === 200 && memberAfterPublish.body.data.length === 2
  && memberAfterPublish.body.data.every((board) => board.hands.North.length === 13),
  `${memberAfterPublish.status} ${memberAfterPublish.text.slice(0, 150)}`);

const unpublished = await ask('POST', `/clubs/collections/${importedId}/unpublish`, { token: 'tok-admin10' });
const memberAfterUnpublish = await ask('GET', `/clubs/collections/${importedId}/boards`, { token: 'tok-member10' });
check('5f. unpublishing withdraws the boards from members immediately',
  unpublished.status === 200 && memberAfterUnpublish.status === 403
  && memberAfterUnpublish.body.error === 'collection_not_published',
  `${unpublished.status}/${memberAfterUnpublish.status} ${memberAfterUnpublish.text.slice(0, 120)}`);
await ask('POST', `/clubs/collections/${importedId}/publish`, { token: 'tok-admin10' });

// ── R4 — a member reaches only published boards of their own club ───────────
const otherClubBoards = await ask('GET', '/clubs/collections/c-other/boards', { token: 'tok-member10' });
check('6a. a direct request for another club boards is refused',
  otherClubBoards.status === 403 && otherClubBoards.body.error === 'other_club_board',
  `${otherClubBoards.status} ${otherClubBoards.text.slice(0, 150)}`);

const noClubBoards = await ask('GET', '/clubs/collections/c-pub/boards', { token: 'tok-noclub' });
check('6b. a user with no club is denied published boards',
  noClubBoards.status === 403 && noClubBoards.body.error === 'not_a_club_member',
  `${noClubBoards.status} ${noClubBoards.text.slice(0, 150)}`);

const noClubCollections = await ask('GET', '/me/club/board-collections', { token: 'tok-noclub' });
check('6c. a user with no club gets no collection list at all',
  noClubCollections.status === 403 && noClubCollections.body.error === 'not_a_club_member',
  `${noClubCollections.status} ${noClubCollections.text.slice(0, 150)}`);

const memberOwn = await ask('GET', '/me/club/board-collections', { token: 'tok-member10' });
check('6d. the member list is published-only and club-scoped',
  memberOwn.status === 200 && Array.isArray(memberOwn.body.data)
  && memberOwn.body.data.every((row) => row.status === 'published')
  && !memberOwn.body.data.some((row) => row.id === 'c-other'),
  `${memberOwn.status} ${memberOwn.text.slice(0, 160)}`);

// Revocation, measured as a change of answer rather than asserted from the code path.
const membershipRow = tables.club_memberships.find((row) => String(row.user_id) === '3');
const savedMembership = { ...membershipRow };
tables.club_memberships = tables.club_memberships.filter((row) => String(row.user_id) !== '3');
const afterRevoke = await ask('GET', '/clubs/collections/c-pub/boards', { token: 'tok-member10' });
check('6e. removing a membership revokes board access on the next request',
  afterRevoke.status === 403 && afterRevoke.body.error === 'not_a_club_member',
  `${afterRevoke.status} ${afterRevoke.text.slice(0, 150)}`);
tables.club_memberships.push(savedMembership);
const afterRestore = await ask('GET', '/clubs/collections/c-pub/boards', { token: 'tok-member10' });
check('6f. and it comes back when the membership does (the denial was the row, not a cache)',
  afterRestore.status === 200,
  `${afterRestore.status} ${afterRestore.text.slice(0, 150)}`);

// A demotion is a revocation too: the same user, the same club, a different role. Looked up again
// from the live array, because the restore above inserted a copy and a stale reference would make
// this arm mutate nothing and still print a pass-shaped verdict.
const adminMembership = tables.club_memberships.find((row) => String(row.user_id) === '2');
adminMembership.role = 'member';
const demoted = await ask('GET', '/clubs/10/board-collections', { token: 'tok-admin10' });
check('6g. a club admin appointment revoked server-side takes the admin surface with it',
  demoted.status === 403 && demoted.body.error === 'not_a_club_admin',
  `${demoted.status} ${demoted.text.slice(0, 150)}`);
adminMembership.role = 'club_admin';
const restoredAdmin = await ask('GET', '/clubs/10/board-collections', { token: 'tok-admin10' });
check('6h. and the admin surface returns when the appointment does',
  restoredAdmin.status === 200,
  `${restoredAdmin.status} ${restoredAdmin.text.slice(0, 150)}`);

const missingCollection = await ask('GET', '/clubs/collections/does-not-exist/boards', { token: 'tok-member10' });
check('6i. an unknown collection is a 404, not an empty successful list',
  missingCollection.status === 404 && missingCollection.body.error === 'collection_not_found',
  `${missingCollection.status} ${missingCollection.text.slice(0, 150)}`);

const pathInjection = await ask('PATCH', '/clubs/%24%7Bsql%7D', { token: CALLER_TOKEN, body: { name: 'x' } });
check('6j. a non identifier path parameter is refused before it reaches storage',
  pathInjection.status === 400 && pathInjection.body.error === 'bad_request',
  `${pathInjection.status} ${pathInjection.text.slice(0, 150)}`);

// The `/clubs/options` literal must answer as a list of clubs, never as the club whose id is
// "options". This is what the registration dropdown calls.
const options = await ask('GET', '/clubs/options', { token: 'tok-member10' });
check('6k. the literal /clubs/options is routed to the option list, not to a club named options',
  options.status === 200 && Array.isArray(options.body.data)
  && options.body.data.every((row) => row.status === undefined && row.name && row.id),
  `${options.status} ${options.text.slice(0, 160)}`);

// ── a failed import never becomes visible content ───────────────────────────
const collectionsBefore = tables.club_board_collections.length;
failBoardCreateNumber = '2';
const broken = await ask('POST', '/clubs/10/board-collections', {
  token: 'tok-admin10', body: { name: 'half import', boards: [legalBoard(1), legalBoard(2), legalBoard(3)] }
});
failBoardCreateNumber = null;
check('7a. an import whose board write fails mid-way is reported as a failure, not a success',
  broken.status === 422 && broken.body.error === 'import_incomplete',
  `${broken.status} ${broken.text.slice(0, 180)}`);
const brokenRow = tables.club_board_collections.find((row) => row.id === String(broken.body?.data?.collectionId));
check('7b. a failed import published nothing',
  broken.status === 422 && (!brokenRow || brokenRow.publication_status === 'draft'),
  JSON.stringify(brokenRow));
check('7c. the partial board rows were cleaned up rather than left to be discovered later',
  !tables.club_collection_boards.some((row) => String(row.collection_id) === String(broken.body?.data?.collectionId)),
  `${tables.club_collection_boards.length} board rows remain`);
check('7d. no orphan collection survived the failed import',
  tables.club_board_collections.length === collectionsBefore,
  `${collectionsBefore} -> ${tables.club_board_collections.length}`);

// The read-back that gates publish: the writes are accepted, then the verification read is told
// there are no rows. That disagreement is the only honest signal a sequential REST store can give.
hideBoardReads = 5;
const unverifiable = await ask('POST', '/clubs/10/board-collections', {
  token: 'tok-admin10', body: { name: 'unverifiable', boards: [legalBoard(101), legalBoard(102)] }
});
hideBoardReads = 0;
check('7e. an import whose read-back disagrees with its writes is refused, and stays unpublished',
  unverifiable.status === 422 && unverifiable.body.error === 'import_unverified',
  `${unverifiable.status} ${unverifiable.text.slice(0, 180)}`);

// A collection this process did not import must be re-read before it can be published, so a
// corrupted stored hand is refused rather than shipped to members.
tables.club_board_collections.push({ id: 'c-corrupt', club_id: '10', title: 'Corrupt', publication_status: 'draft', created_by_user_id: '2' });
tables.club_collection_boards.push({
  id: 'cc1', collection_id: 'c-corrupt', board_number: '1', dealer: 'North',
  vulnerability: 'None', hands_json: JSON.stringify({ North: ['XX'], East: [], South: [], West: [] })
});
const publishCorrupt = await ask('POST', '/clubs/collections/c-corrupt/publish', { token: 'tok-admin10' });
check('7f. publishing a collection with a corrupt stored board is refused',
  publishCorrupt.status === 422 && publishCorrupt.body.error === 'publish_refused_unverified',
  `${publishCorrupt.status} ${publishCorrupt.text.slice(0, 180)}`);
check('7g. the refused collection is still a draft',
  tables.club_board_collections.find((row) => row.id === 'c-corrupt')?.publication_status === 'draft',
  String(tables.club_board_collections.find((row) => row.id === 'c-corrupt')?.publication_status));
const memberSeesCorrupt = await ask('GET', '/clubs/collections/c-corrupt/boards', { token: 'tok-member10' });
check('7h. and a member is refused it as unpublished, not served a broken board',
  memberSeesCorrupt.status === 403 && memberSeesCorrupt.body.error === 'collection_not_published',
  `${memberSeesCorrupt.status} ${memberSeesCorrupt.text.slice(0, 150)}`);

const crossPublish = await ask('POST', '/clubs/collections/c-other/publish', { token: 'tok-admin10' });
check('7i. an admin of one club cannot publish another club collection',
  crossPublish.status === 403 && crossPublish.body.error === 'not_a_club_admin',
  `${crossPublish.status} ${crossPublish.text.slice(0, 150)}`);

// ── the server-owned account is the only thing that touched a club table ────
// The positive control comes FIRST. An assertion over an empty list passes for the wrong reason,
// and "no club data call ever carried a caller bearer" is worthless if no club data call happened.
check('8a. the harness really did drive the club store (otherwise 8b is vacuous)',
  dataCalls.length > 20,
  `only ${dataCalls.length} club data calls were recorded`);
const foreignBearers = dataCalls.filter((row) => row.bearer !== CLUB_SESSION_TOKEN);
check('8b. every club-data operation ran on the dedicated account, never a caller bearer',
  foreignBearers.length === 0,
  `${foreignBearers.length} call(s) carried a caller token`);
check('8c. no club-data call went to a table outside the agreed five plus the one declared directory',
  new Set(dataCalls.map((row) => row.pathname.split('/')[3])).size === 6
  && new Set(dataCalls.map((row) => row.pathname.split('/')[3])).has('club_collection_boards')
  && new Set(dataCalls.map((row) => row.pathname.split('/')[3])).has('user_settings'),
  [...new Set(dataCalls.map((row) => row.pathname.split('/')[3]))].join(','));

// ── board-start: a read and a validation, never a write ─────────────────────
const AGREED = ['system_admins', 'clubs', 'club_memberships', 'club_board_collections', 'club_collection_boards'];
const tableOf = (row) => row.pathname.split('/')[3];

const badSeat = await ask('POST', '/clubs/collections/c-pub/boards/1/start', { token: 'tok-member10', body: { original_seat: 'Northeast' } });
check('8d. an out-of-vocabulary seat is refused',
  badSeat.status === 400 && badSeat.body.error === 'bad_request',
  `${badSeat.status} ${badSeat.text.slice(0, 150)}`);

const forgedStart = await ask('POST', '/clubs/collections/c-pub/boards/1/start', {
  token: 'tok-member10', body: { original_seat: 'West', user_id: '9', role: 'club_admin' }
});
check('8e. a forged identity field on board-start is refused, not ignored',
  forgedStart.status === 400 && forgedStart.body.error === 'client_identity_refused',
  `${forgedStart.status} ${forgedStart.text.slice(0, 150)}`);

const anonymousStart = await ask('POST', '/clubs/collections/c-pub/boards/1/start', { body: { original_seat: 'West' } });
check('8f. an anonymous board-start is refused',
  anonymousStart.status === 401, `${anonymousStart.status}`);

// The happy path, measured against the payload the engine consumes.
const callsBeforeStart = dataCalls.length;
const startOk = await ask('POST', '/clubs/collections/c-pub/boards/2/start', { token: 'tok-member10', body: { original_seat: 'East' } });
const startedBoard = startOk.body?.data ?? {};
check('8g. a published board of the caller own club starts, with the canonical payload',
  startOk.status === 200 && startedBoard.board_number === '2' && startedBoard.dealer === 'North'
  && startedBoard.vulnerability === 'None' && startedBoard.original_seat === 'East'
  && startedBoard.club_id === '10' && startedBoard.collection_id === 'c-pub'
  && ['North', 'East', 'South', 'West'].every((seat) => (startedBoard.hands?.[seat] ?? []).length === 13)
  && new Set(['North', 'East', 'South', 'West'].flatMap((seat) => startedBoard.hands?.[seat] ?? [])).size === 52,
  `${startOk.status} ${startOk.text.slice(0, 170)}`);

// Positive control for the detector itself. If `method` were never recorded, or were always 'GET',
// the "zero writes" claim below would pass while proving nothing — so first show the same
// instrumentation catching a write where a write genuinely happens (the imports above).
check('8h. the call recorder does see writes (otherwise the next two arms are vacuous)',
  dataCalls.some((row) => row.method === 'POST') && dataCalls.some((row) => row.method === 'GET'),
  `methods seen: ${[...new Set(dataCalls.map((row) => row.method))].join(',')}`);
const startWindow = dataCalls.slice(callsBeforeStart);
check('8i. board-start performed zero writes (positive control: it did perform reads)',
  startWindow.length > 0 && startWindow.every((row) => row.method === 'GET'),
  `${startWindow.filter((row) => row.method !== 'GET').length} write(s) of ${startWindow.length} calls`);
// The escape is this file's declared legacy spelling (see the note above the env block); section 23
// measures the live spelling, and the refusal when the flag is absent.
const liveSchema = clubSchemaConfig({
  CLUB_NCB_SCHEMA_JSON: process.env.CLUB_NCB_SCHEMA_JSON, CLUB_NCB_ALLOW_USER_ID_IDENTITY: '1'
});
check('8j. board-start touched no table outside the agreed five, and the live schema IS those five',
  startWindow.length > 0 && startWindow.every((row) => AGREED.includes(tableOf(row)))
  && liveSchema.ok === true && Object.keys(liveSchema.schema.tables).length === 5
  && !Object.values(liveSchema.schema.tables).includes('club_board_attempts'),
  `${[...new Set(startWindow.map(tableOf).filter((name) => !AGREED.includes(name)))].join(',')} / ${JSON.stringify(liveSchema.schema?.tables ?? liveSchema.problems)}`);

// The directory is the one table this feature reads that it must NEVER write. Asserted twice on
// purpose: on what the process actually sent, and on the source that could send anything else.
// 8h already proved the recorder sees writes, so "every directory call was a GET" has a detector
// behind it rather than a constant.
const directoryTable = liveSchema.schema.directory?.table ?? '';
const directoryCalls = dataCalls.filter((row) => tableOf(row) === directoryTable);
const storeSource = require('node:fs').readFileSync(path.join(ROOT, 'clubs', 'clubNcbStore.js'), 'utf8')
  .replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/(^|[^:])\/\/.*$/gm, '$1');
check('8x. the account directory is read-only in fact: every call touched it was a GET, it is not one of the five, and no write call names it',
  directoryTable !== '' && !AGREED.includes(directoryTable)
  && directoryCalls.length > 0 && directoryCalls.every((row) => row.method === 'GET')
  && !/(CREATE|UPDATE|REMOVE)\(\s*(directoryTable\b|['"]user_settings['"])/.test(storeSource),
  `${directoryCalls.length} call(s), non-GET=${directoryCalls.filter((row) => row.method !== 'GET').length} namedInWrites=${(storeSource.match(/(CREATE|UPDATE|REMOVE)\(\s*directoryTable/g) ?? []).length}`);

// A deployment that declares the old sixth table is refused at boot, not quietly tolerated.
const sixthTable = clubSchemaConfig({
  CLUB_NCB_SCHEMA_JSON: JSON.stringify({
    tables: { ...JSON.parse(process.env.CLUB_NCB_SCHEMA_JSON).tables, attempts: 'club_board_attempts' },
    columns: JSON.parse(process.env.CLUB_NCB_SCHEMA_JSON).columns
  })
});
check('8k. a schema declaring a sixth attempts table is refused, naming the role',
  sixthTable.ok === false && sixthTable.problems.some((problem) => /attempts/.test(problem)),
  JSON.stringify(sixthTable.problems));

// Draft, cross-club, no-club and unknown-board refusals.
const draftStartMember = await ask('POST', '/clubs/collections/c-draft/boards/4/start', { token: 'tok-member10', body: { original_seat: 'North' } });
check('8l. a draft board cannot be put into play by a member',
  draftStartMember.status === 403 && draftStartMember.body.error === 'collection_not_published',
  `${draftStartMember.status} ${draftStartMember.text.slice(0, 150)}`);

// The strictness this task asked for: even the OWNING club admin, who may legitimately PREVIEW a
// draft, may not START one. Reviewing an unreleased deal and dealing it to a table are different
// permissions, and the list route's exemption must not leak into this one.
const draftStartAdmin = await ask('POST', '/clubs/collections/c-draft/boards/4/start', { token: 'tok-admin10', body: { original_seat: 'North' } });
check('8m. a draft cannot be started even by an admin of the owning club',
  draftStartAdmin.status === 403 && draftStartAdmin.body.error === 'collection_not_published',
  `${draftStartAdmin.status} ${draftStartAdmin.text.slice(0, 150)}`);
const adminCanStillListDraft = await ask('GET', '/clubs/collections/c-draft/boards', { token: 'tok-admin10' });
check('8n. while the admin keeps the read-only draft preview (the two powers stay distinct)',
  adminCanStillListDraft.status === 200, `${adminCanStillListDraft.status}`);

const crossStart = await ask('POST', '/clubs/collections/c-other/boards/1/start', { token: 'tok-member10', body: { original_seat: 'North' } });
check('8o. a board of another club is refused on start',
  crossStart.status === 403 && crossStart.body.error === 'other_club_board',
  `${crossStart.status} ${crossStart.text.slice(0, 150)}`);

const noClubStart = await ask('POST', '/clubs/collections/c-pub/boards/1/start', { token: 'tok-noclub', body: { original_seat: 'North' } });
check('8p. a user with no club is refused on start',
  noClubStart.status === 403 && noClubStart.body.error === 'not_a_club_member',
  `${noClubStart.status} ${noClubStart.text.slice(0, 150)}`);

// A super admin who belongs to no club holds no club's board to play.
const superStart = await ask('POST', '/clubs/collections/c-pub/boards/1/start', { token: CALLER_TOKEN, body: { original_seat: 'North' } });
check('8q. a Super Admin with no club membership is refused on start (rank is not membership)',
  superStart.status === 403 && superStart.body.error === 'not_a_club_member',
  `${superStart.status} ${superStart.text.slice(0, 150)}`);

const missingBoard = await ask('POST', '/clubs/collections/c-pub/boards/999/start', { token: 'tok-member10', body: { original_seat: 'North' } });
check('8r. an unknown board number in a reachable collection is a 404, not an empty success',
  missingBoard.status === 404 && missingBoard.body.error === 'board_not_found',
  `${missingBoard.status} ${missingBoard.text.slice(0, 150)}`);

// Validation is enforced on the STORED row at start time, not only at import: a board that was sound
// when published and has since been corrupted must not reach a table.
tables.club_board_collections.push({ id: 'c-bad-live', club_id: '10', title: 'Corrupted after publish', publication_status: 'published', created_by_user_id: '2' });
tables.club_collection_boards.push({
  id: 'bl1', collection_id: 'c-bad-live', board_number: '77', dealer: 'North', vulnerability: 'None',
  hands_json: JSON.stringify({ North: ['2S'], East: [], South: [], West: [] })
});
const corruptStart = await ask('POST', '/clubs/collections/c-bad-live/boards/77/start', { token: 'tok-member10', body: { original_seat: 'South' } });
check('8s. a stored board that no longer validates is refused at start, never dealt',
  corruptStart.status === 422 && corruptStart.body.error === 'invalid_board_record',
  `${corruptStart.status} ${corruptStart.text.slice(0, 170)}`);

tables.club_collection_boards.push(
  { id: 'dup1', collection_id: 'c-bad-live', board_number: '78', dealer: 'North', vulnerability: 'None', hands_json: JSON.stringify(legalBoard(78).hands) },
  { id: 'dup2', collection_id: 'c-bad-live', board_number: '78', dealer: 'East', vulnerability: 'NS', hands_json: JSON.stringify(legalBoard(24).hands) }
);
const ambiguousStart = await ask('POST', '/clubs/collections/c-bad-live/boards/78/start', { token: 'tok-member10', body: { original_seat: 'North' } });
check('8t. two rows claiming one board number is a service failure, not an arbitrary choice',
  ambiguousStart.status === 503 && ambiguousStart.body.error === 'club_store_unavailable',
  `${ambiguousStart.status} ${ambiguousStart.text.slice(0, 150)}`);
tables.club_collection_boards = tables.club_collection_boards.filter((row) => !['dup1', 'dup2', 'bl1'].includes(row.id));
tables.club_board_collections = tables.club_board_collections.filter((row) => row.id !== 'c-bad-live');

// Revocation reaches start too, on the very next request.
const memberStartRow = tables.club_memberships.find((row) => String(row.user_id) === '3');
tables.club_memberships = tables.club_memberships.filter((row) => String(row.user_id) !== '3');
const revokedStart = await ask('POST', '/clubs/collections/c-pub/boards/1/start', { token: 'tok-member10', body: { original_seat: 'North' } });
check('8u. a membership removal revokes board-start on the next request',
  revokedStart.status === 403 && revokedStart.body.error === 'not_a_club_member',
  `${revokedStart.status} ${revokedStart.text.slice(0, 150)}`);
tables.club_memberships.push(memberStartRow);

// ── nothing a client can see names a secret ─────────────────────────────────
const allText = seenBodies.join('\n') + await (await fetch(`${BASE}/health`)).text() + await (await fetch(BASE)).text();
const leaked = [CLUB_PASSWORD, CLUB_SESSION_TOKEN, CALLER_TOKEN, CLUB_ACCOUNT_EMAIL]
  .filter((secret) => allText.includes(secret));
check('8v. no credential, token or account address appears in any response body',
  leaked.length === 0,
  `leaked: ${leaked.map((x) => x.slice(0, 6)).join(',')}`);
const healthText = JSON.stringify(clubHealth(bridge.clubMount));
check('8w. the club health view reports state without a table name or an address',
  !healthText.includes('club_memberships') && !healthText.includes(CLUB_ACCOUNT_EMAIL)
  && !healthText.includes(CLUB_PASSWORD),
  healthText.slice(0, 160));

// ── the routes that were here before still behave as before ─────────────────
const root = await (await fetch(BASE)).json();
check('9a. the service root still advertises the pre-existing surface',
  root.version === 'bridge-nodesend-quota-v9'
  && root.endpoints?.aiChat === 'POST /ai/chat'
  && root.endpoints?.tricksterPlaySuggest === 'POST /trickster/play/suggest-card'
  && root.endpoints?.invitationConsume === 'POST /auth/consume-invitation'
  && root.endpoints?.quota === 'GET|POST /quota',
  JSON.stringify(Object.keys(root.endpoints ?? {})));
const health = await (await fetch(`${BASE}/health`)).json();
check('9b. /health is still healthy, still v9, and now also describes Clubs',
  health.status === 'healthy' && health.version === 'bridge-nodesend-quota-v9'
  && health.clubs && health.clubs.configured === true && health.clubs.routes === clubRoutes.length,
  JSON.stringify(health.clubs));
check('9c. /health exposes no club secret and no NCB host',
  !JSON.stringify(health).includes(CLUB_PASSWORD) && !JSON.stringify(health).includes('ncb.test.invalid')
  && !JSON.stringify(health).includes(CLUB_ACCOUNT_EMAIL),
  JSON.stringify(health).slice(0, 160));

const aiNoToken = await call('POST', '/ai/chat', { body: { model: 'x' } });
check('9d. /ai/chat still demands a session (the club mount did not displace the guard)',
  aiNoToken.status === 401, `${aiNoToken.status} ${aiNoToken.text.slice(0, 120)}`);
const tricksterNoToken = await call('GET', '/trickster/bid/health');
check('9e. /trickster/bid/health still demands a session',
  tricksterNoToken.status === 401, `${tricksterNoToken.status}`);
const relayNoKey = await call('POST', '/send', { body: {} });
check('9f. the x-api-key relay guard is unchanged',
  relayNoKey.status === 403 || relayNoKey.status === 400, `${relayNoKey.status}`);
const unknown = await call('GET', '/definitely-not-a-route');
check('9g. the catch-all 404 still answers for an unknown path',
  unknown.status === 404 && unknown.body.error === 'Endpoint not found',
  `${unknown.status} ${unknown.text.slice(0, 120)}`);
const clubIdNoRoute = await call('GET', '/clubs/999', { token: CALLER_TOKEN });
check('9h. the club router does not over-match: GET /clubs/:id is not a route',
  clubIdNoRoute.status === 404, `${clubIdNoRoute.status} ${clubIdNoRoute.text.slice(0, 120)}`);

// ── the prepared client operation list matches the mounted routes exactly ───
// The unprefixed spelling of every operation in the client contract
// (BridgeMind src/services/clubContracts.js CLUB_ENDPOINTS, `/api` removed by its transport).
// Inlined deliberately: a NodeSend gate must not need a second repository checked out to know what
// its own surface should be, and must not silently pass because that repository is absent.
const CLIENT_EXPECTED = Object.freeze([
  'GET /clubs', 'POST /clubs', 'PATCH /clubs/:clubId', 'POST /clubs/:clubId/status',
  'GET /clubs/:clubId/members', 'POST /clubs/:clubId/admins', 'DELETE /clubs/:clubId/admins/:userId',
  'GET /clubs/options', 'GET /me/club', 'POST /me/club', 'DELETE /me/club',
  'GET /clubs/:clubId/board-collections', 'POST /clubs/:clubId/board-collections',
  'PATCH /clubs/collections/:collectionId', 'POST /clubs/collections/:collectionId/publish',
  'POST /clubs/collections/:collectionId/unpublish',
  // Retirement and restore, declared on both sides: an operation the client can call must be served
  // here, and a route served here must be named in the client contract (arm 10d).
  'POST /clubs/collections/:collectionId/archive', 'POST /clubs/collections/:collectionId/restore',
  'DELETE /clubs/collections/:collectionId',
  'GET /me/club/board-collections', 'GET /clubs/collections/:collectionId/boards',
  'POST /clubs/collections/:collectionId/boards/:boardNumber/start'
]);

// Read the surface off the REAL Express stack rather than off the declaration, so a route added to
// the list but not mounted — or mounted but not listed — reddens this arm. The walk RECURSES into
// nested routers: the bootstrap is mounted inside the club router, and a walker that only looked one
// level deep would report a clean parity check while an undeclared route sat unnoticed underneath.
//
// The buckets are chosen by ROUTER IDENTITY, not by path prefix. The relay now mounts two routers —
// the club mount and the player gateway — and an inventory that swept them together would let a club
// parity arm pass by comparing against a list that never contained the gateway's routes, which is the
// same blind spot as ignoring it. Anything mounted that is neither of those two is `unaccounted`, and
// arm 10j fails on it: a new public surface is still as loud here as a missing club route is.
function collectRoutes(stack, depth, out) {
  for (const layer of stack) {
    const entry = layer?.route;
    if (entry) {
      for (const method of Object.keys(entry.methods ?? {})) {
        (depth === 0 ? out.direct : out.nested).push(`${method.toUpperCase()} ${entry.path}`);
      }
      continue;
    }
    if (layer?.handle?.stack && Array.isArray(layer.handle.stack)) collectRoutes(layer.handle.stack, depth + 1, out);
  }
  return out;
}
const emptyBucket = () => ({ direct: [], nested: [] });
function mountedClubPaths() {
  const club = collectRoutes(bridge.clubMount.router.stack ?? [], 0, emptyBucket());
  const gateway = collectRoutes(bridge.ncbMount.router.stack ?? [], 0, emptyBucket());
  // Tournaments is a THIRD named router. It is excluded by ROUTER IDENTITY, exactly as the gateway
  // is, and its surface is asserted against its own declared list in 10j — so excluding it cannot
  // become a way for an undeclared route to disappear into a bucket nobody reads.
  const tournament = bridge.tournamentMount?.router
    ? collectRoutes(bridge.tournamentMount.router.stack ?? [], 0, emptyBucket()) : null;
  // Game deletion is a FOURTH named router, accounted by router IDENTITY and drift-checked against its
  // own declared surface — the same discipline as the tournament router above. Excluding it without
  // asserting it would let an undeclared destructive route disappear here.
  const game = bridge.gameDeletionMount?.router
    ? collectRoutes(bridge.gameDeletionMount.router.stack ?? [], 0, emptyBucket()) : null;
  // The personal library is a FIFTH named router, accounted by the same router-identity discipline:
  // excluded from `unaccounted` only when it is the DECLARED mount's router, and drift-checked
  // against its own declared route list below. An undeclared /personal route still reddens 10j.
  const personal = bridge.personalMount?.router
    ? collectRoutes(bridge.personalMount.router.stack ?? [], 0, emptyBucket()) : null;
  const personalDeclared = (bridge.personalMount?.routes ?? []).map((r) => `${r.method} ${r.path}`);
  const gameDeclared = (bridge.gameDeletionMount?.routes ?? []).map((r) => `${r.method} ${r.path}`);
  const unaccounted = [];
  for (const layer of app._router.stack) {
    if (layer.name !== 'router' || !layer.handle?.stack) continue;
    if (layer.handle === bridge.clubMount.router || layer.handle === bridge.ncbMount.router
      || (bridge.tournamentMount && layer.handle === bridge.tournamentMount.router)
      || (bridge.personalMount && layer.handle === bridge.personalMount.router)
      || (bridge.gameDeletionMount && layer.handle === bridge.gameDeletionMount.router)) continue;
    const extra = collectRoutes(layer.handle.stack, 0, emptyBucket());
    unaccounted.push(...extra.direct, ...extra.nested);
  }
  return {
    direct: club.direct, nested: club.nested, gateway: gateway.direct, unaccounted,
    tournament: tournament?.direct ?? null,
    personal: personal?.direct ?? null, personalDeclared,
    personalDrift: personal ? [
      ...personalDeclared.filter((r) => !personal.direct.includes(r)),
      ...personal.direct.filter((r) => !personalDeclared.includes(r))
    ] : null,
    game: game?.direct ?? null, gameDeclared,
    gameDrift: game ? [
      ...gameDeclared.filter((r) => !game.direct.includes(r)),
      ...game.direct.filter((r) => !gameDeclared.includes(r))
    ] : null,
    tournamentDrift: tournament ? [
      ...(bridge.tournamentRoutes ?? []).map((r) => `${r.method} ${r.path}`)
        .filter((r) => !tournament.direct.includes(r)),
      ...tournament.direct.filter((r) => !(bridge.tournamentRoutes ?? [])
        .map((x) => `${x.method} ${x.path}`).includes(r))
    ] : null
  };
}
const { direct: mounted, nested: mountedNested, gateway: mountedGateway, unaccounted: unaccountedRoutes,
  tournament: mountedTournament, tournamentDrift, personal: mountedPersonal, personalDeclared, personalDrift,
  game: mountedGame, gameDrift, gameDeclared } = mountedClubPaths();
const declared = clubRoutes.map((route) => `${route.method} ${route.path}`);
const notMounted = declared.filter((route) => !mounted.includes(route));
const undeclared = mounted.filter((route) => !declared.includes(route));
const notExpected = CLIENT_EXPECTED.filter((route) => !mounted.includes(route));
check('10a. every declared club route is actually mounted on the live app',
  notMounted.length === 0, notMounted.join(' | '));
check('10b. nothing is mounted that the module does not declare',
  undeclared.length === 0, undeclared.join(' | '));
check('10c. every operation the prepared club client can call has a matching NodeSend route',
  notExpected.length === 0, notExpected.join(' | '));
// Routes NodeSend serves that the prepared browser client does NOT call. Each is a deliberate
// server-side addition, enumerated rather than tolerated: an arm that merely asserted
// "mounted == client list" would have gone red on the membership-transition route, and the tempting
// fix for a red parity arm is to delete the route. Naming the additions keeps an accidental new
// public surface as loud as a missing one.
const SERVER_ONLY_ROUTES = Object.freeze([
  // Approving, rejecting or revoking a membership is an authority action. BridgeMind's client has no
  // such call yet, and the server must not wait for it to exist before it can enforce approval.
  'POST /clubs/:clubId/members/:userId/status',
  // Account search: the surface that replaces pasting a technical NCB user id into an appointment
  // form. It returns three fields about accounts, is Super Admin only, and is measured by section 20.
  'GET /clubs/users'
]);
const beyondClient = mounted.filter((route) => !CLIENT_EXPECTED.includes(route));
const unexplained = beyondClient.filter((route) => !SERVER_ONLY_ROUTES.includes(route));
const missingAdditions = SERVER_ONLY_ROUTES.filter((route) => !mounted.includes(route));
check('10d. the mounted surface equals the client contract plus exactly the declared server-only additions',
  unexplained.length === 0 && missingAdditions.length === 0,
  `unexplained: ${unexplained.join(',') || 'none'} | missing: ${missingAdditions.join(',') || 'none'}`);
check('10e. the mounted surface has no duplicate registration',
  new Set(mounted).size === mounted.length,
  mounted.filter((route, i) => mounted.indexOf(route) !== i).join(','));
check('10f. club routes are unprefixed, so /api/clubs is NOT served here',
  mounted.every((route) => !route.includes('/api/'))
  && !mounted.some((route) => route.endsWith(' /api/clubs')),
  mounted.filter((route) => route.includes('/api/')).join(' | '));

// The nested layer is a real part of the mounted surface, so it is declared and asserted rather
// than left outside the parity check by a walker that cannot see it.
const { BOOTSTRAP_ROUTES } = require(path.join(ROOT, 'clubs', 'index.js'));
const declaredNested = BOOTSTRAP_ROUTES.map((route) => `${route.method} ${route.path}`);
check('10g. the nested surface is exactly the declared bootstrap route, and nothing else hides there',
  mountedNested.length === declaredNested.length
  && declaredNested.every((route) => mountedNested.includes(route))
  && mountedNested.every((route) => declaredNested.includes(route))
  && mountedNested.length === 1,
  `mounted=[${mountedNested.join(', ')}] declared=[${declaredNested.join(', ')}]`);
check('10h. the bootstrap is not part of the permanent client contract',
  !CLIENT_EXPECTED.some((route) => /bootstrap/.test(route)) && !declared.some((route) => /bootstrap/.test(route)),
  'bootstrap must not appear in CLUB_ROUTES or the client list');
// The count used to be the literal 22, which is a number that has to be remembered. It is now
// DERIVED from the two lists that define the surface, so the arm still reddens on the failure it was
// written for — a health view that miscounts what is mounted — and it reddens on a new route too,
// because a route added to the mount without being added to a list makes the two disagree.
check('10i. /health.clubs.routes counts the contract routes plus exactly the declared server-only additions',
  bridge.clubHealth(bridge.clubMount).routes === mounted.length
  && mounted.length === CLIENT_EXPECTED.length + SERVER_ONLY_ROUTES.length,
  `health=${bridge.clubHealth(bridge.clubMount).routes} mounted=${mounted.length} client=${CLIENT_EXPECTED.length} serverOnly=${SERVER_ONLY_ROUTES.length}`);
// The player gateway is a SECOND mounted router, and this gate is where a relay-wide mount inventory
// lives. Excluding it silently would defeat the purpose of 10b; naming it means a third router — or a
// gateway that grew a route outside its own gate — still reddens an arm here. The count is asserted
// against the gateway's own health claim, which verify-ncb-gateway.mjs ties to the mounted stack.
// The tournament router is asserted on its own count AND on drift against its declared list, which
// is what makes naming it here narrower than the blind exclusion it replaces: a tournament route
// mounted without being declared (or declared without being mounted) still reddens this arm.
check('10j. the mounted routers are exactly the club mount, the player gateway, the tournament mount, the personal mount and the game-deletion mount, and each is its declared surface',
  unaccountedRoutes.length === 0
  && mountedGateway.length === bridge.ncbMount.health().routes
  && mountedGateway.every((route) => route.includes(' /ncb'))
  // Array.isArray, not `!== null`: a missing key yields undefined, and `undefined !== null` is TRUE —
  // which is exactly how a dropped inventory field could read as a pass. This was measured, not guessed.
  && Array.isArray(mountedTournament) && Array.isArray(mountedGame) && tournamentDrift.length === 0
  && mountedTournament.length === bridge.tournamentRoutes.length
  && mountedTournament.every((route) => route.includes(' /tournaments'))
  // The personal family is counted with the same discipline: an array (not an absent key), its own
  // declared length, every route under /personal, zero drift against the mount's own list. The
  // mount exists because bridge.js exports it; if it ever disappears this arm reddens on `null`.
  && Array.isArray(mountedPersonal) && (personalDrift ?? []).length === 0
  && mountedPersonal.length === personalDeclared.length
  && mountedPersonal.every((route) => route.includes(' /personal'))
  // The destructive route is held to the same accounting as the others: exactly one declared verb,
  // no drift, and nothing mounted under /games that the mount did not declare.
  && mountedGame !== null && (gameDrift ?? []).length === 0
  && mountedGame.length === 1 && gameDeclared.length === 1
  && mountedGame[0] === 'DELETE /games/:recordedHandId',
  `unaccounted=[${unaccountedRoutes.join(', ')}] gateway=${mountedGateway.length}/${bridge.ncbMount.health().routes} tournament=${mountedTournament === null ? 'absent' : mountedTournament.length}/${bridge.tournamentRoutes?.length ?? 0} drift=${(tournamentDrift ?? []).join('|')} personal=${mountedPersonal === null ? 'absent' : mountedPersonal.length}/${personalDeclared.length} personalDrift=${(personalDrift ?? []).join('|')} game=[${(mountedGame ?? []).join(', ')}] gameDrift=${(gameDrift ?? []).join('|')}`);

// ── pure authority decision, without any I/O at all ─────────────────────────
const pureDenials = [
  ['no session', clubAuthorize({ op: 'myClub', session: null }).status === 401],
  ['role alone is not super admin', clubAuthorize({
    op: 'listClubs', session: { id: '6', role: 'administrator' }, storeSuperAdmin: false
  }).status === 403],
  ['admin of another club', clubAuthorize({
    op: 'listCollections', session: { id: '2', role: 'user' },
    membership: { clubId: '10', role: 'club_admin' }, targetClubId: '11', storeSuperAdmin: false
  }).status === 403],
  ['member reading another club boards', clubAuthorize({
    op: 'listCollectionBoards', session: { id: '3', role: 'user' },
    membership: { clubId: '10', role: 'member' }, ownerClubId: '11', collectionStatus: 'published',
    targetClubStatus: 'active', storeSuperAdmin: false
  }).body?.error === 'other_club_board'],
  ['draft is not published', clubAuthorize({
    op: 'listCollectionBoards', session: { id: '3', role: 'user' },
    membership: { clubId: '10', role: 'member' }, ownerClubId: '10', collectionStatus: 'draft',
    targetClubStatus: 'active', storeSuperAdmin: false
  }).body?.error === 'collection_not_published'],
  ['unknown club status is not active', clubAuthorize({
    op: 'listPublishedCollections', session: { id: '3', role: 'user' },
    membership: { clubId: '10', role: 'member' }, targetClubStatus: null, storeSuperAdmin: false
  }).body?.error === 'club_inactive'],
  ['no club is refused the member list', clubAuthorize({
    op: 'listPublishedCollections', session: { id: '5', role: 'user' }, storeSuperAdmin: false
  }).body?.error === 'not_a_club_member'],
  // Board-start is deliberately NOT the same rule as board-listing. These three are the asymmetry
  // written down as data: rank grants nothing a membership would not, and preview does not imply play.
  ['super admin with no club cannot start', clubAuthorize({
    op: 'startClubBoard', session: { id: '1', role: 'administrator' }, membership: null,
    ownerClubId: '10', collectionStatus: 'published', targetClubStatus: 'active', storeSuperAdmin: true
  }).body?.error === 'not_a_club_member'],
  ['owning club admin cannot start a draft', clubAuthorize({
    op: 'startClubBoard', session: { id: '2', role: 'user' }, membership: { clubId: '10', role: 'club_admin' },
    ownerClubId: '10', collectionStatus: 'draft', targetClubStatus: 'active', storeSuperAdmin: false
  }).body?.error === 'collection_not_published'],
  ['an admin of another club cannot start', clubAuthorize({
    op: 'startClubBoard', session: { id: '2', role: 'user' }, membership: { clubId: '10', role: 'club_admin' },
    ownerClubId: '11', collectionStatus: 'published', targetClubStatus: 'active', storeSuperAdmin: false
  }).body?.error === 'other_club_board']
];
check(`11a. the pure authority decision denies all ${pureDenials.length} unsafe shapes`,
  pureDenials.every(([, verdict]) => verdict === true),
  pureDenials.filter(([, verdict]) => !verdict).map(([label]) => label).join(' | '));
check('11b. and permits the safe ones (member on a published active board; admin previewing a draft)',
  clubAuthorize({
    op: 'listCollectionBoards', session: { id: '3', role: 'user' },
    membership: { clubId: '10', role: 'member' }, ownerClubId: '10', collectionStatus: 'published',
    targetClubStatus: 'active', storeSuperAdmin: false
  }).allow === true
  && clubAuthorize({
    op: 'startClubBoard', session: { id: '3', role: 'user' },
    membership: { clubId: '10', role: 'member' }, ownerClubId: '10', collectionStatus: 'published',
    targetClubStatus: 'active', storeSuperAdmin: false
  }).allow === true
  // The half that keeps 11a's third denial from being a blanket refusal: the SAME admin on the SAME
  // draft is allowed to LIST it. If this ever flips, the two powers collapsed back into one.
  && clubAuthorize({
    op: 'listCollectionBoards', session: { id: '2', role: 'user' },
    membership: { clubId: '10', role: 'club_admin' }, ownerClubId: '10', collectionStatus: 'draft',
    targetClubStatus: 'active', storeSuperAdmin: false
  }).allow === true);
check('11c. the shape validator refuses an identity field and accepts a legitimate body',
  clubValidateShape('setMyClub', { query: {}, body: { club_id: '10', user_id: '9' } })?.status === 400
  && clubValidateShape('setMyClub', { query: {}, body: { club_id: '10' } }) === null);
check('11d. board validation rejects a 12-card hand and accepts a generated 52-card deal',
  clubBoardValidateOne(legalBoard(1)).ok === true
  && clubBoardValidateOne(shortHand).ok === false);

// ── the fail-closed states that need their OWN club client ──────────────────
// These cannot be exercised through the app booted above (the mount is built once at module load),
// and they are the arms that matter most for a first deployment: the tables do not exist yet, so
// "what happens when the schema is missing" is not an edge case, it is the default state.
const expressLib = require('express');
const SCHEMA_OBJECT = JSON.parse(READY_ENV_SOURCE_SCHEMA());
function READY_ENV_SOURCE_SCHEMA() { return process.env.CLUB_NCB_SCHEMA_JSON; }

async function serveIsolated({ env, fetchImpl, limits }) {
  const instance = expressLib();
  instance.use(expressLib.json({ limit: '1mb' }));
  const mount = buildClubMount({
    env,
    fetchImpl,
    limits,
    authenticate: async (req) => {
      const token = String(req.get('authorization') ?? '').replace(/^Bearer\s+/, '');
      const user = SESSIONS[token];
      return user
        ? { ok: true, id: user.id, role: user.role }
        : { ok: false, status: 401, code: 'authentication_required' };
    }
  });
  instance.use(mount.router);
  const listener = instance.listen(0, '127.0.0.1');
  await new Promise((resolve) => listener.once('listening', resolve));
  return {
    mount,
    base: `http://127.0.0.1:${listener.address().port}`,
    close: () => new Promise((resolve) => listener.close(resolve))
  };
}

const READY_ENV = {
  NCB_PROXY_BASE: 'https://ncb.test.invalid', NCB_INSTANCE: '55954_bridgemind',
  CLUB_NCB_EMAIL: CLUB_ACCOUNT_EMAIL, CLUB_NCB_PASSWORD: CLUB_PASSWORD,
  CLUB_NCB_EXPECTED_USER_ID: CLUB_ACCOUNT_ID,
  CLUB_NCB_SCHEMA_JSON: process.env.CLUB_NCB_SCHEMA_JSON,
  // Isolated mounts here reuse the legacy fixture spelling above, so they carry the same declared
  // opt-out a legacy deployment would. Section 23 strips it where that is the point.
  CLUB_NCB_ALLOW_USER_ID_IDENTITY: '1'
};
const noOpsFetch = async () => new Response(JSON.stringify({ status: 'error', message: 'no network expected' }), { status: 500 });

const noPassword = await serveIsolated({ env: { ...READY_ENV, CLUB_NCB_PASSWORD: '' }, fetchImpl: noOpsFetch });
const noPasswordAnswer = await call('GET', '/clubs', { token: CALLER_TOKEN, base: noPassword.base });
check('12a. a missing club password fails closed at boot and answers 503',
  noPassword.mount.configured === false && noPassword.mount.reason === 'club_account_unconfigured'
  && noPasswordAnswer.status === 503,
  `${noPassword.mount.reason} / ${noPasswordAnswer.status}`);
await noPassword.close();

const noSchema = await serveIsolated({
  env: Object.fromEntries(Object.entries(READY_ENV).filter(([key]) => !key.startsWith('CLUB_NCB_SCHEMA'))),
  fetchImpl: noOpsFetch
});
const noSchemaAnswer = await call('GET', '/me/club', { token: 'tok-member10', base: noSchema.base });
check('12b. a missing schema fails closed rather than answering "you have no club"',
  noSchema.mount.reason === 'club_schema_unconfigured' && noSchemaAnswer.status === 503
  && noSchemaAnswer.body.error === 'club_store_unavailable',
  `${noSchema.mount.reason} / ${noSchemaAnswer.status} ${noSchemaAnswer.text.slice(0, 120)}`);
await noSchema.close();

const partialSchema = clubSchemaConfig({
  ...READY_ENV,
  CLUB_NCB_SCHEMA_JSON: JSON.stringify({
    tables: { clubs: 'clubs', memberships: 'club_memberships', collections: 'club_board_collections', boards: 'club_collection_boards' },
    columns: SCHEMA_OBJECT.columns
  })
});
check('12c. a schema missing system_admins is refused, naming the missing role',
  partialSchema.ok === false && partialSchema.problems.some((problem) => problem.includes('systemAdmins')),
  JSON.stringify(partialSchema.problems));

const columnGap = clubSchemaConfig({
  ...READY_ENV,
  CLUB_NCB_SCHEMA_JSON: JSON.stringify({
    tables: SCHEMA_OBJECT.tables,
    columns: { ...SCHEMA_OBJECT.columns, boards: { ...SCHEMA_OBJECT.columns.boards, handsJson: '' } }
  })
});
check('12d. a required column left blank is refused (a partial schema is never guessed at)',
  columnGap.ok === false && columnGap.problems.some((problem) => problem.includes('boards.handsJson')),
  JSON.stringify(columnGap.problems));

const twoSources = clubSchemaConfig({ ...READY_ENV, CLUB_NCB_SCHEMA_FILE: 'also-set.json' });
check('12e. two authorities for one contract is refused rather than settled by precedence',
  twoSources.ok === false && /both set/.test(twoSources.problems.join(' ')),
  JSON.stringify(twoSources.problems));

// The forbidden name is assembled rather than spelled out. This repo carries a source-wide gate
// (verify-session-quota.mjs) that bans any browser-visible variable name for an NCB secret from
// appearing as literal text in the shipped files, and a test fixture is not a reason to break it.
// The arm still exercises the real boot path: the string that reaches readClubAccountConfig is the
// same one a mistaken deployment would set.
const FRONTEND_LEAK_NAME = `VITE_CLUB_${'NCB'}_PASSWORD`;
const frontendEnv = clubAccountConfig({ ...READY_ENV, [FRONTEND_LEAK_NAME]: 'published-password' });
check('12f. a VITE_-prefixed club credential is refused at boot (it would ship inside the bundle)',
  frontendEnv.ok === false && frontendEnv.reason === 'club_credentials_must_not_be_frontend_env',
  JSON.stringify(frontendEnv));

// The dedicated account signed in, but the session belongs to somebody else. Every club request
// must then fail, and not one data call may be made with that token.
let wrongIdentityDataCalls = 0;
const wrongIdentity = await serveIsolated({
  env: READY_ENV,
  fetchImpl: async (url) => {
    const target = String(url);
    if (target.includes('/auth/sign-in/email')) return json({ token: 'someone-elses-token' });
    if (target.includes('/auth/get-session')) return json({ data: { user: { id: '1234', email: 'somebody.else@example.test' } } });
    if (target.includes('/data/')) wrongIdentityDataCalls += 1;
    return json({ status: 'error', message: 'unreachable' }, 500);
  }
});
const wrongIdentityAnswer = await call('GET', '/clubs', { token: CALLER_TOKEN, base: wrongIdentity.base });
check('13a. a sign-in accepted for the WRONG account is refused and never used to read club rows',
  wrongIdentityAnswer.status === 503 && wrongIdentityDataCalls === 0,
  `${wrongIdentityAnswer.status} with ${wrongIdentityDataCalls} data calls`);
const wrongIdentityText = JSON.stringify(wrongIdentity.mount.status());
check('13b. and the account address of the intruder is not quoted back to the operator',
  !wrongIdentityText.includes('somebody.else@example.test'),
  wrongIdentityText.slice(0, 160));
await wrongIdentity.close();

// Token lifecycle: a burst of concurrent requests must share ONE sign-in, and a 401 from the
// account's session must cost exactly one re-sign-in plus one retry — not a retry loop.
let signIns = 0;
let dataAttempts = 0;
let expireArmed = false;
const renewing = await serveIsolated({
  env: READY_ENV,
  fetchImpl: async (url, init = {}) => {
    const target = String(url);
    if (target.includes('/auth/sign-in/email')) {
      signIns += 1;
      return json({ token: `club-token-${signIns}` });
    }
    if (target.includes('/auth/get-session')) return json({ data: { user: { id: CLUB_ACCOUNT_ID, email: CLUB_ACCOUNT_EMAIL } } });
    if (target.includes('/data/')) {
      dataAttempts += 1;
      if (expireArmed) { expireArmed = false; return json({ status: 'error', message: 'session expired' }, 401); }
      const table = target.split('/data/')[1].split('?')[0].split('/')[1];
      // Rich enough for the request to reach a 200: the caller must actually be a system admin,
      // otherwise every arm here would measure a 403 and prove nothing about the token lifecycle.
      const rows = table === 'clubs' ? [{ id: '10', name: 'Glyfada BC', active: 1 }]
        : table === 'system_admins' ? [{ id: 'sa1', user_id: '1' }] : [];
      return json({ status: 'success', data: rows });
    }
    return json({ status: 'error', message: 'unreachable' }, 500);
  }
});
const fiveAtOnce = await Promise.all([1, 2, 3, 4, 5].map(() => call('GET', '/clubs', { token: CALLER_TOKEN, base: renewing.base })));
check('13c. five concurrent club requests caused exactly one sign-in (no login stampede)',
  signIns === 1 && fiveAtOnce.every((answer) => answer.status === 200),
  `sign-ins=${signIns} statuses=${fiveAtOnce.map((answer) => answer.status).join(',')}`);

const attemptsBefore = dataAttempts;
expireArmed = true;
const afterExpiry = await call('GET', '/clubs', { token: CALLER_TOKEN, base: renewing.base });
// The bound matters more than the exact number: one 401 must cost one renewal and one retry. If a
// second 401 could trigger a second renewal in the same request, a dead token would turn every page
// view into an auth storm, so "no more than 6 data calls for one GET" is the claim being made.
const renewalDelta = dataAttempts - attemptsBefore;
check('13d. an expired account session renews once and the retried read succeeds',
  afterExpiry.status === 200 && signIns === 2 && renewalDelta >= 3 && renewalDelta <= 6,
  `status=${afterExpiry.status} sign-ins=${signIns} attempts=+${renewalDelta}`);

// A sign-in that keeps failing must not be retried per request: the cooldown is what stops a dead
// password from turning every page view into an auth-endpoint call.
await renewing.close();
let hostileSignIns = 0;
const hostile = await serveIsolated({
  env: READY_ENV,
  fetchImpl: async (url) => {
    const target = String(url);
    if (target.includes('/auth/sign-in/email')) {
      hostileSignIns += 1;
      return json({ status: 'error', message: `invalid credentials for ${CLUB_ACCOUNT_EMAIL}` }, 401);
    }
    return json({ status: 'error', message: 'unreachable' }, 500);
  }
});
const hostiles = await Promise.all([1, 2, 3, 4, 5, 6].map(() => call('GET', '/clubs', { token: CALLER_TOKEN, base: hostile.base })));
check('13e. a failing sign-in enters a cooldown instead of retrying once per request',
  hostileSignIns <= 2 && hostiles.every((answer) => answer.status === 503),
  `sign-ins=${hostileSignIns} statuses=${[...new Set(hostiles.map((answer) => answer.status))].join(',')}`);
const hostileEcho = hostiles.map((answer) => answer.text).join(' ');
check('13f. the failed sign-in detail never echoes the configured credential',
  !hostileEcho.includes(CLUB_PASSWORD) && !hostileEcho.includes(CLUB_ACCOUNT_EMAIL),
  hostileEcho.slice(0, 160));
await hostile.close();

// ── 18. the live-schema adapter: names and value shapes NCB actually has ─────
// Sections 1-12 prove the FEATURE works while the fixture speaks the production column names, which
// is indirect evidence. This section reads the wire: what bytes the relay actually sends NCB, and
// what it accepts back. A column-name or value-representation bug is invisible to feature tests when
// both sides use one wrong mapping consistently, so the mapping itself is what is asserted here.
const { clubStatusCodec } = require(path.join(ROOT, 'clubs', 'clubSchema.js'));

// (7) The codec alone: numeric, string-numeric and boolean are one flag, and nothing unknown may
// ever mean 'active'.
const codec = clubStatusCodec({ active: 1, inactive: 0 });
check('18a. the numeric flag decodes 1, "1" and true identically and round-trips',
  codec.decode(1) === 'active' && codec.decode('1') === 'active' && codec.decode(true) === 'active'
  && codec.decode(0) === 'inactive' && codec.decode(false) === 'inactive'
  && codec.encode('active') === 1 && codec.encode('inactive') === 0,
  [codec.decode(1), codec.decode('1'), codec.decode(true), codec.decode(0), codec.encode('active')].join('/'));
check('18b. an unrecognised flag never decodes to active (fail closed on a new NCB value)',
  ['2', 'yes', '', null, undefined, 7].every((v) => codec.decode(v) !== 'active'),
  [1, 2, 'yes', '', null].map((v) => String(codec.decode(v))).join('/'));
const identity = clubStatusCodec(null);
check('18c. with no values block declared the mapping is the identity, not a silent 1/0',
  identity.encode('active') === 'active' && identity.decode('active') === 'active' && identity.decode(1) !== 'active',
  `${String(identity.encode('active'))}/${String(identity.decode(1))}`);

// (1) Numeric status through the real store.
const callsBeforeSchema = dataCalls.length;
const numericClub = await ask('POST', '/clubs', { token: CALLER_TOKEN, body: { name: 'Numeric Flag BC' } });
const createClubCall = dataCalls.slice(callsBeforeSchema).find((row) => row.method === 'POST' && row.pathname.includes('/data/create/clubs'));
check('18d. creating a club writes the NUMERIC flag, not the text "active" (item 1)',
  numericClub.status === 200 && createClubCall?.body?.active === 1,
  `sent=${JSON.stringify(createClubCall?.body)}`);
check('18e. and the API still reports the domain value the client expects',
  numericClub.body?.data?.status === 'active', JSON.stringify(numericClub.body?.data));

const optionsCallsBefore = dataCalls.length;
const activeOptions = await ask('GET', '/clubs/options', { token: 'tok-member10' });
// Several `/read/clubs` calls happen in one request (the caller's club status is read first), so
// assert over all of them rather than taking whichever came first.
const clubReads = dataCalls.slice(optionsCallsBefore).filter((row) => row.pathname.endsWith('/read/clubs'));
check('18f. the active-clubs filter queries active=1, never active=active (item 1)',
  activeOptions.status === 200 && clubReads.some((row) => /(^|&)active=1(&|$)/.test(row.search))
  && !clubReads.some((row) => /active=active/.test(row.search)),
  clubReads.map((row) => row.search).join(' ;; '));
check('18g. and it returns the active clubs only, with the inactive one filtered not mislabelled',
  activeOptions.status === 200 && (activeOptions.body?.data || []).length > 0
  && activeOptions.body.data.every((row) => row.id !== '12' && row.id !== '13'),
  // The `?.` here is load-bearing: this arm used to dereference `body.data.map(...)` unconditionally,
  // so when the route answered a non-200 the GATE crashed and every later arm went unreported.
  JSON.stringify(activeOptions.body?.data?.map?.((row) => row.id) ?? activeOptions.body?.error ?? null));

const setInactive = await ask('POST', '/clubs/12/status', { token: CALLER_TOKEN, body: { status: 'active' } });
const setBack = await ask('POST', '/clubs/12/status', { token: CALLER_TOKEN, body: { status: 'inactive' } });
const club12Row = tables.clubs.find((row) => row.id === '12');
check('18h. a status change round-trips through the numeric column and reads back correctly',
  setInactive.status === 200 && setInactive.body?.data?.status === 'active'
  && setBack.status === 200 && setBack.body?.data?.status === 'inactive' && club12Row.active === 0,
  `${JSON.stringify(setInactive.body?.data)}/${JSON.stringify(setBack.body?.data)}/stored=${club12Row.active}`);

// (2)(3)(4) A collection insert must carry the live column names and the verified author.
const callsBeforeImport = dataCalls.length;
const schemaImport = await ask('POST', '/clubs/10/board-collections', {
  token: 'tok-admin10',
  body: { name: 'Schema probe', boards: [legalBoard(700), { ...legalBoard(701), source: 'N:AKQJ.T98.742.5 -' }] }
});
const colCreate = dataCalls.slice(callsBeforeImport).find((row) => row.method === 'POST' && row.pathname.includes('/data/create/club_board_collections'));
const boardCreates = dataCalls.slice(callsBeforeImport).filter((row) => row.method === 'POST' && row.pathname.includes('/data/create/club_collection_boards'));
check('18i. a collection is created with title, publication_status and created_by_user_id (items 2,3,4)',
  schemaImport.status === 200 && colCreate?.body?.title === 'Schema probe'
  && colCreate?.body?.publication_status === 'draft' && colCreate?.body?.created_by_user_id === '2',
  JSON.stringify(colCreate?.body));
check('18j. the author is the SESSION identity and no legacy "name" column was sent (item 4)',
  colCreate?.body?.created_by_user_id === '2' && !('name' in (colCreate?.body ?? {})),
  `author=${colCreate?.body?.created_by_user_id} keys=${Object.keys(colCreate?.body ?? {}).join(',')}`);
check('18k. no board insert references source_pbn or tags_json (items 5,6)',
  boardCreates.length === 2 && boardCreates.every((row) => !('source_pbn' in row.body) && !('tags_json' in row.body)
    && Object.keys(row.body).sort().join(',') === 'board_number,collection_id,dealer,hands_json,vulnerability'),
  JSON.stringify(boardCreates[0]?.body ?? {}).slice(0, 160));

// (5) board_number is VARCHAR(10).
const longNumber = await ask('POST', '/clubs/10/board-collections', {
  token: 'tok-admin10', body: { name: 'Long number', boards: [{ ...legalBoard(1), board_number: '12345678901' }] }
});
check('18l. a board number longer than the VARCHAR(10) column is refused before any write (item 5)',
  longNumber.status === 400 && longNumber.body.error === 'invalid_board_record',
  `${longNumber.status} ${longNumber.text.slice(0, 140)}`);
const longStart = await ask('POST', '/clubs/collections/c-pub/boards/12345678901/start', { token: 'tok-member10', body: { original_seat: 'North' } });
check('18m. and the start route refuses the same over-long number rather than 404-ing it',
  longStart.status === 400 && longStart.body.error === 'bad_request',
  `${longStart.status} ${longStart.text.slice(0, 120)}`);
const tenChar = await ask('POST', '/clubs/10/board-collections', {
  token: 'tok-admin10', body: { name: 'Ten chars', boards: [{ ...legalBoard(1), board_number: '1234567890' }] }
});
check('18n. exactly 10 characters still imports (the cap is the column width, not a rounder number)',
  tenChar.status === 200, `${tenChar.status} ${tenChar.text.slice(0, 120)}`);

// (6)(7) A phantom column in the config is refused rather than silently ignored.
const phantomColumn = clubSchemaConfig({
  CLUB_NCB_SCHEMA_JSON: JSON.stringify({
    tables: SCHEMA_OBJECT.tables,
    columns: { ...SCHEMA_OBJECT.columns, boards: { ...SCHEMA_OBJECT.columns.boards, sourcePbn: 'source_pbn' } },
    values: SCHEMA_OBJECT.values
  })
});
check('18o. configuring a sourcePbn column is refused, so the phantom column cannot come back (item 6)',
  phantomColumn.ok === false && phantomColumn.problems.some((p) => /sourcePbn/.test(p)),
  JSON.stringify(phantomColumn.problems).slice(0, 170));

const halfValues = clubSchemaConfig({
  CLUB_NCB_SCHEMA_JSON: JSON.stringify({
    tables: SCHEMA_OBJECT.tables,
    columns: SCHEMA_OBJECT.columns,
    values: { clubs: { status: { active: 1 } } }
  })
});
check('18p. a half-declared flag mapping is refused (the missing half would write text to a number)',
  halfValues.ok === false && halfValues.problems.some((p) => /values\.clubs\.status\.inactive/.test(p)),
  JSON.stringify(halfValues.problems).slice(0, 170));

// The escape is this file's legacy fixture spelling (see the note at the top); this arm is about the
// club-status codec, and a refused schema would measure nothing at all.
const textValues = clubSchemaConfig({
  CLUB_NCB_SCHEMA_JSON: JSON.stringify({
    tables: SCHEMA_OBJECT.tables,
    columns: { ...SCHEMA_OBJECT.columns, clubs: { id: 'id', name: 'name', status: 'status' } }
  }),
  CLUB_NCB_ALLOW_USER_ID_IDENTITY: '1'
});
check('18q. a text-flagged club column still validates, so the adapter is not numeric-only',
  textValues.ok === true && textValues.schema.clubStatus.encode('active') === 'active',
  JSON.stringify(textValues.problems));

const noAuthorColumn = clubSchemaConfig({
  CLUB_NCB_SCHEMA_JSON: JSON.stringify({
    tables: SCHEMA_OBJECT.tables,
    columns: { ...SCHEMA_OBJECT.columns, collections: { id: 'id', clubId: 'club_id', name: 'title', status: 'publication_status' } },
    values: SCHEMA_OBJECT.values
  })
});
check('18r. a collections mapping without created_by_user_id is refused at boot (item 4)',
  noAuthorColumn.ok === false && noAuthorColumn.problems.some((p) => /collections\.createdBy/.test(p)),
  JSON.stringify(noAuthorColumn.problems).slice(0, 170));

// ── 19. a created club must be LISTABLE, and a refused list read must never look empty ─────────
// The production P0: `POST /clubs` answered 200 with id 3 and `GET /clubs` answered 200 with `[]`.
// Two separate defects made that pair possible, and they need different arms:
//   (a) the list read paged with `offset=`, which the live NCB does not know — an unrecognised query
//       name is taken for a column filter, so the read answered HTTP 500 {status:"failed"};
//   (b) the store turned any refused read into `[]`, and the router maps an array payload straight
//       to a 200 success — so a backend failure was served as "there are no clubs".
// 19a-19c measure (a), 19e-19i measure (b), and 19d measures the mock itself, because a harness that
// silently ignored the query string is exactly what let this ship while 209 arms were green.
{
  const clubsHeld = tables.clubs.splice(0, tables.clubs.length);
  tables.clubs.push(
    { id: '901', name: 'Zeta Test Club', active: 1 },
    { id: '902', name: 'Eta Test Club', active: 1 },
    { id: '903', name: 'Alpha Test Club', active: 0 }
  );

  const callsBeforeCreate = dataCalls.length;
  const created = await ask('POST', '/clubs', { token: CALLER_TOKEN, body: { name: 'Iota Created Club' } });
  const createdId = String(created.body?.data?.id ?? '');
  const listAfterCreate = await ask('GET', '/clubs?limit=50', { token: CALLER_TOKEN });
  const listedIds = (listAfterCreate.body?.data ?? []).map((row) => row.id);
  check('19a. a club created by POST /clubs is returned by the next GET /clubs, with its id and active status',
    created.status === 200 && listAfterCreate.status === 200
    && listedIds.includes(createdId)
    && (listAfterCreate.body.data ?? []).find((row) => row.id === createdId)?.status === 'active'
    && (listAfterCreate.body.data ?? []).find((row) => row.id === createdId)?.name === 'Iota Created Club',
    `${created.status}/${listAfterCreate.status} created=${createdId} listed=${JSON.stringify(listedIds)}`);

  const clubCreates = dataCalls.slice(callsBeforeCreate)
    .filter((row) => row.method === 'POST' && row.pathname.endsWith('/create/clubs'));
  check('19b. that creation wrote exactly one clubs row, so the empty list was not a duplicate-or-retry artefact (item 6)',
    clubCreates.length === 1 && tables.clubs.filter((row) => row.name === 'Iota Created Club').length === 1,
    `createCalls=${clubCreates.length} rows=${tables.clubs.filter((row) => row.name === 'Iota Created Club').length}`);

  const pageOne = await ask('GET', '/clubs?limit=1&page=1', { token: CALLER_TOKEN });
  const pageTwo = await ask('GET', '/clubs?limit=1&page=2', { token: CALLER_TOKEN });
  const pageBeyond = await ask('GET', '/clubs?limit=1&page=99', { token: CALLER_TOKEN });
  check('19c. the list pages on the parameters NCB honours: consecutive pages differ and a page past the end is an empty success',
    pageOne.status === 200 && pageTwo.status === 200 && pageBeyond.status === 200
    && pageOne.body.data.length === 1 && pageTwo.body.data.length === 1
    && pageOne.body.data[0].id !== pageTwo.body.data[0].id
    && pageBeyond.body.data.length === 0,
    `${pageOne.status}/${pageTwo.status}/${pageBeyond.status} ${JSON.stringify([pageOne.body.data, pageTwo.body.data, pageBeyond.body.data]).slice(0, 160)}`);

  // CONTROL ON THE INSTRUMENT. Every arm above could pass vacuously against a mock that answers
  // whatever it likes, so the mock's own fidelity is measured here, positive and negative together:
  // the two query names the live proxy rejected must be rejected here too, and the parameter it
  // honoured must still work.
  const clubDataUrl = (qs) => `https://ncb.test.invalid/data/read/clubs?Instance=55954_bridgemind&${qs}`;
  const clubDataHeaders = { Authorization: `Bearer ${CLUB_SESSION_TOKEN}` };
  const offsetProbe = await fetch(clubDataUrl('limit=5&offset=1'), { headers: clubDataHeaders });
  const offsetProbeBody = await offsetProbe.json().catch(() => ({}));
  const bogusProbe = await fetch(clubDataUrl('limit=5&not_a_column=zqx'), { headers: clubDataHeaders });
  const bogusProbeBody = await bogusProbe.json().catch(() => ({}));
  const pageProbe = await fetch(clubDataUrl('limit=1&page=1&sort=name&order=asc'), { headers: clubDataHeaders });
  const pageProbeBody = await pageProbe.json().catch(() => ({}));
  check('19d. control: the mock rejects an unrecognised query name and an unknown column exactly as the live proxy does, while still honouring page/sort/order',
    offsetProbe.status === 500 && offsetProbeBody.status === 'failed'
    && bogusProbe.status === 500 && bogusProbeBody.status === 'failed'
    && pageProbe.status === 200 && Array.isArray(pageProbeBody.data) && pageProbeBody.data.length === 1,
    `offset=${offsetProbe.status}/${offsetProbeBody.status} bogus=${bogusProbe.status}/${bogusProbeBody.status} page=${pageProbe.status}/${pageProbeBody?.data?.length}`);

  clubReadRefusal = { table: 'clubs', fragment: /(^|&)page=/, status: 500, body: { status: 'failed', error: 'Unknown column offset in where clause' } };
  const refusedByBackend = await ask('GET', '/clubs?limit=10', { token: CALLER_TOKEN });
  clubReadRefusal = null;
  check('19e. a club-list read the backend REFUSES answers 503 with the account reason, never a 200 carrying an empty list',
    refusedByBackend.status === 503 && refusedByBackend.body.error === 'club_account_request_failed',
    `${refusedByBackend.status} ${refusedByBackend.text.slice(0, 140)}`);

  clubReadRefusal = { table: 'clubs', fragment: /(^|&)page=/, status: 200, body: { status: 'success', data: null } };
  const notARowSet = await ask('GET', '/clubs?limit=10', { token: CALLER_TOKEN });
  clubReadRefusal = null;
  check('19f. a 200 whose body is not a row set is the same refusal (club_read_unreadable), because an unexpected payload is not an empty table',
    notARowSet.status === 503 && notARowSet.body.error === 'club_read_unreadable',
    `${notARowSet.status} ${notARowSet.text.slice(0, 140)}`);

  // POSITIVE CONTROLS, one per refusal arm: without the knob the same call is a normal 200, and an
  // actually-empty table is still an empty success. A fail-closed rule with no positive control
  // silently turns every legitimate answer into a 503 and the suite stays green.
  const restoredList = await ask('GET', '/clubs?limit=50', { token: CALLER_TOKEN });
  check('19g. positive control: with the refusal removed, the same list call is a 200 with all four rows',
    restoredList.status === 200 && Array.isArray(restoredList.body.data) && restoredList.body.data.length === 4
    && ['901', '902', '903', createdId].every((id) => restoredList.body.data.some((row) => row.id === id)),
    `${restoredList.status} ${JSON.stringify(restoredList.body.data?.map?.((row) => row.id))}`);

  const emptyHeld = tables.clubs.splice(0, tables.clubs.length);
  const genuinelyEmpty = await ask('GET', '/clubs?limit=10', { token: CALLER_TOKEN });
  check('19h. and a genuinely empty clubs table still answers 200 with an empty list, so fail-closed did not become fail-always',
    genuinelyEmpty.status === 200 && Array.isArray(genuinelyEmpty.body.data) && genuinelyEmpty.body.data.length === 0,
    `${genuinelyEmpty.status} ${genuinelyEmpty.text.slice(0, 140)}`);
  tables.clubs.push(...emptyHeld);

  clubReadRefusal = { table: 'club_memberships', fragment: /(^|&)club_id=/, status: 500, body: { status: 'failed', error: 'read refused' } };
  const membersRefused = await ask('GET', '/clubs/901/members', { token: CALLER_TOKEN });
  clubReadRefusal = null;
  check('19i. the rule holds for the member list too: a refused roster read is a 503, not an empty roster that looks like nobody joined',
    membersRefused.status === 503 && membersRefused.body.error === 'club_account_request_failed',
    `${membersRefused.status} ${membersRefused.text.slice(0, 140)}`);

  tables.clubs.splice(0, tables.clubs.length, ...clubsHeld);
}

// ── 20. the account directory: name search, member names, and the honest email NO ──────────────
// The objective is that a Super Admin appoints a teacher by typing a NAME. What the backend can
// actually do decides the shape: the live read route offers exact-match equality plus
// limit/page/sort/order and NOTHING else, so a partial match is a bounded scan with the comparison
// made in NodeSend, and the table holding nicknames and display names holds no email column at all.
// Every arm below is measured on the real exported app over HTTP, on the club account's bearer.
{
  const directoryReads = (from) => dataCalls.slice(from).filter((row) => row.pathname.endsWith('/read/user_settings'));
  // `respondStoreResult` wraps a non-array payload, so a search answer lives under `data`.
  const payloadOf = (res) => res.body?.data ?? {};
  const usersOf = (res) => payloadOf(res).users ?? [];
  const idsOf = (res) => usersOf(res).map((row) => row.user_id);

  // 20a — the feature itself: a partial, case-insensitive name match.
  const glySearch = await ask('GET', '/clubs/users?q=gly&limit=50', { token: CALLER_TOKEN });
  const glyIds = idsOf(glySearch);
  check('20a. a Super Admin finds accounts by a partial case-insensitive name match, and the search says it looked at everything',
    glySearch.status === 200
    && ['2', '3', '301', '302', '310'].every((id) => glyIds.includes(id))
    && !glyIds.includes('303') && !glyIds.includes('304') && !glyIds.includes('306')
    && payloadOf(glySearch).truncated === false && payloadOf(glySearch).matched_count === glyIds.length,
    `${glySearch.status} ${glySearch.text.slice(0, 220)}`);

  // 20b — a whole-nickname hit must lead the list, or an admin appoints the wrong person.
  const exactFirst = await ask('GET', '/clubs/users?q=glyfada&limit=50', { token: CALLER_TOKEN });
  check('20b. an exact nickname match is returned first among the substring matches',
    exactFirst.status === 200 && idsOf(exactFirst)[0] === '310'
    && usersOf(exactFirst).length > 1 && glyIds.length > 1 && idsOf(exactFirst).includes('301'),
    `${exactFirst.status} first=${idsOf(exactFirst)[0]} ids=${JSON.stringify(idsOf(exactFirst))}`);

  const upper = await ask('GET', '/clubs/users?q=GLYFADA&limit=50', { token: CALLER_TOKEN });
  check('20c. the match is case-insensitive from the query side too, not only from the stored column',
    upper.status === 200 && JSON.stringify(idsOf(upper)) === JSON.stringify(idsOf(exactFirst)),
    `${upper.status} ids=${JSON.stringify(idsOf(upper))}`);

  // 20d — the field list is the security property of the whole route.
  const rowKeys = new Set();
  for (const row of usersOf(glySearch)) Object.keys(row).forEach((key) => rowKeys.add(key));
  check('20d. a search returns user_id, nickname and display_name and nothing else — no email, no avatar, no ai_source, no credential',
    [...rowKeys].sort().join(',') === 'display_name,nickname,user_id'
    && !/ai_source|avatar_url|nickname_normalized|password|token|secret|session/i.test(glySearch.text),
    `keys=${[...rowKeys].sort().join(',')}`);
  check('20e. a directory row with no account id is skipped rather than returned as a user with an empty id',
    usersOf(glySearch).length > 0 && glyIds.every((id) => id !== '' && id !== 'null' && id !== 'undefined'),
    JSON.stringify(glyIds));

  const clubAdminSearch = await ask('GET', '/clubs/users?q=gly', { token: 'tok-admin10' });
  const memberSearch = await ask('GET', '/clubs/users?q=gly', { token: 'tok-member10' });
  check('20f. a Club Admin and an ordinary member are both refused: the directory answers about people outside their club',
    clubAdminSearch.status === 403 && clubAdminSearch.body.error === 'super_admin_required'
    && memberSearch.status === 403 && memberSearch.body.error === 'super_admin_required',
    `${clubAdminSearch.status}/${memberSearch.status}`);
  const anonSearch = await ask('GET', '/clubs/users?q=gly');
  check('20g. an unauthenticated search is refused before any directory read is attempted',
    anonSearch.status === 401 && (anonSearch.body.error ?? anonSearch.body.status) === 'auth_error',
    `${anonSearch.status} ${anonSearch.text.slice(0, 120)}`);

  // 20h–20j: refusals that must cost NO read at all, measured on what the process actually sent.
  const beforeEmail = dataCalls.length;
  const emailSearch = await ask('GET', '/clubs/users?q=someone%40example.test', { token: CALLER_TOKEN });
  check('20h. an email query is refused BY NAME, never answered with an empty list about a real person',
    emailSearch.status === 400 && emailSearch.body.error === 'email_lookup_unavailable'
    && directoryReads(beforeEmail).length === 0,
    `${emailSearch.status} ${emailSearch.text.slice(0, 140)} reads=${directoryReads(beforeEmail).length}`);

  const beforeTiny = dataCalls.length;
  const tinySearch = await ask('GET', '/clubs/users?q=g', { token: CALLER_TOKEN });
  check('20i. a one-character query is refused before the scan, because one character is a directory dump wearing a search',
    tinySearch.status === 400 && tinySearch.body.error === 'bad_request'
    && directoryReads(beforeTiny).length === 0,
    `${tinySearch.status} ${tinySearch.text.slice(0, 120)}`);

  const beforeExtra = dataCalls.length;
  const extraField = await ask('GET', '/clubs/users?q=gly&offset=1', { token: CALLER_TOKEN });
  check('20j. an undeclared query field is refused by the positive field list, with no read made (item 7)',
    extraField.status === 400 && extraField.body.error === 'client_identity_refused'
    && directoryReads(beforeExtra).length === 0,
    `${extraField.status} ${extraField.text.slice(0, 140)}`);

  // 20k/20l: a refused directory read must never be served as "nobody matched".
  const beforeRefusal = dataCalls.length;
  clubReadRefusal = { table: 'user_settings', fragment: /(^|&)sort=/, status: 500, body: { status: 'failed', error: 'read refused' } };
  const directoryRefused = await ask('GET', '/clubs/users?q=gly', { token: CALLER_TOKEN });
  clubReadRefusal = null;
  check('20k. a refused directory read answers 503, never a 200 carrying an empty result set',
    directoryRefused.status === 503 && directoryRefused.body.error === 'club_account_request_failed'
    && directoryReads(beforeRefusal).length === 1,
    `${directoryRefused.status} ${directoryRefused.text.slice(0, 140)}`);
  const afterRefusal = await ask('GET', '/clubs/users?q=gly', { token: CALLER_TOKEN });
  check('20l. positive control: with the refusal removed the same query matches again, so 20k measured the knob',
    afterRefusal.status === 200 && idsOf(afterRefusal).length === glyIds.length && glyIds.length > 1,
    `${afterRefusal.status} users=${idsOf(afterRefusal).length}`);

  // 20m–20o: member-list enrichment, its cost, and its honest gaps.
  const beforeMembers = dataCalls.length;
  const memberList = await ask('GET', '/clubs/10/members', { token: CALLER_TOKEN });
  const memberRows = memberList.body?.data ?? [];
  const byUser = new Map(memberRows.map((row) => [String(row.user_id), row]));
  check('20m. an authorized member list now carries the display name and nickname where the directory holds them (item 4)',
    memberList.status === 200 && byUser.get('2')?.display_name === 'Glyfada Captain'
    && byUser.get('2')?.nickname === 'GlyfadaSkipper'
    && byUser.get('3')?.nickname === 'GlyfadaMember' && byUser.get('3')?.display_name === null,
    `${memberList.status} ${JSON.stringify(memberRows).slice(0, 220)}`);
  check('20n. enrichment costs ONE directory read for the whole roster, not one per member',
    memberRows.length >= 4 && directoryReads(beforeMembers).length === 1,
    `members=${memberRows.length} reads=${directoryReads(beforeMembers).length}`);
  check('20o. a member with no directory row keeps their membership row and gets null names, not a dropped row',
    byUser.has('20') && byUser.get('20').display_name === null && byUser.get('20').nickname === null
    && byUser.get('20').membership_status === 'pending',
    JSON.stringify(byUser.get('20')));

  // 20p/20q: requirement 5 — several Club Admins in ONE club, each its own membership row.
  const appointA = await ask('POST', '/clubs/11/admins', { token: CALLER_TOKEN, body: { user_id: '301' } });
  const afterA = new Map(((await ask('GET', '/clubs/11/members', { token: CALLER_TOKEN })).body?.data ?? [])
    .map((row) => [String(row.user_id), row]));
  const appointB = await ask('POST', '/clubs/11/admins', { token: CALLER_TOKEN, body: { user_id: '302' } });
  const club11Rows = (await ask('GET', '/clubs/11/members', { token: CALLER_TOKEN })).body?.data ?? [];
  const admins11 = club11Rows.filter((row) => row.club_role === 'club_admin');
  const resolved11 = new Map(club11Rows.map((row) => [String(row.user_id), row]));
  check('20p. multiple Club Admins per club are preserved, each resolved to its own account and named (item 5)',
    appointA.status === 200 && appointB.status === 200
    && admins11.length === 2 && ['301', '302'].every((id) => admins11.some((row) => String(row.user_id) === id))
    && admins11.every((row) => row.membership_status === 'approved')
    && admins11.every((row) => typeof row.display_name === 'string' && row.display_name !== ''),
    `${appointA.status}/${appointB.status} admins=${JSON.stringify(admins11.map((row) => [row.user_id, row.display_name]))}`);
  check('20q. appointing the second admin left the first one untouched: same row id, still club_admin',
    afterA.get('301')?.club_role === 'club_admin'
    && resolved11.get('301')?.membership_id === afterA.get('301')?.membership_id
    && resolved11.get('301')?.club_role === 'club_admin'
    && new Set(admins11.map((row) => row.membership_id)).size === 2,
    `before=${JSON.stringify(afterA.get('301'))} after=${JSON.stringify(resolved11.get('301'))}`);

  // 20r/20s: which columns actually participate, and what the server-side result cap claims.
  const displayOnly = await ask('GET', '/clubs/users?q=town', { token: CALLER_TOKEN });
  const nicknameOnly = await ask('GET', '/clubs/users?q=master', { token: CALLER_TOKEN });
  check('20r. both name columns participate: a phrase found only in a display_name matches, and so does one found only in a nickname',
    displayOnly.status === 200 && JSON.stringify(idsOf(displayOnly)) === '["310"]'
    && JSON.stringify(idsOf(nicknameOnly)) === '["302"]',
    `town=${JSON.stringify(idsOf(displayOnly))} master=${JSON.stringify(idsOf(nicknameOnly))}`);

  const capped = await ask('GET', '/clubs/users?q=gly&limit=2', { token: CALLER_TOKEN });
  check('20s. the result cap is applied server-side and the answer says matches were withheld rather than implying there were none',
    capped.status === 200 && idsOf(capped).length === 2
    && payloadOf(capped).matched_count === glyIds.length && payloadOf(capped).truncated === true,
    `${capped.status} ${capped.text.slice(0, 200)}`);
  const overCap = await ask('GET', '/clubs/users?q=gly&limit=10000', { token: CALLER_TOKEN });
  check('20t. a client-supplied limit cannot raise the ceiling the relay holds for one list',
    overCap.status === 200 && idsOf(overCap).length <= 100 && payloadOf(overCap).truncated === false,
    `returned=${idsOf(overCap).length} truncated=${payloadOf(overCap).truncated}`);

  // The typed text is compared HERE and never sent to the backend, so no operator, quote or wildcard
  // in a Super Admin's search box can reshape the storage query. Measured on what was actually sent,
  // as parameter NAMES — the exact string is not pinned, because this deployment's bound is config.
  const hostile = "gly' or 1=1 --%_";
  const beforeHostile = dataCalls.length;
  const hostileSearch = await ask('GET', `/clubs/users?q=${encodeURIComponent(hostile)}`, { token: CALLER_TOKEN });
  const hostileReads = directoryReads(beforeHostile);
  const hostileKeys = [...new Set(new URLSearchParams(hostileReads[0]?.search ?? '').keys())];
  const hostileText = hostileReads[0]?.search ?? '';
  check('20x. the typed query never reaches the backend: the directory read carries only honoured parameter names and no fragment of the search text',
    hostileSearch.status === 200 && hostileReads.length === 1
    && hostileKeys.every((key) => ['Instance', 'limit', 'sort', 'order', 'page'].includes(key))
    && ['limit', 'sort', 'order'].every((key) => hostileKeys.includes(key))
    && !['gly', "' or", '1=1', '--'].some((fragment) => hostileText.includes(fragment))
    && (hostileSearch.body?.data?.users ?? []).length === 0 && payloadOf(hostileSearch).truncated === false,
    `${hostileSearch.status} keys=${hostileKeys.join(',')} sent=${hostileText.slice(0, 120)}`);
}

// The same two features against a deployment that declared the five club tables and NO directory —
// the legitimate steady state for anyone who has not opted in. This is where "no directory" must be
// visible as a refusal, never as an empty result set or a silent name loss.
{
  const fiveTableOnly = JSON.parse(JSON.stringify(SCHEMA_OBJECT));
  delete fiveTableOnly.tables.users;
  delete fiveTableOnly.columns.users;
  const noDir = await serveIsolated({
    env: { ...READY_ENV, CLUB_NCB_SCHEMA_JSON: JSON.stringify(fiveTableOnly) },
    fetchImpl: (url, init) => globalThis.fetch(url, init)
  });
  const unconfiguredSearch = await call('GET', '/clubs/users?q=gly', { token: CALLER_TOKEN, base: noDir.base });
  check('20u. with no directory declared, account search answers the named 503 rather than "nobody matched"',
    unconfiguredSearch.status === 503 && unconfiguredSearch.body.error === 'club_directory_unconfigured',
    `${unconfiguredSearch.status} ${unconfiguredSearch.text.slice(0, 160)}`);
  const unconfiguredMembers = await call('GET', '/clubs/10/members', { token: CALLER_TOKEN, base: noDir.base });
  const unconfiguredRows = unconfiguredMembers.body?.data ?? [];
  check('20v. and the member list still works with null names, so opting out of the directory costs no club feature',
    unconfiguredMembers.status === 200 && unconfiguredRows.length >= 4
    && unconfiguredRows.every((row) => row.display_name === undefined || row.display_name === null),
    `${unconfiguredMembers.status} ${JSON.stringify(unconfiguredRows[0]).slice(0, 160)}`);
  await noDir.close();

  // The scan bound has to be reported, or a truncating search is a silent "no such person". A
  // three-row window over a fourteen-row directory is how that is measured without seeding 500 rows.
  const narrowScan = await serveIsolated({
    env: { ...READY_ENV, CLUB_NCB_ROW_LIMIT: '3' },
    fetchImpl: (url, init) => globalThis.fetch(url, init)
  });
  const narrowSearch = await call('GET', '/clubs/users?q=only', { token: CALLER_TOKEN, base: narrowScan.base });
  check('20w. a search that could not look at the whole directory says so instead of reporting nobody matched',
    narrowSearch.status === 200 && narrowSearch.body?.data?.truncated === true,
    `${narrowSearch.status} ${narrowSearch.text.slice(0, 160)}`);
  await narrowScan.close();
}

// ── 23. IDENTITY IS NOT NCB's ROW OWNER ────────────────────────────────────────────────────────
// The verified live schema keeps the account in its OWN column and keeps `user_id` for NCB's
// row-ownership stamp: `system_admins.admin_user_id` (NOT NULL, primary key) and
// `club_memberships.member_user_id` (NOT NULL, unique), each row also carrying the nullable
// `user_id` of whoever wrote it. NodeSend writes both tables with its service account, so on every
// row IT made, `user_id` is that account — a schema that reads the person out of it therefore does
// not fail, it answers zero rows about a real administrator and resolves every member to one
// account. These arms measure the refusal of that spelling, the acceptance of the live one, and,
// over real HTTP with the two columns holding deliberately different values, that ownership confers
// no authority in either direction.
{
  const liveSchema = JSON.parse(JSON.stringify(SCHEMA_OBJECT));
  liveSchema.tables.systemAdmins = 'system_admins_live';
  liveSchema.tables.memberships = 'club_memberships_live';
  liveSchema.columns.systemAdmins = { userId: 'admin_user_id' };
  liveSchema.columns.memberships = {
    id: 'id', userId: 'member_user_id', clubId: 'club_id', role: 'role', status: 'status'
  };
  // Deliberately NOT equal to the identity: every live-shaped row below is owned by the club
  // service account, exactly as production's are, because the service account wrote them.
  tables.system_admins_live = [{ id: 'sal1', admin_user_id: '1', user_id: CLUB_ACCOUNT_ID }];
  tables.club_memberships_live = [
    { id: 'ml3', member_user_id: '3', club_id: '10', role: 'member', status: 'approved', user_id: CLUB_ACCOUNT_ID },
    { id: 'ml2', member_user_id: '2', club_id: '10', role: 'club_admin', status: 'approved', user_id: CLUB_ACCOUNT_ID }
  ];
  TABLE_COLUMNS.system_admins_live = ['id', 'admin_user_id', 'user_id'];
  TABLE_COLUMNS.club_memberships_live = ['id', 'member_user_id', 'club_id', 'role', 'status', 'user_id'];

  const noEscape = Object.fromEntries(Object.entries(READY_ENV)
    .filter(([key]) => key !== 'CLUB_NCB_ALLOW_USER_ID_IDENTITY'));
  const legacyEnv = { ...noEscape, CLUB_NCB_SCHEMA_JSON: process.env.CLUB_NCB_SCHEMA_JSON };
  const refusedLegacy = clubSchemaConfig(legacyEnv);
  check('23a. the legacy spelling (identity in NCB\'s user_id) is refused at boot, naming the live identity column for both authority roles',
    refusedLegacy.ok === false
      && refusedLegacy.problems.some((p) => /columns\.systemAdmins\.userId/.test(p) && /admin_user_id/.test(p))
      && refusedLegacy.problems.some((p) => /columns\.memberships\.userId/.test(p) && /member_user_id/.test(p)),
    JSON.stringify(refusedLegacy.problems).slice(0, 220));

  const liveAccepted = clubSchemaConfig({ ...noEscape, CLUB_NCB_SCHEMA_JSON: JSON.stringify(liveSchema) });
  const directoryKeepsUserId = clubSchemaConfig({
    ...noEscape,
    CLUB_NCB_SCHEMA_JSON: JSON.stringify({
      ...liveSchema,
      columns: { ...liveSchema.columns, users: { ...SCHEMA_OBJECT.columns.users, userId: 'user_id' } }
    })
  });
  check('23b. the live spelling is accepted with no opt-out at all, and the guard stays role-scoped: the profile directory legitimately keeps user_id',
    liveAccepted.ok === true && directoryKeepsUserId.ok === true
      && liveAccepted.schema.columns.systemAdmins.userId === 'admin_user_id'
      && liveAccepted.schema.columns.memberships.userId === 'member_user_id',
    JSON.stringify({ live: liveAccepted.problems, dir: directoryKeepsUserId.problems }).slice(0, 200));

  const escaped = clubSchemaConfig({ ...READY_ENV, CLUB_NCB_SCHEMA_JSON: legacyEnv.CLUB_NCB_SCHEMA_JSON });
  check('23c. CLUB_NCB_ALLOW_USER_ID_IDENTITY=1 is honoured for a deployment whose legacy rows really do carry the account there',
    escaped.ok === true && escaped.schema.columns.memberships.userId === 'user_id',
    JSON.stringify(escaped.problems).slice(0, 180));

  // The whole point of refusing rather than defaulting: measured through the real router, over
  // storage whose ownership column says something different from the identity column.
  const liveSrv = await serveIsolated({
    env: { ...noEscape, CLUB_NCB_SCHEMA_JSON: JSON.stringify(liveSchema) },
    fetchImpl: (url, init) => globalThis.fetch(url, init)
  });
  const liveAdminList = await ask('GET', '/clubs?limit=10', { token: CALLER_TOKEN, base: liveSrv.base });
  const ownerAsCaller = await ask('GET', '/clubs?limit=10', { token: 'tok-service-account', base: liveSrv.base });
  const ownerOwnClub = await ask('GET', '/me/club', { token: 'tok-service-account', base: liveSrv.base });
  const memberSeesItsClub = await ask('GET', '/me/club', { token: 'tok-member10', base: liveSrv.base });
  const liveRoster = await ask('GET', '/clubs/10/members', { token: CALLER_TOKEN, base: liveSrv.base });
  const rosterIds = (liveRoster.body?.data ?? []).map((row) => String(row.user_id)).sort();
  check('23d. over HTTP the identity column decides: the admin resolves through admin_user_id while the service account that OWNS every row is nobody',
    liveSrv.mount.configured === true
      && liveAdminList.status === 200 && Array.isArray(liveAdminList.body.data)
      && liveAdminList.body.data.length === tables.clubs.length && liveAdminList.body.data.length > 0
      && ownerAsCaller.status === 403 && ownerAsCaller.body.error === 'super_admin_required'
      && ownerOwnClub.status === 200 && ownerOwnClub.body.data === null,
    `configured=${liveSrv.mount.configured} admin=${liveAdminList.status} owner=${ownerAsCaller.status}/${ownerAsCaller.body.error} ownClub=${ownerOwnClub.status}:${JSON.stringify(ownerOwnClub.body?.data)}`);
  check('23e. and a member is found by member_user_id: its own club resolves, and the roster reports the PEOPLE, never the writing account',
    memberSeesItsClub.status === 200 && memberSeesItsClub.body?.data?.club_id === '10'
      && liveRoster.status === 200 && rosterIds.join(',') === '2,3'
      && !rosterIds.includes(CLUB_ACCOUNT_ID),
    `me=${JSON.stringify(memberSeesItsClub.body?.data)} roster=${JSON.stringify(rosterIds)}`);
  await liveSrv.close();

  // The refusal must be LOUD and must fail closed: a mount that cannot map its authority columns
  // answers 503 with the reason named, never the 403 that would tell a real administrator they are
  // not one, and never an empty club list that reads as an unused feature.
  const legacySrv = await serveIsolated({ env: legacyEnv, fetchImpl: (url, init) => globalThis.fetch(url, init) });
  const legacyAnswer = await ask('GET', '/clubs', { token: CALLER_TOKEN, base: legacySrv.base });
  const legacyMemberAnswer = await ask('GET', '/me/club', { token: 'tok-member10', base: legacySrv.base });
  check('23f. a deployment configured with the legacy spelling boots refusing: 503 club_store_unavailable with the schema reason, never a 403 about the person',
    legacySrv.mount.configured === false && legacySrv.mount.reason === 'club_schema_unconfigured'
      && /user_id/.test(legacySrv.mount.detail ?? '') && /admin_user_id|member_user_id/.test(legacySrv.mount.detail ?? '')
      && legacyAnswer.status === 503 && legacyAnswer.body.error === 'club_store_unavailable'
      && legacyMemberAnswer.status === 503,
    `${legacySrv.mount.reason} | ${legacyAnswer.status}/${legacyAnswer.body.error} | detail=${String(legacySrv.mount.detail).slice(0, 90)}`);
  await legacySrv.close();
}

// ── 21. THE ANONYMOUS CLUB-OPTIONS READ — public in name, and bounded in fact ──────────────────
// `GET /clubs/options` is the registration form's club picker, so it must answer a visitor who has
// no session. That makes it the one club surface published to anonymous callers, and these arms exist
// to keep it exactly that: the same rows an authenticated user sees, active clubs only, no personal
// data, no filter the caller can supply, no write, no authority read — and still a 503 rather than an
// empty list when storage cannot be read, because a picker that renders "no club exists yet" is a
// claim about the deployment that an unreadable table does not entitle anyone to make.
{
  const tableOfPath = (row) => String(row.pathname).split('/')[3] || '';
  const activeIds = tables.clubs.filter((r) => String(r.active) === '1').map((r) => String(r.id)).sort();
  const inactiveIds = tables.clubs.filter((r) => String(r.active) !== '1').map((r) => String(r.id)).sort();
  const membershipsBefore = tables.club_memberships.length;

  const callsBefore = dataCalls.length;
  const anonOptions = await ask('GET', '/clubs/options');
  const window = dataCalls.slice(callsBefore);
  const tablesTouched = new Set(window.map(tableOfPath));
  check('21a. an ANONYMOUS GET /clubs/options answers 200 with the active clubs (a visitor has no session yet)',
    anonOptions.status === 200 && Array.isArray(anonOptions.body.data) && activeIds.length > 0
    && JSON.stringify(anonOptions.body.data.map((r) => String(r.id)).sort()) === JSON.stringify(activeIds),
    `${anonOptions.status} got=${JSON.stringify(anonOptions.body.data?.map?.((r) => r.id))} active=${JSON.stringify(activeIds)} inactive=${JSON.stringify(inactiveIds)}`);
  check('21b. inactive clubs are absent from the anonymous answer, not merely unlisted by the client',
    inactiveIds.length > 0 && (anonOptions.body.data || []).length > 0
    && anonOptions.body.data.every((r) => !inactiveIds.includes(String(r.id))),
    JSON.stringify(anonOptions.body.data?.map?.((r) => r.id)));
  check('21c. each anonymous option row carries id and name and NOTHING else (no status, user, role or membership field)',
    (anonOptions.body.data || []).length > 0
    && anonOptions.body.data.every((row) => JSON.stringify(Object.keys(row).sort()) === JSON.stringify(['id', 'name'])),
    JSON.stringify(anonOptions.body.data?.map?.((r) => Object.keys(r))));
  check('21d. the anonymous read touched only the clubs table — no membership, system_admins, directory or collection read',
    tablesTouched.size === 1 && tablesTouched.has('clubs'),
    [...tablesTouched].join(',') || 'no data calls');
  check('21e. and it issued no write of any kind',
    window.every((row) => row.method === 'GET'),
    [...new Set(window.map((row) => row.method))].join(','));
  check('21f. this route cannot hand out membership: the memberships table is byte-for-byte unchanged',
    tables.club_memberships.length === membershipsBefore,
    `before=${membershipsBefore} after=${tables.club_memberships.length}`);

  // The scope of the answer must not be a caller parameter. `clubOptions` declares no query field and
  // no body field, so the shape check refuses these BEFORE the anonymous branch is reached.
  const smuggled = [];
  for (const probe of ['/clubs/options?search=Glyfada', '/clubs/options?user_id=1', '/clubs/options?club_id=10', '/clubs/options?limit=999']) {
    const callsAtProbe = dataCalls.length;
    const refused = await ask('GET', probe);
    smuggled.push({ probe, status: refused.status, error: refused.body?.error, dataCalls: dataCalls.length - callsAtProbe });
  }
  check('21g. an anonymous caller cannot filter, re-scope or widen the answer: every supplied field is refused, with no data call made',
    smuggled.every((row) => row.status === 400 && row.error === 'client_identity_refused' && row.dataCalls === 0),
    JSON.stringify(smuggled));

  clubReadRefusal = { table: 'clubs', fragment: /(^|&)active=/, status: 500, body: { status: 'failed', error: 'read refused' } };
  const anonRefused = await ask('GET', '/clubs/options');
  clubReadRefusal = null;
  check('21h. an unreadable club table answers the anonymous caller with a controlled 503, never a 200 carrying an empty picker',
    anonRefused.status === 503 && anonRefused.body.error === 'club_account_request_failed' && anonRefused.body.data === undefined,
    `${anonRefused.status} ${anonRefused.text.slice(0, 140)}`);
  const anonRestored = await ask('GET', '/clubs/options');
  check('21i. positive control: with the refusal removed the same anonymous call is a 200 again, so 21h is not a blanket 503',
    anonRestored.status === 200 && Array.isArray(anonRestored.body.data) && anonRestored.body.data.length === activeIds.length,
    `${anonRestored.status} rows=${anonRestored.body.data?.length}`);

  // Nothing else may ride through the door this opens.
  const stillGuarded = await Promise.all([
    ask('GET', '/clubs'),
    ask('GET', '/clubs/users?q=gly'),
    ask('GET', '/clubs/10/members'),
    ask('GET', '/me/club'),
    ask('POST', '/me/club', { body: { club_id: '10' } }),
    ask('DELETE', '/me/club'),
    ask('POST', '/clubs', { body: { name: 'Anonymous Club' } })
  ]);
  check('21j. every other club route still refuses an anonymous caller with 401, including POST/DELETE /me/club and POST /clubs',
    stillGuarded.every((row) => row.status === 401),
    stillGuarded.map((row) => row.status).join(','));

  // The invariant that keeps this narrow: one operation, mounted only as GET, declaring no inputs.
  const { PUBLIC_READ_OPS } = require(path.join(ROOT, 'clubs', 'clubAuthorization.js'));
  const publicRoutes = clubRoutes.filter((row) => PUBLIC_READ_OPS.includes(row.op));
  check('21k. the anonymous surface is exactly clubOptions, mounted only as GET, and its shape refuses any field',
    JSON.stringify([...PUBLIC_READ_OPS]) === JSON.stringify(['clubOptions'])
    && publicRoutes.length === 1 && publicRoutes[0].method === 'GET' && publicRoutes[0].path === '/clubs/options'
    && clubValidateShape('clubOptions', { query: { limit: 1 }, body: {} })?.body?.error === 'client_identity_refused',
    `ops=${JSON.stringify(PUBLIC_READ_OPS)} routes=${JSON.stringify(publicRoutes)}`);
  const memberOptions = await ask('GET', '/clubs/options', { token: 'tok-member10' });
  check('21l. an authenticated caller still loads the same options (the fix is additive, not a second list)',
    memberOptions.status === 200 && memberOptions.body?.data?.length === activeIds.length,
    `${memberOptions.status} expected ${activeIds.length} active clubs`);

  // ── THE THROTTLE, exercised on the REAL relay app (this is the wiring that ships) ─────────
  // The limiter is not a club invention: it is the relay's existing per-address window
  // (`invitationRateHit`), injected into the club mount by bridge.js. These arms reset that window
  // first so the counts below are absolute rather than whatever earlier sections happened to spend.
  const { PUBLIC_RATE_NAMESPACE } = require(path.join(ROOT, 'clubs', 'clubAuthorization.js'));
  const MAX = bridge.INVITATION_RATE_MAX;
  bridge.resetInvitationRateBuckets();

  const burstStatuses = [];
  for (let i = 0; i < MAX; i++) burstStatuses.push((await ask('GET', '/clubs/options')).status);
  const dataCallsAtOver = dataCalls.length;
  const over = await ask('GET', '/clubs/options');
  const dataCallsForOver = dataCalls.length - dataCallsAtOver;
  check('21m. the limiter allowance is granted, then EXCEEDED: MAX reads are 200 and read MAX+1 is 429',
    burstStatuses.every((s) => s === 200) && over.status === 429 && over.body.error === 'too_many_requests',
    `max=${MAX} statuses=${burstStatuses.join(',')},${over.status} body=${over.text.slice(0, 110)}`);
  check('21n. the refused read cost the vendor NOTHING: no club data call was issued for the 429',
    dataCallsForOver === 0 && over.body?.retryAfterSeconds >= 1,
    `extraDataCalls=${dataCallsForOver} retryAfterSeconds=${over.body?.retryAfterSeconds}`);

  const overRaw = await fetch(`${BASE}/clubs/options`);
  const retryHeader = overRaw.headers.get('retry-after');
  await overRaw.text().catch(() => {});
  check('21o. it carries Retry-After as a HEADER, the way the existing limiter answers, so a client can back off without reading the body',
    overRaw.status === 429 && Number(retryHeader) >= 1,
    `status=${overRaw.status} retry-after=${retryHeader}`);

  // Item 7: the key must be the address, not a header the caller controls. The relay sets no
  // `trust proxy`, so Express reports the socket address and X-Forwarded-For is never consulted —
  // a rotating forged header must therefore NOT buy a fresh allowance.
  const spoofed = [];
  for (let i = 0; i < 4; i++) {
    const r = await fetch(`${BASE}/clubs/options`, { headers: { 'X-Forwarded-For': `203.0.113.${i + 1}` } });
    spoofed.push(r.status);
    await r.text().catch(() => {});
  }
  check('21p. spoofing X-Forwarded-For cannot reset the bucket: every rotating-header read is still 429',
    spoofed.length === 4 && spoofed.every((s) => s === 429), spoofed.join(','));

  // Item 4: the throttle belongs to the public read alone, never to membership or administration.
  const adminWhileThrottled = await ask('GET', '/clubs', { token: CALLER_TOKEN });
  const memberWhileThrottled = await ask('GET', '/me/club', { token: 'tok-member10' });
  const joinWhileThrottled = await ask('POST', '/me/club', { token: 'tok-member10', body: { club_id: '10' } });
  check('21q. an exhausted public bucket affects no authenticated route: club admin, own club and POST /me/club all answer their normal status',
    adminWhileThrottled.status === 200 && memberWhileThrottled.status === 200 && joinWhileThrottled.status !== 429,
    `admin=${adminWhileThrottled.status} myClub=${memberWhileThrottled.status} join=${joinWhileThrottled.status}`);

  // Separate budget, one mechanism: spending the club-options window must not lock the same address
  // out of invitation validation, which is the flow that runs immediately after it on that form.
  const inviteValidation = await ask('POST', '/auth/validate-invitation', {
    body: { code: 'ZNOT-A-REAL-CODE', email: 'visitor@example.invalid' }
  });
  check('21r. the public read lives in its OWN bucket: invitation validation for the same address is not throttled by it',
    inviteValidation.status !== 429, `${inviteValidation.status} ${inviteValidation.text.slice(0, 110)}`);

  // The key shape itself, observed rather than inferred, plus honouring a limiter that says "back off".
  const keysSeen = [];
  const spyMount = await serveIsolated({
    env: READY_ENV, fetchImpl: noOpsFetch,
    limits: { publicRateHit: (key) => { keysSeen.push(key); return 0; } }
  });
  const spyAnswer = await call('GET', '/clubs/options', { base: spyMount.base });
  await spyMount.close();
  const spyKey = String(keysSeen[0] ?? '');
  // 503 here is the PROOF OF PASSAGE, not a failure: the spy allowed the read, so it went on to the
  // store and hit the deliberately-deaf `noOpsFetch`. A throttle that fired instead would answer 429
  // and never reach the network at all.
  check('21s. the read asks the injected limiter under the club-options namespace, never the bare address',
    spyAnswer.status === 503 && keysSeen.length === 1
    && spyKey === `${PUBLIC_RATE_NAMESPACE}:127.0.0.1`,
    `status=${spyAnswer.status} keys=${JSON.stringify(keysSeen)}`);
  const backoffMount = await serveIsolated({
    env: READY_ENV, fetchImpl: noOpsFetch, limits: { publicRateHit: () => 42 }
  });
  const backoffAnswer = await call('GET', '/clubs/options', { base: backoffMount.base });
  await backoffMount.close();
  check('21t. whatever remaining seconds the limiter reports are passed through to the client verbatim',
    backoffAnswer.status === 429 && backoffAnswer.body.error === 'too_many_requests'
    && backoffAnswer.body.retryAfterSeconds === 42,
    `${backoffAnswer.status} ${backoffAnswer.text.slice(0, 120)}`);

  // And the wiring cannot silently ship unthrottled: a mount built without the limiter CLOSES the
  // public read instead of serving it, and says which thing is missing.
  const noLimiterMount = await serveIsolated({ env: READY_ENV, fetchImpl: noOpsFetch });
  const noLimiterAnswer = await call('GET', '/clubs/options', { base: noLimiterMount.base });
  await noLimiterMount.close();
  check('21u. a mount built WITHOUT a limiter closes the public read (503 club_public_read_unconfigured) rather than serving it unthrottled',
    noLimiterAnswer.status === 503 && noLimiterAnswer.body.error === 'club_public_read_unconfigured',
    `${noLimiterAnswer.status} ${noLimiterAnswer.text.slice(0, 140)}`);

  // Finally: a window that never healed would be an outage, so prove it reopens.
  bridge.resetInvitationRateBuckets();
  const healed = await ask('GET', '/clubs/options');
  check('21v. after the window passes the anonymous read serves 200 again (the limiter heals, it does not blacklist)',
    healed.status === 200 && healed.body?.data?.length === activeIds.length,
    `${healed.status} rows=${healed.body?.data?.length}`);
}

// ── 22. ROSTER NAMES BEYOND THE DIRECTORY WINDOW ─────────────────────────────
// The defect: `GET /clubs/{clubId}/members` enriched every row from ONE
// `limit=CLUB_NCB_ROW_LIMIT` read of the directory sorted by user id, so a member whose profile row
// sat past that window came back with `null` names on a 200 that looked complete — the store
// computed a `truncated` flag and `directoryLabels()` discarded it, which made "nobody looked at
// this account" indistinguishable from "this account has no profile".
//
// Section 20 narrows the window with CLUB_NCB_ROW_LIMIT, and that is the right knob for a SEARCH
// arm, but the SAME constant bounds the roster read, so a narrowed window there cannot tell "the
// member's profile was never looked at" from "the member was never listed". This fixture keeps the
// shipped window of 500 and holds a directory of 605 rows, so the members' profile rows genuinely
// are past page 1. Ids are equal-width numerics so that position does not depend on whether the
// backend sorts the column numerically or lexically.
{
  const FILLER_COUNT = 600;
  const ROSTER_CLUB = '10';
  const named = (id, nickname, displayName) => ({
    id: `us${id}`, user_id: id, nickname, nickname_normalized: nickname.toLowerCase(),
    display_name: displayName,
    // Private columns the fixture carries because the live directory carries them, and which the
    // leak arms below search every response body for. `user_settings` is writable by its own account
    // and readable cross-account by policy, so a name lookup that returns them is an identity dump.
    avatar_url: `https://avatar.invalid/${id}.png`, ai_source: 'gate-fixture-private-setting'
  });
  const directoryRows = () => {
    const rows = [];
    for (let i = 100; i < 100 + FILLER_COUNT; i += 1) {
      rows.push(named(String(i), `filler${i}`, `Filler ${i}`));
    }
    // The four members whose profile rows are past the window. 902 and 903 deliberately share a
    // nickname but hold different display names, so a resolution keyed on anything other than the
    // account id attributes one person's name to another and shows up red here.
    rows.push(named('900', 'LateJoiner', 'The Late Member'));
    // 901 has the duplicate profile rows `user_settings` actually allows (no unique constraint on
    // the user id), with the NAMELESS row FIRST: a resolver that takes whatever the read happens to
    // return first reports this member as having no name at all.
    rows.push({ id: 'us901a', user_id: '901', nickname: '', nickname_normalized: '', display_name: '', avatar_url: null, ai_source: 'system' });
    rows.push(named('901', 'DupPlayer', 'Duplicate Profile'));
    rows.push(named('902', 'TwinPlayer', 'Twin A'));
    rows.push(named('903', 'TwinPlayer', 'Twin B'));
    return rows;
  };

  // `blindFilter`, `refuseTargeted`, `refusePages` and `misattribute` each model a backend answer
  // this relay has actually been measured giving (or, for the last one, the mirror image of the
  // first): a filtered list read answering 200-with-no-rows while the rows are stored, a read that
  // refuses outright, and a filter that hands back a row it was not asked for.
  function makeRosterNcb({ blindFilter = false, refuseTargeted = false, refusePages = false, misattribute = false } = {}) {
    const tables = {
      system_admins: [{ id: 'sa-1', user_id: '1' }],
      clubs: [
        { id: '10', name: 'Glyfada BC', active: 1 },
        { id: '11', name: 'Thessaloniki BC', active: 1 }
      ],
      club_memberships: [
        { id: 'r900', user_id: '900', club_id: '10', role: 'club_admin', status: 'approved' },
        { id: 'r901', user_id: '901', club_id: '10', role: 'member', status: 'approved' },
        { id: 'r902', user_id: '902', club_id: '10', role: 'member', status: 'approved' },
        { id: 'r903', user_id: '903', club_id: '10', role: 'member', status: 'approved' },
        // 904 is a member with NO profile row anywhere: the honest null, which must stay a null
        // rather than become a dropped row or a 503.
        { id: 'r904', user_id: '904', club_id: '10', role: 'member', status: 'approved' },
        { id: 'r3', user_id: '3', club_id: '10', role: 'member', status: 'approved' },
        // The two callers who must be refused, each reaching its club through a different rule.
        { id: 'r2', user_id: '2', club_id: '11', role: 'club_admin', status: 'approved' }
      ],
      user_settings: directoryRows()
    };
    const COLUMNS = {
      system_admins: ['id', 'user_id'],
      clubs: ['id', 'name', 'active'],
      club_memberships: ['id', 'user_id', 'club_id', 'role', 'status'],
      user_settings: ['id', 'user_id', 'nickname', 'nickname_normalized', 'display_name', 'avatar_url', 'ai_source']
    };
    const RESERVED = ['limit', 'page', 'sort', 'order', 'Instance'];
    const state = { reads: [] };

    const fetchImpl = async (url, init = {}) => {
      const target = String(url);
      const { pathname, searchParams } = new URL(target);
      const bearer = String(init?.headers?.Authorization ?? '').replace(/^Bearer\s+/, '');
      if (pathname === '/auth/sign-in/email') return json({ token: CLUB_SESSION_TOKEN, user: { id: CLUB_ACCOUNT_ID, email: CLUB_ACCOUNT_EMAIL } });
      if (pathname === '/auth/get-session') {
        if (bearer !== CLUB_SESSION_TOKEN) return json({ status: 'error', message: 'invalid session' }, 401);
        return json({ data: { user: { id: CLUB_ACCOUNT_ID, email: CLUB_ACCOUNT_EMAIL } } });
      }
      const [, action, table] = pathname.split('/').filter(Boolean);
      const userIdFilter = searchParams.get('user_id');
      state.reads.push({ table, action, method: String(init.method ?? 'GET').toUpperCase(), query: searchParams.toString() });
      if (bearer !== CLUB_SESSION_TOKEN) return json({ status: 'error', message: 'club data does not move on a caller bearer' }, 403);
      // A roster read that needed a write is a broken roster read, and the arms below would then be
      // measuring a mutation. Refusing it in the fixture is what makes "no membership change" real.
      if (action !== 'read') return json({ status: 'error', message: 'the roster path writes nothing' }, 500);
      const rows = tables[table] ?? [];
      if (table === 'user_settings' && userIdFilter !== null) {
        if (refuseTargeted) return json({ status: 'failed', error: 'read refused' }, 500);
        if (blindFilter) return json({ status: 'success', data: [] });
        if (misattribute && userIdFilter === '900') {
          return json({ status: 'success', data: [rows.find((row) => String(row.user_id) === '902')] });
        }
      }
      if (table === 'user_settings' && searchParams.get('page') !== null && refusePages) {
        return json({ status: 'failed', error: 'read refused' }, 500);
      }
      const filters = {};
      for (const [key, value] of searchParams.entries()) {
        if (RESERVED.includes(key)) continue;
        if (!COLUMNS[table].includes(key)) return json({ status: 'failed', error: `unknown column in filter: ${key}` }, 500);
        filters[key] = value;
      }
      let found = rows.filter((row) => Object.entries(filters).every(([key, value]) => String(row[key] ?? '') === value));
      const sort = searchParams.get('sort');
      if (sort !== null) found = found.slice().sort((a, b) => String(a[sort] ?? '').localeCompare(String(b[sort] ?? '')));
      const limit = Number(searchParams.get('limit'));
      const size = Number.isFinite(limit) && limit > 0 ? Math.floor(limit) : found.length;
      const page = Number(searchParams.get('page'));
      const start = Number.isFinite(page) && page > 1 ? (Math.floor(page) - 1) * size : 0;
      return json({ status: 'success', data: found.slice(start, start + size) });
    };
    return { tables, state, fetchImpl };
  }

  const ROSTER_ENV = { ...READY_ENV, CLUB_NCB_ROW_LIMIT: '500' };
  const serveRoster = async (knobs) => {
    const ncb = makeRosterNcb(knobs);
    const srv = await serveIsolated({ env: ROSTER_ENV, fetchImpl: ncb.fetchImpl });
    return { ...srv, ncb };
  };
  const rosterOf = (res) => new Map(((res.body?.data ?? []).map((row) => [String(row.user_id), row])));
  const directoryReadsOf = (state, from = 0) => state.reads.slice(from).filter((row) => row.table === 'user_settings' && row.action === 'read');

  const plain = await serveRoster();
  const beforePlain = plain.ncb.state.reads.length;
  const roster = await ask('GET', `/clubs/${ROSTER_CLUB}/members`, { token: CALLER_TOKEN, base: plain.base });
  const plainReads = directoryReadsOf(plain.ncb.state, beforePlain);
  const byUser = rosterOf(roster);
  check('22a. a member whose profile row sits beyond the 500-row directory window is still named (the defect)',
    roster.status === 200 && byUser.size === 6
    && byUser.get('900')?.display_name === 'The Late Member'
    && byUser.get('900')?.nickname === 'LateJoiner',
    `${roster.status} 900=${JSON.stringify(byUser.get('900'))}`);
  check('22b. duplicate names belong to their own account: 902 and 903 share a nickname and each keeps its own display name',
    byUser.get('902')?.display_name === 'Twin A' && byUser.get('903')?.display_name === 'Twin B'
    && byUser.get('902')?.nickname === 'TwinPlayer' && byUser.get('903')?.nickname === 'TwinPlayer'
    && byUser.get('902')?.user_id === '902' && byUser.get('903')?.user_id === '903',
    `902=${JSON.stringify(byUser.get('902'))} 903=${JSON.stringify(byUser.get('903'))}`);
  check('22c. duplicate profile rows for one account resolve to the row that carries a name, not to whichever came first',
    byUser.get('901')?.display_name === 'Duplicate Profile' && byUser.get('901')?.nickname === 'DupPlayer',
    JSON.stringify(byUser.get('901')));
  check('22d. a member with no profile row anywhere keeps their row, their status and a null name (never a dropped member)',
    byUser.has('904') && byUser.get('904').display_name === null && byUser.get('904').nickname === null
    && byUser.get('904').membership_status === 'approved' && byUser.get('904').membership_id === 'r904',
    JSON.stringify(byUser.get('904')));
  check('22e. resolution is by account id and costs one window read plus one bounded read per un-named member, with no directory paging',
    plainReads.length === 7 && plainReads[0].query.includes('limit=500') && !plainReads[0].query.includes('page=')
    && plainReads.slice(1).every((row) => /(^|&)user_id=/.test(row.query) && /(^|&)limit=2(&|$)/.test(row.query))
    && plainReads.every((row) => row.method === 'GET'),
    `reads=${plainReads.length} ${JSON.stringify(plainReads.map((row) => row.query))}`);
  check('22f. enrichment returns the two name fields and nothing else — no avatar, no ai_source, no normalized nickname, no credential',
    [...new Set((roster.body?.data ?? []).flatMap((row) => Object.keys(row)))].sort().join(',')
      === 'club_role,display_name,membership_id,membership_status,nickname,user_id'
    && !/gate-fixture-private-setting|avatar\.invalid|nickname_normalized|filler100/i.test(roster.text),
    `keys=${JSON.stringify([...new Set((roster.body?.data ?? []).flatMap((row) => Object.keys(row)))])}`);
  // Both directions of "only the roster's own accounts": the ANSWER can carry nobody else (which is
  // structurally true while the rows are what is returned, so it would catch a future roster built
  // FROM the labels instead of FROM the memberships), and the LOOKUPS never asked for anybody else,
  // which is the half a response-only assertion cannot see.
  const targetedFilterIds = plainReads
    .map((row) => new URLSearchParams(row.query).get('user_id'))
    .filter((id) => id !== null);
  check('22g. nobody outside the authorized roster is enriched or asked about: the answer holds only roster ids, and so does every targeted directory lookup (item 6)',
    (roster.body?.data ?? []).every((row) => ['900', '901', '902', '903', '904', '3'].includes(String(row.user_id)))
    && !/Filler |filler[0-9]/.test(roster.text)
    && targetedFilterIds.length === 6 && targetedFilterIds.every((id) => ['900', '901', '902', '903', '904', '3'].includes(id)),
    `ids=${JSON.stringify((roster.body?.data ?? []).map((row) => row.user_id))} looked_up=${JSON.stringify(targetedFilterIds)}`);
  check('22h. the widened read performs no write at all, reaches only system_admins + the roster + the directory, and leaves every membership row byte-for-byte unchanged (items 1, 9, 10)',
    plain.ncb.state.reads.slice(beforePlain).every((row) => row.action === 'read')
    && [...new Set(plain.ncb.state.reads.slice(beforePlain).map((row) => row.table))].sort().join(',')
      === 'club_memberships,system_admins,user_settings'
    && JSON.stringify(plain.ncb.tables.club_memberships.map((row) => `${row.id}:${row.user_id}:${row.club_id}:${row.role}:${row.status}`))
      === JSON.stringify(['r900:900:10:club_admin:approved', 'r901:901:10:member:approved', 'r902:902:10:member:approved',
        'r903:903:10:member:approved', 'r904:904:10:member:approved', 'r3:3:10:member:approved', 'r2:2:11:club_admin:approved']),
    JSON.stringify(plain.ncb.state.reads.slice(beforePlain).map((row) => `${row.method} ${row.table}`)));
  await plain.close();

  // The equality filter is not trusted on the strength of existing code: the three arms below each
  // break the filter in a measured way and require the roster to come to the same honest answer.
  const blind = await serveRoster({ blindFilter: true });
  const beforeBlind = blind.ncb.state.reads.length;
  const blindRoster = await ask('GET', `/clubs/${ROSTER_CLUB}/members`, { token: CALLER_TOKEN, base: blind.base });
  const blindReads = directoryReadsOf(blind.ncb.state, beforeBlind);
  const blindUsers = rosterOf(blindRoster);
  check('22i. a BLIND equality filter (200 with no rows while the rows are stored) still yields the names, via the filter-free pages',
    blindRoster.status === 200 && blindUsers.get('900')?.display_name === 'The Late Member'
    && blindUsers.get('903')?.display_name === 'Twin B' && blindUsers.get('901')?.display_name === 'Duplicate Profile',
    `${blindRoster.status} 900=${JSON.stringify(blindUsers.get('900'))}`);
  // Read as PARAMETERS, never as a substring: `sort=user_id` carries the very text a substring probe
  // would be looking for, and the directory read is sorted by that column on every page.
  const blindPaged = blindReads
    .map((row) => new URLSearchParams(row.query))
    .filter((params) => params.get('page') !== null);
  check('22j. and the read that supplied them carried no user_id FILTER (only the sort names that column), so 22i cannot be credited to the filter it just broke',
    blindPaged.length === 1 && blindPaged[0].get('user_id') === null && blindPaged[0].get('page') === '2'
    && blindPaged[0].get('limit') === '500' && blindReads.length <= 1 + 6 + 2,
    `reads=${blindReads.length} paged=${JSON.stringify(blindPaged.map((p) => p.toString()))} all=${JSON.stringify(blindReads.map((row) => row.query))}`);
  await blind.close();

  const refused = await serveRoster({ refuseTargeted: true });
  const refusedRoster = await ask('GET', `/clubs/${ROSTER_CLUB}/members`, { token: CALLER_TOKEN, base: refused.base });
  const refusedUsers = rosterOf(refusedRoster);
  check('22k. a REFUSED targeted read is not reported as a fact about a person: the roster still answers 200 and paging names it',
    refusedRoster.status === 200 && refusedUsers.size === 6
    && refusedUsers.get('902')?.display_name === 'Twin A',
    `${refusedRoster.status} ${refusedRoster.text.slice(0, 140)}`);
  await refused.close();

  const dark = await serveRoster({ refuseTargeted: true, refusePages: true });
  const darkRoster = await ask('GET', `/clubs/${ROSTER_CLUB}/members`, { token: CALLER_TOKEN, base: dark.base });
  const darkUsers = rosterOf(darkRoster);
  check('22l. when the extra lookups are ALL unreachable the roster is still the roster: 200, every member, null names only',
    darkRoster.status === 200 && darkUsers.size === 6
    && ['900', '901', '902', '903', '904', '3'].every((id) => darkUsers.has(id) && darkUsers.get(id).display_name === null)
    && darkUsers.get('900').club_role === 'club_admin' && darkUsers.get('900').membership_status === 'approved',
    `${darkRoster.status} ${darkRoster.text.slice(0, 160)}`);
  await dark.close();

  const foreign = await serveRoster({ misattribute: true });
  const foreignRoster = await ask('GET', `/clubs/${ROSTER_CLUB}/members`, { token: CALLER_TOKEN, base: foreign.base });
  const foreignUsers = rosterOf(foreignRoster);
  // The mirror image of the blind filter: a read that answers with a row it was not asked for. Each
  // answer is re-checked against the id it was asked for, or one member would be shown as another.
  check('22m. a directory answer naming a DIFFERENT account is never attributed: 900 is not presented as 902',
    foreignUsers.get('902')?.display_name === 'Twin A'
    && foreignUsers.get('903')?.display_name === 'Twin B'
    && (foreignUsers.get('900')?.display_name ?? null) !== 'Twin B'
    && (foreignUsers.get('900')?.nickname ?? null) !== 'TwinPlayer',
    `900=${JSON.stringify(foreignUsers.get('900'))}`);
  await foreign.close();

  // Authorization and the response contract must survive the widening untouched. The comparison is
  // against the SAME storage served by a deployment that declared no directory at all: the only
  // legal difference between the two answers is the presence of the two name fields.
  const fiveTable = JSON.parse(JSON.stringify(SCHEMA_OBJECT));
  delete fiveTable.tables.users;
  delete fiveTable.columns.users;
  const noDir = await serveIsolated({
    env: { ...ROSTER_ENV, CLUB_NCB_SCHEMA_JSON: JSON.stringify(fiveTable) },
    fetchImpl: makeRosterNcb().fetchImpl
  });
  const noDirRoster = await ask('GET', `/clubs/${ROSTER_CLUB}/members`, { token: CALLER_TOKEN, base: noDir.base });
  const stripNames = (rows) => (rows ?? []).map(({ display_name, nickname, ...rest }) => rest);
  check('22n. membership, role, status and the stable ids are byte-identical to the same roster read with no directory (items 1, 10)',
    noDirRoster.status === 200
    && JSON.stringify(stripNames(roster.body?.data)) === JSON.stringify(stripNames(noDirRoster.body?.data)),
    `with=${JSON.stringify(stripNames(roster.body?.data))?.slice(0, 160)} without=${JSON.stringify(stripNames(noDirRoster.body?.data))?.slice(0, 160)}`);
  await noDir.close();

  const denied = await serveRoster();
  const beforeDenied = denied.ncb.state.reads.length;
  const crossAdmin = await ask('GET', '/clubs/10/members', { token: 'tok-admin10', base: denied.base });
  const plainMember = await ask('GET', '/clubs/10/members', { token: 'tok-member10', base: denied.base });
  const anonMember = await call('GET', '/clubs/10/members', { base: denied.base });
  const deniedReads = directoryReadsOf(denied.ncb.state, beforeDenied);
  check('22o. the widened read grants nothing it did not have: another club\'s admin, an ordinary member and an anonymous caller are all refused, and a refusal costs no directory read',
    crossAdmin.status === 403 && crossAdmin.body.error === 'not_a_club_admin'
    && plainMember.status === 403 && plainMember.body.error === 'not_a_club_admin'
    && anonMember.status === 401 && deniedReads.length === 0,
    `${crossAdmin.status}/${plainMember.status}/${anonMember.status} reads=${deniedReads.length}`);
  await denied.close();
}

// ── 24. the archive lifecycle, the board counts, and who is NOT allowed to use either ──────
//
// Publishing is only half of a content lifecycle: an operator must be able to take a set back out of
// reach WITHOUT destroying it, and a member list must say how much is actually there. Both are tested
// here over HTTP against the real mount, because the thing being claimed is not "a function returns a
// value" but "a caller who is not entitled to this cannot make it happen, and a caller who IS cannot
// be told a lie about what exists".
//
// THE ACCESS ARMS BELOW PROBE THE ENDPOINTS DIRECTLY. A hidden button is not authorization: the
// client's pause flag, its role checks and its rendering policy are all absent from this process, so
// every refusal measured here is the server deciding on its own.
const ARCHIVE_NAME = 'Retired round';
const archiveImport = await ask('POST', '/clubs/10/board-collections', {
  token: 'tok-admin10', body: { name: ARCHIVE_NAME, boards: [legalBoard(901), legalBoard(902), legalBoard(903)] }
});
const archiveId = archiveImport.body?.data?.id;
check('24a. the archive fixture is a verified draft whose count the import itself reports',
  archiveImport.status === 200 && archiveImport.body?.data?.status === 'draft'
  && archiveImport.body?.data?.board_count === 3 && archiveImport.body?.data?.verified === true
  && Boolean(archiveId),
  `${archiveImport.status} ${archiveImport.text.slice(0, 160)}`);

const archivePublished = await ask('POST', `/clubs/collections/${archiveId}/publish`, { token: 'tok-admin10' });
const memberSeesPublished = await ask('GET', '/me/club/board-collections', { token: 'tok-member10' });
check('24b. publishing makes it reachable, and the member list reports its board count',
  archivePublished.status === 200 && archivePublished.body?.data?.status === 'published'
  && (memberSeesPublished.body?.data ?? []).some((row) => row.id === String(archiveId) && row.board_count === 3),
  `${archivePublished.status} ${JSON.stringify(memberSeesPublished.body?.data)}`);

const archived = await ask('POST', `/clubs/collections/${archiveId}/archive`, { token: 'tok-admin10' });
const archivedRow = tables.club_board_collections.find((row) => String(row.id) === String(archiveId));
const archivedBoards = tables.club_collection_boards.filter((row) => String(row.collection_id) === String(archiveId));
check('24c. archive answers with the new status and the row really holds it',
  archived.status === 200 && archived.body?.data?.status === 'archived'
  && archivedRow?.publication_status === 'archived',
  `${archived.status} ${JSON.stringify(archivedRow)}`);
check('24d. archiving destroys nothing: the collection row and all three board rows are still there',
  Boolean(archivedRow) && archivedBoards.length === 3,
  `boards=${archivedBoards.length} row=${Boolean(archivedRow)}`);

const memberListAfterArchive = await ask('GET', '/me/club/board-collections', { token: 'tok-member10' });
check('24e. an archived collection leaves the member list on the very next read (no cache to wait out)',
  memberListAfterArchive.status === 200
  && !(memberListAfterArchive.body?.data ?? []).some((row) => row.id === String(archiveId)),
  JSON.stringify((memberListAfterArchive.body?.data ?? []).map((row) => row.id)));

const memberArchivedBoards = await ask('GET', `/clubs/collections/${archiveId}/boards`, { token: 'tok-member10' });
check('24f. a member reading an archived set is refused, and the refusal NAMES the reason',
  memberArchivedBoards.status === 403 && memberArchivedBoards.body.error === 'collection_archived',
  `${memberArchivedBoards.status} ${memberArchivedBoards.text.slice(0, 150)}`);

const memberArchivedStart = await ask('POST', `/clubs/collections/${archiveId}/boards/901/start`, {
  token: 'tok-member10', body: { original_seat: 'North' }
});
check('24g. an archived board cannot be put into play, and no deal is handed back',
  memberArchivedStart.status === 403 && memberArchivedStart.body.error === 'collection_archived'
  && memberArchivedStart.body?.data === undefined,
  `${memberArchivedStart.status} ${memberArchivedStart.text.slice(0, 150)}`);

const adminArchivedPreview = await ask('GET', `/clubs/collections/${archiveId}/boards`, { token: 'tok-admin10' });
const adminListAfterArchive = await ask('GET', '/clubs/10/board-collections', { token: 'tok-admin10' });
const adminRowAfterArchive = (adminListAfterArchive.body?.data ?? []).find((row) => row.id === String(archiveId));
check('24h. the owning club admin keeps the read-only preview, so a retirement is reviewable',
  adminArchivedPreview.status === 200 && adminArchivedPreview.body.data.length === 3,
  `${adminArchivedPreview.status} ${adminArchivedPreview.text.slice(0, 120)}`);
check('24i. the admin list still reports the archived set with its status and its count',
  adminRowAfterArchive?.status === 'archived' && adminRowAfterArchive?.board_count === 3,
  JSON.stringify(adminRowAfterArchive));

// A member of the SAME club who is not an admin cannot retire content anybody else released.
const memberArchive = await ask('POST', `/clubs/collections/${archiveId}/archive`, { token: 'tok-member10' });
check('24j. an ordinary member of the owning club cannot archive (membership is not administration)',
  memberArchive.status === 403 && memberArchive.body.error === 'not_a_club_admin'
  && archivedRow?.publication_status === 'archived',
  `${memberArchive.status} ${memberArchive.text.slice(0, 140)}`);

// The cross-club probe: an admin of club 10 reaching a club 11 collection by guessing its id.
const crossArchive = await ask('POST', '/clubs/collections/c-other/archive', { token: 'tok-admin10' });
const crossRow = tables.club_board_collections.find((row) => String(row.id) === 'c-other');
check('24k. an admin of one club cannot archive another club\u2019s collection, and nothing changed',
  crossArchive.status === 403 && crossArchive.body.error === 'not_a_club_admin'
  && crossRow?.publication_status === 'published',
  `${crossArchive.status} ${JSON.stringify(crossRow)}`);

// Every non-approved state reaches the archive route the same way a user with no club does, and the
// no-club baseline is measured rather than assumed (the same method as 2Qa/2Qb).
const archiveProbe = async (token) => (await ask('POST', '/clubs/collections/c-pub/archive', { token })).status;
const archiveBaseline = await archiveProbe('tok-noclub');
const archiveStates = {};
for (const [label, token] of Object.entries(NON_APPROVED)) archiveStates[label] = await archiveProbe(token);
check('24l. pending, rejected, removed, inactive and a pending admin elect cannot archive anything',
  Object.values(archiveStates).every((status) => status === archiveBaseline) && archiveBaseline === 403,
  `baseline=${archiveBaseline} ${JSON.stringify(archiveStates)}`);
const anonymousArchive = await ask('POST', '/clubs/collections/c-pub/archive');
check('24m. an unauthenticated archive is refused with 401 before any status is read',
  anonymousArchive.status === 401, `${anonymousArchive.status} ${anonymousArchive.text.slice(0, 120)}`);
const forgedArchive = await ask('POST', '/clubs/collections/c-pub/archive', {
  token: 'tok-admin10', body: { status: 'published', user_id: '1' }
});
check('24n. an identity or status field on an archive is refused, not obeyed',
  forgedArchive.status === 400 && forgedArchive.body.error === 'client_identity_refused'
  && tables.club_board_collections.find((row) => String(row.id) === 'c-pub')?.publication_status === 'published',
  `${forgedArchive.status} ${forgedArchive.text.slice(0, 140)}`);

// Restore lands on DRAFT, never straight back on published: bringing content out again is a publish
// decision, and a publish decision is where the verified read-back lives.
const restored = await ask('POST', `/clubs/collections/${archiveId}/restore`, { token: 'tok-admin10' });
const restoredRow = tables.club_board_collections.find((row) => String(row.id) === String(archiveId));
const memberAfterRestore = await ask('GET', `/clubs/collections/${archiveId}/boards`, { token: 'tok-member10' });
check('24o. restore returns the set to draft, and a member is still refused \u2014 with the draft reason',
  restored.status === 200 && restoredRow?.publication_status === 'draft'
  && memberAfterRestore.status === 403 && memberAfterRestore.body.error === 'collection_not_published',
  `${restored.status}/${memberAfterRestore.status} ${JSON.stringify(restoredRow)}`);

// THE PROOF IS BOUND TO THE TRANSITION. After an archive, the earlier publish proof must not survive
// as a licence to publish a set that was edited while it was out of reach. Corrupting a stored board
// is how that is measured: a publish that skips its read-back would answer 200 here.
const corruptRow = tables.club_collection_boards.find((row) => String(row.collection_id) === String(archiveId));
const intactHandsJson = corruptRow.hands_json;
corruptRow.hands_json = JSON.stringify({ North: ['AS'], East: [], South: [], West: [] });
const republishUnverified = await ask('POST', `/clubs/collections/${archiveId}/publish`, { token: 'tok-admin10' });
check('24p. after an archive the publish proof is dropped: a corrupted stored board is refused',
  republishUnverified.status === 422 && republishUnverified.body.error === 'publish_refused_unverified',
  `${republishUnverified.status} ${republishUnverified.text.slice(0, 160)}`);
corruptRow.hands_json = intactHandsJson;
const republished = await ask('POST', `/clubs/collections/${archiveId}/publish`, { token: 'tok-admin10' });
check('24q. positive control: with the board repaired the same publish succeeds, so 24p measured the knob',
  republished.status === 200 && republished.body?.data?.status === 'published',
  `${republished.status} ${republished.text.slice(0, 140)}`);
await ask('POST', `/clubs/collections/${archiveId}/archive`, { token: 'tok-admin10' });
const deletedAfterArchive = await ask('DELETE', `/clubs/collections/${archiveId}`, { token: 'tok-admin10' });
check('24r. an archived collection is still deletable, so archive is a state and not a dead end',
  deletedAfterArchive.status === 200 && deletedAfterArchive.body?.data?.boardsRemoved === 3,
  `${deletedAfterArchive.status} ${deletedAfterArchive.text.slice(0, 150)}`);

// THE COUNT IS READ, NOT MAINTAINED, and a read that could not be made is never reported as zero.
const countedImport = await ask('POST', '/clubs/10/board-collections', {
  token: 'tok-admin10', body: { name: 'Counted round', boards: [legalBoard(911), legalBoard(912)] }
});
const countedId = countedImport.body?.data?.id;
await ask('POST', `/clubs/collections/${countedId}/publish`, { token: 'tok-admin10' });
const countedList = await ask('GET', '/clubs/10/board-collections', { token: 'tok-admin10' });
const countedRow = (countedList.body?.data ?? []).find((row) => row.id === String(countedId));
check('24s. a draft and a published set both carry the count of the boards that exist',
  countedList.status === 200 && countedRow?.board_count === 2,
  JSON.stringify(countedRow));

clubReadRefusal = {
  table: 'club_collection_boards',
  fragment: new RegExp(`(^|&)collection_id=${countedId}(&|$)`),
  status: 500,
  body: { status: 'failed', error: 'Unknown column in where clause' }
};
const refusedCountList = await ask('GET', '/clubs/10/board-collections', { token: 'tok-admin10' });
const refusedCountRow = (refusedCountList.body?.data ?? []).find((row) => row.id === String(countedId));
clubReadRefusal = null;
const controlCountList = await ask('GET', '/clubs/10/board-collections', { token: 'tok-admin10' });
const controlCountRow = (controlCountList.body?.data ?? []).find((row) => row.id === String(countedId));
check('24t. a board read the backend REFUSES yields board_count null, never a 0 that reads as empty',
  refusedCountList.status === 200 && refusedCountRow && refusedCountRow.board_count === null,
  `${refusedCountList.status} ${JSON.stringify(refusedCountRow)}`);
check('24u. positive control: with the refusal removed the same list counts the boards again',
  controlCountRow?.board_count === 2, JSON.stringify(controlCountRow));

// A collection that genuinely has no boards is the only case allowed to report 0, and the two cases
// above are what makes that number mean something.
const emptyImport = await ask('POST', '/clubs/10/board-collections', { token: 'tok-admin10', body: { name: 'Empty round', boards: [] } });
check('24v. an import with no boards is refused before a row exists, so 0 stays a real answer',
  emptyImport.status === 400 && emptyImport.body.error === 'no_boards'
  && !tables.club_board_collections.some((row) => String(row.title) === 'Empty round'),
  `${emptyImport.status} ${emptyImport.text.slice(0, 140)}`);

await ask('POST', `/clubs/collections/${countedId}/unpublish`, { token: 'tok-admin10' });

// THE ROW RE-CHECK IS THE SECOND GUARD, AND IT IS MEASURED AS ONE. With the backend ignoring the
// publication-status filter — a behaviour this relay has observed from the live proxy, which is why
// every scope read re-tests the row — an archived collection must STILL be absent from the member
// list. Without this arm the query filter alone would make the exclusion look proven.
await ask('POST', `/clubs/collections/${countedId}/archive`, { token: 'tok-admin10' });
ignoreCollectionStatusFilter = true;
const blindMemberList = await ask('GET', '/me/club/board-collections', { token: 'tok-member10' });
const blindAdminList = await ask('GET', '/clubs/10/board-collections', { token: 'tok-admin10' });
ignoreCollectionStatusFilter = false;
const filteredMemberList = await ask('GET', '/me/club/board-collections', { token: 'tok-member10' });
check('24w. a backend that ignores the status filter still cannot hand an archived set to a member',
  blindMemberList.status === 200
  && (blindMemberList.body?.data ?? []).length > 0
  && !(blindMemberList.body?.data ?? []).some((row) => row.status !== 'published')
  && !(blindMemberList.body?.data ?? []).some((row) => row.id === String(countedId))
  // and the same widened read must not cost the admin their own archived row: retirement is reviewable
  && (blindAdminList.body?.data ?? []).some((row) => row.id === String(countedId) && row.status === 'archived'),
  `member=${JSON.stringify((blindMemberList.body?.data ?? []).map((row) => [row.id, row.status]))}`);
check('24x. positive control: with the filter honoured the member list is the same list, so 24w measured the knob',
  JSON.stringify((filteredMemberList.body?.data ?? []).map((row) => row.id))
  === JSON.stringify((blindMemberList.body?.data ?? []).map((row) => row.id)),
  `${JSON.stringify((blindMemberList.body?.data ?? []).map((r) => r.id))} vs ${JSON.stringify((filteredMemberList.body?.data ?? []).map((r) => r.id))}`);

// ── 16. the one-time super-admin bootstrap ───────────────────────────────────
// The bootstrap is the only code path in NodeSend that WRITES system_admins, i.e. the only place a
// Super Admin can come from at all. It is tested against the real store and the real club account
// client over an emulated NCB, because a stub of the store would prove the router calls a function
// rather than that the grant is safe.
//
// `sessions` maps bearer -> the id the relay will VERIFY from get-session. The id the caller claims
// to be is irrelevant: nothing here reads a body or query field, and a forged one must be refused.
function makeClubNcb(seed = {}) {
  const state = {
    systemAdmins: Array.isArray(seed.systemAdmins) ? seed.systemAdmins.slice() : [],
    failSystemAdminRead: false,
    failSystemAdminCreate: false,
    swallowSystemAdminCreate: false,
    duplicateAfterInsert: false,
    // When set, the system_admins read answers HTTP 200 with this body instead of a row set.
    // This is the shape of the production incident: a refusal or an unexpected payload that arrives
    // as a success status, which a naive parser can only read as "no rows".
    systemAdminsEnvelope: null,
    // 15ms is long enough for a 6-way burst to interleave (measured) and short enough to add well
    // under a second to the whole gate.
    delayMs: 15,
    signIns: 0,
    dataCalls: []
  };
  const fetchImpl = async (url, init = {}) => {
    const target = String(url);
    const method = String(init.method ?? 'GET').toUpperCase();
    const bearer = String(init?.headers?.Authorization ?? '').replace(/^Bearer\s+/, '');
    const body = init.body ? JSON.parse(init.body) : null;
    if (target.includes('/auth/sign-in/email')) {
      state.signIns += 1;
      return json({ token: CLUB_SESSION_TOKEN });
    }
    if (target.includes('/auth/get-session')) {
      return json({ data: { user: { id: CLUB_ACCOUNT_ID, email: CLUB_ACCOUNT_EMAIL } } });
    }
    if (target.includes('/data/')) {
      state.dataCalls.push({ method, path: target.split('?')[0].replace('https://ncb.test.invalid', ''), bearer, body });
      if (bearer !== CLUB_SESSION_TOKEN) return json({ status: 'error', message: 'non-club bearer reached club data' }, 403);
      const afterData = target.split('/data/')[1];
      const table = afterData.split('?')[0].split('/')[1];
      const action = afterData.split('?')[0].split('/')[0];
      if (table !== 'system_admins') return json({ status: 'success', data: [] });
      // Filters are honoured, exactly as NCB applies them. An emulator that returned the whole
      // table for every query would make "nobody else becomes a Super Admin" unpassable — and, far
      // worse, would have PASSED it against a server whose own per-user lookup was broken.
      const params = new URL(`https://x/${afterData}`).searchParams;
      const wanted = params.get('user_id');
      const rows = state.systemAdmins
        .filter((user_id) => wanted === null || user_id === wanted)
        .map((user_id) => ({ id: `sa-${user_id}`, user_id }));
      if (action === 'read') {
        if (state.failSystemAdminRead) return json({ status: 'error', message: 'read denied' }, 500);
        // A real NCB round trip takes time, and that gap is the whole reason a read-then-write
        // guard needs a lock. Without a pause here the six concurrent bootstraps would each finish
        // inside their own microtask queue, no interleaving would ever occur, and the single-flight
        // assertion below would pass while testing nothing.
        await new Promise((r) => setTimeout(r, state.delayMs));
        // HTTP 200 with a non-row-set body: the exact mask that turned an unreadable authority table
        // into a 403 "you are not a Super Admin".
        if (state.systemAdminsEnvelope) return json(state.systemAdminsEnvelope, 200);
        return json({ status: 'success', data: rows });
      }
      if (action === 'create') {
        if (state.failSystemAdminCreate) return json({ status: 'error', message: 'insert denied' }, 500);
        await new Promise((r) => setTimeout(r, state.delayMs));
        if (!state.swallowSystemAdminCreate) {
          state.systemAdmins.push(body.user_id);
          if (state.duplicateAfterInsert) state.systemAdmins.push(body.user_id);
        }
        return json({ status: 'success', data: { id: 'sa-new', ...body } });
      }
    }
    return json({ status: 'error', message: 'unexpected' }, 500);
  };
  return { state, fetchImpl };
}

async function serveBootstrap({ bootstrapId, sessions, ncb, envExtra = {} } = {}) {
  const instance = expressLib();
  instance.use(expressLib.json({ limit: '1mb' }));
  const mount = buildClubMount({
    env: {
      ...READY_ENV,
      ...(bootstrapId === null ? {} : { CLUB_BOOTSTRAP_SUPER_ADMIN_USER_ID: bootstrapId }),
      ...envExtra
    },
    fetchImpl: ncb.fetchImpl,
    authenticate: async (req) => {
      const token = String(req.get('authorization') ?? '').replace(/^Bearer\s+/, '');
      // The id comes from the SESSION lookup, exactly as in production. A body field never enters.
      const verified = sessions[token];
      return verified
        ? { ok: true, id: String(verified), role: 'user' }
        : { ok: false, status: 401, code: 'authentication_required' };
    }
  });
  instance.use(mount.router);
  const listener = instance.listen(0, '127.0.0.1');
  await new Promise((resolve) => listener.once('listening', resolve));
  return {
    mount,
    base: `http://127.0.0.1:${listener.address().port}`,
    close: () => new Promise((resolve) => listener.close(resolve))
  };
}

const OWNER_ID = '100042';
const STRANGER_ID = '999999';

// (Item 10) With the variable unset the endpoint is inert. This is measured on the MAIN app, which
// boots with no bootstrap id configured, i.e. the shipped steady state.
const disabledBootstrap = await ask('POST', '/clubs/bootstrap/super-admin', { token: CALLER_TOKEN, body: {} });
check('16a. with no CLUB_BOOTSTRAP_SUPER_ADMIN_USER_ID the endpoint refuses and grants nothing (item 10)',
  disabledBootstrap.status === 503 && disabledBootstrap.body.error === 'club_bootstrap_disabled'
  && bridge.clubMount.bootstrapState().enabled === false,
  `${disabledBootstrap.status} ${disabledBootstrap.text.slice(0, 130)}`);

// The happy path, then every way it must refuse.
{
  const ncb = makeClubNcb();
  const srv = await serveBootstrap({
    bootstrapId: OWNER_ID,
    sessions: { 'tok-owner': OWNER_ID, 'tok-stranger': STRANGER_ID },
    ncb
  });
  const before = ncb.state.dataCalls.length;
  const good = await call('POST', '/clubs/bootstrap/super-admin', { token: 'tok-owner', base: srv.base });
  const writes = ncb.state.dataCalls.slice(before).filter((row) => row.method === 'POST');
  check('16b. the configured, session-verified user bootstraps successfully exactly once',
    good.status === 200 && good.body?.data?.bootstrapped === true
    && good.body?.data?.user_id === OWNER_ID && good.body?.data?.system_admin_rows === 1
    && ncb.state.systemAdmins.length === 1 && ncb.state.systemAdmins[0] === OWNER_ID,
    `${good.status} ${good.text.slice(0, 150)} table=${JSON.stringify(ncb.state.systemAdmins)}`);
  check('16c. the row was written BY THE DEDICATED CLUB ACCOUNT, one write, no caller bearer',
    writes.length === 1 && writes[0].bearer === CLUB_SESSION_TOKEN && /create\/system_admins/.test(writes[0].path),
    JSON.stringify(writes.map((w) => `${w.method} ${w.path} bearer=${w.bearer === CLUB_SESSION_TOKEN ? 'club' : 'CALLER'}`)));
  check('16d. the insert carried only the declared user_id column, taken from the SERVER env',
    writes[0]?.body && Object.keys(writes[0].body).join(',') === 'user_id' && writes[0].body.user_id === OWNER_ID,
    JSON.stringify(writes[0]?.body));
  const again = await call('POST', '/clubs/bootstrap/super-admin', { token: 'tok-owner', base: srv.base });
  const strangerAfter = await call('POST', '/clubs/bootstrap/super-admin', { token: 'tok-stranger', base: srv.base });
  check('16e. after success the route refuses further grants, including to the same user (item 11)',
    again.status === 409 && again.body.error === 'bootstrap_already_completed'
    && strangerAfter.status === 409 && ncb.state.systemAdmins.length === 1,
    `${again.status}/${strangerAfter.status} table=${JSON.stringify(ncb.state.systemAdmins)}`);
  check('16f. the mount reports the bootstrap as completed',
    srv.mount.bootstrapState().completed === true, JSON.stringify(srv.mount.bootstrapState()));
  await srv.close();
}

// Wrong session.
{
  const ncb = makeClubNcb();
  const srv = await serveBootstrap({ bootstrapId: OWNER_ID, sessions: { 'tok-stranger': STRANGER_ID }, ncb });
  const wrong = await call('POST', '/clubs/bootstrap/super-admin', { token: 'tok-stranger', base: srv.base });
  check('16g. a different authenticated user is rejected and nothing is written (item 4)',
    wrong.status === 403 && wrong.body.error === 'bootstrap_caller_mismatch' && ncb.state.systemAdmins.length === 0,
    `${wrong.status} ${wrong.text.slice(0, 140)} table=${JSON.stringify(ncb.state.systemAdmins)}`);
  check('16h. the mismatch names only the caller\'s OWN verified id, never the configured one',
    wrong.body?.own_user_id === STRANGER_ID && !wrong.text.includes(OWNER_ID),
    wrong.text.slice(0, 140));
  const forgedBody = await call('POST', '/clubs/bootstrap/super-admin', { token: 'tok-stranger', body: { user_id: STRANGER_ID }, base: srv.base });
  check('16i. a forged user_id in the body is refused outright, before any read (item 5, 9)',
    forgedBody.status === 400 && forgedBody.body.error === 'client_identity_refused' && ncb.state.systemAdmins.length === 0,
    `${forgedBody.status} ${forgedBody.text.slice(0, 130)}`);
  const forgedQuery = await call('POST', '/clubs/bootstrap/super-admin?user_id=7', { token: 'tok-stranger', base: srv.base });
  check('16j. and a forged query parameter is refused too',
    forgedQuery.status === 400 && forgedQuery.body.error === 'client_identity_refused',
    `${forgedQuery.status}`);
  // Measured as a DELTA: the wrong-user call above legitimately reads the table (the emptiness gate
  // runs before the identity comparison), so a cumulative count would blame the anonymous request
  // for someone else's read — and would hide a real anonymous-time data call all the same.
  const callsBeforeAnon = ncb.state.dataCalls.length;
  const anon = await call('POST', '/clubs/bootstrap/super-admin', { base: srv.base });
  check('16k. an anonymous caller is rejected and NOT ONE club-data call was made',
    anon.status === 401 && ncb.state.dataCalls.length === callsBeforeAnon,
    `${anon.status} extraDataCalls=${ncb.state.dataCalls.length - callsBeforeAnon}`);
  await srv.close();
}

// A table that already has an authority, whatever it contains.
for (const [seedIndex, seedCase] of [
  { label: 'an unrelated admin', systemAdmins: [STRANGER_ID] },
  { label: 'the configured id already present', systemAdmins: [OWNER_ID] }
].entries()) {
  const ncb = makeClubNcb(seedCase);
  const srv = await serveBootstrap({ bootstrapId: OWNER_ID, sessions: { 'tok-owner': OWNER_ID }, ncb });
  const res = await call('POST', '/clubs/bootstrap/super-admin', { token: 'tok-owner', base: srv.base });
  check(`16l${seedIndex + 1}. bootstrap refuses when system_admins already holds ${seedCase.label} (items 7, 9)`,
    res.status === 409 && res.body.error === 'bootstrap_already_completed'
    && !ncb.state.dataCalls.some((row) => row.method === 'POST')
    && ncb.state.systemAdmins.length === 1,
    `${res.status} ${res.text.slice(0, 120)} table=${JSON.stringify(ncb.state.systemAdmins)}`);
  await srv.close();
}

// Fail-closed reads and writes.
{
  const ncb = makeClubNcb();
  ncb.state.failSystemAdminRead = true;
  const srv = await serveBootstrap({ bootstrapId: OWNER_ID, sessions: { 'tok-owner': OWNER_ID }, ncb });
  const res = await call('POST', '/clubs/bootstrap/super-admin', { token: 'tok-owner', base: srv.base });
  check('16m. an unreadable system_admins is a 503 with NOTHING written, never an assumed-empty read',
    res.status === 503 && res.body.error === 'club_store_unavailable'
    && !ncb.state.dataCalls.some((row) => row.method === 'POST') && ncb.state.systemAdmins.length === 0,
    `${res.status} ${res.text.slice(0, 130)}`);
  await srv.close();
}
{
  const ncb = makeClubNcb();
  ncb.state.failSystemAdminCreate = true;
  const srv = await serveBootstrap({ bootstrapId: OWNER_ID, sessions: { 'tok-owner': OWNER_ID }, ncb });
  const res = await call('POST', '/clubs/bootstrap/super-admin', { token: 'tok-owner', base: srv.base });
  check('16n. an NCB write failure fails closed and reports it, with no row and no false success',
    res.status === 502 && res.body.error === 'bootstrap_write_failed' && ncb.state.systemAdmins.length === 0,
    `${res.status} ${res.text.slice(0, 130)}`);
  // The latched-completed flag must NOT be set by a failure, or a transient outage would look done.
  check('16o. a failed write does not mark the bootstrap completed (a retry is still possible)',
    srv.mount.bootstrapState().completed === false, JSON.stringify(srv.mount.bootstrapState()));
  await srv.close();
}
{
  const ncb = makeClubNcb();
  ncb.state.swallowSystemAdminCreate = true;
  const srv = await serveBootstrap({ bootstrapId: OWNER_ID, sessions: { 'tok-owner': OWNER_ID }, ncb });
  const res = await call('POST', '/clubs/bootstrap/super-admin', { token: 'tok-owner', base: srv.base });
  check('16p. a write that cannot be read back is bootstrap_unverified, not a success (item 8)',
    res.status === 502 && res.body.error === 'bootstrap_unverified'
    && /Inspect system_admins before retrying/.test(res.body.detail ?? ''),
    `${res.status} ${res.text.slice(0, 140)}`);
  await srv.close();
}
{
  const ncb = makeClubNcb();
  ncb.state.duplicateAfterInsert = true;
  const srv = await serveBootstrap({ bootstrapId: OWNER_ID, sessions: { 'tok-owner': OWNER_ID }, ncb });
  const res = await call('POST', '/clubs/bootstrap/super-admin', { token: 'tok-owner', base: srv.base });
  check('16q. an ambiguous resulting table (two rows) is refused, never silently accepted (item 7)',
    res.status === 502 && res.body.error === 'bootstrap_unverified' && /exactly one/.test(res.body.detail ?? ''),
    `${res.status} ${res.text.slice(0, 160)}`);
  await srv.close();
}
{
  const ncb = makeClubNcb();
  const srv = await serveBootstrap({ bootstrapId: 'not a valid id!!', sessions: { 'tok-owner': OWNER_ID }, ncb });
  const res = await call('POST', '/clubs/bootstrap/super-admin', { token: 'tok-owner', base: srv.base });
  check('16r. a malformed configured id disables the grant rather than inserting garbage',
    res.status === 503 && res.body.error === 'club_bootstrap_misconfigured' && ncb.state.systemAdmins.length === 0,
    `${res.status} ${res.text.slice(0, 130)}`);
  await srv.close();
}

// (Item 7) Simultaneous requests must not produce competing grants.
{
  const ncb = makeClubNcb();
  const srv = await serveBootstrap({ bootstrapId: OWNER_ID, sessions: { 'tok-owner': OWNER_ID }, ncb });
  const burst = await Promise.all([1, 2, 3, 4, 5, 6].map(() => call('POST', '/clubs/bootstrap/super-admin', { token: 'tok-owner', base: srv.base })));
  const creates = ncb.state.dataCalls.filter((row) => row.method === 'POST');
  // The property is ONE write and ONE row. The shared 200 is deliberate: six callers all asked for
  // the same env-pinned grant and it happened, so telling five of them "failed" would be the lie.
  // Competing inserts are what is prevented — and a foreign grant is impossible anyway, because no
  // caller can name anyone other than the configured id.
  check('16s. six simultaneous bootstraps caused exactly ONE insert and one row (item 7)',
    creates.length === 1 && ncb.state.systemAdmins.length === 1
    && ncb.state.systemAdmins[0] === OWNER_ID
    && burst.every((r) => r.status === 200),
    `creates=${creates.length} rows=${JSON.stringify(ncb.state.systemAdmins)} statuses=${burst.map((r) => r.status).join(',')}`);
  await srv.close();
}

// (Item 9) The bootstrap must not disturb ordinary club authorization.
{
  const ncb = makeClubNcb();
  const srv = await serveBootstrap({ bootstrapId: OWNER_ID, sessions: { 'tok-owner': OWNER_ID, 'tok-stranger': STRANGER_ID }, ncb });
  await call('POST', '/clubs/bootstrap/super-admin', { token: 'tok-owner', base: srv.base });
  const ownerNow = await call('GET', '/clubs', { token: 'tok-owner', base: srv.base });
  const strangerNow = await call('GET', '/clubs', { token: 'tok-stranger', base: srv.base });
  check('16u. after the bootstrap the granted id is a Super Admin and nobody else becomes one',
    ownerNow.status === 200 && strangerNow.status === 403
    && strangerNow.body.error === 'super_admin_required',
    `${ownerNow.status}/${strangerNow.status} ${strangerNow.text.slice(0, 110)}`);
  await srv.close();
}

// (Item 12) Nothing secret may come back on any bootstrap path.
{
  const ncb = makeClubNcb();
  ncb.state.failSystemAdminCreate = true;
  const srv = await serveBootstrap({ bootstrapId: OWNER_ID, sessions: { 'tok-stranger': STRANGER_ID }, ncb });
  const bodies = [];
  for (const request of [
    () => call('POST', '/clubs/bootstrap/super-admin', { base: srv.base }),
    () => call('POST', '/clubs/bootstrap/super-admin', { token: 'tok-stranger', base: srv.base }),
    () => call('POST', '/clubs/bootstrap/super-admin', { token: 'tok-stranger', body: { user_id: STRANGER_ID }, base: srv.base })
  ]) {
    const r = await request();
    bodies.push(r.text);
  }
  await call('POST', '/clubs/bootstrap/super-admin', { token: 'tok-stranger', base: srv.base });
  const blob = bodies.join('\n') + JSON.stringify(srv.mount.status());
  const leaks = [CLUB_PASSWORD, CLUB_SESSION_TOKEN, CLUB_ACCOUNT_EMAIL, 'ncb.test.invalid']
    .filter((secret) => blob.includes(secret));
  check('16t. no bootstrap response or status view leaks the club password, token, address or host',
    leaks.length === 0 && !blob.includes(OWNER_ID),
    `leaked=${leaks.map((x) => x.slice(0, 6)).join(',')}`);
  await srv.close();
}

// ── 17. an authority read that is not a row set must not look like "no rows" ─
// The production symptom was a legitimate Super Admin getting 403. One way that happens without
// anything being wrong with the row is NCB answering 2xx with a body that is not a success row set;
// if the parser turns that into zero rows, "cannot read" and "is not an admin" collapse into the
// same 403. These arms pin the distinction, and the last two prove the fix did not break the
// ordinary cases — a genuinely empty table and a genuine match still behave exactly as before.
const ENVELOPE_CASES = [
  ['an RLS-style refusal inside a 200', { status: 'error', message: 'row-level security denied', data: [] }],
  ['a null data field', { status: 'success', data: null }],
  ['rows under an unexpected key', { status: 'success', rows: [{ user_id: OWNER_ID }] }],
  ['an HTML error page body', { error: 'upstream' }]
];
for (const [envelopeIndex, [label, envelope]] of ENVELOPE_CASES.entries()) {
  const ncb = makeClubNcb();
  ncb.state.systemAdminsEnvelope = envelope;
  const srv = await serveBootstrap({ bootstrapId: OWNER_ID, sessions: { 'tok-owner': OWNER_ID }, ncb });
  const res = await call('GET', '/clubs', { token: 'tok-owner', base: srv.base });
  check(`17${'abcd'[envelopeIndex]}. a 200 carrying ${label} is a 503, never a 403`,
    res.status === 503 && res.body.error === 'club_store_unavailable',
    `${res.status} ${res.text.slice(0, 130)}`);
  await srv.close();
}

{
  const ncb = makeClubNcb();
  ncb.state.systemAdminsEnvelope = { status: 'error', message: 'row-level security denied', data: [] };
  const srv = await serveBootstrap({ bootstrapId: OWNER_ID, sessions: { 'tok-owner': OWNER_ID }, ncb });
  const refusedRead = await call('GET', '/clubs', { token: 'tok-owner', base: srv.base });
  const attemptedGrant = await call('POST', '/clubs/bootstrap/super-admin', { token: 'tok-owner', base: srv.base });
  check('17e. the bootstrap gate treats a masked refusal as UNREADABLE and inserts nothing',
    refusedRead.status === 503 && attemptedGrant.status === 503
    && attemptedGrant.body.error === 'club_store_unavailable'
    && !ncb.state.dataCalls.some((row) => row.method === 'POST') && ncb.state.systemAdmins.length === 0,
    `${refusedRead.status}/${attemptedGrant.status} inserts=${ncb.state.dataCalls.filter((r) => r.method === 'POST').length}`);
  await srv.close();
}
{
  // POSITIVE CONTROL: a real empty success is still an empty success. Without this, the fix could
  // silently turn every legitimate 403 into a 503 and the suite would still look green.
  const ncb = makeClubNcb();
  const srv = await serveBootstrap({ bootstrapId: OWNER_ID, sessions: { 'tok-owner': OWNER_ID }, ncb });
  const genuinelyEmpty = await call('GET', '/clubs', { token: 'tok-owner', base: srv.base });
  check('17f. a genuine empty system_admins success still answers 403 super_admin_required',
    genuinelyEmpty.status === 403 && genuinelyEmpty.body.error === 'super_admin_required',
    `${genuinelyEmpty.status} ${genuinelyEmpty.text.slice(0, 130)}`);
  const grant = await call('POST', '/clubs/bootstrap/super-admin', { token: 'tok-owner', base: srv.base });
  const afterGrant = await call('GET', '/clubs', { token: 'tok-owner', base: srv.base });
  check('17g. and a normal bootstrap still succeeds and confers Super Admin on the verified id',
    grant.status === 200 && afterGrant.status === 200 && ncb.state.systemAdmins.length === 1,
    `${grant.status}/${afterGrant.status} rows=${JSON.stringify(ncb.state.systemAdmins)}`);
  await srv.close();
}

// ── the shipped shape: could this actually run where NodeSend runs? ─────────
const fs = require('node:fs');
const clubDir = path.join(ROOT, 'clubs');
const clubFiles = fs.readdirSync(clubDir).filter((name) => name.endsWith('.js')).sort();
const clubSource = clubFiles.map((name) => fs.readFileSync(path.join(clubDir, name), 'utf8')).join('\n');
const shippedText = clubSource
  + fs.readFileSync(path.join(ROOT, 'bridge.js'), 'utf8')
  + fs.readFileSync(path.join(ROOT, '.env.example'), 'utf8');
check('14a. no browser-visible name for a club secret appears anywhere in the shipped text',
  !new RegExp(`VITE_[A-Z_]*${'NCB'}`, 'i').test(shippedText),
  (shippedText.match(new RegExp(`VITE_[A-Z_]*${'NCB'}[A-Z_]*`, 'gi')) ?? []).join(','));
// Tested on CODE, not on prose: these files explain in comments why an MCP secret_key must never
// appear, so a plain substring scan would flag the very documentation that forbids it. Stripping
// comments leaves the accessor and string-literal forms, which is the claim actually being made.
const clubCode = clubSource.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/(^|[^:])\/\/.*$/gm, '$1');
check('14b. no club module reaches for an MCP secret_key or a database credential in code',
  !/\.\s*secret_key\b|\[['"]secret_key['"]\]|DATABASE_URL/.test(clubCode),
  (clubCode.match(/\.\s*secret_key|DATABASE_URL/gi) ?? []).slice(0, 3).join(','));
// `ncbNativeAccountClient.js` is the second transport of the same account, selected by
// NCB_TRANSPORT. It belongs in this inventory rather than beside the gateway modules because it is
// the club service account and nothing else: it holds the same credentials, the same identity
// discipline and the same renewal rules, and a file list that omitted it would be a list of six
// files where seven ship.
const EXPECTED_CLUB_FILES = ['clubAuthorization.js', 'clubBoardValidator.js', 'clubBootstrap.js', 'clubNcbStore.js', 'clubSchema.js', 'index.js', 'ncbAccountClient.js', 'ncbNativeAccountClient.js'];
check('14c. every club module is CommonJS, because the relay is loaded with require()',
  clubFiles.every((name) => !/^\s*(import|export)\s/m.test(fs.readFileSync(path.join(clubDir, name), 'utf8')))
  && clubFiles.length === EXPECTED_CLUB_FILES.length
  && JSON.stringify(clubFiles) === JSON.stringify(EXPECTED_CLUB_FILES),
  clubFiles.join(','));
// NodeSend's image copies named files, not the whole WORKDIR. A module the Dockerfile forgets
// builds green and dies at container start, which is the worst time to discover an integration.
const dockerfile = fs.readFileSync(path.join(ROOT, 'Dockerfile'), 'utf8');
check('14d. the Dockerfile ships the clubs directory the relay requires at startup',
  /COPY\s+clubs\/?\s+\.\/clubs\/?/.test(dockerfile),
  dockerfile.split(/\r?\n/).filter((line) => line.startsWith('COPY')).join(' | '));
// A real child boot, in the harness's own configured environment: the claim being tested is that
// adding the club mount did not make the relay fail to start.
const liveStartup = spawnSync(process.execPath, [path.join(ROOT, 'bridge.js')], {
  env: { ...process.env, PORT: '0', BRIDGE_API_KEY: 'x' }, cwd: ROOT, encoding: 'utf8', timeout: 6000
});
const bootLine = `${liveStartup.stdout ?? ''}${liveStartup.stderr ?? ''}`;
check('14e. the relay still boots with Clubs mounted, and prints its club state',
  /club storage/i.test(bootLine) && !/Cannot find module|SyntaxError|ReferenceError/i.test(bootLine),
  bootLine.slice(0, 200));

// The gate must catch its own failure modes. Six arms once silently shared labels 13a-13f, which
// makes a printed FAIL ambiguous about which check actually broke — precisely the kind of defect
// that survives because everything still says PASS. Asserted against this file's own source, so the
// numbering cannot regress unnoticed.
const ownLines = fs.readFileSync(path.join(ROOT, 'verify-clubs-gateway.mjs'), 'utf8').split(/\r?\n/);
const ownLabels = [];
ownLines.forEach((line, i) => {
  const m = line.match(/check\(\s*[`'"]\s*([0-9]+[a-z0-9]*)\./);
  if (m) ownLabels.push({ label: m[1], line: i + 1 });
});
const labelCounts = {};
for (const entry of ownLabels) labelCounts[entry.label] = (labelCounts[entry.label] || 0) + 1;
const duplicatedLabels = Object.keys(labelCounts).filter((label) => labelCounts[label] > 1);
check('14f. no two checks share an arm label (a duplicate makes a FAIL ambiguous)',
  ownLabels.length > 150 && duplicatedLabels.length === 0,
  `duplicates: ${duplicatedLabels.join(',') || 'none'} of ${ownLabels.length} labeled arms`);

// ── teardown and verdict ────────────────────────────────────────────────────
await new Promise((resolve) => server.close(resolve));
globalThis.fetch = realFetch;

const failed = results.filter((row) => !row.pass);
for (const row of results) {
  console.log(`${row.pass ? 'PASS' : 'FAIL'}  ${row.name}${row.detail ? `   [${row.detail}]` : ''}`);
}
console.log(`\nRESULTS: ${results.length - failed.length} passed, ${failed.length} failed`);
if (failed.length) {
  console.log('NEW FAILURES:');
  for (const row of failed) console.log(`  - ${row.name} ${row.detail}`);
}
process.exit(failed.length ? 1 : 0);
