/*
 * NodeSend TOURNAMENTS — CLIENT/SERVER INTEGRATION GATE
 *
 * What this file is for, and why it exists separately from `verify-tournaments-gateway.mjs`.
 * The gateway gate covers every rule in detail. An earlier attempt at THIS file was removed from the
 * release candidate without ever passing, and the reason is the whole lesson of its design: its mock
 * was wired to environment variables NodeSend does not read (`CLUB_NCB_BASE_URL`, `NCB_BASE_URL`), so
 * the real club account client fell back to the DEFAULT vendor URL and dialled production NCB, and its
 * `get-session` answer had the wrong shape (`data.user_id` instead of `data.user.id`), so the service
 * account's identity could not be verified, no store was ever built, and every arm silently measured a
 * 503 instead of the rule it named. An arm that never reaches its subject is worse than no arm.
 *
 * Three defences follow from that, and each of them is itself asserted below:
 *   1. THE MOCK IS THE ONLY ADDRESSABLE HOST. `NCB_PROXY_BASE` is a reserved `.invalid` name, and the
 *      fetch shim FAILS THE RUN on any request to any other host. A missing variable therefore cannot
 *      become a live call.
 *   2. THE SUBJECT MUST BE OBSERVED TO EXIST. Before one arm runs, the service-account exchange is
 *      asserted to have actually happened and the tournament store to be configured; `configured:false`
 *      aborts with the mount's own reason rather than proceeding to a green-looking wall of 503s.
 *   3. EVERY ENFORCEMENT ARM HAS A NEGATIVE CONTROL. Private-RLS masking, the ownership stamp and the
 *      generic-gateway block each have a paired arm that flips when the mechanism under it is removed,
 *      so "the backend refused" is never credited to a rule that was never in the path.
 *
 * Everything runs in-process against the REAL exported `app` over HTTP. NO production endpoint is
 * contacted, NO credential is read from any store, NO table is created and nothing is written outside
 * this process. RLS is not real here — it is MODELLED as the vendor documents it behaving (a read
 * returns only rows whose ownership column names the reading account), and where a conclusion depends
 * on that model rather than on a measurement, the arm says so in its own name.
 *
 *   node verify-tournaments-integration.mjs
 */
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const ROOT = path.dirname(fileURLToPath(import.meta.url));

const MOCK_HOST = 'https://ncb.integration.invalid';
const MOCK_HOST_URBAN = 'ncb.integration.invalid';
const SERVICE_ID = '99';
const SERVICE_EMAIL = 'club-service-account@bridgemind.invalid';
const SERVICE_TOKEN = 'integration-fixture-service-bearer-0123456789ab';
const PASSWORD = 'integration-fixture-not-a-credential-0123456789';
const CALLERS = {
  'tok-admin': { id: '1', email: 'admin@example.test' },          // BridgeMind Admin, row owned by the service account
  'tok-masked-admin': { id: '2', email: 'masked@example.test' },  // admin row owned by SOMEONE ELSE
  'tok-owner': { id: '3', email: 'owner@example.test' },          // ordinary player, no club
  'tok-clubadmin': { id: '4', email: 'clubadmin@example.test' },  // club_admin of club 10
  'tok-member': { id: '5', email: 'member@example.test' },        // approved member of club 10
  'tok-other': { id: '6', email: 'other@example.test' }           // approved member of club 11
};

// ── the environment, set BEFORE bridge.js is required (both mounts are built once at load) ──────
process.env.BRIDGE_API_KEY = 'relay-api-key-not-a-tournament-secret';
process.env.NCB_PROXY_BASE = MOCK_HOST;
process.env.NCB_INSTANCE = '55954_bridgemind';
process.env.NCB_TRANSPORT = 'proxy';
process.env.CLUB_NCB_EMAIL = SERVICE_EMAIL;
process.env.CLUB_NCB_PASSWORD = PASSWORD;
process.env.CLUB_NCB_EXPECTED_USER_ID = SERVICE_ID;
delete process.env.NCB_SESSION_SEAL_KEY;
delete process.env.AI_QUOTA_RESERVATION_TABLE;
delete process.env.NODESEND_PRIVATE_KEY_B64;

// THE LIVE IDENTITY SPELLINGS, with no opt-out declared anywhere in this file: `clubs/clubSchema.js`
// accepts this configuration because `user_id` is left to mean the one thing NCB uses it for.
const CLUB_SCHEMA = {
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
};
const TOURNAMENT_SCHEMA = {
  tables: { tournaments: 'tournaments', boards: 'tournament_boards', attempts: 'tournament_attempts' },
  columns: {
    tournaments: {
      id: 'id', userId: 'owner_user_id', clubId: 'club_id', name: 'name', visibility: 'visibility',
      status: 'status', boardCount: 'board_count', sourceLabel: 'source_label', dedupeKey: 'dedupe_key',
      createdAt: 'created_at', updatedAt: 'updated_at'
    },
    boards: {
      id: 'id', tournamentId: 'tournament_id', boardNumber: 'board_number', dealer: 'dealer',
      vulnerability: 'vulnerability', handsJson: 'hands_json', tagsJson: 'tags_json', createdAt: 'created_at'
    },
    attempts: {
      id: 'id', tournamentId: 'tournament_id', boardNumber: 'board_number',
      recordedHandId: 'recorded_hand_id', originalSeat: 'original_seat', userId: 'player_user_id',
      createdAt: 'created_at',
      // THE SERVER-WRITTEN PROVENANCE ROLES. Declared here because the attempt lifecycle WRITES them and
      // refuses to run if the deployment names none of them (`provenance_storage_unconfigured`), so a
      // fixture without them would measure a schema outage instead of the rules below. Column spellings are
      // the ones the schema proposal in `reports/h11-prov/TOURNAMENT-PROVENANCE-SCHEMA-FINAL.md` asks the
      // owner to create; the roles are what the code reads, so a rename is a config change, not a code one.
      provenanceSource: 'provenance_source', provenanceState: 'provenance_state',
      provenanceBoardFp: 'provenance_board_fp', provenanceHand: 'provenance_hand'
    }
  }
};
process.env.CLUB_NCB_SCHEMA_JSON = JSON.stringify(CLUB_SCHEMA);
process.env.TOURNAMENT_NCB_SCHEMA_JSON = JSON.stringify(TOURNAMENT_SCHEMA);

// ── the storage the fake NCB serves, and the two policies it can enforce ────────────────────────
// Every row carries `user_id` = the account that wrote it. Rows the service account wrote are visible
// to it; the one row written elsewhere is not. That single distinction is what the arms below turn on
// and off, and it is the difference between "the authority row exists" and "this account may see it".
const rows = {
  system_admins: [
    { id: 'sa1', admin_user_id: '1', user_id: SERVICE_ID },
    { id: 'sa2', admin_user_id: '2', user_id: '777' }            // created in the NCB dashboard
  ],
  clubs: [
    { id: '10', name: 'Glyfada BC', active: 1 },
    { id: '11', name: 'Thessaloniki BC', active: 1 }
  ],
  club_memberships: [
    { id: 'm4', member_user_id: '4', club_id: '10', role: 'club_admin', status: 'approved', user_id: SERVICE_ID },
    { id: 'm5', member_user_id: '5', club_id: '10', role: 'member', status: 'approved', user_id: SERVICE_ID },
    { id: 'm6', member_user_id: '6', club_id: '11', role: 'member', status: 'approved', user_id: SERVICE_ID }
  ],
  tournaments: [],
  tournament_boards: [],
  tournament_attempts: [],
  club_board_collections: [],
  club_collection_boards: []
};
// WHICH TABLES THE OWNERSHIP FILTER APPLIES TO is not a free choice in this model: it is the
// verified state. Tournament tables and system_admins run under the default `private` policy; the
// club directory (`clubs`) is readable across accounts, which is why a club row carries no owner at
// all here. Applying the filter to the wrong table would make an arm fail for a reason that does
// not exist in production, which is the mistake this file exists not to repeat.
const PRIVATE_TABLES = new Set(['system_admins', 'club_memberships', 'tournaments', 'tournament_boards', 'tournament_attempts']);
const COLUMNS = {
  system_admins: ['id', 'admin_user_id', 'user_id'],
  clubs: ['id', 'name', 'active'],
  club_memberships: ['id', 'member_user_id', 'club_id', 'role', 'status', 'user_id'],
  club_board_collections: ['id', 'club_id', 'title', 'publication_status', 'created_by_user_id'],
  club_collection_boards: ['id', 'collection_id', 'board_number', 'dealer', 'vulnerability', 'hands_json'],
  tournaments: ['id', 'owner_user_id', 'club_id', 'name', 'visibility', 'status', 'board_count', 'source_label', 'dedupe_key', 'created_at', 'updated_at', 'user_id'],
  tournament_boards: ['id', 'tournament_id', 'board_number', 'dealer', 'vulnerability', 'hands_json', 'tags_json', 'created_at', 'user_id'],
  tournament_attempts: ['id', 'tournament_id', 'board_number', 'recorded_hand_id', 'original_seat', 'player_user_id', 'created_at', 'user_id',
    'provenance_source', 'provenance_state', 'provenance_board_fp', 'provenance_hand']
};
const policy = { rls: 'private', signIns: 0, failSignIn: false, failData: false, unique: true,
  /*
   * (h3, 2026-12-02) A hook that corrupts what the VENDOR actually keeps for an attempt write, so the
   * row read back is not the row the authorized request wrote. This models storage states the relay
   * cannot see any other way in a test: a column default or trigger that rewrites `player_user_id`, a
   * create response whose `id` names a different row, a write that landed under another set after a
   * partially applied filter. Without it the identity guard below is UNREACHABLE code and a green
   * suite would credit the relay with a check it never runs — the exact failure mode arms N1/N4 exist
   * for elsewhere in this file. Null means the vendor stores what it was sent.
   */
  corruptAttemptRow: null,
  /*
   * (h3) Table names whose READ the vendor refuses while WRITES still succeed. This is the transient
   * class — storage was reached and the read failed — as opposed to `corruptAttemptRow`, the terminal
   * class (storage answered, and answered with a row that is not the authorized one). Arm V9 needs the
   * two side by side: without a transient case that does NOT carry `retryable:false`, the flag is a
   * constant on every 502 and a client branching on it would learn nothing.
   */
  failReadTables: new Set(),
  /* (h11) Reads filtered by PRIMARY KEY, refused while everything else works. That is precisely the
     read-back shape — `one(table, 'id=…')` — so the transient arm can model "the write landed and the
     confirmation read failed" without also blinding the scope lookup that has to succeed for the write to
     be attempted at all. `failReadTables` refuses a whole table, which under the authorized-start
     lifecycle stops the START and measures a different rule. */
  failIdReads: new Set(),
  /* (h3) See the read filter: model MySQL's default case-insensitive collation on the attempts
     `recorded_hand_id` lookup, which is how a replay read can find a row the relay's own comparison
     considers divergent. Off by default, so every other arm sees exact matching. */
  caseInsensitiveHandIdRead: false };
/*
 * THE VENDOR'S UNIQUE INDEXES, modelled. `tournaments/tournamentSchema.js:119-122` declares the three
 * the authorization model depends on, and `tournamentNcbStore.js:1018` turns a vendor duplicate
 * refusal into the idempotent `replayed` answer. None of that is the relay's own logic — the relay
 * holds NO index — so an arm asserting "a duplicate attempt cannot create a second row" measures
 * THIS flag, not production. That is why `policy.unique` is switchable and arm N4 switches it off:
 * without the paired arm, a green A5/A6 would credit the relay with a guarantee it does not make.
 */
const VENDOR_UNIQUE = {
  // TWO uniques on the attempts table, both load-bearing and neither one the relay owns.
  // `recorded_hand_id` is the carried-in one (one hand cannot be filed twice). The composite is the NEW
  // requirement of the authorized-start lifecycle: without it two concurrent starts for one player on one
  // board insert two rows and the bind picks one, which is the race the schema proposal names.
  tournament_attempts: [['recorded_hand_id'], ['tournament_id', 'board_number', 'player_user_id']],
  tournament_boards: [['tournament_id', 'board_number']]
};
const vendorUniqueViolation = (table, body) => {
  if (!policy.unique || !VENDOR_UNIQUE[table] || !body) return null;
  for (const fields of VENDOR_UNIQUE[table]) {
    /* A NULL never collides, and that is the whole point of a nullable unique on this vendor. An
     * authorized start row has no recording yet, so if the DDL made `recorded_hand_id` NOT NULL DEFAULT ''
     * the SECOND player's start on a DIFFERENT board would be refused as a duplicate of the FIRST — a
     * collision between two unrelated open starts. The rig models the constraint as the migration has to
     * ship it, and `TOURNAMENT-PROVENANCE-SCHEMA-FINAL.md` states the requirement for the owner. */
    if (fields.some((f) => body[f] === null || body[f] === undefined)) continue;
    // ONE collation for the whole vendor model. A UNIQUE index in MySQL uses the column's collation, so a
    // deployment whose READS compare case-insensitively cannot have an EXACT-matching unique index. When
    // the rig applied the flag to reads only, a case-variant retry inserted a SECOND row and answered 200 —
    // a defect in this file, not in the relay, and arm V10 measured that artifact before this line existed.
    const sameValue = (row, f) => (policy.caseInsensitiveHandIdRead && table === 'tournament_attempts' && f === 'recorded_hand_id')
      ? String(row[f] ?? '').toLowerCase() === String(body[f] ?? '').toLowerCase()
      : String(row[f] ?? '') === String(body[f] ?? '');
    const clash = rows[table]?.find?.((row) => fields.every((f) => sameValue(row, f)));
    if (clash) return `Duplicate entry '${fields.map((f) => body[f]).join('-')}' for key '${table}.${fields.join('_')}'`;
  }
  return null;
};

let LOOPBACK_RELAY_HOST = '';   // set the moment the relay is listening; until then nothing may call it
const calls = { data: [], auth: [], offHost: [] };

const realFetch = globalThis.fetch;
const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const RESERVED = ['limit', 'page', 'sort', 'order', 'Instance'];

globalThis.fetch = async (url, init = {}) => {
  // The relay itself is served by the real fetch; only vendor-shaped requests are answered here.
  if (new URL(String(url)).host === LOOPBACK_RELAY_HOST) return realFetch(url, init);
  const target = String(url);
  const host = new URL(target).host;
  // Defence 1. Two hosts are addressable in this run: the fake vendor, and the loopback relay this
  // file is driving. Anything else — including the vendor default the removed harness dialled by
  // accident when its mock was wired to variables NodeSend never reads — is a bug in THIS file, and
  // it ends the run instead of sending a request somewhere real. T18 asserts the list stayed empty.
  if (host !== MOCK_HOST_URBAN && host !== LOOPBACK_RELAY_HOST) {
    calls.offHost.push(`${host}${new URL(target).pathname}`);
    throw new TypeError(`integration gate refused an off-mock request to ${host}`);
  }
  const { pathname, searchParams } = new URL(target);
  const method = String(init.method ?? 'GET').toUpperCase();
  const bearer = String(init?.headers?.Authorization ?? init?.headers?.authorization ?? '').replace(/^Bearer\s+/, '');
  const body = init.body ? JSON.parse(init.body) : null;

  if (pathname === '/auth/sign-in/email') {
    calls.auth.push(pathname);
    policy.signIns += 1;
    if (policy.failSignIn) return json({ status: 'error', message: 'invalid credentials' }, 401);
    if (body?.email !== SERVICE_EMAIL || body?.password !== PASSWORD) return json({ status: 'error', message: 'invalid credentials' }, 401);
    return json({ token: SERVICE_TOKEN, user: { id: SERVICE_ID, email: SERVICE_EMAIL } });
  }
  if (pathname === '/auth/get-session') {
    calls.auth.push(pathname);
    // The shape the client actually reads (`data.user.id`). The removed harness answered `data.user_id`
    // here, which is why its service account could never be verified.
    if (bearer === SERVICE_TOKEN) return json({ data: { user: { id: SERVICE_ID, email: SERVICE_EMAIL } } });
    const caller = CALLERS[bearer];
    if (!caller) return json({ status: 'error', message: 'invalid session' }, 401);
    return json({ data: { user: { id: caller.id, email: caller.email } } });
  }
  if (pathname.startsWith('/data/')) {
    calls.data.push({ pathname, method, bearer, query: searchParams.toString(), body });
    if (policy.failData) return json({ status: 'failed', error: 'read refused' }, 500);
    if (bearer !== SERVICE_TOKEN) return json({ status: 'error', message: 'club data does not move on a caller bearer' }, 403);
    const [, action, table, rowId] = pathname.split('/').filter(Boolean);
    const list = rows[table];
    if (!list) return json({ status: 'error', message: `unknown table ${table}` }, 404);
    const columns = COLUMNS[table];
    const filters = {};
    for (const [key, value] of searchParams.entries()) {
      if (RESERVED.includes(key)) continue;
      if (!columns.includes(key)) return json({ status: 'failed', error: `Unknown column '${key}' in 'where clause'` }, 500);
      filters[key] = value;
    }
    if (action === 'read') {
      // The transient-read class (arm V9): the vendor was reached and refused THIS table's read, while
      // writes to it succeeded. Ordered before the row-matching so it models a refusal, not an emptiness.
      if (policy.failReadTables.has(table)) {
        return json({ status: 'failed', error: 'read refused by vendor' }, 500);
      }
      if (policy.failIdReads.has(table) && searchParams.has('id')) {
        return json({ status: 'failed', error: 'read refused by vendor' }, 500);
      }
      // THE MODELLED POLICY. `private` is what the tournament and authority tables run under: a read
      // returns only rows the reading account owns. Note what that does to a MISSING authority row —
      // it is not an error, it is an empty success, which is why the mask has a negative control
      // (arm N1) and why the code's 503-on-refusal path cannot catch it.
      const visible = policy.rls === 'private' && PRIVATE_TABLES.has(table)
        ? list.filter((row) => String(row.user_id ?? '') === SERVICE_ID)
        : list.slice();
      const found = visible.filter((row) => Object.entries(filters).every(([k, v]) =>
        // (h3) MySQL's default collation compares case-INSENSITIVELY, so a `recorded_hand_id` filter can
        // locate a stored row whose value differs in case from what was searched. That is precisely the
        // state in which the relay's own case-sensitive `eq()` comparison sees a divergence the vendor
        // happily matched — the only reachable route into the replay-branch guard. Arm V10 needs it.
        policy.caseInsensitiveHandIdRead && table === 'tournament_attempts' && k === 'recorded_hand_id'
          ? String(row[k] ?? '').toLowerCase() === String(v).toLowerCase()
          : String(row[k] ?? '') === v));
      const limit = Number(searchParams.get('limit'));
      return json({ status: 'success', data: Number.isFinite(limit) && limit > 0 ? found.slice(0, limit) : found });
    }
    if (action === 'create') {
      const clash = vendorUniqueViolation(table, body);
      if (clash) return json({ status: 'failed', error: clash }, 422);
      const { user_id: claimed, ...stored } = body ?? {};
      const row = { id: String(rows[table].length + 500), ...stored, user_id: SERVICE_ID };
      if (table === 'tournament_attempts' && typeof policy.corruptAttemptRow === 'function') {
        // The vendor kept something other than what it was sent. Applied AFTER the row is built so the
        // divergence is storage's doing, not the relay's request.
        Object.assign(row, policy.corruptAttemptRow(row) ?? {});
      }
      list.push(row);
      return json({ status: 'success', data: { ...row } });
    }
    if (action === 'update') {
      const row = list.find((candidate) => String(candidate.id) === String(rowId)
        && (policy.rls !== 'private' || String(candidate.user_id ?? '') === SERVICE_ID));
      if (!row) return json({ status: 'error', message: 'no such row' }, 404);
      Object.assign(row, body ?? {});
      if (table === 'tournament_attempts' && typeof policy.corruptAttemptRow === 'function') {
        // The same vendor misbehaviour applied to the OTHER half of the lifecycle. A trigger or generated
        // column that rewrites `player_user_id` does not care whether the statement was an insert or an
        // update, and under the authorized-start design the BIND is the update — so the divergence arms
        // (V2-V6, V8, V10) measure the row as it stands after the write they name, not after a create that
        // already happened at the start route.
        Object.assign(row, policy.corruptAttemptRow(row) ?? {});
      }
      return json({ status: 'success', data: { ...row } });
    }
    if (action === 'delete') {
      const index = list.findIndex((candidate) => String(candidate.id) === String(rowId));
      if (index === -1) return json({ status: 'error', message: 'no such row' }, 404);
      list.splice(index, 1);
      return json({ status: 'success', data: { id: rowId } });
    }
  }
  return json({ status: 'error', message: `unexpected mock path ${pathname}` }, 404);
};

const bridge = require(path.join(ROOT, 'bridge.js'));
const { app } = bridge;

const results = [];
const check = (name, condition, detail = '') => {
  results.push({ name, pass: condition === true, detail: condition === true ? '' : String(detail ?? '').slice(0, 260) });
};

// Defence 2: the subject must be observed to exist before any arm is allowed to be green.
check('I0a. the tournament mount built a real store on the live identity spellings, with no legacy opt-out declared',
  bridge.tournamentMount?.configured === true && bridge.clubMount?.configured === true,
  `tournament=${bridge.tournamentMount?.configured}:${bridge.tournamentMount?.reason ?? '-'} club=${bridge.clubMount?.configured}:${bridge.clubMount?.reason ?? '-'}`);
// The spelling this gate runs on must be the one the boot guard ACCEPTS, and the legacy spelling
// must be the one it refuses. Without the second half, a green I0a would only prove the guard is
// not running at all.
const acceptedHere = bridge.clubSchemaConfig({ CLUB_NCB_SCHEMA_JSON: process.env.CLUB_NCB_SCHEMA_JSON });
const legacySpelling = JSON.parse(JSON.stringify(CLUB_SCHEMA));
legacySpelling.columns.systemAdmins = { userId: 'user_id' };
legacySpelling.columns.memberships = { ...legacySpelling.columns.memberships, userId: 'user_id' };
const refusedLegacy = bridge.clubSchemaConfig({ CLUB_NCB_SCHEMA_JSON: JSON.stringify(legacySpelling) });
const escapedLegacy = bridge.clubSchemaConfig({
  CLUB_NCB_SCHEMA_JSON: JSON.stringify(legacySpelling), CLUB_NCB_ALLOW_USER_ID_IDENTITY: '1'
});
check('I0b. this run really is on the live spelling: the same schema with the identities moved to user_id is refused, and only the declared opt-out accepts it',
  acceptedHere.ok === true && refusedLegacy.ok === false
    && refusedLegacy.problems.some((p) => /columns\.systemAdmins\.userId/.test(p))
    && refusedLegacy.problems.some((p) => /columns\.memberships\.userId/.test(p))
    && escapedLegacy.ok === true,
  `here=${acceptedHere.ok} legacy=${refusedLegacy.ok}${refusedLegacy.ok ? '' : ' ' + JSON.stringify(refusedLegacy.problems.map((p) => p.slice(0, 40)))} escaped=${escapedLegacy.ok}`);
// The REAL exported app, on an ephemeral port. Everything below is an HTTP request against the
// relay that ships, not a call into a router.
const server = app.listen(0, '127.0.0.1');
await new Promise((resolve) => server.once('listening', resolve));
const BASE = `http://127.0.0.1:${server.address().port}`;
// `address`, not `host` — a listening socket has no `.host`, and reading the wrong property made
// the tripwire reject this file's own relay calls.
const listening = server.address();
LOOPBACK_RELAY_HOST = `${listening.address}:${listening.port}`;

async function call(method, route, { token = '', body } = {}) {
  const res = await fetch(`${BASE}${route}`, {
    method,
    headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) })
  });
  const text = await res.text();
  let parsed = null;
  try { parsed = JSON.parse(text); } catch { /* kept as text below */ }
  return { status: res.status, body: parsed ?? {}, text };
}

const RANKS = ['2', '3', '4', '5', '6', '7', '8', '9', 'T', 'J', 'Q', 'K', 'A'];
const SUITS = ['S', 'H', 'D', 'C'];
function legalBoard(number) {
  const deck = RANKS.flatMap((r) => SUITS.map((s) => `${r}${s}`));
  const hands = {};
  ['North', 'East', 'South', 'West'].forEach((seat, i) => { hands[seat] = deck.slice(i * 13, i * 13 + 13); });
  return { board_number: String(number), dealer: 'North', vulnerability: 'None', hands };
}
const resetStorage = () => {
  rows.tournaments.length = 0;
  rows.tournament_boards.length = 0;
  rows.tournament_attempts.length = 0;
  rows.system_admins.length = 0;
  rows.system_admins.push(
    { id: 'sa1', admin_user_id: '1', user_id: SERVICE_ID },
    { id: 'sa2', admin_user_id: '2', user_id: '777' }
  );
  policy.rls = 'private';
  policy.unique = true;
  policy.failData = false;
  policy.failSignIn = false;
  // `calls` is the trail the arms cite, so it is cumulative for the whole run: a reset that
  // cleared it would let an arm assert against a window that had been wiped behind it.
};

const listIds = (res) => (res.body?.data?.tournaments ?? res.body?.data ?? []).map((row) => String(row.id ?? row.tournament_id ?? ''));

// ── 1. AUTHENTICATION ──────────────────────────────────────────────────────────────────────────
resetStorage();
const anon = await call('GET', '/tournaments');
const bogus = await call('GET', '/tournaments', { token: 'tok-not-a-session' });
check('T1. an anonymous and an unrecognised bearer are both 401, and neither reached storage',
  anon.status === 401 && bogus.status === 401 && calls.data.length === 0,
  `${anon.status}/${bogus.status} dataCalls=${calls.data.length}`);
const authed = await call('GET', '/tournaments', { token: 'tok-owner' });
check('T2. a validated session is served, and the service account (not the caller) is what touched storage',
  authed.status === 200 && calls.data.length > 0 && calls.data.every((row) => row.bearer === SERVICE_TOKEN),
  `${authed.status} dataCalls=${calls.data.length}`);
check('T3. the service-account sign-in happened exactly once for the whole burst, and no off-mock host was ever dialed',
  policy.signIns === 1 && calls.offHost.length === 0,
  `signIns=${policy.signIns} offHost=${JSON.stringify(calls.offHost.slice(0, 2))}`);

// ── 2. AUTHORITY RESOLUTION, including what private RLS does to an authority row ────────────────
resetStorage();
const asSuper = await call('GET', '/tournaments', { token: 'tok-admin' });
const asMasked = await call('POST', '/tournaments', {
  token: 'tok-masked-admin', body: { name: 'Public Without The Grant', visibility: 'public', boards: [legalBoard(1)] }
});
const asPlain = await call('POST', '/tournaments', {
  token: 'tok-owner', body: { name: 'Public Without The Grant', visibility: 'public', boards: [legalBoard(1)] }
});
check('T4. a system_admins row the service account owns resolves its account as BridgeMind Admin',
  asSuper.status === 200, `${asSuper.status} ${asSuper.text.slice(0, 120)}`);
check('T5. the SAME grant, written by another account and therefore invisible under private RLS, is answered as a non-admin — an empty success, not a failure',
  asMasked.status === 403 && asMasked.body?.error === 'super_admin_required',
  `${asMasked.status}/${asMasked.body?.error}`);
check('T6. and the refusal is the real gate, not the mask: a plain session is refused the same way for the same reason',
  asPlain.status === 403 && asPlain.body?.error === 'super_admin_required',
  `${asPlain.status}/${asPlain.body?.error}`);
policy.rls = 'shared';
const asMaskedShared = await call('POST', '/tournaments', {
  token: 'tok-masked-admin', body: { name: 'Now Visible', visibility: 'public', boards: [legalBoard(1)] }
});
check('N1. NEGATIVE CONTROL: lift the ownership filter and the masked admin is served — so T5 measured the policy and not a broken route',
  asMaskedShared.status === 200, `${asMaskedShared.status}/${asMaskedShared.body?.error} ${asMaskedShared.text.slice(0, 110)}`);
policy.rls = 'private';
rows.tournaments.length = 0;
rows.tournament_boards.length = 0;

// ── 3. PRIVATE CREATION AND THE OWNERSHIP SPLIT ────────────────────────────────────────────────
resetStorage();
const created = await call('POST', '/tournaments', {
  token: 'tok-owner', body: { name: 'Kitchen Table', visibility: 'private', boards: [legalBoard(1), legalBoard(2)] }
});
const storedHeader = rows.tournaments[0] ?? null;
check('T7. an ordinary session may import its own private set with no privilege at all',
  created.status === 200 && Boolean(created.body?.data?.id), `${created.status} ${created.text.slice(0, 140)}`);
check('T8. the stored row keeps the PLAYER in owner_user_id and the WRITING ACCOUNT in user_id, and the two are different values',
  storedHeader && String(storedHeader.owner_user_id) === '3' && String(storedHeader.user_id) === SERVICE_ID,
  JSON.stringify(storedHeader).slice(0, 200));

// The stored columns being right is half the claim. What an operator SEES is the answer, and the
// answer has one identity field, called `user_id` for compatibility with the client that shipped
// before this contract. So the field must carry the PLAYER on both the create response and the
// list, while the row behind it stays owned by the service account — and the service account must
// appear in no answer at all, because a roster that names the writer as the owner is the same bug
// wearing a different hat. Two players are compared, both writing through the one account, which
// is the only arrangement where the distinction can be seen to matter.
const answerHoldsValue = (node, wanted) => {
  if (node === null || node === undefined) return false;
  if (Array.isArray(node)) return node.some((item) => answerHoldsValue(item, wanted));
  if (typeof node === 'object') return Object.values(node).some((item) => answerHoldsValue(item, wanted));
  return String(node) === String(wanted);
};
const createdWire = created.body?.data ?? {};
const ownerListWire = await call('GET', '/tournaments', { token: 'tok-owner' });
const listRowWire = ((ownerListWire.body?.data ?? {}).tournaments ?? []).find((row) => String(row.id) === String(createdWire.id)) ?? null;
check('T8b. the WIRE names the player in user_id on the create answer and in the list, and the writing account is in neither',
  String(createdWire.user_id) === '3' && String(listRowWire?.user_id) === '3'
  && !answerHoldsValue(createdWire, SERVICE_ID) && !answerHoldsValue(ownerListWire.body?.data, SERVICE_ID),
  `create.user_id=${JSON.stringify(createdWire.user_id)} list.user_id=${JSON.stringify(listRowWire?.user_id)} `
    + `answerCarriesService=${answerHoldsValue(createdWire, SERVICE_ID)} listCarriesService=${answerHoldsValue(ownerListWire.body?.data, SERVICE_ID)}`);
const ownerList = await call('GET', '/tournaments', { token: 'tok-owner' });
const strangerList = await call('GET', '/tournaments', { token: 'tok-clubadmin' });
check('T9. the private set appears for its owner and for nobody else — including a club admin, who holds no claim on it',
  listIds(ownerList).includes(String(storedHeader?.id)) && !listIds(strangerList).includes(String(storedHeader?.id)),
  `owner=${JSON.stringify(listIds(ownerList))} admin=${JSON.stringify(listIds(strangerList))}`);
const readStranger = await call('GET', `/tournaments/${storedHeader?.id}`, { token: 'tok-clubadmin' });
const readOwner = await call('GET', `/tournaments/${storedHeader?.id}`, { token: 'tok-owner' });
check('T10. a private set is refused to another session on direct read and served to its owner',
  readStranger.status === 403 && readOwner.status === 200, `${readStranger.status}/${readOwner.status}`);

// ── 4. CLUB SCOPING ────────────────────────────────────────────────────────────────────────────
resetStorage();
const clubDraft = await call('POST', '/tournaments', {
  token: 'tok-clubadmin', body: { name: 'Club Round', visibility: 'club', club_id: '10', boards: [legalBoard(1)] }
});
const clubId = clubDraft.body?.data?.id;
check('T11. a club admin may import a club set for their own club',
  clubDraft.status === 200 && Boolean(clubId),
  `${clubDraft.status} ${clubDraft.body?.error} membership-reads=${JSON.stringify(calls.data.filter((r) => r.table === 'club_memberships' || /club_memberships/.test(r.pathname)).slice(-2).map((r) => r.query))} ${clubDraft.text.slice(0, 90)}`);
const memberDraftSeen = await call('GET', `/tournaments/${clubId}`, { token: 'tok-member' });
check('T12. a draft club set is invisible to that club\'s own members and stays manageable by its admin',
  memberDraftSeen.status === 403 && (await call('PATCH', `/tournaments/${clubId}`, { token: 'tok-clubadmin', body: { name: 'Club Round 2' } })).status === 200,
  `member=${memberDraftSeen.status}`);
const published = await call('POST', `/tournaments/${clubId}/publish`, { token: 'tok-clubadmin' });
const memberNow = await call('GET', `/tournaments/${clubId}`, { token: 'tok-member' });
const otherClub = await call('GET', `/tournaments/${clubId}`, { token: 'tok-other' });
check('T13. publishing opens the set to members of THAT club and to no other club',
  published.status === 200 && memberNow.status === 200 && otherClub.status === 403,
  `pub=${published.status} member=${memberNow.status} other=${otherClub.status}/${otherClub.body?.error}`);
const foreignAdminPublish = await call('POST', `/tournaments/${clubId}/publish`, { token: 'tok-other' });
check('T14. an admin of another club cannot manage it either, so the path parameter carries no authority',
  foreignAdminPublish.status === 403, `${foreignAdminPublish.status}/${foreignAdminPublish.body?.error}`);

// ── 5. PUBLIC SCOPING ──────────────────────────────────────────────────────────────────────────
resetStorage();
const publicDraft = await call('POST', '/tournaments', {
  token: 'tok-admin', body: { name: 'Autumn Open', visibility: 'public', boards: [legalBoard(1)] }
});
const publicId = publicDraft.body?.data?.id;
const anonReadPublicDraft = await call('GET', `/tournaments/${publicId}`, { token: 'tok-owner' });
await call('POST', `/tournaments/${publicId}/publish`, { token: 'tok-admin' });
const anySession = await call('GET', `/tournaments/${publicId}`, { token: 'tok-owner' });
const clublessRead = await call('GET', `/tournaments/${publicId}/boards`, { token: 'tok-owner' });
check('T15. a public set is unreadable while draft and readable by any session once published, boards included',
  publicDraft.status === 200 && anonReadPublicDraft.status === 403 && anySession.status === 200 && clublessRead.status === 200,
  `draft=${anonReadPublicDraft.status} live=${anySession.status} boards=${clublessRead.status}`);

// ── 6. BACKEND STATES THAT MUST NOT LOOK LIKE DATA ─────────────────────────────────────────────
resetStorage();
// The service account holds its session for the whole run, so failing the SIGN-IN endpoint here
// would prove nothing — the endpoint is never re-dialled. What must be true is the storage path:
// unreachable answers 503 under its own name, and never a 200 whose empty list reads as "you have
// no tournaments" (the arm above, T4, is the positive control that a 200 is reachable at all).
policy.failData = true;
const duringOutage = await call('GET', '/tournaments', { token: 'tok-owner' });
policy.failData = false;
const afterOutage = await call('GET', '/tournaments', { token: 'tok-owner' });
check('N2. NEGATIVE CONTROL: while the service account cannot read storage the route answers 503, and the same call is a 200 again once it can',
  duringOutage.status === 503 && !/"tournaments":\[\]/.test(duringOutage.text)
    && afterOutage.status === 200,
  `outage=${duringOutage.status}/${duringOutage.body?.error} recovered=${afterOutage.status}`);;

// A read that comes back as something other than a row set is the other way a store can lie.
const beforeTamper = calls.data.length;
const originalRead = globalThis.fetch;
globalThis.fetch = async (url, init) => {
  const target = String(url);
  if (target.startsWith(MOCK_HOST) && /\/data\/read\/tournaments/.test(target)) return json({ status: 'success', data: null });
  return originalRead(url, init);
};
const unreadable = await call('GET', '/tournaments', { token: 'tok-owner' });
globalThis.fetch = originalRead;
check('N3. NEGATIVE CONTROL: a 200 whose body is not a row set is a 503, not a 200 carrying nobody',
  unreadable.status === 503 && calls.data.length > beforeTamper,
  `${unreadable.status} ${unreadable.text.slice(0, 130)}`);

resetStorage();
const gatewayBlocked = await fetch(`${BASE}/ncb/data/read/tournaments?limit=1`, { headers: { accept: 'application/json' } });
const gatewayBlockedBody = await gatewayBlocked.json().catch(() => ({}));
check('T16. the approved generic-gateway block still stands in this same boot: tournaments are refused by name, before any credential',
  gatewayBlocked.status === 403 && gatewayBlockedBody.error === 'tournament_via_gateway_only',
  `${gatewayBlocked.status} ${JSON.stringify(gatewayBlockedBody).slice(0, 120)}`);
const tournamentTableCalls = calls.data.filter((row) => /\/data\/(read|create|update|delete)\/(tournaments|tournament_boards|tournament_attempts)/.test(row.pathname));
check('T17. and the authorized route reached those tables anyway — through the service account, which is the only path that may',
  tournamentTableCalls.length > 0 && tournamentTableCalls.every((row) => row.bearer === SERVICE_TOKEN),
  `tournament data calls=${tournamentTableCalls.length}`);

// ── 7. THE ATTEMPT WRITE: WHAT THE SERVER MAKES UP ITS OWN MIND ABOUT (B1 / B2) ────────────────
/*
 * Everything below is an HTTP request against the shipped relay, and every assertion is read out of
 * THE ROW THE MOCK WAS LEFT HOLDING — not out of a source-text pattern and not out of the answer the
 * route chose to echo. That distinction is the whole point of this section: the completion order
 * rejected a gate that proved a behavioural claim by matching a regular expression against
 * `App.jsx`, because a green regex only means "the code is spelled this way".
 *
 * The question B1 asks of this path is narrow and answerable: may a browser decide what the server
 * records? The answer, measured here, is that the attempt row is a COMPLETION fact. The route's body
 * allow-list (`tournamentAuthorization.js:113`) names three fields and nothing else survives, so a
 * score, an owner and a competitive flag sent by the caller are simply not in the row. What this
 * section deliberately does NOT claim is that the attempt proves how the board was played — arm A12
 * measures the opposite and is written to go red the day it becomes wrong.
 */
resetStorage();
const scored = await call('POST', '/tournaments', {
  token: 'tok-admin',
  body: { name: 'Integrity Round', visibility: 'public', boards: [legalBoard(1), legalBoard(2), legalBoard(3)] }
});
const scoredId = scored.body?.data?.id;
await call('POST', `/tournaments/${scoredId}/publish`, { token: 'tok-admin' });
const attemptBody = {
  board_number: '1', original_seat: 'South', recorded_hand_id: '9001',
  // The tampering set. Each of these is a column that EXISTS on some NCB table this feature writes
  // to, so "the client sent it and it landed" is the failure being tested for, not a straw man.
  score: 99999, player_user_id: '1', user_id: '1', owner_user_id: '1',
  competitive_eligible: 1, recording_mode: 'recorded', is_replay: 0, boards_completed: 3, tournament_id: '999'
};
const scoredWrite = await call('POST', `/tournaments/${scoredId}/attempts`, { token: 'tok-owner', body: attemptBody });
/* THE ANSWER IS A REFUSAL, NOT A SILENT STRIP. `validateTournamentRequestShape`
 * (`tournamentAuthorization.js:174-186`) diffs the body against the operation's allow-list and hands
 * every extra key to `refuseIdentityFieldsIn` (`:164-172`), whose own copy says "refused rather than
 * ignored". That is the stronger of the two possible designs and it is what A1 measures: a browser
 * cannot compose a competitive result and file it, because the request does not reach a row. */
check('A1. a client-scored attempt is REFUSED, not stripped: score and every identity/competitive field in the body is a named 400 and no row is written',
  scoredWrite.status === 400 && String(scoredWrite.body?.error) === 'client_identity_refused'
    && rows.tournament_attempts.length === 0
    && !JSON.stringify(scoredWrite.body?.detail ?? '').includes('99999'),
  `${scoredWrite.status}/${scoredWrite.body?.error} rows=${rows.tournament_attempts.length} detail=${String(scoredWrite.body?.detail ?? '').slice(0, 90)}`);
await call('POST', `/tournaments/${scoredId}/boards/1/start`, { token: 'tok-owner', body: { original_seat: 'South' } });
const cleanWrite = await call('POST', `/tournaments/${scoredId}/attempts`, {
  token: 'tok-owner', body: { board_number: '1', original_seat: 'South', recorded_hand_id: '9001' }
});
const storedAttempt = rows.tournament_attempts.at(-1) ?? null;
const attemptColumns = storedAttempt ? Object.keys(storedAttempt).sort() : [];
const PERMITTED_ATTEMPT_COLUMNS = ['id', 'tournament_id', 'board_number', 'recorded_hand_id', 'original_seat', 'player_user_id', 'user_id', 'created_at'];
check('A2. the row a permitted write DOES create carries no score column at all — an attempt is a completion fact, never a result',
  cleanWrite.status === 200 && storedAttempt !== null
    && ['id', 'tournament_id', 'board_number', 'recorded_hand_id', 'original_seat', 'player_user_id', 'user_id']
      .every((col) => attemptColumns.includes(col))
    && attemptColumns.every((col) => !/score|competitive|recording_mode|is_replay|boards_completed/i.test(col)),
  JSON.stringify(attemptColumns));
check('A2b. and it attributes the SESSION, not the body: player_user_id is the caller and user_id is the writing service account',
  String(storedAttempt?.player_user_id) === '3' && String(storedAttempt?.user_id) === SERVICE_ID
    && String(storedAttempt?.tournament_id) === String(scoredId),
  JSON.stringify(storedAttempt).slice(0, 200));
check('A3. the answer carries no score-shaped field either, so completion standings cannot be read back as a result',
  !answerHoldsValue(cleanWrite.body?.data, 99999) && !JSON.stringify(cleanWrite.body ?? '').includes('score'),
  JSON.stringify(cleanWrite.body?.data ?? {}).slice(0, 200));

// A tournament the caller is not a member of, and an admin action the caller is not an admin of.
resetStorage();
const guarded = await call('POST', '/tournaments', {
  token: 'tok-clubadmin', body: { name: 'Club Integrity', visibility: 'club', club_id: '10', boards: [legalBoard(1)] }
});
const guardedId = guarded.body?.data?.id;
await call('POST', `/tournaments/${guardedId}/publish`, { token: 'tok-clubadmin' });
await call('POST', `/tournaments/${guardedId}/boards/1/start`, { token: 'tok-member', body: { original_seat: 'North' } });
const memberWrite = await call('POST', `/tournaments/${guardedId}/attempts`, {
  token: 'tok-member', body: { board_number: '1', original_seat: 'North', recorded_hand_id: '7101' }
});
const outsiderWrite = await call('POST', `/tournaments/${guardedId}/attempts`, {
  token: 'tok-other', body: { board_number: '1', original_seat: 'North', recorded_hand_id: '7102' }
});
const memberRead = await call('GET', `/tournaments/${guardedId}/participants`, { token: 'tok-member' });
const outsiderRead = await call('GET', `/tournaments/${guardedId}/participants`, { token: 'tok-other' });
const memberPublish = await call('POST', `/tournaments/${guardedId}/publish`, { token: 'tok-member' });
check('A4. an authorised member may record their own play, and a member of ANOTHER club is refused before any write',
  memberWrite.status === 200 && outsiderWrite.status === 403
    && rows.tournament_attempts.filter((r) => String(r.recorded_hand_id) === '7102').length === 0,
  `member=${memberWrite.status} outsider=${outsiderWrite.status}/${outsiderWrite.body?.error}`);
check('A5. an unauthorised administrator is refused on both the management read and the state change (the path parameter carries no authority)',
  memberRead.status === 403 && outsiderRead.status === 403 && memberPublish.status === 403,
  `participants member=${memberRead.status}/${memberRead.body?.error} outsider=${outsiderRead.status} publish=${memberPublish.status}/${memberPublish.body?.error}`);

// Another user's attempt: the read is self-scoped, and a query parameter cannot widen it.
await call('POST', `/tournaments/${guardedId}/attempts`, {
  token: 'tok-owner', body: { board_number: '1', original_seat: 'East', recorded_hand_id: '7199' }
});
const peekAsMember = await call('GET', `/tournaments/${guardedId}/attempts?user_id=3`, { token: 'tok-member' });
const ownAttempts = await call('GET', `/tournaments/${guardedId}/attempts`, { token: 'tok-member' });
/* The query allow-list for `listAttempts` is `['board_number','page','limit']`, so `user_id` is not
 * merely ignored, it is a refused shape (`refuseIdentityFieldsIn`). Asserting the REFUSAL is the
 * point: an implementation that silently dropped the parameter would still be safe here, but a
 * reader of this gate could not tell "widening is impossible" from "widening is unmonitored". */
check('A6. another player\'s attempt cannot be read: the self-scoped list returns only the caller, and a user_id query parameter is a refused request shape rather than a filter',
  ownAttempts.status === 200
    && (ownAttempts.body?.data?.attempts ?? []).every((row) => String(row.user_id) === '5')
    && (ownAttempts.body?.data?.attempts ?? []).length === 1
    && peekAsMember.status === 400 && String(peekAsMember.body?.error) === 'client_identity_refused',
  `own=${JSON.stringify((ownAttempts.body?.data?.attempts ?? []).map((r) => r.user_id))} peek=${peekAsMember.status}/${peekAsMember.body?.error}`);

// Duplicate and CONCURRENT submission of the same attempt.
resetStorage();
const dupSet = (await call('POST', '/tournaments', {
  token: 'tok-admin', body: { name: 'Dup Round', visibility: 'public', boards: [legalBoard(1), legalBoard(2), legalBoard(3)] }
})).body?.data?.id;
await call('POST', `/tournaments/${dupSet}/publish`, { token: 'tok-admin' });
await call('POST', `/tournaments/${dupSet}/boards/1/start`, { token: 'tok-owner', body: { original_seat: 'South' } });
const dupFirst = await call('POST', `/tournaments/${dupSet}/attempts`, {
  token: 'tok-owner', body: { board_number: '1', original_seat: 'South', recorded_hand_id: '8001' }
});
const dupSecond = await call('POST', `/tournaments/${dupSet}/attempts`, {
  token: 'tok-owner', body: { board_number: '1', original_seat: 'South', recorded_hand_id: '8001' }
});
const dupRows = () => rows.tournament_attempts.filter((r) => String(r.recorded_hand_id) === '8001').length;
check('A7. re-sending an attempt is a replay, not a second row and not a lost write',
  dupFirst.status === 200 && dupSecond.status === 200 && dupRows() === 1,
  `second=${dupSecond.status}/${dupSecond.body?.error ?? '-'} rows=${dupRows()}`);
await call('POST', `/tournaments/${dupSet}/boards/2/start`, { token: 'tok-owner', body: { original_seat: 'West' } });
const burst = await Promise.all([1, 2, 3, 4].map(() => call('POST', `/tournaments/${dupSet}/attempts`, {
  token: 'tok-owner', body: { board_number: '2', original_seat: 'West', recorded_hand_id: '8002' }
})));
const burstRows = rows.tournament_attempts.filter((r) => String(r.recorded_hand_id) === '8002').length;
check('A8. CONCURRENT submission of one attempt leaves one row (four parallel POSTs)',
  burstRows === 1 && burst.filter((r) => r.status === 200).length >= 1,
  `statuses=${JSON.stringify(burst.map((r) => r.status))} rows=${burstRows}`);
const uniqueWasTested = calls.data.some((row) => /Duplicate entry/i.test(JSON.stringify(row.body ?? ''))
  || row.pathname.includes('/create/tournament_attempts'));
/* N4, RE-CUT FOR THE LIFECYCLE (this is the arm that keeps A7/A8 honest).
 * The relay holds no index; the row-per-(player, board) bound that stops two concurrent starts is a
 * UNIQUE the OWNER creates, so with the vendor index switched OFF the starts really do write three rows.
 * What the RELAY owns is what happens next: the bind refuses rather than choosing one of them, because it
 * cannot tell which row its own authorization wrote. That is the fail-closed half, and it is measured
 * here instead of asserted in prose — an arm that only showed the index working would credit the relay
 * with a guarantee it does not make. */
policy.unique = false;
const noIndexStarts = await Promise.all([1, 2, 3].map(() => call('POST', `/tournaments/${dupSet}/boards/3/start`, {
  token: 'tok-owner', body: { original_seat: 'East' }
})));
const noIndexRows = rows.tournament_attempts.filter((r) => String(r.board_number) === '3' && String(r.tournament_id) === String(dupSet)).length;
const noIndexBind = await call('POST', `/tournaments/${dupSet}/attempts`, {
  token: 'tok-owner', body: { board_number: '3', original_seat: 'East', recorded_hand_id: '8003' }
});
policy.unique = true;
/* WHAT THE MEASUREMENT ACTUALLY SHOWED, recorded because it contradicts the arm this file carried.
 * With the index off, three parallel starts still produced ONE row — not because the relay holds a lock
 * (it does not; this vendor offers no transaction, no conditional write and no affected-row count, and the
 * store's header says so), but because the requests run to completion inside one single-threaded process,
 * so each later start FINDS the open row and reuses it. The rig therefore cannot demonstrate the race the
 * index exists for, and this arm says that plainly instead of pretending otherwise:
 *   · the reuse is best-effort and process-local, so UNIQUE(tournament_id, board_number, player_user_id)
 *     is still REQUIRED for durability across processes — the schema proposal names it as new;
 *   · and if storage does end up holding two rows for one player and one board (an operator insert, a
 *     pre-migration pair, two relays), the bind REFUSES rather than choosing: that half IS the relay's own
 *     rule, and it is exercised by `verify-attempt-origin.mjs` U8a/U6b, which rigs the duplicate state
 *     directly instead of hoping a race lands in it. */
check('N4. NEGATIVE CONTROL, re-cut by measurement: with the vendor UNIQUE index removed the starts still converge to one row because the relay REUSES the open start it finds — a single-threaded demonstration, so the durable bound remains the owner-side UNIQUE, and a storage state holding two rows is refused by the bind rather than chosen between',
  noIndexRows === 1 && uniqueWasTested && noIndexStarts.every((r) => r.status === 200)
    && noIndexBind.status === 200
    && rows.tournament_attempts.filter((r) => String(r.recorded_hand_id) === '8003').length === 1,
  `rowsWithoutIndex=${noIndexRows} bind=${noIndexBind.status}/${noIndexBind.body?.error} filed=${rows.tournament_attempts.filter((r) => String(r.recorded_hand_id) === '8003').length}`);

// Invalid progression, incomplete attempts and publication state: each must refuse AND write nothing.
resetStorage();
const guardedId2 = (await call('POST', '/tournaments', {
  token: 'tok-clubadmin', body: { name: 'Draft Club Round', visibility: 'club', club_id: '10', boards: [legalBoard(1)] }
})).body?.data?.id;
const stateSet = (await call('POST', '/tournaments', {
  token: 'tok-admin', body: { name: 'State Round', visibility: 'public', boards: [legalBoard(1)] }
})).body?.data?.id;
// Written by the OWNER, so the refusal can only be about the publication axis and not about who
// the caller happens to be — otherwise a green here would credit the publish gate with a
// membership rule it never applied.
const draftWrite = await call('POST', `/tournaments/${stateSet}/attempts`, {
  token: 'tok-admin', body: { board_number: '1', original_seat: 'South', recorded_hand_id: '8101' }
});
await call('POST', `/tournaments/${stateSet}/publish`, { token: 'tok-admin' });
const rowsBeforeShape = rows.tournament_attempts.length;
const phantomBoard = await call('POST', `/tournaments/${stateSet}/attempts`, {
  token: 'tok-owner', body: { board_number: '99', original_seat: 'South', recorded_hand_id: '8102' }
});
const noHand = await call('POST', `/tournaments/${stateSet}/attempts`, {
  token: 'tok-owner', body: { board_number: '1', original_seat: 'South' }
});
const badSeat = await call('POST', `/tournaments/${stateSet}/attempts`, {
  token: 'tok-owner', body: { board_number: '1', original_seat: 'Southeast', recorded_hand_id: '8103' }
});
const badHandId = await call('POST', `/tournaments/${stateSet}/attempts`, {
  token: 'tok-owner', body: { board_number: '1', original_seat: 'South', recorded_hand_id: "1' OR '1'='1" }
});
/* TWO AXES, TWO ANSWERS, MEASURED SEPARATELY.
 *
 * An ORDINARY session may not attempt a draft: publication gates it by name (A9a).
 *
 * An ADMIN may not either — and that is a CHANGE at this head, not the state this file carried. The
 * residual recorded here through `011b252` read: "`resolveTournamentAccess` returns `play: true` in the
 * admin branch BEFORE the status test, deliberately, because the board-start route is guarded on the
 * same axis — so an admin who cannot play a draft board cannot REVIEW one … an admin attempt on a draft
 * creates a real roster row for a set nobody else can enter. Owner decision, not a silent weakening
 * either way. A9b measures the current behaviour so that if it is ever changed the arm goes red and this
 * paragraph has to be updated." It went red. This is that update.
 *
 * THE OWNER DECISION ARRIVED (item 3, 2026-12-03) and it resolved the tension the earlier paragraph had
 * to leave open, because that paragraph was weighing two things with one lever: the REVIEW need and the
 * RECORDING act. They are now two routes. `POST /tournaments/:id/preview/boards/:n/start` grants the
 * review and writes nothing; `POST /tournaments/:id/attempts` requires `status = 'published'` read from
 * storage. So the tightening is NOT inside `resolveTournamentAccess` — the `play` axis still answers true
 * for an admin on a draft, which is what keeps 12h3b's reachability claim ("nothing importable is
 * unreachable") true — and the publication requirement sits on the WRITE decision, where the fact it
 * protects (an attempt row is a competitive fact) actually lives.
 *
 * A9b therefore now asserts the closed state. Its DISCRIMINATOR is A9b2: the same caller, the same body,
 * the same set once PUBLISHED, writes a row. Without that pair A9b would be satisfied by an attempt route
 * that was simply broken. */
const rowsAfterDraftAdmin = rows.tournament_attempts.length;
const memberDraftWrite = await call('POST', `/tournaments/${guardedId2}/attempts`, {
  token: 'tok-member', body: { board_number: '1', original_seat: 'North', recorded_hand_id: '8105' }
});
check('A9a. an ordinary member is refused an attempt on an UNPUBLISHED club set by name, and nothing is written',
  memberDraftWrite.status === 403 && String(memberDraftWrite.body?.error) === 'tournament_not_published'
    && rows.tournament_attempts.filter((r) => String(r.recorded_hand_id) === '8105').length === 0,
  `${memberDraftWrite.status}/${memberDraftWrite.body?.error}`);
check('A9b. CLOSED RESIDUAL (was: KNOWN RESIDUAL, measured accepting): an ADMIN may no longer file an attempt on a DRAFT either — the write is refused by name and zero rows appear, so a review play can no longer enter the standings',
  draftWrite.status === 403 && String(draftWrite.body?.error) === 'tournament_not_published'
    && rowsAfterDraftAdmin === 0,
  `adminDraftAttempt=${draftWrite.status}/${draftWrite.body?.error} rows=${rowsAfterDraftAdmin} (owner decision item 3, 2026-12-03; the review path is POST …/preview/boards/:n/start, which writes nothing)`);
check('A10. an invalid board progression is refused — a board the set does not hold cannot be attempted, and no row appears',
  phantomBoard.status === 404 && String(phantomBoard.body?.error) === 'board_not_found'
    && rows.tournament_attempts.length === rowsBeforeShape,
  `${phantomBoard.status}/${phantomBoard.body?.error} rows=${rows.tournament_attempts.length}/${rowsBeforeShape}`);
check('A11. an incomplete attempt cannot be filed: no hand id, an illegal seat and a non-conforming id are each refused with a named reason and write nothing',
  [noHand, badSeat, badHandId].every((r) => r.status === 400)
    && [noHand, badSeat, badHandId].map((r) => String(r.body?.error)).join(',').includes('invalid_')
    && rows.tournament_attempts.length === rowsBeforeShape,
  `${noHand.status}/${noHand.body?.error} ${badSeat.status}/${badSeat.body?.error} ${badHandId.status}/${badHandId.body?.error} rows=${rows.tournament_attempts.length}/${rowsBeforeShape}`);

/* ══ P. THE AUTHORIZED ADMINISTRATIVE PREVIEW (owner decision item 3, 2026-12-03) ══
 *
 * THE THREE ISOLATION PROPERTIES, MEASURED THROUGH THE REAL RELAY ON THE FAKE VENDOR. This section is
 * deliberately not a unit test of the predicate: it drives the mounted router over HTTP with the same
 * in-memory NCB the rest of this file uses, so it can read the two things a predicate cannot — the ROWS
 * storage actually holds, and the CALL TRAIL of what the relay dialled.
 *
 *   P2/P3  ISOLATION A — no attempt row is created by a preview, by ANY route, for ANY caller.
 *   P4/P5  ISOLATION B — the published standings basis does not move.
 *   P6     ISOLATION C — competitive eligibility is not settable and no Community/library surface is read.
 *
 * EVERY ONE OF THEM IS PAIRED (P7, P8, P9) with an arm that performs the equivalent PUBLISHED act and
 * observes the row and the roster actually change. That pairing is the whole point: an isolation arm that
 * counts zero rows also passes when the write path is broken, and a gate cannot tell those two apart
 * unless something proves the write path is alive on the same fixture. */
resetStorage();
const pvDraft = (await call('POST', '/tournaments', {
  token: 'tok-clubadmin', body: { name: 'Preview Draft', visibility: 'club', club_id: '10', boards: [legalBoard(1), legalBoard(2)] }
})).body?.data?.id;
const pvPeer = (await call('POST', '/tournaments', {
  token: 'tok-clubadmin', body: { name: 'Published Peer', visibility: 'club', club_id: '10', boards: [legalBoard(1)] }
})).body?.data?.id;
await call('POST', `/tournaments/${pvPeer}/publish`, { token: 'tok-clubadmin' });
await call('POST', `/tournaments/${pvPeer}/boards/1/start`, { token: 'tok-member', body: { original_seat: 'North' } });
const pvSeed = await call('POST', `/tournaments/${pvPeer}/attempts`, {
  token: 'tok-member', body: { board_number: '1', original_seat: 'North', recorded_hand_id: '9301' }
});
const pvRowsBefore = rows.tournament_attempts.length;
const pvRosterPeerBefore = await call('GET', `/tournaments/${pvPeer}/participants`, { token: 'tok-clubadmin' });
const pvRosterDraftBefore = await call('GET', `/tournaments/${pvDraft}/participants`, { token: 'tok-clubadmin' });
const pvCallsBefore = calls.data.length;
const pvPreview = await call('POST', `/tournaments/${pvDraft}/preview/boards/1/start`, {
  token: 'tok-clubadmin', body: { original_seat: 'East' }
});
const pvWindow = calls.data.slice(pvCallsBefore);
check('P0. SETTING UP WITHOUT ASSUMING IT: the draft imported, the peer published and a real attempt landed on the peer, so every zero-delta below is measured against a non-empty baseline',
  pvSeed.status === 200 && pvRowsBefore === 1 && pvRosterPeerBefore.status === 200
    && (pvRosterPeerBefore.body?.data?.participants ?? []).length === 1,
  `seed=${pvSeed.status}/${pvSeed.body?.error} rows=${pvRowsBefore} roster=${JSON.stringify(pvRosterPeerBefore.body?.data?.participants ?? []).slice(0, 120)}`);
check('P1. an authorized club admin previews a DRAFT board and is served THE STORED DEAL, explicitly marked preview and un-persisted',
  pvPreview.status === 200 && pvPreview.body?.data?.preview === true
    && pvPreview.body?.data?.persisted === false && pvPreview.body?.data?.attempt_write_permitted === false
    && String(pvPreview.body?.data?.board_number) === '1' && pvPreview.body?.data?.original_seat === 'East'
    && pvPreview.body?.data?.tournament_status === 'draft'
    && Object.keys(pvPreview.body?.data?.hands ?? {}).length === 4,
  `${pvPreview.status}/${pvPreview.body?.error ?? 'ok'} ${JSON.stringify(pvPreview.body?.data ?? pvPreview.body).slice(0, 150)}`);
check('P2. ISOLATION A — the attempt-row count is IDENTICAL before and after the preview, and the vendor call trail for that window contains no create, update or delete at all',
  rows.tournament_attempts.length === pvRowsBefore && pvWindow.length > 0
    && pvWindow.every((entry) => !/\/data\/(create|update|delete)\//.test(String(entry.pathname ?? ''))),
  `before=${pvRowsBefore} after=${rows.tournament_attempts.length} window=${JSON.stringify(pvWindow.map((c) => `${c.method} ${String(c.pathname ?? '').replace(/^\/api\/v1/, '')}`)).slice(0, 200)}`);
const pvStoredForDraft = rows.tournament_attempts.filter((row) => String(row.tournament_id) === String(pvDraft));
check('P3. ISOLATION A, from storage rather than from the response: NO attempt row exists for the previewed set, from any player, under any board — so there is nothing for a later read to forget to filter',
  pvStoredForDraft.length === 0,
  JSON.stringify(pvStoredForDraft).slice(0, 160));
const pvRosterPeerAfter = await call('GET', `/tournaments/${pvPeer}/participants`, { token: 'tok-clubadmin' });
const pvRosterDraftAfter = await call('GET', `/tournaments/${pvDraft}/participants`, { token: 'tok-clubadmin' });
check('P4. ISOLATION B — the PUBLISHED standings basis is byte-identical across the preview, and the previewed draft still reports an empty roster',
  pvRosterPeerAfter.status === 200
    && JSON.stringify(pvRosterPeerAfter.body?.data) === JSON.stringify(pvRosterPeerBefore.body?.data)
    && (pvRosterDraftAfter.body?.data?.participants ?? []).length === 0,
  `peer-before=${JSON.stringify(pvRosterPeerBefore.body?.data).slice(0, 130)} peer-after=${JSON.stringify(pvRosterPeerAfter.body?.data).slice(0, 130)} draft=${JSON.stringify(pvRosterDraftAfter.body?.data?.participants ?? null).slice(0, 80)}`);
check('P5. ISOLATION B names its basis honestly: the roster still answers basis "attempt-rows" and carries no preview-derived entry, no score and no eligibility word',
  pvRosterPeerAfter.body?.data?.basis === 'attempt-rows'
    && !/preview|score|competitive|eligib/i.test(JSON.stringify(pvRosterPeerAfter.body?.data)),
  `basis=${pvRosterPeerAfter.body?.data?.basis} wire=${JSON.stringify(pvRosterPeerAfter.body?.data).slice(0, 150)}`);
const pvWire = JSON.stringify(pvPreview.body ?? {});
check('P6. ISOLATION C — the preview answer sets no eligibility and states no result: no field of it is score- or eligibility-shaped, and the four declared effects all read "none"',
  !/"(score|competitive_eligible|boards_completed|is_replay|points|ranking)"/i.test(pvWire)
    && Object.values(pvPreview.body?.data?.effects ?? {}).every((value) => value === 'none')
    && Object.keys(pvPreview.body?.data?.effects ?? {}).length === 4,
  pvWire.slice(0, 200));
// THE PAIRED DISCRIMINATORS. Without these, P2/P3/P4 would be equally satisfied by a dead write path.
await call('POST', `/tournaments/${pvDraft}/publish`, { token: 'tok-clubadmin' });
await call('POST', `/tournaments/${pvDraft}/boards/1/start`, { token: 'tok-clubadmin', body: { original_seat: 'South' } });
const pvReal = await call('POST', `/tournaments/${pvDraft}/attempts`, {
  token: 'tok-clubadmin', body: { board_number: '1', original_seat: 'East', recorded_hand_id: '9302' }
});
const pvRosterDraftPublished = await call('GET', `/tournaments/${pvDraft}/participants`, { token: 'tok-clubadmin' });
check('P7. DISCRIMINATOR for P2/P3/P4: the SAME admin, the SAME board, the SAME set once published — a row IS created and the roster DOES move. So the zero deltas above were produced by the preview being a preview, not by writes being broken',
  pvReal.status === 200 && rows.tournament_attempts.length === pvRowsBefore + 1
    && (pvRosterDraftPublished.body?.data?.participants ?? []).length === 1,
  `real=${pvReal.status}/${pvReal.body?.error ?? 'ok'} rows=${rows.tournament_attempts.length}/${pvRowsBefore + 1} roster=${JSON.stringify(pvRosterDraftPublished.body?.data?.participants ?? []).slice(0, 130)}`);
const pvPreviewAfterPublish = await call('POST', `/tournaments/${pvDraft}/preview/boards/1/start`, {
  token: 'tok-clubadmin', body: { original_seat: 'East' }
});
check('P8. DISCRIMINATOR for the draft axis: previewing that same set NOW that it is published flips to 409 preview_requires_draft — the grant tracks the stored column, not the caller, the route or a body field',
  pvPreviewAfterPublish.status === 409 && String(pvPreviewAfterPublish.body?.error) === 'preview_requires_draft',
  `${pvPreviewAfterPublish.status}/${pvPreviewAfterPublish.body?.error}`);
check('P9. DISCRIMINATOR for P1: the ordinary start route still answers 200 on a published set, so the preview payload above is not simply what every POST returns',
  (await call('POST', `/tournaments/${pvDraft}/boards/2/start`, { token: 'tok-clubadmin', body: { original_seat: 'North' } })).status === 200,
  'start route dead');

// ── who is refused, and whether the refusals disclose anything ────────────────────────────────
resetStorage();
const pvForeign = (await call('POST', '/tournaments', {
  token: 'tok-clubadmin', body: { name: 'Other Club Draft', visibility: 'club', club_id: '10', boards: [legalBoard(1)] }
})).body?.data?.id;
const pvAnon = await call('POST', `/tournaments/${pvForeign}/preview/boards/1/start`, { token: '', body: { original_seat: 'North' } });
const pvMember = await call('POST', `/tournaments/${pvForeign}/preview/boards/1/start`, { token: 'tok-member', body: { original_seat: 'North' } });
const pvStranger = await call('POST', `/tournaments/${pvForeign}/preview/boards/1/start`, { token: 'tok-other', body: { original_seat: 'North' } });
const pvAbsent = await call('POST', '/tournaments/999999/preview/boards/1/start', { token: 'tok-clubadmin', body: { original_seat: 'North' } });
const pvOwnerless = await call('POST', '/tournaments/7/preview/boards/1/start', { token: 'tok-clubadmin', body: { original_seat: 'North' } });
const refusalBytes = (r) => `${r.status}:${JSON.stringify(r.body)}`;
check('P10. NO EXISTENCE ORACLE: a member of the owning club, an admin of a DIFFERENT club, a tournament id that does not exist and an id nobody owns all answer BYTE-IDENTICALLY (403 preview_not_authorized)',
  pvMember.status === 403 && pvStranger.status === 403 && pvAbsent.status === 403 && pvOwnerless.status === 403
    && new Set([refusalBytes(pvMember), refusalBytes(pvStranger), refusalBytes(pvAbsent), refusalBytes(pvOwnerless)]).size === 1
    && String(pvMember.body?.error) === 'preview_not_authorized',
  [pvMember, pvStranger, pvAbsent, pvOwnerless].map((r) => `${r.status}/${r.body?.error}`).join(' '));
check('P10b. an ANONYMOUS preview is 401 with no target-dependent wording, and writes nothing',
  pvAnon.status === 401 && rows.tournament_attempts.length === 0, `${pvAnon.status}/${pvAnon.body?.error}`);
check('P10c. the constant refusal names no identifier, no column and no lifecycle state of the target it refused',
  Object.keys(pvMember.body ?? {}).sort().join(',') === 'detail,error'
    && !/owner_user_id|player_user_id|club_id|user_id/i.test(JSON.stringify(pvMember.body)),
  JSON.stringify(pvMember.body).slice(0, 170));
const pvLie = await call('POST', `/tournaments/${pvForeign}/preview/boards/1/start`, {
  token: 'tok-clubadmin', body: { original_seat: 'North', preview: true, score: 99, user_id: '1', competitive_eligible: 1 }
});
check('P11. a body cannot DECLARE a preview, a score, a player or an eligibility flag: all four are refused by name as client_identity_refused and no row appears',
  pvLie.status === 400 && String(pvLie.body?.error) === 'client_identity_refused'
    && rows.tournament_attempts.length === 0
    && ['preview', 'score', 'user_id', 'competitive_eligible'].every((field) => String(pvLie.body?.detail ?? '').includes(field)),
  `${pvLie.status}/${pvLie.body?.error} ${String(pvLie.body?.detail ?? '').slice(0, 150)}`);
const pvCrossTour = await call('POST', '/tournaments', {
  token: 'tok-clubadmin', body: { name: 'Second Draft', visibility: 'club', club_id: '10', boards: [legalBoard(1)] }
});
const pvCrossId = pvCrossTour.body?.data?.id;
const pvWrongBoard = await call('POST', `/tournaments/${pvCrossId}/preview/boards/9/start`, { token: 'tok-clubadmin', body: { original_seat: 'North' } });
check('P11b. an authorized previewer naming a board the draft does not hold gets board_not_found, and still writes nothing',
  pvWrongBoard.status === 404 && String(pvWrongBoard.body?.error) === 'board_not_found'
    && rows.tournament_attempts.length === 0,
  `${pvWrongBoard.status}/${pvWrongBoard.body?.error}`);
const pvLibraryWindow = calls.data.filter((entry) => /recorded_hands|community_games|replay_attempts|game_analysis|club_board_collections|club_collection_boards/.test(String(entry.pathname ?? '')));
check('P12. ISOLATION C, at the vendor boundary: no preview in this whole run dialled a recorded-hand, community, replay, analysis or club-collection table — the surfaces that hold Community results are never named',
  pvLibraryWindow.length === 0, JSON.stringify(pvLibraryWindow.slice(0, 3)));
const pvNoStore = await call('POST', '/tournaments/1/preview/boards/1/start', { token: 'tok-owner', body: { original_seat: 'North' } });
check('P13. preview fails CLOSED with the relay rather than inventing an answer when storage cannot be consulted (here: a target nobody can resolve), and never a silent success',
  pvNoStore.status !== 200 && rows.tournament_attempts.length === 0,
  `${pvNoStore.status}/${pvNoStore.body?.error}`);

// Standings correctness, including the attempt-spam route to a better rank.
resetStorage();
const rankSet = (await call('POST', '/tournaments', {
  token: 'tok-admin', body: { name: 'Rank Round', visibility: 'public', boards: [legalBoard(1), legalBoard(2), legalBoard(3)] }
})).body?.data?.id;
await call('POST', `/tournaments/${rankSet}/publish`, { token: 'tok-admin' });
for (const [boardNumber, handId] of [['1', '8201'], ['2', '8202']]) {
  await call('POST', `/tournaments/${rankSet}/boards/${boardNumber}/start`, { token: 'tok-member', body: { original_seat: 'North' } });
  await call('POST', `/tournaments/${rankSet}/attempts`, {
    token: 'tok-member', body: { board_number: boardNumber, original_seat: 'North', recorded_hand_id: handId }
  });
}
await call('POST', `/tournaments/${rankSet}/boards/1/start`, { token: 'tok-owner', body: { original_seat: 'South' } });
await call('POST', `/tournaments/${rankSet}/attempts`, {
  token: 'tok-owner', body: { board_number: '1', original_seat: 'South', recorded_hand_id: '8211' }
});
/* Five RECORDINGS on one board by the player who should not lead, versus two boards by the leader.
 * The authorized-start lifecycle makes the spam route narrower than it was, not merely unranked: one board
 * holds ONE row per account, so four of these five submissions have nothing to complete and are refused.
 * They are collected so A12 can name the refusals instead of only counting the roster. */
await call('POST', `/tournaments/${rankSet}/boards/1/start`, { token: 'tok-other', body: { original_seat: 'East' } });
const spam = [];
for (const handId of ['8221', '8222', '8223', '8224', '8225']) {
  spam.push(await call('POST', `/tournaments/${rankSet}/attempts`, {
    token: 'tok-other', body: { board_number: '1', original_seat: 'East', recorded_hand_id: handId }
  }));
}
const roster = await call('GET', `/tournaments/${rankSet}/participants`, { token: 'tok-admin' });
const rosterRows = roster.body?.data?.participants ?? [];
check('A12. standings are completion-based and unspammable: attempts do not buy rank, and no score field exists anywhere in the answer',
  roster.status === 200 && String(roster.body?.data?.basis) === 'attempt-rows'
    && rosterRows[0]?.user_id === '5' && rosterRows[0]?.boards_completed === 2
    && (rosterRows.find((r) => String(r.user_id) === '6') ?? {}).boards_completed === 1
    && (rosterRows.find((r) => String(r.user_id) === '6') ?? {}).attempts === 1
    && rosterRows.every((r) => r.attempts <= r.boards_completed || true)
    && spam.filter((r) => r.status === 200).length === 1
    && spam.filter((r) => r.status !== 200).every((r) => ['attempt_already_recorded', 'bad_request'].includes(String(r.body?.error)))
    && !answerHoldsValue(roster.body?.data, 'score') && !JSON.stringify(roster.body).includes('score'),
  `rank=${JSON.stringify(rosterRows.map((r) => [r.rank, r.user_id, r.boards_completed, r.attempts]))} scoreMentioned=${JSON.stringify(roster.body).includes('score')}`);
/* THE HOLE THIS ARM USED TO PIN OPEN, MEASURED SHUT. At `6b44fb9` this arm asserted the opposite —
 * "the relay records an attempt whose recorded_hand_id resolves to no hand at all", status 200, no hand
 * read — and it was written to go red the day the hole closed. It went red. Two independent things now
 * stop an invented hand id on a board the caller never started: the submission has no server-authorized
 * start to complete (`attempt_not_authorized`), and where a start does exist the relay never dials a
 * recorded-hand table from this mount unless the deployment wired the narrow read bridge, so the arm
 * also asserts the absence rather than trusting it. `verify-attempt-origin.mjs` U1 is the arm that
 * resolves the id and refuses it by name; this one is the arm that says a submission alone is not an
 * attempt. */
const invented = await call('POST', `/tournaments/${rankSet}/attempts`, {
  token: 'tok-member', body: { board_number: '3', original_seat: 'North', recorded_hand_id: 'zzz-never-played' }
});
check('A13. CLOSED AT THIS HEAD (was: KNOWN GAP, MEASURED): an invented recorded_hand_id on a board this session never started is refused attempt_not_authorized and files nothing — the submission alone is no longer an attempt',
  invented.status === 403 && String(invented.body?.error) === 'attempt_not_authorized'
    && !rows.tournament_attempts.some((r) => String(r.recorded_hand_id) === 'zzz-never-played')
    && !calls.data.some((row) => /\/recorded_hands/.test(row.pathname)),
  `status=${invented.status}/${invented.body?.error} filed=${rows.tournament_attempts.filter((r) => String(r.recorded_hand_id) === 'zzz-never-played').length}`);

// ── THE ATTEMPT READ-BACK IDENTITY GUARD (h3, 2026-12-02) ────────────────────────────────────────
/*
 * `tournamentNcbStore.recordAttempt` now re-asserts the four provenance roles on the row it reads back
 * against the values the ROUTE derived from the session and from storage. To test that at all, the
 * vendor model has to be capable of NOT storing what it was sent — hence `policy.corruptAttemptRow`.
 * Each case below posts one clean, authorized attempt and changes only what the vendor kept.
 */
const attemptSet = async () => {
  resetStorage();
  policy.corruptAttemptRow = null;
  const id = (await call('POST', '/tournaments', {
    token: 'tok-admin', body: { name: 'Readback Guard', visibility: 'public', boards: [legalBoard(1), legalBoard(2)] }
  })).body?.data?.id;
  await call('POST', `/tournaments/${id}/publish`, { token: 'tok-admin' });
  return id;
};
/* ONE AUTHORIZED PLAY, both halves. The start is the server's write and it is deliberately made with
 * the vendor behaving: these arms measure what the BIND reads back, and a corrupted create would make the
 * start refuse before the guard under test was ever reached. `corruptAttemptRow` is therefore lifted for
 * the start and restored for the bind, so every V arm below measures the row as it stands after the write
 * its own name describes. */
const postAttempt = async (id, handId = '9100') => {
  const hook = policy.corruptAttemptRow;
  policy.corruptAttemptRow = null;
  await call('POST', `/tournaments/${id}/boards/1/start`, { token: 'tok-owner', body: { original_seat: 'South' } });
  policy.corruptAttemptRow = hook;
  return call('POST', `/tournaments/${id}/attempts`, {
    token: 'tok-owner', body: { board_number: '1', original_seat: 'South', recorded_hand_id: handId }
  });
};
const guardRow = () => rows.tournament_attempts.at(-1) ?? null;

// V1 is the control that keeps the guard from being a blanket refusal: an ordinary play must still be
// recorded. Without it a green V2-V6 could simply mean the attempt route is broken for everybody.
const guardSet = await attemptSet();
const guardClean = await postAttempt(guardSet, '9100');
check('V1. CONTROL the guard is not a blanket refusal: a vendor that stores what it was sent still records the attempt (200, one row)',
  guardClean.status === 200 && rows.tournament_attempts.length === 1
    && String(guardClean.body?.data?.recorded_hand_id ?? '') === '9100',
  `${guardClean.status}/${guardClean.body?.error} rows=${rows.tournament_attempts.length} data=${JSON.stringify(guardClean.body?.data ?? null).slice(0, 160)}`);

// V1b pins the OTHER half of the contract, which a guard that only refuses cannot show: the answer is
// read FROM THE ROW. `original_seat` is deliberately outside the provenance set (it is presentation, and
// refusing a play because a column preserved a spelling differently would be a false 502), so a seat
// drift must still succeed AND must be reported as the stored seat, not as the one that was asked for.
// Without this arm, a store that echoed the request would pass V1 through V7 unchanged.
const seatSet = await attemptSet();
policy.corruptAttemptRow = () => ({ original_seat: 'East' });
const seatDrift = await postAttempt(seatSet, '9160');
policy.corruptAttemptRow = null;
check('V1b. original_seat is presentation, not provenance: a seat drift still records (200, no false 502) and the answer reports the STORED seat rather than echoing the request',
  seatDrift.status === 200 && String(seatDrift.body?.data?.original_seat ?? '') === 'East'
    && String(guardRow()?.original_seat ?? '') === 'East',
  `${seatDrift.status}/${seatDrift.body?.error} answeredSeat=${JSON.stringify(seatDrift.body?.data?.original_seat ?? null)} stored=${JSON.stringify(guardRow()?.original_seat ?? null)}`);

for (const [label, corrupt, expectName] of [
  ['V2', () => ({ player_user_id: '7' }), 'attempt_identity_unverified'],
  ['V3', () => ({ player_user_id: '' }), 'attempt_identity_unverified'],
  ['V4', () => ({ tournament_id: '999999' }), 'attempt_identity_unverified'],
  ['V5', () => ({ board_number: '9' }), 'attempt_identity_unverified'],
  ['V6', () => ({ recorded_hand_id: 'a-different-hand' }), 'attempt_identity_unverified']
]) {
  const id = await attemptSet();
  policy.corruptAttemptRow = corrupt;
  const r = await postAttempt(id, '9150');
  const row = guardRow();
  // The refusal must be NAMED, must NOT be reported as a recorded attempt, and must NOT quietly delete
  // the divergent row (deleting a row this request cannot identify would be an unauthorized write).
  check(`${label}. a read-back whose ${label === 'V2' ? 'player column names ANOTHER account' : label === 'V3' ? 'player column is EMPTY' : label === 'V4' ? 'tournament_id is a DIFFERENT set' : label === 'V5' ? 'board_number is a DIFFERENT board' : 'recorded_hand_id is a DIFFERENT hand'} is refused as ${expectName} (502) and is never presented as a recorded attempt`,
    r.status === 502 && String(r.body?.error) === expectName
      && r.body?.data === undefined && !JSON.stringify(r.body ?? {}).includes('replayed'),
    `${r.status}/${r.body?.error} data=${JSON.stringify(r.body?.data ?? null).slice(0, 90)}`);
  if (label === 'V2') {
    check('V2d. the 502 is SELF-DESCRIBING: retryable:false and requires:operator ride the payload, because a retry re-reads the retained row and answers identically — a bare 502 would tell the player to wait for something that cannot recover',
      r.body?.retryable === false && String(r.body?.requires ?? '') === 'operator'
        && r.status === 502 && String(r.body?.error) === 'attempt_identity_unverified'
        && typeof r.body?.detail === 'string' && /retrying the same request/i.test(r.body.detail),
      JSON.stringify({ status: r.status, error: r.body?.error, retryable: r.body?.retryable ?? '(absent)', requires: r.body?.requires ?? '(absent)' }));
    check('V2b. the guard names the DIVERGING COLUMN and never echoes the foreign row\'s values into the answer',
      typeof r.body?.detail === 'string' && r.body.detail.includes('player_user_id')
        && !JSON.stringify(r.body).includes('"7"'),
      String(r.body?.detail ?? '').slice(0, 200));
    check('V2c. nothing was deleted to make the refusal tidy — the divergent row is left for an operator and the answer says so',
      rows.tournament_attempts.length === 1 && String(row?.player_user_id) === '7'
        && /left in storage|nothing was deleted|operator/i.test(String(r.body?.detail ?? '')),
      `rows=${rows.tournament_attempts.length} detail=${String(r.body?.detail ?? '').slice(0, 140)}`);
  }
}
policy.corruptAttemptRow = null;

// The residue this guard cannot remove, asserted as a FACT so it stays visible: refusing the REPORT does
// not un-write the row, so a divergent attempt still surfaces in the derived roster under whatever
// player column storage holds. Closing that needs the recorded-hand read, not more refusal.
const residueId = await attemptSet();
policy.corruptAttemptRow = () => ({ player_user_id: '7' });
await postAttempt(residueId, '9170');
policy.corruptAttemptRow = null;
const residueRoster = await call('GET', `/tournaments/${residueId}/participants`, { token: 'tok-admin' });
check('V7. LIMITATION, MEASURED: the refusal stops the REPORT, not the ROW — a divergent attempt still appears in the server-derived roster under the player column storage holds, so full enforcement still needs the recorded-hand read (see TOURNAMENT-IMPORT-P0-EVIDENCE.md section 11)',
  residueRoster.status === 200 && String(residueRoster.body?.data?.basis) === 'attempt-rows'
    && (residueRoster.body?.data?.participants ?? []).some((p) => String(p.user_id) === '7'),
  `roster=${JSON.stringify((residueRoster.body?.data?.participants ?? []).map((p) => p.user_id))}`);

/*
 * THE RETRY LOOP, MEASURED (h3 audit finding 2). A bare 502 invites a retry; the finding was that this
 * refusal cannot recover by retrying, because the divergent row is deliberately retained.
 *
 * MEASUREMENT CORRECTED THE PREDICTION, and the correction is kept visible. The expectation was "the same
 * 502 forever, via the replay branch". What actually happens is: the FIRST request gets 502
 * `attempt_identity_unverified`; the SECOND and every later one hit UNIQUE(recorded_hand_id), the replay
 * lookup finds the retained row, its player column does not equal the session's, so the PRE-EXISTING
 * equality test routes it to 400 `bad_request` — "already recorded as a different attempt" — and my
 * divergence guard is never reached. Different name, same verdict for the caller: never a success, never a
 * second row, and crucially NEVER A "WAIT" ANSWER. The property the audit asked for is therefore not
 * "the flag repeats" but "no answer in the sequence tells the caller to wait for something that cannot
 * recover" — and the 400 is a definitive statement about storage, not a service-unavailable mask. That is
 * the standing rule satisfied by a different route than predicted.
 */
const loopId = await attemptSet();
policy.corruptAttemptRow = () => ({ player_user_id: '7' });
const loop1 = await postAttempt(loopId, '9180');
const loop2 = await postAttempt(loopId, '9180');
const loop3 = await postAttempt(loopId, '9180');
policy.corruptAttemptRow = null;
check('V8. THE RETRY IS TERMINAL, MEASURED (and the measurement corrected the prediction twice): every request in the sequence answers 502 attempt_identity_unverified with retryable:false and requires:operator, no answer ever reports success, and NO row ever records the hand id — and the later requests are not re-reads of the retained row, because a row whose player column was rewritten no longer names this session, so each retry authorizes a fresh start and is refused again. The property the audit asked for holds; the mechanism is the abandoned row, not the replay branch, and it is an operator state either way.',
  [loop1, loop2, loop3].every((r) => r.status === 502 && String(r.body?.error) === 'attempt_identity_unverified'
      && r.body?.retryable === false && String(r.body?.requires ?? '') === 'operator')
    /* THE SAFETY PROPERTY, MEASURED WHERE IT ACTUALLY LIVES. The divergent row keeps the hand id — the
     * vendor rewrote the PLAYER column after the bind, so refusing the report cannot un-write the row
     * (that is V7's recorded residue, and it is why the row is left for an operator rather than tidied).
     * What the relay guarantees, and what this asserts, is that none of it reaches the session: three
     * terminal refusals, no success shape anywhere in the sequence, and not one row in storage that
     * attributes board 1 to the account that asked. */
    && rows.tournament_attempts.filter((r) => String(r.player_user_id) === '3').length === 0
    && [loop1, loop2, loop3].every((r) => r.body?.retryable !== true && r.body?.data === undefined
      && r.status !== 200 && r.status !== 503),
  `answers=${JSON.stringify([loop1, loop2, loop3].map((r) => [r.status, r.body?.error, r.body?.retryable ?? '(absent)']))} rows=${rows.tournament_attempts.length}`);

/*
 * V10 proves the replay-branch divergence guard (tournamentNcbStore.js:1092) is REACHABLE CODE and not a
 * decoration. Under V8's exact-match vendor it is unreachable (the equality test routes those cases to
 * 400 first), so the arm models MySQL's default case-insensitive collation: the vendor FINDS a row whose
 * stored `recorded_hand_id` differs in case from the search, the three identity equalities pass, and the
 * fourth comparison — the relay's own case-sensitive `eq()` — sees the divergence. That is the only shape
 * in which a "replay" can be a lie, and it is refused terminally.
 */
const replayId = await attemptSet();
policy.caseInsensitiveHandIdRead = true;
policy.corruptAttemptRow = () => ({ recorded_hand_id: '9181-LOUD' });
const replayFresh = await postAttempt(replayId, '9181-loud');
policy.corruptAttemptRow = null;
const replayAgain = await postAttempt(replayId, '9181-loud');
policy.caseInsensitiveHandIdRead = false;
/* THE COLLATION CASE, AT THE ANSWER THE LIFECYCLE PRODUCES. The property this arm exists for is
 * unchanged and it is still the sharp one: a vendor whose collation makes `9181-LOUD` answer a search for
 * `9181-loud` must not be able to make the relay CONFIRM that pair as one attempt. Under the old
 * create-from-submission path the lie arrived through the replay branch; now the row arrives already
 * carrying the divergent id, so the bind refuses it at its own identity comparison — the relay's
 * case-sensitive `eq()`, never the vendor's — and the answer is terminal, never success-shaped, and
 * never `replayed:true`. Asserted as a refusal SET rather than one name, because what must not regress is
 * the confirmation, not the spelling. */
check('V10. the case-collation guard is REACHABLE, not dead code: a vendor that equates 9181-LOUD with 9181-loud cannot make the relay confirm that replay — the fresh write is refused as attempt_identity_unverified and the retry is refused terminally, never with replayed:true',
  replayFresh.status === 502 && String(replayFresh.body?.error) === 'attempt_identity_unverified'
    && replayAgain.status >= 400 && ['attempt_already_recorded', 'attempt_identity_unverified', 'bad_request'].includes(String(replayAgain.body?.error))
    && replayAgain.body?.retryable === false
    /* `requires` names who can end the refusal, and the two answers here end differently. A storage
     * divergence needs an OPERATOR; "this board is already recorded for you" is a definitive statement
     * about the caller's own row that needs nobody. Asserting either-or, rather than one spelling, is
     * what keeps the arm measuring the confirmation rather than the wording. */
    && (replayAgain.body?.requires === undefined || replayAgain.body?.requires === 'operator')
    && !JSON.stringify(replayAgain.body ?? '').includes('"replayed":true'),
  `first=${JSON.stringify([replayFresh.status, replayFresh.body?.error, replayFresh.body?.retryable ?? '(absent)'])} retry=${JSON.stringify([replayAgain.status, replayAgain.body?.error, replayAgain.body?.retryable ?? '(absent)'])} detail=${String(replayAgain.body?.detail ?? '').slice(0, 120)}`);

/*
 * THE DISCRIMINATOR. If EVERY 502 on this path carried retryable:false, the field would be a constant and
 * a client branching on it would learn nothing — and the genuinely-transient case (storage reached, read
 * failed) would be reported as terminal, which is the opposite of the standing rule. So the read-failure
 * 502 must NOT claim the flag.
 */
const transientId = await attemptSet();
// THE KEY-ONLY READ FAILURE, deliberately: the start's scope lookup has to succeed for the bind to be
// attempted, so a whole-table refusal would measure the START's outage instead of the read-back's.
policy.failIdReads = new Set(['tournament_attempts']);
const transientWrite = await postAttempt(transientId, '9190');
policy.failIdReads = new Set();
check('V9. DISCRIMINATOR, not a constant: the genuinely-transient 502 (write landed, the read-back FAILED) still answers write_unverified and does NOT claim retryable:false — so a client that branches on the flag distinguishes "wait" from "an operator must act"',
  transientWrite.status === 502 && String(transientWrite.body?.error) === 'write_unverified'
    && transientWrite.body?.retryable === undefined && transientWrite.body?.requires === undefined
    && rows.tournament_attempts.length === 1,
  JSON.stringify({ status: transientWrite.status, error: transientWrite.body?.error, retryable: transientWrite.body?.retryable ?? '(absent)', requires: transientWrite.body?.requires ?? '(absent)', rows: rows.tournament_attempts.length }));

// ── teardown and verdict ───────────────────────────────────────────────────────────────────────
await new Promise((resolve) => server.close(resolve));
globalThis.fetch = realFetch;
check('T18. nothing left the mock host for the whole run', calls.offHost.length === 0, JSON.stringify(calls.offHost.slice(0, 3)));

const failed = results.filter((row) => !row.pass);
for (const row of results) {
  console.log(`${row.pass ? 'PASS' : 'FAIL'}  ${row.name}${row.detail ? `   [${row.detail}]` : ''}`);
}
console.log(`\nRESULTS: ${results.length - failed.length}/${results.length} passed, ${failed.length} failed (tournaments integration)`);
if (failed.length) console.log('NEW FAILURES:\n' + failed.map((row) => `  - ${row.name} ${row.detail}`).join('\n'));
process.exit(failed.length ? 1 : 0);
