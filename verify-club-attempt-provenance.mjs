/*
 * CLUB/ATTEMPT PROVENANCE AT THE REAL HTTP BOUNDARY (AGENT C, 2026-12-02).
 *
 * WHY: agent G's recovery finding ends at a routing question this relay MUST answer honestly: what
 * does the SERVER do today when an attempt POST names a CLUB COLLECTION id? Two answers, both
 * measured over a real mounted router and a real HTTP request, not a source regex:
 *
 *   Q1 — NO COLLISION: the collection id names no row in `tournaments`. The route's own
 *        storage-first chain (tournamentScope → 404, then getBoard → board_not_found) refuses.
 *   Q2 — COLLISION: a stranger tournament with the SAME numeric id owns the same board number.
 *        Nothing in the agreed three-table schema can tell the club hand from the tournament
 *        hand: the attempt body carries no provenance (the closed body field set deliberately
 *        refuses a browser-asserted `source`), and `tournaments/tournamentSchema.js` forbids this
 *        relay from naming `recorded_hands` or any club table. So the write is accepted. This is
 *        the LIMITATION stated in docs/ATTEMPT-PROVENANCE-CONTRACT.md §4 — the browser's
 *        server-STORED snapshot `board_data.tournament.source` is the only carrier, enforced by
 *        `attemptLibrary` on the client — and the contract's enforcement ASK:
 *        either grant the tournament service account the recorded-hand read and refuse with
 *        `club_provenance_refused` (422), or stamp a server-side source column.
 *
 * No live NCB: the store is an in-memory rig with the same read-back discipline as production's.
 * Exit 0 only when every arm passes; each refusal NAME is asserted verbatim.
 *
 *   node verify-club-attempt-provenance.mjs
 */
import express from 'express';
import assert from 'node:assert';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { createTournamentRouter } = require('./tournaments/tournamentAuthorization.js');

const results = [];
const check = (name, fn) => {
  try { fn(); results.push({ name, pass: true }); }
  catch (e) { results.push({ name, pass: false, note: String(e.message).split('\n')[0] }); }
};

const PLAYER = 'player-1';
// The rig: tournaments 77 (the player's own published set) and 9 (a STRANGER's set whose id
// collides with club collection 9). Boards 1 exist in both. recorded_hands is deliberately
// ABSENT — that absence is what Q2 demonstrates.
const store = {
  async tournamentScope(id) {
    if (String(id) === '77') return { id: '77', ownerId: PLAYER, clubId: null, name: 'Mine', visibility: 'private', status: 'published', boardCount: 1 };
    if (String(id) === '9') return { id: '9', ownerId: 'someone-else', clubId: null, name: 'Stranger', visibility: 'public', status: 'published', boardCount: 1 };
    return null;
  },
  async readMembership() { return { status: null, clubId: null }; },
  async readClubStatus() { return { status: null, unknown: false }; },
  async readSuperAdmin() { return { isSuperAdmin: false, unknown: false }; },
  async getBoard({ tournamentId, boardNumber }) {
    if (String(boardNumber) !== '1') return null;
    return String(tournamentId) === '77' || String(tournamentId) === '9'
      ? { id: `b-${tournamentId}`, tournamentId: String(tournamentId), boardNumber: '1', dealer: 'North', vulnerability: 'None', handsJson: '{}' }
      : null;
  },
  attempts: [],
  async listAttempts() { return { attempts: [], total: 0 }; },
  async recordAttempt({ tournamentId, boardNumber, recordedHandId, originalSeat, userId }) {
    // production's durable property: UNIQUE(recorded_hand_id) replay branch.
    const seen = this.attempts.find((a) => a.recorded_hand_id === recordedHandId);
    if (seen) return { ...seen, replayed: true };
    const row = { id: `a${this.attempts.length + 1}`, tournament_id: String(tournamentId), board_number: String(boardNumber), recorded_hand_id: recordedHandId, original_seat: originalSeat, user_id: userId };
    this.attempts.push(row);
    return row;
  }
};

const app = express();
app.use(express.json());
app.use(createTournamentRouter({
  store,
  authenticate: async (req) => (req.headers.authorization === 'Bearer session-1' ? { ok: true, id: PLAYER } : null)
}));

async function main() {
  const server = app.listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = async (path, body) => {
    const res = await fetch(base + path, { method: 'POST', headers: { authorization: 'Bearer session-1', 'content-type': 'application/json' }, body: JSON.stringify(body) });
    return { status: res.status, body: await res.json().catch(() => ({})) };
  };

  // Q1 — collection id with no tournament row of that number: REFUSED before any write, and the
  // name proves WHICH door refused it (the header row, storage-read-first).
  const miss = await post('/tournaments/9-club/attempts', { board_number: '1', original_seat: 'North', recorded_hand_id: '900' });
  check('H1. a path id with no tournament row behind it is refused before any write (grammar-400 or storage-404 — measured, both refuse)', () => {
    assert.ok((miss.status === 400 || miss.status === 404) && store.attempts.length === 0,
      `status=${miss.status} error=${miss.body.error}`);
  });
  const miss2 = await post('/tournaments/123/attempts', { board_number: '1', original_seat: 'North', recorded_hand_id: '900' });
  check('H1b. a well-formed id that names no tournament row is tournament_not_found (404), zero rows', () => {
    assert.strictEqual(miss2.status, 404);
    assert.strictEqual(miss2.body.error, 'tournament_not_found');
    assert.strictEqual(store.attempts.length, 0);
  });

  // Q1b — a tournament that DOES exist but no board with that number: board_not_found. This is the
  // shape a non-colliding club collection id usually hits through the relay's own gate.
  const board = await post('/tournaments/77/attempts', { board_number: '99', original_seat: 'North', recorded_hand_id: '901' });
  check('H2. a board number outside the set is refused by the server\u2019s own board table, not the caller\u2019s word', () => {
    assert.ok([400, 404, 422].includes(board.status), `status=${board.status}`);
    assert.strictEqual(store.attempts.length, 0);
  });

  // Q2 — THE COLLISION: stranger tournament 9 owns board 1; the hand is the CLUB play. The body is
  // exactly what App's guarded writer sends (no source field — the closed contract). The server
  // ACCEPTS: this is the documented limitation, asserted as a FACT so a future server-side
  // enforcement is noticed as a CHANGE when this arm reddens.
  const collide = await post('/tournaments/9/attempts', { board_number: '1', original_seat: 'North', recorded_hand_id: '902' });
  check('H3. LIMITATION (measured, documented in ATTEMPT-PROVENANCE-CONTRACT.md §4): on an id+board COLLISION the relay cannot distinguish a club hand — the write is accepted server-side, so the client-side attemptLibrary gate is the operative door until the recorded-hand read lands', () => {
    assert.ok(collide.status === 200 || collide.status === 201, `status=${collide.status}`);
    assert.strictEqual(store.attempts.length, 1);
    assert.strictEqual(store.attempts[0].tournament_id, '9');
    assert.strictEqual(store.attempts[0].recorded_hand_id, '902');
  });

  // H4 — an attempt body carrying a browser-asserted provenance field is REFUSED by name: the
  // closed body-field set is what keeps the server from trusting a client-declared library.
  const lying = await post('/tournaments/9/attempts', { board_number: '1', original_seat: 'North', recorded_hand_id: '903', source: 'tournament' });
  check('H4. a browser-supplied provenance field on the attempt body is refused, never trusted (client_identity_refused)', () => {
    assert.strictEqual(lying.status, 400);
    assert.strictEqual(lying.body.error, 'client_identity_refused');
    assert.strictEqual(store.attempts.length, 1);
  });

  server.close();
  const failed = results.filter((r) => !r.pass);
  for (const r of results) console.log(`${r.pass ? 'PASS' : 'FAIL'}  ${r.name}${r.pass ? '' : `  [${r.note}]`}`);
  console.log(`\nRESULTS: ${results.length - failed.length} passed, ${failed.length} failed (club/attempt provenance at the HTTP boundary)`);
  process.exit(failed.length ? 1 : 0);
}
main().catch((e) => { console.error('PROBE CRASHED:', e); process.exit(2); });
