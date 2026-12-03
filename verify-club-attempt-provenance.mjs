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
 * H5..H10 (added at the h3 re-integration) pin the properties the CLUB side owes the recovery path,
 * measured rather than asserted:
 *   H5  absent and ownerless collections answer byte-identically, so a corrupt row is never
 *       distinguished from a missing one;
 *   H6  a foreign club's refusal names its reason without carrying any foreign identity;
 *   H7  an archived set of ANOTHER club is never reported as archived to an outsider — the
 *       retirement state of a rival club's content is not observable;
 *   H8  archive revokes PLAY for everyone, including the owning club's admin and a Super Admin,
 *       while leaving their LIST intact — the archive-to-publish authorization;
 *   H9  the measured residual: the attempts relay is an existence oracle over TOURNAMENTS today
 *       (404 absent vs 403 private-foreign), and neither answer speaks club vocabulary;
 *   H10 the closed set of refusal pairs both doors can emit, so an unlisted new refusal — the
 *       usual shape of an accidentally-added oracle — reddens this gate. Since 2026-12-03 it also
 *       demands its OWN coverage: the attempt door's ownership axis AND its draft/published status
 *       axis must both appear in the observed set, because a closed set over a set of probes that
 *       never reached a branch cannot make that branch safe.
 *
 *   node verify-club-attempt-provenance.mjs
 */
import express from 'express';
import assert from 'node:assert';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { createTournamentRouter } = require('./tournaments/tournamentAuthorization.js');
// The club door is exercised at its sanctioned seam: `authorizeClubOperation` is documented in
// clubs/clubAuthorization.js as "THE AUTHORITY DECISION — pure, no I/O. The router calls it after
// resolving the session and the membership; a test calls it directly with a fake identity and no
// database." Resolving session/membership from the STORE is what verify-clubs-gateway.mjs §24
// already measures over real HTTP (311 arms), so this gate does not re-rig it a second time.
const { authorizeClubOperation } = require('./clubs/clubAuthorization.js');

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
    // 55 exists but is PRIVATE and foreign. H9 needs it to tell an existence refusal apart from an
    // ownership refusal instead of guessing from the status code alone.
    if (String(id) === '55') return { id: '55', ownerId: 'someone-else', clubId: null, name: 'Hidden', visibility: 'private', status: 'published', boardCount: 1 };
    // 66 is the player's OWN set but in DRAFT: everything about it permits a play except the stored
    // status, so the publication guard is the ONLY thing refusing it. H10 needs this row because the
    // closed set must cover the status axis of the attempt door, not only its ownership axis.
    if (String(id) === '66') return { id: '66', ownerId: PLAYER, clubId: null, name: 'Mine draft', visibility: 'private', status: 'draft', boardCount: 1 };
    return null;
  },
  async readMembership() { return { status: null, clubId: null }; },
  async readClubStatus() { return { status: null, unknown: false }; },
  async readSuperAdmin() { return { isSuperAdmin: false, unknown: false }; },
  async getBoard({ tournamentId, boardNumber }) {
    if (String(boardNumber) !== '1') return null;
    if (!(String(tournamentId) === '77' || String(tournamentId) === '9' || String(tournamentId) === '66')) return null;
    // THE SHAPED ROW, not the stored one. `store.getBoard` in the shipped relay returns the record the
    // board validator consumes (`board_number`, `dealer`, `vulnerability`, `hands`), and the start route
    // RE-VALIDATES that on the way out — so a rig handing back raw column names would make every start
    // answer `invalid_board_record` and the H3 pair would measure a fixture defect instead of the door.
    // The deck is generated because the validator requires four seats of thirteen distinct cards.
    const suits = ['S', 'H', 'D', 'C'];
    const ranks = ['A', 'K', 'Q', 'J', 'T', '9', '8', '7', '6', '5', '4', '3', '2'];
    const deck = suits.flatMap((suit) => ranks.map((rank) => `${rank}${suit}`));
    const hand = (index) => deck.slice(index * 13, index * 13 + 13);
    return {
      id: `b-${tournamentId}`, board_number: '1', dealer: 'North', vulnerability: 'None',
      hands: { North: hand(0), East: hand(1), South: hand(2), West: hand(3) }, tags: null,
      tournament_id: String(tournamentId), row_id: `b-${tournamentId}`
    };
  },
  attempts: [],
  // The authorized starts this rig has been given, keyed exactly the way production's store keys the
  // row it writes: (tournament, board, session). The map is the RIG's copy of the durable row; in the
  // shipped relay the durable thing IS the attempt row, created by `startAttempt` with its provenance
  // columns filled from server-derived bytes.
  starts: new Map(),
  key({ tournamentId, boardNumber, userId }) { return `${tournamentId}|${boardNumber}|${userId}`; },
  async startAttempt({ tournamentId, boardNumber, userId, originalSeat }) {
    const key = this.key({ tournamentId, boardNumber, userId });
    if (this.starts.has(key)) return { id: this.starts.get(key).id, replayed: true };
    const row = { id: `s${this.starts.size + 1}`, tournament_id: String(tournamentId), board_number: String(boardNumber), user_id: userId, original_seat: originalSeat };
    this.starts.set(key, row);
    return row;
  },
  async listAttempts() { return { attempts: [], total: 0 }; },
  async recordAttempt({ tournamentId, boardNumber, recordedHandId, originalSeat, userId }) {
    // PRODUCTION'S RULE, MIRRORED: a submission may only complete a start the server wrote. This rig
    // used to file a row straight from the body, which is the behaviour the H3 limitation recorded —
    // and the reason it recorded it as a limitation rather than a design.
    const start = this.starts.get(this.key({ tournamentId, boardNumber, userId }));
    if (!start) return { error: 'attempt_not_authorized', detail: 'no server-authorized start', retryable: false };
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
  /* H3, CLOSED AT THIS HEAD — the arm that used to pin the hole open.
   * It read: "on an id+board COLLISION the relay cannot distinguish a club hand — the write is
   * ACCEPTED server-side, so the client-side attemptLibrary gate is the operative door", and it was
   * written to go RED the day the server-side door arrived. It went red. A submission can no longer
   * create an attempt row at all: the row is created by the SERVER at the authorized start, from the
   * session, the header row, the board row and a fingerprint of the stored deal, so a club hand named
   * against a same-numbered tournament has nothing to complete and is refused by name. Note what this
   * arm does and does not prove. It proves the ORIGIN door (no server start, no attempt). The
   * recording's own ownership is a separate, narrower read — see U1/U2/U3a of
   * `verify-attempt-origin.mjs` — and per owner ruling U-2 that read is an ownership check, never the
   * origin proof. The client-side `attemptLibrary` guard is now belt-and-braces, not the door.
   */
  check('H3. CLOSED (was: LIMITATION, measured): on an id+board COLLISION the submission is refused attempt_not_authorized and NO row is written — an attempt exists only where the server authorized a start', () => {
    assert.strictEqual(collide.status, 403, `status=${collide.status} body=${JSON.stringify(collide.body)}`);
    assert.strictEqual(collide.body.error, 'attempt_not_authorized', JSON.stringify(collide.body));
    assert.strictEqual(store.attempts.length, 0, JSON.stringify(store.attempts));
    assert.strictEqual(store.starts.size, 0, 'a submission must not be able to open an authorization');
  });
  // THE DISCRIMINATOR, so H3 cannot pass on a dead write path: the SAME caller, the SAME colliding set,
  // after the server authorized the play. A row appears, and it appears because of the start.
  const started = await post('/tournaments/9/boards/1/start', { original_seat: 'North' });
  const afterStart = await post('/tournaments/9/attempts', { board_number: '1', original_seat: 'North', recorded_hand_id: '902' });
  check('H3b. CONTROL: once the server has authorized the start on the same colliding set, the same submission is accepted and one row exists — so the refusal above was the missing authorization, not a broken write path', () => {
    assert.strictEqual(started.status, 200, JSON.stringify(started.body));
    assert.strictEqual(afterStart.status, 200, JSON.stringify(afterStart.body));
    assert.strictEqual(store.attempts.length, 1, JSON.stringify(store.attempts));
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

  // ── H5..H10: what the CLUB door owes the recovery path (added at the h3 re-integration) ──
  // Every refusal this gate can produce, collected so H10 closes the set instead of sampling it.
  const doorAnswers = [];
  const note = (label, r) => { doorAnswers.push({ label, key: `${r.status}:${r.status < 300 ? 'accepted' : r.body?.error}` }); return r; };
  [miss, miss2, board, collide, lying].forEach((r, i) => note(['H1', 'H1b', 'H2', 'H3', 'H4'][i], r));

  // The club authority, at its documented pure seam. Fixtures: a plain member of club A, an admin
  // of club A, and a Super Admin, each addressing collection ids through `ownerClubId` as the
  // ROUTER resolves it — from the STORE row, never from the request.
  const member = { id: PLAYER, role: 'member' };
  const inA = { clubId: 'A', role: 'member' };
  const adminA = { clubId: 'A', role: 'club_admin' };
  const clubCall = (over) => authorizeClubOperation({
    op: 'startClubBoard', session: member, membership: inA, targetClubStatus: 'active', ...over
  });

  // H5 — absent and ownerless are ONE answer. A row that exists but names no owning club is a
  // storage defect; distinguishing it from a plain miss would hand a caller a data-integrity oracle
  // over another club's collections, so the route collapses both into 404 `collection_not_found`.
  const absent = clubCall({ ownerClubId: null, collectionStatus: null });
  const ownerless = clubCall({ ownerClubId: '', collectionStatus: 'published' });
  check('H5. club door: an absent collection and an ownerless one answer BYTE-IDENTICALLY (404 collection_not_found), so a corrupt row is never distinguishable from a missing one', () => {
    assert.strictEqual(absent.status, 404);
    assert.strictEqual(absent.body.error, 'collection_not_found');
    assert.deepStrictEqual({ status: ownerless.status, body: ownerless.body },
      { status: absent.status, body: absent.body },
      `ownerless=${JSON.stringify(ownerless)} absent=${JSON.stringify(absent)}`);
  });

  // H6 — the foreign refusal is honest about its REASON and silent about its SUBJECT. Naming the
  // reason is required ("another club" must never be reported as "not published yet"); carrying the
  // owning club's id or name would be a disclosure. Both halves are asserted on the raw bytes.
  const foreign = clubCall({ ownerClubId: 'B', collectionStatus: 'published' });
  check('H6. club door: a foreign collection is refused by its own name (other_club_board) and its bytes carry no foreign identity — no owner club id, no collection title', () => {
    assert.strictEqual(foreign.status, 403);
    assert.strictEqual(foreign.body.error, 'other_club_board');
    const wire = JSON.stringify(foreign.body);
    assert.ok(!wire.includes('"B"') && !/\bclubId\b|\bcollectionId\b|\bownerClubId\b/i.test(wire),
      `refusal leaks an identifier: ${wire}`);
    assert.ok(!/archived|published|draft/i.test(wire),
      `refusal discloses the collection's lifecycle state: ${wire}`);
    assert.ok(!('clubId' in foreign.body) && !('ownerClubId' in foreign.body) && !('collectionId' in foreign.body),
      `refusal carries an identifier field: ${wire}`);
  });

  // H7 — no archive-state oracle across clubs. `other_club_board` is answered BEFORE the status
  // check, so an outsider cannot learn that a rival club retired a set. This is the arm that makes
  // the archive lifecycle safe to publish without leaking club activity.
  const foreignArchived = clubCall({ ownerClubId: 'B', collectionStatus: 'archived' });
  check('H7. club door: an ARCHIVED set of ANOTHER club is answered other_club_board, never collection_archived — the ownership test runs before the status test, so retirement is not observable across clubs', () => {
    assert.deepStrictEqual({ status: foreignArchived.status, error: foreignArchived.body.error },
      { status: 403, error: 'other_club_board' }, JSON.stringify(foreignArchived));
    assert.notStrictEqual(foreignArchived.body.error, 'collection_archived');
    assert.ok(!JSON.stringify(foreignArchived.body).toLowerCase().includes('archived'));
  });

  // H8 — archive-to-publish authorization, preserved. Archive is a STATE, not a deletion: the owning
  // club's admin keeps the read that lets them list and restore, and loses only the two grants that
  // a publish decision is supposed to hold — putting a deal into play, and publishing. A Super Admin
  // gets no play grant either, which is what stops retirement being bypassable from the top.
  const listArchivedAdmin = authorizeClubOperation({ op: 'listCollectionBoards', session: member, membership: adminA, targetClubStatus: 'active', ownerClubId: 'A', collectionStatus: 'archived' });
  const playArchivedAdmin = authorizeClubOperation({ op: 'startClubBoard', session: member, membership: adminA, targetClubStatus: 'active', ownerClubId: 'A', collectionStatus: 'archived' });
  const playArchivedSuper = authorizeClubOperation({ op: 'startClubBoard', session: member, membership: adminA, targetClubStatus: 'active', ownerClubId: 'A', collectionStatus: 'archived', storeSuperAdmin: true });
  const playArchivedMember = clubCall({ ownerClubId: 'A', collectionStatus: 'archived' });
  const playPublishedAdmin = authorizeClubOperation({ op: 'startClubBoard', session: member, membership: adminA, targetClubStatus: 'active', ownerClubId: 'A', collectionStatus: 'published' });
  check('H8. club door: archive revokes PLAY for member, owning admin and Super Admin alike while keeping the admin LIST, so retirement is not bypassable from above and restore stays lossless', () => {
    assert.strictEqual(listArchivedAdmin.allow, true, JSON.stringify(listArchivedAdmin));
    for (const [who, d] of [['member', playArchivedMember], ['owning admin', playArchivedAdmin], ['super admin', playArchivedSuper]]) {
      assert.strictEqual(d.status, 403, `${who}: ${JSON.stringify(d)}`);
      assert.strictEqual(d.body.error, 'collection_archived', `${who}: ${JSON.stringify(d)}`);
    }
    assert.strictEqual(playPublishedAdmin.allow, true, 'a published set must still be playable — the archive arm would pass if play were dead outright');
  });

  // H9 — THE MEASURED RESIDUAL. On the attempts relay, an id that names no tournament is 404
  // tournament_not_found while a private foreign tournament is 403 owner_only: two different answers,
  // so the published relay distinguishes "does not exist" from "exists, not yours". Recorded as a
  // fact with the same discipline as H3, because it is a property of Agent B's surface, not C's, and
  // a change to it must show up here as a RED arm rather than as a silent behaviour shift. What IS
  // asserted as a requirement is the narrower club property: neither answer may speak club
  // vocabulary, because a provenance-aware refusal must come from the contract ask, not by accident.
  const hidden = note('H9a', await post('/tournaments/55/attempts', { board_number: '1', original_seat: 'North', recorded_hand_id: '910' }));
  // The status axis of the same door: the caller owns the row, the board exists, only `status` says draft.
  const draftAttempt = note('H9c', await post('/tournaments/66/attempts', { board_number: '1', original_seat: 'North', recorded_hand_id: '912' }));
  const rowsBefore9 = store.attempts.length;
  check('H9. RESIDUAL (measured, Agent B surface): the attempts relay distinguishes an absent tournament (404 tournament_not_found) from a private foreign one (403 owner_only), so it is an existence oracle over tournaments today — while neither answer, nor the absent-club-id answer, ever names a club', () => {
    assert.strictEqual(hidden.status, 403, `private foreign set: ${JSON.stringify(hidden)}`);
    assert.strictEqual(hidden.body.error, 'owner_only', JSON.stringify(hidden.body));
    assert.strictEqual(miss2.body.error, 'tournament_not_found', JSON.stringify(miss2.body));
    assert.strictEqual(store.attempts.length, rowsBefore9, 'the ownership refusal must write nothing');
    for (const r of [miss, miss2, board, hidden]) {
      assert.ok(!/club|collection/i.test(JSON.stringify(r.body)), `an id-dependent refusal spoke club vocabulary: ${JSON.stringify(r.body)}`);
    }
    // The one body that does use the word "club" is the closed-field refusal, and it is CONSTANT
    // copy — identical whatever id was sent — so it cannot be the discriminating answer:
    assert.strictEqual(lying.body.detail, 'Ownership, club scope and visibility are derived from the session and from storage by this route; unexpected or identity-bearing fields in the request (body.source) are refused rather than ignored.');
  });

  // H10 — the closed set. Every door answer this gate can produce must be one of the published
  // refusal pairs (or the one accepted write). An arm added here is cheap; a NEW refusal name on
  // either relay is what an accidentally-added oracle looks like from the outside, and it reddens.
  const ALLOWED_DOOR_ANSWERS = [
    '200:accepted', '201:accepted',
    '400:bad_request', '400:client_identity_refused', '400:invalid_board_number',
    '400:invalid_original_seat', '400:invalid_recorded_hand_id', '400:unknown_operation',
    '401:authentication_required', '403:owner_only', '403:not_tournament_owner',
    // The authorized-start refusal. It is 403 and not 404 because the missing thing is this session's
    // authorization on a set it demonstrably can reach — the route has already proved the tournament
    // and the board exist, and a 404 would claim the opposite.
    '403:attempt_not_authorized',
    '403:tournament_not_published', '404:tournament_not_found', '404:board_not_found'
  ];
  check('H10. closed set: every answer these probes produced is a published refusal pair (or the one accepted write) — a new name means a new oracle and reddens this arm', () => {
    const seen = [...new Set(doorAnswers.map((d) => d.key))].sort();
    const unexpected = seen.filter((k) => !ALLOWED_DOOR_ANSWERS.includes(k));
    assert.deepStrictEqual(unexpected, [], `unlisted door answers: ${unexpected.join(', ')} (seen: ${seen.join(', ')})`);
    assert.ok(!seen.some((k) => /club|collection/i.test(k)), `a club-shaped refusal name appeared: ${seen.join(', ')}`);
    // The set must not be vacuous either: if no probe produced a refusal, this arm measured nothing.
    assert.ok(seen.length >= 4, `only ${seen.length} distinct door answers were observed: ${seen.join(', ')}`);
    /* COVERAGE (blind spot closed 2026-12-03, h9-final-ns): the closed set only means something if
     * the probes actually reached BOTH refusal axes of the attempt door. Before this line the rig had
     * no draft row, so the publication guard's refusal name was never produced by any probe and a
     * RENAMED guard — a new oracle-shaped name on the attempt door — passed this arm unnoticed while
     * the ownership rename was caught. Both names must now be observed, and the draft refusal must
     * still be the published pair, not a new name and not a write. */
    assert.ok(seen.includes('403:owner_only'), 'the ownership axis of the attempt door was never exercised');
    assert.ok(seen.includes('403:tournament_not_published'), 'the status axis of the attempt door was never exercised (draft probe did not reach the guard)');
    assert.strictEqual(draftAttempt.status, 403, `draft attempt answer: ${JSON.stringify(draftAttempt)}`);
    assert.strictEqual(draftAttempt.body.error, 'tournament_not_published', JSON.stringify(draftAttempt.body));
    // One row, and it is H3b's: the attempt the SERVER authorized. The draft refusal below must not
    // add to it — a second row means the publication guard is gone, not renamed.
    assert.strictEqual(store.attempts.length, 1, `the draft refusal must write nothing (rows: ${JSON.stringify(store.attempts.map((r) => r.recorded_hand_id))})`);
  });

  server.close();
  const failed = results.filter((r) => !r.pass);
  for (const r of results) console.log(`${r.pass ? 'PASS' : 'FAIL'}  ${r.name}${r.pass ? '' : `  [${r.note}]`}`);
  console.log(`\nRESULTS: ${results.length - failed.length} passed, ${failed.length} failed (club/attempt provenance at the HTTP boundary)`);
  process.exit(failed.length ? 1 : 0);
}
main().catch((e) => { console.error('PROBE CRASHED:', e); process.exit(2); });
