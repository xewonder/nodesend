# ATTEMPT-PROVENANCE CONTRACT (AGENT C — published to Agent B and the integrator)

Status: binding for every branch that touches `tournament_attempts`, `App.jsx`'s
`writeTournamentAttempt`, `src/services/attemptRecovery.js` or the club board launch funnel.
Base: NodeSend `origin/main` = `f162df1` (this branch rebased `bd814f7` → `922d61f` onto it;
`merge-base --is-ancestor f162df1 HEAD` is true, and `f162df1..HEAD` touches NO file under
`ncb/`, `tournaments/` or `bridge.js` except via the rebase merge itself).
Frontend owner: Greta candidate `42b7ec3` + the recovery fix on `h2/club-fe` (`h2-c-clubs`).

## 1. The canonical definer

THE FILE THAT DEFINES THE CONTRACT IS THE FRONTEND SERVICE:
`src/services/tournamentRecording.js` → exported pure function `attemptLibrary({ board })`.
`src/App.jsx` and `src/services/attemptRecovery.js` are CONSUMERS. Any branch (including B's)
must not re-implement the decision inline; it must call `attemptLibrary`, directly or through
`App.writeTournamentAttempt`. If B's `tournamentRecording.js`/`App.jsx` rebase conflicts erase
`attemptLibrary` or the `source` stamping, the club-isolation regression re-appears — that is the
B↔C hazard agent G recorded (`bm-b-tourn` had zero club awareness at head `1858-1870`).

## 2. `attemptLibrary()` semantics (post-fix, 2026-12-02)

Input: `{ board }` where `board.tournament` is a tournament metadata block (session link on a
live board, or a rebuild of a recovered snapshot via `attemptLinkMeta`).

Returns one of FOUR values:

| return        | when                                                        | caller must |
|---------------|-------------------------------------------------------------|-------------|
| `'none'`      | no block, or no `tournamentId`                              | write nothing |
| `'club'`      | `block.source === 'club'`                                   | write NOTHING to `tournament_attempts` — the recorded hand IS the club's record |
| `'tournament'`| `block.source === 'tournament'`                             | the ONLY value under which an attempt row may be written |
| `'unknown'`   | id present but `source` absent or not in the closed pair     | REFUSE the write, surface reason `provenance_unknown`, route to reconciliation (§5) |

Permitted `source` values, closed pair: exactly the strings **`'club'`** and **`'tournament'`**.
Anything else — `undefined`, `null`, `'Club'`, numbers, objects — normalises to UNKNOWN
(`attemptRecovery.provenanceOf`, `tournamentSnapshotField`/`tournamentDisplayOf`). The PRE-FIX
behaviour "absent means tournament" is RETIRED: it was a guess, and rows the pre-fix club defect
wrote are source-less exactly like genuine legacy tournament rows, so the guess misfilesed club
plays under colliding ids (G's repro: collection 5 vs tournament 5).

## 3. Where provenance is carried (must survive all seven stations)

game initialisation (`buildTournamentBoard` stamp) → recorded-hand persistence
(`tournamentSnapshotField`, now includes `source` in `board_data.tournament`) → interrupted-game
recovery (`attemptRecovery.unlinkedFromHistoryRows`, items carry `source`, and club/unknown items
are `linkable:false` with a named `reason`) → history reconstruction (`recordedHandsService.mapRecordedRow`
passes the stored block verbatim) → result completion / retry / replay (`App.writeTournamentAttempt`
rebuilds meta ONLY through `attemptLinkMeta`, gates on `attemptLibrary(...) === 'tournament'`;
replays carry `tournamentDisplay` only, so they never satisfy the writer).

## 4. Trust model, stated plainly

The effective carrier today is the browser-written `board_data.tournament.source`, persisted at
commit time and READ BACK from the server during recovery. That is server-STORED, not
browser-asserted at recovery time, and the `POST /tournaments/:id/attempts` relay already refuses
ids that name no board in `tournament_boards` (`board_not_found`) — so a club id only reaches the
attempt table on a NUMERIC COLLISION with a real tournament board. THIS IS THE LIMITATION: a
tampered client can omit `source` at hand-save time, and the relay cannot currently disprove it —
`tournaments/tournamentSchema.js` deliberately admits only three table roles and forbids naming
`recorded_hands`/club tables in `tournaments/*.js`, so no server-side provenance cross-read exists
in this deployment.

SERVER-SIDE CONTRACT ASK (for the owner, not implemented here — no live NCB this cycle):
either (a) grant the tournament service account a read of `recorded_hands.board_data` and make
`POST /tournaments/:id/attempts` refuse with name **`club_provenance_refused`** (422, add to
`TOURNAMENT_STORE_ERROR_STATUS`) when the stored snapshot names `source:'club'`; or (b) add a
`source` column to `tournament_attempts` stamped server-side. Until one lands, `unknown` and
`club` refusal is enforced CLIENT-side by `attemptLibrary` + `verifyClubRecoveryProvenanceE2E`
arms, and the server's `board_not_found` gate is the partial backstop. MEASURED, not asserted:
`verify-club-attempt-provenance.mjs` (5/5 over a real mounted router: refusals H1/H1b/H2, the
collision ACCEPTED today as H3, and H4 refuses a browser-asserted `source` in the body). This is
documented, not presented as trustworthy.

## 5. Legacy / unknown policy and reconciliation

* Rows written BEFORE provenance existed (and rows the club bug misfiled) read as `unknown`:
  never auto-linked, never defaulted to tournament. They remain visible on the board screen as
  "Saved · not linked" with the reconciliation copy.
* `attemptRecovery.reconcileLegacyProvenance({ snapshot, namesTournament, namesClub })`:
  named snapshot wins (automatic); a single-sided server naming resolves (RECOMMENDATION ONLY —
  `automatic:false`); both-or-neither is `ambiguous` → human step.
* Backfill (proposal only, nothing applied): rows ALREADY in `tournament_attempts` whose
  `tournament_id` matches no board in `tournament_boards`… those cannot exist (getBoard gate), so
  the audit is the collision case: attempt rows whose `recorded_hand_id` points at a hand whose
  `board_data.tournament` block is source-less while a same-numbered published collection owns
  that board number — DELETE the attempt row (the recorded hand stays; the club's record was
  never the attempt table). Run through the owner's NCB MCP, never from the app.

## 6. What stays fixed

archive→publish authorization (`publish_refused_unverified`, draft-only republish,
`collection_archived` refusals) is unchanged by this fix and is re-armed at the FE door
(`verifyClubPublishingLifecycle` L28b, `verifyClubRecoveryProvenanceE2E` E11) and at the HTTP door
(NodeSend `verify-clubs-gateway.mjs` §24 + `club-mutation-plants.mjs`, green on this rebased
head: 311 passed / 0 failed).
