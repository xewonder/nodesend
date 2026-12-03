# ATTEMPT-PROVENANCE CONTRACT (AGENT C — published to Agent B and the integrator)

Status: binding for every branch that touches `tournament_attempts`, `App.jsx`'s
`writeTournamentAttempt`, `src/services/attemptRecovery.js` or the club board launch funnel.

> **2026-12-03, workstream B (`h5/prov-ns`, head `6c0f81e`) — §4's ask is SUPERSEDED on the server side,
> and §4a's refusal name was not the one that shipped.** This contract asked for either a recorded-hand
> read refused as `club_provenance_refused` (422) or a server-stamped source column. Owner ruling U-2
> settled the question underneath both: neither is an origin proof, because a read of a client-authored
> table shows ownership and not provenance, and a column stamped at submission time still has a submission
> as its subject. What the relay now does is make the **authorized start** the subject: the play route
> writes the attempt row and its provenance before any recording is named, and a submission can only
> complete it. The shipped refusal names are `attempt_not_authorized`, `recorded_hand_unverified`,
> `recorded_hand_scope_mismatch`, `attempt_already_recorded`, `board_deal_changed`,
> `provenance_bridge_unavailable` and `provenance_storage_unconfigured` — all registered NodeSend-only, so
> no published client contract claims a Greta translation that does not exist. **Everything this contract
> requires of the §4a refusal still holds and was carried over deliberately**: one name for absent,
> foreign and unattributable so the route adds no existence oracle (arm U2 asserts byte-identity), no
> change to the archive lifecycle, and no new table role. §5's `automatic:false` rule for single-sided
> server naming is untouched. See `TOURNAMENT-ATTEMPT-PROVENANCE.md` §7 and
> `reports/h11-prov/TOURNAMENT-PROVENANCE-SCHEMA-FINAL.md`; the club-side arms H1–H10 of
> `verify-club-attempt-provenance.mjs` still pass, and **H3 — which recorded the collision as an accepted
> write — is now an executed refusal with H3b as its control.**
Base: NodeSend published main = `12b1095e91797a8bfb95b8fe9fadf219fa59f010`, merged into this
branch as `h3/club-ns` (`merge-base --is-ancestor 12b1095 HEAD` is TRUE; `pub/main...HEAD` =
0 behind / 7 ahead). Earlier base `f162df1` (this branch rebased `bd814f7` → `922d61f` onto it)
remains an ancestor and is now carried inside `12b1095`. Frontend owner: Greta candidate
`42b7ec3` + the recovery fix `c18bcb3` on `h2/club-fe` (`h2-c-clubs`).

The merge brought in `verify-capability-relay.mjs` (37/37) and 89 lines of `bridge.js`; it touched
NO file under `clubs/`, `tournaments/` or `ncb/`. `bridge.js` and the golden fixtures were
byte-compared against `12b1095` after the merge, and the clubs suite still answers 311/0 on the
merged head, so the System AI fail-closed chain and the read-only capability-relay guard both
survived re-integration intact.

## 1. The canonical definer

THE FILE THAT DEFINES THE CONTRACT IS THE FRONTEND SERVICE:
`src/services/tournamentRecording.js` → exported pure function `attemptLibrary({ board })`.
`src/App.jsx` and `src/services/attemptRecovery.js` are CONSUMERS. Any branch (including B's)
must not re-implement the decision inline; it must call `attemptLibrary`, directly or through
`App.writeTournamentAttempt`. If B's `tournamentRecording.js`/`App.jsx` rebase conflicts erase
`attemptLibrary` or the `source` stamping, the club-isolation regression re-appears — that is the
B↔C hazard agent G recorded (`bm-b-tourn` had zero club awareness at head `1858-1870`).

MEASURED AT h3, AND SHARPER THAN THAT NOTE: published Greta main `0eef1de` contains **no
`attemptLibrary` at all** (`git grep -n "export function attemptLibrary" 0eef1de` → no match, while
`c18bcb3` → `src/services/tournamentRecording.js:606`). The whole definer, the `source` stamping and
the recovery path exist ONLY on `h2/club-fe`. So this is not a "keep my version on conflict" case —
taking main's `tournamentRecording.js`/`App.jsx`/`attemptRecovery.js` deletes the guard outright and
silently restores the defect. B must merge FROM `c18bcb3`, never overwrite it, and the integrator
must re-run `verifyClubRecoveryProvenanceE2E.mjs` and `verifyClubPublishingLifecycle.mjs` after the
merge, not before.

The definer is FOUR-VALUED (`none | club | tournament | unknown`), verified verbatim at
`c18bcb3:src/services/tournamentRecording.js:606-612`. `unknown` is the load-bearing fail-safe: a
source-less block is the exact shape of both a legacy tournament row and a row the pre-fix club
defect misfiled, so it must refuse rather than default. A TWO-VALUED copy of this function anywhere
(including one arriving on a tournaments branch cut before the fix) is stale — the four-valued one
wins.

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

## 4a. The measured refusal surface (h3, `verify-club-attempt-provenance.mjs` 11/11)

Every shape below was MEASURED over a real mounted router / the pure authority seam, not read out
of a source regex. Each is pinned by an arm, and each arm was proved to be able to fail by
`node club-provenance-plants.mjs` (6 plants, 6 reddened their named arm, 0 escaped, both product
files restored byte-identically, 11/11 after restore).

Tournament attempts relay (`POST /tournaments/:id/attempts`), as published:

| request | answer |
|---|---|
| id names no tournament | `404 tournament_not_found` |
| id is club-shaped / non-numeric | `404 tournament_not_found` — byte-identical to the row above |
| board number outside the set | `404 board_not_found` |
| private tournament belonging to another account | `403 owner_only` |
| body carries `source` | `400 client_identity_refused`, constant copy, zero rows |
| id+board COLLISION with a club hand | **ACCEPTED** (H3) — the limitation, not the design |

Club board door (`authorizeClubOperation`, the store-derived owner decides, never the request):

| case | answer |
|---|---|
| collection absent | `404 collection_not_found` |
| collection row exists but owns no club | `404 collection_not_found` — BYTE-IDENTICAL to absent |
| collection belongs to another club | `403 other_club_board`, no club id and no lifecycle state in the body |
| another club's ARCHIVED collection | `403 other_club_board` — retirement is NOT observable across clubs |
| own club's archived collection, play | `403 collection_archived` for member, owning admin AND Super Admin |
| own club's archived collection, list | ALLOWED for the owning admin (archive is a state, not a deletion) |

WHAT THIS DOES NOT CLAIM: there is no server-side club/tournament separation. The relay still
cannot see `recorded_hands`, so §4's ask stands, and until it lands the honest wording is
**"app-side separation proven, server-side pending DDL/guard"** — never "the server refuses club
plays". The published relay is also an existence oracle over TOURNAMENTS (404 absent vs 403
private-foreign differ); that oracle is on the tournaments surface and is pinned as H9 so a change
is noticed. Nothing on either door is permitted to answer a club-shaped question: H10 closes the
set of emitted refusal names precisely so a future "is this a club hand?" refusal cannot be added
by accident as a leak instead of by contract as a guard.

ASK FOR AGENT B (the relay half of the collision): when `POST /tournaments/:id/attempts` gains the
recorded-hand read, the refusal must (i) use the published name `club_provenance_refused` at 422,
(ii) be added to `TOURNAMENT_STORE_ERROR_STATUS`, (iii) answer BYTE-IDENTICALLY whether the hand is
foreign, ownerless or absent — no existence oracle from the new read, and (iv) leave the archive
lifecycle of §6 untouched. When it lands, H3 reddens: that is the intended signal, and H3 must then
be re-aimed at the refusal rather than deleted.

## 4b. Verification commands (offline, loopback fakes only)

```
node verify-club-attempt-provenance.mjs   # 11 passed, 0 failed
node club-provenance-plants.mjs           # 6 plants reddened, 0 escaped, restore byte-identical
node verify-clubs-gateway.mjs             # 311 passed, 0 failed
```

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
(NodeSend `verify-clubs-gateway.mjs` §24 + `club-mutation-plants.mjs`, green on the h3 merged head
`HEAD` of `h3/club-ns`: 311 passed / 0 failed, 4 plants all reddened their arm, restore
byte-identical, 311/0 after restore), and at the authority seam by H8 of
`verify-club-attempt-provenance.mjs` (plant P4).
