# AGENT C — club publishing cycle, evidence (2026-12-01)

## Bases (measured, not assumed)

| Tier | Clone / branch | Base SHA | Why this base |
|---|---|---|---|
| Server (NodeSend) | `C:\Users\denis\Github\bm-c-ns` · `c/club-ns` | `c3ba837` (branch `overnight/nodesend-backend`) | Strict descendant of BOTH the stated published baseline `6455607` and of `origin/main` `35ac9b2` (17 commits), and it is the only candidate containing the whole club relay (`clubs/clubAuthorization.js`, `clubNcbStore.js`, `clubSchema.js`, `clubBoardValidator.js`) plus `1ee2bf3` roster-name resolution. Verified: `git merge-base --is-ancestor 1ee2bf3 c3ba837` → true; `35ac9b2..c3ba837` touches `clubs/` and `ncb/` in **zero** files. |
| Frontend (Greta) | `C:\Users\denis\Github\bm-c-clubs` · `c/club-fe` | `659be35` (published main) | The published main **already contains** the entire club frontend line: `git merge-base 659be35 0e1b36c` = `0e1b36c`, i.e. the most advanced club branch (`release/club-member-names-fe02e8b`, 2026-11-22) is an ancestor of `659be35`. `greta-clubs-prep` head `4ba37a3` (2026-11-17) is on a divergent older line whose `server/club*` gateway was superseded by NodeSend's `clubs/`. So `659be35` is both the newest and the most advanced real base. |

Rejected bases: `ns-release-6455607` @ `1ee2bf3` (16 commits behind `c3ba837`), `NodeSend` @ `6455607` (protected, dirty, published baseline only), `greta-clubs-prep` @ `4ba37a3` (older divergent club line), `BridgeMind-Greta` @ `9afffa1` (protected, on a review branch, does not even contain `659be35`).

## Baseline discrepancy (finding, for release ordering)

The order states NodeSend production = `f162df1`. **That object does not exist in any local clone**
(`git cat-file -t f162df1` → fatal, checked in `NodeSend`, `ns-release-6455607`, `bm-c-ns`). The local
`main` branches disagree: protected `NodeSend` has `origin/main` = `6455607`, while `ns-publish-prep`
and my clone resolve `origin/main` = **`35ac9b2`**, 17 commits ahead. No agent working from a clone of
the stale refs can verify against actual production. My candidate is safe either way because it
descends from both.

## Commands and results (all offline; no live NCB was contacted)

```
node verify-clubs-gateway.mjs            RESULTS: 311 passed, 0 failed      (base: 287/0)
node club-mutation-plants.mjs            M1 M2 M3 M4 all REDDENED; 311/0 after restore
node verify-tournaments-gateway.mjs      RESULTS: 221 passed, 0 failed
node verify-tournaments-integration.mjs  RESULTS: 24/24 passed, 0 failed
node verify-ncb-gateway.mjs              RESULTS: 132 passed, 0 failed
node verify-trickster-gateway.mjs        RESULTS: 21/21 passed, 0 failed
```
```
node scripts/verifyClubPublishingLifecycle.mjs  RESULTS: 38 passed, 0 failed   (new gate)
node scripts/verifyClubStage1.mjs               47/47
node scripts/verifyClubUiRender.mjs             27/27
node scripts/verifyClubProductionRepairs.mjs    28/28
node scripts/verifyClubAdminAccess.mjs          18/18
node scripts/verifyClubDiscoveryLoading.mjs     10/10
node scripts/verifyClubMemberDisplayNames.mjs   46/46
node scripts/verifyAttemptRecordingModel.mjs    106/106
node scripts/verifyReplayHandIdentityHcp.mjs    33/33
node scripts/verifyEngineMetadata.mjs           34/34
node scripts/verifySuitColors.mjs               76/76
node scripts/verifyTournamentRecording.mjs      40/40 (incl. its own negative plants)
node scripts/verifyTournamentAttemptLinking.mjs 14/14
node scripts/verifyTournamentIdentity.mjs       39/39
node scripts/verifyBundledTournaments.mjs       32/32
node scripts/verifyTournamentEndToEnd.mjs       15/15
DEPLOYED_REV=8d7af0a… node scripts/verifyWhatsNew.mjs  74/74
npm run build                                   built in 8.83s, 0 errors
```

## What was implemented vs pre-existing

**Pre-existing (verified, not rewritten):** the five-table service-account store, the R1–R4 authority
model, the import→verify→publish recipe with its process-bound proof, board-start as a read, the
non-approved-membership collapse (2Q), the anonymous club-options throttle, the account directory, and
the whole client contract/service/component stack. Nothing here duplicates `1b3759b`'s gateway block —
all five club tables were already in `AUTHORITY_TABLES`, and this cycle added none.

**New (server):** `archived` collection status (`clubSchema.COLLECTION_STATUSES`),
`POST /clubs/collections/:id/archive` and `/restore`, a read `board_count` on both collection lists
(`null` when unreadable, never `0`), a named `collection_archived` refusal on the two member routes,
status validation before any write, ownership re-checked on **every** transition, and the fix of a real
fail-open: any non-publish status used to **add** the collection to the verified set, so
archive-then-publish skipped the board read-back (plant M1).

**New (frontend):** the same trio in the contract plus `archiveCollection`/`restoreCollection`, the
withdraw/restore controls and translated copy (EN+EL), `board_count` rendering that cannot print a
false zero, and — the real defect — club boards and tournament boards are no longer the same number:
the launch stamps a `source`, `attemptLibrary()` routes the attempt write, and resume/next-board go
back through the club endpoints instead of querying `tournaments` with a collection id.

**Deliberately withheld:** the shipped default stays paused (`CLUB_BOARD_PUBLISHING_UI_ENABLED` false;
`VITE_CLUB_BOARD_PUBLISHING=live` runs the lifecycle locally) because §2 of the proposal is unapplied;
and member activity is **not** faked — it needs a table the design refuses.

## Schema gap (exact)

`club_collection_boards` carries **two single-column UNIQUEs** — `UNIQUE(collection_id)` and
`UNIQUE(board_number)` — while the contract addresses a board by the **pair**
`(collection_id, board_number)`. Consequences: at most one board per collection, and no second club may
store a board numbered "1", so every realistic import fails closed (`import_incomplete` /
`import_unverified`) and publish is refused. Fix = one composite `UNIQUE(collection_id, board_number)`,
added before the two single uniques are dropped, with the index names read from the vendor catalogue.
Full DDL, pre-flight duplicate query, RLS/gateway treatment, ordering, compatibility and rollback:
**`C:\Users\denis\Github\bm-c-ns\docs\CLUB-MIGRATION-PROPOSAL.md`** (§2 board unique, §3 status column
type, §4 what needs no migration, §5 optional `club_board_attempts` for member activity).

Nothing was applied, pushed, deployed or migrated; the protected checkouts are byte-identical to how
they were found (`NodeSend` 15 dirty entries, `BridgeMind-Greta` on `review/bridgemind-2026-11-09`).
