# BRIDGEMIND — CONSOLIDATED MIGRATION PROPOSAL, FINAL (agent F)

**Baseline re-verified:** NodeSend `origin/main` = **`f162df1`** (`git -C NodeSend rev-parse origin/main`,
fetched from `https://github.com/xewonder/nodesend.git`). Ancestry **measured**, not assumed:
`merge-base --is-ancestor 35ac9b2 f162df1` → true (35ac9b2 is f162df1's **direct parent**, `%p` = `35ac9b2`);
`merge-base --is-ancestor 6455607 f162df1` → **true** (6455607 is an *ancestor*, 18 commits back — it is the
protected dirty checkout's local `main` ref, dirty=15, and never a merge target). So the earlier
"three-way ambiguity" is resolved: **`f162df1` is the tip and the authoritative integration baseline.**
`docs/CONSOLIDATED-MIGRATION-PROPOSAL.md` was written at `35ac9b2`; this file supersedes its ordering and
absorbs agents B, C and D. Where the two disagree, this file wins.

**What `f162df1` changed, measured by diff, not by commit message:** `git diff --stat 35ac9b2..f162df1` =
`bridge.js` +27/−1, `verify-session-quota.mjs` +144, `verify-system-ai-ownership.mjs` +728 (new).
**`ncb/gateway.js`, `tournaments/`, `clubs/` are byte-identical between the two** (diff over those paths
returns only `bridge.js`). Therefore every gateway/tournament/club citation in the earlier document
(`TOURNAMENT_TABLES :87`, the ban at `:165`, `dataGuard :1006-1012`, `CALLER_DELETE_BLOCKED :116/:1018`,
`CALLER_DELETE_OWNER_COLUMN :119/:1061`, `PLAYER_TABLE_WRITE_POLICY :148-149`, public-route refusal
`:1152-1157`, and the finding that the **only two `verbName ===` row checks in the file are both `delete`**)
holds **verbatim at `f162df1`** — re-checked by reading the shipped file at that revision, not by inference.
`bridge.js` citations **after line 3716 shift +26**: the `CONFIG_ABSENT` fall-through is `:3770` (was
`:3744`); System AI routes are `:3913/:3960/:3994/:4054`; the "NOT A SECURITY CLAIM ABOUT NCB" note is
`:3841`.

## 0. Two rules that govern every line below

1. **All DDL here is PROPOSAL-ONLY.** Nothing was applied. No migration, no `ALTER`, no index, no RLS
   change, no live NCB access of any kind — no reads, no schema queries, no permission probes. Execution
   belongs to ChatGPT/the owner through NCB MCP.
2. **Administrator-context SQL proves column shape at best, never end-user RLS isolation.** An admin
   session is by definition unconfined, so it cannot demonstrate that a player session sees only its own
   rows. For every item whose closing condition involves isolation, the required evidence is an
   **end-user-session read with two distinct accounts**. Until such a read exists the item is
   **NOT TESTED**, regardless of what admin SQL returns.

**Evidence labels used throughout:** `CONFIRMED-IN-CODE` = a citable shipped expression, re-read at
`f162df1` (or at a named candidate branch); `CONFIRMED-BY-EXECUTION` = an offline gate run in this review,
verdict read from **log content**; `ASSERTED` = repo prose recording somebody's earlier vendor observation,
not re-measurable from here; `DERIVED-BOUND` = inferred from a failure pattern, never from `SHOW CREATE TABLE`.
**Per the P9 lesson, no column width, index name or index set in this file is taken from a historical
import error or from `.env.example` prose and labelled confirmed.** `.env.example:440-441` already proved
that prose can contradict evidence on this exact table.

---

## 1. REQUIRED migrations (ordered, with the dependency each one waits on)

| # | Item | Kind | Depends on | Blocks |
|---|---|---|---|---|
| R1 | `UNIQUE(collection_id, board_number)` on `club_collection_boards` (composite; add-then-drop) | DDL | index names read back from the vendor | club board import/publish |
| R2 | `tournament_boards.dealer` / `.vulnerability` → `VARCHAR(8)` | DDL | nothing | every multi-board PBN import (agent B) |
| R3 | Personal PBN storage: three tables, **`owner_user_id`-keyed** | DDL + relay code | R4, and a credential decision (§3) | cross-device personal library (agent D) |
| R4 | Gateway name-block for the personal tables + dedicated `/personal` mount | relay code | lands **before** R3 is reachable | R3's privacy claim |
| R5 | `guardCallerRow` — extend the owner check to `read`/`update`, strip `user_id` on `create`, **with the three asymmetries measured in §4** | relay code | nothing | R3, R6, and any standing up of a per-player results table |
| R6 | `tournaments.description VARCHAR(2000) NULL` **only if** the description axis is wanted live | DDL + schema-role config | nothing | non-empty description import (else named 503) |

**Optional / improvement, explicitly NOT required:**

| # | Item | Kind | Why optional |
|---|---|---|---|
| O1 | `tournament_scores` table | DDL | Feature enablement only. B ships completion-based standings without it. **Gated — see §5.** |
| O2 | `UNIQUE(tournaments.dedupe_key)` already recorded; `dedupe_key` on `club_board_collections` | DDL | Closes a read-then-write retry race; club import works without it |
| O3 | `CHECK (vulnerability IN ('None','NS','EW','Both'))` + `N-S`/`E-W` importer aliases | DDL constraint + code | Today the failure is one consumer answering wrongly (`bridgeAI.js:436-440`), not storage corruption |
| O4 | `club_board_collections.created_by_user_id` — **confirm, do not create** | verification | Recorded as required by NCB; if absent the relay already fails closed loudly |
| O5 | `club_board_collections.publication_status` widened to hold `archived` | DDL, **conditional** | C's own code comment states the column is plain, in which case **no change is needed**; type is `UNCONFIRMED` |
| O6 | `club_board_attempts` (per-member activity) | DDL + gateway + schema role | No reader exists; C's proposal itself says do **not** create it before the role and the `AUTHORITY_TABLES` entry land together |
| O7 | RLS narrowing (`ai_provider_credentials_1770000000` → `private`) | RLS, owner-side | Defence in depth **behind** R5, never instead of it |
| **O8** | **`UNIQUE(user_id, name)` on personal collections** | DDL | **D recommends against it in the first migration** (a retried create then answers a constraint violation). Merged as refused-by-default. |

**Refused outright (recorded so nobody re-proposes them):** a `board_count` column on club collections
(counts are read, and `null` ≠ `0` is unrepresentable in a column — C §4); a `source_pbn` column (does not
exist, and naming an absent column is a proven failure mode); any single-column unique on `board_number`
anywhere; any unique on `deal_fingerprint`; personal boards inside `recorded_hands`,
`tournament_boards` or `club_board_collections`.

---

## 2. R1 — `club_collection_boards` composite unique (merged with agent C)

*Exact change* (C's ordering is adopted; my earlier draft dropped first, which leaves an unprotected
window — **corrected**):
```sql
ALTER TABLE club_collection_boards ADD UNIQUE INDEX uq_club_board (collection_id, board_number);
ALTER TABLE club_collection_boards DROP INDEX <unique_on_board_number>;   -- NAMES MUST BE READ BACK
ALTER TABLE club_collection_boards DROP INDEX <unique_on_collection_id>;  -- NAMES MUST BE READ BACK
```
* **Table/columns/types:** unchanged columns. `board_number VARCHAR(10)` is `CONFIRMED-IN-CODE`
  (`clubs/clubBoardValidator.js:44-51` refuses anything longer); `dealer`/`vulnerability`/`hands_json TEXT`
  as recorded.
* **Index/unique columns:** the pair `(collection_id, board_number)`. Nothing else.
* **The claim that two single-column uniques exist is `ASSERTED`, not confirmed.** Sources:
  `.env.example:477-481` at `f162df1` and C's proposal §1, both recording the owner's **2026-11-22 NCB MCP
  verification**. C writes "CONFIRMED index state"; this review downgrades that word, because the only
  code-confirmed fact is the **absence** of any declared board unique in the contract
  (`clubs/clubSchema.js` declares exactly one unique in the whole club contract,
  `MEMBERSHIP_UNIQUE_KEY = ['userId']`). **The `DROP INDEX` statements must not run until
  `SHOW INDEX FROM club_collection_boards` is read back** — a guessed name drops the wrong constraint
  silently, because the columns survive.
* **Ownership:** the board belongs to its collection, the collection to its club
  (`clubAuthorization.js:312-321`), never to the uploading member. Unchanged by this migration.
* **RLS / relay guard:** table stays in `AUTHORITY_TABLES`, i.e. **blocked by name from the browser CRUD
  path**, and is reached only through the club service account (`clubs/ncbAccountClient.js`). `CONFIRMED-IN-CODE`.
  No new policy. Do not widen the gateway as part of this change.
* **Reason:** the pair is the board's identity — `getBoard` filters on both and refuses to choose between
  two matches (`clubNcbStore.js:784` → `ambiguous_board_row`), and the start route is
  `/clubs/collections/:collectionId/boards/:boardNumber/start`. A global `UNIQUE(board_number)` refuses the
  second club that stores board "1"; a `UNIQUE(collection_id)` permits one board per collection. Both are
  live blockers; duplicate protection is currently code-only and therefore a race.
* **Pre-checks (mandatory, before the drops):**
  `SELECT collection_id, board_number, COUNT(*) c FROM club_collection_boards GROUP BY 1,2 HAVING c>1;`
  — if rows return, the composite **cannot** be created; reconcile first. Orphan check:
  `SELECT b.id FROM club_collection_boards b LEFT JOIN club_board_collections c ON c.id=b.collection_id WHERE c.id IS NULL;`
  (no FK exists, so orphans are possible; `ASSERTED` that both board tables were empty at the last
  verification — that number is history, not current).
* **Existing-row compatibility:** no column changes shape; previously-rejected rows simply become
  writable. Rows already stored are unaffected.
* **Deployment dependency:** none in code — C states NodeSend needs no change, the routes and error names
  are already written for the composite shape. The **frontend pause** (`ClubBoardsAdmin.jsx`
  `BOARDS_UI_PAUSED`, `verifyClubUiRender.mjs` A2/A3) must be lifted in the same release, or the fix is
  invisible.
* **Rollback limitation:** re-adding `UNIQUE(board_number)` **fails at the vendor** as soon as two
  collections share a number — which is the state the migration exists to create. Rollback is therefore a
  **data-loss decision**, not a neutral one. C's wording adopted.

---

## 3. R2/R3/R4/R6 — tournaments and the exact personal-PBN storage

### R2 widths (agent B's blocker)
```sql
ALTER TABLE tournament_boards MODIFY COLUMN dealer        VARCHAR(8) NOT NULL;
ALTER TABLE tournament_boards MODIFY COLUMN vulnerability VARCHAR(8) NOT NULL;
```
* `CONFIRMED-IN-CODE`: both applications write **full seat names and the four stored vulnerability words**
  — `clubs/clubBoardValidator.js:35-37` (`SEATS`, `VULNERABILITIES`), re-exported by
  `tournaments/tournamentBoardValidator.js:31-32, 76-83` which refuses anything else, written at
  `tournaments/tournamentNcbStore.js:634-635`, read back at `:532-533` and by
  `tournamentStore.js:847`/`readSeat`. **Maxima 5 and 4 characters** → `VARCHAR(8)` is headroom, not a guess.
* `DERIVED-BOUND` only: the **deployed** width. The vendor answered
  `value_too_long(Data too long for column 'dealer')` for **all 32** boards including 4-character
  `East`/`West`, while a modelled width-4 column would refuse only the 16 `North`/`South` → **≤3**.
  B states this itself: "≤3 is a derived bound, not a measurement of `SHOW CREATE TABLE`"
  (`TOURNAMENT-IMPORT-P0-EVIDENCE.md` §10, now carried at `h2-b-ns dd0c52d`/`bcdf36d` on `f162df1`).
  **Do not read ≤3 as a target width and do not widen to 3.**
* **Not a width driver:** `All`, and the letters `N/E/S/W`, are refused before storage
  (`tournamentBoardValidator.js:76-83`). **Seat-code normalisation must not be done** — `readSeat("N")`
  returns null, so every row written would be unreadable; B pins that (mutation → 9 red arms).
* **Existing rows / pre-checks:** widening cannot truncate. Pre-check is a value audit **as the service
  account**, which proves shape only: `SELECT DISTINCT dealer, vulnerability FROM tournament_boards;`
  Orphan check: boards whose `tournament_id` has no `tournaments` row (the store deletes sequentially and
  reports `boardsLeftBehind`, so orphans are possible).
* **Dependency:** none. Blocks every multi-board PBN import; until it lands, imports fail 0/32 — loudly,
  with the column named, which is correct behaviour.
* **Rollback limitation:** effectively **one-way**. Re-narrowing fails on the values currently written;
  rolling back re-breaks imports rather than restoring safety.

### R3 personal-PBN storage — ONE exact shape, merged with agent D and corrected
D's `docs/PERSONAL-PBN-MIGRATION-PROPOSAL.md` (`h2-d-ns adc94aa`, written on `f162df1`) supplies the
gateway design; this review supplies the owner-key correction. **Adopted table names (D's):**
`personal_collections`, `personal_boards`, `personal_board_plays`. **Adopted columns:** D's set, plus
`owner_user_id` on all three, plus `dedupe_key` on collections.

| Table | Columns + types | Unique / indexes |
|---|---|---|
| `personal_collections` | `id VARCHAR(64) PK`, **`owner_user_id VARCHAR(64) NOT NULL`**, `user_id VARCHAR(64) NOT NULL`, `name VARCHAR(120) NOT NULL`, `visibility VARCHAR(16) NOT NULL DEFAULT 'private'` + `CHECK (visibility='private')`, `contract_version VARCHAR(16) NOT NULL`, `dedupe_key VARCHAR(64) NULL`, `created_at DATETIME NOT NULL`, `updated_at DATETIME NOT NULL` | `INDEX(owner_user_id, updated_at)`; `UNIQUE(dedupe_key)` nullable. **No `UNIQUE(owner_user_id, name)`** (O8 refused). |
| `personal_boards` | `id VARCHAR(64) PK`, **`owner_user_id VARCHAR(64) NOT NULL`**, `user_id VARCHAR(64) NOT NULL`, `collection_id VARCHAR(64) NOT NULL`, `board_number VARCHAR(32) NOT NULL`, `board_number_source VARCHAR(16) NULL`, `source_ordinal INT NOT NULL`, `dealer VARCHAR(8) NOT NULL` + `CHECK IN ('North','East','South','West')`, `vulnerability VARCHAR(8) NOT NULL` + `CHECK IN ('None','NS','EW','Both')`, `vulnerability_source VARCHAR(16) NULL`, `hands_json TEXT NOT NULL`, `deal_fingerprint VARCHAR(64) NOT NULL`, `source_json TEXT NULL`, `source_filename VARCHAR(255) NULL`, `imported_at DATETIME NOT NULL`, `contract_version VARCHAR(16) NOT NULL` | **`UNIQUE(collection_id, board_number)`**; `INDEX(owner_user_id, imported_at)`, `INDEX(collection_id, source_ordinal)`, `INDEX(owner_user_id, deal_fingerprint)` (non-unique) |
| `personal_board_plays` | `id VARCHAR(64) PK`, **`owner_user_id VARCHAR(64) NOT NULL`**, `user_id VARCHAR(64) NOT NULL`, `board_id VARCHAR(64) NOT NULL`, `collection_id VARCHAR(64) NOT NULL`, `recorded_hand_id VARCHAR(64) NULL`, `outcome_json TEXT NULL`, `played_at DATETIME NOT NULL` | `INDEX(owner_user_id, played_at)`, `INDEX(owner_user_id, board_id)`. **No unique** — a replay is another row. |

**Three merge corrections to D's document, each with the evidence:**

1. **`user_id` is NOT the owner here.** D §3/§4/§5 authorise on `user_id = session user` and ask for
   `private` RLS on `user_id`, **while §2a(2) prescribes the mount be built as
   `buildPersonalMount({ clubAccount: clubMount.account, ... })`**. Those two cannot both be true: a
   privileged-account client stamps every row with the *service* identity, so `private` on `user_id` would
   show each player nothing (or everything to the service account). This is the exact fork that produced
   the tournament bug. `CONFIRMED-IN-CODE` on both sides: the tournament contract states `user_id` is NCB's
   write-stamp and refuses an owner mapping to it at boot
   (`tournaments/tournamentSchema.js:285-296`, runtime `tournamentAuthorization.js:253, 264-272`); the
   shipped gateway map `CALLER_DELETE_OWNER_COLUMN = { recorded_hands: 'user_id', community_games: 'user_id' }`
   (`ncb/gateway.js:119`) is a *delete* rule on caller-bearer tables, not a personal-table precedent; and
   the System AI gate arm `ADMIN-3/ADMIN-4` (executed green at `f162df1`) proves
   `clubMount.account` is a privileged account that carries **no caller bearer at all**.
   **Resolution adopted: the landed client contract wins.** Every shipped personal row is keyed on
   `owner_user_id` (`bm-d-pbn/src/services/personalPbnStore.js:70, 71, 84, 93, 100, 109, 112-114, 130, 136,
   141, 148, 157` — 12 distinct reads), and the client states the rule in prose
   (`bm-d-pbn/src/services/tournamentContracts.js:429-433`: "THE OWNER KEY IS `owner_user_id`, NOT
   `user_id`"). D's `user_id`-based authorisation must be corrected to `owner_user_id`, **or** the mount
   must be rewritten to use the caller's own session credential — one of the two, chosen explicitly by the
   owner. The tables above are written for the first.
2. **Do not rely on `ON DELETE CASCADE` / declared FKs.** D §3.2/§3.3 declare real FKs.
   `CONFIRMED-IN-CODE` that shipped NodeSend never creates or depends on one: `games/gameDeletion.js`
   implements an *application-level* cascade that must "refuse the whole request when any child of the game
   being destroyed" belongs to another owner (`:108`, plan refusal `:321`), and `clubs/clubNcbStore.js:744-758`
   does "sequential delete; the listed rows remain and need attention" (`:754-756`), with
   `tournaments/tournamentNcbStore.js:468-485` re-reading to report `boardsLeftBehind`. A vendor FK is
   `ASSERTED` at best (`tournamentNcbStore.js:126` merely classifies a `foreign_key` error string) — and a
   blind cascade is precisely what `c03b22f` made impossible for games. **Migration must state FKs as
   intent; the store owns the cascade and verifies it by re-read.**
3. **`board_number` width.** My earlier draft said `VARCHAR(10)` (the *club* grammar). D's `VARCHAR(32)` is
   correct for this family, because tournament/PBN labels are dotted-movement or session-prefixed
   (`tournamentBoardValidator.js` header, `:66-67`) and the shipped board grammar allows 32. Adopted: 32.
   `dealer`/`vulnerability` follow R2 at `VARCHAR(8)` + CHECK rather than D's bare `VARCHAR(8)`, so the
   `All`/`N-E-S-W` vocabularies become unrepresentable instead of merely discouraged (this is O3 made
   structural at birth, and it is free on new tables).

* **Ownership:** `owner_user_id` on every row of all three tables, denormalised onto boards and plays so an
  ownership filter never needs a join the REST layer cannot express.
* **Required RLS / relay-side guard — the order is not optional:** (a) `PERSONAL_TABLES` merged into
  `NEVER_THROUGH_THE_GATEWAY` with its own named refusal (`personal_via_gateway_only`), raised **before the
  credential is parsed**, on **both** `/ncb/data/*` and `/ncb/public-data/*`, and filtered out of
  `NCB_TABLE_ALLOWLIST` by `parseTables` so no deployment variable can re-open it — this is exactly the
  shape `1b3759b` landed for tournaments, `CONFIRMED-IN-CODE` at `ncb/gateway.js:87/:165/:1006-1012/:1152-1157`;
  (b) a dedicated `/personal` mount, identity from the validated session only, the row's owner read from
  **storage** before any decision, foreign row → **404 never 403**; (c) RLS `private`-equivalent **on
  `owner_user_id`** as containment only. D §2a(3) states this ordering and it is adopted verbatim:
  *"the route authorises; the policy limits the blast radius when a route is wrong."* **RLS is demoted, not
  trusted** — the exposure gate below shows vendor isolation is not a defense on this deployment.
* **Reason:** the feature ships browser-local today; `personalPbnStore.js:20-22` refuses to pretend
  otherwise, and `:50` points at this proposal. Without tables the library does not follow the owner to
  another device and is lost with the browser profile.
* **Compatibility:** three new tables, zero rows, **no backfill**. `recorded_hands` is not rewritten; only
  hands played from the library after the mount is wired carry a `plb…` id, so the two populations are
  distinguishable without a flag column. Nothing existing reads these names.
* **Pre-checks:** none required for shape (new tables). Before *enabling* them: the credential decision in
  correction 1 must be settled, and R5 must be live, or the new per-player rows inherit the measured
  read/update exposure.
* **Deployment dependency:** R4 (gateway block + mount) **before** R3 is reachable; the schema-role config
  must name the columns, since an unconfigured schema answers 503 by design — **the DDL alone is not
  sufficient.**
* **Rollback limitation:** `DROP TABLE personal_board_plays, personal_boards, personal_collections`
  (children first) is clean *while the tables are empty*; once an owner has imported boards, dropping them
  destroys the only copy, because the adapter's device-local cache is not a backup. Keep the gateway block
  and the mount after a table rollback — D's point, adopted: a blocked name and an unmounted route lose no
  data, and removing them re-opens the generic path. **Never** roll back by moving personal rows into
  `recorded_hands` or `tournament_boards`; that trades a rollback for a privacy defect.

### R6 `tournaments.description`
`ALTER TABLE tournaments ADD COLUMN description VARCHAR(2000) NULL;` — **REQUIRED only if the product wants
a non-empty description.** `CONFIRMED-IN-CODE` that the absence is handled loudly and safely: the store
answers `description_unsupported` (`tournamentNcbStore.js:611, 895`), mapped to **503**
(`tournamentAuthorization.js:846`), and B's arm **16h** proves a NON-empty description is refused **with
nothing written**. Empty descriptions already work. **The DDL alone is insufficient** — the column must also
be named under `columns.tournaments` in `TOURNAMENT_NCB_SCHEMA_JSON` (B's `.env.example` note at
`h2-b-ns dd0c52d`), otherwise the app keeps answering the same 503. Compatibility: additive, nullable,
no backfill. Rollback: `DROP COLUMN` loses the blurbs. Pre-check: none (no rows to conflict).

---

## 4. R5 — `guardCallerRow`: dependency RESOLVED, behaviour verified offline

`CONFIRMED-BY-EXECUTION` at `f162df1`: `verify-gateway-read-write-exposure.mjs` **41/41 PASS** re-run on
this baseline (log `reports/f162df1-exposure.log`) — cross-account list read, read-by-id, real UPDATE that
changes the vendor row, ownerless row writable, caller-supplied `user_id` forwarded on create; controls
C1 (a guard IS detectable), C2 (the same delete succeeds straight at the vendor → the guard is the
relay's, not the vendor's), P1 (declare the vendor `private` → every exposure arm goes quiet → the arms
measure isolation).

The open dependency was whether `guardCallerDelete` generalises to `read`/`update`. **Answered by building
it, not by arguing it:** `verify-guard-caller-row-prototype.mjs` (added by this review) compiles the
patched gateway **in memory** — the shipped file is asserted byte-identical after the run — and drives two
sealed sessions through it against the same fake. Two variants, predictions fixed before running.

| Result | naive (P8 as literally drafted) | designed |
|---|---|---|
| Gate | **12/13 PASS** | **13/13 PASS** |
| Foreign READ by id | **403 `not_record_owner` → FAIL: a row-existence oracle** | 404 `not_found_or_not_yours` |
| Ownerless READ | **403 → breaks the owner's own history and admin screens** | 200, readable |
| Ownerless UPDATE | 403 `ownership_unverifiable` (fails closed) | same |
| Unfiltered list READ (the shipped `user_settings?limit=1000` directory scan) | **404, rows=−1 → the scan is dead** | 200, rows=3 |
| Own read / own update | 200 / 200 | 200 / 200 |
| Caller-supplied `user_id` on create | **stripped before forwarding** | same |
| Cost | 6–7 extra vendor probe reads for ~8 guarded requests | same |

**So R5 is not one change, it is the guard plus three asymmetries, all measured:**
1. `id === ''` must **bypass** the row guard on `read` (otherwise every unfiltered scan 404s — this is
   the dependency, and it is why P6 item 2's "just make it private" was disproven);
2. a foreign row on **read** answers **404**, not 403 (existence must not leak on a private-by-default object);
3. an **ownerless** row is readable (stamped unverified) but **never** writable/deletable — reusing the
   delete rule verbatim turns hardening into a regression.
Plus: strip `user_id` (and `owner_user_id`) from a forwarded **create** body rather than trusting vendor
stamping. *Ownership:* caller identity only from `resolved.session.userId` (arm G10 counts zero request
reads inside the compiled guard). *RLS:* none required — R5 holds **whether or not** the vendor isolates,
which C2/P1 prove is the property that matters. *Compatibility:* no data change; the only behavioural
change is that cross-account reads/updates that silently succeeded now fail. *Pre-checks:* per table,
`SELECT COUNT(*) FROM <t> WHERE user_id IS NULL OR user_id='';` — that count predicts how many rows become
read-only. *Dependency:* none; land first. *Rollback:* revert the commit; the shipped delete guard is
untouched, so rollback returns to exactly today's state. **Honest limit:** this is a prototype against a
fake vendor. It proves the shape is implementable and what it breaks; it does **not** prove end-user
isolation on the real deployment (§0.2).

---

## 5. O1 `tournament_scores` — NOT authorised by the existence of a table

The table is unchanged from the earlier draft (`UNIQUE(tournament_id, board_number, player_user_id)`;
`player_user_id`, never `user_id`; `score NULL` ≠ `0` ≠ forfeit; `>= 2 real scores` rule from
`recordedHandsService.js:1001`). What this revision adds is the **precondition, stated as a gate**:

**Writing a row is permitted only by a route that (a) authenticates, (b) confirms from
`tournament_attempts` that the caller played that `(tournament, board)`, and (c) recomputes or verifies
the score against an authoritative game record.** Until all three hold, **standings stay
completion-based** (`basis: 'attempt-rows'`), which is what B ships.

*Status of (c), measured at the current heads, not assumed:* **B1 is NOT landed.** The location the order
cites has moved and no longer denotes the score path — at `h2-b-tourn 13744ad` the score facts are
`tournamentRecording.js:772 tournamentAttemptRowFacts({ score = null })` →
`score: present(score) ? Number(score) : null`, while lines 659-681 of that file now hold C's club
provenance guard. `handRecorder.js:490` still writes `score: result?.score ?? 0` into `recorded_hands`, a
table the gateway grants `full` (`ncb/gateway.js:148`), with **no server recomputation anywhere**.
**B's tree also carries uncommitted work** (`git status`: `src/App.jsx`, `src/services/attemptRecovery.js`,
`src/services/tournamentRecording.js`, +176/−22) and that work is the **provenance** fix, not the score
fix: `unlinkedFromHistoryRows` now carries `source: 'club' | 'tournament' | null`, and the inline
four-`if` writer moved into a pure `tournamentAttemptWriteDecision()` refused before any request, pinned by
a new `verifyTournamentAttemptGuard.mjs` (G1-G8) — i.e. B is currently landing **C's** C3/C7 defect inside
B's own branch, uncommitted, which is an integration-ordering hazard (§7). B's **server** branch
(`h2-b-ns dd0c52d`, on `f162df1`) adds **no score column and no score write** — its own comment is the
honest state: *"The roster answers completion, not outcome … this relay does not read them"*
(`tournamentNcbStore.js:864-866`), and `git diff f162df1..HEAD -- tournaments` contains that one comment
line and no other `score` hit.
**Therefore O1 stays closed.** Introducing the table without (a)-(c) would convert a screen that claims
nothing into a leaderboard anyone can win by PUT-ing a number — a correctness and integrity **regression**,
which is why **R5/P8 remains ranked first**. Additional constraints: declare the table
**server-only** (never grant it a `full` browser policy; reach it only through `/tournaments/...`), apply it
**strictly after R2 and R5**, and treat pre-existing tournaments as having **no honest backfill source** —
their standings must render completion-based or say "no score data", never a client-synthesised number.
`DROP TABLE tournament_scores;` is a clean rollback because B's completion roster keeps working unchanged.

---

## 6. System AI at `f162df1` — status correction, offline evidence only

**The completed ownership migration and the private policies are preserved; this review changed nothing.**
Two statements in `docs/CONSOLIDATED-MIGRATION-PROPOSAL.md` §5 are now **superseded by shipped code**:

* *"an ownership + private-RLS migration gate does exist … untracked in the owner checkout … committed in
  my clone at `b31910c`"* → **`verify-system-ai-ownership.mjs` is now upstream**: added by `f162df1` itself,
  728 lines, **48 arms**. Re-executed here at `f162df1` in this workspace:
  **`===== 48/48 passed =====`, `VERDICT: PASS`** (log `reports/f162df1-ownership.log`). My `b31910c` copy
  is no longer the authority and must not be merged over the upstream file.
* *SR-1…SR-7 cover the fall-through, so the residual is only "set `SYSTEM_AI_REQUIRED=1`"* → **this was the
  gap I missed, and `f162df1` closes it.** At `35ac9b2`, `resolveSystemAiAuthority` began
  `if (source?.aiSource !== AI_SOURCE_SYSTEM || source.reason) return { system: false, … }` — so **any**
  recorded reason, including a brand-new account with no `user_settings` row at all, left the System path
  and ran on the caller's own key **while the quota ledger billed it as System**. B's/my SR-1 arm had
  *pinned* that behaviour as correct. `f162df1` restricts the exit to a stored literal `user`
  (`if (source?.aiSource === AI_SOURCE_OWN) return { system: false, reason: null };`), keeps the legacy
  degradation only when the flag is unset, and emits `system_ai_default_applied`. It also adds
  **SR-5b/SR-8…SR-14** and **inverts SR-5 because SR-5 pinned the defect**. Re-executed here:
  **`RESULTS: 427/427 passed, 0 failed`, 0 `FAIL` lines** (log `reports/f162df1-quota.log`; was 407/407 at
  `35ac9b2` → +20 arms). **Consequence for the migration record:** the credential-isolation story is
  materially stronger than my document stated, and any candidate branched below `f162df1` still contains
  the bypass.

**New finding, `CONFIRMED-BY-EXECUTION`, and it is a portability defect in the shipped gate — not in my
tree.** `ORPHAN-3` decides "which shipped files hold a **code** reference to `system_ai_credentials`" by
walking files matching `.(js|mjs|cjs|json|md|example)` and asserting **exactly three** readers. So Markdown
prose is counted as a reader and the arm passes only while the tree happens to contain exactly three naming
files. Planted: one added `docs/PLANTEST.md` naming the table → **`47/48 passed`, `FAIL ORPHAN-3`,
`VERDICT: FAIL`**, with the arm's own detail printing `bridge.js code lines=0 resolver=1 gateway=1` — i.e.
the substantive assertions all still hold while the count clause reds the gate. **My earlier `*.md`
exclusion was therefore not merely an artifact of my own docs; the clause is tree-sensitive.** Required
upstream fix: filter the *reader* walk to code extensions (or compare against a recorded baseline set)
rather than relaxing `bridgeProse.length === 0`, `resolverCode > 0` or `gatewayCode > 0`, which are the
parts that matter. **Not applied here** — this cycle changes no shipped file. Practical effect on B/C/D:
every candidate that adds a markdown proposal naming that table reddens this gate, which is exactly the
situation four branches are now in.

**Offline evidence state (nothing outstanding was manufactured):** no live Save, no NCB operation, no RLS
change was performed or is proposed by this section. `verify-system-ai-credentials.mjs` 32/32 and the Greta
transport gates stand as previously recorded. **Remaining NOT PROVEN offline:** the *live* policies on
`system_ai_config` / `system_ai_credentials` — the gate **models** `private` as the vendor applying
`user_id = session_user`, and the repo still documents its tables as `shared_readwrite`
(`bridge.js:3841` at `f162df1`: "NOT A SECURITY CLAIM ABOUT NCB"). The gate's own three GAP arms are the
honest tail: `ORPHAN-GAP` (twelve credential rows nothing in this repo requires — verify by live query
before any DELETE), `BLIND-5-GAP` (a half-transfer is "repaired" by orphaning the old credential), and
`SYSREQ-GAP` (**confirm `SYSTEM_AI_REQUIRED=1` in the deployment before, not after, any policy flip** —
the flag lives in Coolify, which this cycle must not touch). Closing evidence for all three is an
end-user-session read, per §0.

---

## 7. Candidate / baseline integrity measured in this review

* `h2-b-ns` (`h2/tourn-ns`, `dd0c52d`) and `h2-d-ns` (`adc94aa`) **contain `f162df1`** — `merge-base
  --is-ancestor` → true. Both are correctly based.
* **`h2-c-ns` (`bd814f7`) does NOT contain `f162df1`** — measured `LACKS-f162df1`; its chain is
  `35ac9b2 → d786eb3 → c3ba837 → a89c556 → bd814f7`. **C must re-base (or the coordinator must integrate
  C's commits onto `f162df1`), otherwise shipping C after the baseline re-introduces the settings-less
  System AI bypass that `f162df1` exists to close.** Note C also carries B's tournament test commits
  (`c3ba837`) and B carries them too — integrate once, not twice.
* `1b3759b` (the tournament gateway block) is an ancestor of `f162df1`, hence of every candidate above;
  no `6455607`-based branch may be merged over it.
* **The recorded hazard "B's frontend has ZERO club awareness" is now FALSE at `13744ad` — but only in the
  working tree.** `h2-b-tourn` contains `attemptLibrary()` and the `source: 'club'` recovery fix,
  **uncommitted** (`M src/App.jsx`, `M src/services/attemptRecovery.js`,
  `M src/services/tournamentRecording.js`, +176/−22). Consequences: (i) a coordinator diffing
  `13744ad..659be35` still sees no club guard and will repeat the "applying B after C deletes C's guard"
  warning — it must diff the **working tree**; (ii) B's guard is unpinned by any commit and can be lost by
  a stray checkout; (iii) the same fix is landing in two trees (C's `h2-c-clubs` and B's), so the merged
  candidate must keep **one** `tournamentAttemptWriteDecision` and one `unlinkedFromHistoryRows` shape.
  G must still verify the merged tree, as ordered.
* This review wrote nothing outside `C:\Users\denis\Github\h2-f-sec`; B/C/D trees were read with
  `git show` / `git diff` / file reads only — **no B/C/D file was edited or committed by this agent**.
  Protected checkouts untouched (`NodeSend HEAD 6455607` dirty=15; `BridgeMind-Greta` not written).

## 8. Still NOT verifiable offline (unchanged in kind, re-listed against `f162df1`)

1. Any table's real RLS policy, and **cross-user isolation from an end-user session for any production
   table** — the single biggest gap; everything here measures a fake configured to behave as documented.
2. `SHOW INDEX FROM club_collection_boards` → the **names** the R1 drops need (blocks R1).
3. Duplicate `(collection_id, board_number)` rows today (blocks R1); `SELECT DISTINCT dealer,
   vulnerability` and the orphan scan (R2); ownerless-row counts per table (predicts R5's blast radius).
4. The **deployed** `tournament_boards.dealer`/`.vulnerability` widths — `DERIVED-BOUND` ≤3 only (R2).
5. Whether `publication_status` is ENUM or plain (decides whether O5 is a no-op or a real widening).
6. Whether this vendor supports declared FK/cascade at all, and what it does to a REST delete on a
   constrained parent (correction 2 above).
7. Whether `system_ai_config`/`system_ai_credentials` column types match the offline fake, and whether an
   external consumer reads the twelve orphaned credential rows (§6 GAPs).
8. Whether any standing consumer already reads `recorded_hands.score` (§5 — decides how urgent (c) is).
9. `verifyWhatsNew` J6/K2 remain timing-unstable on this tree family; any single red or green there needs
   a repeat run before it is judged.
