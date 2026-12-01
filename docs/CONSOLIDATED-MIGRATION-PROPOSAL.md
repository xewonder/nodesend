# BridgeMind — Consolidated NCB Migration Proposal (Agent F, security / data architecture)

**For:** ChatGPT (architect + production approval gate).
**Status:** PROPOSAL ONLY. Nothing here has been applied. No migration, no RLS change, no live NCB
read was performed by this review.
**Prepared:** 2026-12-01, offline only.

> **BASE-CORRECTION BANNER — read before using any verdict below.**
> My assigned base was NodeSend `6455607`, described to me as the published baseline. **It is not the
> published tip.** The real `origin/main` is **`35ac9b2`**, which is **17 commits ahead** of it. The
> order's own "published NodeSend `f162df1`" is not a valid object in this repository at all.
> Consequence: every statement below that says "at `main`" and cites `ncb/gateway.js` or `bridge.js`
> line numbers in the 1,085-line range describes **commit `6455607`**, not production. Production
> verdicts are re-derived against `35ac9b2` and marked **[tip]**. The one substantive change this forced
> is **P1, which is withdrawn as a finding and closed** — see that section. This correction was issued
> after the coordinator challenged P1; the challenge was right and I verified the cause myself rather
> than accepting it.
>
> * Branch `f/security-review` = `514f61f` on base `6455607` (the original review).
> * Branch `f/security-review-tip` = `35ac9b2` (the true published tip), where the corrected gates were re-run.
> * Clone `C:\Users\denis\Github\bm-f-sec`. Protected owner checkout untouched (`main` `6455607`, 15 dirty files).

**Evidence base:** clone `C:\Users\denis\Github\bm-f-sec` at both `6455607` and `35ac9b2`; plus read-only
inspection of `greta-conv`, `greta-clubs-prep`, `greta-tourn-release`, `ns-tourn-release`,
`ns-publish-prep`, `bm-d-pbn`, and read-only `git show` of `NodeSend` blobs (never its working tree
edits).

---

## 0. The sentence that governs every item below

> **Administrator-context SQL does not prove end-user RLS isolation.**

A query run as an administrator, or as the service account, sees every row by construction. It can
prove a table exists, a column exists and a constraint fires. It **cannot** prove that an ordinary
signed-in player session is confined to its own rows. Only a read performed *as that player* proves
that, and this review never performed one (live NCB is prohibited).

Consequently, every "isolation" claim in this document is labelled with its actual kind:

| Label | Meaning |
|---|---|
| **RELAY-ENFORCED** | NodeSend itself refuses, in code, before any upstream call. Provable offline. |
| **APP-ENFORCED** | The frontend filters by `user_id` in the query string. Not a security boundary. |
| **RLS-CLAIMED** | A repo comment asserts a vendor policy. Unverified by this review. |
| **UNVERIFIED** | Cannot be established without an end-user-session probe. |

NodeSend states this about itself, and this review confirms the code matches the comment:
`bm-f-sec/.env.example:466-472` — *"`user_settings` and `llm_preferences` are `shared_readwrite` …
So any signed-in player can read another account's rows in those two tables through the gateway …
Saying 'the gateway enforces RLS' would be false"*; and `bm-f-sec/bridge.js:3721-3726` —
*"NOT A SECURITY CLAIM ABOUT NCB. Both tables are `shared_readwrite` at the vendor."*

---

## 1. CONFIRMED existing schema

"Confirmed" here means **the name is referenced by shipped code at a citable line**, or is recorded in
the repo's own deployment contract. It does **not** mean the column list was re-read from the vendor.
NodeSend states it never re-reads the catalogue and cannot
(`ns-tourn-release/.env.example:429-434`).

### 1.1 Gateway surface at the review base (`6455607`)

> **Addendum after the base correction — read with the banner above.** At the true published tip
> **`35ac9b2`** this section changes in one material way: `DEFAULT_TABLES` is **15 names and contains no
> tournament table**, and the three tournament tables are banned by name instead
> (`gateway.js:87`, `:165`, enforced by the executable branches `:1006-1012` and `:1152-1157`, commit
> `1b3759b`). Everything else below — the club/credential/server-only bans and the write-policy map —
> is unchanged in kind at the tip, only shifted in line number (file grows 1,085 → 1,269 lines).
> **What did NOT change at the tip: `dataGuard` still performs no row-level ownership check.** That is the
> finding that should have led this document, and it is P6.

`bm-f-sec/ncb/gateway.js`

* `DEFAULT_TABLES` (:58-64) — browser-reachable table names.
* `AUTHORITY_TABLES` (:68-69) — `system_admins`, `clubs`, `club_memberships`,
  `club_board_collections`, `club_collection_boards` — **banned** from the browser CRUD path.
* `SERVER_ONLY_TABLES` (:75-82) — `ai_quota_usage`, `ai_quota_config`, `ai_quota_user_override`,
  `ai_quota_reservation`, `ai_provider_credentials_1770000000`, `invitation_reservations` — banned.
* `CREDENTIAL_TABLES` (:110) — `system_ai_credentials` — banned.
* `NEVER_THROUGH_THE_GATEWAY` (:111) = the union of the three bans. The ban is applied to the
  allow-list itself (`:412-413`), so `NCB_TABLE_ALLOWLIST` cannot re-open it. **Verified by execution**,
  `verify-ncb-gateway.mjs` 123/123.
* `PLAYER_TABLE_WRITE_POLICY` (:97-106) — per-table verb grant. Default for an unlisted table is
  `read` (`writePermission`, :113-119).

### 1.2 Authentication / identity

* `requireBridgeSession` — `bm-f-sec/bridge.js:367-382`. Identity comes from the validated sealed
  session, never from a body field.
* `requireBridgeAdmin` — `bridge.js:1980-1990`; reads `req.bridgeUser.role`.
* System AI admin routes are behind **both** — `bridge.js:3840`, `:3874`, `:3934`
  (`/ai/system-config` GET/PUT, `/ai/system-credentials/test`). Asserted by
  `verify-system-ai-credentials.mjs` arm S1 **[SRC]**, and the wiring of the single decryptor by S9.

### 1.3 Tournaments

Three tables, referenced at `ns-tourn-release/tournaments/tournamentSchema.js:83-87`.
Recorded "as migrated" at `ns-tourn-release/.env.example:435-441`:

```
tournaments         id, club_id, name, visibility, status, board_count, source_label,
                    created_at, updated_at, user_id, owner_user_id, dedupe_key
tournament_boards   id, tournament_id, board_number, dealer, vulnerability, hands_json, tags_json
tournament_attempts id, tournament_id, board_number, recorded_hand_id, original_seat,
                    created_at, user_id, player_user_id
```

**Critical ownership semantics, confirmed and boot-enforced.** The `user_id` column is **NCB's
write-stamp of the session that performed the write**, not the application owner. Because the relay
writes with a service account, `user_id` is a *single constant across every tournament row*.
`ns-tourn-release/.env.example:443-447` states the failure mode exactly: a schema that reads owner or
player out of `user_id` does not error — it "answers that nobody owns anything, and the importer sees
an empty list." The code refuses that configuration at boot
(`tournaments/tournamentSchema.js:285-296`) and at runtime (`tournamentAuthorization.js:253, 264-272`).
Real owner = `owner_user_id`; real player = `player_user_id`.

Recorded uniques (`ns-tourn-release/.env.example:448-462`): `UNIQUE(tournaments.dedupe_key)`,
`UNIQUE(tournament_boards.tournament_id, board_number)` (composite),
`UNIQUE(tournament_attempts.recorded_hand_id)`. The repo explicitly states it has **not** re-measured
these indexes.

### 1.4 Clubs

Declared contract, `bm-f-sec/clubs/clubSchema.js:42-56`. Five roles, no sixth accepted
(`:32-37`, `:244-250`):

```
system_admins          userId
clubs                  id, name, status
club_memberships       id, userId, clubId, role, status
club_board_collections id, clubId, name, status, createdBy   (created_by_user_id required, :via .env.example:335)
club_collection_boards id, collectionId, boardNumber, dealer, vulnerability, handsJson
```

Physical facts recorded in comments: `board_number VARCHAR(10)`
(`clubs/clubBoardValidator.js:45-48`), `hands_json TEXT` (`.env.example:326-327`),
`tags_json` exists but is deliberately unreferenced (`.env.example:329-333`), `source_pbn` **does not
exist**. The only declared unique is `MEMBERSHIP_UNIQUE_KEY = ['userId']`
(`clubs/clubSchema.js:179`).

Membership status domain `['pending','approved','rejected','removed']` (`clubSchema.js:157`); the
effectiveness predicate is `status === 'approved' && clubStatus === 'active'` (`clubSchema.js:170-171`),
collapsed to `null` once, before any rule reads it (`clubs/clubAuthorization.js:653-668`).

### 1.5 AI credential tables

* `ai_provider_credentials_1770000000` — per-user encrypted personal keys. Columns observed in code:
  `id`, `user_id`, `provider`, `endpoint`, `encrypted_api_key`, `usage`
  (`bridge.js:2378-2380`, `:2560`, `:2566+`). Server-side ownership check at `bridge.js:2562-2564`.
* `system_ai_config` (`id`, `usage_scope`, `enabled`, `provider`, `model`, `endpoint`,
  `credential_id`, `parameter_overrides`) and `system_ai_credentials` (`id`, `provider`, `endpoint`,
  `encrypted_api_key`, `user_id`) — shapes taken from the offline fake in
  `verify-system-ai-credentials.mjs:139-142`; **column types are NOT confirmed anywhere.**
  `system_ai_config` is gateway-`read`-only (`ncb/gateway.js:103`); `system_ai_credentials` is banned.
* `user_settings`, `llm_preferences` — gateway `full` (`ncb/gateway.js:98`), RLS-claimed
  `shared_readwrite`; app-side `user_id` filtering (`greta-conv/src/services/settingsService.js:191, 211`).
* `recorded_hands` — gateway `full` (`ncb/gateway.js:98`); field set
  `greta-conv/src/services/recordedHandsService.js:1209-1260`.

### 1.6 Confirmed absent

### 1.6 Confirmed absent

* **No personal-library *storage* exists.** Agent D landed the domain layer during this review
  (`bm-d-pbn a04fb08`, `+3,818` lines: `src/services/personalPbnLibrary.js`, `src/services/personalPbnStore.js`,
  `scripts/verifyPersonalPbnLibrary.mjs`), and it is honest that it is not durable: the server adapter
  returns `not_migrated` for every read and write (`personalPbnStore.js:21, 40, 49`), so the shipped
  persistence today is **browser localStorage partitioned by owner id** (`personalPbnStore.js:28-31`).
  No table, no relay route and no RLS exists for it. See **P3**. The earlier statement in this section
  that "no personal-library code exists" was true at the time of the first read and is superseded here.
* **No `docs/PERSONAL-PBN-MIGRATION-PROPOSAL.md`.** `personalPbnStore.js:6` and `:49` point the reader at
  that path, but `bm-d-pbn/docs/` does not exist. **P3 is written to fill that gap**; agent D should either
  land the file or re-point the comment.
* No `owner_id` column convention exists in any repo.
* No `club` / `club_member` / `club_collection` / `club_invitation` table names exist.
  One stray frontend declaration, `greta-clubs-prep/src/services/clubContracts.js:45`, names
  `club_boards`, which contradicts the relay's `club_collection_boards`; grep shows **no importer**,
  so it is dead code, not a second contract.

---

## 2. PROPOSED schema changes

Ordered. Each item states the reason it is *necessary*, not merely nice.

### P1 — ~~Remove the tournament tables from the browser CRUD path~~ **CLOSED IN PUBLISHED CODE — WITHDRAWN AS A FINDING**

> **CORRECTION, issued after coordinator review and accepted.** An earlier version of this document
> reported tournament server-side authorization as **DISPROVEN at `main`**, citing
> `ncb/gateway.js:62-64, 100-102`. **That statement was true of the commit I was given as base
> (`6455607`) and false of published production.** It is withdrawn as a defect and reclassified here as a
> stale-base error of mine.

The cause was a **base-SHA error, not a misread comment**. Two artifacts differ:

| Artifact | `gateway.js` | Tournament tables |
|---|---|---|
| Commit `6455607` (assigned base) | 1,085 lines | in `DEFAULT_TABLES` at `:63`; write policy `:100` grants `tournaments/tournament_boards/tournament_attempts: 'full'` — **the hole as it existed at that commit** |
| **`origin/main` = `35ac9b2`** (actual published tip, **17 commits ahead**) | 1,269 lines | **absent** from `DEFAULT_TABLES` (`:62-67`, 15 names) and blocked by name |

`f162df1`, the "published NodeSend" in the order §1, **does not exist as an object in this repository**
(`git cat-file -t f162df1` → `fatal: Not a valid object name`), so the stated base could not be reconciled
against it. I should have resolved the real remote-tracking ref instead of trusting the given SHA — that is
the mistake, and it is mine.

**What the published code actually does — verified as executable expressions, then by execution** (all at
`origin/main` = `35ac9b2`):

* `ncb/gateway.js:87` — `const TOURNAMENT_TABLES = ['tournaments', 'tournament_boards', 'tournament_attempts'];`
* `:88` — `const TOURNAMENT_GATEWAY_REFUSAL = 'tournament_via_gateway_only';`
* `:165` — `const NEVER_THROUGH_THE_GATEWAY = [...AUTHORITY_TABLES, ...TOURNAMENT_TABLES, ...SERVER_ONLY_TABLES, ...CREDENTIAL_TABLES];`
* `:1006-1012` — inside `dataGuard` (declared `:998`): `if (TOURNAMENT_TABLES.includes(table)) { event('ncb_gateway_tournament_table_refused', …); return reply(res, 403, { …, error: TOURNAMENT_GATEWAY_REFUSAL }) }`
* `:1152-1157` — the same refusal on the anonymous public route, so a future widening of the public set cannot make a tournament readable.
* Introduced by commit **`1b3759b` "security(ncb): block tournament tables from generic gateway access"**, an ancestor of `35ac9b2`.

**Executed at the published tip** in my own clone (branch `f/security-review-tip` = `35ac9b2`):
`node verify-tournaments-gateway.mjs` → **221 passed, 0 failed**, with the relay log emitting
`ncb_gateway_tournament_table_refused` for `verb: read`, `create`, `update` **and** `delete`.
`node verify-tournaments-integration.mjs` → **24/24** · `node verify-ncb-gateway.mjs` → **132/0** ·
`node verify-game-delete-bypass.mjs` → **20/20** · `node verify-system-ai-credentials.mjs` → **32/32**.
So the ban is proven on the wire, not only in source.

**Tournament route authorization re-verified as code at the tip.** My earlier citation pointed at
`ns-tourn-release`; the same file is now merged into `main`, so the current path is
`origin/main:tournaments/tournamentAuthorization.js`: `:875` `session = await authenticate(req)`; `:892`
`const userId = String(session.id)` — identity from the session only; `:117` "reads the row's
**owner/club/visibility/status from storage** before deciding anything"; `:121-125` a per-op table
declaring `ownerFromStore: true` on the manage/visibility routes; `:200`
`function resolveTournamentAccess({ row = null, session = null, membership = null })` with `:208`
`const visibility = String(row?.visibility ?? '')` — read off the stored row, never the request; `:156`
refuses unexpected or identity-bearing fields rather than ignoring them.

**Revised verdict: tournament server-side gateway authorization is PROVEN at the published tip.**

**The narrower statement that survives, and it is the one that matters.** `dataGuard` still performs **no
row-level ownership check whatsoever** — `:1026` table-name only, `:1032` verb-only, `:1040-1045` id/query
syntax, `:1048` sealed-handle resolution, then it forwards the caller's own `id`, `query` and cookie
upstream. The *only* reason that is not a tournament hole today is the name-based ban at `:1006`. For every
table still granted `full` at the tip (`:98-99`: `user_settings`, `llm_preferences`, `recorded_hands`,
`community_games`, `replay_attempts`, `game_analysis_reports`) the row boundary is delegated entirely to
vendor RLS. **That is P6, and it is now the top item in this document.**

*Action for the coordinator:* nothing to implement. The obligation is integration hygiene — confirm
`1b3759b` is an ancestor of every candidate descending from `main`, and ensure no `6455607`-based branch is
merged over it. Note also that the protected owner checkout `C:\Users\denis\Github\NodeSend` has
`ncb/gateway.js` **dirty (+55/−4)** containing this same fix while its HEAD is still `6455607` — an
in-flight edit in a protected tree, which this review left untouched (dirty count still 15).

### P2 — Replace the two single-column uniques on `club_collection_boards` with one composite unique
**Kind: DDL.**

> **Evidence kind — stated plainly because it is not what §0 calls PROVEN.** The claim that the live
> `club_collection_boards` table "carries TWO single-column uniques (one on `collection_id`, one on
> `board_number`)" is **repository prose describing the owner's earlier NCB MCP schema verification**, not
> something I could read out of code. The literal is `origin/main:.env.example:477-481`, which continues
> "**and is blocked precisely because of it**: board numbers are only meaningful inside their own
> collection, so a global unique on `board_number` refuses the second club that stores a board numbered
> '1'. Do not repeat that here." The same prose appears at `ns-tourn-release/.env.example:460-463`.
> Corroborating *code* facts I did verify: `clubs/clubSchema.js` declares exactly one unique in the whole
> contract — `MEMBERSHIP_UNIQUE_KEY = ['userId']` at `:179`, i.e. **no unique is declared for boards at
> all** — and `getBoard` addresses the pair and refuses ambiguity rather than choosing
> (`clubs/clubNcbStore.js:774, 784` `unavailable: 'ambiguous_board_row'`). So: the *absence* of a
> composite unique in the contract is code-confirmed; the *presence* of two single-column ones is a
> recorded observation I could not re-measure offline. **The `DROP INDEX` statements below must not be
> run until the actual index list is read back from NCB.**

```sql
-- PROPOSED
ALTER TABLE club_collection_boards DROP INDEX club_collection_boards_collection_id_idx;  -- if single
ALTER TABLE club_collection_boards DROP INDEX club_collection_boards_board_number_idx;   -- if single
CREATE UNIQUE INDEX uq_club_collection_boards_collection_board
    ON club_collection_boards (collection_id, board_number);
CREATE INDEX ix_club_collection_boards_collection_id ON club_collection_boards (collection_id);
```

*Ownership semantics:* unchanged — the board is owned by its collection, the collection by its club
(`clubAuthorization.js:312-321`), not by the uploading member.*Required RLS:* none additional. The table is already banned from the browser path
(`ncb/gateway.js:68-69`) and every store read re-filters returned rows in code — verified in my own
base clone at `bm-f-sec/clubs/clubNcbStore.js:571-573` (`listPublishedCollections`) and `:615-617`
(`listBoards`, whose comment states the reason: "a filter the backend ignored must not become a
cross-club leak").
*Existing-data compatibility:* **must pre-flight.** A plain `CREATE UNIQUE INDEX` fails if two rows
already share `(collection_id, board_number)`. Run
`SELECT collection_id, board_number, COUNT(*) FROM club_collection_boards GROUP BY 1,2 HAVING COUNT(*)>1;`
first. The historical measurement (collections/boards empty) means this is very likely free, but that
number is not current and must not be assumed.
*Rollback:* drop the composite, re-create the two singles.
*Reason it is necessary:* today duplicate `(collection, board_number)` is prevented **only by code**
— validator `clubs/clubBoardValidator.js:146` (`duplicate_board_number`, in one submission only; the
`Set` is `:138`), publish-time re-check `clubs/clubNcbStore.js:720-722`, and read-time ambiguity
refusal `clubs/clubNcbStore.js:784`, which answers `unavailable: 'ambiguous_board_row'`. Two
concurrent imports, or one import whose read-back was lost, can therefore leave a collection
permanently unopenable, because `getBoard` (`:774`) addresses the pair and refuses to choose
(`clubBoardValidator.js:44-51` also confirms the VARCHAR(10) width). Separately, the relay's own note
(`ns-tourn-release/.env.example:455-458`) names this exact defect: single-column uniques are what
`club_collection_boards` has, "and that is exactly why a second club cannot store a board numbered 1."
The board route addresses boards by external number
(`clubAuthorization.js:921-941`), so the pair *is* the identity and must be unique at the storage layer.

### P3 — Personal PBN library: three new tables
**Kind: DDL. Agent D has landed the domain layer (`bm-d-pbn a04fb08`, +3,818 lines); there are NO
server tables, and its server adapter deliberately fails closed with `not_migrated`
(`bm-d-pbn/src/services/personalPbnStore.js:21, 40, 49`). The DDL below is therefore derived from the
landed code so that applying it unblocks that code instead of inventing a second contract.**

Row shapes read from the shipped source: collection `personalPbnLibrary.js:390-397`, board
`:299-330`, ownership filter `personalPbnStore.js:70-71, 84, 112-114, 130, 157`, viewer requirement
`personalPbnLibrary.js:117-120` ("A viewer is a session identity, not a name typed into a form"), and
`ownerScopeOk` `personalPbnStore.js:59-60` (`viewerId === ownerId`).

```sql
-- PROPOSED. Ids are minted STRINGS with a `plc`/`plb` prefix (personalPbnLibrary.js:302, :391).
-- Do not declare these BIGINT -- the code already mints prefixed strings.
CREATE TABLE personal_board_collections (
    id               VARCHAR(64) PRIMARY KEY,  -- minted `plc...`; internal identity only
    user_id          VARCHAR(64)  NOT NULL,    -- NCB write-stamp. NOT the owner. See below.
    owner_user_id    VARCHAR(64)  NOT NULL,    -- authoritative application owner
    name             VARCHAR(120) NOT NULL,
    visibility       VARCHAR(16)  NOT NULL DEFAULT 'private',  -- the only value the code emits (:379, :394)
    contract_version VARCHAR(16)  NOT NULL,    -- the store already stamps it (:93)
    created_at       DATETIME     NOT NULL,
    updated_at       DATETIME     NOT NULL
);
CREATE INDEX ix_personal_collections_owner ON personal_board_collections (owner_user_id, updated_at);

CREATE TABLE personal_collection_boards (
    id                   VARCHAR(64) PRIMARY KEY,  -- minted `plb...`
    user_id              VARCHAR(64)  NOT NULL,    -- NCB write-stamp, same caveat
    owner_user_id        VARCHAR(64)  NOT NULL,    -- denormalised deliberately; see reason
    collection_id        VARCHAR(64)  NOT NULL,
    board_number         VARCHAR(10)  NOT NULL,    -- EXTERNAL label. Never an internal identity.
    board_number_source  VARCHAR(16)  NOT NULL,    -- 'tag' | 'position'
    source_ordinal       INT          NOT NULL,    -- position in the file when no tag existed
    dealer               VARCHAR(6)   NOT NULL,    -- FULL seat NAME North/East/South/West. See note.
    vulnerability        VARCHAR(4)   NOT NULL,    -- None | NS | EW | Both. NOT "All". See P5.
    vulnerability_source VARCHAR(16)  NULL,
    hands_json           TEXT         NOT NULL,    -- exactly the four-seat object
    deal_fingerprint     VARCHAR(64)  NULL,        -- content hash; see duplicate note
    source_json          TEXT         NULL,        -- filename, tags, rawDeal, auction, contract. Display-only.
    imported_at          DATETIME     NOT NULL,
    contract_version     VARCHAR(16)  NOT NULL,
    CONSTRAINT uq_personal_boards_collection_number UNIQUE (collection_id, board_number)
);
CREATE INDEX ix_personal_boards_owner ON personal_collection_boards (owner_user_id, imported_at);
CREATE INDEX ix_personal_boards_collection ON personal_collection_boards (collection_id, source_ordinal);

CREATE TABLE personal_board_plays (
    id                VARCHAR(64) PRIMARY KEY,
    user_id           VARCHAR(64) NOT NULL,   -- NCB write-stamp, same caveat
    owner_user_id     VARCHAR(64) NOT NULL,
    board_id          VARCHAR(64) NOT NULL,
    collection_id     VARCHAR(64) NOT NULL,
    recorded_hand_id  VARCHAR(64) NULL,       -- link into recorded_hands, by reference only
    played_at         DATETIME    NOT NULL
);
CREATE INDEX ix_personal_plays_owner ON personal_board_plays (owner_user_id, played_at);
CREATE INDEX ix_personal_plays_board ON personal_board_plays (board_id);
```

**`dealer` is a full compass NAME, not a letter**, in the landed code
(`personalPbnLibrary.js:308` passes `record.dealer` straight from the importer, whose `DEALER_LETTERS`
/ `SEAT_LOOKUP` normalise letters to names, `greta-conv/src/services/pbnImport.js:76, 82`). This
deliberately differs from `club_collection_boards`, where the relay expects a letter — the reason is
stated at `clubs/clubBoardValidator.js:21-22`: the relay receives an *already-imported* object. **Do not
let a personal board be inserted through the club-shaped dealer grammar**; the migration must match its
consumer, or every personal import fails `invalid_dealer`.

*Ownership semantics.* The landed code already gets this right and the DDL must not undo it: rows are
keyed on **`owner_user_id`**, and `personalPbnLibrary.js:60` states ownership is read "from the record
(`collection.owner_user_id`) and never accepted from" the caller. Keep that distinction at the storage
layer, because this is the mistake already made and corrected once for tournaments: **`user_id` is NCB's
write-stamp of the writing session, not the owner** (§1.3). The Greta-side contract says it plainly —
"THE OWNER KEY IS `owner_user_id`, NOT `user_id`, and the difference is the whole point … with `user_id`
the failure looks exactly like an empty account" (`bm-d-pbn/src/services/tournamentContracts.js:429-433`).
If the relay writes these rows with a service account, `user_id` collapses to one constant. Have the
server adapter refuse at boot against a schema that derives the owner from `user_id` (mirror
`tournamentSchema.js:285-296`). `owner_user_id` is denormalised onto boards and plays so an ownership
filter never depends on a join the REST layer cannot express.

*Required RLS:* **`private` (`WHERE user_id = session_user`) is NOT sufficient and is the wrong policy
here.** These rows must be visible to their owner and nobody else, so the enforcing predicate must be on
`owner_user_id`, or RLS must be defined on `owner_user_id`. If the vendor can only bind RLS to the stamped
`user_id`, the relay **must** write these rows with the owner's own bearer — which means the personal
library must NOT reuse the Clubs service-account client (`clubs/ncbAccountClient.js`). ChatGPT must make
that choice explicitly; it is the same fork that produced the tournament bug.
**The landed isolation is app-enforced only, and the code says so:** authorisation is "the `ownerId`
filter on every method" (`personalPbnStore.js:31`), and its own plant arm proves the checks are
non-vacuous — an owner-blind store "DOES leak another user's rows to the same checks … this is why the
migration requires RLS, not just a filter" (`verifyPersonalPbnLibrary.mjs:662`, arm 12a).

*Duplicate protection.* `deal_fingerprint` is a content hash (`personalPbnLibrary.js:137`), which is the
right answer to the hazard the order names — an external `board_number` must never be a globally unique
internal identity. The unique stays scoped to `(collection_id, board_number)`, and `deal_fingerprint`
lets "same deal twice" be recognised without rejecting a legitimate `Board 7` in another collection. Add
`CREATE INDEX ix_personal_boards_fingerprint ON personal_collection_boards (owner_user_id, deal_fingerprint);`
only if server-side dedupe is wanted — it must **not** be unique, because re-importing one deal into a
different personal collection is legitimate.

*Existing-data compatibility:* none; three new tables, nothing to backfill.
*Rollback:* `DROP TABLE personal_board_plays; DROP TABLE personal_collection_boards;
DROP TABLE personal_board_collections;` — safe because no other feature references them, and the adapter
already answers `not_migrated` when they are absent (`personalPbnStore.js:21, 40, 49`), so rollback
degrades to the **current** shipped behaviour rather than to an error. Children first if a FK is added.
*Reason it is necessary:* the order forbids misuse of `recorded_hands` as collection storage (§1.5 shows
it is a *game record*, ~20 identity/gameplay columns, with no collection concept), and
`club_board_collections` is club-scoped with club-admin authorization (`clubAuthorization.js:312-321`) —
putting personal boards there would require a fake club or expose personal content to every club member.
Until this migration is applied the personal library is **device-local only**: the storage key embeds the
owner id so two accounts on one browser get two partitions (`personalPbnStore.js:28-31`), which is
isolation *within a device* and is **not** cross-device privacy — an owner's library does not follow them
to another machine and is lost with the browser profile. `personalPbnStore.js:20-22` already refuses to
pretend otherwise: a write that "reported success against a table that does not exist would tell the owner
their library was saved." `source_json` stays separate from `hands_json` because the importer states its
own rule at `pbnImport.js:61-62` — "this importer produces nothing that can be handed to a table: practice
always re-opens the bidding from the stored dealer" — so collapsing them would turn display metadata into a
playable auction.

### P4 — Add `created_by_user_id` to `club_board_collections` only if absent; do NOT add board tables
**Kind: DDL, verification-first.**

`clubSchema.js:54` requires role `createdBy` and `.env.example:335` says `created_by_user_id` **is
required by NCB** and is always the verified session id (store `clubNcbStore.js:625-637`). Confirm, do
not re-create. *Reason:* `created_by` is the only authorship record; if the column is missing the relay
fails closed on every import, which looks like a storage outage rather than a schema gap.

### P5 — Normalize vulnerability vocabulary at the storage boundary
**Kind: DDL constraint + code, or code only.**

The importer's storage vocabulary is `['None','NS','EW','Both']` (`pbnImport.js:89`), with `all → Both`
(`:94-100`, `:374`). The relay refuses `All` (`clubs/clubBoardValidator.js:37` declares the stored set,
`:76` refuses anything else, with the detail "the importer normalises \"All\" to \"Both\""). Trickster's
egress flips `Both → All` (`greta-conv/src/services/tricksterBid.js:155`, throws `:206-208`).

The hazard is **un-normalised reads, not writes.** `bridgeAI.js:436-440` tests only
`'Both'|'None'|'NS'|'EW'`; a raw `"All"` evaluating as *not vulnerable* is a wrong answer delivered
silently. `trainingGenerator.js:1865-1873`, `biddingPracticeGenerator.js:537` and `tournamentStore.js:383`
reject `All` (safe). Also `NS`/`EW` hyphenated spellings (`N-S`, `E-W`) are **not** in the importer's
alias map → `VULNERABILITY_UNKNOWN`.

*Proposal:* constrain the column to the four stored tokens
(`CHECK (vulnerability IN ('None','NS','EW','Both'))`) on all three board tables, add `N-S`/`E-W` to the
importer alias map, and make any consumer that reads `vulnerability` from storage go through one
normaliser. *Existing data:* a `CHECK` fails if any row already holds `All`; pre-flight
`SELECT DISTINCT vulnerability FROM tournament_boards` **as the service account** (this is a value
audit, not an isolation claim). *Rollback:* drop the check. *Reason:* one column currently carries two
compatible vocabularies and at least one consumer answers wrongly rather than loudly.

### P6 — Narrow the `shared_readwrite` tables to per-user row isolation
**Kind: RLS (owner-side NCB decision). The largest real exposure in this review.**

Tables and their current gateway policy: `user_settings`, `llm_preferences`, `recorded_hands`,
`community_games`, `replay_attempts`, `game_analysis_reports` (all `full`, `ncb/gateway.js:98-99`),
plus `ai_provider_credentials_1770000000` and the four `ai_quota_*` tables (banned from the browser
path but reached with the caller's bearer — `bridge.js:1070, 1081, 1520`, `.env.example:74-78`).

The repo's own recommendation is that `ai_provider_credentials_1770000000` is the one table where
tightening is *safe and real*, because "every row is owned by exactly one account, and the owner is the
very session whose bearer this relay presents" (`bridge.js:2366-2372`). By the same argument the
quota tables must **not** be tightened blindly: `.env.example:71-78` states there is no server-only
access path, so `private` there breaks the admin routes.

*Proposal, ordered:*
1. `ai_provider_credentials_1770000000` → `private`. Compatible with existing data (rows already
   carry `user_id`). Rollback: revert to `shared_readwrite`; the relay's hand filter keeps working.
2. `user_settings`, `llm_preferences` → `private`. The frontend already filters these reads by
   `user_id` (`settingsService.js:191, 211`), so a correct row is unaffected; a **foreign or
   `user_id`-less row becomes invisible instead of readable**, which is the intended change. Audit
   for such rows first.
3. `recorded_hands`, `community_games`, `replay_attempts`, `game_analysis_reports` → **hold.** These
   have legitimate cross-user reads (share, community, admin export). Do not convert blind.
4. `ai_quota_*` → **hold**, needs a server-only access path first.

*Why this must not be done via administrator SQL as "proof":* the only test that establishes it is the
same row read from two different end-user sessions. `verify-ncb-live.mjs:177-181` records that this
suite *used to* assert cross-user isolation on `user_settings`/`llm_preferences` and was corrected
because that assertion was wrong; `:275, :280` now report `notTested`, and `:207` limits the claim to
a scratch table that was declared `private`. **Per-user isolation has therefore only ever been
demonstrated on a scratch table, never on a production table.** That is the honest state.

### P7 — `dedupe_key` / idempotency for club and personal imports
**Kind: DDL, only if P2/P3 land.**
Club collection import (`clubs/clubNcbStore.js:625`) uses plain inserts, not upserts, with no client
token; a retry of a *failed* import can leave a second draft, because cleanup is best-effort and
"reported, not trusted" (`clubNcbStore.js:654, 672, 674` → `removeCollectionRows` `:685`, whose
leftovers are returned rather than assumed gone). Tournaments solved this with
`UNIQUE(dedupe_key)`, which the relay calls "the ONLY duplicate-import protection that is atomic"
(`ns-tourn-release/.env.example:451-453`). Give `club_board_collections` the same nullable-unique
column, and give the personal library the same from the start (already in P3). *Reason:* without it,
duplicate protection is a read-then-write race.

---

## 3. Migration ordering

**Re-ranked after the P1 correction** (P1 withdrew itself, so it no longer heads the list):

```
P6  (RLS narrowing on the still-`full` tables)                <- #1: the only open exposure class
P2  (club composite unique)                                   <- #2: repo says club import is BLOCKED today
P3  (personal library tables + RLS decision)                  <- #3: feature is device-local until this
P4  (verify created_by_user_id)                               <- independent, cheap
P7  (club dedupe_key)                                         <- with P2
P5  (vulnerability CHECK + alias map)                         <- after the board tables are final
P1  (CLOSED in published code; integration check only)        <- verify 1b3759b is an ancestor of each candidate
```

P6 leads because `dataGuard` does no row-level check by design (P1's surviving statement), so for every
still-`full` table the row boundary exists only if the vendor enforces it — and the repo states it does
not. P2 is second on the repo's own words that the shape "blocks" club board import.

P6 must still be applied **last within its own group** in the sense that it is the only class of change
that can turn a working read into an empty one without raising any error; sequence it behind the schema
items so the tables it will govern already exist.

**Also now known from the published tip, which supersedes part of §1:** `main` carries 17 commits my
assigned base did not have, including authorized **game deletion** on the service account
(`838c295`, `81d9141` "close the relay DELETE bypass around authorized game deletion", `cf70be4`
`c03b22f` `0f868b8` `11b54d3` `6428bf2`) and tournament import diagnostics (`5645afd` `cf7d45b`
`da49f84`). The deletion cascade and its cross-player guard are **gated and green**
(`verify-game-delete-bypass.mjs` 20/20, `verify-game-deletion.mjs` present at the tip) — so item 11 of §4
is stronger than the base-only reading suggested: deletion is now server-authorized rather than a raw
gateway `DELETE`, which is exactly the pattern P1/P6 recommend for the remaining tables.

---

## 4. Verification status per required item

PROVEN = executed offline in this review. DISPROVEN = shown to fail at a cited line.
NOT TESTED = no offline method available (all live-NCB-only), stated as such.

| # | Item | Verdict | Evidence |
|---|---|---|---|
| 1 | Authentication | **PROVEN (relay)** | `bm-f-sec/bridge.js:367-382`; executed `verify-ncb-gateway.mjs` 123/0; System AI route registration `verify-system-ai-credentials.mjs` S1 [SRC] |
| 2 | Identity derivation | **PROVEN (relay)** | `bridge.js:297-299` "a user_id in the request body is never consulted"; `ns-tourn-release/tournamentAuthorization.js:883` `userId = String(session.id)`; body-field allow-lists `:98-111`, refusal `:150-171`; executed `verify-session-quota.mjs` 407/0 incl. `T-identity` |
| 3 | Server-side authorization (admin) | **PROVEN at the published tip — earlier "DISPROVEN at `main`" was a stale-base error and is WITHDRAWN** | At `6455607` the three tournament tables sat in `DEFAULT_TABLES` `:63` with write policy `full` `:100`, which is what I reported. Published `origin/main` = `35ac9b2` (17 commits ahead) removed them: `TOURNAMENT_TABLES` `ncb/gateway.js:87`, banned at `:165`, refused by the executable branch in `dataGuard` `:1006-1012` and on the public route `:1152-1157`, introduced by commit `1b3759b`. **Executed:** `verify-tournaments-gateway.mjs` **221/0** (refusal logged for read/create/update/delete), `verify-tournaments-integration.mjs` **24/24**, `verify-ncb-gateway.mjs` **132/0**. Admin authority `tournamentAuthorization.js:297-333`. Remaining truth: `dataGuard` still does **no row-level** check (`:1026`/`:1032`/`:1040-1048`) — fine for tournaments because they are banned by name, and the live reason for **P6** on the still-`full` tables |
| 4 | Resource ownership | **PROVEN (relay) / UNVERIFIED (storage)** | `tournamentAuthorization.js:1190,1212` + store re-assert `tournamentNcbStore.js:488-501`; `clubAuthorization.js:312-321` + the store's `club_scope_mismatch` guard at `clubs/clubNcbStore.js:460, 707, 747` (comment `:705-706`: "Ownership comes from the row, always"); `bridge.js:2562-2564`. Executed `verify-session-quota.mjs` `C-13` (foreign credential id → 403 `CREDENTIAL_FORBIDDEN`, indistinguishable from "no such row"; `C-13b` confirms that refusal charged no quota, contacted no provider and wrote nothing). Storage-layer enforcement NOT TESTED |
| 5 | Club membership enforcement | **PROVEN (relay)** | collapse-to-null at one point `clubAuthorization.js:653-668`; `isEffectiveMembership` `clubSchema.js:170-171`; per-op rules `:323-326, 328-340, 346-352`; executed `verify-clubs-gateway.mjs` **266/0**. Frontend states itself as non-authoritative: `greta-clubs-prep/src/services/clubAccess.js:4-7`, `clubContracts.js:17-22` |
| 6 | Tournament participation enforcement | **PROVEN at the published tip** (was "on branch" only) | `origin/main:tournaments/tournamentAuthorization.js:232, 238` `if (status !== 'published') → 'tournament_not_published'`, mapped to 403 at `:784`, inside the single `resolveTournamentAccess` (`:200`) that receives the **stored** row (`:117`, `ownerFromStore`); publish refused unless boards read back verified — `tournamentNcbStore.js:851-857` `publish_refused_unverified`. Executed 221/0 + 24/24 |
| 7 | Private collection isolation | **APP-ENFORCED ONLY; DISPROVEN at storage; NOT TESTED end-to-end** | Personal library landed at `bm-d-pbn a04fb08` with **no server table** — the adapter fails closed `not_migrated` (`personalPbnStore.js:21, 40, 49`), so today's persistence is device-local localStorage keyed by owner (`:28-31`). Authorisation is the `ownerId` filter on every method (`:31`) with `viewerId === ownerId` (`:59-60`); eight cross-user arms exist (`verifyPersonalPbnLibrary.mjs:266-313, :520`) and arm **12a** (`:662`) is a deliberate plant proving they would fail if the filter were removed — the code itself concludes "the migration requires RLS, not just a filter". For tables that DO exist, the repo states cross-account reads work (`.env.example:466-472`); `verify-ncb-live.mjs:275,280` itself reports `notTested` |
| 8 | Validation & duplicate protection | **PROVEN in code; DISPROVEN as atomic for clubs** | Board grammar/deck legality `clubs/clubBoardValidator.js:64-110` (13-per-seat `:92`, 52 distinct `:109`, VARCHAR(10) width `:44-51`, `All` refused `:76`); `validateBoardRecord` `tournamentBoardValidator.js:64-127`; in-request dupes `clubBoardValidator.js:138,146`, `tournamentAuthorization.js:597`; publish-time dupes `clubNcbStore.js:720-722`; read-time ambiguity refusal `clubNcbStore.js:784`. But no storage unique backs the club pair → **P2**; only `dedupe_key` is atomic (`ns-tourn-release/.env.example:451-453`) |
| 9 | Idempotent writes | **PARTLY PROVEN** | No idempotency-key header anywhere (absent). Read-back-after-write `tournamentNcbStore.js:26-30, 545-560`; replay → `{replayed:true}` `:668-700`. Frontend guard is explicitly *not* exactly-once across tabs: `greta-tourn-release/src/services/tournamentRecording.js:558-560` |
| 10 | Error handling / fail-closed | **PROVEN** | Executed: System AI 32/0 incl. S7 (unreachable/denied/write-refused each keep their own category, stored key+config survive), S5c (denial ≠ absent), S15/S15b (wrong row / two rows refused). 503-vs-401 kept distinct `tournamentAuthorization.js:872-881, 940-944`. Fail-closed quota documented `.env.example:86-89` |
| 11 | Safe deletion | **PROVEN best-effort; orphans POSSIBLE** | Hard sequential deletes, `tournamentNcbStore.js:468-485` with re-read verification `:475-512`, reports `boardsLeftBehind`/`attemptsLeftBehind` `:528-537`, `write_unverified` `:514-527`; clubs in my own clone: `deleteCollection` `clubs/clubNcbStore.js:744-758` → `removeCollectionRows` `:685-694`, which deletes each board row, collects `leftovers`, then removes the parent, and reports `boardsLeftBehind` + the note "sequential delete; the listed rows remain and need attention" (`:754-756`). No transactions exist (`:24-26`). Unpublish is the soft path (`clubAuthorization.js:898`, `clubNcbStore.js:728-740`, which also invalidates the publish proof at `:737`) |

### Client-authoritative scoring — the finding most likely to be missed
Tournament tables carry **no score column** and the routes refuse extra fields, so no tournament score
is client-supplied (`tournamentSchema.js:89-103`; allow-lists `tournamentAuthorization.js:98-111`).
However the *hand result* is browser-computed and browser-stored into `recorded_hands`
(`greta-tourn-release/src/services/handRecorder.js:482` `score: result?.score ?? 0`, `:496`), and
`recorded_hands` is gateway `full` (`ncb/gateway.js:98`) with **no server recomputation anywhere**
(absent). Attempts store only `recorded_hand_id` as a handle
(`tournamentNcbStore.js:659-666`). **NOT TESTED** whether any ranking consumes that score; if
standings are ever derived from it, it is spoofable. Flagging rather than asserting.

---

## 5. System AI — offline evidence re-measured in this review

All executed offline against in-process fakes; no live NCB, no provider call, no paid request.

> **Revalidated at the true published tip `35ac9b2`** (branch `f/security-review-tip`), because the counts
> below were taken at the stale base `6455607`. At the tip:
> `verify-tournaments-gateway.mjs` **221/0** · `verify-tournaments-integration.mjs` **24/24** ·
> `verify-game-delete-bypass.mjs` **20/20** · `verify-ncb-gateway.mjs` **132/0** (was 123/0 — nine arms
> added) · `verify-session-quota.mjs` **407/0** including **SR-1…SR-7 7/7** ·
> `verify-system-ai-credentials.mjs` **32/32** (unchanged) ·
> `verify-system-ai-ownership.mjs` **43/44 FAIL** — a gate that is **committed on no branch**, run from a
> copy in my own clone. Logs: `reports\tip-*.log`.

| Gate | Count | Command (as run) |
|---|---|---|
| `verify-system-ai-credentials.mjs` | **32/32** | `cd bm-f-sec && node verify-system-ai-credentials.mjs` |
| `verifySystemAiAdminTransport.mjs` | **57/57** | `cd bm-f-sec-fe && node scripts\verifySystemAiAdminTransport.mjs` |
| `verifySystemAiQuotaScope.mjs` | **40/40** | `cd bm-f-sec-fe && node scripts\verifySystemAiQuotaScope.mjs` |
| `verifyAiTransportAuth.mjs` | **23/23** | `cd bm-f-sec-fe && node scripts\verifyAiTransportAuth.mjs` |
| `verifySystemConfigRefresh.mjs` | **22/22** | `cd bm-f-sec-fe && node scripts\verifySystemConfigRefresh.mjs` |
| `verify-ncb-gateway.mjs` | **123/0** | `cd bm-f-sec && node verify-ncb-gateway.mjs` |
| `verify-clubs-gateway.mjs` | **266/0** | `cd bm-f-sec && node verify-clubs-gateway.mjs` |
| `verify-ncb-integration.mjs` | **97/0** | `cd bm-f-sec && node verify-ncb-integration.mjs` |
| `verify-session-quota.mjs` | **407/0** | `cd bm-f-sec && node verify-session-quota.mjs` |
| `verify-decision-key-forwarding.mjs` | **48/48** | `cd bm-f-sec && node verify-decision-key-forwarding.mjs` |
| `verify-invitation-reservations.mjs` | **50/50** | `cd bm-f-sec && node verify-invitation-reservations.mjs` |
| `verifyPersonalPbnLibrary.mjs` (agent D, landed `a04fb08` mid-review) | **110/110** | `cd bm-d-pbn && node scripts\verifyPersonalPbnLibrary.mjs` |

`bm-f-sec-fe` is my own clone of `greta-conv` (`be1f969`); it was used instead of the live workspace so
that running the Vite-SSR gates could not write into another agent's checkout.
Note: `verify-system-ai-credentials.mjs` aborts on `S17` unless `npm install` has been run in the clone
(`ncb/gateway.js` requires `express`); 29 arms print first and all 29 passed. That is an environment
artifact, not a defect.

### Behaviour → coverage

| Behaviour | Coverage |
|---|---|
| System AI Save | **COVERED** — S12/S12b in-place rotation + read-back, S14/S14b/S14c blank-field preservation, S16/S16b/S16c unconfirmed-write and confirmed orphan cleanup, S8b refuses undecryptable input before any write, S7 partial-failure leaves both rows intact. Client wire: admin-transport B3/B4/E5-E7 |
| Gameplay credential resolution | **COVERED** — S10, S11 (key is stored ciphertext decrypted, never browser-supplied), S1b/S1c read discipline (presence decided by primary-key route, config read unfiltered). Server path `bridge.js:3647→3660` |
| Tutor credential resolution | **COVERED** — S13 (`tutor` with no row = `config_absent`, never inherits gameplay), S5 (usage normalised/refused server-side) |
| Missing / invalid preference handling | **COVERED** — S5, S5b, S5c, S5d, S6, S6b, S13b, S15b; config-refresh 12-13 (`loadFailed` ≠ `unconfigured`) |
| No unauthorised fallback | **COVERED, including the branch I first called a gap** — S7, S8b, admin-transport G5/G7/G10/G11 (zero requests emitted), paging B1-B6, **and quota-gate SR-1…SR-7 for the `CONFIG_ABSENT` fall-through in both `SYSTEM_AI_REQUIRED` states** (executed 7/7 at the tip). See correction 1 below |
| Personal AI credential ownership | **COVERED at the relay** — `verify-session-quota.mjs` C-13: naming another account's credential id is refused 403 *identically to "no such row"*, so existence is not observable; code `bridge.js:2562-2564`; `credentialMetadata` field allow-list `bridge.js:2573+` |
| **Cross-user credential isolation** | **NOT PROVEN for a live table.** A dedicated offline gate exists (`verify-system-ai-ownership.mjs`, 691 lines) but is **committed nowhere** and measures **43/44, VERDICT: FAIL** on its own `ORPHAN-3` arm. See correction 2 below |

**Corrections to the two gaps above — issued after the base re-derivation at `35ac9b2`.** One is
withdrawn, one is narrowed. My original wording claimed the fall-through branch had no arm; re-checking
the published tip rather than my stale base shows that was wrong.

1. **The `CONFIG_ABSENT` fall-through IS covered — gap WITHDRAWN.** The branch still exists
   (`bridge.js:3744-3745` at the tip: `if (resolved.category === SYSTEM_AI_CATEGORY.CONFIG_ABSENT &&
   !systemAiRequired())` → `{ system: false, reason: "unconfigured" }` → the request proceeds on the
   caller's own credential), but `verify-session-quota.mjs` carries an **SR-1…SR-7 family that exercises
   it directly**: `:2896-2900` `withRequired()` flips `process.env.SYSTEM_AI_REQUIRED` per request inside
   one process; `:2903-2910` **SR-1** hides the config rows and asserts the legacy path is kept with
   `auth=Bearer <PERSONAL>` (the documented rollback state); `:2919-2924` **SR-2** re-sends the *identical*
   request with the flag on and requires 503 `system_ai_required_config_missing`, `lastAuth === ''`,
   `sentCount === 0`; `:2925-2930` **SR-3** proves that refusal reserved nothing, charged nothing and
   **added no dispatch carrying the personal key**, measured as a *count delta* because earlier arms
   legitimately sent that key seconds earlier — so "the key appears somewhere in the capture" would prove
   nothing (`:2915-2918` says exactly that). `:2936-2938` **SR-4** confirms a readable config still bills the
   system key; `:2944-2946` **SR-5** covers an account with no recorded `ai_source`.
   **Executed at the tip: 407/407, SR arms 7/7.** The residual truth is only that `SYSTEM_AI_REQUIRED=1`
   must be set before any P6 RLS arm touches these tables, because SR-1/SR-2 exist precisely to make an
   empty read and a hidden row *decidable* rather than identical.
2. **Cross-user credential isolation remains the one real gap — narrowed, with a caveat.** No offline arm
   can prove a *live* table's policy, and the repo's honesty note stands (`bridge.js`: "NOT A SECURITY
   CLAIM ABOUT NCB … Both tables are `shared_readwrite` at the vendor"). What is proven by execution is
   that NodeSend routes the browser away from the table (arms S17/S18; `ncb/gateway.js`
   `CREDENTIAL_TABLES` / `NEVER_THROUGH_THE_GATEWAY`).
   **Newly found: an ownership + private-RLS migration gate does exist** — `verify-system-ai-ownership.mjs`,
   691 lines, genuinely offline (`NCB_PROXY_BASE = 'https://ncb.test.invalid'`, `globalThis.fetch` replaced),
   which models `private` as the vendor applying `user_id = session_user` itself and pins the transfer of the
   two live configurations plus the two credentials they reference.
   **But it is committed nowhere.** `git log --all -- verify-system-ai-ownership.mjs` → no commits, and
   `git cat-file -t 35ac9b2:verify-system-ai-ownership.mjs` fails; it survives only as an **untracked file in
   the protected owner checkout**. I copied it into my own clone to run it without touching that tree:
   **43/44, `VERDICT: FAIL`**. The single red arm is
   `ORPHAN-3 [SRC]`, which expects ≥1 **code** reference to `system_ai_credentials` in `bridge.js` and finds
   none — and I checked *both* trees: at the tip and in the protected working tree the only two mentions are
   comment lines (`bridge.js:2371`, `:3753`), the resolver supplying the other reference. The arm's own
   expectation therefore looks mis-specified for an architecture that deliberately moved table access into
   `ncb/systemAiCredentials.js` plus the gateway prohibition, rather than indicating a product defect.
   **I am not reporting that arm as passing and I am not reporting isolation as proven.** It needs its author.
   *Coordinator action:* **commit that file to a branch** — an untracked gate in a protected tree is evidence
   nobody else can reproduce, and right now the System AI ownership migration has no runnable committed proof.

Arm counts for scripts I did **not** execute: `greta-clubs-prep/scripts/verifySystemAICredentialPaging.mjs`
(23 arms, A1-A5/B1-B7/C1-C6/D1-D5) belongs to that tree's older browser-reads-the-credential-table
architecture, which `greta-conv` arm S3 asserts has been removed. It was not run here and is not
counted as evidence for `main`.

---

## 6. What could not be verified offline (all of it live-NCB-only)

1. Any table's actual **RLS policy**. Everything in §1 is code-referenced, not vendor-read.
2. Whether the **three tournament uniques exist** as recorded. `ns-tourn-release/.env.example:448`
   states plainly the relay "has not re-measured the indexes, and never will from here."
3. Whether `club_collection_boards` currently holds **duplicate `(collection_id, board_number)`** rows
   (blocks P2) and whether its existing indexes are single-column (blocks the DROP statements).
4. Whether any production row already carries `vulnerability = 'All'` or `'N-S'` (blocks P5).
5. Cross-user isolation for **any** table, from an end-user session (§5 gap 1, P6).
6. Whether `system_ai_config` / `system_ai_credentials` **column types** match the offline fake.
7. Whether the frontend still calls the dead `club_boards` name (`clubContracts.js:45`).
8. Real deletion orphaning — the code *can* leave orphans; whether any exist is unmeasured.
9. Personal PBN authorization against **real storage** — the domain layer is testable offline and is
   (110 arms, executed green: `verifyPersonalPbnLibrary.mjs` **110/110**), but there is no table to
   authorise, so end-user isolation is **NOT TESTED** (P3).
10. Whether standings consume the browser-written `recorded_hands.score` (§4 last item).
