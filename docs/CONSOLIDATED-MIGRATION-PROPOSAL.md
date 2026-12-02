# BridgeMind — Consolidated NCB Migration Proposal (Agent F, security / data architecture)

**For:** ChatGPT (architect + production approval gate).
**Status:** PROPOSAL ONLY. Nothing here has been applied. No migration, no RLS change, no live NCB
read was performed by this review.
**Prepared:** 2026-12-01, offline only.

> ## ⚠ BASELINE DISCREPANCY — read before using any claim in this document
>
> **The NodeSend production baseline stated in the assignment is wrong, and this review's first pass
> inherited that error.**
>
> | Claim | Actual state, verified |
> |---|---|
> | Order §1: "Published production baselines: NodeSend: `f162df1`" | **`f162df1` is not a valid object in this repository.** `git cat-file -t f162df1` → `fatal: Not a valid object name f162df1`. Production NodeSend, as far as this machine can tell, is **`origin/main` = `35ac9b2`** — or **unknown**, if the deployed host is ahead of the last fetch. No fetch from the hosted remote was performed (network to production is prohibited this cycle), so even `35ac9b2` is "the most recent published commit I can see", not a verified deployment. |
> | Task brief: "published NodeSend is `6455607`" | **`6455607` is 17 commits BEHIND `origin/main`.** `git log --oneline 6455607..origin/main` lists 17, headed by `1b3759b security(ncb): block tournament tables from generic gateway access`. |
>
> **Rule applied from here on: every "current" claim names the artifact it describes.**
> * **`[6455607]`** or an unqualified line number in the 1,085-line `gateway.js` range → the stale commit
>   I was assigned. Accurate as history, **not** production truth.
> * **`[tip]`** / `origin/main:…` / line numbers in the 1,269-line `gateway.js` range → `35ac9b2`, the
>   current published code.
>
> This mattered enough to invert one headline: **P1 is withdrawn as a finding and closed** (see §P1).
> The root cause was mine — I cloned the local path, so `origin/main` resolved to the owner checkout's
> *local* `main` (`6455607`) and silently masked the gap; I should have resolved the remote-tracking ref
> and diffed it before calling anything "production". It was **not** a past-tense comment misread; I had
> quoted the executable array literal at `6455607`, which genuinely did contain those tables at that
> commit. Both artifacts were read correctly; only their labels were wrong.
>
> **Second-order warning for downstream agents:** because the assigned base is 17 commits stale, any
> file-level survey taken from `6455607` under-reports. `838c295`/`81d9141` added an authorized
> game-deletion path with real row-level guards, and `5645afd`/`cf7d45b`/`da49f84` reworked tournament
> import failure reporting — none of that exists at my assigned base. Re-derive against `origin/main`
> before reusing any verdict here.
>
> * Branch `f/security-review` = `514f61f` (base `6455607`) — the original pass.
> * Branch `f/security-review-tip` = `35ac9b2` + corrections `a89acea`, `b31910c` — the authoritative pass.
> * Clone `C:\Users\denis\Github\bm-f-sec`. Protected owner checkout untouched (`HEAD 6455607`, 15 dirty).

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

### 0.1 Every DDL and RLS statement in this file is proposal-only

**No migration, schema change, index, `ALTER`, `CREATE` or RLS-policy change has been applied, and none
will be applied by this cycle.** All SQL here — §2 items P2, P3, P4, P5, P7, P9, P10 — is a proposal for
**ChatGPT and the owner** to review and execute. This review performed **no live NCB access of any kind**:
no reads, no schema queries, no permission probes, no writes, directly, indirectly through NodeSend, or
through any other connector. The owner's protected checkout was not written to and is unchanged
(`HEAD 6455607`, dirty = 15).

**And the corollary, which governs how any verification of this document must be read:**
*administrator-context SQL is not evidence about end-user isolation.* Running a query as an administrator
or the service account can confirm that a table exists, that a column has a given width, and that a
unique constraint fires. It **cannot** show that an ordinary signed-in player session is confined to its
own rows, because an administrator session is by definition not confined. Only the same read performed as
two different end users distinguishes those claims — and no such probe was made here. So a future
"verified" note that says *"checked with admin SQL: rows are isolated"* would be proving a different
proposition than the one §4's RLS-CLAIMED rows need. When the owner applies P6/P8/P10, the closing
evidence must be an **end-user-session** read, or the item stays NOT TESTED regardless of what admin SQL
returns.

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
> **What did NOT change at the tip, stated precisely:** `dataGuard` still performs **no row-level check on
> `read`, `create` or `update`**. It *does* now check the owner on **`delete`**, but only on two table pairs
> (`:1018` blocks `game_analysis_reports`/`replay_attempts`; `:1061` runs `guardCallerDelete` `:972-996` on
> `recorded_hands`/`community_games`) — added by `81d9141`. That is the finding that should have led this
> document, and it is P6.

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

**The narrower statement that survives, and it is the one that matters.** `dataGuard` performs **no
row-level ownership check on `read`, `create` or `update`** — `:1026` table-name only, `:1032` verb-only,
`:1040-1045` id/query syntax, `:1048` sealed-handle resolution, then it forwards the caller's own `id`,
`query` and cookie upstream. The *only* reason that is not a tournament hole today is the name-based ban at
`:1006`. **One qualification I must state rather than overclaim:** the tip *did* add a real row-level check,
but for **`delete` only** and on **two table pairs only** — `:1018` blocks `game_analysis_reports` and
`replay_attempts` outright, and `:1061` runs `guardCallerDelete` (`:972-996`, comparing the row's owner
column against the sealed-handle caller id, failing closed at `:987-989`) on `recorded_hands` and
`community_games`. Added by `81d9141`. For the still-`full` tables under **read/create/update**
(`:148-149`: `user_settings`, `llm_preferences`, `recorded_hands`, `community_games`, `replay_attempts`,
`game_analysis_reports`) the row boundary remains delegated entirely to vendor RLS, which the gate's own
control arm X1 says does not protect a row. **That is P6, and it is now the top item in this document.**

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
**Kind: RLS (owner-side NCB decision). Re-verified against `origin/main` = `35ac9b2` [tip] as requested,
and NARROWED by the 17 commits my assigned base was missing.**

Tables and their current gateway policy: `user_settings`, `llm_preferences`, `recorded_hands`,
`community_games`, `replay_attempts`, `game_analysis_reports` (all `full`, `ncb/gateway.js:148-149`
[tip]), plus `ai_provider_credentials_1770000000` and the four `ai_quota_*` tables (banned from the
browser path but reached with the caller's bearer — `bridge.js:1070, 1081, 1520`, `.env.example:74-78`).

**What the 17 missing commits changed: the exposure is now DELETE-free, but not READ/UPDATE-free.**
The game-deletion work (`838c295` authorized deletion on the service account, `81d9141` "close the relay
DELETE bypass around authorized game deletion") added genuine **row-level** guards inside `dataGuard` —
the only place in this relay that compares an owner value at all:

* `ncb/gateway.js:116` [tip] — `const CALLER_DELETE_BLOCKED = ['game_analysis_reports','replay_attempts'];`,
  refused outright at `:1018` with `game_record_via_admin_route_only` (`:117-118`).
* `:119` [tip] — `CALLER_DELETE_OWNER_COLUMN = { recorded_hands: 'user_id', community_games: 'user_id' }`,
  enforced at `:1061-1062` via `guardCallerDelete` (`:972-996`): caller id taken from the **sealed handle**
  only (`:973`, 401 at `:974-976` when unbound); row read at `:978`; matched by id at `:984`; 404
  `not_found_or_not_yours` at `:985`; **403 `ownership_unverifiable` when the owner column is empty
  (`:987-989`) — it fails closed instead of guessing**; 403 `not_record_owner` when `owner !== callerId`
  (`:991-993`).
* **Both guards are gated on `verbName === 'delete'`.** I searched the whole file: the only two
  `verbName === '<verb>'` row checks are `:1018` and `:1061`, and both are delete. So **`read`, `create`
  and `update` on all six `full` tables still have no relay-side row check whatsoever** — for those verbs
  the row boundary remains delegated entirely to vendor RLS, which the repo documents as
  `shared_readwrite`.
* Executed proof, including of the limit: `verify-game-delete-bypass.mjs` **20/20** [tip]. Its arm **X1**
  is the control that matters — *"the vendor alone does NOT protect a row — B deletes A's game straight
  through (so the relay guard is the only defense)"*. Arm **1c** shows an `administrator` session is
  refused too (a session role is not ownership); **1d** that claiming the real owner in the query or body
  buys nothing; **3b** that the block is on DELETE ONLY and reading/writing still works; **5b** that
  unpublish does not extend to another player's row.

**Revised P6 claim (narrower than the base-only reading, still real):** the open exposure is
**cross-account READ and UPDATE** of `user_settings`, `llm_preferences`, `recorded_hands`,
`community_games` — plus cross-account **READ** of `replay_attempts` and `game_analysis_reports`, whose
delete is now closed. One player reading another's settings, preferences, hand history or published-game
rows, or overwriting them, remains possible at the relay. **Nobody should report the delete guards as if
these tables were now isolated.**

**Consequent recommendation, and it is the stronger half of P6:** `guardCallerDelete` is the template to
extend. It is a relay-side owner comparison that holds *whether or not* the vendor isolates rows, and arm
X1 proves the vendor does not. Prefer adding the same owner-column check to the **read** and **update**
verbs on these tables over relying on the RLS change below; treat RLS as defence in depth, not as the
control.

The repo's own recommendation is that `ai_provider_credentials_1770000000` is the one table where
tightening is *safe and real*, because "every row is owned by exactly one account, and the owner is the
very session whose bearer this relay presents" (`bridge.js:2366-2372`). By the same argument the
quota tables must **not** be tightened blindly: `.env.example:71-78` states there is no server-only
access path, so `private` there breaks the admin routes.

*Proposal, ordered:*
1. `ai_provider_credentials_1770000000` → `private`. Compatible with existing data (rows already
   carry `user_id`). Rollback: revert to `shared_readwrite`; the relay's hand filter keeps working.
2. ~~`user_settings`, `llm_preferences` → `private`.~~ **DISPROVEN as a safe change — retracted.**
   My earlier reasoning ("the frontend already filters these reads by `user_id`, so a correct row is
   unaffected") was wrong: three shipped features **depend on unfiltered cross-account reads** of
   `user_settings` — `publicProfileService.js:23`, `aiSource.js:554` and `:623` (limit 1000 at `:538`),
   `recordedHandsService.js:998`, `clubApiTransport.js:101` — plus two by-design indexed cross-account
   lookups at `userProfileService.js:109, :157`. Arm **R3** executes the break: under `private` the
   directory scan returns `rows=1 of which own=1`, so every other player silently loses their nickname,
   season level and roster label. `llm_preferences` is not in that dependency set and may still be
   narrowed — verify the shipped reads before applying. **Use P8 instead for `user_settings`: keep the
   cross-account READ, close the cross-account WRITE.**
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

### P8 — Extend the `guardCallerDelete` owner check to `read` and `update`  **[THE SECURITY SPINE]**
**Kind: relay code, not DDL. This is the item that makes tournaments, club collections and the personal
library safe, because all three sit behind a gateway whose reads are vendor-RLS-only — and P6/arm X1 proved
vendor RLS is not a defense.**

**The executed basis.** `verify-gateway-read-write-exposure.mjs` (**41/41**, added by this review at the
tip `35ac9b2`) measures, per table, that B's unfiltered list read returns A's rows
(`rows=3 sawA=true`), B reads A's row by id (`returned=1`), **B updates A's row and the row really changes
at the vendor** (`note=written-by-B`), an ownerless row is writable by anyone (`taken=true`), and a
caller-supplied `user_id` is forwarded verbatim on create (`body.user_id=user-aaaa session=user-bbbb`).
Three controls make those numbers mean something rather than merely agree with me:
* **C1** — the harness detects a guard where one exists: the same cross-account *delete* answers 403
  `not_record_owner` and the row survives. Without C1 the "exposed" results would be unfalsifiable.
* **C2** — second-order: the *identical* delete sent straight to the vendor **succeeds** (`rowGone=true`),
  locating the guard in the relay rather than in my fake.
* **P1** — the plant: flip the vendor to `private` and **every** exposure arm goes quiet. So the arms
  measure isolation, not my expectation of it.

**All six tables do carry an owner column**, which I verified rather than assumed:
`user_settings`/`llm_preferences` (`settingsService.js:332-333, 489, 780`), `recorded_hands`
(`recordedHandsService.js:238, 1222`) and `community_games` (`gateway.js:119`, shipped
`CALLER_DELETE_OWNER_COLUMN`), `replay_attempts` (`replayEligibility.js:96`), and
`game_analysis_reports` — where my first grep said "no `user_id`" and was **wrong**: it is set
dynamically at `gameAnalysisService.js:250` (`params.set('user_id', scopedUser)`), after a client-mismatch
guard at `:244`. So no table needs a join to find its owner; the check generalises as-is.

**Proposed shape** — generalise the existing function rather than write a second one, so the fail-closed
rule cannot drift between verbs:

```js
// ncb/gateway.js — rename and parameterise the existing guardCallerDelete (:972-996).
async function guardCallerRow({ table, id, ownerColumn, verb, resolved }) {
  const callerId = String(resolved?.session?.userId ?? '').trim();
  if (callerId === '') return { status: 401, body: { error: 'invalid_session', reason: 'handle_names_no_account' } };
  if (!id) return needsScopeDecision({ table, verb, callerId });   // list read: see below
  const read = await ncb.data('read', table, { id: '', query: `id=${encodeURIComponent(id)}&limit=1`,
                                             cookie: resolved.cookie });
  if (read.kind !== 'ok') return { status: 503, body: { error: 'storage_unavailable',
        detail: 'ownership could not be verified; nothing was returned or written' } };   // fail closed
  const row = rowsOf(read).find((r) => String(r?.id ?? '') === String(id));
  if (!row) return { status: 404, body: { error: 'not_found_or_not_yours' } };
  const owner = String(row?.[ownerColumn] ?? '').trim();
  if (owner === '') return rowGuardPolicy({ table, verb, owner: '', callerId });          // see OWNERLESS
  if (owner !== callerId) return verb === 'read'
    ? { status: 404, body: { error: 'not_found_or_not_yours' } }                            // do not leak existence
    : { status: 403, body: { error: 'not_record_owner' } };
  return null;   // ours: allow
}
```

Called from `dataGuard`, replacing the two delete-only sites (`:1018`, `:1061`) with a verb table:
`read` → guard when an `:id` is present; `update` → guard always by `:id`; `delete` → unchanged, plus the
existing `CALLER_DELETE_BLOCKED` short-circuit; `create` → **strip `user_id` from the forwarded body**
rather than trusting vendor stamping (arm `T-<table> create` shows it is forwarded verbatim today).

**The fail-closed empty-owner rule, and what it breaks.** The delete guard today answers 403
`ownership_unverifiable` when the owner column is empty (`:987-989`) — correct for a destructive verb, and
the arms show such rows are reachable (`taken=true`). Reusing that verbatim for **read** would be a
regression, not a hardening: every ownerless legacy row would vanish from its owner's own history and from
admin screens, with a 403 that reads like a permissions bug. Recommend an explicit asymmetry:
* `update`/`delete` on an ownerless row → **403 `ownership_unverifiable`** (unchanged; still fails closed);
* `read` of a single ownerless row by id → **allow it but stamp `ownership: "unverified"` on the response**,
  so a screen can show it and the operator can still find it;
* list reads → leave unfiltered rows visible only for the tables with a legitimate directory purpose (below),
  otherwise **inject `user_id=<callerId>` into the forwarded query** — the smallest change that closes the
  hole without a per-row read fan-out.
Pre-flight, as the service account (a value audit, never an isolation claim):
`SELECT COUNT(*) FROM <t> WHERE user_id IS NULL OR user_id = '';` per table.

**What breaks, and it is the reason P6 item 2 is now DISPROVEN.** Three shipped features **depend on
reading other accounts' `user_settings` rows** and will empty out under `private` RLS:
`publicProfileService.js:23` (nickname/avatar for Friends and the seat label), `aiSource.js:554` and `:623`
(admin account directory; `USER_SETTINGS_READ_LIMIT = 1000` at `:538`), `recordedHandsService.js:998`
(season levels), `clubApiTransport.js:101` (roster names — its own comment at `:94-96` records that an
earlier `read/user_settings?user_id=` was *replaced* because gate F1b refused that shape). Plus two
**by-design** cross-account indexed reads at `userProfileService.js:109, :157` (nickname availability).
Arm **R3** executes the consequence: under `private`, the directory scan returns `rows=1 of which own=1`,
i.e. every other player silently becomes unnamed. `publicProfileService.js:6-9` already says this in prose —
`user_settings` is `shared_readwrite`, "any signed-in session may read every row AND write every row …
NOT a protection NCB enforces".

**Therefore the correct change is asymmetric, not a policy flip:**
`user_settings` stays **readable across accounts** (it is the public identity table, and projection to
`nickname`/`display_name`/`avatar_url` is a frontend choice, `:26-33`) but becomes **`create`-only plus
owner-checked `update`** — no player may write another's settings row. Same for the other five: read is
scoped by injected `user_id` **except** where a directory purpose is documented.
*Ordering:* land **before** P6's RLS arms. It is relay-side, so unlike P6 it works whether or not the
vendor isolates anything — which is precisely what C2 and X1 demonstrate.
*Rollback:* per-verb, revert the commit; the existing delete guard is untouched, so rollback returns to
today's state and no further.
*Reason it is necessary:* B, C and D all assume "the gateway authorizes rows". It does not. Arm C2 shows
the only thing standing between two accounts on five of these six tables is a check that currently runs on
one verb.

### P9 — Widen `tournament_boards.dealer` / `.vulnerability` to `VARCHAR(8)`; `tournaments.description` optional
**Kind: DDL. REQUIRED before live PBN imports work (agent B's condition a, from `bm-b-ns f1cf33d`).**

> **CONFIRMED vs PROPOSED, separated deliberately — this is the item where my own P2 lesson applies.**
> After P2 I learned that `.env.example` prose recording an earlier NCB MCP check is **not** code
> evidence, so the two halves below are labelled differently and neither borrows the other's strength.

**CONFIRMED in shipped code (I opened each line, both writers, at the tip):** the values these columns
must hold are **full seat names and full vulnerability words**:
* `clubs/clubBoardValidator.js:36` — `const DEALERS = SEATS`, and `SEATS` at `:35` is
  `['North','East','South','West']` → **longest value 5 characters**.
* `clubs/clubBoardValidator.js:37` — `VULNERABILITIES = ['None','NS','EW','Both']` → **longest value 4
  characters**.
* `tournaments/tournamentBoardValidator.js:31-32, 76-83` — the tournament validator **imports those exact
  domains** rather than redefining them, so the same values are what a tournament row stores.
* Written at `tournaments/tournamentNcbStore.js:634-635` (`[C.boards.dealer]: eq(board.dealer)`) and read
  back at `:532-533`; the frontend writes the same at `tournamentStore.js:847` via
  `readSeat(board.dealer)` with `TOURNAMENT_SEATS = ['North','East','South','West']`
  (`greta-tourn-release/src/services/tournamentStore.js:90`).
* **So `VARCHAR(8)` is comfortably sufficient: 5 and 4 are the real maxima, with headroom.**

**NOT CONFIRMED — and stated as a derived bound, not a measurement:** the *deployed* column width. The
only source is agent B's failure analysis, which is explicit about its own limit: the vendor returned
`value_too_long(Data too long for column 'dealer')` for **all 32** boards including the 4-character
`East`/`West`, while a modelled width-4 column would have refused only the 16 `North`/`South` rows —
therefore **≤3 characters**, and "the exact definition is still not inspectable (NCB MCP blocks column
DDL), so ≤3 is a derived bound, not a measurement of `SHOW CREATE TABLE`"
(`ns-publish-prep/TOURNAMENT-IMPORT-P0-EVIDENCE.md:161-165`; also `:140, 146-157`).
`.env.example:440-441` records the columns as present and says "Nothing outstanding", which is
**contradicted by that failure** — do not treat it as confirmation.

```sql
-- PROPOSED (owner-executed; proposal-only, see §0 and the banner)
ALTER TABLE tournament_boards      MODIFY COLUMN dealer        VARCHAR(8) NOT NULL;
ALTER TABLE tournament_boards      MODIFY COLUMN vulnerability VARCHAR(8) NOT NULL;
ALTER TABLE tournaments            ADD COLUMN  description     VARCHAR(2000) NULL;   -- OPTIONAL, see below
```

**Two corrections to the brief I was given, because they change what the DDL must do:**
1. **`All` and the letters `N/E/S/W` never reach these columns and must not drive the width.** The relay
   refuses them *before* storage: `invalid_dealer` unless the value is a full name
   (`tournamentBoardValidator.js:76-77`) and `invalid_vulnerability` unless it is one of the four stored
   words, with the detail "the importer normalises \"All\" to \"Both\"" (`:79-83`). So widening for
   `All`/letters is unnecessary — and **normalising to seat codes must NOT be done**, exactly as B
   concluded: the read path would then reject its own data, because `readSeat` returns null for anything
   outside the full-name vocabulary (`tournamentStore.js:388, 441, 541`). If a raw `All` is ever seen in
   storage, that is the **P5** vocabulary bug, not a width problem.
2. **The width is a real blocker while the description is not,** and the difference is a named fallback:
   `tournaments.description` is optional-with-known-fallback, not required. When the schema names no such
   column the store answers `description_unsupported` — detail "the deployment schema names no
   tournaments.description column; add it or import without a description"
   (`bm-b-ns/tournaments/tournamentNcbStore.js:611, 895`) — and that reason maps to **503**
   (`tournamentAuthorization.js:846`). Arm **16h** proves it fails closed: 503 for a NON-empty description
   **and nothing written** (`bm-b-ns/verify-tournaments-gateway.mjs:2575-2576`). So an empty description
   works, and a non-empty one is refused loudly rather than silently dropped. **Classify: optional.**

*Ownership semantics:* unchanged — `owner_user_id` on `tournaments` (§1.3), boards inherit their
tournament's scope; no new owner column is introduced here.
*Indexes / unique constraints:* none new. The existing
`UNIQUE(tournament_boards.tournament_id, board_number)` (§1.3) is unaffected by a widening.
*Migration ordering:* **before** P10 (a scores table for boards that cannot be imported is useless) and
**before** any live PBN import is advertised. Independent of P8, but see the P8 note at the end — the
widening does nothing for authorization.
*Existing-data compatibility:* widening a VARCHAR **cannot truncate or lose data** and needs no backfill
(`reports/.../NCB-HANDOFF-FINAL-2-tournament-dealer.md:208`). `description` is `NULL`-able and additive,
so existing rows are untouched and the app keeps answering `description_unsupported` until the column is
named in `TOURNAMENT_NCB_SCHEMA_JSON` — **the DDL alone is not sufficient; the schema config must name it.**
*Rollback:* reverting to a narrower VARCHAR is the dangerous direction — it fails if any stored value
exceeds the old width. Since today's deployed width is already *smaller* than the values being written,
rollback to it re-breaks imports rather than restoring safety. Treat as effectively one-way and record
that before applying.
*Reason it is necessary:* without it, every multi-board PBN import fails at the column rather than at
validation, with a vendor prose error the user cannot act on. B ships the whole lifecycle otherwise.

### P10 — `tournament_scores`: score-based matchpoint standings
**Kind: new table (a widening cannot do this). FEATURE ENABLEMENT, not a security fix. Agent B's
condition c. B ships completion-based standings WITHOUT this table.**

```sql
-- PROPOSED
CREATE TABLE tournament_scores (
    tournament_id      BIGINT      NOT NULL,           -- FK in spirit; NCB REST has no FK
    board_number       VARCHAR(32) NOT NULL,           -- same width grammar as tournament_boards
    player_user_id     VARCHAR(64) NOT NULL,           -- the competitor. NOT `user_id`. See below.
    score              DECIMAL(10,2) NULL,             -- NULL means "board not played". See below.
    recorded_hand_id   VARCHAR(64) NULL,               -- provenance handle into recorded_hands
    computed_at        DATETIME      NOT NULL,
    CONSTRAINT uq_tournament_scores_identity UNIQUE (tournament_id, board_number, player_user_id)
);
CREATE INDEX ix_tournament_scores_standings ON tournament_scores (tournament_id, board_number);
```

**Why that composite UNIQUE *is* the identity.** It is the direct application of the board-identity rule
this document has repeated: **an external PBN board number is not globally unique.** `board_number` is a
display label from the file — up to 32 chars, and real ones are dotted-movement numbers or
session-prefixed labels like `2026-10-11-R1-14` (`tournamentBoardValidator.js` header, `:66-67`). Two
tournaments both holding board 7 is normal, and the shipped code already documents the consequence:
"`board_id` alone is therefore not tournament-unique — two tournaments can both hold a board 7"
(`greta-tourn-release/src/services/tournamentRecording.js:25-34`). So the pair `(tournament_id,
board_number)` scopes the board, and adding `player_user_id` scopes it to the competitor whose result it
is. That triple is the only non-spoofable grain a matchpoint percentage can be computed over — and it
must mirror `UNIQUE(tournament_boards.tournament_id, board_number)` (§1.3) rather than drift from it.
A **one-column** unique on `board_number`, or on `(tournament_id, board_number)`, would be wrong in two
opposite ways: the first repeats the `club_collection_boards` defect of **P2**, the second permits only one
score per board and so cannot express a field at all.

**Ownership semantics — the write path must stay server-only, and there is a hard reason.** B's current
design deliberately holds no scores at the relay: *"The roster answers completion, not outcome: scores live
in the gameplay layer's recorded hands, **and this relay does not read them**, so no number here is a claim
about play quality"* — `basis: 'attempt-rows'` (`bm-b-ns/tournaments/tournamentNcbStore.js:864-866`),
sorted by `boards_completed`, then `attempts`, then `user_id` as a deterministic tiebreak (`:854`). The
route is query-free and body-free **by construction** (`tournamentAuthorization.js:114-117`, and `:143`
`guard: 'manage'`, `ownerFromStore: true`).
**This table is the first place the relay would touch a score, and the score is browser-derived:**
`handRecorder.js:482` writes `score: result?.score ?? 0` into `recorded_hands`, a table the generic
gateway grants `full` to any session (`ncb/gateway.js:148`) with **no server recomputation anywhere**. My
§4 already flagged that. Therefore:
* `player_user_id` is the **same** `owner_user_id`-style distinction as §1.3 — `user_id` is NCB's
  write-stamp and must never be read as the competitor.
* Inserts/updates must be written **only** by a route that (a) authenticates, (b) confirms the caller
  actually played that `(tournament, board)` via the existing `tournament_attempts` row, and (c) **recomputes
  or verifies** the score against the recorded hand rather than accepting a body value. Without (c) the
  table converts today's honest `basis: 'attempt-rows'` into a **leaderboard anyone can win by PUT-ing a
  number** — turning a "no claim about play quality" screen into a spoofable ranking. That would be a
  security *regression*, which is why P8 stays ranked first and P10 is labelled enablement.

**`score` nullability / what an unplayed board means.** `NULL` = **no result recorded**, which must be
distinct from `0` (a real score of zero: passed out, or a bottom) and from a forfeit. The shipped semantics
require the distinction: `recorded_hands` already stores `score: null` vs `0`
(`adminExportService.js:73`), `tournamentRecording.js:662` defaults `score = null`, and forfeits are
deliberately *taken*, not derived — "a forfeit scores 0 matchpoints … by decree, not by comparison"
(`greta-tourn-release/src/services/season.js:386-390`; `gameStatus.js:178`
`forfeitIsWorseThanAnyCompletion()`). Recommend a separate `result_kind` (or reusing a forfeit flag) rather
than encoding a forfeit as `score = 0`.
**The trap to carry over, already solved once in this codebase:** `computeMatchpointPercent` returns
**100 whenever the field has ≤1 score** (`recordedHandsService.js:1001` — `if (!allScores ||
allScores.length <= 1) return 100`). The season layer documents the consequence and guards it: "a lone
result on an unplayed board is not a result … the field must hold two real bridge scores" (`:1051-1056`,
§19). A standings query over this table must apply the same `>= 2 real scores` rule or the first player to
play an empty board is shown at 100%.

*Indexes:* `uq_tournament_scores_identity` serves upsert and dedupe; `ix_tournament_scores_standings`
serves the aggregation read (`WHERE tournament_id = ? ORDER BY board_number`). Note the known paging defect
B already recorded for `tournament_boards`: `board_number` is a **string**, so a server-side sort is
**lexicographic** — board 1, 10, 11 … 19, 2, 20 (`tournamentStore.js:625-629`), whose stated fix is a
numeric companion `board_index INT` or a zero-padded label. **Do not re-scores' sort by
`tournament_scores.board_number` and then complain the standings page oddly; carry whichever choice the
integrator makes for boards into this table**, and do not paper over it client-side — that file's own note
says a client re-sort "would only reorder the rows already fetched and hide the problem".
*Migration ordering:* **after P9** (no scores without importable boards) and **after P8** (the read/update
exposure must be closed before a table of per-player results becomes reachable through the generic
gateway — otherwise P8's findings apply to it verbatim and every account could read and rewrite every
score row). Independent of P2/P3/P5. Add it to the P6 sub-order as **hold**: it must NOT be granted a
`full` browser policy — declare it **server-only** in `SERVER_ONLY_TABLES`, the same treatment
`tournament_attempts` gets by name ban, and let it be reachable only through `/tournaments/...`.
*Existing-data compatibility:* **no backfill source exists.** The relay has never stored scores, so
tournaments completed before this table lands have **no score rows and cannot acquire them honestly**.
Consequences to state rather than hide: (1) their standings must render as
`basis: 'attempt-rows'` — i.e. completion-based — or show an explicit "no score data for this tournament";
(2) they must **not** be shown a score leaderboard synthesised from `recorded_hands` by a client-side read,
because that re-imports exactly the unsourced, unverified number §4 warned about; (3) any backfill from
`recorded_hands.score` would be a *derived* claim the relay cannot verify (that column is browser-written),
so if the owner wants it, it must be labelled as such on the row, not silently presented as a result.
Recommend: score standings apply **prospectively only**.
*Rollback:* `DROP TABLE tournament_scores;` is clean and complete — no other table references it and B's
completion roster keeps working unchanged, which is the correct rollback property for an enablement item.
*Reason it is necessary:* nothing else. Completion standings ship without it; this table exists only to
answer "who actually played well", and it should be applied when the server-side scoring verification in
the ownership note above is ready, not before.

**Both P9 and P10 are proposal-only.** Nothing in this cycle touches live NCB, applies a migration, or
changes an RLS policy; the DDL is for ChatGPT/the owner to execute, and **administrator-context SQL used
to check any of it would prove column shape at best — never end-user RLS isolation** (§0). Neither item
improves authorization: the moment either table is reachable through the generic gateway it inherits the
read/update exposure measured in **P8**, which therefore remains the top-ranked item in this document.

---

## 3. Migration ordering

**Re-ranked after the P1 correction and the P8 control** (P1 withdrew itself; P8 now heads the list
because it is relay-side and therefore holds whatever the vendor does):

```
P8  (relay owner check on read/update; strip user_id on create)  <- #1 SECURITY SPINE of B, C and D
P6  (RLS narrowing — itself now narrowed: NOT user_settings reads) <- #2; must be asymmetric
P2  (club composite unique)                                   <- #3: repo says club import is BLOCKED today
P3  (personal library tables + RLS decision)                  <- #4: feature is device-local until this
P4  (verify created_by_user_id)                               <- independent, cheap
P7  (club dedupe_key)                                         <- with P2
P5  (vulnerability CHECK + alias map)                         <- after the board tables are final
P9  (tournament_boards dealer/vulnerability VARCHAR(8))      <- REQUIRED for live PBN import; blocks B
P10 (tournament_scores table)                                <- enablement only; strictly AFTER P9 + P8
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
| 3 | Server-side authorization (admin) | **PROVEN at the published tip — earlier "DISPROVEN at `main`" was a stale-base error and is WITHDRAWN** | At `6455607` the three tournament tables sat in `DEFAULT_TABLES` `:63` with write policy `full` `:100`, which is what I reported. Published `origin/main` = `35ac9b2` (17 commits ahead) removed them: `TOURNAMENT_TABLES` `ncb/gateway.js:87`, banned at `:165`, refused by the executable branch in `dataGuard` `:1006-1012` and on the public route `:1152-1157`, introduced by commit `1b3759b`. **Executed:** `verify-tournaments-gateway.mjs` **221/0** (refusal logged for read/create/update/delete), `verify-tournaments-integration.mjs` **24/24**, `verify-ncb-gateway.mjs` **132/0**. Admin authority `tournamentAuthorization.js:297-333`. Remaining truth: `dataGuard` does **no row-level check on read/create/update** (`:1026` name, `:1032` verb, `:1040-1048` id/query/handle) — fine for tournaments because they are banned by name, and the live reason for **P6** on the still-`full` tables. **Correction to my own earlier wording:** delete *is* now row-checked, on two table pairs only (`:1018` blocks `game_analysis_reports`/`replay_attempts` outright; `:1061` runs `guardCallerDelete` `:972-996` on `recorded_hands`/`community_games`). See P6. |
| 4 | Resource ownership | **PROVEN (relay) for delete, ABSENT for read/update; UNVERIFIED (storage)** | **New at the tip:** `guardCallerDelete` (`ncb/gateway.js:972-996`) is the relay's only true row-level owner comparison — sealed-handle caller id (`:973`), row read (`:978`), id match (`:984`), 403 `ownership_unverifiable` on an empty owner (`:987-989`, fails closed), 403 `not_record_owner` on mismatch (`:991-993`) — but it is reached **only** under `verbName === 'delete'` (`:1061`). Executed `verify-game-delete-bypass.mjs` **20/20**, arm **X1** = "the vendor alone does NOT protect a row", arm 3b = "the block is on DELETE ONLY". Plus `tournamentAuthorization.js:1190,1212` + store re-assert `tournamentNcbStore.js:488-501`; `clubAuthorization.js:312-321` + `clubs/clubNcbStore.js:460, 707, 747`; `bridge.js:2562-2564`; `verify-session-quota.mjs` C-13/C-13b. Storage-layer enforcement NOT TESTED |
| 5 | Club membership enforcement | **PROVEN (relay)** | collapse-to-null at one point `clubAuthorization.js:653-668`; `isEffectiveMembership` `clubSchema.js:170-171`; per-op rules `:323-326, 328-340, 346-352`; executed `verify-clubs-gateway.mjs` **266/0**. Frontend states itself as non-authoritative: `greta-clubs-prep/src/services/clubAccess.js:4-7`, `clubContracts.js:17-22` |
| 6 | Tournament participation enforcement | **PROVEN at the published tip** (was "on branch" only) | `origin/main:tournaments/tournamentAuthorization.js:232, 238` `if (status !== 'published') → 'tournament_not_published'`, mapped to 403 at `:784`, inside the single `resolveTournamentAccess` (`:200`) that receives the **stored** row (`:117`, `ownerFromStore`); publish refused unless boards read back verified — `tournamentNcbStore.js:851-857` `publish_refused_unverified`. Executed 221/0 + 24/24 |
| 7 | Private collection isolation | **APP-ENFORCED ONLY; DISPROVEN at storage; NOT TESTED end-to-end** | Personal library landed at `bm-d-pbn a04fb08` with **no server table** — the adapter fails closed `not_migrated` (`personalPbnStore.js:21, 40, 49`), so today's persistence is device-local localStorage keyed by owner (`:28-31`). Authorisation is the `ownerId` filter on every method (`:31`) with `viewerId === ownerId` (`:59-60`); eight cross-user arms exist (`verifyPersonalPbnLibrary.mjs:266-313, :520`) and arm **12a** (`:662`) is a deliberate plant proving they would fail if the filter were removed — the code itself concludes "the migration requires RLS, not just a filter". For tables that DO exist, the repo states cross-account reads work (`.env.example:466-472`); `verify-ncb-live.mjs:275,280` itself reports `notTested` |
| 8 | Validation & duplicate protection | **PROVEN in code; DISPROVEN as atomic for clubs** | Board grammar/deck legality `clubs/clubBoardValidator.js:64-110` (13-per-seat `:92`, 52 distinct `:109`, VARCHAR(10) width `:44-51`, `All` refused `:76`); `validateBoardRecord` `tournamentBoardValidator.js:64-127`; in-request dupes `clubBoardValidator.js:138,146`, `tournamentAuthorization.js:597`; publish-time dupes `clubNcbStore.js:720-722`; read-time ambiguity refusal `clubNcbStore.js:784`. But no storage unique backs the club pair → **P2**; only `dedupe_key` is atomic (`ns-tourn-release/.env.example:451-453`) |
| 9 | Idempotent writes | **PARTLY PROVEN** | No idempotency-key header anywhere (absent). Read-back-after-write `tournamentNcbStore.js:26-30, 545-560`; replay → `{replayed:true}` `:668-700`. Frontend guard is explicitly *not* exactly-once across tabs: `greta-tourn-release/src/services/tournamentRecording.js:558-560` |
| 10 | Error handling / fail-closed | **PROVEN** | Executed: System AI 32/0 incl. S7 (unreachable/denied/write-refused each keep their own category, stored key+config survive), S5c (denial ≠ absent), S15/S15b (wrong row / two rows refused). 503-vs-401 kept distinct `tournamentAuthorization.js:872-881, 940-944`. Fail-closed quota documented `.env.example:86-89` |
| 11 | Safe deletion | **PROVEN best-effort; orphans POSSIBLE; single-row relay deletes now narrowed** | **New at the tip:** generic relay deletes are no longer a free-for-all — `game_analysis_reports` and `replay_attempts` are blocked outright (`ncb/gateway.js:116, :1018`, `game_record_via_admin_route_only`) and must go through `DELETE /games/:id`, which sweeps dependents and verifies removal (`838c295`, `cf70be4`, `c03b22f` "refuse a deletion whose cascade reaches another player's records"); `recorded_hands`/`community_games` keep delete but only on the caller's own row via `guardCallerDelete` (`:972-996`). Executed **20/20** + `verify-game-deletion.mjs` present. Remaining: tournament deletes stay hard and sequential, `tournamentNcbStore.js:468-485` with re-read verification `:475-512`, reporting `boardsLeftBehind`/`attemptsLeftBehind` `:528-537` and `write_unverified` `:514-527`; clubs `clubs/clubNcbStore.js:744-758` → `removeCollectionRows` `:685-694` (collects `leftovers`, then removes the parent; note "sequential delete; the listed rows remain and need attention" `:754-756`). No transactions exist (`:24-26`). Unpublish remains the soft path (`clubAuthorization.js:898`, `clubNcbStore.js:728-740`, invalidating the publish proof at `:737`) |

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
> `verify-system-ai-ownership.mjs` **44/44 PASS** after committing it here (`b31910c`) and fixing the
> file-kind bug in its `ORPHAN-3` arm — it was **43/44** while untracked in the owner checkout and while
> my own `docs/*.md` were being counted as shipped readers.
> Logs: `reports\tip-*.log`, `reports\f-ownership.log`.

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
| **Cross-user credential isolation** | **NOT PROVEN for a live table.** The dedicated offline gate (`verify-system-ai-ownership.mjs`, 691 lines) is now **committed in my clone at `b31910c` and reports 44/44**; its `ORPHAN-3` kind-bug was fixed, not disabled, and re-proved falsifiable. It *models* `private` RLS, so the live policy is still unproven. See correction 2 below |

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
   **RESOLVED AS INSTRUCTED — committed in my clone, not in the protected tree.** It is now tracked on
   branch `f/security-review-tip` as commit **`b31910c`** (`verify-system-ai-ownership.mjs`), copied
   read-only from the untracked file in the owner checkout. The protected tree was **not** written to: it
   still reads `HEAD 6455607`, dirty = 15, and the original file remains there untouched.
   **`ORPHAN-3` was fixed, not disabled.** The arm asks which *shipped* files hold a CODE reference to
   `system_ai_credentials`, but its kind filter excluded only `verify-*`, `.env.example` and `REPORT`, so
   Markdown prose — including this review's own `docs/*.md`, which do name the table — was counted as a
   reader and `readers.length === 3` could never hold in a documented tree. That is a file-kind bug, not a
   product defect: in both trees the only `bridge.js` mentions are comment lines (`:2371`, `:3753`), the
   resolver and gateway supplying the real references. I added exactly one `*.md` exclusion and changed no
   assertion (`bridgeProse.length === 0`, `resolverCode > 0`, `gatewayCode > 0` all untouched).
   **Falsifiability re-measured rather than claimed:** clean tree → **44/44 PASS**, arm printing
   `[bridge.js code lines=0 resolver=1 gateway=1]`; plant `const T = 'system_ai_credentials';` in a scratch
   `.js` → `ORPHAN-3` **FAIL** + `VERDICT: FAIL`; delete the plant → **44/44 PASS**.
   **The isolation verdict is unchanged and stays NOT PROVEN offline.** The gate *models* `private` as the
   vendor applying `user_id = session_user`; it cannot demonstrate a live table's policy, and the repo still
   documents these tables as `shared_readwrite`. Cross-user credential isolation remains P6 work, and its
   committed proof is now reproducible by anyone.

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
5. **The actual deployed width of `tournament_boards.dealer` / `.vulnerability` (blocks P9).** Only a
   *derived upper bound* exists — ≤3 characters, inferred because all 32 boards failed including the
   4-character `East`/`West`, while a width-4 column would have failed only 16
   (`ns-publish-prep/TOURNAMENT-IMPORT-P0-EVIDENCE.md:161-165`, which states NCB MCP blocks column DDL
   inspection). `SHOW CREATE TABLE` as an administrator would settle the width but would **not** settle
   isolation — see §0.1.
6. **Cross-user isolation for any table, from an end-user session** (§5 gap 1, P6, P8). This is the
   single biggest unverifiable item in the document: the exposure is measured against a vendor faked to
   behave as `shared_readwrite`, which the repo records as measured on 2026-11-17 but which this cycle
   could not re-observe.
7. Whether `system_ai_config` / `system_ai_credentials` **column types** match the offline fake.
7. Whether the frontend still calls the dead `club_boards` name (`clubContracts.js:45`).
8. Real deletion orphaning — the code *can* leave orphans; whether any exist is unmeasured.
9. Personal PBN authorization against **real storage** — the domain layer is testable offline and is
   (110 arms, executed green: `verifyPersonalPbnLibrary.mjs` **110/110**), but there is no table to
   authorise, so end-user isolation is **NOT TESTED** (P3).
10. Whether standings consume the browser-written `recorded_hands.score` (§4 last item).
