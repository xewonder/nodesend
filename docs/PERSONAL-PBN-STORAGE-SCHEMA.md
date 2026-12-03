# PERSONAL PBN LIBRARY — PERSISTENT-STORAGE SCHEMA (exact, for owner / ChatGPT approval)

Revision: 2026-12-02 (AGENT D, h3 cycle). Companion to `docs/PERSONAL-PBN-MIGRATION-PROPOSAL.md`,
which carries the design argument; **this file is the schema that gets executed**, and it is the only
place where a column width, a key or a constraint is stated as a number.

Read the status marks before acting on any row of it:

| Mark | Meaning |
|---|---|
| **CONFIRMED-in-code** | A shipped file in this repository enforces it. Cited by file:line. If the column disagreed with these lines the relay would break, so the code is the authority. |
| **ASSERTED** | Chosen by this proposal and consistent with the code, but nothing in the code enforces it and the vendor has **not** been asked. Do not treat an ASSERTED width as measured. |

**Nothing here has been executed.** No DDL, no RLS change and no migration was applied or read against
live NCB during this cycle (both are forbidden by the cycle rules), and the three tables are **absent**
as far as this repository can know: `personal_collections`, `personal_boards` and
`personal_board_plays` appear only in `ncb/personalTables.js`, which exists so the generic relay can
*refuse* them. The schema below is a proposal with an evidence trail, not a description of a live
database.

**Column widths were derived from the validators, never from historical import errors.** The one
place a width was previously inherited — `club_collection_boards.board_number` VARCHAR(10) — is
explicitly rejected: `tournaments/tournamentBoardValidator.js:5-6` records that the 10-character cap
belongs to *that* table, and the personal path runs the tournament validator, whose own cap is 32.

---

## 0. The one decision this file exists to record: `owner_user_id`, not `user_id`

**Decided: option (a).** The application owner column is **`owner_user_id`**, carrying the session user
id the relay read from `resolveSessionUser`; the mount writes with the **bearer-less dedicated service
account**, and the owner of every row is read **from storage** before any decision. Option (b) — a
per-caller-bearer mount — was not chosen, and the reason is enforceability, not preference:

* `user_id` is **not** the person. It is NCB's row-ownership stamp of the *writing* session. Every
  personal row is written by the service account, so `user_id` names the service account on all rows.
  Authorising on `user_id = session user` therefore matches **nothing** for real users while the
  tournament family's earlier bug matched **everything**. `personal/personalSchema.js:21,77-78` refuses
  that mapping at boot, and the boot refusal is exercised in the gate, not assumed.
* Option (b) needs the caller's bearer to reach the vendor. `ncb/nativeClient.js:14` measured that on
  the data family `Authorization: Bearer <anything>` answers **403 "Invalid secret_key."** — the vendor
  does not authenticate a player bearer on data reads the way the relay would need. So (b) is not
  buildable offline today, and (a) is what the shipped code can actually enforce.
* The landed client already keys on `owner_user_id` at twelve read sites
  (`src/services/personalPbnStore.js:70,71,84,93,100,109,112-114,130,136,141,148,157`), so the
  proposal was corrected to the client, not the other way round.

Consequences the owner is accepting with (a): the service account is a **confident reader** of every
private row, so isolation is a property of the relay's routes and not of the vendor's grant; and the
per-user storage quotas are relay-enforced (`personal/personalNcbStore.js:28-31`), so they are code,
not a vendor capability.

Two further adopted corrections, both because shipped NodeSend behaviour contradicts the earlier text:

* **No FK and no `ON DELETE CASCADE` is relied on.** Shipped NodeSend never uses one:
  `games/gameDeletion.js:108`/`:321` refuse a cascade that could reach another owner's child, and
  `clubs/clubNcbStore.js:824-831,893` deletes sequentially and reports leftovers. The STORE owns and
  verifies the cascade (`personalNcbStore.js:deleteCollection` → plays, boards, header, then a
  read-back of all three), and FKs below are **intent documentation only**.
* **`board_number` is VARCHAR(32)** (`tournamentBoardValidator.js:41,46`), and `dealer` /
  `vulnerability` are VARCHAR(8) with CHECKs whose vocabularies are the *stored* spellings
  (`tournamentBoardValidator.js:77,83` — full seat names; `None|NS|EW|Both`, with `All` an
  **input** spelling the importer normalises and the CHECK must make unstorable).

---

## 1. Table names (REQUIRED)

| Role in config | Table | Status |
|---|---|---|
| `schema.tables.collections` | `personal_collections` | **CONFIRMED-in-code** — `ncb/personalTables.js:12`, `personal/personalSchema.js` example, and the blocklist arms |
| `schema.tables.boards` | `personal_boards` | **CONFIRMED-in-code** — same |
| `schema.tables.plays` | `personal_board_plays` | **CONFIRMED-in-code** — same |

The three names are load-bearing **as strings**: `ncb/gateway.js` refuses them on every verb of
`/ncb/data/*` and on `/ncb/public-data/read/:table`, and `personal/personalSchema.js` compares
`schema.columns.owner` against the literal `user_id`. Renaming a table without updating
`ncb/personalTables.js` silently removes it from the blocklist — that is the drift `personalTables.js`
exists to prevent, and it is why the names live in one file.

---

## 2. `personal_collections`

| Column | Type | Constraints | Mark | Why it is needed |
|---|---|---|---|---|
| `id` | VARCHAR(64) | PRIMARY KEY | **CONFIRMED-in-code** | `/^[A-Za-z0-9_-]{1,64}$/` (`personalAuthorization.js:28`, `personalNcbStore.js:32`); the store refuses a non-matching id before dispatch |
| `owner_user_id` | VARCHAR(64) | NOT NULL | **CONFIRMED-in-code** | The only authorisation fact (§0). Stamped by the store from the session (`personalNcbStore.js:114`), never from a body field |
| `name` | VARCHAR(120) | NOT NULL | **CONFIRMED-in-code** | `NAME_MAX = 120` (`personalAuthorization.js:29`); also the delete-confirmation phrase, so it must be typeable and reproducible — no silent truncation allowed |
| `visibility` | VARCHAR(16) | NOT NULL, default `'private'`, CHECK (`'private'`) | width **ASSERTED**, vocabulary **CONFIRMED-in-code** | The store writes only `'private'` (`personalNcbStore.js:112`); the route refuses a caller asking for anything else (`visibility` absent from the allow-list, `personalAuthorization.js:34-43`) |
| `contract_version` | INT | NOT NULL, default 1 | **CONFIRMED-in-code** | `personalNcbStore.js:112` writes 1; the client pins `PERSONAL_LIBRARY_CONTRACT_VERSION` (`personalPbnStore.js:33`) |
| `created_at` | DATETIME | NOT NULL | value AND wire format **CONFIRMED-in-code** (§6.2 closed, `toPersonalVendorUtc`); column type **ASSERTED** | The list query sorts by it (`personalNcbStore.js:93`) |
| `updated_at` | DATETIME | NOT NULL | as `created_at` (same boundary) | Rename audit (`personalNcbStore.js:125`) |

**Keys and indexes**

* `PRIMARY KEY (id)` — **REQUIRED**, **CONFIRMED-in-code** (the store updates/deletes by id).
* `INDEX (owner_user_id, created_at)` — **REQUIRED**, **CONFIRMED-in-code**: this is the exact filter
  and sort the shipped list path issues (`personalNcbStore.js:93`). No other collection query exists.
* `UNIQUE (owner_user_id, name)` — **OPTIONAL**, deliberately *not* in the first execution. It is not
  required by any read, and the vendor's unique-violation text is what the store already discriminates
  for boards (`personalNcbStore.js:69,286`) — collecting duplicate names would change user-visible errors
  for no isolation gain.

---

## 3. `personal_boards`

| Column | Type | Constraints | Mark | Why it is needed |
|---|---|---|---|---|
| `id` | VARCHAR(64) | PRIMARY KEY | **CONFIRMED-in-code** | `plb_…` internal identity; the recorded hand's `board_id` and the play route's `:boardId` both use it. **The display label is never an address** |
| `owner_user_id` | VARCHAR(64) | NOT NULL | **CONFIRMED-in-code** | Redundant with `collection_id` **on purpose**, so the owner-scoped read needs no join and the containment predicate has a column to name (`personalNcbStore.js:228-240`) |
| `collection_id` | VARCHAR(64) | NOT NULL; intent → `personal_collections(id)` | **CONFIRMED-in-code** | Scoped uniqueness + the cascade. Value is read from storage, never from the request (`personalAuthorization.js:241`) |
| `board_number` | **VARCHAR(32)** | NOT NULL | **CONFIRMED-in-code** | `MAX_BOARD_NUMBER_CHARS = 32` and `^[A-Za-z0-9_-]{1,32}$` (`tournamentBoardValidator.js:41,46`). The label **exactly as the file wrote it** |
| `board_number_source` | VARCHAR(16) | NULL | vocabulary **CONFIRMED-in-code**, width **ASSERTED** | `'tag'` or `'position'` (`src/services/pbnImport.js:513`) — keeps a position-derived label recoverable as such |
| `source_ordinal` | INT | NOT NULL | **CONFIRMED-in-code** | `personalNcbStore.js:232`; distinguishes boards whose label came from block order |
| `dealer` | VARCHAR(8) | NOT NULL, CHECK in (`North`,`East`,`South`,`West`) | vocabulary **CONFIRMED-in-code** (`tournamentBoardValidator.js:77`), width **ASSERTED** (max token 5 chars) | Full seat names are the stored spelling; the abbreviation `N` is refused at the gate (measured: arm 6f) |
| `vulnerability` | VARCHAR(8) | NOT NULL, CHECK in (`None`,`NS`,`EW`,`Both`) | vocabulary **CONFIRMED-in-code** (`tournamentBoardValidator.js:83`), width **ASSERTED** (max token 4) | Score-bearing, never inferred. `All` is an input spelling only — the CHECK is where "never storable" stops being a convention (measured: arm 6g) |
| `vulnerability_source` | VARCHAR(16) | NULL | **ASSERTED** | The raw spelling, so a normalisation is always auditable |
| `hands_json` | TEXT | NOT NULL | **CONFIRMED-in-code** (as `handsJson` role) | Four seats × 13 cards. The server must hold the deal: a playable board cannot be assembled from data a client may have edited |
| `deal_fingerprint` | VARCHAR(32) | NOT NULL | **CONFIRMED-in-code** | Route requires `^[A-Fa-f0-9]{8,32}$` (`personalAuthorization.js:260`) |
| `source_json` | TEXT | NULL | **CONFIRMED-in-code** | Verbatim `[Event] [Round] [Dealer] [Auction] [Contract] [Declarer] [Result] [Scoring]` + raw deal. **Historical display only** — never read by an authorisation rule, never used to rebuild an auction |
| `source_filename` | VARCHAR(255) | NULL | **ASSERTED — and currently unbounded in code** | A search field, not an identity. ⚠ §7 check D7: nothing today limits what the client puts here, so a long name either fails the insert or is truncated by the vendor. Bound it at the route before executing |
| `imported_at` | DATETIME | NOT NULL | value AND wire format **CONFIRMED-in-code** (§6.2 closed); type **ASSERTED** | Stable ordering within a collection |

**Keys and indexes**

* `PRIMARY KEY (id)` — **REQUIRED**, **CONFIRMED-in-code**.
* **`UNIQUE (collection_id, board_number)` — REQUIRED, ONE COMPOSITE KEY,
  CONFIRMED-in-code** (`personalNcbStore.js:215-219` pre-checks it, and the offline harness enforces
  it as a pair so a rewrite into two single-column uniques reddens arm 6d). This is the tournament
  shape. **Forbidden:** any single-column unique on `board_number` — that is the confirmed club defect
  which makes the owner's second file unimportable, and the personal library's whole premise is that
  board numbers collide across files by design.
* `INDEX (owner_user_id, collection_id)` — **REQUIRED**, **CONFIRMED-in-code** (`personalNcbStore.js:185`).
* `INDEX (owner_user_id, deal_fingerprint)` — **OPTIONAL**, **CONFIRMED-in-code as a query shape,
  ASSERTED as needing an index** (`personalNcbStore.js:191` reads by owner only; the fingerprint
  comparison happens in memory). Add it only if the owner-scoped set grows past a table scan.
* **Forbidden: UNIQUE on `deal_fingerprint`.** Two events that happen to hold the same cards are not
  the same board; a unique there silently merges them.
* Every board read is `owner_user_id = ? AND id = ?` (`personalNcbStore.js:83-86`), so no further
  index is required for the play path.

---

## 4. `personal_board_plays` (play ledger)

| Column | Type | Constraints | Mark | Why it is needed |
|---|---|---|---|---|
| `id` | VARCHAR(64) | PRIMARY KEY | **CONFIRMED-in-code** | `personalNcbStore.js:279` |
| `owner_user_id` | VARCHAR(64) | NOT NULL | **CONFIRMED-in-code** | Same rule as §0; stamped from the session (`personalNcbStore.js:284`) |
| `board_id` | VARCHAR(64) | NOT NULL; intent → `personal_boards(id)` | **CONFIRMED-in-code** | Which library board was played. Authorisation happens here: a ledger row can only be written against a board **the session owns**, read from storage (`personalNcbStore.js:276-279`) |
| `collection_id` | VARCHAR(64) | NOT NULL | **CONFIRMED-in-code** | Taken from **the board's stored row**, never from the request (`personalNcbStore.js:279`), so the cascade needs no join |
| `recorded_hand_id` | VARCHAR(64) | NULL; intent → `recorded_hands(id)` | **CONFIRMED-in-code** | **The pointer. The hand itself stays in `recorded_hands` and this table stores no deal** (measured: arms 2j/10k). Nullable because the game-deletion feature may remove the hand; the ledger must survive it and show "hand no longer kept" |
| `played_at` | DATETIME | NOT NULL | value AND wire format **CONFIRMED-in-code** (§6.2 closed); type **ASSERTED** | Newest-first listing (`personalNcbStore.js:291-299`) |
| `outcome_json` | TEXT | NULL | **CONFIRMED-in-code** (role), **ASSERTED** (type) | Display copy of contract/declarer/score; the authoritative record remains `recorded_hands` |

**Keys and indexes**

* `PRIMARY KEY (id)` — **REQUIRED**.
* `INDEX (owner_user_id, played_at)` — **REQUIRED**, **CONFIRMED-in-code** (`personalNcbStore.js:291-297`).
* `INDEX (owner_user_id, board_id)` — **REQUIRED**, **CONFIRMED-in-code** (same lines (`:292`), `board_id` filter).
* `INDEX (owner_user_id, collection_id)` — **REQUIRED**, **CONFIRMED-in-code** (`personalNcbStore.js:293`, used by the delete cascade).
* `UNIQUE (recorded_hand_id)` ignoring NULL — **OPTIONAL**, **CONFIRMED-in-code as an expected vendor
  signal** (`personalNcbStore.js:69,286` map a duplicate to `duplicate_play`). Declared in the offline
  harness as null-ignoring. Include it only if one hand must be recordable once; it is *not* what
  makes replay legal — that is `src/services/replayEligibility.js`'s decision, deliberately left in
  the client.
* **No unique on `(owner_user_id, board_id)`** — REQUIRED absence: replaying a board must create
  another row. A unique here would forbid the second attempt the owner explicitly wants.

Browse, history, search and the cascade are **all** served by `owner_user_id` equality plus these
prefixes. The shipped store issues no other filter shape (`personalNcbStore.js:83-86,93,125,185,191,291-294,
299-303`), so anything not covered by these indexes is a query the relay does not make today —
and a column or index added for a query that does not exist is how this table family acquired its
previous defects.

---

## 5. Ownership and RLS — required, and what it does NOT buy

**REQUIRED, and already in code (no vendor action needed):**

1. The three names are blocked in the generic relay on **every verb** and on the anonymous public
   family (`ncb/gateway.js:1042,1200`), and filtered out of `NCB_TABLE_ALLOWLIST`
   (`ncb/gateway.js:474-487,490`), **case-folded in the refusing direction** so a mixed-case name cannot
   re-list them (§8 of this file's evidence).
2. `buildPersonalMount` is mounted **before** `ncbMount.router` (measured on the live express stack:
   arm 14g) — the ordering rule **block → mount → RLS**.
3. Identity from the session only; positive per-operation field allow-lists refuse an identity-bearing
   body or query field with `client_identity_refused` (`personalAuthorization.js:31-43`); arms 4d/4e/
   14d/14e/14f/14a/14b prove header, cookie, query and body smuggling all fail.
4. Foreign id and missing id answer **the same bytes with the same 404** (`notYours` at `personalAuthorization.js:83-87`; arms 3a/3b/3b2/
   3b3/13a) — no existence oracle.

**REQUIRED as vendor configuration, but containment only, and explicitly NOT isolation:**

5. Row-Level Security on all three tables, set to the vendor's most restrictive level. It is the
   **second** layer. `1b3759b` recorded as measured fact that NCB row isolation is not a guarantee on
   this deployment, and the offline harness reproduces that regime on purpose (arms 8a/8b): a store
   that leans on the vendor filter leaks, and the relay's own re-assertion is what still refuses
   (proven: plant P5 and P7 both redden the gate).
6. **ASSERTED, unmeasured:** whether NCB's `private` predicate keys on `user_id` (which here is the
   *service account*, §0) or on the end user. If it keys on `user_id`, then `private` means "only the
   service account" — still correct as containment, because a browser holds no service credential
   (`nativeClient.js:137-158` refuses to forward one), but it is **not** per-user isolation and must
   not be described as such. Ask the vendor; do not assume it.

**OPTIONAL:** a per-owner row-count guard at the vendor. The relay already enforces
200 collections / 512 boards per collection / 5000 plays (`personalNcbStore.js:28-30`, measured arms
6n/6o), and the vendor has no such concept in any shipped contract here.

---

## 6. Compatibility with existing rows

### 6.1 Nothing existing is touched, but three compatibilities must be checked

* **The tables do not exist as far as this repository can know**, and this cycle may neither create
  nor read them. So every row is new: **no backfill, no column rewrite, no dual-read window**.
  Confirmed absence claim is limited to this repo — `personal_*` appears only in the blocklist and the
  new store (`ncb/personalTables.js`, `personal/*`), never in `DEFAULT_TABLES`
  (`ncb/gateway.js:62`) nor in any shipped migration.
* **`recorded_hands` is an existing table and the ledger points into it.** `recorded_hand_id` is
  nullable and **no FK is relied on** (§0), so an existing hand may be deleted by
  `games/gameDeletion.js` later without taking the ledger row with it. The client already reads the
  pointer, not the deal (arm 10k), so no existing row needs rewriting.
* **Device-local data is the actual installed base.** Today `PersonalLibrary.jsx:68` constructs
  `createLocalStoragePersonalLibraryRepository`, and arm 14j proves **nothing** imports the gateway
  transport. Existing personal libraries therefore live in browser storage and **cannot be migrated by
  this migration** — they arrive only if the owner re-imports the same PBN files, which the composite
  unique and the duplicate pre-check make safe. This is the compatibility limit, and it must be stated
  as such rather than glossed as "data carries over".

### 6.2 DATETIME write format — CLOSED at a single relay-side serialization boundary

**Status: resolved in code; no live probe was needed or made.** The store no longer writes
`new Date().toISOString()`. One helper — `personal/personalTimestamp.js`, `toPersonalVendorUtc` — is
the SINGLE serialization boundary for every instant the personal family writes to the vendor:
`personal_collections.created_at`/`updated_at`, `personal_boards.imported_at` (both the caller value
and the relay default), and `personal_board_plays.played_at` including the relay-side `played_at`
default. The emitted form is exactly `YYYY-MM-DD HH:MM:SS`, UTC — no `T`, no fractional seconds, no
`Z` — which is the wire-format remedy this section named (a relay-side edit, no schema impact),
taken instead of the throwaway-insert probe this cycle forbids and which the change renders moot:
the vendor now receives only the spelling its `DATETIME` columns are documented to hold.

An input that is not an unambiguous instant — a zone-less `T` spelling, an epoch-looking digit
string, an out-of-range calendar field (`2026-13-45`, `25:61:61`, Feb 30) — is REFUSED with a named
error (`invalid_played_at` / `invalid_imported_at`, HTTP 400), never coerced and never silently
defaulted. Second-precision truncation of a VALID instant is the documented, deliberate loss at a
`DATETIME` column without a fractional part. The zero-date trap this section cites stays out of
reach: years below 1000 cannot pass the boundary.

**Read-side consequence (the other half of the contract):** the column is DOCUMENTED UTC, so every
reader must apply that convention — a naive `new Date("YYYY-MM-DD HH:MM:SS")` in JavaScript parses
as LOCAL, and the frontend parse decision on both the device-local and the server-backed read path
is the Greta-side half of this same cross-repo step. Lexicographic order on the stored form equals
chronological order, which is what the store's newest-first listing relies on (no per-row Date parse
in the read path).

**Gate evidence (offline, executed):** `verify-personal-library-gateway.mjs` arms 6t1–6t8 — the
exact regex `^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$` asserted on persisted rows, conversion of a
zoned ISO input, idempotence on the read-back spelling, refusal of six invalid/ambiguous spellings
with no row minted, batch-atomic refusal of an invalid `imported_at`, and a sweep over every
timestamp column of every personal row. Non-vacuity: plant P11 in `verify-personal-isolation-plants`
restores an old `toISOString()` site at `personalNcbStore.addPlay` and the boundary arms go red.
Scope: personal/-family writes only; tournament/club/quota writers keep their own conventions.

---

## 7. Checks required BEFORE executing anything

Run all of these as reads on the target instance and record the counts. Any non-zero result means the
constraint must not be added until the rows are resolved.

| # | Check | Query shape | Tolerated result |
|---|---|---|---|
| D1 | the three table names do not already exist | vendor catalog (`information_schema.tables` equivalent) | must be **absent**; if present, stop — the blocklist and the schema config were written for a clean slate |
| D2 | `personal_boards` duplicates on the composite key | `GROUP BY collection_id, board_number HAVING COUNT(*) > 1` | **0** (a clean slate guarantees it; re-run after any manual insert) |
| D3 | orphan boards | `personal_boards.collection_id NOT IN (SELECT id FROM personal_collections)` | **0** |
| D4 | orphan ledger rows | `personal_board_plays.board_id NOT IN (SELECT id FROM personal_boards)` | **0** |
| D5 | **mis-owned ledger** — the row this table family has historically gotten wrong | `personal_board_plays p JOIN personal_boards b ON b.id = p.board_id WHERE p.owner_user_id <> b.owner_user_id` | **0**. If non-zero, the cascade can delete another owner's rows; fix the owner value before adding any index on it |
| D6 | dangling pointers into the existing hands table | `personal_board_plays.recorded_hand_id NOT NULL AND NOT IN (SELECT id FROM recorded_hands)` | **counted, not refused** — nullable by design (§6.1); the UI must show "hand no longer kept" |
| D7 | over-width values the code does not bound | `MAX(CHAR_LENGTH(name)) > 120`, `MAX(CHAR_LENGTH(board_number)) > 32`, `MAX(CHAR_LENGTH(source_filename)) > 255`, `MAX(CHAR_LENGTH(deal_fingerprint)) > 32` | **0 each**; D7's `source_filename` case needs a route-side bound *first* (§3 warning) |
| D8 | owner ids that no longer name an account | `owner_user_id NOT IN (SELECT id FROM <auth users>)` | **counted**; decide explicitly whether account deletion removes personal rows — the ordering contract in `docs/` says provider-confirmed success first, and this feature has no such path yet |
| D9 | visibility values outside the CHECK | `visibility <> 'private'` | **0**; if non-zero the CHECK must not be declared until those rows are corrected |
| D10 | dealer/vulnerability outside the CHECKs | `dealer NOT IN (…)`, `vulnerability NOT IN (…)` | **0**; `All` and `N` must not appear — the route already refuses them (arms 6f/6g), so a row carrying them was hand-written |

---

## 8. Deployment dependency order

Strict, because the failure mode of getting it wrong is a privacy feature that reads as working.

1. **NodeSend code** — the gateway name-block, `ncb/personalTables.js`, and `buildPersonalMount`
   mounted before `ncbMount`. Local head `15aacad` (on `h3/pbn-ns`, carrying published `12b1095`);
   **not deployed** by this cycle. Safe to deploy first: with no schema configured the routes answer a
   named **503 `personal_store_unavailable`** and never a 404 or an empty success (arms 1c/6l), and the
   client port mirrors that state as `not_migrated` (arm 10-block path).
2. **The tables** — DDL for §2–§4 in this order: `personal_collections`, then `personal_boards`,
   then `personal_board_plays` (each references the one before it as *intent*). Create the
   **REQUIRED** keys and indexes in the same statement as each table; adding a unique afterwards to a
   populated table needs D2 first.
3. **`PERSONAL_NCB_SCHEMA_JSON` / `_FILE`** pointing `columns.owner` at **`owner_user_id`**. Order
   matters: if the config names `user_id`, the mount refuses at boot with a named problem
   (`personalSchema.js:21,77-78`) and the routes stay at 503 — which is the intended failure, and the
   relay never silently serves a wrong-owner column.
4. **Verify the refusal still bites** — re-run `verify-personal-library-gateway.mjs` (116 arms) and
   `verify-personal-isolation-plants.mjs` (7 plants) against the deployed build, plus the vendor-side
   read that the generic relay answers 403 `personal_via_gateway_only` on all three names.
5. **Frontend last** — add the construction site (`createServerPersonalLibraryRepository` +
   `createPersonalGatewayTransport`) and retire `createLocalStoragePersonalLibraryRepository`. This
   ordering is what makes arm 14j's claim ("nothing imports the transport") true *until now*, and it
   keeps a FE release from shipping a screen pointed at a backend that has no tables. Either order
   degrades gracefully, so a slip is not a rollback — but only step 5 makes the feature real, and
   until it happens the app is **device-local, not server-enforced**, whatever the tables say.

---

## 9. Rollback limitations — say these out loud before approving

1. **Code rollback re-opens the relay.** Redeploying the previous NodeSend build removes the
   name-block while the tables and their rows remain. A private collection would then be reachable
   through `/ncb/data/*` on any session that can name the table. **Rolling back the mount without
   also dropping or renaming the tables is the unsafe combination**, and it is the one an operator
   reaches for under pressure.
2. **There is no measured DROP.** `ADD COLUMN` is the only vendor DDL measured in this repository
   (2026-11-17). Dropping or recreating a table has **not** been measured and is not assumed. Treat
   "remove the tables" as an unproven operation, not a rollback button.
3. **Rollback stops serving; it does not undo.** Rows written by the relay stay in the vendor. Deleting
   them requires the relay's own `/personal` routes, which is exactly what a rollback removes. So the
   honest rollback is: *block the routes, keep the data, plan a forward fix* — and if the data must
   go, that is a manual vendor operation with its own approval, per-owner, with a count.
4. **A delete is not atomic.** The cascade is sequential by design (§0). If the vendor refuses midway
   the relay reports `personal_delete_incomplete` with the leftover ids and counts (arms 6k/6m), and
   **nothing retries it automatically**. After a rollback, those leftovers are invisible to the app and
   still occupy the owner's quota accounting.
5. **A CHECK constraint is not a rollback unit.** If the vendor accepted the column but ignored the
   CHECK (**ASSERTED** — never measured here), rows can exist that the app will never write and the
   read path will never expect. Keep the read-side filters in place after any rollback; do not treat
   the constraint as the thing enforcing them.
6. **`contract_version` is a one-way door in practice.** Rows written by a later client version are
   readable only if an older relay still understands them. The store writes 1 and the client pins the
   same constant; bump either and the other half must already be deployed.

---

## 10. What this file is NOT

* Not a claim that isolation exists. **The shipped app is device-local today** (`PersonalLibrary.jsx:68`,
  arm 14j); the server path exists as code with offline proof and no tables.
* Not an executed change. No DDL, no RLS write, no migration, no live NCB call of any kind was made
  or may be made under this cycle's rules.
* Not a substitute for the vendor answers flagged **ASSERTED** above: DATETIME write format (§6.2),
  whether `private` keys on `user_id` or the end user (§5.6), whether CHECK constraints are honoured at
  all, and whether the vendor's `lower_case_table_names` makes the mixed-case name form reachable in
  production (§8 step 4).
* Note for the integrator: adding this file **will trip `ORPHAN-3`** in the frontend's What's New gate
  by design — that arm counts `.md` files as code readers. Agent E owns that gate fix. **Do not delete
  or thin this document to appease it**; the schema text is the deliverable.
