# PERSONAL PBN LIBRARY — NCB MIGRATION PROPOSAL

**Author:** AGENT D · **Date:** 2026-12-01 · **Status: PROPOSED — NOT APPLIED**

No live NCB operation of any kind was performed for this document: no read, no schema query, no
permission probe, no write. Everything below labelled **CONFIRMED** is taken from this repository's
own recorded contracts (`tournaments/tournamentSchema.js`, `clubs/clubSchema.js`, `.env.example`) and
from the owner's earlier migration reports that those files cite. Everything labelled **PROPOSED**
has never existed anywhere. Applying it is ChatGPT's operation through NCB MCP, with owner
authorisation. **Nothing in the client waits on it silently**: the local adapter persists the owner's
library today, and the server repository port in the frontend refuses every call with
`not_migrated` until a transport is injected.

**Written against `f162df1`**, which contains `35ac9b2` and therefore contains `1b3759b security(ncb):
block tournament tables from generic gateway access`. That commit decides §2a below, and §2a is not
optional: a personal-library design that assumed the generic `/ncb/data/*` relay was the access path
for a new table family is **wrong as of 2026-11-22** and is restated correctly here.

## 2a. ACCESS PATH — dedicated routes, not the generic relay (measured at `1b3759b`)

`1b3759b` removed `tournaments`, `tournament_boards`, `tournament_attempts` from the player gateway's
`DEFAULT_TABLES` and `PLAYER_TABLE_WRITE_POLICY` and put them in a new `TOURNAMENT_TABLES` list that is
**blocked by name, on every verb, reads included**, on both `/ncb/data/*` and `/ncb/public-data/*`,
with a named 403 (`tournament_via_gateway_only`) raised before the credential is parsed and before any
upstream call. `NCB_TABLE_ALLOWLIST` cannot put them back, because `parseTables` filters that set out of
whatever the deployment lists. The commit states the reason, and it applies here verbatim:

> NCB row isolation is not a guarantee on this deployment — these tables would be `shared_readwrite`
> on the vendor side, where any signed-in account can read another account's rows.

**Therefore, for the personal library:**

1. **Add the three tables to the gateway's blocked-by-name set** — a
   `PERSONAL_TABLES = ['personal_collections','personal_boards','personal_board_plays']` list merged
   into `NEVER_THROUGH_THE_GATEWAY`, with its own named refusal (`personal_via_gateway_only`) and the
   same pre-parse placement, so a deployment variable cannot re-open it — exactly as the tournament set
   cannot.
2. **Serve them only through a dedicated route family**, mirroring the proven shape: `personal/` with
   `buildPersonalMount({ env, clubAccount: clubMount.account, authenticate })` mounted in `bridge.js`
   **before** `app.use(ncbMount.router)`; identity from `resolveSessionUser`; the row's owner read
   **from storage** before any decision, never taken from the request body. This is the same
   `tournaments/index.js` pattern the tournament fix landed on, and the same one Clubs already uses.
3. **§5's RLS is defence in depth, not the authority.** Because vendor-side per-user row isolation is
   *confirmed absent* for a table that defaults to `shared_readwrite`, a policy the owner has not
   verified with a real end-user token leaves the data readable through whatever path the service
   account uses. The route authorises; the policy limits the blast radius when a route is wrong. A
   proposal that put RLS first and the route second had the order backwards — that ordering is exactly
   the defect `1b3759b` closed for tournaments.
4. **Never in `PUBLIC_TABLES`.** `/ncb/public-data/read/:table` answers without a session. The
   tournament family still refuses its three tables there by name so that "a future edit that widened
   the public set cannot quietly make a tournament readable anonymously"; the personal family copies
   that refusal for the same reason. A private collection must not become readable because somebody
   added a table to a different list.

---

## 1. Why new tables are needed at all

The personal library's requirement set is: many collections per user, many boards per collection,
boards addressed by an identity that is **not** the PBN board number, private by default, deletable,
and joinable to the play history a hand already produces.

Existing tables cannot carry it:

| Candidate | Verdict | Reason |
|---|---|---|
| `recorded_hands` | **Refused** | It is a *history* table: one row per played hand, with a snapshot of auction and tricks. An imported but never-played board has no hand, no auction and no result, so storing a collection there files unplayed material as completed games, corrupts the history screens and the season counts, and cannot express a collection at all. The order states this rule and this proposal obeys it. The library's play ledger stores only a **pointer** to a `recorded_hands` row. |
| `tournaments` + `tournament_boards` | **Refused** | A personal collection is not a tournament: no publish/unpublish axis, no participant list, no attempt ranking, no club. Reusing them would make every tournament authorisation rule (`publish`, `visibility`, `club_id`, attempt linking) apply to the owner's private scratch material, and would put personal boards in a discoverable list the moment a tournament read path trusted `visibility`. |
| `clubs` / `club_collections` | **Refused** | Club collections are club-scoped and publishable to members. Sharing is out of scope this cycle, and a private row stored in a publishable table is a future leak waiting for one forgotten filter. |
| New tables | **Proposed** | Three tables, one ownership rule, one composite-unique rule per table, one RLS family. |

---

## 2. CONFIRMED existing facts this proposal is built on

From `tournaments/tournamentSchema.js` and `clubs/clubSchema.js` in this repository:

1. **`user_id` is NCB's row-ownership slot, not the application owner.** A schema config naming
   `user_id` as an *owner* is refused at boot. NCB writes `user_id` with the authenticated end user.
2. **`club_collection_boards` carries two single-column uniques** — one on `collection_id`, one on
   `board_number` — and the tournament file names that as *"precisely what makes a second club unable
   to store a board numbered '1'"*. This is the confirmed defect the owner's personal-library
   requirement reproduces, and the reason §4 forbids single-column uniques.
3. **`tournament_boards` uses `UNIQUE(tournament_id, board_number)` as ONE composite key.** The
   personal tables must follow that shape.
4. **Column names arrive from deployment config as stable ROLE keys**; the real column names are the
   owner's. An unconfigured or partially configured schema yields `ok: false` and a 503 — never an
   empty success, never an invented row.
5. **`tags_json` (where declared) is historical data only**: never read by an authorisation rule,
   never used to build a playable auction.
6. `ADD COLUMN` works on this vendor without recreating a table (measured 2026-11-17). Dropping or
   recreating a table has not been measured here and is not assumed.

**Not confirmed:** whether any personal-library table already exists. It has not been read and may
not be read from this side.

---

## 3. PROPOSED tables

Types are the vendor's vocabulary as the existing contracts use it (`VARCHAR(n)`, `TEXT`, `INT`,
`DATETIME`, `BOOLEAN`, `FILE`). `hands_json` follows the confirmed `handsJson` role of
`tournament_boards`.

### 3.1 `personal_collections`

| Column | Type | Constraints | Why |
|---|---|---|---|
| `id` | VARCHAR(64) | PRIMARY KEY | Opaque id minted by the service (`plc_…`). Never derived from user input. |
| `user_id` | — | NOT NULL, NCB ownership slot | The owner of the library. **The only authorisation fact the table needs.** |
| `name` | VARCHAR(120) | NOT NULL | Bounded by the client contract; the name doubles as the delete-confirmation phrase, so it must be reproducible by typing — hence no silent truncation. |
| `visibility` | VARCHAR(16) | NOT NULL DEFAULT `'private'`, CHECK in (`'private'`) | The CHECK is the migration's privacy statement. `public` is not a legal value until a sharing feature exists, so a stray write cannot create a discoverable row. |
| `contract_version` | INT | NOT NULL DEFAULT 1 | Matches the client envelope; a row set from another version is refused rather than guessed. |
| `created_at` / `updated_at` | DATETIME | NOT NULL | Ordering and rename audit. |

Indexes: `UNIQUE(user_id, name)` — **optional, see §5**; `INDEX(user_id, created_at)` for the list.

### 3.2 `personal_boards`

| Column | Type | Constraints | Why |
|---|---|---|---|
| `id` | VARCHAR(64) | PRIMARY KEY | **The canonical internal board identity** (`plb_…`). This is what the recorded hand's `board_id` stores. |
| `user_id` | — | NOT NULL, ownership slot | Redundant with `collection_id` on purpose: the RLS predicate reads this column and must not need a join. |
| `collection_id` | VARCHAR(64) | NOT NULL, FK → `personal_collections(id)` ON DELETE CASCADE | Scoped uniqueness and the delete path. |
| `board_number` | VARCHAR(32) | NOT NULL | **Display label exactly as the source file wrote it.** Unique only inside `collection_id`. |
| `board_number_source` | VARCHAR(16) | NULL | `tag` or `position`, from the importer. Keeps the label's provenance recoverable. |
| `source_ordinal` | INT | NOT NULL | Position in the file; distinguishes boards whose label is absent. |
| `dealer` | VARCHAR(8) | NOT NULL, CHECK in (`North`,`East`,`South`,`West`) | Full seat names, the stored vocabulary the importer emits. |
| `vulnerability` | VARCHAR(8) | NOT NULL, CHECK in (`None`,`NS`,`EW`,`Both`) | `All` is an INPUT spelling only and must never be storable — the CHECK is where that rule becomes enforceable rather than conventional. |
| `vulnerability_source` | VARCHAR(16) | NULL | The raw spelling, so a normalisation is always auditable. |
| `hands_json` | TEXT | NOT NULL | Four seats, 13 cards each. The server must hold this: a playable deal cannot arrive from a client that may have edited it. |
| `deal_fingerprint` | VARCHAR(32) | NOT NULL | Canonical content key (dealer + vulnerability + sorted hands). **Dedupe and notice only — never an address, never unique.** |
| `source_json` | TEXT | NULL | Verbatim `[Event] [Round] [Dealer] [Auction] [Contract] [Declarer] [Result] [Scoring]` plus the raw deal string. Historical data only: read for display, never by an authorisation rule, never to resume an auction. |
| `source_filename` | VARCHAR(255) | NULL | What the owner uploaded; a search field, not an identity. |
| `imported_at` | DATETIME | NOT NULL | Stable ordering within a collection. |

Indexes:
- **`UNIQUE(collection_id, board_number)`** — one composite key, the tournament shape.
- `INDEX(user_id, collection_id)` — the browse path.
- `INDEX(user_id, deal_fingerprint)` — the "you already hold this deal" notice.
- **Forbidden: any single-column unique on `board_number`, and any unique on `deal_fingerprint`.**
  The first reproduces the confirmed club defect and makes the owner's second file unimportable; the
  second silently merges two events that happen to hold the same cards.

### 3.3 `personal_board_plays` (play ledger)

| Column | Type | Constraints | Why |
|---|---|---|---|
| `id` | VARCHAR(64) | PRIMARY KEY | Ledger row id. |
| `user_id` | — | NOT NULL, ownership slot | A player reads only their own ledger. |
| `board_id` | VARCHAR(64) | NOT NULL, FK → `personal_boards(id)` ON DELETE CASCADE | Which library board was played. |
| `collection_id` | VARCHAR(64) | NOT NULL | Lets the cascade delete the ledger with the collection without a two-step join. |
| `recorded_hand_id` | VARCHAR(64) | NULL, FK → `recorded_hands(id)` ON DELETE SET NULL | **The pointer. The hand itself stays in `recorded_hands`.** Nullable because a hand may be deleted by the game-deletion feature; the ledger must survive it and show "hand no longer kept". |
| `played_at` | DATETIME | NOT NULL | Newest-first listing. |
| `outcome_json` | TEXT | NULL | Display summary (contract, declarer, score) copied for the list; the authoritative record remains `recorded_hands`. |

Indexes: `INDEX(user_id, played_at)`; `INDEX(user_id, board_id)`. No unique: replaying a board
creates another row, and a unique here would forbid the second attempt the owner explicitly wants.

---

## 4. Ownership and authorisation (server-side, not a hidden button)

1. Identity comes **only** from the authenticated session. A request body naming an owner is
   discarded, exactly as the tournament store discards a `board_number` from a request body on read.
2. Every query is filtered by `user_id = <session user>`. No route accepts an owner id as a
   parameter, so there is no "admin reads another user's library" path to forget to close.
3. A row that belongs to someone else answers **404, never 403**. Confirming that an id exists is
   itself a leak on a private-by-default object.
4. `visibility` has one legal value, enforced by a CHECK, so no code path can publish.
5. Deletes are owner-scoped and cascade `collection → boards → plays`. The client additionally
   requires a typed name before it sends the request; that is a UX guard, **not** the authorisation.
6. Server-side validation before any insert, reusing this repository's existing primitives
   (`tournaments/tournamentBoardValidator.js`, which itself re-exports `clubs/clubBoardValidator.js`
   primitives so there is one definition of a card): four named seats, 13 cards each, 52 distinct per
   board, dealer in the four seats, vulnerability in the four stored values. The client's parse is
   convenience; the server's copy is truth.
7. Writes are idempotent per (collection, board label): a retry of the same upload answers "already
   there", it does not double-store.

---

## 5. Required RLS — and what it does NOT buy on this deployment

Per §2a, this is the **second** layer. `1b3759b` records as measured fact that NCB row isolation is not
a guarantee here and that a table of this kind would sit `shared_readwrite` on the vendor side, where
any signed-in account can read another account's rows. So: the dedicated `/personal` route is what
authorises, the gateway name-block is what stops the generic relay from being a second and weaker
door, and these policies are what contain the damage if a route is later written badly. None of the
three is a substitute for another, and no step below may be skipped as "RLS will handle it".

Ask for the narrowest policy the vendor allows and then **verify it with an end-user session token**,
per table, because the standing note from the earlier cycle applies verbatim: **administrator-context
SQL proving a policy is not evidence of end-user isolation.** The owner must verify, per table:

| Policy | Effect |
|---|---|
| `personal_collections_self` | select/insert/update/delete where `user_id = auth.uid()` |
| `personal_boards_self` | same, on `user_id` |
| `personal_board_plays_self` | same, on `user_id` |
| *(none)* | no service-role read for other users; no `shared_read`; no `public_read` on any of the three |

Deliberately **no** `public_*` and no `shared_*` policy on any personal table. If a later sharing
feature is authorised, that is a new migration with its own review, not an added policy on this one.

`UNIQUE(user_id, name)` on collections is marked optional: it makes two identically-named
collections impossible, which is friendly for a rename-conflict message, but it also makes a
"retry the failed create" answer a constraint violation. Recommendation: **do not add it in the
first migration**; let the client de-duplicate, and revisit only if the owner asks for named-uniqueness.

---

## 6. Ordering, and existing-data compatibility

1. Create the three tables with no rows. Nothing reads them; the client is not wired to them.
   Existing features are untouched because no existing table changes. **Zero migration risk step.**
2. **Block the three names in the gateway (`ncb/gateway.js`), following `1b3759b` exactly**: add
   `PERSONAL_TABLES`, merge it into `NEVER_THROUGH_THE_GATEWAY`, refuse it before the credential is
   parsed on `/ncb/data/*` AND on `/ncb/public-data/*`, and let `parseTables` filter it out of
   `NCB_TABLE_ALLOWLIST` so no deployment variable can re-open it. Land its arms in
   `verify-ncb-gateway.mjs` in the same change — the tournament block was priced that way, and an
   unpriced rule is a rule the next edit removes.
3. Ship the dedicated `personal/` mount (authorization + store + schema role names) with a fake
   transport, and its `verify-personal-library.mjs`. Mount it in `bridge.js` before `ncbMount`.
4. Add the RLS policies and verify with an end-user token (two accounts: A tries to read, rename,
   delete and play B's collection; every answer is 404, and the generic relay answers
   `personal_via_gateway_only`).
5. Set the column-role config in NodeSend's environment (and the frontend's, when its gateway
   adapter is wired). Until this step, an unconfigured schema answers 503 — already the behaviour of
   the tournament and club mounts, and already what the frontend's `not_migrated` mirrors.
6. Only then point the frontend's server adapter at the gateway.
7. No backfill. `recorded_hands` is not rewritten, and no existing tournament/club row moves.
   Historical recorded hands keep their current `board_id` values; only hands played from the
   library after this feature ships carry a `plb_…` id, so the two populations are distinguishable
   without a flag column.
6. Optional later: a `source_pbn` column on `personal_boards` for the verbatim block. It is **not**
   requested now — the earlier club cycle proved that naming a column the live table does not have is
   a real failure mode (`verify-clubs-gateway.mjs` 18o refuses a `sourcePbn` config), and
   `source_json` already carries the tags.

---

## 7. Rollback

- Steps 1–4: `DROP TABLE personal_board_plays, personal_boards, personal_collections` in that order
  (children first). Nothing else references them; no other feature can have written a row, because
  nothing else knows the names.
- Step 2 (the gateway block) and step 3 (the mount) are **safe to keep after a table rollback** — a
  blocked name and an unmounted route lose no data, and removing them would re-open the generic path.
  Leave them in; that is the direction this repository has already chosen for tournaments.
- Step 5: remove the environment keys; the mount returns to `ok: false` and 503, which is a designed
  state, not an outage.
- Step 6: revert the client to the local adapter. The owner's device copy still exists, so a rollback
  loses no board — which is the reason the local adapter ships first rather than last.
- **Never** roll back by writing personal rows into `recorded_hands` or `tournament_boards` to
  "keep them". That trades a rollback for a privacy defect.

---

## 8. What the client already expects (so the migration has a fixed target)

`src/services/personalPbnStore.js` → `createServerPersonalLibraryRepository` (frontend) defines the
port: `listCollections`, `getCollection`, `createCollection`, `renameCollection`, `deleteCollection`,
`listBoards`, `listBoardsByOwner`, `getBoard`, `addBoards`, `addPlay`, `listPlays` — each called with
`{ ownerId, viewerId }` derived from the session, never from a payload. Row field names are the
snake_case of §3. `verifyPersonalPbnLibrary.mjs` §8 asserts that every call carries the session owner
and that the adapter fails closed when it has none.

## 9. Open items for the owner (decisions, not code)

1. Should a personal-board game count toward the monthly season? Shipped as Practice (not counted),
   documented in `App.jsx` beside `startPersonalBoard`.
2. Should a personal board be publishable to the Community? Out of scope; the client refuses the
   request with `SHARING_UNAVAILABLE` and the `visibility` CHECK forbids it server-side.
3. Cap on collections/boards per owner. The client uses 200 collections × 512 boards; the server
   needs its own limit, because a client limit is not a limit.
