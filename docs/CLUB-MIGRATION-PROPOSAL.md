# CLUB PUBLISHING — NCB MIGRATION PROPOSAL (AGENT C, 2026-12-01)

**Status: PROPOSAL ONLY. Nothing in this file has been applied.** No live NCB was contacted while
writing it — no read, no schema query, no permission probe, no write. Every statement below is
labelled CONFIRMED (recorded from the owner's own NCB MCP verification, cited), DERIVED (a
consequence of code in this repo, which is the contract the migration must satisfy), or
UNCONFIRMED (must be measured by the owner through NCB MCP before applying).

Owner/ChatGPT executes migrations through NCB MCP. NodeSend never creates or alters a table, and it
defaults no table name (`clubs/clubSchema.js`), so an unapplied migration is a controlled 503 on the
affected routes — not a wrong answer.

---

## 1. CONFIRMED existing schema (instance `55954_bridgemind`, owner's NCB MCP verification 2026-11-22)

| Table | Columns named by the contract | Notes |
|---|---|---|
| `system_admins` | `id`, `admin_user_id` (NOT NULL, primary key), `user_id` (NCB row owner) | the only super-admin authority |
| `clubs` | `id`, `name`, `active` (numeric 1/0) | `clubs.status` role maps to the numeric column |
| `club_memberships` | `id`, `member_user_id` (NOT NULL, **UNIQUE**), `club_id`, `role`, `status` | `status` ∈ pending/approved/rejected/removed |
| `club_board_collections` | `id`, `club_id`, `title`, `publication_status`, `created_by_user_id` | |
| `club_collection_boards` | `id`, `collection_id`, `board_number` **VARCHAR(10)**, `dealer`, `vulnerability`, `hands_json` TEXT, `tags_json` | no `source_pbn` column |

CONFIRMED index state (recorded in `clubs/clubSchema.js:89`, `.env.example:478-483`, and the frontend
release decision at Greta `src/components/ClubBoardsAdmin.jsx:25-34`):
`club_collection_boards` carries **two single-column UNIQUEs** — one on `collection_id`, one on
`board_number`.

Historical data state at the last verification: 4 clubs, 1 active club, 9 memberships, service-owned
rows, and **both `club_board_collections` and `club_collection_boards` EMPTY**. Treat that as history,
not as current counts; nothing here depends on them.

UNCONFIRMED and *not* needed by this proposal: the exact storage type of `publication_status`
(see §3), and whether any index other than the two uniques exists on the board table.

---

## 2. MIGRATION 1 — the blocker: composite board UNIQUE

### 2.1 Exact schema gap

A board is addressed by the **pair** `(collection_id, board_number)` everywhere in this contract:
`clubNcbStore.getBoard` filters on both and refuses a read that returns two matching rows
(`ambiguous_board_row`, arm 8t), `listBoards` re-checks `collection_id` on every row, and the start
route is `/clubs/collections/:collectionId/boards/:boardNumber/start`.

With `UNIQUE(board_number)` alone, a board number is **globally** unique. Board numbers come from a
PBN file and are only meaningful inside their own set — every club's first round contains a board
"1". So the second club to import any overlapping number is refused by the vendor at insert time,
the relay reports `import_incomplete`/`import_unverified`, and `setCollectionStatus('published')`
refuses to publish an unverified set. That is the whole reason club board publishing is paused in
the shipped UI, and it is a storage constraint, not an application bug: the relay fails closed, which
is why no data is corrupt and why nothing can be published either.

`UNIQUE(collection_id)` on its own is also wrong, for the opposite reason: it permits at most one
board per collection, so even a single-club import of two boards fails.

### 2.2 Proposed change

```sql
-- order matters: add the composite first so there is never a window with no uniqueness at all
ALTER TABLE club_collection_boards ADD UNIQUE INDEX uq_club_board (collection_id, board_number);

ALTER TABLE club_collection_boards DROP INDEX <unique_on_board_number>;
ALTER TABLE club_collection_boards DROP INDEX <unique_on_collection_id>;
```

`<unique_on_...>` is deliberately a placeholder: the index NAMES are UNCONFIRMED from here and must be
read from the vendor's own catalogue (`SHOW INDEX FROM club_collection_boards`) before anything is
dropped. Dropping the wrong one removes duplicate protection silently, because the columns keep
existing.

### 2.3 Pre-flight data check (owner, before the drops)

```sql
SELECT collection_id, board_number, COUNT(*) c
  FROM club_collection_boards GROUP BY collection_id, board_number HAVING c > 1;
SELECT board_number, COUNT(*) c
  FROM club_collection_boards GROUP BY board_number HAVING c > 1;  -- informational only
```
If the first query returns rows, the composite index **cannot** be created and the duplicates must be
resolved first; the relay already refuses to deal an ambiguous board rather than pick one, so those
rows are currently unreachable to a player and safe to reconcile by hand.

### 2.4 Existing-data compatibility

None of the existing rows change shape: no column is added, renamed, retyped or removed. A collection
imported before the migration keeps its rows and its `publication_status`. The only observable change
is that a second collection may now hold a board number that another collection already uses — which
is what the contract has always assumed. Rows that were *rejected* by the old constraint simply become
writable.

### 2.5 Required RLS / gateway treatment (do not skip)

* The table stays **private** at NCB. NodeSend reaches it only with the dedicated service account
  (`clubs/ncbAccountClient.js`), never with a caller bearer — measured by arms 8b/8c.
* It stays **blocked by name from the generic browser gateway** (`ncb/gateway.js` `AUTHORITY_TABLES`).
  That block is what stops an authenticated session from writing a board row directly and skipping
  membership, verification and publish checks. An administrator-context SQL session proving rows are
  invisible is **not** evidence of end-user isolation; the named gateway refusal is the guarantee.
* Do not widen the gateway as part of this migration.

### 2.6 Rollback

```sql
ALTER TABLE club_collection_boards ADD UNIQUE INDEX <name_on_board_number> (board_number);
ALTER TABLE club_collection_boards ADD UNIQUE INDEX <name_on_collection_id> (collection_id);
ALTER TABLE club_collection_boards DROP INDEX uq_club_board;
```
Rollback is **only** safe while no two collections share a board number; if they do, re-adding
`UNIQUE(board_number)` fails at the vendor, and forcing it means deleting rows that belong to a
published club. Record that: rolling this migration back is a data-loss decision, not a neutral one.

### 2.7 Why each piece is necessary

* composite UNIQUE — makes the pair the identity the relay already uses; without it nothing publishes.
* add-before-drop ordering — never leaves the table unprotected between the two statements.
* index names from the vendor — a guessed name drops the wrong constraint.
* keeping the table private + gateway-blocked — authorization lives in the relay; a second weaker
  path in front of it would make §4 meaningless.

### 2.8 After it is applied

Remove the pause in the frontend and re-aim the arms that assert it (Greta
`src/components/ClubBoardsAdmin.jsx` `BOARDS_UI_PAUSED`, `scripts/verifyClubUiRender.mjs` A2/A3).
Nothing in NodeSend changes: the routes, the verification recipe and the error names are already
written for the composite shape.

---

## 3. MIGRATION 2 (conditional) — `publication_status` must hold `archived`

The archive lifecycle implemented on this branch (`clubs/clubSchema.js` `COLLECTION_STATUSES`,
`POST /clubs/collections/:id/archive` and `/restore`) stores a **third value in the column that
already holds draft/published**. No new column, no new table.

* IF `publication_status` is VARCHAR/TEXT → **no migration needed**. UNCONFIRMED which it is.
* IF it is `ENUM('draft','published')` → widen it:

```sql
ALTER TABLE club_board_collections
  MODIFY publication_status ENUM('draft','published','archived') NOT NULL DEFAULT 'draft';
```

Compatibility: an ENUM widening is append-only, so every existing row keeps its value and meaning.
Rollback = revert to the two-value ENUM, which **refuses or truncates** any row currently
`archived`; before rolling back, run
`UPDATE club_board_collections SET publication_status='draft' WHERE publication_status='archived';`
and accept that those sets reappear as drafts (never as published).
Behaviour if NOT applied: the store's own `isCollectionStatus` guard means an unrepresentable value
fails the read-back check, and `setCollectionStatus` answers **`write_unverified` (502)** rather than
reporting a collection as archived while it is still serving members. Archive is therefore inert, not
wrong, without this migration.

---

## 4. NO migration for board counts, and none for source PBN

* **Published board counts** are READ (`countBoards` in `clubNcbStore.js`), not stored. A maintained
  `board_count` column would be a second answer to a question the board rows already answer, and it
  can drift exactly where the import read-back is designed to catch drift. Where a count cannot be
  established the relay returns `null`, never `0` (arm 24t) — a column cannot express that.
* **`source_pbn`** does not exist and must not be added. The board a player receives is fully
  described by four hands, dealer and vulnerability; `tags_json` exists but is deliberately
  unreferenced (`OPTIONAL_BOARD_COLUMNS` is empty on purpose) because this feature has no agreed
  meaning for it.

---

## 5. MIGRATION 3 (optional, owner decision) — member activity per collection

**Exact gap.** The scope asks for "published board counts and member activity where supported".
Counts are supported by §1's tables; **activity is not**: no table records which member started or
completed which board. `club_board_attempts` was considered and **refused** during the original design
(`clubs/clubSchema.js` header; boot refuses a sixth declared table, arm 8k), because board-start is a
READ and BridgeMind's `recorded_hands`/replay layer already owns the record of a played hand. So today
the admin surface honestly shows zero activity rather than inventing it.

If per-member activity inside the club admin is wanted, it needs a table. Proposal, in full:

```sql
CREATE TABLE club_board_attempts (
  id                VARCHAR(64)  NOT NULL PRIMARY KEY,
  collection_id     VARCHAR(64)  NOT NULL,
  board_number      VARCHAR(10)  NOT NULL,
  player_user_id    VARCHAR(64)  NOT NULL,   -- the PERSON, never NCB's row-owner slot
  recorded_hand_id  VARCHAR(64)  NULL,       -- the durable link to BridgeMind's own record
  original_seat     VARCHAR(8)   NOT NULL,   -- North|East|South|West
  completed_at      DATETIME     NULL,       -- NULL = started, not finished: that IS resume state
  created_at        DATETIME     NOT NULL,
  UNIQUE KEY uq_cba_hand   (recorded_hand_id),                    -- one row per recorded hand
  UNIQUE KEY uq_cba_player (collection_id, board_number, player_user_id),
  KEY idx_cba_collection   (collection_id),
  KEY idx_cba_player       (player_user_id)
);
```

* **Ownership semantics.** `player_user_id` is the account the relay proved from the session;
  NCB's auto-stamped `user_id` holds the service account on every row NodeSend writes and must never
  be read as a person (`clubSchema.js` refuses that mapping at boot; the 2026-11-19/21 super-admin
  incident is the precedent).
* **Uniques.** `uq_cba_hand` is the atomic duplicate guard (the in-process guard is a convenience, not
  a guarantee — same rule as `UNIQUE(tournament_attempts.recorded_hand_id)`). `uq_cba_player` makes
  "started this board" one row per person, so `completed_at` can be updated without creating a second
  attempt; a genuine re-play is a new recorded hand and therefore must not be forced through it — if
  history of re-plays is wanted, drop `uq_cba_player` and keep only `uq_cba_hand`.
* **RLS / gateway.** Table must be `private` and **added to `AUTHORITY_TABLES` in `ncb/gateway.js` in
  the same change**. That is not optional: the tournament tables were generic-readwrite before
  `1b3759b` and every authenticated session could rewrite them; a new club table left readable would
  reintroduce exactly that bypass under a name no gate knows about. Add a gate arm naming it.
* **Ordering.** §2 before §5 (a board must be storable before an attempt can reference it); §3 before
  activity reporting on archived sets.
* **Application change required.** `clubs/clubSchema.js` `AGREED_TABLE_ROLES` must gain the role and
  the boot refusal must be narrowed, or the relay refuses to start with a sixth table. Until that
  happens, do NOT create the table — it would be dead storage with no reader and no authorization
  rule, which is the situation this contract exists to prevent.
* **Rollback.** `DROP TABLE club_board_attempts;` is safe *for clubs* because nothing else references
  it and the replay records themselves live in `recorded_hands`; it destroys the activity view only.

---

## 6. Migration order and release dependency

1. §2 composite board UNIQUE — **unblocks publishing** (the only hard blocker).
2. §3 status widening, only if `publication_status` is an ENUM — unblocks archive.
3. Re-aim the frontend pause arms (Greta) and publish the club boards UI.
4. §5 only if member activity is requested, together with the gateway + schema-role changes.

Until 1 lands, club board import/publish is expected to fail closed at NodeSend with
`import_incomplete` / `import_unverified` / `publish_refused_unverified` — which is correct behaviour,
not a regression.
