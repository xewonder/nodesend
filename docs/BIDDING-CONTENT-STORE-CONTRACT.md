# BIDDING CONTENT STORE — the API the frontend codes against (Phase 4)

Scope: `h18-ns/bidding/*`, mounted in `bridge.js` before the generic relay. Table/column proposals live in
`reports/h18/STORE/CONTENT-DDL-PROPOSAL.md` — **nothing there was executed, and no schema was observed
live**. Everything below was proved against a loopback mock (`verify-bidding-store.mjs`); no NCB tool was
invoked by any route, and no paid AI request was made.

## 1. Boot: one config source, and what a missing one costs

`BIDDING_NCB_SCHEMA_JSON` **or** `BIDDING_NCB_SCHEMA_FILE` — never both. Both set is a refusal rather
than a precedence rule, because a deployment that silently prefers one of two live configs cannot say
which schema the running process obeyed.

```jsonc
{
  "tables": { "banks": "bidding_question_banks", "questions": "bidding_questions",
              "decisions": "bidding_question_decisions", "attempts": "bidding_question_attempts" },
  "columns": { "owner": "owner_user_id" },          // NEVER "user_id" — refused at boot AND at construction
  "bank":    { "bank_uid": "greta-bidding-practice", "owner_user_id": "<app owner id>" },
  "enumerations": {                                  // the app's vocabularies; the relay does not copy them
    "categories": ["opening", "…"], "difficulties": ["easy", "medium", "difficult"],
    "bidding_systems": ["sayc", "precision"], "convention_cards": ["none", "…"]
  },
  "limits": { "page_size": 20, "max_page_size": 50, "max_scan_reads": 8,
              "shard_count": 64, "max_rows_per_scan": 200, "recent_window": 200 }
}
```

Every missing role is named (`schema.tables.decisions is missing`, `schema.enumerations.difficulties is
missing or empty`, …). The router is mounted **unconditionally**, so an unconfigured deployment answers a
named 503 from every route — never a 404 (which would claim the feature does not exist) and never an empty
list (which would claim the library is empty).

| condition | HTTP | `error` |
|---|---|---|
| store not built (schema/account missing) | 503 | `bidding_store_unavailable` |
| store built, vendor did not answer | 503 | `bidding_storage_unavailable` |
| no `channel='published'` bank | 503 | `bidding_no_published_bank` |
| published but the row is corrupt (E1/E7) | 409 | `bidding_content_invalid` |
| not published / withdrawn / never existed | 404 | `bidding_not_found_or_not_published` (byte-identical in all four cases) |
| filter value outside the app vocabulary | 400 | `unknown_enumeration` (+ `rule: "R6"`) |
| identity or content-state field in the request | 400 | `client_identity_refused` |

## 2. Read contract 1 — select-by-filters (the session fetch)

`GET /bidding/session` — player, session-authenticated.

Query (positive allow-list; anything else is refused by name): `category`, `difficulty`,
`bidding_system`, `convention_card`, `bank_version`, `limit`, `cursor`, `avoid_minutes`.
`difficulty` is a **vocabulary token** (E4), never an integer. `limit` is clamped to
`limits.max_page_size`; `cursor` is opaque and bound to the filter set that issued it.

```jsonc
{ "status": "success",
  "data": {
    "items": [ {
      "question_uid": "bp-000007", "revision": 1, "row_id": "bp-000007@1",
      "status": "validated", "difficulty": "easy", "categories": ["opening"],
      "bidding_system": "sayc", "convention_card": "none",
      "content_digest": "<64 hex>", "digest_alg": "sha256", "structure_digest": "<64 hex|null>",
      "bank_version": "2026.12.0",
      "dealer": "S", "vulnerability": "ALL", "board_label": "7",     // AUTHORED, read from deal_json
      "hcp": { "N": 9, "E": 5, "S": 15, "W": 11 },
      "shape": { "N": "4-2-3-4", "E": "5-4-2-2", "S": "3-5-3-2", "W": "1-2-5-5" },
      "cards": { "N": ["AS","9S","6S","5S","7H","3H","KD","8D","5D","QC","8C","6C","3C"], "E": [], "S": [], "W": [] },
      "teaching_point": { "en": "…", "el": "…" },
      "convention_requirement": { "card": "none", "requires_card": false, "if_absent": "withhold" },
      "reviewed_by": "owner", "reviewed_on": "2026-12-04 00:00:00", "published_at": "2026-12-01 09:00:00",
      "grading_authority": "bank",
      "branch_graph": { "entry": "d1", "nodes": [ { "decision_uid": "d1", "seq": 1, "next": null } ] },
      "decisions": [ { "decision_uid": "d1", "seq": 1, "learner_seat": "S", "dealer": "S",
                       "auction": [ { "seat": "N", "call": "1S" } ],
                       "bands": { "recommended": [], "acceptable_alternatives": [], "reviewable": [],
                                  "legal_not_preferred": [], "illegal": [] },
                       "explanation": { "en": { "core": "…" }, "el": { "core": "…" } },
                       "prompt": { "en": "…", "el": "…" }, "next": null } ]
    } ],
    "nextCursor": "v1.eyJzIjozLCJvIjo3LCJmIjoi…"} | null,
    "page": { "size": 20, "exhausted": false, "heldBackRows": 3,
              "reads": 1, "rowsRead": 157, "scanCeiling": 1600 },
    "selection": { "avoided": 3, "dueForRevision": 1, "seenCount": 2, "recentAttempts": 6 },
    "bank": { "bankUid": "greta-bidding-practice", "bankVersion": "2026.12.0", "contentDigest": "<64 hex>" },
    "contentErrors": [ { "question_uid": "bx-000003", "revision": 1,
                         "cause": "bidding_content_invalid", "detail": "d1: learner seat …" } ]  // only when present
  } }
```

`page.reads`, `page.rowsRead`, `page.scanCeiling` and `selection.*` are **reported, not inferred** — the
client (and the gate) can see the bound holding rather than trusting a constant.

`GET /bidding/questions` is the same selection with `materialise: false`: no `decisions`, so a prefetch
costs one bounded scan instead of one read per card.

## 3. Read contract 2 — fetch one by uid

`GET /bidding/questions/:questionUid[?revision=N&bank_version=V]` → `{ status, data: { question, decisions, servable } }`.
Exposure is applied twice (query + per row) and once more at the door: only `status='validated'` inside a
`channel='published'` bank. Draft, needs_review, withdrawn and nonexistent all answer the **same** 404 body,
so these routes are not a status oracle. `revision` on this route only selects among *servable* revisions —
it is not a way to read history (that is §5).

## 4. Read contract 3 — list by bank version

`GET /bidding/banks/:bankVersion/questions` → the same envelope, **summaries only**: `cards` and
`branch_graph` are stripped, so an index listing never carries deal bodies.

## 5. History and progress writes

`POST /bidding/attempts` — body allow-list `id`, `question_uid`, `decision_uid`, `chosen_call`,
`answered_at`. **Nothing else has a vocabulary**: no owner, no `user_id`, no verdict, no band, no dealer,
no vulnerability, no bank id. The verdict is computed server-side from the stored bands
(`grading_authority: "bank"`), and the attempt row stores the immutable pointer triple
(`question_uid`, `revision`, `content_digest`).

→ `201 { status, data: { attempt, graded: { band, verdict } } }`; `verdict` ∈ `recommended | acceptable |
reviewable | legal_not_preferred | structurally_illegal | not_covered`; `409 duplicate_attempt`;
`400 invalid_chosen_call` (§1 call token); `400 invalid_answered_at`; `404` if the question is not
currently served; `409 bidding_content_invalid` if the stored decision is corrupt.

`GET /bidding/progress` → `{ scope: "most recent N attempt(s), newest first", bounded, totals: { attempts,
questions, byVerdict }, missed: [ { question_uid, revision, content_digest, last_verdict,
last_answered_at } ], recent: [...] }`. `scope` and `bounded` are stated because the read is windowed —
a progress answer never claims to be the whole ledger.

`GET /bidding/history[?limit=N]` → the caller's own attempt rows.

`GET /bidding/history/:questionUid/revisions/:revision` → the **integrity path**: after a correction or a
withdrawal, a learner's stored answer still renders against the exact revision it was made on. Reachable
only because the caller has an attempt against that revision (so it is not a content browse), and the
adapter compares the digest the attempt recorded with the revision row: a mismatch is
`409 bidding_revision_digest_mismatch`, never history silently re-rendered against new content.

## 6. Selection rules (why a page looks the way it does)

* **Exposure gate first**: `status='validated'` AND bank `channel='published'`, applied to the query and
  re-asserted on every returned row (vendor isolation is absent on this deployment — `1b3759b`).
* **Recent-exposure avoidance is a GATE**: a uid the learner answered inside `avoid_minutes` is not a
  candidate at all — not on the fresh pass, and not as padding for a short page either.
* **Missed-question revision is an ORDERING inside that gate**: an unanswered-or-wrong card outside the
  window sorts first, and the walk *starts at the shard holding the learner's oldest due gap*, so
  "revision first" is a promise about the queue rather than about whichever shard was read first.
  A uid belongs to exactly one class, decided by its **latest** attempt: a card the learner missed and has
  since answered correctly is class "seen" (ranked last), never class "gap" — otherwise a solved card is
  promoted ahead of a gap that is still open (gate arm 6h), and `progress` already uses the same
  last-verdict rule.
* **A short page is reported** (`exhausted`, `heldBackRows`), never padded. `heldBackRows` counts the
  already-read rows the window refused, so the client can see *why* the page is short. Because the padding
  came only from rows the window refused, no legitimate card is lost by not padding: a card outside the
  window is already an ordinary candidate. No extra read is issued, so a learner with nothing fresh costs
  the same bounded scan as one with a full library.
* **No read is unbounded and no request can be the whole library**: ≤ `max_scan_reads` reads of ≤
  `max_rows_per_scan` rows each (`scanCeiling`), proved at 10,000 rows in the gate.

## 7. dealer / vulnerability

Contract §1/§5: both are **authored fields on the deal**. They are stored inside `deal_json` and read
from there. **No board-number → dealer or vulnerability formula exists in this code, and none may be
added** — `board_label` is an opaque label that nothing computes from; the gate both serves the owner's
authored values (board 7 = dealer S, vulnerability ALL) and scans the source for any such derivation
(arms 11a–11j). The same rule applies to the acting seat: it is derived from `dealer` + auction length,
and a decision whose declared seat disagrees is a **refusal** (E1), never a silent correction.

## 8. Content writes are service-managed only

`POST /bidding/content/import` · `/banks/:version/publish` · `/questions/:uid/revisions` ·
`/questions/:uid/withdraw`, each requiring `x-bidding-service-token`. A valid **session** on those routes
is refused `403 bidding_content_write_requires_service` before the store is consulted; with no token
configured the routes answer `503 bidding_service_unconfigured` rather than accepting writes. Import lands
as `channel='draft'`; publishing is a separate act, confirmed by re-reading. The four table names are
blocked by name on every verb of the generic relay and on the anonymous public read
(`ncb/biddingTables.js`), so there is no second, weaker door to content.
