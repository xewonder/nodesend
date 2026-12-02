# Tournament attempt provenance — what the relay enforces, and what it cannot

**Repository:** NodeSend · **Branch:** `h3/tourn-ns` · **Date:** 2026-12-02
**Companion:** `TOURNAMENT-IMPORT-P0-EVIDENCE.md` §11 (the same conclusion, written against the import
incident). This file is the named artefact for the attempt path; the comment in
`tournaments/tournamentNcbStore.js` points here.

**Wording discipline for every reader and every future PR:** the enforcement described in §2 is
**"the stored attempt row is verified against the authorized provenance"**. It is **not** "server-enforced
result provenance", and it must never be described that way. The library a hand id came from is still not
something this relay can establish — §3 states why, and §4 states what would close it.

---

## 1. The problem, stated as two questions

A `POST /tournaments/:id/attempts` says *"this account played board N of set X, and the recording of that
play is hand id H"*. Two separate things can be wrong:

| Question | Who can answer it | Status |
|---|---|---|
| **Q-A.** Does the row storage holds actually say *this* session played *this* board of *this* set under *H*? | the relay, using the session + the rows it read | **CLOSED** (§2) |
| **Q-B.** Is `H` a hand that ever came from a tournament board, rather than from a club play or nowhere? | only a `recorded_hands` read, or a server-stamped source column | **OPEN** (§3) |

Q-A is the one this repository can answer today, and until this change it was not answered at all.

## 2. Q-A — closed: the read-back is evidence, not a confirmation

### 2.1 The defect

`recordAttempt` asked storage for a row by id and reported **whatever came back** as this attempt, and it
built part of its answer from the **request** (`recorded_hand_id: handId`) instead of from the row. Every
other read in that file already re-checks the returned row against the scope it asked for — `getBoard`
(`:585`), `listAttempts` (`:765`), `listParticipants` — so the write path was the only place trusting the
*query* rather than the *data*. The concrete failure: a row that landed with a different player column, or
under a different set, was reported to the player as their own verified attempt and then counted by the
server-derived standings.

### 2.2 The rule now enforced

The four **provenance roles** are re-asserted on the stored row against values the **route** derived:

| Role | Where the expected value comes from |
|---|---|
| `tournament_id` | the header row storage returned for the path id |
| `board_number` | the board row that had to exist (`tournamentAuthorization.js:1270`) |
| `recorded_hand_id` | the id the caller named, **and** the row's own stored value must agree |
| `player_user_id` | the **authenticated session** — never a body field |

Divergence answers **502 `attempt_identity_unverified`**. Locations at this head:
`tournaments/tournamentNcbStore.js:1010` (role set), `:1018` (comparison), `:1025` (answer built from the
row), `:1114` (fresh-write guard), `:1092` (replay guard); status at
`tournaments/tournamentAuthorization.js:841`; flag forwarding at `:876-889`.

Two deliberate properties:

* **Names, not values.** The refusal reports *which column* diverged and never the divergent row's
  contents — a divergent row may belong to another player, and echoing it would publish their identifiers
  to the caller who tripped the check (arm `V2b`).
* **Nothing is deleted.** This method cannot tell whether the divergent row is the caller's or somebody
  else's, and deleting a row it cannot identify would be an unauthorized write — the same reasoning that
  makes `duplicate_import` delete nothing (arm `V2c`).

`original_seat` is **excluded** from the role set on purpose: it is presentation, not identity — no
authorization rule, standings figure or attribution reads it — and refusing a real play because one
deployment preserved a spelling differently would be a false 502. It is still *answered* from the stored
row rather than echoed (arms `V1b`, plant `P4`).

### 2.3 Why the refusal is terminal, and how the payload says so

The status is 502, which clients read as *"temporarily unavailable — back off and retry"*. On this refusal
that advice is wrong: the write landed, the landed row diverges, and the row is **retained**, so the
condition cannot clear by itself.

This repository already has the rule for it (`ADMIN-GAME-DELETION-EVIDENCE.md` §3): a **transport** failure
means storage was never consulted and "try later" is correct; a refusal where storage **answered** is not a
wait, and mapping the second onto a service-unavailable shape *"would tell an administrator to wait for
something that will never recover"*.

So the refusal is **self-describing** in the envelope this relay controls:

```json
{ "error": "attempt_identity_unverified",
  "detail": "… divergent column(s): player_user_id; … left in storage for an operator …",
  "retryable": false,
  "requires": "operator" }
```

Additive only, following the existing `failedBoardNumbers` precedent: the `{error, detail}` envelope every
caller already parses is unchanged.

**The flag is a discriminator, not a constant.** The *other* 502 on this path — `write_unverified`, "the
attempt row could not be read back" — genuinely may be transient, and deliberately carries **no**
`retryable` key. If every 502 claimed `retryable:false`, a client branching on it would learn nothing (arm
`V9`).

### 2.4 The retry loop, measured rather than assumed

The prediction was "a retry re-reads the retained row and returns the same 502 forever". **Measurement
corrected it**, and the correction is worth recording because it changes what a client should do:

| Request | Answer | Why |
|---|---|---|
| 1st | **502** `attempt_identity_unverified`, `retryable:false` | fresh write, read-back diverges |
| 2nd, 3rd | **400** `bad_request` — *"already recorded as a different attempt"* | `UNIQUE(recorded_hand_id)` fires first; the replay lookup finds the retained row, whose player column ≠ session, so the pre-existing equality test routes it to 400 before the divergence guard is reached |

Row count stays **1** across all three; **no answer in the sequence reports success, and no answer says
"wait"** — the 400 is a definitive statement about storage, not a service-unavailable mask. The property
the audit asked for therefore holds, by a different route than predicted (arm `V8`).

The divergence guard on the **replay** branch (`:1092`) is not dead code either, but it is reachable only
under a vendor whose comparison is looser than the relay's own: a case-insensitive collation (MySQL's
default) can *find* a row whose stored `recorded_hand_id` differs in case from the search, the three
identity equalities pass, and the relay's case-sensitive `eq()` sees the fourth diverge — that "replay" is
refused terminally rather than confirmed (arm `V10`). Building that arm first exposed an inconsistency in
the **gate's own vendor model** — reads were made case-insensitive while the unique-index check stayed
exact, so a case-variant retry inserted a second row and answered 200. That was a defect in
`verify-tournaments-integration.mjs`, not in the relay, and the rig now applies **one collation** to both.

## 3. Q-B — open: the collision the relay cannot see

`recorded_hand_id` is stored verbatim and is **never resolved**. Measured at this head, not assumed:

* a **bogus** hand id returns **200** and the vendor call trail shows `/recorded_hands` was never dialled —
  arm `A13` in `verify-tournaments-integration.mjs`;
* on an **id + board collision** — a stranger tournament whose id equals a club collection id, owning the
  same board number — the write is **accepted**, so the client-side `attemptLibrary` gate remains the
  operative door: arm **`H3`** of the independent `verify-club-attempt-provenance.mjs`.

The relay is *forbidden* to look, by a decision recorded in code rather than in a comment:

* `tournaments/tournamentSchema.js:84-88` — `AGREED_TABLE_ROLES` is a frozen three;
* `:196` — a fourth `tables.<role>` is **refused at boot** (`"… is not one of the agreed three tournament
  table roles"`), not ignored; `:199` — same for `columns.<role>`;
* `:72` — the reason: the club tables are that feature's authority, and a second schema role is the first
  step toward a second membership rule. Two answers to "is this person in that club" is two answers.

`recorded_hands` is reachable elsewhere in this repository (`ncb/gateway.js:63`, and `games/gameDeletion.js`
owns its deletion), which is what makes the gap a **boundary decision** rather than an oversight.

Residue that follows from §2.2's "delete nothing": refusing the **report** does not un-write the **row**, so
a divergent attempt still surfaces in the server-derived roster under whatever player column storage holds
(arm `V7`).

## 4. What closes Q-B — one of these, both upstream of this file

1. **Grant the tournament mount a recorded-hand read and refuse with a named 422**
   (`club_provenance_refused`). Needs an owner decision to widen `tournamentSchema.js:84-88` to a fourth,
   **read-only** role delivered as a narrow injected bridge — the same way the club facts already arrive via
   `clubBridge`, so it stays *one* membership rule. **No DDL required.** Preferred: it makes the refusal
   authoritative at the write.
2. **A server-written provenance column** on `tournament_attempts` (e.g. `source_library`), stamped by the
   relay from the route it served and **never** accepted from a body. That is
   `ALTER TABLE tournament_attempts ADD COLUMN …` — vendor DDL executed by the owner through NCB MCP — plus
   a **legacy decision**: rows already written cannot be re-attributed, and under the standing
   result-routing rule *unknown provenance must fail closed*, so grandfathering them is a recorded
   exception, not a default.
3. Either way, making `tournament_scores` anything other than a closed table additionally needs **result
   recomputation**, whose double-dummy engine lives in the browser and the Play service, not in NodeSend.

**Unchanged while Q-B stays open**, and pinned by executed arms: the attempt body accepts exactly
`board_number`, `original_seat`, `recorded_hand_id` (`tournamentAuthorization.js:113`); a body carrying
`score`, `user_id`, `player_user_id`, `owner_user_id` or `competitive_eligible` is a named **400
`client_identity_refused` with no row written** (`A1`, `H4`); the created row has no score-shaped column
(`A2`) and the answer has none (`A3`); standings answer `basis:'attempt-rows'`, are completion-based and
unspammable, and the word "score" is absent from the response (`A12`); `tournament_scores` has no write path
in this repository.

## 5. Client handoff (Greta), small and exact

`attempt_identity_unverified` is deliberately **not** in `TOURNAMENT_GATEWAY_REASONS`, because that fixture
asserts a translation the browser actually ships and Greta does not have one yet; it is registered as a
NodeSend-only storage-failure name in `verify-tournaments-gateway.mjs`'s `NODE_ONLY_REASONS`, beside
`tournament_read_unreadable` and `tournament_identity_column_unconfigured`. Consequence today: the player
sees the generic unavailable copy, and the machine-readable `retryable:false` / `requires:"operator"` are
already in the response for a client to use.

When Greta handles it, the branch should key on **`retryable === false` / `requires === "operator"`**, not
on the status number, and must say *"this attempt is not confirmed"* — never *"saved"* — because the relay
could not confirm what storage holds. A `400 bad_request` naming the retained row is the same event
reached by retry; it should render identically.

## 6. Provenance of these claims

Every property above is an **executed arm** in `verify-tournaments-integration.mjs`
(`V1`, `V1b`, `V2`–`V7`, `V8`, `V9`, `V10`, `A1`–`A3`, `A12`, `A13`) or in the independent
`verify-club-attempt-provenance.mjs` (`H3`, `H4`, `H9`, `H10`), driven through a real mounted router and a
real HTTP request against an in-memory vendor model — **no live NCB, no DDL, no RLS change, no schema
change**. Each new arm was shown able to fail by a byte-restored plant (`P1`–`P7`, harness and per-plant
gate output kept in the cycle's local-only run report directory, which by standing owner order is not
tracked here); the arm and plant identifiers above are the durable references, and every claim in this file
is reproducible from the tracked gates alone with `node verify-tournaments-integration.mjs`.
