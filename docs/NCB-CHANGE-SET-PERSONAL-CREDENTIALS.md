# NCB CHANGE-SET — PERSONAL AI CREDENTIALS (proposal only, agent E, 2026-12-02)

**This document proposes. It applies nothing.** No DDL was run, no RLS was changed, no migration was
executed, and **no live NCB operation of any kind was performed by this workstream — not a read, not a
schema query, not a permission probe.** Execution belongs to the owner/ChatGPT through NCB MCP.

Baseline: NodeSend `h3/sec-ns` at `f0a2aaf`, which contains published `12b1095`.

## 0. Two rules that bind every item

1. **Administrator SQL proves column shape at best, never end-user isolation.** An admin session is
   unconfined by definition. Every item whose closing condition involves isolation requires an
   **end-user-session read with two distinct accounts**. Until that exists the item is **NOT TESTED**,
   whatever admin SQL returns.
2. **Labels are exact.** `CONFIRMED-IN-CODE` = a shipped expression re-read at this head.
   `CONFIRMED-BY-EXECUTION` = an offline gate run in this workstream, verdict read from log content.
   `ASSERTED` = repo prose recording somebody's earlier vendor observation, not re-measurable here.
   `DERIVED-BOUND` = inferred from a failure pattern, never from `SHOW CREATE TABLE`.
   **No width, index name or policy in this file is taken from `.env.example` prose or a historical
   import error and called confirmed.**

### What is settled, and what the shipped code says about it

The draft claim of **ciphertext-only storage is false**. `ai_provider_credentials_1770000000.encrypted_api_key`
holds **two different things in one column**: RSA-OAEP ciphertext for rows created through the browser
credential routes, and **the provider key in plaintext** for rows written before those routes existed.
Browser-side RSA-OAEP runs at intake/transport and enforces nothing at the storage layer; a column name
is not an encryption guarantee. `bridge.js` said "the plaintext key has never been stored here or in
NCB, and never will be" until this changeset; that sentence is now corrected in the source, because a
comment that contradicts the data is how the next reviewer re-introduces the bug.
**CONFIRMED-IN-CODE** (`bridge.js:classifyStoredCredential`, the legacy branch of
`resolveStoredCredential`, and `CONFIRMED-BY-EXECUTION` arms PC8/PC8b/PC10 of
`verify-personal-credential-isolation.mjs`).

The live policy is `shared_readwrite` — **no per-account isolation**. `ASSERTED` (repo record, owner's
earlier verification). This workstream may not and did not re-measure it.

---

## 1. REQUIRED, in dependency order

### N1 — Read back the width of `encrypted_api_key` before anything else (blocks N2, N4, N5)
*Kind:* verification, no change of its own.
*Why it is first:* a full RSA-OAEP/SHA-256 ciphertext of a 2048-bit key is **344 base64 characters** —
measured, not estimated (`verify-personal-credential-isolation.mjs` prints the blob lengths it stores).
If the column is `VARCHAR(255)`, that value does not fit, and MySQL either rejects the write or, with a
permissive sql_mode, **silently truncates it** — which would corrupt the credential while the relay
reports a successful save, and would be indistinguishable from a wrong key.
*Exact check:* `SHOW COLUMNS FROM ai_provider_credentials_1770000000 LIKE 'encrypted_api_key';` and
`SELECT @@sql_mode;`
*Compatible with existing rows:* a widening never loses data; a narrowing can.
*Label:* the 344 figure is `CONFIRMED-BY-EXECUTION`; the deployed width is **`UNCONFIRMED`** — this is
the single highest-value unknown in the whole change-set, and every later item is conditional on it.
*Rollback:* a widened column needs no rollback.
*Dependency:* none. *Blocks:* N2, N4, N5.

### N2 — Widen `encrypted_api_key` to hold a full ciphertext
*Exact change:* `ALTER TABLE ai_provider_credentials_1770000000 MODIFY encrypted_api_key VARCHAR(512) NULL;`
(512, not 344, so a 4096-bit rotation — 684 chars — is considered deliberately: **if a 4096-bit relay key
is ever intended, use `TEXT` instead**, because 512 will not hold it. Decide this with N5.)
*Columns/types:* `encrypted_api_key` only. Nullable, because an empty value already means "no credential
stored" and `credentialMetadata` reports presence from it (`CONFIRMED-IN-CODE`).
*Reason:* makes the ciphertext format the column's name already claims, and makes the legacy-plaintext →
ciphertext repair (N4) safe to run.
*Compatibility:* all existing rows remain valid; plaintext rows are unaffected in shape.
*Pre-checks:* N1; plus `SELECT COUNT(*) FROM ai_provider_credentials_1770000000 WHERE CHAR_LENGTH(encrypted_api_key) = 255;`
— rows sitting exactly at a 255 limit are **evidence of past truncation**, and those credentials are
already broken, not migrateable. Count them before touching anything.
*Label:* required change, `CONFIRMED-IN-CODE` for the code path that writes it.
*Rollback limitation:* reverting the width **will destroy** any ciphertext written while it was 512.
Rollback is only safe before the first ciphertext is stored.
*Dependency:* after N1, before N4/N5.

### N3 — Add the composite unique the code already assumes
*Exact change:* `ALTER TABLE ai_provider_credentials_1770000000 ADD UNIQUE INDEX uq_cred_user_usage (user_id, usage);`
*Why:* the relay treats one row per `(user_id, usage)` as a fact — it **refuses the request with 503
`credential_duplicate`** when it sees two (`CONFIRMED-IN-CODE`, `saveOwnCredentialDecision`). So the
invariant exists in behaviour and is enforced by nothing at the storage layer: two concurrent saves can
create two rows, and from then on **every save for that user and scope fails closed** until a human
removes a row. The vendor is the only place that can make this atomic.
*Columns/types:* `user_id`, `usage` (both already written by the relay; `usage` ∈ `gameplay`, `tutor`).
*Compatibility:* rows that already violate it **block the index** — clean them first, do not "fix" it by
dropping the constraint.
*Pre-checks (mandatory before the ADD):*
`SELECT user_id, usage, COUNT(*) c FROM ai_provider_credentials_1770000000 GROUP BY 1,2 HAVING c > 1;`
For each group returned, keep the row the relay would have chosen and reconcile the rest **by hand, with
the owner's credential intact** — this is credential data, so a bulk `DELETE ... LIMIT 1` is not
acceptable. Note that `NULL` owner or a `NULL`/blank `usage` is not caught by a unique at all, which is
what N6 counts.
*Rollback:* `DROP INDEX uq_cred_user_usage` — safe, returns to today's behaviour.
*Dependency:* none beyond N1. **Recommended before N4**, so the migration cannot create a second row.

### N4 — Narrow the policy to per-account isolation (this is the "encryption at rest" substitute that actually exists)
*Exact change:* set the table's RLS to **`private`**, i.e. the vendor applies
`WHERE user_id = <session_user>` on every verb.
*Required RLS:* `private`. Not `shared_read`, not `public_scoped_*`.
*Reason:* this is the only item that makes the isolation claim **true rather than code-enforced**.
Everything shipped so far (relay filters, the gateway name-block, `guardCallerRow`) stops *BridgeMind*
from crossing accounts; none of it stops a session that addresses the vendor directly.
**Do not describe this as encryption at rest.** It is access control. The relay still holds the only
private key, so a storage-layer reader sees ciphertext for migrated rows and **plaintext for
un-migrated ones** — that is exactly what N5 exists to finish.
*Compatibility with existing rows:* `private` filters on `user_id`, and every row the relay writes carries
the owner's id (`CONFIRMED-IN-CODE`: the create body includes `user_id`, and the create is issued on the
caller's own session). Rows with an **empty/NULL `user_id` become invisible to everyone** including their
real owner — those are the orphans N6 counts, and they are the reason N6 is a precondition.
*The dependency that can silently break it:* `ncbRequest` carries the caller's **session cookie** only when
the deployment is on the **native** transport (`req.ncbCaller.cookie`). On the legacy proxy path it sends
`Authorization: Bearer` only. NCB's `/data` family authenticates on the **session cookie**, not the bearer,
so on a bearer-only hop a `private` policy can answer the relay's own reads as if no row existed — a
credential outage that reads as "user has no credential" rather than as an authorization failure.
**Required pre-check before the flip:** confirm which transport production runs, and that the relay's
credential reads arrive at NCB as an authenticated end-user session. This workstream cannot verify it
offline; it is `ASSERTED` from repo records and must be confirmed by the operator.
*Execution order:* **after** the relay changes in this commit are deployed (they add the
`user_id AND id` scoped read, which is what a `private` policy needs to keep working), and **after** N6.
*Rollback:* the policy can be set back to `shared_readwrite` immediately; no data changes. The exposure
returns with it, so a rollback must be recorded as an open risk, not a clean revert.
*Label:* required, but **NOT TESTED** for end-user isolation until a two-account read exists (§0.2).

### N5 — Key rotation with rollback: decide the mechanism, do not improvise it
*Kind:* deployment + one optional column. **No schema change is required for rotation to be safe today.**
*What shipped instead of a schema change:* the relay now loads a two-slot key ring
(`NODESEND_PRIVATE_KEY_B64` = current, `NODESEND_PREVIOUS_PRIVATE_KEY_B64` = the key being rotated away
from). A stored value carries **no version marker**, so the relay tries each configured key. This is
deliberate: adding an encoding now would create a second format in one column, which is a second bug
class. Procedure is documented at `.env.example:11-32`. `CONFIRMED-BY-EXECUTION`: arms PC11 (agreement
with an independent crypto oracle), PC12 (the three stored states), PC13 (refusal shape), and the
`rotated` / `dropped` / `nokeyring` variants of `verify-personal-credential-isolation.mjs`.
*The defect this closes, stated plainly:* before it, a row sealed under a rotated-away key was classified
as **legacy plaintext** (because a failed decrypt was the only test), the repair then encrypted that
ciphertext as if it were the provider key, and the call **served the stale blob to the vendor while
reporting a successful repair**. It is now refused with 503 `credential_key_unavailable` and the row is
left byte-identical, so restoring the old key is still possible.
*Reachability, measured:* at 2048/2048 the re-encryption cannot even run — OAEP/2048 wraps ≤190 bytes and
the old ciphertext is 344 — so the row survived by arithmetic accident, not by any guard. The defect is
real for any combination where the old ciphertext fits (the gate reproduces it with a 1024-bit sealing
key). **Do not read the 2048 case as evidence the old code was safe.**
*Optional (recommend against in the first migration):* a `key_version VARCHAR(16) NULL` column to make
the migration window observable instead of guessed. It does not change security (the relay must try
keys either way) and it needs the relay to write it, so it is a second change. `O1` below.
*Rollback limitation:* rollback is safe **only while the previous slot still holds the old key**. Once a
key is dropped with rows still sealed by it, this relay cannot recover them — the owner must re-enter the
provider key. Say so in the runbook; do not call it reversible.

### N6 — Duplicate and orphan census, before N4 (a check, not a change)
`private` turns an ownerless row into an invisible one, so count first and decide deliberately:
* `SELECT COUNT(*) FROM ai_provider_credentials_1770000000 WHERE user_id IS NULL OR user_id = '';`
  → rows that will disappear from every screen when N4 lands.
* `SELECT COUNT(*) FROM ai_provider_credentials_1770000000 c WHERE NOT EXISTS (SELECT 1 FROM ncba_user u WHERE u.id = c.user_id);`
  → **table name for accounts is `UNCONFIRMED` from here**; read it back before running this one.
* `SELECT provider, usage, CHAR_LENGTH(encrypted_api_key) len, COUNT(*) FROM ai_provider_credentials_1770000000 GROUP BY 1,2,LEN ORDER BY len;`
  → this is the **plaintext census**. Ciphertext lengths cluster at the key size (172 / 344 / 684);
  short, non-clustering lengths are legacy plaintext rows. This is the number the privacy answer needs,
  and it is the only way to size the migration window without reading a single secret.
*Label:* required pre-check. `NOT TESTED` — this workstream may not query the vendor.

---

## 2. OPTIONAL

| # | Item | Kind | Why optional / recommendation |
|---|---|---|---|
| O1 | `key_version VARCHAR(16) NULL` on the credential table | DDL | Makes N5's window observable instead of trial-decrypted. Recommend **after** N4, only if the operator wants a bulk re-seal report. |
| O2 | A one-off privileged bulk re-seal of plaintext rows | code + operator run | Would close the plaintext history without waiting for each owner's traffic, but it requires reading other accounts' rows, so it **must run before N4** and be logged as an access. Not implemented; not proposed for automatic execution. |
| O3 | `updated_at` as the migration-progress signal | none | Already read by `credentialMetadata` (`CONFIRMED-IN-CODE`). Presence of ciphertext + a recent `updated_at` is the cheapest window report; needs no change. **Presence of the column itself is `UNCONFIRMED`.** |
| O4 | Widening to `TEXT` | DDL | Only if a 4096-bit relay key is intended (684-char ciphertext). Decide with N2, not after it. |

**Refused / not proposed:** client-side "encryption" as a storage claim (it is transport, and it is
already what the browser does); storing a key-derivative the relay can recompute; any change to
`system_ai_credentials` or `system_ai_config` — **the System AI migration to private RLS is closed by
owner ruling and is out of scope for this document**; any single-column unique on `user_id` (a user
legitimately holds one row per usage scope, so it would break the tutor credential the moment it is set).

---

## 3. What the shipped code now guarantees, so the vendor items are not oversold

| Property | State here | Evidence |
|---|---|---|
| Browser cannot reach the credential table through the relay | **held** | `CONFIRMED-IN-CODE` — table is in `SERVER_ONLY_TABLES` ⊂ `NEVER_THROUGH_THE_GATEWAY`; arm PC7c |
| A cross-account read/update/delete/replace of a credential is refused | **held in code, offline-proven** | arms PC1–PC6 of `verify-personal-credential-isolation.mjs`, against a fake that infers no isolation; every plant reddens its arms |
| Owner-scoped fetch, so a foreign value is never pulled into the process | **held in code** | arms PC6/PC6b; the `unscoped` plant reddens exactly them |
| No stored value in a response or a log line | **held offline** | arms PC7/PC7b, closed set of sinks incl. `console.info`, the one `safeEvent` uses |
| Legacy plaintext is repaired on the owner's call, idempotently, never creating a row | **held offline** | arms PC8/PC8b/PC8c |
| Rotation keeps old rows readable; a dropped key fails closed and preserves the row | **held offline** | arms PC10–PC13, variants `rotated`/`dropped`/`nokeyring` |
| Isolation **at the storage layer** | **NOT PROVEN** | requires N4 + a two-account end-user read (§0.2) |
| Encryption at rest for **all** rows | **NOT TRUE** | un-migrated rows are plaintext; N2/N4/N6 close the shape, not the history |
| GDPR Art. 33/34 duty from the plaintext history | **owner's open question** | out of scope here; N6's census is the input to it |

**Nothing in this document certifies production.** Every "held offline" row was measured against an
in-process fake vendor configured to behave as recorded, on loopback, with fixture keys and `.invalid`
identities. System AI gameplay and Tutor functionality were re-verified unchanged at this head:
`verify-system-ai-credentials.mjs` 32/32, `verify-session-quota.mjs` 427/427,
`verify-system-ai-ownership.mjs` 48/48.
