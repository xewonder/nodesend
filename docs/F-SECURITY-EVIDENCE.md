# Agent F — offline verification evidence (2026-12-01)

Clone `C:\Users\denis\Github\bm-f-sec`, branch `f/security-review`.
**Base SHA `64556073f89ca129ff6fbd276c64ba324396ed52`**, recorded with `git rev-parse HEAD` immediately
after `git clone C:\Users\denis\Github\NodeSend`.

> **BASE CORRECTION, after the coordinator challenged P1.** `6455607` is **not** the published tip. The
> real `origin/main` is **`35ac9b2`**, 17 commits ahead; the order's stated "published NodeSend
> `f162df1`" is not a valid object in this repository at all (`git cat-file -t f162df1` → fatal).
> This invalidated my P1 headline: tournament gateway authorization is **PROVEN at the tip**, not
> DISPROVEN. I re-derived and re-ran everything on branch **`f/security-review-tip` = `35ac9b2`**
> (head `e4e432e`). The cause was trusting the given SHA instead of resolving the remote-tracking ref —
> **not** a past-tense comment misread, which was the coordinator's hypothesis: I had read the executable
> array literal at `6455607`, and that literal really did contain the three tables at that commit.
> Full detail in `CONSOLIDATED-MIGRATION-PROPOSAL.md` §P1.

No application code was edited by this review. The only files added are this record and
`CONSOLIDATED-MIGRATION-PROPOSAL.md`. **No live NCB access of any kind** — no reads, schema queries,
permission probes or writes, direct or indirect. No secrets are recorded here. No push, deploy,
migration or RLS application. No destructive git.

## Workspaces used

| Path | Role | HEAD observed |
|---|---|---|
| `bm-f-sec` | my clone (writable) | `6455607` base |
| `bm-f-sec-fe` | **my own clone of `greta-conv`**, created so running Vite-SSR gates could not write into another agent's checkout | `be1f969` |
| `greta-conv` | read-only | `be1f969` |
| `greta-tourn-release` | read-only | `c659689` |
| `greta-clubs-prep` | read-only | `4ba37a3` (2 dirty files, CRLF/EOL noise only per `git diff --stat`) |
| `ns-tourn-release` | read-only | `76d297b` |
| `ns-publish-prep` | read-only | `c3ba837` |
| `bm-a-greta` | read-only | `be1f969`, clean |
| `bm-a-play` | read-only | `f45fbbc` (advanced its Bridgit pin to `9aaa17d`), 5 dirty |
| `bm-d-pbn` | read-only | `659be35` at first read → **`a04fb08`** at the re-read |
| `NodeSend` | protected owner checkout, read-only | `6455607`, **15 dirty files — preserved untouched** |

`npm install` was run inside `bm-f-sec` and `bm-f-sec-fe` only (both mine). It is required for
`verify-system-ai-credentials.mjs` arm S17, which `require`s `ncb/gateway.js`, which `require`s
`express`. Without it the gate prints 29 PASS arms and then aborts — an environment artifact, not a
product defect.

## Gates executed (all offline)

Every gate below was run by me and its summary line read from its own output. Logs are in
`C:\Users\denis\Github\reports\`.

| Gate | Result | Log |
|---|---|---|
| `verify-system-ai-credentials.mjs` | **32/32 PASS** | console |
| `verify-ncb-gateway.mjs` | **123 passed, 0 failed** | `bm-f-sec-gw.log` |
| `verify-clubs-gateway.mjs` | **266 passed, 0 failed** | `bm-f-sec-clubs.log` |
| `verify-ncb-integration.mjs` | **97/97 passed, 0 failed** | `bm-f-sec-integ.log` |
| `verify-session-quota.mjs` | **407/407 passed, 0 failed** (variant=durable) | `f-quota.log` |
| `verify-decision-key-forwarding.mjs` | **48/48 passed, 0 failed** | console |
| `verify-invitation-reservations.mjs` | **50/50 passed, 0 failed** | console |
| `verifySystemAiAdminTransport.mjs` | **57/57** | `f-admin-transport.log` |
| `verifySystemAiQuotaScope.mjs` | **40/40** | `f-quota-scope.log` |
| `verifyAiTransportAuth.mjs` | **23/23** | `f-transport-auth.log` |
| `verifySystemConfigRefresh.mjs` | **22/22** | `f-config-refresh.log` |
| `verifyPersonalPbnLibrary.mjs` (agent D) | **110/110** | `f-personal-lib.log` |

Offline-ness was checked, not assumed: each script was searched for outbound hosts first. All fixtures
use reserved TLDs (`poc.invalid`, `ncb.test.invalid`, `test.invalid`, `example.invalid`), and several
actively poison `globalThis.fetch` so an unexpected host fails the run
(`verify-tournaments-integration.mjs:15, 39, 148-154`; `verify-clubs-gateway.mjs:199/213`;
`verifyTournamentStore.mjs:5, 53`). `verifySystemAiQuotaScope.mjs` answers only three known paths and
returns 500 `unhandled` for anything else.

### Gates deliberately NOT run
`verify-ncb-live.mjs`, `verify-ncb-live-dryrun.mjs`, `verify-ncb-live-child.mjs`,
`verify-ncb-live-preflight.mjs`, `verify-ncb-signin-diagnostic.mjs` — live NCB, prohibited.
They are cited only as evidence of what the repo itself declares untested.

### Correction made during this review
I first recorded agent D's gate as 10/110; that was a misread of a truncated pipe. Re-run with an
explicit count gives **110 PASS / 0 FAIL, `RESULTS: 110/110`**. Corrected in the proposal.

## System AI — behaviour coverage

| Behaviour | Status | Arms actually run |
|---|---|---|
| System AI Save | PROVEN | S12, S12b, S14, S14b, S14c, S16, S16b, S16c, S8b, S7; admin-transport B3, B4, E5-E7 |
| Gameplay credential resolution | PROVEN | S10, S11, S1b, S1c |
| Tutor credential resolution | PROVEN | S13, S5 |
| Missing / invalid preference handling | PROVEN | S5, S5b, S5c, S5d, S6, S6b, S13b, S15b; config-refresh 12, 13 |
| Personal AI credential ownership | PROVEN at the relay | `verify-session-quota.mjs` **C-13** (foreign credential id → 403 `CREDENTIAL_FORBIDDEN`, identical to "no such row") and **C-13b** (no quota charged, no provider contacted, nothing written) |
| No unauthorised fallback | **PROVEN, including the branch I first called a gap** | S7, S8b; admin-transport G5, G7, G10, G11; F8; **quota-gate SR-1…SR-7 (7/7 at the tip)** |
| **Cross-user credential isolation** | **NOT PROVEN for a live table**; a gate exists but is committed nowhere and is 43/44 FAIL | see below |

### Corrected gap list (was "two behaviours with no coverage")

1. **Cross-user isolation of `system_ai_credentials` / `system_ai_config` — remains the one real gap.**
   No offline arm can prove a *live* table's policy; the repo states both tables are `shared_readwrite`, so
   an NCB session addressing the API directly can read the ciphertext and overwrite it
   (`bridge.js` "NOT A SECURITY CLAIM ABOUT NCB"). What is proven is only that NodeSend routes the browser
   away from the table (arms S17/S18 + the gateway prohibition). **Newly found:** an offline
   `verify-system-ai-ownership.mjs` (691 lines, `NCB_PROXY_BASE='https://ncb.test.invalid'`, models
   `private` as the vendor applying `user_id = session_user`) exists but is **committed on no branch**
   (`git log --all --` empty; absent from `35ac9b2`) and survives only as an untracked file in the protected
   checkout. Run from a copy in my own clone: **43/44, VERDICT: FAIL**, red arm `ORPHAN-3 [SRC]`, which
   expects ≥1 *code* reference to `system_ai_credentials` in `bridge.js`; in both trees the only two
   mentions are comments (`bridge.js:2371`, `:3753`). Looks like a mis-specified arm rather than a product
   defect, but **I am not reporting it as passing.** Coordinator action: commit the file.
2. **~~The `CONFIG_ABSENT` fall-through is untested~~ — WITHDRAWN.** `bridge.js:3744-3745` still has the
   branch, but `verify-session-quota.mjs` **SR-1…SR-7** exercises it: `withRequired()` (`:2896-2900`) flips
   `SYSTEM_AI_REQUIRED` per request in one process; SR-1 (`:2903-2910`) asserts the legacy path keeps the
   caller's key when the flag is unset and config rows are hidden; SR-2 (`:2919-2924`) asserts the identical
   request with the flag on is refused 503 `system_ai_required_config_missing` with `lastAuth === ''` and
   `sentCount === 0`; SR-3 (`:2925-2930`) proves it reserved nothing, charged nothing and **added no
   dispatch carrying the personal key**, counted as a delta because earlier arms legitimately sent that key
   (`:2915-2918`). SR-4/SR-5 cover the configured and never-opted-in cases. Executed **7/7** within
   407/407.
   Recommended: an EXEC arm driving `resolveSystemAiAuthority` against a config-absent fake in both
   `SYSTEM_AI_REQUIRED` states, and setting `SYSTEM_AI_REQUIRED=1` before any P6 RLS arm is applied.

## Notes on method

* Frontend gating was never treated as authorization. The repos agree with this and say it themselves:
  `greta-clubs-prep/src/services/clubAccess.js:4-7` ("answers 'which control should this screen draw',
  never 'is allowed'") and `clubContracts.js:17-22` ("CLIENT-SIDE ROLE CHECKS ARE UI POLICY, NOT A
  SECURITY BOUNDARY"). Where a UI door exists without a server check I said so; where the server
  re-derives independently I cite the server line.
* Line numbers are from the checkout named in the citation. Club store line numbers differ between
  `bm-f-sec` and `ns-publish-prep` (820 vs ~920 lines); §4 now cites my own clone's numbers, which I
  re-opened individually rather than trusting the sub-agent reports.
