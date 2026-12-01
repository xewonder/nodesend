# Agent F — offline verification evidence (2026-12-01)

Clone `C:\Users\denis\Github\bm-f-sec`, branch `f/security-review`.
**Base SHA `64556073f89ca129ff6fbd276c64ba324396ed52`** (= published NodeSend `6455607`, verified with
`git rev-parse HEAD` immediately after `git clone C:\Users\denis\Github\NodeSend`).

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
| No unauthorised fallback | PROVEN **except one branch** | S7, S8b; admin-transport G5, G7, G10, G11; F8 |
| **Cross-user credential isolation** | **NO TEST EXISTS** | see below |

### The two behaviours with no coverage

1. **Cross-user isolation of `system_ai_credentials` / `system_ai_config`.** No offline arm can prove
   it, and the repo explains why: both tables are `shared_readwrite` at the vendor, so an authenticated
   NCB session addressing the API directly can read the ciphertext and overwrite it
   (`bm-f-sec/bridge.js:3721-3726`, corroborated `.env.example:466-472`). What *is* proven is only that
   NodeSend routes the browser away from the table (arms S17, S18; `ncb/gateway.js:110-111, 413`).
   Closing it is the RLS half of proposal item **P6** — not writable as an offline test.
2. **The `CONFIG_ABSENT` fall-through**, `bm-f-sec/bridge.js:3672-3676`: when no configuration row
   exists and `SYSTEM_AI_REQUIRED` is unset, the resolver returns `{ system: false, reason: "unconfigured" }`
   and the request proceeds on **the caller's own credential**. The comment is candid that this is the
   intended pre-feature status quo and names `SYSTEM_AI_REQUIRED` as the switch that closes it
   (`:3660-3669`). **No arm in any script I ran exercises this branch.** It is the one path where a
   System AI request silently becomes a personal-credential request — and also the path where an RLS
   change would be indistinguishable from "unconfigured", which the code itself admits at `:3686-3690`.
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
