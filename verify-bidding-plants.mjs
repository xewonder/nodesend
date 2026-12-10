'use strict';

/*
 * verify-bidding-plants.mjs — NEGATIVE-CONTROL PLANT RUNNER for the Phase 4 bidding content store.
 *
 * A green gate is only evidence if it can go red. `verify-bidding-store.mjs` asserts exposure,
 * pagination bounds, isolation, the owner-column trap, the bank-as-verdict rule, the service-only write
 * path and the gateway name-block — and every one of those could in principle be an artifact of the mock.
 * This runner settles it by MUTATING THE SHIPPED SOURCE, re-running the SAME gate as a child process, and
 * requiring the NAMED arms to fail. Then it restores the original BYTES and proves restoration two ways:
 * the SHA-256 of every touched file equals the pre-plant digest, and `git status --porcelain` returns to
 * exactly the state it had before the run.
 *
 * DEVIATION FROM `verify-personal-isolation-plants.mjs`, stated because it matters: that runner validates
 * its anchors against the COMMITTED blob (`git show HEAD:<file>`) and requires a clean tree. This runner
 * anchors against the WORKTREE bytes instead, records each file's pre-plant SHA-256, and additionally
 * requires that `git status --porcelain` is BYTE-IDENTICAL before and after the run — which catches the
 * failure mode the HEAD comparison was designed to catch (a run measuring bytes nobody committed) while
 * still working when the family is uncommitted new work. Read the header's `porcelain lines before` to
 * know which regime a given run was in: 0 means the worktree equalled HEAD, nonzero means it measured
 * uncommitted bytes on purpose.
 *
 * Two anchor corrections and three plants were added on 2026-12-04 (STORE2): P6 and P19 had drifted from
 * the shipped lines and the preflight refused the whole run (a stale anchor is a real finding, not a
 * warning to suppress — the run mutates nothing until every anchor validates uniquely). P21/P22/P23
 * restore the three defects the cycle names (6b padding, 6h class-by-every-attempt, 5f unsplit CSV).
 * P4, P5, P6 and P10 remain INCONCLUSIVE against the current code: their named arms stay green under the
 * mutation (or the run loses its verdict token), so those arms are NOT proven falsifiable and must not be
 * reported as verified by this runner.
 *
 *   node verify-bidding-plants.mjs [--smoke]
 *
 * Nothing here touches a live system: no NCB call of any kind, no DDL, no RLS, no migration, no deploy,
 * no paid AI request. The gate it spawns is loopback-only against a loopback mock vendor.
 */

import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import fs from 'node:fs';
import crypto from 'node:crypto';

const require = createRequire(import.meta.url);
const { execFileSync, spawnSync } = require('node:child_process');
const ROOT = path.dirname(fileURLToPath(import.meta.url));
const GATE = path.join(ROOT, 'verify-bidding-store.mjs');
const sha = (buf) => crypto.createHash('sha256').update(buf).digest('hex').slice(0, 16);

const PLANTS = [
  {
    id: 'P1',
    file: 'bidding/biddingSelection.js',
    label: 'the per-row exposure gate in the shard ordering is removed (vendor filter trusted instead)',
    anchor: ['    const why = activeServableProblems(row, { bankChannel: context.bankChannel, bankId: context.bankId ?? null });',
             '    if (why.length) {'].join('\n'),
    // The whole per-row re-assertion is removed, exactly as the label claims: status, channel, bank_id,
    // the publication/withdrawal stamps and the pointer all stop being checked, so the vendor filter is
    // trusted. This is what makes arm 3m redden again; keeping any partial check would leave a plant
    // that no longer reproduces its own named defect.
    mutant: ['    const why = [];   // plant P1: per-row exposure re-assertion removed; the vendor filter is trusted',
             '    if (why.length) {'].join('\n'),
    expect: ['3m', '19a', '19g'],
    why: 'arm 3m is the measured regime (1b3759b: vendor row isolation absent). Without the re-assertion, draft/withdrawn rows reach the page.'
  },
  {
    id: 'P2',
    file: 'bidding/biddingNcbStore.js',
    label: 'publishedBank stops re-asserting channel per row, so an ignored channel filter publishes a draft bank',
    anchor: "      .filter((row) => eq(row[BK.bankUid]) === uid && canonical(row[BK.channel]) === 'published')",
    mutant: "      .filter((row) => eq(row[BK.bankUid]) === uid)  // plant P2: channel re-assertion gone",
    expect: ['3r'],
    why: 'arm 3r is the drop-filters world whose only bank is a draft; without the re-assertion it is served as published'
  },
  {
    id: 'P3',
    file: 'bidding/biddingNcbStore.js',
    label: 'the attempt read stops re-asserting the owner, so one account receives another\'s history',
    anchor: '      .filter((row) => eq(row[AC.owner]) === owner)  // re-assert: the vendor filter is not authority',
    mutant: '      // plant P3: owner re-assertion removed; the vendor filter is treated as authority',
    expect: ['8c'],
    why: 'arm 8c asks under the regime the vendor hands the row over; this is the exact 2026-11-19/21 class'
  },
  {
    id: 'P4',
    file: 'bidding/biddingNcbStore.js',
    label: 'the uid lookup serves any matching row instead of requiring the ACTIVE validated one',
    anchor: ['    const row = active.row || null;',
             '    if (!row) return { notFound: true };',
             '    if (revision && Number(revision) !== Number(row[QC.revision])) return { notFound: true };',
             "    // Re-assert the whole rule per row rather than trusting the pointer query alone: a filter the",
             '    // vendor ignored must not decide what a learner sees.',
             '    if (!isActiveServable(row, { bankChannel: bank.bank.channel, bankId: bank.bank.id })) return { notFound: true };'].join('\n'),
    // Both defences go: the row is whatever the uid query returned, and the per-row rule that would
    // still have caught it is dropped. Otherwise the plant silently stops being the defect it names.
    mutant: ['    const row = (found.rows || [])[0] ?? null;   // plant P4: the pointer is optional and the rule is skipped',
             '    if (!row) return { notFound: true };',
             '    if (revision && Number(revision) !== Number(row[QC.revision])) return { notFound: true };'].join('\n'),
    expect: ['3e', '3f', '3n'],
    why: 'a withdrawn/draft row becomes readable by direct uid lookup, which is the door exposure was built to close'
  },
  {
    id: 'P5',
    file: 'bidding/biddingNcbStore.js',
    label: 'the shard read drops its explicit limit (an unbounded read of the library)',
    anchor: '      ])}&limit=${L.max_rows_per_scan}`);',
    mutant: '      ])}&limit=${100000}`);   // plant P5: the scan ceiling is gone',
    expect: ['4c', '4m'],
    why: '4c counts unbounded/over-ceiling reads at 10,000 rows and 4m is the fail-closed claim; both need the bound to exist'
  },
  {
    id: 'P24',
    file: 'bidding/biddingSelection.js',
    label: 'the active_slot clause is silenced, so a retired revision stays servable forever',
    anchor: "    problems.push(`active_slot \"${eq(row?.active_slot) || '(null)'}\" does not name this row \"${uid}\"`);",
    mutant: '    // plant P24: the pointer refusal is silenced; any validated published row is servable',
    expect: ['19a', '19b', '19j', '19k'],
    why: 'the 2026-12-10 production defect exactly: revision 3 publishes, revision 2 keeps status=validated with active_slot NULL, and without this clause the retired row sorts FIRST and is what a learner is served'
  },
  {
    id: 'P6',
    file: 'bidding/biddingAuthorization.js',
    label: 'the route honours a caller-named page size instead of clamping it',
    anchor: '      limit = Math.min(Number(req.query.limit) || 1, store.limits.max_page_size);   // clamped, never honoured blindly',
    mutant: '      limit = Number(req.query.limit) || 1;   // plant P6: no clamp',
    expect: ['4k'],
    why: 'arm 4k is the limit=99999 request; without the clamp a client can size its own scan'
  },
  {
    id: 'P7',
    file: 'bidding/biddingSelection.js',
    label: 'the cursor stops being bound to the filter set that issued it',
    anchor: "  if (expectedSignature !== undefined && String(body?.f ?? '') !== expectedSignature) {",
    mutant: "  if (false && expectedSignature !== undefined && String(body?.f ?? '') !== expectedSignature) {  // plant P7",
    expect: ['4j'],
    why: 'arm 4j resumes a filtered page with an unfiltered cursor; silently re-interpreting it is the skipped/duplicated-card defect'
  },
  {
    id: 'P8',
    file: 'bidding/biddingSelection.js',
    label: 'the scan-window refusal is removed (a wide vendor answer is paged through instead of refused)',
    anchor: '      if (list.length > maxRowsPerScan) {',
    mutant: '      if (false && list.length > maxRowsPerScan) {   // plant P8',
    expect: ['4m', '15h'],
    why: 'the bound has to be enforced, not decorated; both arms grade the refusal'
  },
  {
    id: 'P9',
    file: 'bidding/biddingSelection.js',
    label: 'E4 regression: difficulty is coerced back to a number',
    anchor: '  if (filters.difficulties.length && !filters.difficulties.includes(canonical(row?.difficulty))) return false;',
    mutant: '  if (filters.difficulties.length && !filters.difficulties.map(Number).includes(Number(row?.difficulty))) return false;  // plant P9',
    expect: ['5a', '5e', '5f', '5i'],
    why: 'the column is a vocabulary member; a numeric coercion is the second authority §5 forbids and must break the filter arms'
  },
  {
    id: 'P10',
    file: 'verify-bidding-store.mjs',
    label: 'E6 regression: the mock enforces a GLOBAL active_slot unique (contract §7 as written)',
    anchor: "  bidding_questions: [['id'], ['bank_id', 'active_slot'], ['bank_id', 'question_uid', 'revision']],",
    mutant: "  bidding_questions: [['id'], ['active_slot'], ['bank_id', 'question_uid', 'revision']],  // plant P10: v1 global pointer",
    expect: ['17l'],
    why: '17l imports the same uid active in two banks; under the global unique the second import is refused, which is exactly how v1 blocked history'
  },
  {
    id: 'P11',
    file: 'bidding/biddingNcbStore.js',
    label: 'a call in no band falls back to "acceptable" instead of not_covered',
    anchor: "    return { band: null, verdict: 'not_covered' };",
    mutant: "    return { band: 'acceptable_alternatives', verdict: 'acceptable' };  // plant P11: the silent fallback",
    expect: ['7g'],
    why: 'contract §2: an unauthored call is not_covered, never silently acceptable and never an invented system opinion'
  },
  {
    id: 'P12',
    file: 'bidding/biddingAuthorization.js',
    label: 'a player session is accepted on a content write route (the token check becomes optional)',
    anchor: "    if (!serviceTokenOk(provided, configured)) {",
    mutant: "    if (!serviceTokenOk(provided, configured) && !(await sessionOf(req))) {   // plant P12: session is an authority",
    expect: ['9b', '9d'],
    why: 'deliverable 5 is "no browser write path to content"; the session-authenticated content write is precisely the call that must stay refused'
  },
  {
    id: 'P13',
    file: 'ncb/gateway.js',
    label: 'the generic relay stops folding case for the bidding name-block (an exact-match test)',
    anchor: '      if (isBlockedName(BIDDING_TABLES, table)) {',
    mutant: '      if (BIDDING_TABLES.includes(table)) {   // plant P13: case is a door again',
    expect: ['13e'],
    why: 'arm 13e requests BIDDING_QUESTIONS; MySQL resolves the name case-insensitively, so an exact-match block walks past it'
  },
  {
    id: 'P14',
    file: 'bidding/biddingNcbStore.js',
    label: 'the v1 defect, planted: dealer and vulnerability derived from the board label',
    anchor: '      dealer: eq(deal.dealer),\n      vulnerability: eq(deal.vulnerability),',
    mutant: "      dealer: ['N', 'E', 'S', 'W'][(Number(deal.board_label) - 1) % 4],\n      vulnerability: ['NONE', 'NS', 'EW', 'ALL'][(Math.ceil(Number(deal.board_label) / 4) - 1) % 4], // plant P14",
    expect: ['11a', '11i'],
    why: 'v1 derived board 7 = EW/none from a wheel formula; the owner authored ALL with dealer S. Both the served value and the source scan must go red'
  },
  {
    id: 'P15',
    file: 'bidding/biddingNcbStore.js',
    label: 'E1/E7 regression: the read-time decision integrity check is removed',
    anchor: '      const problem = decisionIntegrity(decision);',
    mutant: '      const problem = null;   // plant P15: stored content is trusted again',
    expect: ['17g', '17h', '17i'],
    why: 'a card that asks for a call in a position that does not exist, or after the auction closed, cannot be served or graded'
  },
  {
    id: 'P16',
    file: 'bidding/biddingContentService.js',
    label: 'batch idempotency removed: a re-import is treated as new content',
    anchor: '    if (existing.row && eq(existing.row[BK.contentDigest]) === batchDigest) {',
    mutant: '    if (false && existing.row && eq(existing.row[BK.contentDigest]) === batchDigest) {   // plant P16',
    expect: ['9j'],
    why: '§4: re-importing an identical batch_digest is a no-op, not a duplicate import'
  },
  {
    id: 'P17',
    file: 'bidding/biddingContentService.js',
    label: 'the rollback stops re-reading, so an accepted-and-ignored delete reports success',
    anchor: "      if (gone.ok && !still?.row) rolledBack += 1;\n      else failures.push({ id, table: T.questions, detail: gone.ok ? 'delete accepted, row still present on read-back' : gone.detail });",
    mutant: '      if (gone.ok) rolledBack += 1;   // plant P17: no read-back\n      else failures.push({ id, table: T.questions, detail: gone.detail });',
    expect: ['9x'],
    why: 'arm 9x is the ignoreDelete mock: a half-rolled-back import must be reported as partial, not clean'
  },
  {
    id: 'P18',
    file: 'bidding/biddingTimestamp.js',
    label: 'the §6.2 wire boundary regresses to toISOString (T, milliseconds, Z)',
    anchor: '  if (value instanceof Date) return Number.isFinite(value.getTime()) ? formatUtc(value) : null;',
    mutant: '  if (value instanceof Date) return Number.isFinite(value.getTime()) ? value.toISOString() : null;   // plant P18',
    expect: ['12a', '12g'],
    why: 'the wire claim is `YYYY-MM-DD HH:MM:SS` UTC in both directions; 12g sweeps every instant the family wrote'
  },
  {
    id: 'P19',
    file: 'bidding/biddingSchema.js',
    label: 'boot stops refusing `user_id` as the owner mapping',
    anchor: '  if (owner === NCB_ROW_OWNER_COLUMN) {',
    mutant: '  if (false && owner === NCB_ROW_OWNER_COLUMN) {   // plant P19',
    expect: ['1d', '8e'],
    why: 'the incident class is a 200-with-zero-rows; the boot refusal and the store-construction refusal are both load-bearing'
  },
  {
    id: 'P20',
    file: 'bidding/biddingSchema.js',
    label: 'both config sources set becomes a precedence rule instead of a refusal',
    anchor: "  if (rawInline !== '' && filePath !== '') {",
    mutant: "  if (false && rawInline !== '' && filePath !== '') {   // plant P20: JSON silently wins",
    expect: ['1b'],
    why: 'a deployment that cannot say which schema the process obeyed is the ambiguity this refusal exists to remove'
  },
  // ── plants for the four defects this cycle names (each restores the PRE-FIX state, not a strawman) ──
  {
    id: 'P21',
    file: 'bidding/biddingSelection.js',
    label: 'defect 6b restored: a short page is padded from the rows the avoidance window refused',
    anchor: '  const heldBackRows = held.length;',
    mutant: "  let repeatPass = false;                                            // plant P21: the pre-fix padding pass\n  if (items.length < size && held.length) {\n    repeatPass = true;\n    const taken = new Set(items.map((entry) => eq(entry.row.question_uid)));\n    for (const entry of held) {\n      if (items.length >= size) break;\n      const uid = eq(entry.row.question_uid);\n      if (taken.has(uid)) continue;\n      taken.add(uid);\n      items.push({ ...entry, repeat: true });\n    }\n  }\n  const heldBackRows = held.length;",
    expect: ['6b'],
    why: 'arm 6b is the just-answered card: `held` contains ONLY in-window uids, so padding from it re-serves the card the learner answered seconds ago'
  },
  {
    id: 'P22',
    file: 'bidding/biddingNcbStore.js',
    label: 'defect 6h restored: every attempt classifies the uid instead of its latest verdict',
    anchor: "    for (const [uid, attempt] of latest) {\n      if (attempt.verdict === 'recommended' || attempt.verdict === 'acceptable') seen.add(uid);\n      else missed.add(uid);                                        // includes not_covered: a gap is worth revisiting\n    }",
    mutant: "    for (const attempt of attempts) {                              // plant P22: every attempt classified\n      if (!attempt.questionUid) continue;\n      if (attempt.verdict === 'recommended' || attempt.verdict === 'acceptable') seen.add(attempt.questionUid);\n      else missed.add(attempt.questionUid);\n    }",
    expect: ['6h'],
    why: "a uid in BOTH sets is ranked by `rankOf`'s missed-first test, so a card the learner has since answered correctly is promoted ahead of an open gap"
  },
  {
    id: 'P23',
    file: 'bidding/biddingSelection.js',
    label: 'defect 5f restored: a CSV scalar filter is handed to the enumeration test as one token',
    anchor: "    : Array.isArray(raw) ? raw.flatMap((v) => String(v ?? '').split(',')) : String(raw).split(',');",
    mutant: "    : Array.isArray(raw) ? raw.flatMap((v) => String(v ?? '').split(',')) : [String(raw)];   // plant P23: no split on a scalar",
    expect: ['5f'],
    why: 'arm 5f asks for difficulty=easy,difficult; unsplit, the member test sees the single token "easy,difficult" and refuses a valid request with unknown_enumeration'
  }
];

const results = [];
const say = (line) => { console.log(line); results.push(line); };

const git = (args) => {
  try { return execFileSync('git', ['-C', ROOT, ...args], { encoding: 'utf8' }).trim(); } catch { return ''; }
};
const HEAD_SHA = git(['rev-parse', 'HEAD']);
const PORCELAIN_BEFORE = git(['status', '--porcelain']);
console.log('===== RUN HEADER (self-attribution) =====');
console.log('gate:        verify-bidding-plants.mjs');
console.log(`repo:        ${ROOT}`);
console.log(`branch:      ${git(['rev-parse', '--abbrev-ref', 'HEAD'])}`);
console.log(`HEAD:        ${HEAD_SHA}`);
console.log(`timestamp:   ${new Date().toISOString()}`);
console.log(`porcelain lines before: ${PORCELAIN_BEFORE.split('\n').filter(Boolean).length}`);
console.log('tree state:  anchors are validated against the WORKTREE bytes and restoration is proved by');
console.log('             SHA-256 + an unchanged porcelain set (see the header note). The porcelain count');
console.log('             above says whether this run measured committed or uncommitted bytes; no commit,');
console.log('             push or staging is performed here.');
console.log(`plants:      ${PLANTS.length} targeting ${[...new Set(PLANTS.map((p) => p.file))].join(', ')}`);
console.log('===== PREFLIGHT (no file has been touched yet) =====');

let preflightFailures = 0;
const digests = new Map();
for (const plant of PLANTS) {
  const abs = path.join(ROOT, plant.file);
  const text = fs.existsSync(abs) ? fs.readFileSync(abs, 'utf8') : null;
  if (text === null) {
    console.log(`PREFLIGHT ${plant.id} FAIL  ${plant.file} absent — the plant targets a file that does not exist`);
    preflightFailures += 1;
    continue;
  }
  if (!digests.has(plant.file)) digests.set(plant.file, crypto.createHash('sha256').update(fs.readFileSync(abs)).digest('hex'));
  const eol = text.includes('\r\n') ? '\r\n' : '\n';
  const anchor = plant.anchor.split('\n').join(eol);
  const hits = text.split(anchor).length - 1;
  const already = text.includes(plant.mutant.split('\n').join(eol));
  const ok = hits === 1 && !already;
  if (!ok) preflightFailures += 1;
  console.log(`PREFLIGHT ${plant.id} ${ok ? 'OK' : 'FAIL'}  ${plant.file} eol=${eol === '\r\n' ? 'CRLF' : 'LF'} anchorHits=${hits} expected=1 mutantAlreadyPresent=${already} sha=${digests.get(plant.file).slice(0, 16)}`);
}
if (preflightFailures) {
  console.log(`\nPLANT-RESULTS: REFUSED — ${preflightFailures} anchor(s) did not validate. No file was mutated; nothing in this run is evidence.`);
  process.exit(1);
}
console.log(`PREFLIGHT  all ${PLANTS.length} anchors validated against the worktree; safe to mutate and restore`);
if (process.argv.includes('--smoke')) {
  console.log(`SMOKE  module loaded, HEAD=${HEAD_SHA.slice(0, 12)}, ${PLANTS.length}/${PLANTS.length} anchors valid — exiting before any mutation`);
  process.exit(0);
}

function gateRun() {
  const run = spawnSync(process.execPath, [GATE], { cwd: ROOT, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, timeout: 600000 });
  const out = `${run.stdout || ''}${run.stderr || ''}`;
  const verdict = /RESULTS: (\d+)\/(\d+)/.exec(out);
  const failed = [...out.matchAll(/^ {2}FAILED: ([^\s—]+)/gm)].map((m) => m[1]);
  const ran = new Set([...out.matchAll(/^(?:PASS|FAIL)\s+([^\s]+)/gm)].map((m) => m[1]));
  const detail = [...out.matchAll(/^ {2}FAILED: (.+)$/gm)].map((m) => m[1].trim().slice(0, 300));
  return { verdict: verdict ? `${verdict[1]}/${verdict[2]}` : '(NO VERDICT TOKEN)', failed, ran, detail, out };
}

const baseline = gateRun();
const baselineGreen = baseline.verdict !== '(NO VERDICT TOKEN)' && baseline.failed.length === 0;
say(`BASELINE  unmutated gate: ${baseline.verdict}  failedArms=${baseline.failed.length}  ${baselineGreen ? 'GREEN' : 'NOT GREEN — PLANT EVIDENCE INVALID'}`);
for (const row of baseline.detail.slice(0, 20)) say(`BASELINE-RED  ${row}`);
if (!baselineGreen) {
  console.log('\nPLANT-RESULTS: REFUSED — the baseline gate is not green, so no plant can be credited or blamed. Fix the gate first.');
  process.exit(1);
}

const touched = new Map();
let conclusive = 0;
let inconclusive = 0;
for (const plant of PLANTS) {
  const abs = path.join(ROOT, plant.file);
  if (!touched.has(plant.file)) touched.set(plant.file, fs.readFileSync(abs));
  const original = touched.get(plant.file).toString('utf8');
  const eol = original.includes('\r\n') ? '\r\n' : '\n';
  const anchor = plant.anchor.split('\n').join(eol);
  const mutant = plant.mutant.split('\n').join(eol);
  const hits = original.split(anchor).length - 1;
  console.log(`ANCHOR ${plant.id} ${plant.file} hits=${hits} eol=${eol === '\r\n' ? 'CRLF' : 'LF'} fileBytes=${touched.get(plant.file).length} expected=1`);
  if (hits !== 1) {
    say(`PLANT ${plant.id}  INERT-ANCHOR  ${plant.file} (${hits} hits) — "${plant.label}"`);
    inconclusive += 1;
    continue;
  }
  const intended = original.replace(anchor, mutant);
  fs.writeFileSync(abs, intended);
  if (fs.readFileSync(abs, 'utf8') !== intended) {
    fs.writeFileSync(abs, touched.get(plant.file));
    say(`PLANT ${plant.id}  MUTATION-NOT-LANDED  ${plant.file} — plant not run`);
    inconclusive += 1;
    continue;
  }
  const run = gateRun();
  const hit = plant.expect.filter((arm) => run.failed.includes(arm));
  const notRun = plant.expect.filter((arm) => !run.ran.has(arm));
  const missed = plant.expect.filter((arm) => run.ran.has(arm) && !run.failed.includes(arm));
  fs.writeFileSync(abs, touched.get(plant.file));
  const restored = sha(fs.readFileSync(abs)) === sha(touched.get(plant.file));
  if (!restored) {
    say(`ABORT  restore drift after ${plant.id} on ${plant.file} — refusing to run remaining plants on bytes a previous plant did not put back`);
    console.log('\nPLANT-RESULTS: ABORTED — restoration drift. Nothing further in this run is trustworthy.');
    process.exit(1);
  }
  const ok = hit.length === plant.expect.length && notRun.length === 0 && missed.length === 0 && run.verdict !== '(NO VERDICT TOKEN)';
  if (ok) conclusive += 1; else inconclusive += 1;
  say(`PLANT ${plant.id}  ${ok ? 'CONCLUSIVE' : 'INCONCLUSIVE'}  ${plant.file}  "${plant.label}"`);
  say(`        gate=${run.verdict}  expectedRed=[${plant.expect.join(', ')}]  observedRed=[${hit.join(', ') || 'NONE'}]  stillGreen=[${missed.join(', ') || '-'}]  didNotRun=[${notRun.join(', ') || '-'}]`);
  say(`        ${plant.why}`);
  say(`        restored-bytes=TRUE sha=${sha(touched.get(plant.file))}`);
}

let allRestored = true;
for (const [file, bytes] of touched) {
  const now = fs.readFileSync(path.join(ROOT, file));
  const same = now.equals(bytes);
  if (!same) allRestored = false;
  console.log(`RESTORE  ${file}  identical-to-pre-plant=${same}  sha256[0:16]=${sha(now)}`);
}
const PORCELAIN_AFTER = git(['status', '--porcelain']);
const after = gateRun();
console.log(`AFTER-RESTORE  gate: ${after.verdict}  failedArms=${after.failed.length}  (expect the baseline number)`);
console.log(`PORCELAIN  before=${PORCELAIN_BEFORE.split('\n').filter(Boolean).length} after=${PORCELAIN_AFTER.split('\n').filter(Boolean).length} identical=${PORCELAIN_BEFORE === PORCELAIN_AFTER}`);
const verdictOk = after.verdict === baseline.verdict && after.failed.length === 0;
console.log(`\nPLANT-RESULTS: ${conclusive}/${PLANTS.length} CONCLUSIVE, ${inconclusive} INCONCLUSIVE, restored-all=${allRestored}, gate-back-to-baseline=${verdictOk}, porcelain-identical=${PORCELAIN_BEFORE === PORCELAIN_AFTER}`);
if (inconclusive) console.log('NOTE: an INCONCLUSIVE plant is a finding, not a pass — the named arms did not redden for the defect they exist to catch.');
process.exitCode = conclusive === PLANTS.length && allRestored && verdictOk && PORCELAIN_BEFORE === PORCELAIN_AFTER ? 0 : 1;
setTimeout(() => process.exit(process.exitCode), 25);
