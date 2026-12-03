'use strict';

/*
 * PERSONAL-LIBRARY ISOLATION — NEGATIVE-CONTROL PLANT RUNNER (AGENT D, h3)
 *
 * A green gate is only evidence if it can go red. `verify-personal-library-gateway.mjs` answers
 * 131/131 (123 before the §6.2 boundary arms 6t1–6t8), so every refusal it reports could in
 * principle be an artifact of the mock. This runner
 * settles that by MUTATING THE SHIPPED SOURCE, re-running the SAME gate as a child process, and
 * requiring the NAMED arms to fail. Then it restores the original BYTES and proves restoration two
 * ways: the SHA-256 of every touched file must equal the pre-plant digest, and `git status` must be
 * empty for those paths.
 *
 * Each plant is the exact defect the corresponding arm exists to catch, so a plant that leaves the
 * gate green is reported as PLANT-INCONCLUSIVE rather than quietly dropped — an arm that cannot fail
 * is not evidence, and this cycle has already paid for shipping one of those.
 *
 *   node verify-personal-isolation-plants.mjs
 *
 * Nothing here touches a live system: no NCB call of any kind, no DDL, no RLS, no migration, no
 * deploy. The gate it spawns is loopback-only against a loopback mock vendor.
 */

import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import fs from 'node:fs';
import crypto from 'node:crypto';

const require = createRequire(import.meta.url);
const { execFileSync, spawnSync } = require('node:child_process');
const ROOT = path.dirname(fileURLToPath(import.meta.url));
const GATE = path.join(ROOT, 'verify-personal-library-gateway.mjs');
const sha = (buf) => crypto.createHash('sha256').update(buf).digest('hex').slice(0, 16);

const PLANTS = [
  {
    id: 'P1',
    file: 'ncb/gateway.js',
    label: 'the generic relay\'s personal name-block stops folding case (the pre-fix exact-match form)',
    anchor: `      if (isBlockedName(PERSONAL_TABLES, table)) {
        event('ncb_gateway_personal_table_refused'`,
    mutant: `      if (PERSONAL_TABLES.includes(table)) {
        event('ncb_gateway_personal_table_refused'`,
    expect: ['15b'],
    why: 'arm 15b is the mixed-case request; without the fold it answers table_not_allowed instead of the named block'
  },
  {
    id: 'P2',
    file: 'ncb/gateway.js',
    label: 'the anonymous public-data family stops folding case for the personal names',
    anchor: `    if (isBlockedName(PERSONAL_TABLES, table)) {
      event('ncb_gateway_public_personal_table_refused'`,
    mutant: `    if (PERSONAL_TABLES.includes(table)) {
      event('ncb_gateway_public_personal_table_refused'`,
    expect: ['15c'],
    why: 'arm 15c is the no-session path; it must name the personal block, not a generic allowlist miss'
  },
  {
    id: 'P3',
    file: 'ncb/gateway.js',
    label: 'parseTables stops folding the ENTRY case (NCB_TABLE_ALLOWLIST=PERSONAL_BOARDS re-lists a blocked name)',
    // The first version of this plant folded `blocked` instead of the entry, which is inert: every
    // blocked constant is already lowercase. The load-bearing half is `String(t).trim().toLowerCase()`
    // on the configured entry, so that is what gets reverted here.
    anchor: '.filter((t) => !blocked.includes(String(t).trim().toLowerCase()));',
    mutant: '.filter((t) => !blocked.includes(t));',
    expect: ['15a'],
    why: 'arm 15a asks whether a mixed-case blocked name survives into the built allow-list; the un-folded entry lets it through, and the vendor may then resolve it case-insensitively'
  },
  {
    id: 'P4',
    file: 'personal/personalAuthorization.js',
    label: 'the 404 becomes a distinct 403 that says "belongs to another account" (an existence oracle)',
    anchor: `  return res.status(404).json({ error: 'personal_not_found_or_not_yours', detail: 'no such object for this session' });`,
    mutant: `  return res.status(403).json({ error: 'personal_not_yours', detail: 'this object exists and belongs to another account' });`,
    // 3b is deliberately NOT expected to redden: it asserts that two answers are IDENTICAL to each
    // other, and a uniform change keeps them identical — an equality arm cannot catch a uniform change.
    // The arms that own this defect are 3a (the observed status), 3b2 (the shared answer must BE the
    // not-found answer) and 13a (the per-verb matrix). The differential form, which is what 3b exists to
    // catch, is planted separately as P7.
    expect: ['3a', '3b2', '13a', '10m'],
    why: 'the cross-user arms compare a foreign id against a never-existing id; a distinct answer is exactly the leak they forbid'
  },
  {
    // THE ORACLE FORM THAT 3b CANNOT SEE, planted as the differential it was built for: the last defence
    // (the store treating a foreign row as a non-event) is removed, so under the measured regime where
    // the vendor hands the row over, user B gets user A's collection while a never-existing id still
    // gets 404. That is a real existence oracle AND a real leak, and only 3b3 can see it.
    id: 'P7',
    file: 'personal/personalNcbStore.js',
    label: 'the store stops treating a foreign row as a non-event, so a vendor-side filter drop becomes readable',
    anchor: `    const row = found.rows?.[0] ?? null;
    if (row && eq(row[OWNER]) !== eq(ownerId)) return null; // re-assert; foreign row is a non-event
    return row;`,
    mutant: `    const row = found.rows?.[0] ?? null;
    return row;`,
    expect: ['3b3'],
    why: 'arm 3b3 asks the question under the regime 1b3759b measured (vendor filter dropped); without the re-assertion the foreign read answers 200 with another account\'s row'
  },
  {
    id: 'P5',
    file: 'personal/personalNcbStore.js',
    label: 'the store stops re-asserting the owner on listCollections (defense below the route)',
    anchor: `    const found = await rowsOrRefusal(T.collections, \`\${ownerFilter(ownerId)}&sort=\${CC.createdAt}&order=asc&limit=\${READ_LIMIT}\`);
    if (found.refusal) return { unavailable: true, reason: found.refusal };
    return found.rows.filter((row) => eq(row[OWNER]) === eq(ownerId));`,
    mutant: `    const found = await rowsOrRefusal(T.collections, \`\${ownerFilter(ownerId)}&sort=\${CC.createdAt}&order=asc&limit=\${READ_LIMIT}\`);
    if (found.refusal) return { unavailable: true, reason: found.refusal };
    return found.rows;`,
    expect: ['8b'],
    why: 'arm 8b drops the vendor-side owner filter, which is the measured production failure mode; the re-assertion is the only thing that still refuses'
  },
  {
    id: 'P6',
    file: 'personal/personalAuthorization.js',
    label: 'the per-operation field allow-list stops refusing identity fields (they are ignored instead)',
    anchor: `  const spec = PERSONAL_BODY_FIELDS[op];
  if (!spec) return { status: 400, body: { error: 'unknown_operation' } };`,
    mutant: `  const spec = PERSONAL_BODY_FIELDS[op];
  if (!spec) return { status: 400, body: { error: 'unknown_operation' } };
  if (spec) return null;`,
    expect: ['4d', '4e', '14d', '14f'],
    why: 'the identity-smuggling arms assert a NAMED refusal; silently ignoring the field is the weaker behaviour they exist to catch'
  },
  {
    // NOCB M12, layer ONE of two: the request vocabulary. Re-open the play allow-list and the ledger
    // again accepts a caller-named provenance claim, which is what arms 2j/2j2/2j3/10j now refuse.
    id: 'P8',
    file: 'personal/personalAuthorization.js',
    label: 'the recordPlay allow-list takes recorded_hand_id and outcome back from the body (the pre-M12 field vocabulary)',
    anchor: `  recordPlay: { query: [], body: ['id', 'played_at'] },`,
    mutant: `  recordPlay: { query: [], body: ['id', 'recorded_hand_id', 'outcome', 'played_at'] },`,
    expect: ['2j', '2j2', '2j3', '10j'],
    why: 'M12 is closed by refusing those fields before dispatch; put them back on the allow-list and the same calls answer 201 instead of the named refusal, so the arms that grade the closure must go red'
  },
  {
    // NOCB M12, layer TWO: the store. The route no longer hands provenance down, so this plant is the
    // one that asks whether the derivation REALLY lives below the request boundary — arm 2k3 reaches
    // addPlay directly, past the allow-list, and must still see NULL.
    id: 'P9',
    file: 'personal/personalNcbStore.js',
    label: 'addPlay reads provenance off its argument again instead of deriving it from the stored board row',
    anchor: `      [PC.recordedHandId]: provenance.recordedHandId,
      [PC.outcomeJson]: provenance.outcome === null || provenance.outcome === undefined ? null : JSON.stringify(provenance.outcome),`,
    mutant: `      [PC.recordedHandId]: eq(play.recorded_hand_id) || null,
      [PC.outcomeJson]: play.outcome ? JSON.stringify(play.outcome) : null,`,
    expect: ['2k3'],
    why: 'the closure is meant to hold even for a caller inside the relay that bypasses the route; restoring the argument reads lands a named pointer in the vendor row and 2k3 reddens'
  },
  {
    // Ruling D7, the one width the personal code did not bound.
    id: 'P10',
    file: 'personal/personalAuthorization.js',
    label: 'the route-side source_filename bound is removed (the pre-D7 unbounded write path)',
    anchor: `      if (eqOr(board.source?.filename ?? board.source_filename).length > SOURCE_FILENAME_MAX) {
        return res.status(400).json({ error: 'bad_request', detail: \`source_filename is at most \${SOURCE_FILENAME_MAX} characters (board \${eqOr(board.id)})\` });
      }`,
    mutant: `      void SOURCE_FILENAME_MAX; // plant P10: the D7 bound is gone, the field is stored however wide it is`,
    expect: ['6p'],
    why: 'arm 6p is the over-width import; without the bound the row is accepted, which is exactly the vendor-side truncation-or-refusal D7 was raised to prevent'
  },
  {
    // §6.2 CLOSURE, the wire-format claim itself: restore the pre-fix toISOString() default at
    // personalNcbStore.addPlay (T, milliseconds, Z; caller strings passed through unvalidated) and
    // the boundary arms must go red — 6t2 the caller-instant conversion, 6t3 the idempotent
    // read-back spelling, 6t4 the refusal of ambiguous spellings, 6t7 the whole-family sweep, 6t8
    // the parse-by-both-spelling contract. 6r deliberately is NOT expected: under this mutant the
    // route default still feeds the store a wire-form string and the mutant passes it through
    // unchanged — the arm that owns the ROUTE-default spelling is the sweep's absence-of-T claim
    // itself, and P11 proves the STORE boundary is load-bearing, which is the §6.2 assertion.
    id: 'P11',
    file: 'personal/personalNcbStore.js',
    label: 'the addPlay playedAt site emits new Date().toISOString() again and skips the boundary (the pre-closure §6.2 defect)',
    anchor: `    const playedAt = toPersonalVendorUtc(playedAtInput === '' ? new Date() : playedAtInput);`,
    mutant: `    const playedAt = playedAtInput || new Date().toISOString();`,
    expect: ['6t2', '6t3', '6t4', '6t7', '6t8'],
    why: 'the closure is a wire-format claim; if addPlay can store T/Z/naive-passthrough again, 6t2/6t3/6t4/6t7/6t8 are precisely the arms that must say so (2k reddens too; the plant grades on the named five)'
  }
];

const results = [];
function say(line) { console.log(line); results.push(line); }

/*
 * SELF-ATTRIBUTION AND PREFLIGHT, printed before anything is touched.
 *
 * Two failure classes this harness has already produced: a module that throws at load and leaves a
 * 486-byte log nobody can attribute to a commit, and a plant whose anchor silently matches nothing so
 * the run reports CONCLUSIVE for bytes it never mutated. Both are closed here rather than downstream:
 * the header (gate, repo, branch, full 40-hex HEAD, timestamp, porcelain count) prints first, so every
 * log names its tree even when the run dies immediately; and PREFLIGHT validates every plant anchor
 * against the COMMITTED blob, for every file, BEFORE a single byte is written. A missing or ambiguous
 * anchor — or a dangling reference that survives a partial cleanup — surfaces here as a refusal.
 */
const git = (args) => {
  try { return execFileSync('git', ['-C', ROOT, ...args], { encoding: 'utf8' }).trim(); } catch { return ''; }
};
const HEAD_SHA = git(['rev-parse', 'HEAD']);
const BRANCH = git(['rev-parse', '--abbrev-ref', 'HEAD']);
const PORCELAIN = git(['status', '--porcelain']).split('\n').filter((l) => l.trim() !== '');
console.log('===== RUN HEADER (self-attribution) =====');
console.log(`gate:        verify-personal-isolation-plants.mjs`);
console.log(`repo:        ${ROOT}`);
console.log(`branch:      ${BRANCH}`);
console.log(`HEAD:        ${HEAD_SHA}`);
console.log(`timestamp:   ${new Date().toISOString()}`);
console.log(`git status --porcelain lines: ${PORCELAIN.length}${PORCELAIN.length ? ' -> ' + PORCELAIN.slice(0, 6).join(' | ') : ' (clean tree)'}`);
console.log('encoding:    UTF-8, no BOM');
console.log(`plants:      ${PLANTS.length} (${PLANTS.map((p) => p.id).join(',')}) targeting ${[...new Set(PLANTS.map((p) => p.file))].join(', ')}`);
console.log('===== PREFLIGHT (no file has been touched yet) =====');

let preflightFailures = 0;
for (const plant of PLANTS) {
  // NOT trimmed: `git show` ends with a newline, and trimming it makes the blob permanently unequal to
  // the worktree (85,573 vs 85,574 bytes), so every plant would fail preflight on a clean tree.
  const blob = (() => {
    try { return execFileSync('git', ['-C', ROOT, 'show', `HEAD:${plant.file}`], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 }); }
    catch { return ''; }
  })();
  if (!blob) {
    console.log(`PREFLIGHT ${plant.id} FAIL  HEAD:${plant.file} unreadable — the plant targets a path git cannot resolve`);
    preflightFailures += 1;
    continue;
  }
  const eol = blob.includes('\r\n') ? '\r\n' : '\n';
  const anchor = plant.anchor.split('\n').join(eol);
  const hits = blob.split(anchor).length - 1;
  const mutantAlreadyThere = blob.includes(plant.mutant.split('\n').join(eol));
  // The run mutates the WORKING tree, so HEAD is only authoritative if the two agree. They must be
  // compared AFTER EOL normalisation: this checkout has core.autocrlf=true, so a file can be clean in
  // `git status` while its worktree bytes are CRLF and its blob is LF — a literal comparison reports
  // every plant as unanchored on a perfectly clean tree (measured: 7/7 FAIL with porcelain=0 on the
  // targets). The materialisation EOL is printed because it is the plant's real input.
  const abs = path.join(ROOT, plant.file);
  const worktreeText = fs.existsSync(abs) ? fs.readFileSync(abs, 'utf8') : null;
  const worktreeMatchesHead = worktreeText !== null && worktreeText.replace(/\r\n/g, '\n') === blob.replace(/\r\n/g, '\n');
  const wtEol = worktreeText === null ? 'ABSENT' : (worktreeText.includes('\r\n') ? 'CRLF' : 'LF');
  const okAnchor = hits === 1 && !mutantAlreadyThere && worktreeMatchesHead;
  if (!okAnchor) preflightFailures += 1;
  const wtAnchor = plant.anchor.split('\n').join(wtEol === 'CRLF' ? '\r\n' : '\n');
  const wtHits = worktreeText === null ? -1 : worktreeText.split(wtAnchor).length - 1;
  console.log(`PREFLIGHT ${plant.id} ${okAnchor ? 'OK' : 'FAIL'}  ${plant.file} blobEol=${eol === '\r\n' ? 'CRLF' : 'LF'} worktreeEol=${wtEol} blobBytes=${Buffer.byteLength(blob, 'utf8')} anchorHitsInBlob=${hits} anchorHitsInWorktree=${wtHits} expected=1 mutantAlreadyPresent=${mutantAlreadyThere} worktreeMatchesHead=${worktreeMatchesHead}`);
}
if (preflightFailures) {
  console.log(`\nPLANT-RESULTS: REFUSED — ${preflightFailures} plant anchor(s) did not validate against the committed blobs. No file was mutated; nothing in this run should be read as evidence.`);
  process.exitCode = 1;
  process.exit(1);
}
console.log(`PREFLIGHT  all ${PLANTS.length} anchors validated against HEAD; safe to mutate and restore`);

// LOAD SMOKE CHECK: `--smoke` proves the module imports, resolves its header, and every anchor is live,
// then stops before any mutation. A dangling reference left by a partial cleanup therefore surfaces as a
// failed smoke run in seconds instead of a short log that looks like a silent pass.
if (process.argv.includes('--smoke')) {
  console.log(`SMOKE  module loaded, HEAD=${HEAD_SHA.slice(0, 12)}, ${PLANTS.length}/${PLANTS.length} anchors valid — exiting before any mutation`);
  process.exitCode = 0;
  process.exit(0);
}

function gateRun() {
  const run = spawnSync(process.execPath, [GATE], { cwd: ROOT, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  const out = `${run.stdout || ''}${run.stderr || ''}`;
  const verdict = /RESULTS: (\d+)\/(\d+)/.exec(out);
  const failed = [...out.matchAll(/^ {2}FAILED: ([^\s]+)/gm)].map((m) => m[1]);
  // The ids that ACTUALLY EXECUTED. Without this, an arm that never ran (a blocked section, a skipped
  // fixture) is indistinguishable from an arm that ran and passed, and a plant could be credited as
  // "caught" while the expected arm simply did not exist in that run. This happened on the D+E merged
  // tree, where section 10 was blocked and 10m was reported green although it never executed.
  const ran = new Set([...out.matchAll(/^(?:PASS|FAIL)\s+([^\s]+)/gm)].map((m) => m[1]));
  // the whole failure line, id + assertion detail, so a red can be triaged from this log alone
  const failedDetail = [...out.matchAll(/^ {2}FAILED: (.+)$/gm)].map((m) => m[1].trim().slice(0, 300));
  return { verdict: verdict ? `${verdict[1]}/${verdict[2]}` : '(NO VERDICT TOKEN)', failed, failedDetail, ran, out };
}

// PRECONDITION: every plant target must be at its committed bytes before anything is measured. A run
// started while a target file is half-edited produces a baseline red that no arm owns — it reads either
// as a phantom leak or, one edit later, as a passing suite, and only the working-tree state tells them
// apart. This happened in this workstream: two runs on the SAME HEAD printed 115/116 and then 116/116,
// and the difference was an uncommitted edit, not the product.
let uncommitted = [];
for (const file of [...new Set(PLANTS.map((p) => p.file))]) {
  try { execFileSync('git', ['diff', '--quiet', '--', file], { cwd: ROOT }); }
  catch { uncommitted.push(file); }
}
say(`PRECONDITION  git diff --quiet for every plant target: ${uncommitted.length === 0 ? 'ALL COMMITTED' : `UNCOMMITTED=[${uncommitted.join(', ')}]`}`);
if (uncommitted.length) {
  console.log(`\nPLANT-RESULTS: REFUSED — ${uncommitted.length} plant target(s) differ from HEAD (${uncommitted.join(', ')}). A baseline measured against a half-written file cannot certify any plant, so nothing was mutated. Commit or restore, then re-run.`);
  process.exitCode = 1;
  process.exit(1);
}

// baseline: the gate must be green BEFORE any file is touched, or nothing below means anything
const baseline = gateRun();
const baselineGreen = baseline.verdict !== '(NO VERDICT TOKEN)' && baseline.failed.length === 0;
say(`BASELINE  unmutated gate: ${baseline.verdict}  failedArms=${baseline.failed.length}  ${baselineGreen ? 'GREEN' : 'NOT GREEN — PLANT EVIDENCE INVALID'}`);
// NAME EVERY BASELINE FAILURE, id and assertion detail. A tally alone cannot be triaged: "1 failed"
// without the identity is exactly the state where a red caused by a bad assertion gets mistaken for a
// red caused by the product, which is the mistake this whole harness exists to prevent.
if (!baselineGreen) for (const row of baseline.failedDetail) say(`BASELINE-RED  ${row}`);

const touched = new Map();
let conclusive = 0;
let inconclusive = 0;

for (const plant of PLANTS) {
  const abs = path.join(ROOT, plant.file);
  if (!touched.has(plant.file)) touched.set(plant.file, fs.readFileSync(abs));
  const original = touched.get(plant.file);
  const originalText = original.toString('utf8');
  // THE SAME END-OF-LINE FORM IS USED FOR THE COUNT AND THE REPLACE. Git warned that this working copy
  // is checked out with CRLF; anchors written with \n would count zero and every plant would be
  // skipped-while-looking-fine, which is the inert-plant failure this cycle already paid for once.
  const eol = originalText.includes('\r\n') ? '\r\n' : '\n';
  const anchor = plant.anchor.split('\n').join(eol);
  const mutant = plant.mutant.split('\n').join(eol);
  const occurrences = originalText.split(anchor).length - 1;
  // PRINT THE HIT COUNT AND THE FILE'S REAL EOL. `ncb/gateway.js` is 100% CRLF in this checkout while
  // `personal/*.js` are LF, so a plant whose anchor does not match would otherwise be reported as a
  // clean run. Zero hits means the mutation never landed and the plant proves NOTHING — it is printed as
  // INERT, never credited as a pass.
  console.log(`ANCHOR ${plant.id} ${plant.file} hits=${occurrences} eol=${eol === '\r\n' ? 'CRLF' : 'LF'} fileBytes=${original.length} expected=1`);
  results.push(`ANCHOR ${plant.id} hits=${occurrences}`);
  if (occurrences !== 1) {
    say(`PLANT ${plant.id}  INERT-ANCHOR  anchor occurs ${occurrences}x in ${plant.file} (needs exactly 1, eol=${eol === '\r\n' ? 'CRLF' : 'LF'}) — ${plant.label}`);
    inconclusive += 1;
    continue;
  }
  fs.writeFileSync(abs, originalText.replace(anchor, mutant));
  // CONFIRM THE MUTATION IS THE BYTES ON DISK before spending a gate run on it. Compared against the
  // intended text, NOT against "the anchor is gone": a mutant that keeps the anchor as a prefix (P6 adds
  // a line after it) would fail a contains-check while being perfectly applied.
  const intended = originalText.replace(anchor, mutant);
  const onDisk = fs.readFileSync(abs, 'utf8');
  const landed = onDisk === intended;
  if (!landed) {
    fs.writeFileSync(abs, original);
    say(`PLANT ${plant.id}  MUTATION-NOT-LANDED  ${plant.file} — the mutant text is not the bytes on disk; plant not run`);
    inconclusive += 1;
    continue;
  }
  const run = gateRun();
  const hit = plant.expect.filter((arm) => run.failed.includes(arm));
  // An arm that never executed is NOT an arm that passed. On the D+E merged tree section 10 is blocked
  // when the frontend clone is not adjacent, so 10m did not run at all — and the earlier version of this
  // line reported it as "stillGreen", which would have let a plant be scored against an arm that exists
  // only in some trees.
  const notRun = plant.expect.filter((arm) => !run.ran.has(arm));
  const missed = plant.expect.filter((arm) => run.ran.has(arm) && !run.failed.includes(arm));
  // restore from the captured bytes, never from a re-write of the source
  fs.writeFileSync(abs, original);
  const restored = sha(fs.readFileSync(abs)) === sha(original);
  const gitClean = execFileSync('git', ['status', '--porcelain', '--', plant.file], { cwd: ROOT, encoding: 'utf8' }).trim() === '';
  // Conclusive only if every expected arm RAN and every one of them REDDENED, and the bytes went back.
  const ok = hit.length === plant.expect.length && notRun.length === 0 && missed.length === 0 && restored && gitClean;
  // GATE THE NEXT PLANT ON THIS ONE'S RESTORE. P4 and P6 both mutate personalAuthorization.js, and P5 and
  // P7 both mutate personalNcbStore.js, so every anchor after the first on a shared file is matched
  // against bytes a previous plant wrote and put back. A silent put-back drift makes the next plant inert
  // while the rest of the run still prints CONCLUSIVE, so a failed restore STOPS the run.
  if (!restored || !gitClean) {
    say(`PLANT ${plant.id}  ${ok ? 'CONCLUSIVE' : 'INCONCLUSIVE'}  ${plant.file}  "${plant.label}"`);
    say(`ABORT  restore drift after ${plant.id}: identical-to-pre-plant=${restored} git-clean=${gitClean} — refusing to run the remaining plants on bytes a previous plant did not put back`);
    console.log(`\nPLANT-RESULTS: ABORTED after ${conclusive + 1}/${PLANTS.length} — restoration drift detected on ${plant.file}. Nothing further in this run is trustworthy.`);
    process.exitCode = 1;
    process.exit(1);
  }
  if (ok) conclusive += 1; else inconclusive += 1;
  say(`PLANT ${plant.id}  ${ok ? 'CONCLUSIVE' : 'INCONCLUSIVE'}  ${plant.file}  "${plant.label}"`);
  say(`        gate=${run.verdict}  expectedRed=[${plant.expect.join(', ')}]  observedRed=[${hit.join(', ') || 'NONE'}]  stillGreen=[${missed.join(', ') || '-'}]  didNotRun=[${notRun.join(', ') || '-'}]`);
  say(`        ${plant.why}`);
  say(`        restored-bytes=${restored ? 'TRUE' : 'FALSE'} sha=${sha(original)}  git-clean=${gitClean ? 'TRUE' : 'FALSE'}`);
}

// restoration proof: every touched file back to its recorded digest, then the gate green again
let allRestored = true;
for (const [file, bytes] of touched) {
  const now = fs.readFileSync(path.join(ROOT, file));
  const same = now.equals(bytes);
  if (!same) allRestored = false;
  console.log(`RESTORE  ${file}  identical-to-pre-plant=${same ? 'TRUE' : 'FALSE'}  sha256[0:16]=${sha(now)}`);
}
const porcelain = execFileSync('git', ['status', '--porcelain'], { cwd: ROOT, encoding: 'utf8' }).trim();
const after = gateRun();
console.log(`AFTER-RESTORE  gate: ${after.verdict}  failedArms=${after.failed.length}`);
if (after.failed.length) for (const row of after.failedDetail) console.log(`AFTER-RESTORE-RED  ${row}`);
console.log(`AFTER-RESTORE  git status --porcelain for the whole workspace: ${porcelain === '' ? '(empty — no residue)' : porcelain.split(/\r?\n/).join(' | ')}`);

const green = after.verdict !== '(NO VERDICT TOKEN)' && after.failed.length === 0;
console.log(`\nPLANT-RESULTS: ${conclusive}/${PLANTS.length} plants conclusive, ${inconclusive} inconclusive; restoration ${allRestored && green ? 'PROVEN (bytes identical AND gate green)' : 'NOT PROVEN'}; post-restore gate ${after.verdict}`);
process.exitCode = (allRestored && green && inconclusive === 0) ? 0 : 1;
