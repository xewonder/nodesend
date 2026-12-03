/*
 * FALSIFIABILITY RUN for the arms added at the h3 re-integration (verify-club-attempt-provenance.mjs
 * H5..H10). Each plant breaks exactly ONE decision those arms claim to measure. An arm that stays
 * green while its decision is broken measures nothing, so every arm below must redden under its
 * plant or this run reports ESCAPED and exits nonzero.
 *
 * The two touched files are restored from the ORIGINAL BYTES after every plant, and the last line
 * proves it. Nothing here is a product change; it is a temporary wound.
 *
 * REPAIR (2026-12-03, h9-final-ns integration; harness only, no product change): P5 and P6
 * carried the pre-preview shape of the recordAttempt case, so on the integrated tree their
 * injection produced a file that does not parse — the gate crashed, printed no FAIL lines, and
 * this harness reported 'the gate stayed green with the decision broken' for plants that had
 * never taken effect. Both injected lines now match the shipped shape, the line-ending form is
 * detected rather than hardcoded, and an unparseable mutation or a crashed gate is reported
 * INVALID (still counted against the run) instead of being read as evidence about an arm.
 *
 * Anchoring rule: a plant names its target by the CASE LABEL it lives under and then searches
 * forward for the decision line, because several of these lines are textually identical across
 * cases — anchoring on the line alone would wound the wrong branch and the plant would prove
 * nothing about the arm it names.
 *
 *   node club-provenance-plants.mjs
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const CLUB = path.join(ROOT, 'clubs', 'clubAuthorization.js');
const TOURN = path.join(ROOT, 'tournaments', 'tournamentAuthorization.js');
const GATE = 'verify-club-attempt-provenance.mjs';
/*
 * The line-ending form is DETECTED from the bytes, never hardcoded. It used to be
 * `const EOL = '\r\n'` with the then-current CRLF counts in the comment, and that comment went
 * stale the moment the preview commit lengthened the tournament file. A stale constant here is
 * not cosmetic: splitting an LF file by CRLF yields ONE giant line, so every case-label anchor
 * stops matching and a plant silently never applies — which reads as an arm that cannot be false.
 */
const eolOf = (buf) => (buf.toString('utf8').includes('\r\n') ? '\r\n' : '\n');

const START_CLUB_BOARD = "    case 'startClubBoard': {";
const RECORD_ATTEMPT = "    case 'recordAttempt': {";

const PLANTS = [
  {
    name: 'P1 ownerless is named apart from absent (the H5 data-integrity collapse)',
    file: CLUB, at: START_CLUB_BOARD, search: "if (!ownerClubId) return { status: 404", mode: 'insert-before',
    line: "      if (ownerClubId === '') return { status: 422, body: { error: 'collection_unowned', detail: 'MUTANT P1 names the corrupt row apart from the missing one.' } };",
    mustRedden: ['H5.']
  },
  {
    name: 'P2 the foreign refusal carries the owning club id and the lifecycle state (the H6 no-identity rule)',
    file: CLUB, at: START_CLUB_BOARD, search: "error: 'other_club_board'", mode: 'replace',
    line: "      if (!isMemberOf(ownerClubId)) return { status: 403, body: { error: 'other_club_board', detail: `MUTANT P2 club ${ownerClubId} has this ${collectionStatus} collection.` } };",
    mustRedden: ['H6.']
  },
  {
    name: 'P3 retirement is tested before ownership (the H7 cross-club archive oracle)',
    file: CLUB, at: START_CLUB_BOARD, search: "if (!ownerClubId) return { status: 404", mode: 'insert-before',
    line: "      if (collectionStatus === ARCHIVED_COLLECTION_STATUS) return archivedRefusal(); // MUTANT P3 hoisted above the ownership test",
    mustRedden: ['H7.']
  },
  {
    name: 'P4 an owning club admin, or a Super Admin, may still play an archived set (the H8 archive revocation)',
    file: CLUB, at: START_CLUB_BOARD, search: "if (collectionStatus === ARCHIVED_COLLECTION_STATUS) return archivedRefusal();", mode: 'replace',
    line: "      if (collectionStatus === ARCHIVED_COLLECTION_STATUS && !isClubAdminOf(ownerClubId) && !isSuper) return archivedRefusal(); // MUTANT P4 exempts the top of the ladder",
    mustRedden: ['H8.']
  },
  {
    name: 'P5 the attempts relay answers a private foreign set exactly like a missing one (the H9 measured-residual pin)',
    file: TOURN, at: RECORD_ATTEMPT, search: "refuse(access.reason ?? 'owner_only', 403)", mode: 'replace',
    line: "      if (!access.play) return refuse('tournament_not_found', 404); // MUTANT P5 flattens ownership into non-existence",
    mustRedden: ['H9.']
  },
  {
    name: 'P6 the attempts relay invents a club-shaped refusal name (must be caught by the H10 closed set even though H9 also reddens)',
    file: TOURN, at: RECORD_ATTEMPT, search: "refuse(access.reason ?? 'owner_only', 403)", mode: 'replace',
    line: "      if (!access.play) return refuse('club_provenance_suspected', 403); // MUTANT P6 unlisted refusal name",
    mustRedden: ['H10.']
  }
];

const original = new Map();
for (const f of [CLUB, TOURN]) original.set(f, readFileSync(f));

function applyPlant(p) {
  const eol = eolOf(original.get(p.file));
  const lines = original.get(p.file).toString('utf8').split(eol);
  // A case label can appear in more than one switch of the same file (the authorization switch and
  // the field-validation switch both name `recordAttempt`). The plant targets the occurrence whose
  // body actually holds the decision line, and refuses to run if that is ambiguous.
  const candidates = lines
    .map((l, i) => (l === p.at ? i : -1))
    .filter((i) => i >= 0)
    .map((start) => ({ start, hit: lines.findIndex((l, i) => i >= start && i < start + 40 && l.includes(p.search)) }))
    .filter((c) => c.hit >= 0);
  if (candidates.length !== 1) {
    throw new Error(`${candidates.length ? 'ANCHOR AMBIGUOUS' : 'ANCHOR NOT FOUND'} for ${p.name}: ${candidates.length} case bodies hold ${JSON.stringify(p.search)} (label occurrences: ${lines.filter((l) => l === p.at).length})`);
  }
  const { hit: target } = candidates[0];
  if (p.mode === 'insert-before') lines.splice(target, 0, p.line);
  else lines[target] = p.line;
  return Buffer.from(lines.join(eol), 'utf8');
}

function runGate() {
  const r = spawnSync(process.execPath, [GATE], { cwd: ROOT, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  const out = `${r.stdout ?? ''}${r.stderr ?? ''}`;
  // A gate that never printed its summary did not run to completion, so an empty FAIL list means
  // NOTHING was measured — reporting it as green is what let a syntax-broken plant masquerade as
  // invulnerable arms.
  const reached = /^RESULTS:/m.test(out);
  return { failed: [...out.matchAll(/^FAIL\s+(.+)$/gm)].map((m) => m[1]), code: r.status, out, reached };
}

function restoreAll() {
  let ok = true;
  for (const [f, bytes] of original) {
    writeFileSync(f, bytes);
    if (!readFileSync(f).equals(bytes)) ok = false;
  }
  return ok;
}

const short = (n) => n.split('.')[0] + '.';
let escaped = 0;
const baseline = runGate();
if (baseline.failed.length) {
  console.log(`BASELINE NOT GREEN: ${baseline.failed.length} arm(s) already failing — a plant run now would be uninterpretable.`);
  for (const f of baseline.failed) console.log(`  FAIL ${f}`);
  process.exit(3);
}
console.log(`BASELINE: ${baseline.out.match(/RESULTS: .*/)?.[0] ?? 'no summary line found'}`);
if (!/RESULTS:/.test(baseline.out)) { console.log('BASELINE UNREADABLE: no RESULTS summary in the gate output'); process.exit(3); }

for (const p of PLANTS) {
  let bytes;
  try { bytes = applyPlant(p); }
  catch (e) { console.log(`ANCHOR-ERROR ${p.name}\n         ${e.message}`); escaped++; continue; }
  writeFileSync(p.file, bytes);
  const chk = spawnSync(process.execPath, ['--check', p.file], { cwd: ROOT, encoding: 'utf8' });
  if (chk.status !== 0) {
    restoreAll();
    console.log(`INVALID  ${p.name} (the planted file does not parse: ${(chk.stderr || '').split(/\r?\n/)[0].slice(0, 120)})`);
    console.log('         an invalid plant is a harness defect, not a pass — the arm it names stays UNPROVEN');
    escaped++;
    continue;
  }
  const run = runGate();
  restoreAll();
  const hit = run.failed.filter((n) => p.mustRedden.some((m) => short(n) === m || n.startsWith(m)));
  if (hit.length) {
    console.log(`REDDENED ${p.name}`);
    console.log(`         failed arms: ${run.failed.map(short).join(' ')}`);
  } else if (!run.reached) {
    console.log(`INVALID  ${p.name} (the gate never reached its summary line — it crashed, so every arm is unproven)`);
    console.log(`         output tail: ${run.out.split(/\r?\n/).filter(Boolean).slice(-2).join(' / ').slice(0, 150)}`);
    escaped++;
  } else {
    console.log(`ESCAPED  ${p.name}`);
    console.log(`         failed arms: ${run.failed.map(short).join(' ') || '(none — the gate ran to its summary and stayed green with the decision broken)'}`);
    escaped++;
  }
}

const restored = restoreAll();
const after = runGate();
console.log(`\nrestored byte-identically: ${restored}`);
console.log(`AFTER RESTORE: ${after.out.match(/RESULTS: .*/)?.[0] ?? '(no summary)'} (exit ${after.code})`);
console.log(`PLANTS: ${PLANTS.length - escaped} reddened the arm that claims to measure the decision, ${escaped} escaped.`);
process.exit(escaped || !restored || after.failed.length ? 1 : 0);
