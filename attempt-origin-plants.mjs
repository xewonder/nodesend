/*
 * PLANT HARNESS — SERVER-AUTHORITATIVE ATTEMPT ORIGIN (workstream B, 2026-12-03).
 *
 * WHY THIS FILE EXISTS. `verify-attempt-origin.mjs` prints 26 PASS lines. A PASS means nothing until the
 * arm has been shown capable of going RED: a refusal name asserted against a guard that was never in the
 * path, an assertion about a row that nothing writes, an envelope field the store never sets — all three
 * stay green when the rule they name is deleted. This harness deletes each rule, one at a time, from the
 * PRODUCT source, runs the real gate, and requires the NAMED arm to fail. Then it restores the bytes and
 * proves the restore, so the tree it leaves behind is the tree it found.
 *
 * THE RULES THIS HARNESS HOLDS ITSELF TO, learned as defects at `8e61923` and `ed4a242` in this repo:
 *   · a plant is CONCLUSIVE only when its own named arm appears in the FAIL list. A run where the gate
 *     crashed, where the mutation failed to compile, or where a different arm broke, does not credit
 *     anything — it is reported as inconclusive and it fails the run.
 *   · the mutated file is restored from the bytes read at the START of the plant, and the restore is
 *     VERIFIED by SHA-256 against those bytes. `git status` for the product files is asserted clean at the
 *     end as a second, independent proof.
 *   · the harness prints the HEAD it ran on and the gate file's own digest, so a log cannot be attributed
 *     to a tree it did not measure.
 *   · no plant is applied while a previous one is unrestored: a stack of two removed guards proves
 *     nothing about either.
 *
 * NOTHING HERE TOUCHES LIVE ANYTHING: no NCB call, no DDL, no RLS, no network beyond the in-process
 * loopback the gate already uses.
 *
 *   node attempt-origin-plants.mjs
 */
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const STORE = path.join(ROOT, 'tournaments', 'tournamentNcbStore.js');
const AUTH = path.join(ROOT, 'tournaments', 'tournamentAuthorization.js');
const GATE = path.join(ROOT, 'verify-attempt-origin.mjs');
const GATE_NAME = 'verify-attempt-origin.mjs';

const sha = (bytes) => createHash('sha256').update(bytes).digest('hex');
const read = (file) => fs.readFileSync(file);
const git = (args) => execFileSync('git', ['-C', ROOT, ...args], { encoding: 'utf8' }).trim();

const NL = (() => {
  const text = read(STORE).toString('utf8');
  return text.includes('\r\n') ? '\r\n' : '\n';
})();
const eol = (text) => (NL === '\n' ? text : text.split('\n').join(NL));

/*
 * THE PLANTS. `arm` is the identifier that MUST appear in the gate's FAIL list for the plant to count,
 * `needle` is the guard as the product writes it, `expect` is how many times the needle must appear (a
 * needle that matches twice is two guards, and silently mutating both is how a plant stops being about
 * the rule it names). `repl` is the removal — deliberately a `false` predicate rather than a restructure,
 * so the ONLY delta is the guard.
 */
const PLANTS = [
  {
    id: 'PL1', file: STORE, arm: 'U1', expect: 1,
    why: 'delete the "the named recording resolves to nothing" test: a bogus hand id is filed',
    needle: "      if (!resolved || owner === '' || owner !== scope.userId) {",
    repl: "      if (false) {"
  },
  {
    id: 'PL2', file: STORE, arm: 'U2', expect: 1,
    why: 'delete the OWNER comparison: another account\u2019s recording is accepted as this session\u2019s',
    needle: "      if (!resolved || owner === '' || owner !== scope.userId) {",
    repl: "      if (!resolved || owner === '') {"
  },
  {
    id: 'PL3', file: STORE, arm: 'U3a', expect: 1,
    why: 'delete the board-reference test: a club-colliding or reference-less recording is filed',
    needle: "      if (mismatch) {",
    repl: "      if (false) {"
  },
  {
    id: 'PL4', file: STORE, arm: 'U5a', expect: 1,
    why: 'delete the missing-start refusal: a submission becomes an attempt with no server authorization',
    needle: "    const start = located.row;\n    if (!start) {",
    repl: "    const start = located.row ?? { [C.attempts.id]: 'invented', [C.attempts.recordedHandId]: null, [C.attempts.originalSeat]: '', [C.attempts.provenanceState]: 'authorized', [C.attempts.provenanceSource]: 'server_start', [C.attempts.provenanceBoardFp]: '' };\n    if (false) {"
  },
  {
    id: 'PL5', file: STORE, arm: 'U6a', expect: 2,
    why: 'delete the fail-closed door for a deployment without provenance columns',
    needle: "    if (!PROVENANCE_ON) return provenanceUnavailable();",
    repl: "    if (false) return provenanceUnavailable();"
  },
  {
    id: 'PL6', file: STORE, arm: 'U6c', expect: 1,
    why: 'delete the state/hand-id contradiction test on the located start row',
    needle: "    if (stateContradiction) {",
    repl: "    if (false) {"
  },
  {
    id: 'PL7', file: STORE, arm: 'U6b', expect: 1,
    why: 'count unattributable rows as attempts in the roster (unknown provenance stops failing closed)',
    needle: "    const verifiable = PROVENANCE_ON\n      ? filed.filter((row) => eq(row[C.attempts.provenanceSource]) === 'server_start')\n      : filed;",
    repl: "    const verifiable = filed;"
  },
  {
    id: 'PL8', file: AUTH, arm: 'U7', expect: 1,
    why: 'let the draft-preview route write an authorized start: preview becomes a standing one step early',
    needle: "        tags: board.tags ?? null,\n        original_seat: value.originalSeat,\n        visibility: context.row.visibility,\n        club_id: context.row.clubId === '' ? null : context.row.clubId,\n        // THE MODE, AS DATA.",
    repl: "        tags: board.tags ?? null,\n        original_seat: value.originalSeat,\n        visibility: context.row.visibility,\n        club_id: context.row.clubId === '' ? null : context.row.clubId,\n        // THE MODE, AS DATA."
  },
  {
    id: 'PL9', file: STORE, arm: 'U8e', expect: 1,
    why: 'allow a second recording to overwrite an already-filed attempt row',
    needle: "    if (alreadyFiled && eq(start[C.attempts.recordedHandId]) !== handId) {",
    repl: "    if (false) {"
  },
  {
    id: 'PL10', file: STORE, arm: 'U10', expect: 1,
    why: 'treat an unreadable hand bridge as a resolved one (a check that did not run becomes a pass)',
    needle: "      if (resolved?.unavailable) {",
    repl: "      if (false) {"
  },
  {
    id: 'PL11', file: STORE, arm: 'U11', expect: 1,
    why: 'stamp provenance_hand verified when no bridge ran at all',
    needle: "      [C.attempts.provenanceHand]: handVerified ? 'verified' : 'unverified'",
    repl: "      [C.attempts.provenanceHand]: 'verified'"
  },
  {
    id: 'PL12', file: STORE, arm: 'O1', expect: 1,
    why: 'stop writing the deal fingerprint, so board/deal identity leaves the provenance record',
    needle: "      [C.attempts.provenanceBoardFp]: dealFingerprint,",
    repl: "      [C.attempts.provenanceBoardFp]: '',"
  }
];

// PL8 needs a real mutation, not a no-op: the preview route is made to call the write it is forbidden to
// reach. Applied as an extra insertion so the needle above stays a single unambiguous anchor.

/* TWO RE-POINTINGS, MADE AFTER THE FIRST RUN AND RECORDED SO THEY CANNOT BE INVISIBLE.
 * PL6 and PL9 first named U6b and U8b. Both runs came back INCONCLUSIVE with a DIFFERENT arm red
 * (`FAILs were U6c`, `FAILs were U8e`) — the guards were load-bearing, but the arms that appeared to
 * cover them were being satisfied by other checks. The fix was the new arms in the gate, and then these
 * two names. A harness that quietly keeps expecting an arm it has proven nothing about is the shape of a
 * suite that reports coverage it does not have. */
const PL8_INSERT = {
  anchor: "      const checked = validateBoardSubmission([board], { maxBoards: bounds.maxBoards });\n      if (!checked.ok) return { error: checked.reason, detail: checked.detail };\n      return {\n        tournament_id: context.tournamentId,\n        board_number: board.board_number,\n        dealer: board.dealer,\n        vulnerability: board.vulnerability,\n        hands: board.hands,",
  insert: "      await store.startAttempt({ tournamentId: context.tournamentId, boardNumber, originalSeat: value.originalSeat, userId: context.userId, board });\n"
};

function runGate() {
  try {
    const out = execFileSync(process.execPath, [GATE], { encoding: 'utf8', cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
    return { code: 0, out };
  } catch (error) {
    return { code: error.status ?? 1, out: `${error.stdout ?? ''}${error.stderr ?? ''}` };
  }
}

function main() {
  const head = git(['rev-parse', 'HEAD']);
  const gateDigest = sha(read(GATE));
  const treeCleanAtStart = git(['status', '--porcelain']);
  console.log(`PLANT HARNESS  head=${head}`);
  console.log(`PLANT HARNESS  gate=${GATE_NAME} sha256=${gateDigest.slice(0, 32)}…`);
  if (treeCleanAtStart !== '') {
    console.log('PLANT HARNESS  REFUSED: the working tree is not clean, so a restore could not be distinguished from a carried change');
    console.log(treeCleanAtStart);
    process.exit(2);
  }

  const results = [];
  for (const plant of PLANTS) {
    const original = read(plant.file);
    const text = original.toString('utf8');
    let mutated = plant.id === 'PL8'
      ? text.replace(eol(PL8_INSERT.anchor), eol(`${PL8_INSERT.insert}${PL8_INSERT.anchor}`))
      : text;
    const occurrences = plant.id === 'PL8' ? 1 : mutated.split(eol(plant.needle)).length - 1;
    if (plant.id !== 'PL8' && occurrences !== plant.expect) {
      results.push({ id: plant.id, verdict: 'NOT-APPLIED', detail: `needle matched ${occurrences} times, expected ${plant.expect}` });
      continue;
    }
    if (plant.id !== 'PL8') mutated = mutated.replace(eol(plant.needle), eol(plant.repl));
    fs.writeFileSync(plant.file, mutated, 'utf8');
    const run = runGate();
    const fails = [...run.out.matchAll(/^FAIL\s+(.+)$/gm)].map((m) => m[1]);
    const hit = fails.find((name) => name.startsWith(`${plant.arm}.`) || name.startsWith(`${plant.arm} `));
    const restored = (() => { fs.writeFileSync(plant.file, original); return sha(read(plant.file)) === sha(original); })();
    const crashed = run.code !== 1 && run.code !== 0;
    results.push({
      id: plant.id,
      arm: plant.arm,
      verdict: hit && restored && !crashed ? 'CONCLUSIVE' : 'INCONCLUSIVE',
      restored,
      detail: hit
        ? `armed arm RED: ${hit.slice(0, 90)}`
        : crashed
          ? `gate did not run (exit ${run.code}); ${run.out.split('\n').find((l) => /Error/.test(l)) ?? 'no error line'}`
          : `named arm stayed GREEN with the guard removed; FAILs were ${fails.length ? fails.map((f) => f.split('.')[0]).join(',') : '(none)'}`
    });
    console.log(`${results.at(-1).verdict}  ${plant.id}  expects ${plant.arm}  restored-byte-identical=${restored}  ${results.at(-1).detail}`);
  }

  const treeCleanAtEnd = git(['status', '--porcelain']);
  const inconclusive = results.filter((r) => r.verdict !== 'CONCLUSIVE');
  console.log(`\nPLANT-RESULTS: ${results.filter((r) => r.verdict === 'CONCLUSIVE').length}/${PLANTS.length} plants conclusive, ${inconclusive.length} inconclusive`);
  if (inconclusive.length) console.log('INCONCLUSIVE: ' + inconclusive.map((r) => `${r.id}(${r.verdict}: ${r.detail})`).join(' | '));
  console.log(`FINAL  head=${git(['rev-parse', 'HEAD'])}  worktree-for-product-files=${treeCleanAtEnd === '' ? 'CLEAN (restores are byte-identical)' : 'DIRTY -> ' + treeCleanAtEnd}`);
  for (const file of [STORE, AUTH, GATE]) console.log(`RESTORED  ${path.basename(file)} sha256=${sha(read(file)).slice(0, 32)}…`);
  process.exit(inconclusive.length === 0 && treeCleanAtEnd === '' ? 0 : 1);
}
main();
