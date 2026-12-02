// One-off falsifiability run for section 24 (the archive lifecycle and the board counts).
// Each plant breaks ONE decision the new arms claim to measure; the arm that stops passing is the
// evidence that the arm measures the decision rather than the fixture. The file is restored byte for
// byte after every plant, and the final line proves it.
//
//   node club-mutation-plants.mjs
import { readFileSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const STORE = path.join(ROOT, 'clubs', 'clubNcbStore.js');
const AUTH = path.join(ROOT, 'clubs', 'clubAuthorization.js');

const PLANTS = [
  {
    name: 'M1 archive keeps the publish proof alive',
    file: STORE,
    from: '      verified.delete(collectionId);\r\n    }\r\n    return { id: collectionId, status: eq(after.status) };',
    to: '      // MUTANT: the proof survives retirement\r\n    }\r\n    return { id: collectionId, status: eq(after.status) };',
    mustRedden: ['24p.']
  },
  {
    name: 'M2 a refused board read is reported as a count of zero',
    file: STORE,
    from: '    if (!Array.isArray(rows)) return null;\r\n    const owned',
    to: '    if (!Array.isArray(rows)) return 0;\r\n    const owned',
    mustRedden: ['24t.']
  },
  {
    name: 'M3 the start route stops naming a withdrawn set',
    file: AUTH,
    // the SECOND occurrence is the one inside `startClubBoard` (the first is listCollectionBoards)
    from: '      if (collectionStatus === ARCHIVED_COLLECTION_STATUS) return archivedRefusal();\r\n      if (collectionStatus !== \'published\') return { status: 403, body: { error: \'collection_not_published\', detail: \'This collection is not published yet.\' } };\r\n      return { allow: true, scope: { clubId: String(ownerClubId) } };\r\n    }\r\n\r\n    default:',
    to: '      if (collectionStatus !== \'published\') return { status: 403, body: { error: \'collection_not_published\', detail: \'This collection is not published yet.\' } };\r\n      return { allow: true, scope: { clubId: String(ownerClubId) } };\r\n    }\r\n\r\n    default:',
    mustRedden: ['24g.']
  },
  {
    name: 'M4 the row re-check stops excluding an archived set (query filter alone must not save it)',
    file: STORE,
    from: '.filter((row) => eq(row[C.collections.clubId]) === eq(clubId) && eq(row[C.collections.status]) === PUBLISHED_COLLECTION_STATUS)',
    to: '.filter((row) => eq(row[C.collections.clubId]) === eq(clubId) && [PUBLISHED_COLLECTION_STATUS, \'archived\'].includes(eq(row[C.collections.status])))',
    mustRedden: ['24w.']
  }
];

let allGood = true;
for (const plant of PLANTS) {
  const original = readFileSync(plant.file, 'utf8');
  if (!original.includes(plant.from)) {
    console.log(`PLANT SKIPPED (anchor not found) ${plant.name}`);
    allGood = false;
    continue;
  }
  writeFileSync(plant.file, original.replace(plant.from, plant.to));
  const run = spawnSync(process.execPath, ['verify-clubs-gateway.mjs'], { cwd: ROOT, encoding: 'utf8' });
  writeFileSync(plant.file, original);
  const restored = readFileSync(plant.file, 'utf8') === original;
  const failed = (run.stdout ?? '').split(/\r?\n/).filter((line) => line.startsWith('FAIL')).join('\n         ');
  const reddened = plant.mustRedden.every((prefix) => failed.includes(prefix));
  if (!reddened || !restored) allGood = false;
  console.log(`${reddened && restored ? 'REDDENED' : 'INERT   '} ${plant.name}`);
  console.log(`         failed arms: ${failed || '(none)'}`);
  console.log(`         restored byte-identically: ${restored}`);
}
const clean = spawnSync(process.execPath, ['verify-clubs-gateway.mjs'], { cwd: ROOT, encoding: 'utf8' });
const summary = (clean.stdout ?? '').split(/\r?\n/).find((line) => line.startsWith('RESULTS'));
console.log(`AFTER RESTORE: ${summary ?? 'no summary'} (exit ${clean.status})`);
process.exit(allGood ? 0 : 1);
