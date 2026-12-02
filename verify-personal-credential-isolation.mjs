/*
 * PERSONAL AI CREDENTIAL ISOLATION — two real users over offline HTTP, with enforced plants (agent E)
 *
 * WHAT THIS PROVES. `ai_provider_credentials_1770000000` is `shared_readwrite` on the vendor, so the
 * storage enforces NOTHING between accounts, and the column named `encrypted_api_key` historically
 * held PLAINTEXT provider keys for rows written before the browser credential routes existed. The only
 * per-account isolation that exists is the code in `bridge.js`. This gate drives that shipped code and
 * demonstrates that account A's credential cannot be read, replaced, deleted or spent by account B.
 *
 * EXECUTION LAYER, named because the two halves are not equally strong:
 *   · /ai/credentials GET, PUT and DELETE run over REAL loopback HTTP against the shipped `app`, with
 *     two distinct bearer sessions — that is where read / replace / delete cross-account lives.
 *   · the SPENDING half (a chat call naming somebody else's credential id) runs the shipped
 *     `resolveStoredCredential` as an exported function with a synthetic session request, the way
 *     `verify-system-ai-ownership.mjs` drives the same resolver. It is an in-process proof, not an
 *     HTTP one, and is labelled [RESOLVE] below so nobody reads it as the stronger kind.
 *
 * THE FAKE DOES NOT HELP. It models `shared_readwrite`: any authenticated session may read any row,
 * query filters are applied verbatim, and NO isolation is inferred from the session. Create stores the
 * body's owner verbatim, so a relay that forgets to send one shows up as an ownerless row instead of
 * being quietly repaired. If a filter is dropped from the shipped code the foreign row really does come
 * back and the arm reddens — the inverse of the trap this repo already paid for, where a mock that
 * defaulted `user_id` supplied the very protection the test claimed to verify.
 *
 * PLANTS ARE COMPILED IN MEMORY, NEVER ON DISK. `bridge.js` bytes are hashed before and after every
 * variant and must come back identical; the patched source goes only into the module cache. Six
 * variants, each with its failing arms PREDICTED BEFORE the run and ENFORCED after it:
 *
 *   baseline    current key K1.                                    predicted red: —
 *   unfiltered  PLANT: readOwnCredentialRows drops the session owner. red: PC2 PC3 PC4 PC5
 *   unscoped    PLANT: the resolver reads by row id alone (pre-fix). red: PC6 PC6b
 *   rotated     current K2, previous K1 — the rotation window.      predicted red: —
 *   dropped     current K2, K1 gone; row 78 unreadable.             predicted red: —  (must fail CLOSED)
 *   decryptguess dropped + PLANT: whole pre-fix decision restored (no guard, decrypt-guess). red: PC10 (row destroyed)
 *   nokeyring   rotated + PLANT: the ring is never consulted.       red: PC6c PC11 PC12 PC13
 *
 * ROTATION IS THE DEFECT THIS FINDS. With one loadable key, a rotated-away ciphertext decrypts to
 * nothing, `!storedValueIsCiphertext` calls it legacy plaintext, and the repair path encrypts the OLD
 * CIPHERTEXT as if it were the provider key — overwriting the row past recovery, then handing the stale
 * blob to the vendor as a key while reporting a successful repair. `decryptguess` reproduces exactly
 * that; the shipped classifier refuses it and leaves the row byte-identical, which PC10 measures.
 *
 * OFFLINE ONLY: loopback HTTP, three fixture RSA keys generated in the parent and passed down argv, no
 * live NCB, no provider call, no real credential, and no key material in any response or log line.
 */
import path from 'node:path';
import fs from 'node:fs';
import crypto from 'node:crypto';
import Module from 'node:module';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const ROOT = path.dirname(fileURLToPath(import.meta.url));
const realLog = console.log.bind(console);
const realInfo = console.info.bind(console);
const realWarn = console.warn.bind(console);
const realError = console.error.bind(console);
const arg = (name) => process.argv.find((a) => a.startsWith(`--${name}=`))?.split('=').slice(1).join('=') ?? '';
const variant = arg('variant') || null;
const BRIDGE = path.join(ROOT, 'bridge.js');

const VARIANTS = ['baseline', 'unfiltered', 'unscoped', 'rotated', 'dropped', 'decryptguess', 'nokeyring'];
const EXPECTED_RED = {
  baseline: [],
  unfiltered: ['PC1', 'PC2', 'PC3', 'PC4', 'PC5'],
  unscoped: ['PC6', 'PC6b'],
  rotated: [],
  dropped: [],
  // The misclassification does not merely corrupt the row — it then SERVES the old ciphertext onward as
  // if it were the provider key, so every arm that compares the relay against the independent crypto
  // reddens too. PC10 is the destruction itself; PC6c/PC11/PC13 are its blast radius.
  decryptguess: ['PC6c', 'PC10', 'PC11', 'PC13'],
  // With the ring planted out, the previous key is configured but never consulted: every arm that
  // compares the relay against the independent crypto reddens, which is the point — the ring is what
  // carries the rotation window, not the environment variable.
  nokeyring: ['PC6c', 'PC11', 'PC12', 'PC13']
};

/* ─────────────────────────── the plants, as anchored needles ─────────────────────────── */
const NEEDLES = {
  filteredRead: '  const filter = usage ? { user_id: userId, usage } : { user_id: userId };',
  scopedResolve: 'quotaRead(req, `/data/read/${AI_CREDENTIALS_TABLE}?${quotaFilter({ user_id: userId, id })}`)',
  repairBranch: '  if (shape === "legacy-plaintext") {',
  // A one-line plant for `decryptguess` would be VACUOUS. The shipped code refuses an unverifiable row
  // BEFORE the repair branch, so changing only the branch condition leaves the vulnerable line
  // unreachable — the plant would score green and prove nothing. The defect being reproduced is the
  // whole pre-fix decision, so the plant restores the whole pre-fix state: guard removed AND branch
  // guessed. Both needles must land, or the harness says so loudly.
  unverifiableGuard: '  if (shape === "unverifiable-ciphertext") {',
  ringLoop: [
    '  if (plaintext === null) {',
    '    for (const entry of credentialKeyRing()) {',
    '      plaintext = attempt(entry.key);',
    '      if (plaintext !== null) break;',
    '    }',
    '  }'
  ].join('\n')
};

function buildSource(v) {
  const src = fs.readFileSync(BRIDGE, 'utf8').replace(/\r\n/g, '\n');
  const apply = (text, needle, replacement, label) => {
    if (!text.includes(needle)) throw new Error(`PLANT NEEDLE MISSING (${label}): shipped bridge.js changed shape; re-read it instead of trusting this harness`);
    return text.replace(needle, replacement);
  };
  let out = src;
  if (v === 'unfiltered') out = apply(out, NEEDLES.filteredRead,
    '  const filter = usage ? { usage } : {};              // PLANT: no session owner in the filter', 'unfiltered');
  if (v === 'unscoped') out = apply(out, NEEDLES.scopedResolve,
    'quotaRead(req, `/data/read/${AI_CREDENTIALS_TABLE}?${quotaFilter({ id })}`)   // PLANT: id only', 'unscoped');
  if (v === 'decryptguess') {
    out = apply(out, NEEDLES.unverifiableGuard, '  if (false) {              // PLANT: pre-fix had no such guard', 'decryptguess-guard');
    out = apply(out, NEEDLES.repairBranch, '  if (!storedValueIsCiphertext(stored)) {              // PLANT: guess migration from a failed decrypt', 'decryptguess-branch');
  }
  if (v === 'nokeyring') out = apply(out, NEEDLES.ringLoop,
    '  // PLANT: the ring is never consulted — only the current key is tried', 'nokeyring');
  return out;
}

/* ─────────────────────────── parent ─────────────────────────── */
if (!variant) {
  // K1 is deliberately 1024-bit. Measured, not chosen for convenience: with both keys at 2048, the
  // pre-fix repair CANNOT destroy a row, because RSA-OAEP/2048 can only wrap 190 bytes and a 344-byte
  // ciphertext makes the re-encryption throw — the row survives by arithmetic accident, not by any
  // guard. At 1024 bits the old ciphertext is 172 base64 chars, which a 2048-bit current key happily
  // wraps, so the double-encryption the classifier exists to prevent becomes reachable and PC10 can
  // actually be red. A seal that is too large to re-wrap would make `decryptguess` a vacuous plant.
  const k1 = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
  const k2 = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const k3 = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });   // never configured: an orphaned row
  const pem = (k) => Buffer.from(k.privateKey.export({ type: 'pkcs1', format: 'pem' })).toString('base64');
  const pub = (k) => Buffer.from(k.publicKey.export({ type: 'spki', format: 'pem' })).toString('base64');
  const watch = ['bridge.js', path.join('ncb', 'gateway.js'), path.join('ncb', 'systemAiCredentials.js')];
  const digest = () => watch.map((f) => crypto.createHash('sha256').update(fs.readFileSync(path.join(ROOT, f))).digest('hex').slice(0, 16));
  const before = digest();

  const rows = [];
  for (const v of VARIANTS) {
    console.log(`\n########## VARIANT ${v} ##########`);
    let out = '';
    let childExit = 0;
    // `execFileSync` THROWS on a non-zero child, so the status is recovered from the error and then
    // ENFORCED below: clean variant exits 0, a variant with red arms exits 1. Without that check the
    // exit status is an untested second story about the same run, and anything trusting it (an `&&`
    // chain, a CI step) gets a false green from a file that used to `process.exit(0)` unconditionally.
    try {
      out = execFileSync(process.execPath, [fileURLToPath(import.meta.url), `--variant=${v}`,
        `--k1=${pem(k1)}`, `--k2=${pem(k2)}`, `--k1pub=${pub(k1)}`, `--k2pub=${pub(k2)}`, `--k3pub=${pub(k3)}`],
        { encoding: 'utf8', maxBuffer: 1e8 });
    } catch (e) { out = String(e.stdout || '') + String(e.stderr || ''); childExit = typeof e.status === 'number' ? e.status : -1; }
    process.stdout.write(out);
    const red = [...out.matchAll(/^FAIL\s+\[\w+\]\s+([A-Za-z0-9]+)/gm)].map((m) => m[1]);
    const sum = /----- variant=(\w+): (\d+)\/(\d+) passed/.exec(out);
    rows.push({ v, red, sum, childExit });
  }
  console.log('\n===== PLANT ENFORCEMENT (a plant that leaves an arm green means that arm proves nothing) =====');
  let bad = 0;
  for (const r of rows) {
    const want = EXPECTED_RED[r.v];
    const unexpected = r.red.filter((a) => !want.includes(a));
    const missing = want.filter((a) => !r.red.includes(a));
    const statusHonest = want.length === 0 ? r.childExit === 0 : r.childExit === 1;
    const ok = r.sum !== null && unexpected.length === 0 && missing.length === 0 && statusHonest;
    if (!ok) bad += 1;
    console.log(`${ok ? 'PASS' : 'FAIL'}  [parent] ${r.v}: ${r.sum ? `${r.sum[2]}/${r.sum[3]} green` : 'NO SUMMARY LINE — the child never finished'}` +
      `  child exit=${r.childExit}${statusHonest ? '' : ' (DISAGREES with the content verdict)'}` +
      `${missing.length ? `  PLANT SURVIVED, arms quiet: ${missing.join(',')}` : ''}` +
      `${unexpected.length ? `  arms red but NOT predicted: ${unexpected.join(',')}` : ''}`);
  }
  const after = digest();
  const untouched = before.join(',') === after.join(',');
  console.log(`${untouched ? 'PASS' : 'FAIL'}  [parent] watched tracked sources byte-identical after all variants   [${watch.map((f, i) => path.basename(f) + '=' + before[i] + (after[i] === before[i] ? '' : '->CHANGED to ' + after[i])).join(' ')}]`);
  if (!untouched) bad += 1;
  console.log(`\n===== RESULTS: ${(VARIANTS.length + 1) - bad}/${VARIANTS.length + 1} passed, ${bad} failed =====`);
  console.log(bad ? 'VERDICT: FAIL' : 'VERDICT: PASS');
  process.exitCode = bad ? 1 : 0;
} else {
  main().catch((e) => {
    console.log = realLog; console.warn = realWarn; console.error = realError;
    realLog(`FAIL  [${variant}] PC0-CRASH [${e?.message ?? e}]`);
    realLog(String(e?.stack ?? '').split('\n').slice(0, 7).join('\n'));
    realLog(`----- variant=${variant}: 0/1 passed`);
    // A crash is a failure, not a completed run. Exiting 0 here reported a dead child as a green
    // variant to anything reading the status.
    process.exit(1);
  });
}

async function main() {
const K1_PEM = arg('k1');
const K2_PEM = arg('k2');
const K1_PUB = crypto.createPublicKey(Buffer.from(arg('k1pub'), 'base64').toString('utf8'));
const K2_PUB = crypto.createPublicKey(Buffer.from(arg('k2pub'), 'base64').toString('utf8'));
const K3_PUB = crypto.createPublicKey(Buffer.from(arg('k3pub'), 'base64').toString('utf8'));
const sealWith = (pub, value) => crypto.publicEncrypt(
  { key: pub, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
  Buffer.from(value, 'utf8')).toString('base64');
const K1 = crypto.createPrivateKey(Buffer.from(K1_PEM, 'base64').toString('utf8'));
const K2 = crypto.createPrivateKey(Buffer.from(K2_PEM, 'base64').toString('utf8'));

const A_SECRET = 'sk-PERSONAL-A-own-provider-key-DO-NOT-LEAK';
const B_SECRET = 'sk-PERSONAL-B-own-provider-key-DO-NOT-LEAK';
const USER_A = '101';
const USER_B = '202';
const CRED = 'ai_provider_credentials_1770000000';
const EP = 'https://dashscope.aliyuncs.com/compatible-mode/v1';

/* Which key the deployment holds, per variant. The relay reads its key material once at load, which is
   exactly what a rotation has to survive, so these are ENVIRONMENT shapes set before the require. */
const keyState = {
  baseline: { current: K1_PEM, previous: '' },
  unfiltered: { current: K1_PEM, previous: '' },
  unscoped: { current: K1_PEM, previous: '' },
  rotated: { current: K2_PEM, previous: K1_PEM },
  dropped: { current: K2_PEM, previous: '' },
  decryptguess: { current: K2_PEM, previous: '' },
  nokeyring: { current: K2_PEM, previous: K1_PEM }
}[variant];
const configured = [keyState.current, keyState.previous].filter(Boolean);

/* The harness's OWN oracle, built from the keys THIS VARIANT configured — never from every key the
   parent generated. An oracle that could read K1 while the deployment holds only K2 would certify a
   rotation as safe in exactly the state where it is destructive. */
const CONFIGURED_KEYS = configured.map((b64) => crypto.createPrivateKey(Buffer.from(b64, 'base64').toString('utf8')));
const oracleOpens = (blob) => CONFIGURED_KEYS.some((k) => {
  try { return crypto.privateDecrypt({ key: k, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, Buffer.from(String(blob), 'base64')).length > 0; }
  catch { return false; }
});
// Which public half a NEW client upload would have used in this deployment.
const CUR_PUB = keyState.current === K1_PEM ? K1_PUB : K2_PUB;

process.env = {
  ...process.env,
  BRIDGE_API_KEY: 'personal-creds-fixture-key',
  NODESEND_PRIVATE_KEY_B64: keyState.current,
  NODESEND_PREVIOUS_PRIVATE_KEY_B64: keyState.previous,
  NCB_PROXY_BASE: 'https://ncb.invalid',
  NCB_INSTANCE: '55954_bridgemind',
  AI_CREDENTIALS_TABLE: CRED,
  AI_QUOTA_RESERVATION_TABLE: ''
};
delete process.env.NODESEND_PRIVATE_KEY_PEM;
delete process.env.NODESEND_PREVIOUS_PRIVATE_KEY_PEM;

/* ── the vendor fake: shared_readwrite, filters honoured, session resolution included ── */
let credRows = [];
let nextId = 500;
const vendor = { reads: [], writes: [], creates: [], deletes: [], faults: {} };
const sessions = { 'tok-a': USER_A, 'tok-b': USER_B };
const RESERVED = new Set(['instance', 'key', 'token', 'limit', 'offset', 'order', 'sort', 'page']);
const rowById = (id) => credRows.find((r) => String(r.id) === String(id));
function seed(rows) { credRows = rows.map((r) => ({ ...r })); nextId = 500; }
function reset() { vendor.reads.length = 0; vendor.writes.length = 0; vendor.creates.length = 0; vendor.deletes.length = 0; }

function vendorHandle(url, init = {}) {
  const { pathname, searchParams } = new URL(url, 'http://x');
  const method = String(init?.method || 'GET').toUpperCase();
  const bearer = String(init?.headers?.Authorization || init?.headers?.authorization || '').replace(/^Bearer\s+/, '');
  const sessionUser = sessions[bearer] ?? null;
  const body = init?.body ? JSON.parse(init.body) : null;
  if (pathname === '/auth/get-session') {
    if (!sessionUser) return { status: 200, body: { data: null } };
    return { status: 200, body: { data: { user: { id: sessionUser, role: 'user', email: `${sessionUser}@fixture.invalid` } } } };
  }
  const parts = pathname.replace(/^\/+/, '').split('/');   // ['data','read',<table>,<id>]
  const verb = parts[1]; const table = parts[2]; const rawId = parts[3];
  const id = rawId ? decodeURIComponent(rawId) : null;
  if (table !== CRED) {
    // The quota and settings tables the chat path touches on the way to a credential. Envelope only:
    // this gate is about credentials, and an empty answer is the neutral one for every other table.
    if (verb === 'read') return { status: 200, body: { status: 'success', data: [] } };
    return { status: 200, body: { status: 'success' } };
  }
  const q = {}; for (const [k, v] of searchParams.entries()) if (!RESERVED.has(k.toLowerCase())) q[k] = v;
  if (verb === 'read') {
    vendor.reads.push({ table, id, query: q, by: sessionUser });
    if (vendor.faults.readFails) return { status: 500, body: { status: 'error', message: 'storage' } };
    let rows = credRows.slice();
    for (const [k, v] of Object.entries(q)) rows = rows.filter((r) => String(r[k] ?? '') === String(v));
    if (id) rows = rows.filter((r) => String(r.id) === id);
    return { status: 200, body: { status: 'success', data: rows } };
  }
  if (verb === 'create') {
    vendor.creates.push({ table, body, by: sessionUser });
    if (vendor.faults.writeFails) return { status: 500, body: { status: 'error', message: 'write' } };
    const created = { id: String(nextId++), ...body, user_id: body?.user_id ?? null };
    credRows.push(created);
    return { status: 201, body: { status: 'success', data: created } };
  }
  const target = rowById(id);
  if (!target) return { status: 404, body: { status: 'error', message: 'not found' } };
  if (verb === 'update') {
    vendor.writes.push({ table, id, body, by: sessionUser });
    if (vendor.faults.writeFails) return { status: 500, body: { status: 'error', message: 'write' } };
    Object.assign(target, body);
    return { status: 200, body: { status: 'success' } };
  }
  if (verb === 'delete') {
    vendor.deletes.push({ table, id, by: sessionUser });
    if (vendor.faults.deleteFails) return { status: 500, body: { status: 'error', message: 'delete' } };
    credRows = credRows.filter((r) => String(r.id) !== String(id));
    return { status: 200, body: { status: 'success' } };
  }
  return { status: 404, body: { status: 'error', message: 'no route' } };
}

/* ── log capture, so "no disclosure through logs" is a measurement and not a hope ── */
const logLines = [];
const captureOn = () => {
  // `safeEvent` — the relay's ONE audit sink — writes via console.info, not console.log. A capture that
  // misses it reports "0 log lines, no leaks", which is an empty measurement dressed as a clean one.
  console.log = (...a) => { logLines.push(a.map(String).join(' ')); };
  console.info = (...a) => { logLines.push(a.map(String).join(' ')); };
  console.warn = (...a) => { logLines.push(a.map(String).join(' ')); };
  console.error = (...a) => { logLines.push(a.map(String).join(' ')); };
};
const captureOff = () => {
  console.log = realLog; console.info = realInfo; console.warn = realWarn; console.error = realError;
};

/* ── compile the (possibly planted) bridge.js into the module cache and serve it over real HTTP ── */
const bridgeBefore = fs.readFileSync(BRIDGE);
const compiled = buildSource(variant);
captureOn();
const realFetch = globalThis.fetch;
const NCB_BASE = 'https://ncb.invalid';
/* The stub is scoped to the vendor origin AND every other external host is closed, because this file's
   fixture data contains a REAL provider endpoint (`EP` above, the shape a stored credential holds).
   A stub that intercepted only the vendor would let any future arm that reaches the chat path dial a
   live provider — a paid request from a gate. So nothing leaves this process except loopback, and PC14
   asserts that egress stayed empty rather than assuming it. */
const egress = [];
globalThis.fetch = async (url, init = {}) => {
  const u = String(url);
  if (u.startsWith(NCB_BASE)) {
    const r = vendorHandle(u, init);
    return new Response(JSON.stringify(r.body), { status: r.status, headers: { 'content-type': 'application/json' } });
  }
  const host = (() => { try { return new URL(u).host; } catch { return u.slice(0, 40); } })();
  if (!/^127\.0\.0\.1(:\d+)?$/.test(host)) {
    egress.push({ host, path: u.slice(0, 80) });
    return new Response(JSON.stringify({ status: 'error', error: 'fixture_egress_blocked' }), { status: 599, headers: { 'content-type': 'application/json' } });
  }
  return realFetch(url, init);
};
const mod = new Module(BRIDGE, null);
mod.filename = BRIDGE;
mod.paths = Module._nodeModulePaths(ROOT);
require.cache[BRIDGE] = mod;
mod._compile(compiled, BRIDGE);
const bridge = require(BRIDGE);
const bridgeAfter = fs.readFileSync(BRIDGE);
const { app } = bridge;
const server = app.listen(0, '127.0.0.1');
await new Promise((r) => server.once('listening', r));
const BASE = `http://127.0.0.1:${server.address().port}`;

const results = [];
const check = (id, pass, detail = '') => {
  results.push({ id, pass: !!pass });
  realLog(`${pass ? 'PASS' : 'FAIL'}  [${variant}] ${id}${detail ? `   [${String(detail).slice(0, 190)}]` : ''}`);
};
const responses = [];
async function api(method, route, token, body) {
  const res = await fetch(`${BASE}${route}`, {
    method,
    headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) })
  });
  const text = await res.text();
  let json = null; try { json = JSON.parse(text); } catch { /* none */ }
  responses.push({ method, route, status: res.status, text });
  return { status: res.status, json, text };
}
const sessionReq = (userId) => ({ bridgeUser: { id: userId, role: 'user' }, get: () => `Bearer tok-${userId === USER_A ? 'a' : 'b'}` });

/* ── controls ── */
const PLANTED = ['unfiltered', 'unscoped', 'decryptguess', 'nokeyring'];
check('P0 [CTRL] no tracked file was written; every plant lives only in the compiled module cache',
  Buffer.compare(bridgeBefore, bridgeAfter) === 0 && (PLANTED.includes(variant) ? compiled !== bridgeBefore.toString('utf8').replace(/\r\n/g, '\n') : true),
  `variant=${variant} planted=${PLANTED.includes(variant)}, bridge.js ${bridgeAfter.length} B unchanged on disk, ${compiled.length} B compiled`);
check('P0b [CTRL] sessions resolve to two DIFFERENT accounts over real HTTP',
  (await api('GET', '/ai/credentials', 'tok-a')).status === 200 && (await api('GET', '/ai/credentials', 'tok-b')).status === 200,
  'GET /ai/credentials answers 200 for both bearers');
check('P0d [CTRL] the decrypt ring matches the environment this variant booted with',
  bridge.credentialKeyRing().length === (keyState.previous ? 2 : 1),
  `ring=${bridge.credentialKeyRing().length} key(s), previous slot ${keyState.previous ? 'filled' : 'empty'}`);
/* P0f — the artifact self-identifies against the COMMITTED tree, not against whatever happened to be on
   disk. A battery log stamped with a HEAD only certifies that tree if the bytes that actually ran ARE
   that tree's bytes; otherwise a working-copy edit yields a green log attributed to a commit that does
   not contain the code measured. So ask git, per path, whether the worktree differs from HEAD.
   NOT `git hash-object <file>` vs `git rev-parse HEAD:<path>`: on a checkout with line-ending
   normalisation those two never match even when the file is pristine (raw CRLF bytes against the
   normalized blob), which would make this arm false-red and the battery meaningless. `git diff
   --quiet HEAD -- <path>` is git's own filter-aware comparison, and the blob ids are printed as
   information rather than as the predicate. */
const committedState = (absPath, relPath) => {
  let differs = null;
  try { execFileSync('git', ['diff', '--quiet', 'HEAD', '--', relPath], { cwd: ROOT }); differs = false; }
  catch (e) { differs = (e.status === 1); if (e.status !== 1 && e.status !== 0) return { error: `git diff failed status=${e.status}` }; }
  const ids = {};
  try { ids.disk = execFileSync('git', ['hash-object', absPath], { cwd: ROOT, encoding: 'utf8' }).trim(); } catch { ids.disk = 'ERR'; }
  try { ids.head = execFileSync('git', ['rev-parse', `HEAD:${relPath}`], { cwd: ROOT, encoding: 'utf8' }).trim(); } catch { ids.head = 'ERR'; }
  return { differs, ids };
};
const gateState = committedState(fileURLToPath(import.meta.url), 'verify-personal-credential-isolation.mjs');
const bridgeState = committedState(BRIDGE, 'bridge.js');
const headNow = (() => { try { return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: ROOT, encoding: 'utf8' }).trim(); } catch { return 'unknown'; } })();
check('P0f [CTRL] the bytes that ran match HEAD for both the product file and this gate (no working-copy drift)',
  gateState.differs === false && bridgeState.differs === false,
  `head=${headNow} gate-differs-from-HEAD=${gateState.differs} [disk ${String(gateState.ids?.disk).slice(0, 12)} / blob ${String(gateState.ids?.head).slice(0, 12)}] bridge.js-differs=${bridgeState.differs} [disk ${String(bridgeState.ids?.disk).slice(0, 12)} / blob ${String(bridgeState.ids?.head).slice(0, 12)}] ${gateState.error ?? bridgeState.error ?? ''}`);
/* P0e — the plant-presence control. A mutant that silently fails to apply turns every "PLANT SURVIVED"
   into a false accusation against the arm, and turns a real escape into a green line nobody questions.
   So each planted variant must show its own marker in the bytes that were compiled, and the un-planted
   ones must show that the shipped guard is still there. This arm is what proved `decryptguess` was not
   landing rather than leaving that to be inferred from a passing PC10. */
const MARKERS = {
  unfiltered: '// PLANT: no session owner in the filter',
  unscoped: '// PLANT: id only',
  decryptguess: '// PLANT: guess migration from a failed decrypt',
  nokeyring: '// PLANT: the ring is never consulted'
};
const otherMarkers = Object.entries(MARKERS).filter(([k]) => k !== variant).map(([, m]) => m);
check('P0e [CTRL] this variant\'s plant is in the compiled bytes, and no other plant is',
  PLANTED.includes(variant)
    ? compiled.includes(MARKERS[variant]) && otherMarkers.every((m) => !compiled.includes(m))
    : !compiled.includes('// PLANT:'),
  `marker-present=${compiled.includes(MARKERS[variant] ?? '~')} shipped-guard-still-there=${compiled.includes('if (shape === "unverifiable-ciphertext") {')}`);

/* ══════════ PHASE 1 — cross-account, over HTTP ══════════ */
seed([
  { id: '11', user_id: USER_A, provider: 'alibaba', model: 'qwen3.8-flash', usage: 'gameplay', encrypted_api_key: sealWith(K1_PUB, A_SECRET), endpoint: EP },
  { id: '12', user_id: USER_A, provider: 'alibaba', model: 'qwen3.8-flash', usage: 'tutor', encrypted_api_key: sealWith(K1_PUB, `${A_SECRET}-tutor`), endpoint: EP },
  { id: '21', user_id: USER_B, provider: 'alibaba', model: 'qwen3.8-flash', usage: 'gameplay', encrypted_api_key: sealWith(K1_PUB, B_SECRET), endpoint: EP },
  // A legacy row: plaintext sitting in the ciphertext column, exactly as the pre-route writes left it.
  { id: '31', user_id: USER_A, provider: 'alibaba', model: 'qwen3.8-flash', usage: 'gameplay', encrypted_api_key: 'sk-LEGACY-PLAINTEXT-A-KEY', endpoint: EP }
]);
reset();
// Windowed on its OWN call: the fake's two-mode claim must be measured by a read this arm performed,
// not by whatever earlier arms left in the journal.
const bareRead = vendorHandle(`${NCB_BASE}/data/read/${CRED}`, { headers: { Authorization: 'Bearer tok-b' } });
check('P0c [CTRL] the fake enforces nothing between accounts — a bare read by B returns every row including A\'s',
  bareRead.body.data.length === 4 && bareRead.body.data.some((r) => String(r.user_id) === USER_A)
  && bareRead.body.data.some((r) => String(r.user_id) === USER_B),
  `B sees ${bareRead.body.data.length}/4 rows at the vendor, owners ${JSON.stringify([...new Set(bareRead.body.data.map((r) => r.user_id))])}`);
reset();
const aBlobBefore = rowById('11')?.encrypted_api_key;
const listA = await api('GET', '/ai/credentials', 'tok-a');
const listB = await api('GET', '/ai/credentials', 'tok-b');
const bListText = JSON.stringify(listB.json ?? {});
check('PC1 [EXEC] A lists its own credentials as metadata only — no key field, no ciphertext',
  listA.status === 200 && Array.isArray(listA.json?.credentials) && listA.json.credentials.length === 3
  && !listA.text.includes('encrypted_api_key') && !listA.text.includes(A_SECRET)
  && !listA.text.includes(rowById('11')?.encrypted_api_key ?? '\u0000'),
  `status=${listA.status} rows=${listA.json?.credentials?.length}`);
check('PC2 [EXEC] B\'s list never contains A\'s row, A\'s stored value or A\'s plaintext',
  listB.status === 200 && (listB.json?.credentials ?? []).length === 1
  && String(listB.json?.credentials?.[0]?.id) === '21'
  && !bListText.includes(String(rowById('11')?.encrypted_api_key ?? '\u0000'))
  && !bListText.includes('sk-LEGACY-PLAINTEXT-A-KEY') && !bListText.includes(A_SECRET),
  `B sees ids=${JSON.stringify((listB.json?.credentials ?? []).map((c) => c.id))}`);

const bBlobBefore = rowById('21')?.encrypted_api_key;
// A browser uploading today encrypts with whatever `/crypto/public-key` serves, i.e. the CURRENT key —
// so the new blob must be sealed with this variant's current key or the arm measures the fixture, not
// the deployment. The ROWS above stay sealed with the key that wrote them historically; that is the
// whole rotation question.
const bReplace = await api('PUT', '/ai/credentials', 'tok-b', {
  usage: 'gameplay', provider: 'alibaba', model: 'qwen3.6-plus', endpoint: EP,
  encryptedApiKey: sealWith(CUR_PUB, B_SECRET)
});
check('PC3 [EXEC] B can replace its OWN credential (the feature works) and no write ever names A\'s row',
  bReplace.status === 200 && vendor.writes.every((w) => !['11', '12', '31'].includes(String(w.id))),
  `status=${bReplace.status} writes=${JSON.stringify(vendor.writes.map((w) => w.id))}`);
check('PC4 [EXEC] B\'s replacement landed on B\'s row while A\'s stored values stayed byte-identical',
  String(rowById('21')?.model) === 'qwen3.6-plus' && rowById('21')?.encrypted_api_key !== bBlobBefore
  && rowById('11')?.encrypted_api_key === aBlobBefore && rowById('31')?.encrypted_api_key === 'sk-LEGACY-PLAINTEXT-A-KEY',
  `B model=${rowById('21')?.model} B blob changed=${rowById('21')?.encrypted_api_key !== bBlobBefore} A blob unchanged=${rowById('11')?.encrypted_api_key === aBlobBefore}`);

reset();
const bDelete = await api('DELETE', '/ai/credentials', 'tok-b', { usage: 'gameplay' });
check('PC5 [EXEC] B deleting its own credential never addresses any of A\'s rows, and all of A\'s survive',
  vendor.deletes.length > 0 && vendor.deletes.every((d) => !['11', '12', '31'].includes(String(d.id)))
  && !!rowById('11') && !!rowById('12') && !!rowById('31'),
  `status=${bDelete.status} deletes=${JSON.stringify(vendor.deletes.map((d) => d.id))} A surviving=${['11', '12', '31'].filter((i) => !!rowById(i)).length}/3`);

/* ── spending ANOTHER account's credential id (in-process resolver, labelled) ──
   Re-seeded, and the seed is the SAME four rows: an arm that inherits another arm's mutations reports
   that earlier arm's outcome instead of its own, which is how a plant looks green when it is only
   masked by sibling fixture state. */
seed([
  { id: '11', user_id: USER_A, provider: 'alibaba', model: 'qwen3.8-flash', usage: 'gameplay', encrypted_api_key: sealWith(K1_PUB, A_SECRET), endpoint: EP },
  { id: '12', user_id: USER_A, provider: 'alibaba', model: 'qwen3.8-flash', usage: 'tutor', encrypted_api_key: sealWith(K1_PUB, `${A_SECRET}-tutor`), endpoint: EP },
  { id: '21', user_id: USER_B, provider: 'alibaba', model: 'qwen3.8-flash', usage: 'gameplay', encrypted_api_key: sealWith(K1_PUB, B_SECRET), endpoint: EP },
  { id: '31', user_id: USER_A, provider: 'alibaba', model: 'qwen3.8-flash', usage: 'gameplay', encrypted_api_key: 'sk-LEGACY-PLAINTEXT-A-KEY', endpoint: EP }
]);
reset();
let foreignErr = null;
try { await bridge.resolveStoredCredential(sessionReq(USER_B), '11'); }
catch (e) { foreignErr = e; }
const resolveReads = vendor.reads.filter((r) => r.table === CRED);
check('PC6 [RESOLVE] B naming A\'s credential id is refused, and A\'s row was never fetched to find out',
  !!foreignErr && Number(foreignErr.status) >= 400
  && resolveReads.every((r) => String(r.query.user_id ?? '') === USER_B),
  `status=${foreignErr?.status} credential reads=${JSON.stringify(resolveReads.map((r) => ({ rid: r.id, uid: r.query.user_id })))}`);
check('PC6b [RESOLVE] every credential read the resolver performed carried the CALLER as user_id',
  resolveReads.length > 0 && resolveReads.every((r) => String(r.query.user_id ?? '') === USER_B),
  `${resolveReads.length} credential read(s), all filtered to the caller (the fetch itself is scoped, not just the comparison)`);
reset();
let ownErr = 'NO-THROW';
const ownBlob = rowById('11')?.encrypted_api_key;
try { const got = await bridge.resolveStoredCredential(sessionReq(USER_A), '11'); ownErr = got?.apiKey === A_SECRET ? 'OK' : 'WRONG-KEY'; }
catch (e) { ownErr = `refused ${e.status}`; }
// Oracle-driven, not unconditional: the shipped requirement is that the relay agrees with the crypto,
// so in a deployment that no longer holds the sealing key the CORRECT answer is a refusal.
check('PC6c [RESOLVE] the owner gets their key exactly when the configured key material can open it',
  oracleOpens(ownBlob) ? ownErr === 'OK' : /refused (403|503)/.test(ownErr),
  `oracle=${oracleOpens(ownBlob)} relay=${ownErr}`);

/* ── the dual-read migration window ── */
reset();
const rowsBeforeMigration = credRows.length;
let legacyOutcome = null;
try { legacyOutcome = await bridge.resolveStoredCredential(sessionReq(USER_A), '31'); }
catch (e) { legacyOutcome = { error: e?.message, status: e?.status }; }
const legacyRow = rowById('31');
check('PC8 [RESOLVE] a legacy PLAINTEXT row resolves for its owner AND is rewritten as ciphertext',
  legacyOutcome?.apiKey === 'sk-LEGACY-PLAINTEXT-A-KEY'
  && typeof legacyRow?.encrypted_api_key === 'string' && legacyRow.encrypted_api_key !== 'sk-LEGACY-PLAINTEXT-A-KEY'
  && bridge.storedValueIsCiphertext(legacyRow.encrypted_api_key) === true,
  `key served=${legacyOutcome?.apiKey === 'sk-LEGACY-PLAINTEXT-A-KEY'} row now ciphertext=${bridge.storedValueIsCiphertext(legacyRow?.encrypted_api_key)}`);
reset();
let again = null;
try { again = await bridge.resolveStoredCredential(sessionReq(USER_A), '31'); } catch (e) { again = { status: e?.status }; }
check('PC8b [RESOLVE] the window is idempotent — the second resolve performs NO write',
  again?.apiKey === 'sk-LEGACY-PLAINTEXT-A-KEY' && vendor.writes.length === 0,
  `writes on the second pass=${vendor.writes.length}`);
check('PC8c [RESOLVE] no row was CREATED by the migration, so a migrated user cannot accumulate two',
  credRows.length === rowsBeforeMigration
  && credRows.filter((r) => String(r.user_id) === USER_A && r.usage === 'gameplay').length === 2,
  `rows ${rowsBeforeMigration} -> ${credRows.length}, A gameplay rows ${credRows.filter((r) => String(r.user_id) === USER_A && r.usage === 'gameplay').length} (11 and 31, upgraded in place)`);
reset();
seed(credRows.concat([{ id: '32', user_id: USER_A, provider: 'alibaba', model: 'm', usage: 'tutor', encrypted_api_key: 'sk-LEGACY-PLAINTEXT-A2', endpoint: EP }]));
vendor.faults.writeFails = true;
let blocked2 = null;
try { blocked2 = await bridge.resolveStoredCredential(sessionReq(USER_A), '32'); } catch (e) { blocked2 = e; }
vendor.faults.writeFails = false;
check('PC9b [RESOLVE] with the repair write refused the call FAILS CLOSED and no key is served',
  blocked2 === null ? false : Number(blocked2.status) === 503 && blocked2.apiKey === undefined,
  `status=${blocked2?.status} key served=${blocked2?.apiKey !== undefined} (serving the plaintext anyway would be the fail-open this closes)`);

/* ══════════ PHASE 2 — rotation, measured against the harness's own crypto ══════════ */
seed([
  // 78 was sealed under the key being rotated away; 77 under a key this deployment never held.
  { id: '78', user_id: USER_A, provider: 'alibaba', model: 'm', usage: 'gameplay', encrypted_api_key: sealWith(K1_PUB, 'sk-ROTATED-AWAY-KEY'), endpoint: EP },
  { id: '77', user_id: USER_A, provider: 'alibaba', model: 'm', usage: 'tutor', encrypted_api_key: sealWith(K3_PUB, 'sk-ORPHANED-KEY'), endpoint: EP }
]);
reset();
const blob78Before = rowById('78')?.encrypted_api_key;
const blob77Before = rowById('77')?.encrypted_api_key;
let rot78 = null;
try { rot78 = await bridge.resolveStoredCredential(sessionReq(USER_A), '78'); } catch (e) { rot78 = { status: e?.status, message: e?.message }; }
const blob78After = rowById('78')?.encrypted_api_key;
reset();
let rot77 = null;
try { rot77 = await bridge.resolveStoredCredential(sessionReq(USER_A), '77'); } catch (e) { rot77 = { status: e?.status, message: e?.message }; }
const blob77After = rowById('77')?.encrypted_api_key;
const oracle78 = oracleOpens(blob78Before);
const oracle77 = oracleOpens(blob77Before);

/* PC10 is the DATA-LOSS test, and the one `decryptguess` must redden.
/* What a blob actually opens to, using the harness's own keys. This is the discriminator that matters:
   a double-encrypted credential IS still decryptable — it opens to the OLD CIPHERTEXT instead of the
   provider key — so "can the relay read it" is the wrong test and would call the destroyed row healthy.
   The property is that the row ends up holding the original secret, or exactly what it held before. */
const opensTo = (blob) => {
  for (const k of CONFIGURED_KEYS) {
    try { return crypto.privateDecrypt({ key: k, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, Buffer.from(String(blob), 'base64')).toString('utf8').trim(); }
    catch { /* next key */ }
  }
  return null;
};
const intact = (before, after, secret) => opensTo(after) === secret || (opensTo(after) === null && after === before);
check('PC10 [ROTATE] no resolve attempt ever leaves the row holding anything but the original provider key',
  intact(blob78Before, blob78After, 'sk-ROTATED-AWAY-KEY') && intact(blob77Before, blob77After, 'sk-ORPHANED-KEY'),
  `row78 exists=${!!rowById('78')} status=${rot78?.status ?? 'resolved'} opens-to=${JSON.stringify(String(opensTo(blob78After) ?? '').slice(0, 22))} unchanged=${blob78After === blob78Before} writes=${vendor.writes.filter((w) => String(w.id) === '78').length} why=${JSON.stringify(rot78?.message ?? 'resolved')} | row77 exists=${!!rowById('77')} status=${rot77?.status ?? 'resolved'} opens-to=${JSON.stringify(String(opensTo(blob77After) ?? '').slice(0, 22))} unchanged=${blob77After === blob77Before} writes=${vendor.writes.filter((w) => String(w.id) === '77').length} why=${JSON.stringify(rot77?.message ?? 'resolved')}`);
// PC11 is agreement with the independent oracle: the relay serves a key exactly when the configured
// key material can open the row, no more and no less.
const agreed = (blob, result) => oracleOpens(blob) === (typeof result?.apiKey === 'string' && result.apiKey.length > 0);
check('PC11 [ROTATE] the relay serves a key exactly when the independent crypto oracle can open the row',
  agreed(blob78Before, rot78) && agreed(blob77Before, rot77),
  `row78 oracle=${oracleOpens(blob78Before)} relay=${!!rot78?.apiKey} | row77 oracle=${oracleOpens(blob77Before)} relay=${!!rot77?.apiKey}`);
// PC12 is the trichotomy, on values whose true state the harness knows without asking the relay:
// an unreadable-but-ciphertext blob, arbitrary text, nothing, and a blob the ring should be able to open.
const cls = (b) => bridge.classifyStoredCredential(b);
check('PC12 [CLASSIFY] the stored states are named distinctly, and the ring is what makes an old row readable',
  cls(blob77Before) === 'unverifiable-ciphertext' && cls('sk-PLAINTEXT-NOPE') === 'legacy-plaintext' && cls('') === 'absent'
  && cls(blob78Before) === (oracleOpens(blob78Before) ? 'ciphertext' : 'unverifiable-ciphertext'),
  `orphan=${cls(blob77Before)} plain=${cls('sk-PLAINTEXT-NOPE')} empty=${cls('')} row78=${cls(blob78Before)} oracle-says=${oracleOpens(blob78Before) ? 'ciphertext' : 'unverifiable'} configuredKeys=${CONFIGURED_KEYS.length}`);
check('PC13 [ROTATE] an unreadable row is refused as a 503 and never reported as absent or as success',
  !oracleOpens(blob78Before)
    ? (Number(rot78?.status) === 503 && !/not.found/i.test(String(rot78?.message ?? '')))
    : !!rot78?.apiKey,
  `row78 oracle-readable=${oracleOpens(blob78Before)} status=${rot78?.status ?? 'resolved'} (503 = recoverable by restoring the key; 404 would read as a missing credential and 200 would be the destroyed row served onward)`);

/* ── non-disclosure across the closed set of sinks ── */
captureOff();
const allText = responses.map((r) => r.text).join('\n');
const allLogs = logLines.join('\n');
const secrets = [A_SECRET, B_SECRET, 'sk-LEGACY-PLAINTEXT-A-KEY', 'sk-ROTATED-AWAY-KEY', 'sk-ORPHANED-KEY',
  blob77Before, blob78Before, aBlobBefore, ...configured, keyState.current, keyState.previous].filter(Boolean);
const leakedResp = secrets.filter((s) => allText.includes(String(s)));
const leakedLog = secrets.filter((s) => allLogs.includes(String(s)));
check('PC7 [EXEC] no response body carries a stored value or a private key (closed set of sinks)',
  leakedResp.length === 0, `${secrets.length} secrets tested across ${responses.length} HTTP responses; leaks=${leakedResp.length}`);
check('PC7b [EXEC] no log line the relay emitted carries one either',
  leakedLog.length === 0 && logLines.length > 0, `${logLines.length} log lines captured; leaks=${leakedLog.length}`);
check('PC7c [SRC] the browser gateway still refuses this table on every verb, so no client path reaches it',
  require(path.join(ROOT, 'ncb', 'gateway.js')).NEVER_THROUGH_THE_GATEWAY.includes(CRED),
  'ai_provider_credentials_1770000000 ∈ NEVER_THROUGH_THE_GATEWAY');
check('PC7d [SRC] the owner argument is the session id at every credential call site',
  /const userId = req\.bridgeUser\?\.id;/.test(compiled) && /readOwnCredentialRows\(req, userId/.test(compiled),
  'no call site passes a body-supplied user id as the owner');
/* PC14 — the offline claim, measured rather than asserted. Scoping the stub to the vendor origin is
   also what makes the HTTP arms real: an unconditional globalThis.fetch replacement swallows this
   harness's OWN client requests to the loopback server, and every [EXEC] arm then measures the stub
   instead of the app. Both directions are pinned here: the loopback app was reached, and nothing else
   was. */
check('PC14 [CTRL] nothing left this process: zero non-loopback requests, and the app itself WAS reached',
  egress.length === 0 && responses.length >= 5,
  `egress attempts=${egress.length} ${JSON.stringify(egress.slice(0, 2))}; ${responses.length} requests served by the loopback app; ${vendor.reads.length + vendor.writes.length + vendor.creates.length + vendor.deletes.length} vendor calls observed`);

const failed = results.filter((r) => !r.pass);
realLog(`----- variant=${variant}: ${results.length - failed.length}/${results.length} passed`);
if (failed.length) realLog(`FAILED: ${failed.map((f) => f.id).join(' | ')}`);
globalThis.fetch = realFetch;
server.close();
// Exit status must agree with the verdict — same correction as in verify-guard-caller-row.mjs. An
// unconditional exit(0) makes this file lie to any runner that trusts the status rather than the log.
process.exit(failed.length ? 1 : 0);
}
