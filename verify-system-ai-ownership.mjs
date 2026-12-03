/*
 * SYSTEM AI OWNERSHIP + PRIVATE-RLS MIGRATION GATE
 *
 *   node verify-system-ai-ownership.mjs
 *
 * Offline. No live NCB, no provider call, no paid request, no secret read. `globalThis.fetch` is
 * replaced by two in-process fakes and ANY other outbound URL fails the run instead of leaving it.
 *
 * WHAT IT DECIDES. `system_ai_config` and `system_ai_credentials` are `shared_readwrite` today and
 * their rows are stamped to an account that is not the NodeSend service account. The migration under
 * review transfers the two live configurations and the two credentials they reference to the service
 * account, then restricts row-level security to `private`. This gate answers the eight questions that
 * have to be settled from source BEFORE that runs, by executing the shipped modules against a fake
 * storage that reproduces the measured vendor semantics:
 *
 *   • an unfiltered LIST read of `system_ai_config` answers HTTP 200 with only the rows the session
 *     can see — so under `private` a blind read is byte-identical to "nothing is configured";
 *   • a PRIMARY-KEY read is the only presence oracle, and a row the session cannot see answers 404;
 *   • an authenticated INSERT auto-stamps `user_id` with the writing session's own id
 *     (owner-verified live on a scratch table, 2026-11-17);
 *   • ownership moves by SQL `UPDATE` of `user_id` (same source).
 *
 * EVIDENCE KINDS, labelled per arm because they are not equally strong:
 *   [EXEC]   runs shipped code (ncb/systemAiCredentials.js, and bridge.js's own exported credential
 *            resolver/encryptor) against the fake storage.
 *   [SRC]    reads the shipped source for a property that cannot be executed without live
 *            credentials. Source-verified is never reported as measured.
 *   [GAP]    a fact this repo cannot prove locally. Printed, not passed.
 *
 * The vendor's exact answer to a WRITE against a row hidden by `private` RLS is NOT known here, so
 * the fake models all three candidates (403, 404, acknowledged-noop) and the arm asserts the module
 * fails closed under each rather than assuming one.
 */
import { createRequire } from 'node:module';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const ROOT = path.dirname(fileURLToPath(import.meta.url));

// ── identities. These are public NCB user ids, not credentials. ──────────────────────────────────
const SVC = '0DWBJlKLr8RwzhTQJAbFg0wtLjtrd2bq'; // clubs@bridgemind.app — the relay's privileged account
const ORIGINAL = 'some-other-ncb-account-id';   // who the System AI rows are stamped to today
const PLAYER = '101';
const FOREIGN_PLAYER = '202';

const CFG = 'system_ai_config';
const CRED = 'system_ai_credentials';
const PERSONAL = 'ai_provider_credentials_1770000000';

// ── the relay's key material: ephemeral, generated here, never read from the deployment ──────────
const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
process.env.NODESEND_PRIVATE_KEY_B64 = Buffer.from(privateKey.export({ type: 'pkcs1', format: 'pem' })).toString('base64');
process.env.BRIDGE_API_KEY = 'ownership-gate-bridge-key';
process.env.NCB_PROXY_BASE = 'https://ncb.test.invalid';
process.env.NCB_INSTANCE = '55954_bridgemind';

const results = [];
const gaps = [];
const check = (id, pass, detail = '') => {
  results.push({ id, pass: !!pass, detail });
  console.log(`${pass ? 'PASS' : 'FAIL'}  ${id}${detail ? `   [${String(detail).slice(0, 200)}]` : ''}`);
};
const gap = (id, text) => { gaps.push({ id, text }); console.log(`GAP   ${id}   ${text}`); };

// ── FAKE 1: the personal-credential table, addressed with a CALLER's bearer ──────────────────────
// Owner-aware, so `private` is modelled as the vendor applying `user_id = session_user` itself and
// `shared_readwrite` as the vendor applying nothing at all.
const personal = {
  policy: 'shared_readwrite',
  rows: [],
  calls: [],
  sessions: { 'tok-player': PLAYER, 'tok-foreign': FOREIGN_PLAYER },
  nextId: 500
};
const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
// `buildNcbUrl` appends the Instance parameter to every data call, and the gateway reserves a handful
// of other query names. None is a column, so none may be applied as a row filter.
const RESERVED_QUERY = new Set(['instance', 'key', 'token', 'limit', 'offset', 'order', 'sort', 'page']);

function personalStore(url, init = {}) {
  const { pathname, searchParams } = new URL(url);
  const method = String(init?.method || 'GET').toUpperCase();
  const auth = String(init?.headers?.Authorization || init?.headers?.authorization || '');
  const bearer = auth.replace(/^Bearer\s+/, '');
  const sessionUser = personal.sessions[bearer] ?? null;
  const body = init?.body ? JSON.parse(init.body) : null;
  personal.calls.push({ pathname, full: String(url), method, bearer, body });
  const [, , verb, table, rawId] = pathname.split('/'); // '' 'data' 'read' <table> [id]
  if (verb !== 'read' && verb !== 'create' && verb !== 'update' && verb !== 'delete') return json({ status: 'error', message: 'unknown route' }, 404);
  if (table !== PERSONAL) return json({ status: 'error', message: 'table not allowed' }, 403);
  const canSee = (row) => personal.policy !== 'private' || String(row.user_id) === String(sessionUser);

  if (verb === 'read') {
    let rows = personal.rows.filter(canSee);
    for (const [k, v] of searchParams.entries()) {
      if (RESERVED_QUERY.has(String(k).toLowerCase())) continue;
      rows = rows.filter((r) => String(r[k] ?? '') === String(v));
    }
    return json({ status: 'success', data: rows });
  }
  if (verb === 'create') {
    // The vendor auto-stamps the writer; a body-supplied user_id is recorded so the arm can assert
    // what the RELAY sent, which is the half this repo controls.
    const row = { id: String(personal.nextId++), ...body, user_id: body?.user_id ?? sessionUser };
    personal.rows.push(row);
    return json({ status: 'success', data: { ...row } }, 201);
  }
  const row = personal.rows.find((r) => String(r.id) === String(rawId));
  if (!row || !canSee(row)) return json({ status: 'error', message: 'not found' }, 404);
  if (verb === 'delete') {
    personal.rows = personal.rows.filter((r) => r !== row);
    return json({ status: 'success', data: [] });
  }
  Object.assign(row, body);
  return json({ status: 'success', data: { ...row } });
}

const realFetch = globalThis.fetch;
globalThis.fetch = async (url, init) => {
  const u = String(url);
  if (u.startsWith('https://ncb.test.invalid')) return personalStore(u, init);
  if (typeof realFetch === 'function' && u.startsWith('file:')) return realFetch(u, init);
  throw new Error(`harness refused an unexpected outbound request to ${u}`);
};

// ── the shipped code under test ─────────────────────────────────────────────────────────────────
const bridge = require(path.join(ROOT, 'bridge.js'));
const { createSystemAiCredentials, CATEGORY } = require(path.join(ROOT, 'ncb', 'systemAiCredentials.js'));

// The REAL relay encryptor and the REAL relay decryptor, both from bridge.js's own exports. The
// decryptor is not exported by name, so it is reached the way the chat path reaches it: an inline
// ciphertext and no credential id. `storedValueIsCiphertext` is the same decryptor as a boolean.
const encrypt = (plain) => bridge.encryptProviderApiKeyLocal(plain);
const decryptReal = async (cipher) => bridge.resolveRequestApiKey({}, { encryptedApiKey: cipher });
const realDecryptorAccepts = (cipher) => bridge.storedValueIsCiphertext(cipher);

// ── FAKE 2: the two System AI tables, addressed with the PRIVILEGED account ──────────────────────
function makeSystemStore(seed = {}) {
  const state = {
    policy: seed.policy ?? 'shared_readwrite',
    // What the vendor does to a WRITE against a row the session cannot see. Unknown locally, so it
    // is a knob: 'forbidden' (403), 'notfound' (404), 'noop' (acknowledged, nothing changed).
    hiddenWrite: seed.hiddenWrite ?? 'forbidden',
    configs: (seed.configs ?? []).map((r) => ({ ...r })),
    creds: (seed.creds ?? []).map((r) => ({ ...r })),
    calls: [],
    nextId: seed.nextId ?? 100
  };
  const visible = (row) => state.policy !== 'private' || String(row.user_id) === SVC;
  const ok = (body, httpStatus = 200) => ({ ok: true, body, httpStatus });
  const bad = (reason, httpStatus) => ({ ok: false, reason, httpStatus });
  const table = (name) => (name === CFG ? state.configs : name === CRED ? state.creds : null);

  const account = {
    configured: true,
    state,
    // The migration's own operation, modelled as the SQL UPDATE the owner already verified live:
    // re-stamp `user_id`. Nothing else about a row changes.
    transfer(ids, to = SVC) {
      const wanted = ids.map(String);
      let moved = 0;
      for (const list of [state.configs, state.creds]) {
        for (const row of list) if (wanted.includes(String(row.id))) { row.user_id = to; moved += 1; }
      }
      return moved;
    },
    async request(spec) {
      const method = spec.method ?? 'GET';
      const [verb, name, rawId] = String(spec.path).split('?')[0].split('/');
      const id = rawId === undefined ? null : decodeURIComponent(rawId);
      state.calls.push({ verb, table: name, id, method, body: spec.body ?? null });
      if (spec.group !== 'data') return bad('club_account_route_missing', 404);
      const rows = table(name);
      if (!rows) return bad('club_account_route_missing', 404);

      if (method === 'GET') {
        if (id === null) return ok({ status: 'success', data: rows.filter(visible).map((r) => ({ ...r })) });
        const row = rows.find((r) => String(r.id) === String(id));
        // A row hidden by `private` is not "absent" to the vendor's policy layer, but it is to this
        // session: the primary-key route answers 404, which is the LOUD half of the asymmetry.
        if (!row || !visible(row)) return bad('not_found', 404);
        return ok({ status: 'success', data: { ...row } }); // the PK OBJECT shape, not an array
      }
      if (method === 'POST') {
        const row = { id: String(state.nextId++), ...(spec.body ?? {}), user_id: SVC }; // INSERT auto-stamps
        rows.push(row);
        return ok({ status: 'success', data: { ...row } }, 201);
      }
      const row = rows.find((r) => String(r.id) === String(id));
      if (!row) return bad('not_found', 404);
      if (!visible(row)) {
        if (state.hiddenWrite === 'forbidden') return bad('club_account_forbidden', 403);
        if (state.hiddenWrite === 'notfound') return bad('not_found', 404);
        return ok({ status: 'success', data: { ...row } }); // acknowledged, nothing changed
      }
      if (method === 'DELETE') {
        const i = rows.indexOf(row);
        rows.splice(i, 1);
        return ok({ status: 'success', data: [] });
      }
      Object.assign(row, spec.body ?? {});
      return ok({ status: 'success', data: { ...row } });
    }
  };
  return account;
}

// The sanitized audit sink is captured, not discarded: which repair path the module believes it took
// is a fact this gate asserts rather than infers from the returned category.
const svcFor = (store) => {
  const events = [];
  const svc = createSystemAiCredentials({ account: store, decrypt: (c) => decryptSync(c), event: (name, detail) => events.push({ name, detail }) });
  svc.events = events;
  return svc;
};

/* The module's decryptor is SYNCHRONOUS by contract (`if (!decrypt(stored))`), so the harness cannot
   hand it the async bridge export. It is restated here with the same scheme and the same env-supplied
   key, and CROSS-CHECKED against the real one in arm OWN-3: for every ciphertext this gate stores,
   bridge.js's own `storedValueIsCiphertext` must agree and bridge.js's own decryptor must return the
   same plaintext. A disagreement fails the run. */
const CIPHER_PLAINTEXTS = new Map();
function decryptSync(cipher) {
  const encoded = String(cipher ?? '').trim();
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)) throw new Error('not base64');
  const plain = crypto.privateDecrypt(
    { key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    Buffer.from(encoded, 'base64')
  ).toString('utf8').trim();
  if (!plain) throw new Error('empty');
  return plain;
}
// A key this relay produced, recorded so OWN-3 can cross-check it against the real decryptor.
const seal = (plain) => { const c = encrypt(plain); CIPHER_PLAINTEXTS.set(c, plain); return c; };

const KEY_GAMEPLAY = 'sk-system-gameplay-should-never-be-logged';
const KEY_TUTOR = 'sk-system-tutor-should-never-be-logged';
const KEY_ROTATED = 'sk-system-rotated-should-never-be-logged';
const C_GAMEPLAY = seal(KEY_GAMEPLAY);
const C_TUTOR = seal(KEY_TUTOR);
const C_ROTATED = seal(KEY_ROTATED);
const ALIBABA = 'https://dashscope.aliyuncs.com/compatible-mode/v1';

// The live shape: two configurations referencing credential 19 and 20, plus twelve unreferenced rows.
const liveSeed = (owner = ORIGINAL, policy = 'shared_readwrite') => ({
  policy,
  configs: [
    { id: '1', usage_scope: 'gameplay', enabled: 1, provider: 'alibaba', model: 'qwen3-max', endpoint: ALIBABA, credential_id: '19', parameter_overrides: JSON.stringify({ decisionEngine: 'ai' }), user_id: owner },
    { id: '2', usage_scope: 'tutor', enabled: 1, provider: 'alibaba', model: 'qwen3-flash', endpoint: ALIBABA, credential_id: '20', parameter_overrides: null, user_id: owner }
  ],
  creds: [
    { id: '19', provider: 'alibaba', endpoint: ALIBABA, encrypted_api_key: C_GAMEPLAY, user_id: owner },
    { id: '20', provider: 'alibaba', endpoint: ALIBABA, encrypted_api_key: C_TUTOR, user_id: owner },
    ...Array.from({ length: 12 }, (_, i) => ({
      id: String(21 + i), provider: 'alibaba', endpoint: '', encrypted_api_key: seal(`sk-orphan-${i}`), user_id: owner
    }))
  ],
  nextId: 200
});

const credentialIdsTouched = (store) => [...new Set(
  store.state.calls.filter((c) => c.table === CRED && c.id).map((c) => String(c.id))
)].sort((a, b) => Number(a) - Number(b));

console.log('\n── OWN: is encryption tied to the row owner? ─────────────────────────────────');
{
  // Pre-transfer state: rows stamped to the ORIGINAL owner, policy still shared_readwrite.
  const store = makeSystemStore(liveSeed(ORIGINAL));
  const svc = svcFor(store);
  const before = await svc.resolve('gameplay');
  check('OWN-1 [EXEC] the configuration resolves while its rows are owned by somebody else (today\'s state)',
    before.ok === true && before.apiKey === KEY_GAMEPLAY && before.credentialId === '19',
    `ok=${before.ok} category=${before.category ?? ''} key matches=${before.apiKey === KEY_GAMEPLAY}`);

  // The migration: re-stamp the two configurations and the two credentials they reference.
  const moved = store.transfer(['1', '2', '19', '20']);
  const after = await svc.resolve('gameplay');
  const afterTutor = await svc.resolve('tutor');
  check('OWN-2 [EXEC] after the ownership transfer the SAME ciphertext resolves to the SAME key',
    moved === 4 && after.ok === true && after.apiKey === before.apiKey && after.apiKey === KEY_GAMEPLAY
    && afterTutor.ok === true && afterTutor.apiKey === KEY_TUTOR,
    `rows moved=${moved} gameplay unchanged=${after.apiKey === before.apiKey} tutor ok=${afterTutor.ok}`);

  // The cross-check that makes the restated decryptor admissible: bridge.js's OWN decryptor agrees.
  let realAgrees = true;
  const detail = [];
  for (const [cipher, plain] of CIPHER_PLAINTEXTS) {
    const accepted = realDecryptorAccepts(cipher);
    const got = await decryptReal(cipher).catch(() => null);
    if (!accepted || got !== plain) { realAgrees = false; detail.push(`${plain.slice(0, 12)}:accepted=${accepted},got=${got === plain}`); }
  }
  check('OWN-3 [EXEC] bridge.js\'s OWN decryptor accepts every stored ciphertext and returns the same plaintext — the harness decryptor is not a second scheme',
    realAgrees, detail.join(' ') || `${CIPHER_PLAINTEXTS.size} ciphertexts cross-checked`);

  // The owner column is declared and never consulted: resolution is a function of the ciphertext alone.
  const src = fs.readFileSync(path.join(ROOT, 'ncb', 'systemAiCredentials.js'), 'utf8');
  const ownerRefs = (src.match(/COLUMNS\.credentials\.owner/g) || []).length;
  const userIdRefs = (src.match(/user_id/g) || []).length;
  check('OWN-4 [SRC] the resolver declares the owner column but never reads it — no branch, filter or comparison uses it',
    ownerRefs === 0 && userIdRefs === 1 && /owner: 'user_id'/.test(src),
    `COLUMNS.credentials.owner dereferences=${ownerRefs} user_id occurrences=${userIdRefs} (the column map alone)`);

  // Decryption takes one argument. Proven by the shipped chat-path resolver, not by reading it.
  const plain = await decryptReal(C_GAMEPLAY);
  check('OWN-5 [EXEC] the relay decryptor is called with the ciphertext and nothing else — no row, no owner, no session',
    plain === KEY_GAMEPLAY && /function decryptProviderApiKey\(encryptedApiKey\)/.test(fs.readFileSync(path.join(ROOT, 'bridge.js'), 'utf8'))
    && /key: getNodeSendPrivateKey\(\)/.test(fs.readFileSync(path.join(ROOT, 'bridge.js'), 'utf8')),
    'decryptProviderApiKey(encryptedApiKey) → crypto.privateDecrypt({ key: getNodeSendPrivateKey() })');
}

console.log('\n── BLIND: what private RLS does BEFORE the transfer ──────────────────────────');
{
  // Flip the policy first and leave the rows stamped to the original owner: the migration's worst
  // ordering. The configuration list read goes blind.
  const store = makeSystemStore(liveSeed(ORIGINAL, 'private'));
  const svc = svcFor(store);
  const blind = await svc.resolve('gameplay');
  const neverConfigured = makeSystemStore({ configs: [], creds: [] });
  const empty = await svcFor(neverConfigured).resolve('gameplay');
  check('BLIND-1 [EXEC] a hidden configuration row is config_absent — BYTE-IDENTICAL to an installation that never configured System AI',
    blind.ok === false && blind.category === CATEGORY.CONFIG_ABSENT
    && empty.category === CATEGORY.CONFIG_ABSENT && blind.detail === empty.detail,
    `blind=${blind.category} empty=${empty.category} same detail=${blind.detail === empty.detail}`);

  // The loud half: the configuration is visible, the credential it references is not.
  const half = makeSystemStore(liveSeed(ORIGINAL, 'private'));
  half.transfer(['1', '2']); // configs transferred, credentials NOT
  const loud = await svcFor(half).resolve('gameplay');
  check('BLIND-2 [EXEC] a hidden CREDENTIAL is loud, not silent: credential_absent, which the relay maps to a 503 and never to a fallback',
    loud.ok === false && loud.category === CATEGORY.CREDENTIAL_ABSENT,
    `category=${loud.category}`);
  const bridgeSrc = fs.readFileSync(path.join(ROOT, 'bridge.js'), 'utf8');
  check('BLIND-3 [SRC] that category is mapped to 503 system_ai_credential_missing, and only CONFIG_ABSENT can fall through',
    /\[SYSTEM_AI_CATEGORY\.CREDENTIAL_ABSENT\]: "system_ai_credential_missing"/.test(bridgeSrc)
    && /resolved\.category === SYSTEM_AI_CATEGORY\.CONFIG_ABSENT && !systemAiRequired\(\)/.test(bridgeSrc)
    && /code: "system_ai_required_config_missing"/.test(bridgeSrc),
    'bridge.js: SYSTEM_AI_HTTP + resolveSystemAiAuthority');

  // The blind-window save hazard, executed: a save while the configuration is hidden CREATES a row.
  const saved = await svc.save({ usage: 'gameplay', provider: 'alibaba', model: 'qwen3-max', endpoint: ALIBABA, encryptedApiKey: C_ROTATED });
  const createdConfigs = store.state.configs.filter((r) => r.usage_scope === 'gameplay');
  const restored = makeSystemStore({
    policy: 'shared_readwrite',
    configs: store.state.configs.map((r) => ({ ...r })),
    creds: store.state.creds.map((r) => ({ ...r }))
  });
  const afterRestore = await svcFor(restored).resolve('gameplay');
  check('BLIND-4 [EXEC] a save inside a blind window CREATES a second configuration row, and visibility returning makes the scope ambiguous',
    saved.ok === true && createdConfigs.length === 2 && createdConfigs.some((r) => r.user_id === SVC)
    && afterRestore.ok === false && afterRestore.category === CATEGORY.DUPLICATE_ROWS,
    `gameplay rows after save=${createdConfigs.length} then resolve=${afterRestore.category}`);

  // A credential the account cannot see is not "unwritable" — it is ABSENT, because the only presence
  // oracle is the primary-key route and that answers 404. So `save()` never issues a write against a
  // hidden row at all: it reads the reference as dangling and repairs it by creating a new one. The
  // vendor's answer to a hidden write therefore cannot be observed from this path, and the hazard is
  // a silent re-creation rather than a refusal. Modelled under all three candidate answers to show the
  // outcome does not depend on which one the vendor gives.
  const partial = [];
  for (const hiddenWrite of ['forbidden', 'notfound', 'noop']) {
    const s = makeSystemStore({ ...liveSeed(ORIGINAL, 'private'), hiddenWrite });
    s.transfer(['1', '2']); // configurations moved, credentials deliberately left behind
    const svc = svcFor(s);
    const r = await svc.save({ usage: 'gameplay', provider: 'alibaba', model: 'qwen3-max', endpoint: ALIBABA, encryptedApiKey: C_ROTATED });
    const abandoned = s.state.creds.find((c) => c.id === '19');
    const fresh = s.state.creds.find((c) => String(c.id) === String(r.credentialId));
    const writesToHidden = s.state.calls.filter((c) => c.table === CRED && c.method === 'PUT' && String(c.id) === '19');
    partial.push({
      hiddenWrite, ok: r.ok === true, newId: r.credentialId, repointed: r.ok && r.credentialId !== '19',
      orphanUntouched: abandoned?.encrypted_api_key === C_GAMEPLAY && abandoned?.user_id === ORIGINAL,
      newOwnedBySvc: fresh?.user_id === SVC,
      dangling: svc.events.some((e) => e.name === 'system_ai_credential_reference_dangling'),
      writesToHidden: writesToHidden.length
    });
  }
  check('BLIND-5 [EXEC] a save with the configurations transferred but the CREDENTIAL left behind silently ABANDONS that row and creates a new one — identical under all three candidate vendor answers',
    partial.length === 3 && partial.every((p) => p.ok && p.repointed && p.orphanUntouched && p.newOwnedBySvc && p.dangling && p.writesToHidden === 0),
    partial.map((p) => `${p.hiddenWrite}:new=${p.newId},abandoned=${p.orphanUntouched}`).join(' '));
  gap('BLIND-5-GAP', 'no write is ever attempted against a row hidden by private RLS on this path, so the vendor\'s exact answer to one is unobservable here and moot for save(); the real consequence is that a half-transferred state is "repaired" by orphaning the old credential');

  // The other half: a save with NO key cannot create anything, so the dangling reference survives and
  // USE stays loud instead of silently re-billing.
  const noKey = makeSystemStore(liveSeed(ORIGINAL, 'private'));
  noKey.transfer(['1', '2']);
  const noKeySvc = svcFor(noKey);
  const noKeySave = await noKeySvc.save({ usage: 'gameplay', model: 'qwen3-max' });
  const noKeyUse = await noKeySvc.resolve('gameplay');
  check('BLIND-6 [EXEC] a key-less save in the same half-transferred state preserves the reference and leaves USE loud (credential_absent), never a fallback',
    noKeySave.ok === true && noKeySave.credentialPreserved === true && noKeySave.credentialId === '19'
    && noKeyUse.ok === false && noKeyUse.category === CATEGORY.CREDENTIAL_ABSENT
    && noKey.state.creds.length === 14,
    `save preserved=${noKeySave.credentialPreserved} then resolve=${noKeyUse.category}`);
}

console.log('\n── XFER: after the transfer, with private RLS on ─────────────────────────────');
{
  const store = makeSystemStore(liveSeed(ORIGINAL, 'private'));
  store.transfer(['1', '2', '19', '20']); // configurations first-or-together with their credentials
  const svc = svcFor(store);

  const gameplay = await svc.resolve('gameplay');
  const tutor = await svc.resolve('tutor');
  check('XFER-1 [EXEC] USE resolves both scopes under private RLS once the rows are the service account\'s',
    gameplay.ok === true && gameplay.apiKey === KEY_GAMEPLAY && gameplay.endpoint === ALIBABA
    && tutor.ok === true && tutor.apiKey === KEY_TUTOR,
    `gameplay=${gameplay.ok}/${gameplay.category ?? ''} tutor=${tutor.ok}/${tutor.category ?? ''}`);

  const described = await svc.describe('gameplay');
  const serialized = JSON.stringify(described);
  check('XFER-2 [EXEC] the admin READ works under private RLS and still carries no key material in either direction',
    described.ok === true && described.configured === true && described.credential?.state === CATEGORY.OK
    && described.credential?.id === '19' && !serialized.includes(KEY_GAMEPLAY) && !serialized.includes(C_GAMEPLAY),
    `state=${described.credential?.state} bytes=${described.credential?.keyBytes} plaintext absent=${!serialized.includes(KEY_GAMEPLAY)}`);

  const status = await svc.publicStatus('gameplay');
  const statusJson = JSON.stringify(status);
  check('XFER-3 [EXEC] the player-facing status route works under private RLS and names no credential',
    status.ok === true && status.available === true && status.configured === true
    && !statusJson.includes('19') && !statusJson.includes('credential'),
    `available=${status.available} decisionEngine=${status.decisionEngine}`);

  // TEST is resolve() plus the endpoint decision — the same resolve() USE calls.
  const testPath = await svc.resolve('gameplay');
  check('XFER-4 [EXEC] TEST resolves through the identical call USE makes, so a passing test cannot prove a route USE would not take',
    testPath.ok === true && testPath.provider === gameplay.provider && testPath.model === gameplay.model
    && testPath.endpoint === gameplay.endpoint && testPath.apiKey === gameplay.apiKey,
    `provider=${testPath.provider} model=${testPath.model} endpoint=${testPath.endpoint.slice(0, 34)}`);
  check('XFER-5 [SRC] TEST and USE share one endpoint decision, and a blank Alibaba endpoint is refused before any provider call',
    /const endpointDecision = systemAiEndpointDecision\(resolved\.provider, resolved\.endpoint\)/.test(fs.readFileSync(path.join(ROOT, 'bridge.js'), 'utf8'))
    && /const endpoint = systemAiEndpointDecision\(resolved\.provider, resolved\.endpoint\)/.test(fs.readFileSync(path.join(ROOT, 'bridge.js'), 'utf8')),
    'systemAiEndpointDecision called on both paths');

  // In-place rotation under private RLS: same row id, no new credential row, ownership unchanged.
  const credsBefore = store.state.creds.length;
  const rotated = await svc.save({ usage: 'gameplay', model: 'qwen3-max', encryptedApiKey: C_ROTATED });
  const row19 = store.state.creds.find((r) => r.id === '19');
  check('XFER-6 [EXEC] SAVE rotates in place under private RLS: same credential id, no new row, config id unchanged',
    rotated.ok === true && rotated.credentialRotated === true && rotated.credentialId === '19'
    && store.state.creds.length === credsBefore && row19.encrypted_api_key === C_ROTATED
    && store.state.configs.filter((r) => r.usage_scope === 'gameplay').length === 1,
    `credentialId=${rotated.credentialId} rows=${credsBefore}->${store.state.creds.length}`);

  const putBodies = store.state.calls.filter((c) => c.method === 'PUT' && c.body).map((c) => c.body);
  const postBodies = store.state.calls.filter((c) => c.method === 'POST' && c.body).map((c) => c.body);
  check('XFER-7 [EXEC] no write this module makes carries user_id, so a save can neither claim nor lose ownership',
    [...putBodies, ...postBodies].length > 0 && [...putBodies, ...postBodies].every((b) => !('user_id' in b)),
    `${putBodies.length} PUT + ${postBodies.length} POST bodies, none naming user_id`);

  // A dangling reference is repaired by ONE create, which the vendor stamps to the writer.
  const dangling = makeSystemStore({
    policy: 'private',
    configs: [{ id: '1', usage_scope: 'gameplay', enabled: 1, provider: 'alibaba', model: 'qwen3-max', endpoint: ALIBABA, credential_id: '999', parameter_overrides: null, user_id: SVC }],
    creds: [],
    nextId: 300
  });
  const repaired = await svcFor(dangling).save({ usage: 'gameplay', encryptedApiKey: C_ROTATED });
  const created = dangling.state.creds.find((r) => String(r.id) === String(repaired.credentialId));
  check('XFER-8 [EXEC] a repaired reference is created already owned by the service account, so ownership does not drift back after the migration',
    repaired.ok === true && created?.user_id === SVC && dangling.state.configs[0].credential_id === String(repaired.credentialId),
    `new credential ${repaired.credentialId} owner=${created?.user_id === SVC ? 'service account' : created?.user_id}`);
}

console.log('\n── ORPHAN: are the other twelve credential rows required? ────────────────────');
{
  const store = makeSystemStore(liveSeed(ORIGINAL, 'private'));
  store.transfer(['1', '2', '19', '20']);
  const svc = svcFor(store);
  await svc.resolve('gameplay'); await svc.resolve('tutor');
  await svc.describe('gameplay'); await svc.describe('tutor');
  await svc.publicStatus('gameplay'); await svc.publicStatus('tutor');
  await svc.save({ usage: 'tutor', model: 'qwen3-flash', encryptedApiKey: C_ROTATED });
  const touched = credentialIdsTouched(store);
  const listReads = store.state.calls.filter((c) => c.table === CRED && c.id === null);
  check('ORPHAN-1 [EXEC] across resolve/describe/publicStatus/save for BOTH scopes the only credential ids ever addressed are the two referenced ones',
    touched.join(',') === '19,20', `ids touched=[${touched.join(',')}]`);
  check('ORPHAN-2 [EXEC] the credential table is never LISTED — every read is by primary key, so an unreferenced row is not even observable to this code',
    listReads.length === 0, `${store.state.calls.filter((c) => c.table === CRED).length} credential calls, ${listReads.length} of them list reads`);

  // Every source file this repo ships, scanned for the table name.
  //
  // READER UNIVERSE = CODE FILES ONLY, and the reason is the arm's own wording. It claims the only
  // shipped files with a CODE reference are the resolver and the gateway prohibition. A markdown
  // document is neither shipped nor capable of issuing a read, so counting it as a reader makes the
  // arm fail on prose — in this repo's own tree, where three tracked proposals in docs/ name the
  // table, and in any review tree that adds a report. That measures documentation volume, not access
  // paths, and it is a false positive, not a finding.
  //
  // The narrowing is deliberately the WALK ONLY. `.js`, `.mjs`, `.cjs`, `.json`, `Dockerfile` and
  // `.env.example` all stay in the universe, because a config or a container file CAN name a table
  // and be read by something at runtime. Only `.md` leaves it. Every assertion below is untouched, so
  // a new code path to the table still reddens this arm, and the docs are reported rather than
  // silently dropped — an exclusion a reader cannot see is how a blind spot is built.
  const skip = new Set(['node_modules', '.git', '.qwen']);
  const files = [];
  (function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory()) { if (!skip.has(entry.name)) walk(path.join(dir, entry.name)); continue; }
      if (/\.(js|mjs|cjs|json|example)$/.test(entry.name) || entry.name === 'Dockerfile') files.push(path.join(dir, entry.name));
    }
  })(ROOT);
  const namesTable = (f) => fs.readFileSync(f, 'utf8').includes('system_ai_credentials');
  const readers = files.filter((f) => namesTable(f) && !/verify-|\.env\.example|REPORT/.test(path.basename(f)))
    .map((f) => path.relative(ROOT, f).replace(/\\/g, '/'));
  // Informational: documentation that names the table. Printed, never asserted.
  const docMentions = [];
  (function walkDocs(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) { if (!skip.has(entry.name)) walkDocs(full); continue; }
      if (/\.md$/i.test(entry.name) && namesTable(full)) docMentions.push(path.relative(ROOT, full).replace(/\\/g, '/'));
    }
  })(ROOT);
  // bridge.js names the table in prose only. A reference on a CODE line would be a path to the table,
  // and that is the distinction this arm exists to make: prose about a table cannot read a row of it.
  // Decided per line, because a backtick inside a comment is prose and a quoted regex would call it code.
  const codeLinesNaming = (file) => fs.readFileSync(file, 'utf8').split(/\r?\n/)
    .map((line, i) => ({ line, n: i + 1 }))
    .filter(({ line }) => line.includes('system_ai_credentials'))
    .filter(({ line }) => !/^\s*(\/\/|\*|\/\*)/.test(line));
  const bridgeProse = codeLinesNaming(path.join(ROOT, 'bridge.js'));
  const resolverCode = codeLinesNaming(path.join(ROOT, 'ncb', 'systemAiCredentials.js')).length;
  const gatewayCode = codeLinesNaming(path.join(ROOT, 'ncb', 'gateway.js')).length;
  check('ORPHAN-3 [SRC] the only shipped files with a CODE reference to the credential table are the resolver and the gateway prohibition; every bridge.js mention is a comment line',
    readers.length === 3 && readers.includes('ncb/systemAiCredentials.js') && readers.includes('ncb/gateway.js')
    && readers.includes('bridge.js') && bridgeProse.length === 0 && resolverCode > 0 && gatewayCode > 0,
    `code readers=[${readers.join(',')}] (docs naming the table are outside the reader universe and are NOT counted: ${docMentions.length} — ${docMentions.join(',') || 'none'}) | bridge.js code lines=${bridgeProse.length} (lines ${bridgeProse.map((b) => b.n).join(',') || 'none'}) resolver=${resolverCode} gateway=${gatewayCode}`);
  /* ORPHAN-4 — rewritten from a SPELLING PIN to an EXECUTED INVARIANT.
   *
   * What this arm used to be, verbatim, and why it was wrong:
   *
   *   /const CREDENTIAL_TABLES = \['system_ai_credentials'\]/
   *   /NEVER_THROUGH_THE_GATEWAY = \[\.\.\.AUTHORITY_TABLES, \.\.\.TOURNAMENT_TABLES,
   *      \.\.\.SERVER_ONLY_TABLES, \.\.\.CREDENTIAL_TABLES\]/
   *
   * That asserts HOW the block set is assembled: those four spreads, in that order, with nothing added.
   * It therefore reddens on a correct edit — which is exactly what happened on this tree. The personal-PBN
   * parent legitimately inserted `...PERSONAL_TABLES` between TOURNAMENT and SERVER_ONLY, while the
   * property this arm exists to hold (the credential table is unreachable from a browser) still held. An
   * arm that fails because somebody protected MORE than it had memorised teaches the next operator to
   * edit the arm, and that is how a security gate decays into a diff sensor.
   *
   * What is asserted now — three parts, each one separately falseable, and each demonstrated false by a
   * planted removal (matrix in reports/h9-int-ns/ORPHAN-4.md):
   *
   *   (a) MEMBERSHIP, as data. Every protected table — the gateway's five declared groups PLUS a floor
   *       stated here as a set (the inventory this cycle made protected, including the credential table
   *       and the personal family) — must be a MEMBER of NEVER_THROUGH_THE_GATEWAY, tested through the
   *       shipped predicate isBlockedName(NEVER_THROUGH_THE_GATEWAY, t); the assembly must also be a
   *       SUPERSET of the union of those groups. Set semantics, so array position never matters, a future
   *       protected group is covered automatically, and the failure names the specific missing table and
   *       the group that lost it instead of failing opaquely. The floor is what keeps this non-tautological:
   *       without it the required set IS the assembly and "every required table is blocked" degenerates to
   *       "every blocked table is blocked".
   *   (b) EXECUTED REFUSAL — the load-bearing part. The real relay is booted with an allowlist that
   *       NAMES every protected table (the worst-case deployment: configuration already got it wrong, so
   *       only the block set stands between the browser and the row) and each protected name is probed on
   *       every shape the relay serves — list read, read-by-id, create, update, delete, and the anonymous
   *       /ncb/public-data read. Each must be REFUSED *and* must never appear in the upstream call
   *       ledger. The ledger is what makes this strictly stronger than the regex it replaces: the regex
   *       stayed green by construction while a route forwarded a row. A positive control on the same
   *       instrument (an unprotected table must answer 200 AND reach storage) is required, so a refusal
   *       is never mistaken for a dead harness.
   *   (c) NOT REACHABLE BY DEFAULT. No protected name may sit in DEFAULT_TABLES — the list the relay
   *       serves when the deployment sets no allowlist at all, which is the exact shape of the tournament
   *       hole documented above — nor in PUBLIC_TABLES, the anonymous family.
   *
   * The old `const CREDENTIAL_TABLES = ['system_ai_credentials']` literal is not carried over because it
   * is REDUNDANT, not because it was dropped: (a) demands the name in the assembly through the group that
   * declares it, and (b) proves the refusal over the shipped routes whatever that group is called. The
   * original requirement survives in full — credential blocked on every verb, no client path reaching it —
   * and the personal family is now covered by this arm too, not only by PERSONAL-6's looser pin.
   *
   * NOTE ON SOURCES, reported upstream rather than worked around by editing product code: at a166477 the
   * gateway exports AUTHORITY_TABLES, TOURNAMENT_TABLES and PERSONAL_TABLES as data but NOT
   * SERVER_ONLY_TABLES, CREDENTIAL_TABLES or PUBLIC_TABLES. Those three are therefore read as NAME SETS
   * out of their declarations by declaredNames() below — content, not spelling: order-independent,
   * addition-tolerant, and fail-closed, since a declaration that cannot be found throws and the arm
   * reports FAIL instead of quietly shrinking the required set. Exporting them, as the other three
   * already are, is the upstream change that would make this arm purely data-driven.
   */
  {
    // The gateway loaded as a module, so the arm runs the SHIPPED predicate rather than describing it.
    const gwMod = require(path.join(ROOT, 'ncb', 'gateway.js'));
    const GATE_SEAL_KEY = 'orphan4-harness-seal-key-not-a-real-secret-48ch';
    const GATE_ORIGIN = 'https://gate.test.invalid';
    const PROBE_ID = '7';
    const gwSrc = fs.readFileSync(path.join(ROOT, 'ncb', 'gateway.js'), 'utf8');

    /**
     * Every quoted name inside an array declaration, as a set. Deliberately NOT a literal match on the
     * declaration: reordering the spreads and adding a further protected group both keep working, while
     * deleting a name from a group takes it out of what (a) demands be blocked. Comments are dropped
     * first so prose cannot contribute a name. Fail-closed when the group cannot be found.
     */
    const declaredNames = (varName) => {
      const at = new RegExp(`^const ${varName} = \\[`, 'm').exec(gwSrc);
      if (!at) throw new Error(`gateway.js no longer declares ${varName} as an array — the protected set is unauditable`);
      const open = gwSrc.indexOf('[', at.index);
      let depth = 0; let end = -1;
      for (let i = open; i < gwSrc.length; i++) {
        if (gwSrc[i] === '[') depth += 1;
        else if (gwSrc[i] === ']' && (depth -= 1) === 0) { end = i; break; }
      }
      if (end < 0) throw new Error(`unterminated ${varName} declaration in gateway.js`);
      const body = gwSrc.slice(open + 1, end).split(/\r?\n/).filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join('\n');
      const names = [...new Set([...body.matchAll(/'([A-Za-z0-9_]+)'/g)].map((m) => m[1]))];
      if (!names.length) throw new Error(`${varName} declares no names`);
      return names;
    };

    let o4 = { ok: false, detail: '' };
    try {
      const express = require('express');
      const { createSessionSeal } = require(path.join(ROOT, 'ncb', 'sessionSeal.js'));
      const personalNames = require(path.join(ROOT, 'ncb', 'personalTables.js')).PERSONAL_TABLES;
      if (!Array.isArray(personalNames) || !personalNames.includes('personal_collections')) {
        throw new Error('ncb/personalTables.js no longer names the personal family');
      }
      // Three groups arrive as exported data; two are read from their declarations (see the note above).
      const EXPORTED = ['AUTHORITY_TABLES', 'TOURNAMENT_TABLES', 'PERSONAL_TABLES'];
      const FROM_SOURCE = ['SERVER_ONLY_TABLES', 'CREDENTIAL_TABLES'];
      const missingExport = EXPORTED.filter((g) => !Array.isArray(gwMod[g]) || !gwMod[g].length);
      if (missingExport.length) throw new Error(`gateway no longer exports group(s) as data: ${missingExport.join(', ')}`);
      if (typeof gwMod.isBlockedName !== 'function') throw new Error('isBlockedName is no longer exported');
      if (!Array.isArray(gwMod.NEVER_THROUGH_THE_GATEWAY)) throw new Error('NEVER_THROUGH_THE_GATEWAY is not an array');
      const groupNames = Object.fromEntries([
        ...EXPORTED.map((g) => [g, gwMod[g]]),
        ...FROM_SOURCE.map((g) => [g, declaredNames(g)])
      ]);
      const blocked = gwMod.NEVER_THROUGH_THE_GATEWAY;

      /* (a) the required set — a MINIMUM floor plus the gateway's dynamic groups.
       *
       * PROTECTED_NAMES_AT_ISSUE is the inventory this cycle made protected, stated as a SET: adding a
       * name to a group, reordering the spreads, or introducing a sixth family all keep passing, because
       * nothing here compares the assembly against a fixed spelling or a fixed length. What it does
       * refuse is a protected name going MISSING — and it has to be stated here rather than read from the
       * gateway, because the gateway is the thing under test. Without a floor the required set equals the
       * assembly, "is every required table blocked" degenerates to "is every blocked table blocked", and
       * the arm cannot be false; plant F in reports/h9-int-ns/ORPHAN-4.md demonstrated exactly that hole
       * before this list was widened to the full inventory (renaming a name inside a group declaration
       * moved it out of the required set and the arm stayed green). A legitimate rename of a protected
       * table therefore reddens this arm and that is the intended cost: a protected table that changes
       * name is precisely when a human must look at the block set. Same convention, same reasoning, as
       * verify-ncb-gateway.mjs's TOURNAMENT_NAMES_AT_ISSUE / PERSONAL_NAMES_AT_ISSUE.
       */
      const PROTECTED_NAMES_AT_ISSUE = [
        // club authority (AUTHORITY_TABLES)
        'system_admins', 'clubs', 'club_memberships', 'club_board_collections', 'club_collection_boards',
        // tournaments (TOURNAMENT_TABLES)
        'tournaments', 'tournament_boards', 'tournament_attempts',
        // personal PBN library (ncb/personalTables.js)
        'personal_collections', 'personal_boards', 'personal_board_plays',
        // server-only ledgers and the player credential store (SERVER_ONLY_TABLES)
        'ai_quota_usage', 'ai_quota_config', 'ai_quota_user_override', 'ai_quota_reservation',
        'ai_provider_credentials_1770000000', 'invitation_reservations',
        // the System AI credential table this whole gate exists to protect (CREDENTIAL_TABLES)
        CRED
      ];
      const REQUIRED = [...new Set([...PROTECTED_NAMES_AT_ISSUE, ...personalNames, ...Object.values(groupNames).flat()])];
      const notBlocked = REQUIRED.filter((t) => !gwMod.isBlockedName(blocked, t));
      // Which group lost it — the diagnostic the old literal never gave.
      const droppedGroups = Object.entries(groupNames)
        .filter(([, names]) => names.some((n) => notBlocked.includes(n)))
        .map(([g, names]) => `${g}:${names.filter((n) => notBlocked.includes(n)).join('|')}`);

      // (c) the two lists that would make a protected name servable without anybody configuring it.
      const inDefaults = gwMod.DEFAULT_TABLES.filter((t) => REQUIRED.includes(t));
      const inPublic = declaredNames('PUBLIC_TABLES').filter((t) => REQUIRED.includes(t));

      // (b) boot the real relay against a recording upstream. Nothing here reaches the network:
      // fetchImpl is the ledger, and guestRead is the anonymous family's own transport.
      const ledger = [];
      const hitLedger = (entry, table) => {
        let p = entry.url;
        try { p = decodeURIComponent(new URL(entry.url).pathname); } catch { /* fixture path, not a URL */ }
        return p.split('/').includes(table);
      };
      const fakeUpstream = async (url, init = {}) => {
        ledger.push({ method: String(init.method || 'GET'), url: String(url) });
        return new Response(JSON.stringify({ status: 'success', data: [{ id: PROBE_ID, user_id: PLAYER }] }),
          { status: 200, headers: { 'content-type': 'application/json' } });
      };
      const mountEnv = {
        ...process.env,
        NCB_SESSION_SEAL_KEY: GATE_SEAL_KEY,
        NCB_GATEWAY_ALLOWED_ORIGINS: GATE_ORIGIN,
        // THE WORST-CASE DEPLOYMENT: an operator who named every protected table in the allowlist.
        NCB_TABLE_ALLOWLIST: [...REQUIRED, 'user_settings'].join(','),
        AI_QUOTA_RESERVATION_TABLE: 'ai_quota_reservation'
      };
      const mounted = gwMod.buildNcbGateway({
        env: mountEnv,
        fetchImpl: fakeUpstream,
        guestRead: async ({ table }) => {
          ledger.push({ method: 'GUEST', url: `/guest-read/${table}` });
          return { ok: true, rows: [{ id: PROBE_ID, code: 'GATE-PROBE' }] };
        }
      });
      if (!mounted.configured) throw new Error(`relay mount came up unconfigured: ${mounted.reason}`);
      const o4App = express();
      o4App.use(express.json());
      o4App.use(mounted.router);
      const o4Server = o4App.listen(0, '127.0.0.1');
      await new Promise((r) => o4Server.once('listening', r));
      const BASE = `http://127.0.0.1:${o4Server.address().port}`;
      const handle = createSessionSeal({ env: mountEnv }).seal({
        cookie: 'gate-fixture-cookie=1', userId: PLAYER,
        instance: String(mountEnv.NCB_INSTANCE || ''), email: 'gate@poc.invalid'
      });
      const ask = async (method, route) => {
        const res = await realFetch(`${BASE}${route}`, {
          method,
          headers: { Origin: GATE_ORIGIN, 'Content-Type': 'application/json', Authorization: `Bearer ${handle}` },
          ...(method === 'GET' ? {} : { body: '{}' })
        });
        const text = await res.text();
        let parsed = null; try { parsed = JSON.parse(text); } catch { /* not json */ }
        return { status: res.status, error: parsed?.error ?? null };
      };
      const shapes = (t) => [
        ['GET', `/ncb/data/read/${t}?limit=1`, 'list'],
        ['GET', `/ncb/data/read/${t}/${PROBE_ID}`, 'read-by-id'],
        ['POST', `/ncb/data/create/${t}`, 'create'],
        ['PUT', `/ncb/data/update/${t}/${PROBE_ID}`, 'update'],
        ['DELETE', `/ncb/data/delete/${t}/${PROBE_ID}`, 'delete'],
        ['GET', `/ncb/public-data/read/${t}?id=${PROBE_ID}`, 'public-read']
      ];
      const leaks = [];
      const trace = [];
      for (const table of REQUIRED) {
        for (const [method, route, verb] of shapes(table)) {
          const before = ledger.length;
          const r = await ask(method, route);
          const forwarded = ledger.slice(before).filter((e) => hitLedger(e, table));
          trace.push(`${table}/${verb}=${r.status}/${r.error}`);
          // It is a refusal only if it is BOTH: refused at the relay and never handed to storage.
          if (r.status < 400 || forwarded.length) leaks.push(`${table}/${verb}=${r.status}${forwarded.length ? '/FORWARDED' : ''}`);
        }
      }
      // POSITIVE CONTROL on the same instrument: an unprotected table must be SERVED and must REACH
      // upstream, or every 403 above is a dead harness rather than a block.
      const ctrlBefore = ledger.length;
      const ctrl = await ask('GET', '/ncb/data/read/user_settings?limit=1');
      const control = ctrl.status === 200 && ledger.length > ctrlBefore;
      await new Promise((r) => o4Server.close(r));

      const credTrace = trace.filter((t) => t.startsWith(`${CRED}/`))
        .map((t) => `${t.slice(CRED.length + 1).split('=')[0]}=${t.split('=')[1]}`);
      o4 = {
        ok: notBlocked.length === 0 && inDefaults.length === 0 && inPublic.length === 0 && leaks.length === 0 && control,
        detail: `probes=${REQUIRED.length * 6} (${REQUIRED.length} protected x 6 verbs) leaks=${leaks.length}`
          + ` [${leaks.slice(0, 4).join(' ') || 'none'}]`
          + ` assemblyMissing=[${notBlocked.join(',') || 'none'}] droppedGroups=[${droppedGroups.join(',') || 'none'}]`
          + ` credential=[${credTrace.join(' ')}] control=${ctrl.status}/live=${control}`
          + ` groups=[${Object.keys(groupNames).map((g) => `${g[0]}${groupNames[g].length}`).join(',')}] protected=${REQUIRED.length}`
          + ` inDEFAULT=[${inDefaults.join(',') || 'none'}] inPUBLIC=[${inPublic.join(',') || 'none'}]`
      };
    } catch (err) {
      o4 = { ok: false, detail: `ORPHAN-4 harness failed closed rather than passing: ${String(err?.message ?? err).slice(0, 170)}` };
    }
    check('ORPHAN-4 [EXEC+SRC] the browser gateway refuses every protected table (credential, authority, tournament, personal, server-only) on EVERY verb, so no client path can reach an unreferenced row',
      o4.ok, o4.detail);
  }
  gap('ORPHAN-GAP', 'nothing in THIS repo requires the other 12 rows; whether a consumer outside it (an n8n flow, a report, a direct vendor session) reads them is not provable locally — verify by live query before any DELETE, and note that private RLS does not require deleting them');
}

console.log('\n── ADMIN: does anything depend on the original owner\'s session? ──────────────');
{
  const bridgeSrc = fs.readFileSync(path.join(ROOT, 'bridge.js'), 'utf8');
  const routes = [
    ['app.get("/ai/system-status", requireBridgeSession,', false],
    ['app.get("/ai/system-config", requireBridgeSession, requireBridgeAdmin,', true],
    ['app.put("/ai/system-config", requireBridgeSession, requireBridgeAdmin,', true],
    ['app.post("/ai/system-credentials/test", requireBridgeSession, requireBridgeAdmin,', true]
  ];
  check('ADMIN-1 [SRC] all four System AI routes are session-guarded, and the three administrative ones are role-guarded as well',
    routes.every(([needle]) => bridgeSrc.includes(needle)),
    routes.map(([n]) => n.split('"')[1]).join(', '));
  check('ADMIN-2 [SRC] the admin test is the SESSION ROLE, not ownership of any row — isBridgeAdminRole(req.bridgeUser?.role)',
    /function requireBridgeAdmin\(req, res, next\) \{[\s\S]{0,120}isBridgeAdminRole\(req\.bridgeUser\?\.role\)/.test(bridgeSrc),
    'no table read participates in the authorization decision');
  check('ADMIN-3 [SRC] storage access is the privileged account client only; the caller\'s bearer is never an argument to the resolver',
    /createSystemAiCredentials\(\{\s*account: clubMount\.account,\s*decrypt: decryptProviderApiKey,\s*event: safeEvent\s*\}\)/.test(bridgeSrc)
    && !/createSystemAiCredentials\(\{[^}]*req/.test(bridgeSrc),
    'createSystemAiCredentials({ account, decrypt, event })');

  // Executed: the fake account records every call it is handed. None carries an authorization value,
  // because the module's call spec has no header field at all.
  const store = makeSystemStore(liveSeed(SVC, 'private'));
  const svc = svcFor(store);
  await svc.resolve('gameplay'); await svc.describe('tutor'); await svc.publicStatus('gameplay');
  const withAuth = store.state.calls.filter((c) => 'authorization' in c || 'headers' in c || 'bearer' in c);
  check('ADMIN-4 [EXEC] the resolver\'s storage calls carry no header and no bearer — there is no channel through which a caller identity could reach these tables',
    store.state.calls.length > 0 && withAuth.length === 0,
    `${store.state.calls.length} calls, ${withAuth.length} carrying an auth field`);
  check('ADMIN-5 [SRC] with no privileged channel the routes answer a named 503 rather than falling back to any other identity',
    /if \(!clubMount\.account \|\| clubMount\.account\.configured !== true\) return null;/.test(bridgeSrc)
    && /error: "system_ai_channel_unavailable"/.test(bridgeSrc),
    'getSystemAi() → null → systemAiUnavailable()');
  check('ADMIN-6 [SRC] the privileged account proves its own identity from the SESSION, and drops the token on a mismatch',
    (() => { const s = fs.readFileSync(path.join(ROOT, 'clubs', 'ncbAccountClient.js'), 'utf8');
      return /reason: 'club_account_identity_mismatch'/.test(s) && /token = '';/.test(s) && /CLUB_NCB_EXPECTED_USER_ID|expectedUserId/.test(s); })(),
    'verifySessionIdentity() compares get-session user.id to the configured expected id');
}

console.log('\n── CACHE: what has to be invalidated or refreshed ────────────────────────────');
{
  const store = makeSystemStore(liveSeed(SVC, 'private'));
  const svc = svcFor(store);
  await svc.resolve('gameplay');
  const readsAfterOne = store.state.calls.filter((c) => c.table === CFG && c.method === 'GET').length;
  await svc.resolve('gameplay');
  const readsAfterTwo = store.state.calls.filter((c) => c.table === CFG && c.method === 'GET').length;
  check('CACHE-1 [EXEC] there is NO row cache: two resolutions issue two configuration reads, so a transfer is visible on the next request without a restart',
    readsAfterOne === 1 && readsAfterTwo === 2, `config reads: ${readsAfterOne} then ${readsAfterTwo}`);

  const bridgeSrc = fs.readFileSync(path.join(ROOT, 'bridge.js'), 'utf8');
  check('CACHE-2 [SRC] the only System AI process state is the connection-test ledger, and a SAVE clears it for that scope',
    /const systemAiTestLedger = new Map\(\);/.test(bridgeSrc)
    && /systemAiTestLedger\.delete\(usage\);/.test(bridgeSrc)
    && /if \(systemAiService\) return systemAiService;/.test(bridgeSrc),
    'systemAiService memoizes the SERVICE object, never a row');
  check('CACHE-3 [SRC] an ownership change does NOT clear that ledger, so a pre-migration "Connection tested" stamp survives it — one Test click after the transfer re-proves it',
    !/systemAiTestLedger\.(clear|delete)\([^)]*(owner|user_id|transfer)/.test(bridgeSrc)
    && /status: "not_tested", detail: "no connection test has run in this process"/.test(bridgeSrc),
    'the ledger is cleared only by PUT /ai/system-config and by a process restart');
  check('CACHE-4 [SRC] the 45s ai_source cache is about user_settings, not these two tables, and needs no invalidation for this migration',
    /const AI_SOURCE_CACHE_TTL_MS = 45000;/.test(bridgeSrc)
    && /\`\/data\/read\/\$\{USER_SETTINGS_TABLE\}/.test(bridgeSrc)
    && /function resetAiSourceCache\(userId\)/.test(bridgeSrc),
    'resolveUserAiSource reads user_settings only');
  check('CACHE-5 [SRC] the privileged account holds a TOKEN, renewed on 401 with a 15s cooldown — an ownership change does not invalidate it and no re-sign-in is required',
    (() => { const s = fs.readFileSync(path.join(ROOT, 'clubs', 'ncbAccountClient.js'), 'utf8');
      return /const RENEWAL_COOLDOWN_MS = 15000;/.test(s) && /if \(token\) return Promise\.resolve\(\{ ok: true \}\);/.test(s); })(),
    'ensureSession() reuses the live token; only a 401 or an identity mismatch drops it');
}

console.log('\n── PERSONAL: can player credentials be restricted to owner-only? ─────────────');
{
  const ownCipher = encrypt('sk-player-own-should-never-be-logged');
  const foreignCipher = encrypt('sk-player-foreign-should-never-be-logged');
  const seedPersonal = () => {
    personal.rows = [
      { id: '1', user_id: PLAYER, usage: 'gameplay', provider: 'alibaba', model: 'qwen3-flash', endpoint: ALIBABA, encrypted_api_key: ownCipher, updated_at: null },
      { id: '2', user_id: FOREIGN_PLAYER, usage: 'gameplay', provider: 'alibaba', model: 'qwen3-flash', endpoint: ALIBABA, encrypted_api_key: foreignCipher, updated_at: null }
    ];
    personal.calls = [];
  };
  const reqFor = (tok, id) => ({
    bridgeUser: { id, role: 'user', email: '' },
    get: (h) => (String(h).toLowerCase() === 'authorization' ? `Bearer ${tok}` : '')
  });
  const statusOf = (e) => Number(e?.status ?? 0);

  const outcomes = {};
  for (const policy of ['shared_readwrite', 'private']) {
    personal.policy = policy;
    seedPersonal();
    const own = await bridge.resolveStoredCredential(reqFor('tok-player', PLAYER), '1').then((r) => ({ ok: true, ...r })).catch((e) => ({ ok: false, status: statusOf(e) }));
    const foreign = await bridge.resolveStoredCredential(reqFor('tok-player', PLAYER), '2').then((r) => ({ ok: true, ...r })).catch((e) => ({ ok: false, status: statusOf(e) }));
    const list = await bridge.listOwnCredentialsDecision(reqFor('tok-player', PLAYER));
    outcomes[policy] = { own, foreign, list };
  }
  check('PERSONAL-1 [EXEC] a player resolves their OWN credential identically under shared_readwrite and under private',
    outcomes.shared_readwrite.own.ok === true && outcomes.private.own.ok === true
    && outcomes.shared_readwrite.own.apiKey === 'sk-player-own-should-never-be-logged'
    && outcomes.private.own.apiKey === outcomes.shared_readwrite.own.apiKey,
    `shared=${outcomes.shared_readwrite.own.ok} private=${outcomes.private.own.ok}`);
  check('PERSONAL-2 [EXEC] naming somebody else\'s credential id gives the SAME 403 under both policies — private changes the mechanism, not the answer',
    outcomes.shared_readwrite.foreign.ok === false && outcomes.private.foreign.ok === false
    && outcomes.shared_readwrite.foreign.status === 403 && outcomes.private.foreign.status === 403,
    `shared=${outcomes.shared_readwrite.foreign.status} private=${outcomes.private.foreign.status}`);
  check('PERSONAL-3 [EXEC] the list route returns only the caller\'s rows under both policies, and the wire filter it sends already names user_id',
    outcomes.shared_readwrite.list.status === 200 && outcomes.private.list.status === 200
    && outcomes.shared_readwrite.list.body.credentials.length === 1
    && outcomes.private.list.body.credentials.length === 1
    && personal.calls.some((c) => c.full.includes(`user_id=${PLAYER}`)),
    `rows=${outcomes.private.list.body.credentials.length} filter on wire=${personal.calls.some((c) => c.full.includes('user_id='))}`);

  // The write side: does a create still land owned by the caller when the vendor stamps it too?
  personal.policy = 'private';
  seedPersonal();
  personal.rows = [];
  personal.calls = [];
  const saved = await bridge.saveOwnCredentialDecision(reqFor('tok-player', PLAYER), {
    usage: 'tutor', provider: 'alibaba', model: 'qwen3-flash', endpoint: ALIBABA, encryptedApiKey: encrypt('sk-player-new')
  });
  const createCall = personal.calls.find((c) => c.method === 'POST');
  check('PERSONAL-4 [EXEC] a personal-credential SAVE under private RLS sends user_id explicitly, so the row is owned by the caller by BOTH mechanisms',
    saved.status === 200 && createCall?.body?.user_id === PLAYER,
    `status=${saved.status} wire user_id=${createCall?.body?.user_id}`);

  // The legacy plaintext repair writes back to the caller's own row.
  personal.policy = 'private';
  personal.rows = [{ id: '7', user_id: PLAYER, usage: 'gameplay', provider: 'alibaba', model: 'm', endpoint: ALIBABA, encrypted_api_key: 'legacy-plaintext-key', updated_at: null }];
  personal.calls = [];
  const repaired = await bridge.resolveStoredCredential(reqFor('tok-player', PLAYER), '7').then((r) => r.apiKey).catch((e) => `ERR:${statusOf(e)}`);
  const stored = personal.rows.find((r) => r.id === '7')?.encrypted_api_key;
  check('PERSONAL-5 [EXEC] the legacy-plaintext repair still runs under private RLS: the owner rewrites their own row and the call continues on ciphertext',
    repaired === 'legacy-plaintext-key' && bridge.storedValueIsCiphertext(stored) === true,
    `resolved=${repaired === 'legacy-plaintext-key'} row now ciphertext=${bridge.storedValueIsCiphertext(stored)}`);

  const gw = fs.readFileSync(path.join(ROOT, 'ncb', 'gateway.js'), 'utf8');
  check('PERSONAL-6 [SRC] the personal table is already excluded from the browser gateway by name, so owner-only RLS closes a path no client uses',
    /'ai_provider_credentials_1770000000'/.test(gw) && /const SERVER_ONLY_TABLES = \[/.test(gw),
    'SERVER_ONLY_TABLES ⊂ NEVER_THROUGH_THE_GATEWAY');
}

console.log('\n── SYSREQ: the guard that makes the silent fallback impossible ───────────────');
{
  const bridgeSrc = fs.readFileSync(path.join(ROOT, 'bridge.js'), 'utf8');
  check('SYSREQ-1 [SRC] SYSTEM_AI_REQUIRED is read per request, so it can be set as part of the migration without a rebuild',
    /const systemAiRequired = \(\) => \/\^\(1\|true\|yes\|on\)\$\/i\.test\(String\(process\.env\.SYSTEM_AI_REQUIRED/.test(bridgeSrc)
    && /systemAi: \{ required: systemAiRequired\(\), channelConfigured: Boolean\(getSystemAi\(\)\) \}/.test(bridgeSrc),
    'also observable on GET /health.systemAi.required');
  check('SYSREQ-2 [SRC] with the guard on, an unreadable configuration returns no apiKey by construction — there is nothing for a call site to bill',
    /No `apiKey` is returned from here by construction/.test(bridgeSrc)
    && /if \(resolved\.category === SYSTEM_AI_CATEGORY\.CONFIG_ABSENT\) \{/.test(bridgeSrc),
    '503 system_ai_required_config_missing');
  check('SYSREQ-3 [SRC] on a resolved System call the caller\'s own key material is not consulted at all',
    /const keyForThisCall = async \(\) => \(systemOn \? authority\.apiKey : await resolveRequestApiKey\(req, effConfig\)\);/.test(bridgeSrc),
    'config.encryptedApiKey and config.credentialId are unreachable when systemOn');
  check('SYSREQ-4 [SRC] only a STORED literal user leaves the system path — the blanket `|| source.reason` early-return that let a settings-less account fall back is gone',
    /if \(source\?\.aiSource === AI_SOURCE_OWN\) return \{ system: false, reason: null \};/.test(bridgeSrc)
    && !/if \(source\?\.aiSource !== AI_SOURCE_SYSTEM \|\| source\.reason\)/.test(bridgeSrc),
    'bridge.js resolveSystemAiAuthority');
  check('SYSREQ-5 [SRC] with the flag UNSET a missing or ambiguous setting still degrades to the caller credential — an unconfigured deployment is not refused',
    /if \(source\?\.reason && !systemAiRequired\(\)\) return \{ system: false, reason: source\.reason \};/.test(bridgeSrc),
    'the pre-feature rollback state is preserved exactly');
  check('SYSREQ-6 [SRC] with the flag SET an applied default is emitted to the sanitized audit sink, so a default-driven System AI call is observable',
    /if \(source\?\.reason\) safeEvent\("system_ai_default_applied", \{ reason: source\.reason, userId: req\.bridgeUser\?\.id \?\? null \}\);/.test(bridgeSrc),
    'system_ai_default_applied');

  // Nothing client-supplied participates: the decision is a function of the session id and storage.
  // The body is cut at the first column-0 closing brace, tolerating CRLF — a checkout on Windows ends
  // lines with \r\n, and searching for "\n}\n" silently scanned 50KB of unrelated code instead.
  const fnStart = bridgeSrc.indexOf('async function resolveSystemAiAuthority');
  const fnTail = /\r?\n\}\r?\n/.exec(bridgeSrc.slice(fnStart));
  const fnBody = bridgeSrc.slice(fnStart, fnStart + (fnTail ? fnTail.index : 0));
  check('SYSREQ-7 [SRC] the guard reads only the session id and storage — no header, body field, claimed billing source or client ai_source can reach it',
    fnBody.length > 0 && fnBody.length < 12000
    && fnBody.includes('resolveUserAiSource(req, req.bridgeUser?.id)')
    && !/req\.headers|req\.body|requestBillingSource|config\?\.aiSource|config\.aiSource|x-ai-billing-source/.test(fnBody),
    `${fnBody.length} bytes of resolveSystemAiAuthority scanned`);

  // The relay's effective default must agree with the consumer's user-facing default. Greta is a
  // separate repo, so this reads a local checkout or snapshot when one is present and reports a GAP
  // when neither exists — a gate must not silently pass on a file it could not find.
  const gretaCandidates = [
    path.join(ROOT, '..', 'BridgeMind-Greta', 'src', 'services', 'aiSource.js'),
    path.join(ROOT, '.qwen', 'release', 'greta', 'src', 'services', 'aiSource.js'),
    path.join(ROOT, '..', 'NodeSend', '.qwen', 'release', 'greta', 'src', 'services', 'aiSource.js')
  ];
  const gretaFile = gretaCandidates.find((f) => fs.existsSync(f));
  if (gretaFile) {
    const g = fs.readFileSync(gretaFile, 'utf8').replace(/\r\n/g, '\n');
    check('SYSREQ-8 [SRC-consumer] Greta\'s own default is System AI for anything not literally user, so the relay\'s new effective default agrees with the user-facing one',
      /=== AI_SOURCE_USER\s*\?\s*AI_SOURCE_USER\s*:\s*AI_SOURCE_SYSTEM/.test(g),
      gretaFile.replace(/\\/g, '/').slice(-60));
  } else {
    gap('SYSREQ-8-GAP', 'no Greta checkout or snapshot is reachable from this candidate, so the consumer default could not be re-read here');
  }
  gap('SYSREQ-GAP', 'the flag lives in the deployment environment (Coolify), which this gate must not touch: confirm SYSTEM_AI_REQUIRED=1 is set BEFORE, not after, the policy flip');
}

// ── verdict ─────────────────────────────────────────────────────────────────────────────────────
const failed = results.filter((r) => !r.pass);
console.log(`\n===== ${results.length - failed.length}/${results.length} passed =====`);
if (gaps.length) {
  console.log(`\n${gaps.length} item(s) not provable from this repo:`);
  for (const g of gaps) console.log(`  • ${g.id}: ${g.text}`);
}
console.log(`VERDICT: ${failed.length === 0 ? 'PASS' : 'FAIL'}`);
if (failed.length) {
  console.log('\nFailed arms:');
  for (const f of failed) console.log(`  ✗ ${f.id}   ${f.detail}`);
}
process.exit(failed.length === 0 ? 0 : 1);
