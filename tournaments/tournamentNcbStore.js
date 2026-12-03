'use strict';

/*
 * TOURNAMENT STORE ON THE DEDICATED NCB ACCOUNT
 *
 * Implements exactly the method set tournamentAuthorization.js calls, over NCB's `/data/...` routes,
 * using the SAME dedicated service account the club feature uses (`clubs/ncbAccountClient.js` — no new
 * credential name exists in this file and none is accepted from a request). Table and column names come
 * from the deployment's validated schema (tournamentSchema.js); nothing here hard-codes one.
 *
 * WHAT THIS FILE DOES NOT DO, and each is a rule rather than an omission:
 *   * It does not decide authority. Every method takes the scope the ROUTE proved (an owner id from the
 *     validated session, a club id read from the club store) and returns rows. A caller that expects a
 *     method to filter by "who may see this" is holding the wrong end of the design: the list scope is
 *     built in tournamentAuthorization.js from `tournamentListScope`'s clauses and passed in as data.
 *   * It does not read `club_memberships`, `clubs` or `system_admins`. Membership, club activity and
 *     super-admin status arrive through the injected club store (`readMembership` / `readClubStatus` /
 *     `readSuperAdmin` below), so there is exactly one membership rule in this deployment — the club
 *     feature's — and this store cannot drift from it. If that bridge is unavailable, these methods
 *     report `{ unavailable: true }` and the route answers 503 with a named reason; there is no
 *     caller-bearer fallback anywhere in this file and no second read path.
 *   * It does not claim atomicity. NCB's runtime data route is sequential REST: no transaction, no
 *     conditional write, no affected-row count, no upsert. So every write is READ BACK, a write that
 *     cannot be read again is `write_unverified` and never "saved", and a failed import runs a
 *     best-effort compensating delete whose outcome is REPORTED rather than trusted.
 *
 * IMPORT IS ALL-OR-NOTHING AS FAR AS A READER IS CONCERNED. The header is created as `draft`, every
 * board is written one at a time, and the whole set is read back and matched on COUNT and BOARD-NUMBER
 * IDENTITY before the method returns anything. A failure deletes the header and the landed boards, so a
 * partial tournament is never readable — and the answer names each board that did not land. Publishing
 * remains a separate authorised call that this verification is what permits.
 *
 * SCOPE IS RE-ASSERTED ON THE ROW, not trusted to the query filter. This is the read that decides
 * whether a person may see a deal, and a filter the backend ignored must not become a cross-owner or
 * cross-club leak.
 */

/* Read-back re-validates the stored deal against the TOURNAMENT board contract (1-32 label characters),
   not the club one (1-10). A board the route was allowed to import must not be reported as damage when it
   is read back — that mismatch is how a successful import turns into `import_incomplete`. The deck rules
   themselves stay shared; see tournaments/tournamentBoardValidator.js. */
const { validateBoardRecord } = require('./tournamentBoardValidator.js');
const { createHash } = require('node:crypto');
const { PROVENANCE, hasProvenanceColumns } = require('./tournamentSchema.js');

/**
 * THE DEAL FINGERPRINT — the one board-identity byte this relay can write that the caller did not author.
 *
 * It is a digest of the board row AS STORED: the board number, the dealer, the vulnerability and the four
 * hands, in a canonical serialization whose key order is fixed here rather than inherited from the JSON
 * that happens to be in the column. Two reasons it is worth a column:
 *
 *   · it ties the attempt to a server-held deal, so "the attempt was filed against board 3" becomes a
 *     statement about bytes the relay read from `tournament_boards`, not about a label the client repeated;
 *   · it makes a changed board observable. If a set is re-imported while a player holds an open authorized
 *     start, the fingerprint the server wrote at start no longer matches the stored board, and the bind
 *     refuses instead of filing a play of one deal under the identity of another.
 *
 * It is NOT a content hash of the recorded hand, and it proves nothing about what the player did. Absent
 * a board row it is the empty string, and the start refuses rather than writing an attempt whose deal
 * identity is unknown.
 */
function canonicalDealValue(value) {
  if (value === null || value === undefined) return null;
  if (Array.isArray(value)) return value.map(canonicalDealValue);
  if (typeof value === 'object') {
    const out = {};
    for (const key of Object.keys(value).sort()) out[key] = canonicalDealValue(value[key]);
    return out;
  }
  if (typeof value === 'string') return value.trim();
  return value;
}

function boardDealFingerprint(board) {
  if (!board) return '';
  const canonical = canonicalDealValue({
    board_number: String(board.board_number ?? '').trim(),
    dealer: String(board.dealer ?? '').trim(),
    vulnerability: String(board.vulnerability ?? '').trim(),
    hands: board.hands ?? {}
  });
  return createHash('sha256').update(JSON.stringify(canonical)).digest('hex').slice(0, 64);
}

const READ = (table, query) => ({ group: 'data', path: `read/${table}${query ? `?${query}` : ''}`, method: 'GET' });
const CREATE = (table, body) => ({ group: 'data', path: `create/${table}`, method: 'POST', body });
const UPDATE = (table, id, body) => ({ group: 'data', path: `update/${table}/${encodeURIComponent(id)}`, method: 'PUT', body });
const REMOVE = (table, id) => ({ group: 'data', path: `delete/${table}/${encodeURIComponent(id)}`, method: 'DELETE' });

const eq = (value) => String(value ?? '').trim();

/**
 * Reads the row set out of an NCB response, and returns NULL when the response is not a row set.
 *
 * Same discipline as `clubs/clubNcbStore.js`: NCB can answer HTTP 200 with a body that means "refused"
 * (`{status:"error", …, data:[]}`) or carries nothing (`{data:null}`). Collapsing those into ZERO ROWS
 * makes a denied or malformed read indistinguishable from an empty table — on a tournament list that is
 * "you have no tournaments", said to a person who has some. A genuine empty success still returns [].
 */
function rowsOf(body) {
  if (body && typeof body === 'object' && !Array.isArray(body) && 'status' in body && body.status !== 'success') {
    return null;
  }
  if (Array.isArray(body?.data)) return body.data;
  if (Array.isArray(body)) return body;
  return null;
}

// NCB reports a unique-index refusal in prose, and prose is the only signal a sequential REST layer
// passes back. Scoped to the duplicate-key families: a 500 that merely mentions "exist" must not be
// turned into a clean duplicate answer.
const DUPLICATE_KEY = /duplicate|unique|constraint|already exists/i;

/*
 * THE UPSTREAM DIAGNOSTIC — CATEGORY-FIRST, NOT PROSE-FIRST.
 *
 * Why a 422 needs it at all: the first real PBN import answered "0/32 board write(s) reported success"
 * and nothing else, because `run()` had already learned WHY from the vendor and the loop threw the list
 * away. The reason name says whether to fix the data, the schema or the grant — three different actions,
 * and the count distinguishes none of them.
 *
 * Why it is not simply that reason passed through: re-serving unrestricted vendor prose makes this relay
 * a copy of whatever the vendor echoes, and NCB does quote submitted values back inside its own error
 * text. So the shape here is: recognise a database error CATEGORY, render it from this store's own
 * literals, lift at most one charset-validated identifier out of the sentence, and gate the result.
 */
const UPSTREAM_IDENT_CHARS = /^[A-Za-z0-9_]{1,64}$/;
const UPSTREAM_CANONICAL_MAX = 96;
const UPSTREAM_PROSE_MAX = 120;

// Recognised database rejections, in priority order: the specific shape first, its generic fallback next.
// `render` receives the RegExpMatchArray and returns text the store composed itself — never upstream
// prose — plus at most one identifier that has already passed a strict charset.
const UPSTREAM_CATEGORIES = Object.freeze([
  { id: 'value_too_long', test: /data too long for column\s*['"`]?(?<col>[A-Za-z0-9_]{1,64})/i,
    render: (m) => `Data too long for column '${m.groups.col}'` },
  { id: 'value_too_long', test: /data too long/i, render: () => 'Data too long for column' },
  { id: 'column_no_default', test: /field\s+['"`]?(?<col>[A-Za-z0-9_]{1,64})['"]?\s+doesn['`]t have a default value/i,
    render: (m) => `Column cannot be null: '${m.groups.col}' has no default value` },
  { id: 'column_no_default', test: /cannot be null|no default value/i, render: () => 'Column cannot be null' },
  { id: 'unknown_column', test: /unknown column\s*['"`]?(?<col>[A-Za-z0-9_]{1,64})/i,
    render: (m) => `Unknown column '${m.groups.col}'` },
  // `Data truncated for column` is MySQL's answer for a value outside an ENUM/domain set, which is a live
  // candidate for the 0/32 failure (`vulnerability` accepting "None"/"NS"/"EW"/"Both" only if the column
  // was declared that way) and was previously reported only as unrecognised prose.
  { id: 'value_truncated', test: /data truncated for column\s*['"`]?(?<col>[A-Za-z0-9_]{1,64})/i,
    render: (m) => `Data truncated for column '${m.groups.col}' (value outside the column's domain)` },
  { id: 'value_truncated', test: /data truncated/i, render: () => 'Data truncated for column (value outside the column domain)' },
  { id: 'invalid_json', test: /invalid json[^'"`]*?column\s*['"`]?(?<col>[A-Za-z0-9_]{1,64})/i,
    render: (m) => `Invalid JSON value for column '${m.groups.col}'` },
  { id: 'invalid_json', test: /invalid json|is not valid json|cannot be used as.*json/i,
    render: () => 'Invalid JSON value for column' },
  { id: 'unknown_table', test: /table\s+['"`]?(?<tbl>[A-Za-z0-9_]{1,64}(?:\.[A-Za-z0-9_]{1,64})?)['"`]?\s+doesn['`]t exist/i,
    render: (m) => `Table '${m.groups.tbl}' does not exist` },
  { id: 'permission_denied', test: /insert command denied to user\s+\S+\s+for table\s+['"`]?(?<tbl>[A-Za-z0-9_]{1,64})/i,
    render: (m) => `INSERT permission denied for table '${m.groups.tbl}'` },
  { id: 'permission_denied', test: /permission denied(?: for table)?\s*['"`]?(?:(?<tbl>[A-Za-z0-9_]{1,64}))?/i,
    render: (m) => (m.groups.tbl ? `INSERT permission denied for table '${m.groups.tbl}'` : 'INSERT permission denied') },
  { id: 'permission_denied', test: /access denied|not authorized to|owner denied|insufficient (?:privilege|permission)/i,
    render: () => 'INSERT permission denied' },
  // The MySQL spelling puts the colliding VALUE between the two phrases — `'77-12'` — and that value is
  // row data, so it is skipped over rather than captured: only the key NAME is lifted, because the key
  // name is what tells an operator which unique the migration is missing.
  { id: 'duplicate_entry', test: /duplicate entry\s*(?:'[^']{1,64}'\s*)?for key\s*['"`]?(?<key>[A-Za-z0-9_]{1,64})/i,
    render: (m) => `Duplicate entry for key '${m.groups.key}'` },
  { id: 'duplicate_entry', test: /duplicate entry/i, render: () => 'Duplicate entry' },
  { id: 'foreign_key', test: /foreign key constraint fails(?:\s+(?:constraint|on)\s+`?(?<con>[A-Za-z0-9_]{1,64})`?)?/i,
    render: (m) => (m.groups.con ? `Foreign key constraint fails on '${m.groups.con}'` : 'Foreign key constraint fails') },
  { id: 'check_constraint', test: /check constraint.*failed|violates check constraint/i, render: () => 'Check constraint failed' },
  { id: 'value_out_of_range', test: /out of range|value too large for column|integer display width/i,
    render: () => 'Value out of range for column' }
]);

/*
 * THE LEAK GATE. Deliberately blunt and deliberately conservative: the question asked of any candidate
 * fragment is "could this still be somebody's deal, credential, host or encoded payload?", and if the
 * answer is maybe, the prose is dropped and only the reason name is kept. Redaction alone was the first
 * design and it is not enough — the three shapes that defeated it (a space-separated deal with no JSON
 * punctuation around it, a base64 blob, a query value with no label in front of it) are precisely the
 * ones no scrubber can be trusted to enumerate, because the vendor's prose is not a format this relay
 * controls. So the gate is the guarantee and the redaction is only an attempt to keep something useful
 * to show. Thresholds are set so ordinary diagnostic text survives: a row number, a column name and
 * `club_account_request_failed` are not suspicious, and arms D16/D17 assert both halves of that.
 */
const CARD_TOKEN = /\b[2-9TJQKA][SHCD]\b/g;          // uppercase PBN tokens; prose rarely holds six
const CARD_RUN = /(?:[2-9TJQKA][SHCD]){4}/;           // 2S3S4S5S — no separators at all
/*
 * B64_RUN, and why a bare length rule is wrong here. The character class contains `/`, because base64
 * does — so the original form (`{24,}` with nothing else required) matched an ordinary REST path:
 * `/v1/data/create/tournament` is 26 characters, and every vendor message that named an endpoint was
 * therefore judged sensitive and blanked to `unrecognised`. That is the opposite failure from a leak: it
 * throws away the diagnostic for the messages most likely to explain a routing or table problem. So a run
 * must now look ENCODED as well as long — both cases and at least two digits, which is what base64 of any
 * JSON body produces and what a path never does.
 */
const B64_RUN = /[A-Za-z0-9+/]{24,}/g;
function encodedRuns(text) {
  return (text.match(B64_RUN) || []).some((run) => {
    const digits = (run.match(/\d/g) || []).length;
    return digits >= 2 && /[a-z]/.test(run) && /[A-Z]/.test(run);
  });
}
const OPAQUE_MIXED = /[A-Za-z0-9_-]{24,}/g;
const HEX_RUN = /\b[0-9a-fA-F]{16,}\b/;
const JWT_SHAPE = /\beyJ[A-Za-z0-9_-]{8,}/;
const KEY_SHAPE = /\bsk-[A-Za-z0-9_-]{8,}/;
const IPV4 = /\b\d{1,3}(?:\.\d{1,3}){3}\b/;
/*
 * Hostnames, and the two wrong answers this comment records. The first version needed TWO dots plus a
 * 2-6 letter suffix, so `db.internal:3306` — one dot, eight-letter suffix — matched nothing at all and an
 * internal host reached the response body. Widening the suffix alone did not fix it, because the
 * `{2,6}` was never the binding constraint: `(?:\.[a-z0-9-]+)+\.[a-z]{2,12}` still demands a second dot.
 * A general "looks like a hostname" pattern is also the wrong instrument here, because MySQL qualifies
 * names the same way (`bridgemind.tournament_boards`) and blanking those would cost the diagnostic its
 * most useful identifier. So the rule is now explicit: a KNOWN private suffix, or a dotted host with a
 * port. An unlisted public hostname can still survive — recorded as a residual risk, not claimed as
 * covered.
 */
const INTERNAL_SUFFIX = /\b[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.(?:internal|localhost|local|lan|corp|intranet|localdomain|svc|amazonaws\.com|compute\.internal)\b/i;
const HOST_PORT = /\b[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)+:\d{1,5}\b/i;
// A LABELED secret is flagged at ANY length. Without this rule the shortest thing the gate reacts to is a
// 24-character run, so `token=abc123` inside an unrecognised sentence would be judged clean and the only
// thing standing between it and a response body would be the redaction pass — which is an attempt, not a
// guarantee. Mutation testing proved no arm could tell whether that pass had run at all.
// Non-global on purpose: a /g regex used with .test() carries lastIndex between calls.
const LABELED_SECRET = /\b(authorization|bearer|token|secret|password|passwd|api[_-]?key|access[_-]?key|cookie|session|credential|private[_-]?key)\s*[:=]\s*\S/i;

function opaqueMixedRuns(text) {
  // 24+ characters with six digits AND both cases is random, not a name. `club_account_request_failed`
  // (25 chars, lowercase, no digits) and `tournament_boards` must pass: the second is the whole point.
  return (text.match(OPAQUE_MIXED) || []).some((run) => {
    const digits = (run.match(/\d/g) || []).length;
    return digits >= 6 && /[a-z]/.test(run) && /[A-Z]/.test(run);
  });
}

function containsSensitiveShape(text) {
  const s = String(text ?? '');
  if (s === '') return false;
  if ((s.match(CARD_TOKEN) || []).length >= 6) return true;
  if (CARD_RUN.test(s)) return true;
  if (encodedRuns(s)) return true;
  if (opaqueMixedRuns(s)) return true;
  if (HEX_RUN.test(s)) return true;
  if (JWT_SHAPE.test(s)) return true;
  if (KEY_SHAPE.test(s)) return true;
  if (IPV4.test(s)) return true;
  if (INTERNAL_SUFFIX.test(s) || HOST_PORT.test(s)) return true;
  if (LABELED_SECRET.test(s)) return true;
  if (s.includes('@') || s.includes('://')) return true;   // any email or connection-string residue
  return false;
}

// Redactions run BEFORE the gate, so useful text gets a fair chance of surviving it.
const SECRET_PAIR = /\b(authorization|bearer|token|secret|password|passwd|api[_-]?key|access[_-]?key|cookie|session|instance)\b\s*[:=]\s*"?[^\s",;]+/gi;
const BEARER_FORM = /\bbearer\s+[A-Za-z0-9._~+/=-]{8,}/gi;
// Deliberately not `Bearer …`: gate arm 13h flags ANY response body containing the literal "Bearer " as
// a leaked credential, and a scrub marker must not be able to trip the detector it is supposed to satisfy.
const SCRUB_MARK = '[redacted]';

/*
 * `key=value` handling, and the bug this comment exists to prevent repeating. The first version collapsed
 * EVERY pair whose key was six characters or longer — which also matched the vendor's own diagnostic
 * envelope (`error=`, `status=`, `Message=`), so an UNRECOGNISED sentence reached the operator as
 * `unrecognised([param] [param])`: noise, for exactly the causes that are hardest to name. Measured after
 * cf7d45b shipped: it destroyed the proxy-outage signature this deployment has lived through before
 * (`status=failed Message=null`) and gutted `Data truncated for column 'vulnerability'`. So now a KNOWN
 * diagnostic key keeps its value unless that value is itself sensitive, and an unknown key keeps nothing.
 */
const DIAGNOSTIC_KEY = /^(?:error|status|message|msg|code|reason|detail|sqlstate|errno|err|hint|table|column|field|key|constraint|index|value|row|rows|position|verb|action|type|severity|database|schema)$/i;
const QUERY_TAIL = /\?[^\s"'`]*(?:[=&])[^\s"'`]*/g;
const KEY_VALUE = /\b([A-Za-z][A-Za-z0-9_]{0,40})=([^\s&,;"'`]*)/g;

// Used as a String.replace callback, NOT as a standalone pass: `.replace(fn)` would coerce the function
// into a search string and change nothing at all.
function collapseKeyValue(_whole, key, value) {
  return (DIAGNOSTIC_KEY.test(key) && !containsSensitiveShape(value)) ? `${key}=${value}` : `${key}=…`;
}

function redactUpstreamProse(raw) {
  const flat = String(raw ?? '').replace(/\s+/g, ' ').trim();
  if (flat === '') return '';
  return flat
    .replace(/\{[^{}]{16,}\}/g, '{…}')
    .replace(/\[[^\[\]]{16,}\]/g, '[…]')
    .replace(/"(?:[^"\\]|\\.){16,}"/g, '"…"')
    // ORDER LOAD-BEARING: the bearer form must go first, or the pair rule below consumes the word
    // "Bearer" as the value and leaves the token itself standing there unlabelled and unscrubbed.
    .replace(BEARER_FORM, SCRUB_MARK)
    .replace(SECRET_PAIR, '$1=…')
    // A scheme URL is a connection string: host, port and query are all internal.
    .replace(/[A-Za-z][A-Za-z0-9+.-]*:\/\/[^\s"'`]*/g, '[url]')
    // A query tail is redacted only when it really looks like one (an `=` or `&` in the tail), so an
    // ordinary question mark in prose is left alone.
    .replace(QUERY_TAIL, '?[query]')
    .replace(KEY_VALUE, collapseKeyValue)
    .replace(/[A-Za-z0-9._+-]{4,}@[A-Za-z0-9.-]+/g, '[address]');
}

/** Recognise a database rejection. Returns `{ id, text }` or null when nothing matches. */
function classifyUpstream(raw) {
  const s = String(raw ?? '');
  for (const entry of UPSTREAM_CATEGORIES) {
    const m = s.match(entry.test);
    if (!m) continue;
    const rendered = String(entry.render(m) || '');
    if (rendered === '') continue;
    // An identifier is only quoted when it is a bare word this store would accept as a column name.
    const ids = rendered.match(/[A-Za-z0-9_]{1,64}/g) || [];
    if (!ids.every((id) => UPSTREAM_IDENT_CHARS.test(id))) continue;
    const text = rendered.slice(0, UPSTREAM_CANONICAL_MAX);
    if (containsSensitiveShape(text)) return { id: entry.id, text: '' };
    return { id: entry.id, text };
  }
  return null;
}

/**
 * The one safe fragment of an upstream refusal, fit for a response body.
 * A recognised category wins; failing that, sanitized prose is OFFERED TO THE GATE and dropped if it is
 * refused. The bare reason name is always available, which is why an unknown error still beats silence.
 */
function safeUpstreamFragment(raw) {
  const found = classifyUpstream(raw);
  if (found) return found.text === '' ? found.id : `${found.id}(${found.text})`;
  const cleaned = redactUpstreamProse(raw);
  if (cleaned === '' || containsSensitiveShape(cleaned)) return 'unrecognised';
  return `unrecognised(${cleaned.slice(0, UPSTREAM_PROSE_MAX)})`;
}

/**
 * Collapses a list of failed board writes into one entry PER REASON. Thirty-two boards refused by the
 * same column rule are one fact, not thirty-two, and pasting the sentence 32 times buries it.
 */
function summariseUpstreamRefusals(failed) {
  const byReason = new Map();
  for (const item of (Array.isArray(failed) ? failed : [])) {
    const reason = eq(item?.reason) === '' ? 'upstream_refused' : eq(item.reason);
    const entry = byReason.get(reason) || { reason, count: 0, detail: '' };
    entry.count += 1;
    if (entry.detail === '') entry.detail = safeUpstreamFragment(item?.detail);
    byReason.set(reason, entry);
  }
  return [...byReason.values()];
}

function describeUpstream(summary) {
  return summary
    .map((entry) => `${entry.reason}${entry.count > 1 ? ` x${entry.count}` : ''}${entry.detail ? ` ${entry.detail}` : ''}`)
    .join('; ');
}

/**
 * @param {object} options
 * @param {object} options.client     a configured ncbAccountClient (the dedicated service account)
 * @param {object} options.schema     a validated readTournamentSchemaConfig().schema
 * @param {object} options.clubBridge `{ getMembership, clubStatus, isSystemAdmin }` from the club store
 * @param {object} [options.handBridge] OPTIONAL, and deliberately the only injectable here that a
 *   deployment may leave out: `{ resolveHand({ handId, userId }) }`, a NARROW READ-ONLY bridge to the
 *   recorded-hand table, answering `null` (no hand this session can show), a shaped
 *   `{ id, user_id, board_ref }`, or `{ unavailable: true }`. It exists so the relay can check the
 *   OWNERSHIP and SCOPE CONSISTENCY of the recording an attempt points at. It is never consulted for
 *   origin — origin is the start row, which the server wrote before any submission existed — so a
 *   deployment without a bridge still has server-authoritative provenance; it simply records `provenance
 *   _hand: 'unverified'` instead of claiming a check it did not run. The table name lives in whoever
 *   builds this bridge, never in `tournaments/`, which is what keeps the frozen three-role tournament
 *   schema and the one-membership-rule argument intact.
 */
function createTournamentNcbStore({ client, schema, clubBridge, handBridge = null }) {
  if (!client?.configured || !schema) {
    throw new TypeError('createTournamentNcbStore needs a configured client and a validated schema');
  }
  if (!clubBridge
    || typeof clubBridge.getMembership !== 'function'
    || typeof clubBridge.clubStatus !== 'function'
    || typeof clubBridge.isSystemAdmin !== 'function') {
    // Constructing without the bridge would leave the store free to invent its own membership rule,
    // which is the one thing this file exists to make impossible.
    throw new TypeError('createTournamentNcbStore needs the club store as its membership bridge');
  }
  if (handBridge !== null && handBridge !== undefined
    && typeof handBridge?.resolveHand !== 'function') {
    // A half-wired bridge is worse than none: none records 'unverified', a broken one would record
    // 'verified' for a check that never ran.
    throw new TypeError('handBridge needs a resolveHand({ handId, userId }) function');
  }
  const T = schema.tables;
  const C = schema.columns;
  const AXIS_V = schema.visibility;
  const AXIS_S = schema.status;
  // Whether THIS deployment can hold server-written provenance at all. One flag, read by the two attempt
  // lifecycle methods; every other method ignores it, so a deployment awaiting the migration keeps its
  // import, board and preview routes and loses only the ability to file a result-bearing attempt.
  const PROVENANCE_ON = hasProvenanceColumns(schema);
  const failures = [];
  // Tournaments whose board set THIS process has read back and matched. Publishing anything else is
  // refused until it is verified here, so a half-written set cannot be flipped visible.
  const verified = new Set();

  async function run(spec) {
    const answer = await client.request(spec);
    if (!answer.ok) {
      failures.push(answer.reason);
      if (failures.length > 50) failures.shift();
      return {
        ok: false,
        duplicate: Boolean(answer.detail && DUPLICATE_KEY.test(answer.detail)),
        reason: answer.reason,
        detail: answer.detail ?? ''
      };
    }
    return { ok: true, body: answer.body };
  }

  /** `{rows}` or `{refusal, detail}`. A refusal never becomes an empty list. */
  async function rowsOrRefusal(table, query) {
    const result = await run(READ(table, query));
    if (!result.ok) return { refusal: result.reason || 'club_account_request_failed', detail: result.detail };
    const rows = rowsOf(result.body);
    if (rows === null) return { refusal: 'tournament_read_unreadable', detail: 'the tournament read returned a body that is not a row set' };
    return { rows };
  }

  async function one(table, query) {
    // `query` arrives as a bare filter (`id=7`) and READ() adds the `?`, so the separator here is
    // always `&`. Getting this wrong yields `id=7limit=1`, which reads as "no row".
    const found = await rowsOrRefusal(table, `${query}&limit=1`);
    if (found.refusal) return { unavailable: true };
    return found.rows?.[0] ?? null;
  }

  function newIdOf(body) {
    return eq(body?.data?.id ?? body?.id ?? '');
  }

  // ── THE MEMBERSHIP BRIDGE (the club store, or nothing) ────────────────────
  // Thin wrappers, deliberately: they normalize the club store's shapes into
  // `{ unavailable }` | value, and they are the ONLY way this file learns a club fact.
  async function readMembership(userId) {
    try {
      const membership = await clubBridge.getMembership(userId);
      if (!membership) return { membership: null };
      if (membership.unavailable) return { unavailable: true, reason: membership.reason ?? 'membership_unreadable' };
      return { membership };
    } catch {
      return { unavailable: true, reason: 'membership_unreadable' };
    }
  }

  async function readClubStatus(clubId) {
    if (eq(clubId) === '') return { status: null };
    try {
      // The club store's own answer, undecorated: `null` means "no readable club row", which the club
      // feature's collapse treats as no-club rather than as inactive. This file does not re-decide it.
      const status = await clubBridge.clubStatus(clubId);
      return { status: status === undefined ? null : status };
    } catch {
      // The bridge itself failed. That is unknown, not false: answering "no club" here would be a
      // statement about a person built on a read that did not happen.
      return { unknown: true };
    }
  }

  async function readSuperAdmin(userId) {
    try {
      const grant = await clubBridge.isSystemAdmin(userId);
      if (!grant || grant.declared !== true || grant.available !== true) return { unknown: true };
      return { isSuperAdmin: grant.isAdmin === true };
    } catch {
      return { unknown: true };
    }
  }

  // ── THE HEADER ROW (the authority read every decision is made from) ───────
  function shapeTournament(row) {
    return {
      id: eq(row[C.tournaments.id]),
      ownerId: eq(row[C.tournaments.userId]),
      clubId: eq(row[C.tournaments.clubId]),
      name: eq(row[C.tournaments.name]),
      // The blurb axis. Absent column reads as `null` — an honest "this deployment stores no
      // description", never an empty-string invention that a screen would render as a blank block.
      description: C.tournaments.description
        ? (row[C.tournaments.description] === undefined || row[C.tournaments.description] === null ? null : String(row[C.tournaments.description]))
        : null,
      visibility: AXIS_V.decode(row[C.tournaments.visibility]),
      status: AXIS_S.decode(row[C.tournaments.status]),
      boardCount: Number(row[C.tournaments.boardCount]) || 0,
      sourceLabel: row[C.tournaments.sourceLabel] === undefined || row[C.tournaments.sourceLabel] === null
        ? null : eq(row[C.tournaments.sourceLabel]),
      dedupeKey: row[C.tournaments.dedupeKey] === undefined || row[C.tournaments.dedupeKey] === null
        ? null : eq(row[C.tournaments.dedupeKey])
    };
  }

  /**
   * Reads the header row a path id names. `null` means there is no such tournament; `{unavailable}`
   * means this process could not tell. The route must not answer 404 for the second case — "not found"
   * is a fact about the row, and inventing one hides a storage failure behind a plausible page.
   */
  async function tournamentScope(tournamentId) {
    const id = eq(tournamentId);
    if (id === '') return null;
    const row = await one(T.tournaments, `${C.tournaments.id}=${encodeURIComponent(id)}`);
    if (row === null) return null;
    if (row === undefined) return { unavailable: true };
    if (row.unavailable) return { unavailable: true };
    // A header whose owner column is empty is not "owned by nobody" — it is a row this feature cannot
    // authorize against. Reporting it as readable-by-nothing would look like an ordinary 404.
    if (eq(row[C.tournaments.userId]) === '') return { unavailable: true, reason: 'malformed_tournament_row' };
    return shapeTournament(row);
  }

  /**
   * The LIST read, over the clauses the route proved. Each clause is a conjunction of column equals
   * (`{visibility:'club', club_id:'10', status:'published'}`), the clauses are OR'd by merging the row
   * sets on their primary key, and every returned row is re-checked against its own clause.
   *
   * WHY MERGE RATHER THAN ONE QUERY: NCB's read filter is exact-match column equality with no OR, no
   * `IN` and no grouping (measured and recorded in `clubs/clubSchema.js`), and `tournamentListScope`
   * needs up to three disjunctions — my private rows, my club's rows, the published public rows. The
   * alternative is a full-table read filtered here, which is how a private row gets into a public
   * answer the moment someone's limit is raised.
   *
   * NO `page` IS SENT UPSTREAM, on purpose. Paging each clause independently and merging would produce a
   * page 2 that depends on how the rows happened to split across the three reads. The route pages the
   * merged, de-duplicated, re-checked set instead, so `page`/`limit` mean the same thing on every call.
   */
  async function listTournaments({ clauses = [], limit = 25 } = {}) {
    const size = Math.min(Number(limit) || 25, schema.rowLimit);
    const merged = new Map();
    for (const clause of clauses) {
      const filters = Object.entries(clause)
        .filter(([column, value]) => eq(column) !== '' && value !== null && value !== undefined && eq(value) !== '')
        .map(([column, value]) => `${encodeURIComponent(column)}=${encodeURIComponent(eq(value))}`);
      const found = await rowsOrRefusal(T.tournaments,
        `${filters.length ? `${filters.join('&')}&` : ''}limit=${size}&sort=${C.tournaments.id}&order=asc`);
      if (found.refusal) return { error: found.refusal, detail: found.detail };
      for (const row of found.rows) {
        const shaped = shapeTournament(row);
        // Re-assert the clause on the row. A filter the backend ignored must not turn a club-scoped
        // page into a public one, and this is the read that decides what a person may see.
        const matches = Object.entries(clause).every(([column, value]) => columnEq(clauseColumnValue(shaped, column), value));
        if (!matches) continue;
        if (shaped.id !== '') merged.set(shaped.id, shaped);
      }
    }
    // The API shape, not the internal one. A list that returned the store's private field names
    // (`ownerId`, `clubId`, `boardCount`) while the single-row read returned `user_id`, `club_id`,
    // `board_count` would give one client two vocabularies for the same row, and the filter a caller
    // writes against the list would silently match nothing on the detail.
    return { tournaments: [...merged.values()].map(toResponse) };
  }

  /** Maps a clause key (a real column name) onto the shaped field, for the re-assertion above. */
  function clauseColumnValue(shaped, column) {
    if (column === C.tournaments.id) return shaped.id;
    if (column === C.tournaments.userId) return shaped.ownerId;
    if (column === C.tournaments.clubId) return shaped.clubId;
    if (column === C.tournaments.visibility) return shaped.visibility;
    if (column === C.tournaments.status) return shaped.status;
    return undefined;
  }

  // Comparison for the re-assertion: the shaped value is DOMAIN-decoded (visibility/status), so the
  // clause is compared in the same domain rather than against a storage spelling.
  const columnEq = (left, right) => eq(left) === eq(right);

  // ── BOARDS ────────────────────────────────────────────────────────────────
  /**
   * One stored row -> the board record the engine consumes. `listBoards` and `getBoard` both go
   * through here, so the board a player SEES in the list is shaped by the same function as the board
   * the start route HANDS to the table, and the two cannot drift.
   *
   * `tags` is the historical PBN metadata. It is carried out for display and never in: no rule reads
   * it, and it never contributes a bid to an auction.
   */
  function shapeBoard(row) {
    let hands = {};
    try {
      const parsed = JSON.parse(row[C.boards.handsJson]);
      if (parsed && typeof parsed === 'object') hands = parsed;
    } catch {
      // Left empty on purpose: the caller's validation then refuses the board. A stored row that will
      // not parse is damage to report, not damage to paper over with a default.
    }
    let tags = null;
    if (C.boards.tagsJson) {
      try {
        const parsed = row[C.boards.tagsJson] ? JSON.parse(row[C.boards.tagsJson]) : null;
        tags = parsed && typeof parsed === 'object' ? parsed : null;
      } catch {
        tags = null;
      }
    }
    return {
      board_number: eq(row[C.boards.boardNumber]),
      dealer: eq(row[C.boards.dealer]),
      vulnerability: eq(row[C.boards.vulnerability]),
      hands,
      tags,
      row_id: eq(row[C.boards.id]),
      tournament_id: eq(row[C.boards.tournamentId])
    };
  }

  async function boardRows({ tournamentId }) {
    const found = await rowsOrRefusal(T.boards,
      `${C.boards.tournamentId}=${encodeURIComponent(eq(tournamentId))}&limit=${schema.rowLimit}&sort=${C.boards.id}&order=asc`);
    if (found.refusal) return { error: found.refusal, detail: found.detail };
    return {
      boards: found.rows
        .filter((row) => eq(row[C.boards.tournamentId]) === eq(tournamentId))
        .map(shapeBoard)
    };
  }

  /** Every board of one tournament, complete or a refusal. A partial list is never served as a set. */
  async function listBoards({ tournamentId }) {
    const read = await boardRows({ tournamentId });
    if (read.error) return { error: read.error, detail: read.detail };
    const numbers = new Set();
    for (const board of read.boards) {
      if (numbers.has(board.board_number)) {
        // Two rows for one (tournament, board number): which deal is the tournament's board 3? Serving
        // either would silently deal a different board than the list showed, so this is a refusal.
        return { error: 'duplicate_board_number', detail: `board "${board.board_number}" has more than one row` };
      }
      numbers.add(board.board_number);
      const checked = validateBoardRecord(board);
      if (!checked.ok) return { error: checked.reason, detail: checked.detail };
    }
    return { boards: read.boards };
  }

  /**
   * Reads ONE board of one tournament, scoped in the query AND re-checked on the row, shaped exactly
   * as `listBoards` shapes it. `{ unavailable: true }` (the read failed) and `null` (no such board)
   * stay distinct: reporting a store failure as "no such board" sends a player to a 404 for a problem
   * that belongs to the backend.
   */
  async function getBoard({ tournamentId, boardNumber }) {
    const found = await rowsOrRefusal(T.boards,
      `${C.boards.tournamentId}=${encodeURIComponent(eq(tournamentId))}&${C.boards.boardNumber}=${encodeURIComponent(eq(boardNumber))}&limit=2`);
    if (found.refusal) return { unavailable: true };
    const owned = found.rows.filter((row) => eq(row[C.boards.tournamentId]) === eq(tournamentId)
      && eq(row[C.boards.boardNumber]) === eq(boardNumber));
    if (owned.length === 0) return null;
    if (owned.length > 1) return { unavailable: true, reason: 'ambiguous_board_row' };
    return shapeBoard(owned[0]);
  }

  // ── THE IMPORT (draft → boards → verify; never publish) ───────────────────
  /**
   * Writes the header as `draft`, then every board, then reads the set back and matches count AND
   * board-number identity. Returns a `draft` row and never flips the status: publishing is a separate
   * authorised call, which is what makes "verified" mean something rather than being a flag this one
   * method sets and trusts.
   *
   * On any failure the header and the boards this call wrote are deleted, and the answer names each
   * board that did not land (`{ error: 'import_incomplete', failedBoardNumbers }`). `duplicate_import`
   * is the one failure that deletes NOTHING, because the row that collided belongs to an earlier import
   * and removing it would be a write this request has no authority to make.
   */
  async function importTournament({ ownerId, clubId, visibility, name, description, sourceLabel, dedupeKey, boards }) {
    const author = eq(ownerId);
    if (author === '') return { error: 'bad_request', detail: 'the verified caller identity is required to create a tournament' };
    // A NON-EMPTY description on a deployment that declared no column cannot be honoured: writing it
    // anyway would drop it silently and answer 200 with a row whose description is gone. The named
    // 503 says what is missing (the optional column) instead of pretending the field stored.
    if (eq(description) !== '' && !C.tournaments.description) {
      return { error: 'description_unsupported', detail: 'the deployment schema names no tournaments.description column; add it or import without a description' };
    }

    const header = {
      [C.tournaments.userId]: author,
      [C.tournaments.name]: eq(name),
      [C.tournaments.visibility]: AXIS_V.encode(eq(visibility)),
      [C.tournaments.status]: AXIS_S.encode('draft'),
      [C.tournaments.boardCount]: Array.isArray(boards) ? boards.length : 0
    };
    // `club_id` and `dedupe_key` are OMITTED rather than sent empty. An empty string is a value: a
    // second private import with `dedupe_key=''` would collide on UNIQUE(dedupe_key) and be refused as
    // a duplicate of an unrelated set, and `club_id=''` on a private row is a club id that names
    // nothing. NULL is the absence both columns mean.
    if (eq(clubId) !== '') header[C.tournaments.clubId] = eq(clubId);
    if (eq(dedupeKey) !== '') header[C.tournaments.dedupeKey] = eq(dedupeKey);
    if (eq(sourceLabel) !== '') header[C.tournaments.sourceLabel] = eq(sourceLabel);
    // A description is only sent when the column was declared (the 503 above already refused a
    // non-empty one otherwise). Absent, the row simply has no description, which is a legal set.
    if (C.tournaments.description && description !== null && description !== undefined) {
      header[C.tournaments.description] = eq(description);
    }

    const created = await run(CREATE(T.tournaments, header));
    if (!created.ok) {
      if (created.duplicate && eq(dedupeKey) !== '') {
        return { error: 'duplicate_import', detail: `a tournament with dedupe_key "${eq(dedupeKey)}" already exists; nothing was written` };
      }
      return { error: created.reason, detail: created.detail };
    }
    const tournamentId = newIdOf(created.body);
    if (!tournamentId) return { error: 'write_unverified', detail: 'the draft tournament row returned no id' };

    const landed = [];
    const failed = [];
    for (const board of (Array.isArray(boards) ? boards : [])) {
      const row = {
        [C.boards.tournamentId]: tournamentId,
        [C.boards.boardNumber]: eq(board.board_number),
        [C.boards.dealer]: eq(board.dealer),
        [C.boards.vulnerability]: eq(board.vulnerability),
        [C.boards.handsJson]: JSON.stringify(board.hands ?? {})
      };
      if (C.boards.tagsJson && board.tags && typeof board.tags === 'object') {
        row[C.boards.tagsJson] = JSON.stringify(board.tags);
      }
      const result = await run(CREATE(T.boards, row));
      if (!result.ok) {
        // `reason` and `detail` are kept APART. Collapsing them into one string (the old shape) is what
        // made the production 422 unanswerable: the reason names which layer refused and the prose says
        // why, and the summary below needs both.
        failed.push({
          boardNumber: eq(board.board_number),
          reason: eq(result.reason) === '' ? 'upstream_refused' : eq(result.reason),
          detail: eq(result.detail)
        });
        continue;
      }
      landed.push(eq(board.board_number));
    }

    const readBack = await boardRows({ tournamentId });
    const stored = readBack.error ? null : readBack.boards;
    const expected = new Set(landed);
    const got = new Set((stored ?? []).map((board) => board.board_number));
    const missing = [...expected].filter((number) => !got.has(number));
    const extra = [...got].filter((number) => !expected.has(number));
    const incomplete = failed.length > 0
      || !stored
      || missing.length > 0
      || extra.length > 0
      || stored.length !== (Array.isArray(boards) ? boards.length : 0);

    if (incomplete) {
      const cleanup = await removeTournamentRows({ tournamentId, rows: stored ?? [] });
      const names = [...failed.map((f) => f.boardNumber), ...missing, ...extra].filter((n) => n !== '');
      // The two failure names mean different things to the caller and are not interchangeable:
      // `import_incomplete` says a write was REFUSED and names the board — the importer can fix that board
      // and re-run. `import_unverified` says every write was accepted but the set that reads back is not
      // the set that was written — nothing the caller sent is wrong, and re-sending is the wrong advice.
      const refused = failed.length > 0;
      const upstream = summariseUpstreamRefusals(failed);
      return {
        error: refused ? 'import_incomplete' : 'import_unverified',
        tournamentId: null,
        published: false,
        detail: `${landed.length}/${Array.isArray(boards) ? boards.length : 0} board write(s) reported success; `
          + (readBack.error ? `the read-back itself failed (${readBack.error}); ` : '')
          + (names.length ? `board(s) ${[...new Set(names)].join(', ')} did not land; ` : '')
          // Only a REFUSED write may claim an upstream reason. `import_unverified` means every write was
          // accepted, so appending a vendor refusal to it would send the operator looking for an error
          // the vendor never returned.
          + (refused && upstream.length ? `upstream=${describeUpstream(upstream)}; ` : '')
          + `cleanup removed ${cleanup.boardsRemoved} board row(s)${cleanup.leftovers.length ? ` and left ${cleanup.leftovers.join(',')}` : ''}`
          + (cleanup.headerRemoved ? ' and removed the draft header' : ' BUT THE DRAFT HEADER REMAINS'),
        failedBoardNumbers: [...new Set(names)]
      };
    }

    verified.add(tournamentId);
    return {
      id: tournamentId,
      user_id: author,
      club_id: eq(clubId) === '' ? null : eq(clubId),
      name: eq(name),
      description: C.tournaments.description ? (description === null || description === undefined ? null : eq(description)) : null,
      visibility: eq(visibility),
      status: 'draft',
      board_count: stored.length,
      source_label: eq(sourceLabel) === '' ? null : eq(sourceLabel),
      dedupe_key: eq(dedupeKey) === '' ? null : eq(dedupeKey),
      verified: true
    };
  }

  /**
   * Deletes the board rows and attempt rows of one tournament and then its header.
   *
   * A sequential REST layer cannot roll anything back, so a delete is only evidence of itself when the row
   * is gone afterwards — and NCB answers 2xx for deletes it did not apply (measured on the invitation
   * probe table, where the first cleanup pass FAILED and a retry by primary key removed the rows). So this
   * method RE-READS both child tables after removing and reports what is actually left, rather than
   * counting the calls it made. `leftovers` therefore means "this row is still in storage", which is the
   * only claim an operator can act on.
   */
  async function removeTournamentRows({ tournamentId, rows }) {
    const attempted = (Array.isArray(rows) ? rows : []);
    for (const row of attempted) {
      await run(REMOVE(T.boards, row.row_id));
    }
    const attempts = await removeAttemptRows({ tournamentId });
    const header = await run(REMOVE(T.tournaments, eq(tournamentId)));
    verified.delete(eq(tournamentId));
    const stillBoards = await boardRows({ tournamentId });
    const remaining = Array.isArray(stillBoards.boards) ? stillBoards.boards : [];
    return {
      boardsRemoved: Math.max(0, attempted.length - remaining.length),
      leftovers: remaining.map((row) => row.row_id),
      boardsUnreadable: Boolean(stillBoards.error),
      attemptsRemoved: attempts.removed,
      attemptLeftovers: attempts.leftovers,
      headerRemoved: header.ok
    };
  }

  async function attemptRows({ tournamentId, userId = null, boardNumber = null }) {
    const filters = [`${C.attempts.tournamentId}=${encodeURIComponent(eq(tournamentId))}`];
    if (userId !== null) filters.push(`${C.attempts.userId}=${encodeURIComponent(eq(userId))}`);
    if (boardNumber !== null) filters.push(`${C.attempts.boardNumber}=${encodeURIComponent(eq(boardNumber))}`);
    const found = await rowsOrRefusal(T.attempts,
      `${filters.join('&')}&limit=${schema.rowLimit}&sort=${C.attempts.id}&order=asc`);
    if (found.refusal) return { error: found.refusal, detail: found.detail };
    // Scope re-asserted on every row, again because this read answers a question about who may see
    // what: an ignored filter must not hand one player another player's attempt history.
    const rows = found.rows.filter((row) => eq(row[C.attempts.tournamentId]) === eq(tournamentId)
      && (userId === null || eq(row[C.attempts.userId]) === eq(userId))
      && (boardNumber === null || eq(row[C.attempts.boardNumber]) === eq(boardNumber)));
    return { rows };
  }

  async function removeAttemptRows({ tournamentId }) {
    const read = await attemptRows({ tournamentId });
    if (read.error) return { removed: 0, leftovers: [], unreadable: true };
    for (const row of read.rows) {
      await run(REMOVE(T.attempts, eq(row[C.attempts.id])));
    }
    const after = await attemptRows({ tournamentId });
    if (after.error) return { removed: 0, leftovers: read.rows.map((row) => eq(row[C.attempts.id])), unreadable: true };
    return { removed: Math.max(0, read.rows.length - after.rows.length), leftovers: after.rows.map((row) => eq(row[C.attempts.id])) };
  }

  async function deleteTournament({ tournamentId }) {
    const scope = await tournamentScope(tournamentId);
    if (!scope || scope.unavailable) return { error: 'tournament_not_found', detail: 'the tournament has no readable row' };
    const boards = await boardRows({ tournamentId });
    const outcome = await removeTournamentRows({ tournamentId, rows: boards.boards ?? [] });
    const stillThere = await tournamentScope(tournamentId);
    if (outcome.headerRemoved && stillThere && !stillThere.unavailable) {
      // The delete said it worked and the row is still readable. That is a lie to cover with a success.
      return {
        error: 'write_unverified',
        detail: 'the header delete was accepted but the row still reads back',
        boardsLeftBehind: outcome.leftovers
      };
    }
    return {
      tournamentRemoved: outcome.headerRemoved,
      boardsRemoved: outcome.boardsRemoved,
      boardsLeftBehind: outcome.leftovers,
      attemptsRemoved: outcome.attemptsRemoved,
      attemptsLeftBehind: outcome.attemptLeftovers,
      note: outcome.leftovers.length || outcome.attemptLeftovers.length || !outcome.headerRemoved
        ? 'sequential delete; the listed rows remain and need attention'
        : 'ok'
    };
  }

  /**
   * The participant and completion roster, DERIVED ENTIRELY FROM THE ATTEMPT ROWS of this tournament.
   *
   * There is deliberately NO new table behind this, and the roster itself reads no column the contract did
   * not already require: who played, which boards and how
   * many times are already facts of `tournament_attempts` (`player_user_id`, `board_number`), and this
   * method only groups them. The completion percentage is computed against the HEADER's board_count —
   * the number the admin imported — not against whatever a partial read happened to return, so a
   * player who finished a 24-board set reads as 100%, not as 100% of an unknown denominator.
   *
   * Three honesty rules the answer carries:
   *   · `truncated` — attempt reads are bounded by the store's row limit, and an attempt set at the
   *     ceiling MAY have more rows the read did not fetch. Completing on a truncated read would
   *     understate players, so the flag is reported and the admin is told the roster is a floor.
   *   · `unattributed` — rows whose player column is empty are counted, never dropped or guessed:
   *     storage holding data this feature cannot attribute is a fact about the data, not a person.
   *   · ordering is deterministic (boards desc, attempts desc, then player id) so two admins looking
   *     at the same storage see the same list, and the completion rank is part of the row.
   */
  async function listParticipants({ tournamentId, boardCount = 0 }) {
    const read = await attemptRows({ tournamentId });
    if (read.error) return { error: read.error, detail: read.detail };
    const byPlayer = new Map();
    let unattributed = 0;
    /* AN OPEN START IS NOT AN ATTEMPT. Under the authorized-start lifecycle a row exists from the moment
     * the SERVER authorized a play, before any recording is named, so a started-but-unfiled board must not
     * enter the roster, the attempt count or the completion percentage — otherwise merely opening boards
     * would read as completed play. The test is the stored `recorded_hand_id`, a column this contract has
     * always required, so a deployment that has not migrated yet — where no row can be open, because no
     * row can be started — groups exactly the rows it grouped before. */
    const filed = read.rows.filter((row) => eq(row[C.attempts.recordedHandId]) !== '');
    /* UNKNOWN PROVENANCE FAILS CLOSED, AND SAYS SO. Where the deployment records provenance, a filed row
     * the server did not start — a hand-authored row, a pre-migration import, anything whose source column
     * says it is not a `server_start` — is NOT counted as an attempt. Standings are completion-based over
     * attempt rows, so counting a row this relay cannot attribute would be the same guess the retired
     * "absent means tournament" default was. It is excluded AND counted, because a roster that quietly
     * dropped a person would be an invented one. With the columns undeclared no row can be open or
     * unattributed, so what this groups is exactly what it grouped before. */
    const verifiable = PROVENANCE_ON
      ? filed.filter((row) => eq(row[C.attempts.provenanceSource]) === 'server_start')
      : filed;
    const unverifiedRows = filed.length - verifiable.length;
    for (const row of verifiable) {
      const player = eq(row[C.attempts.userId]);
      if (player === '') { unattributed += 1; continue; }
      const boardNumber = eq(row[C.attempts.boardNumber]);
      const entry = byPlayer.get(player) || { userId: player, boards: new Set(), attempts: 0 };
      entry.attempts += 1;
      if (boardNumber !== '') entry.boards.add(boardNumber);
      byPlayer.set(player, entry);
    }
    const total = verifiable.length;
    const participants = [...byPlayer.values()]
      .map((entry) => {
        const boardsCompleted = entry.boards.size;
        const count = Number(boardCount);
        return {
          user_id: entry.userId,
          boards_completed: boardsCompleted,
          attempts: entry.attempts,
          completion_pct: Number.isFinite(count) && count > 0
            ? Math.round((Math.min(boardsCompleted, count) / count) * 1000) / 10
            : null
        };
      })
      .sort((a, b) => b.boards_completed - a.boards_completed || b.attempts - a.attempts || (a.user_id < b.user_id ? -1 : a.user_id > b.user_id ? 1 : 0))
      .map((entry, index) => ({ rank: index + 1, ...entry }));
    return {
      tournament_id: eq(tournamentId),
      board_count: Number(boardCount) || 0,
      participants,
      total_players: participants.length,
      attempt_rows: total,
      // Filed rows this relay cannot attribute to a server-authorized start. Reported rather than dropped
      // in silence: an admin who sees `attempt_rows: 1, unverified_rows: 3` knows storage holds rows the
      // migration did not authorize, which is a fact, while a roster that just ignored them is a lie.
      unverified_rows: unverifiedRows,
      unattributed,
      truncated: total >= schema.rowLimit,
      // The roster answers completion, not outcome: scores live in the gameplay layer's recorded
      // hands, and this relay does not read them, so no number here is a claim about play quality.
      basis: 'attempt-rows'
    };
  }

  // ── HEADER WRITES (each confirmed by a read-back of the same row) ────────
  async function updateHeader({ tournamentId, changes }) {
    const body = {};
    for (const [field, value] of Object.entries(changes ?? {})) {
      const column = C.tournaments[field];
      if (!column) continue;
      if (field === 'visibility') body[column] = AXIS_V.encode(eq(value));
      else if (field === 'status') body[column] = AXIS_S.encode(eq(value));
      else if (value === null) body[column] = null;
      else body[column] = value;
    }
    if (!Object.keys(body).length) return { error: 'bad_request', detail: 'no change was named' };
    const result = await run(UPDATE(T.tournaments, eq(tournamentId), body));
    if (!result.ok) {
      return { error: result.duplicate ? 'duplicate_import' : result.reason, detail: result.detail };
    }
    const after = await tournamentScope(tournamentId);
    if (!after || after.unavailable) return { error: 'write_unverified', detail: 'the tournament row could not be read back after the update' };
    return after;
  }

  async function renameTournament({ tournamentId, name, description, sourceLabel }) {
    // A description on a deployment without the column is refused the same way a create is, so the
    // field never silently disappears between an admin typing it and the row reading back null.
    if (description !== undefined && eq(description) !== '' && !C.tournaments.description) {
      return { error: 'description_unsupported', detail: 'the deployment schema names no tournaments.description column' };
    }
    const changes = {};
    if (name !== undefined) changes.name = name;
    if (description !== undefined) changes.description = description;
    if (sourceLabel !== undefined) changes.sourceLabel = sourceLabel;
    const updated = await updateHeader({ tournamentId, changes });
    if (updated.error) return updated;
    const unverified = (name !== undefined && updated.name !== eq(name))
      || (description !== undefined && (description === null ? updated.description !== null : updated.description !== eq(description)))
      || (sourceLabel !== undefined && (sourceLabel === null ? updated.sourceLabel !== null : updated.sourceLabel !== eq(sourceLabel)));
    return { ...toResponse(updated), unverified };
  }

  async function setVisibility({ tournamentId, visibility, clubId }) {
    const updated = await updateHeader({
      tournamentId,
      changes: { visibility, clubId: eq(clubId) === '' ? null : clubId }
    });
    if (updated.error) return updated;
    if (updated.visibility !== eq(visibility)) {
      return { error: 'write_unverified', detail: 'the tournament did not read back with the new visibility' };
    }
    if (eq(clubId) !== '' && updated.clubId !== eq(clubId)) {
      return { error: 'write_unverified', detail: 'the tournament did not read back with the new club' };
    }
    verified.delete(eq(tournamentId));
    return toResponse(updated);
  }

  /**
   * Publish or unpublish. Publishing is the one transition that hands deals to people who did not
   * import them, so it is gated on a verification this store performs from STORAGE — a set this process
   * did not import is read back and validated first, because the verified set is process memory and a
   * restarted relay must not publish a half-written tournament just because nobody told it about it.
   */
  async function setStatus({ tournamentId, status }) {
    if (status === 'published') {
      const scope = await tournamentScope(tournamentId);
      if (!scope || scope.unavailable) return { error: 'tournament_not_found', detail: 'the tournament has no readable row' };
      if (!verified.has(eq(tournamentId))) {
        const read = await listBoards({ tournamentId });
        if (read.error) return { error: 'publish_refused_unverified', detail: read.detail ?? read.error };
        if (read.boards.length === 0) {
          return { error: 'publish_refused_unverified', detail: 'no board row could be read back for this tournament' };
        }
        if (scope.boardCount > 0 && read.boards.length !== scope.boardCount) {
          return {
            error: 'publish_refused_unverified',
            detail: `the header says ${scope.boardCount} board(s) and ${read.boards.length} read back`
          };
        }
      }
    }
    const updated = await updateHeader({ tournamentId, changes: { status } });
    if (updated.error) return updated;
    if (status === 'published' && updated.status !== 'published') {
      return { error: 'write_unverified', detail: 'the tournament did not read back as published' };
    }
    if (status === 'draft') {
      // Un-publishing invalidates the proof: the set may be edited while draft, so a later publish has
      // to re-read it rather than trust this earlier one.
      verified.delete(eq(tournamentId));
    } else {
      verified.add(eq(tournamentId));
    }
    return toResponse(updated);
  }

  function toResponse(shaped) {
    return {
      id: shaped.id,
      user_id: shaped.ownerId,
      club_id: shaped.clubId === '' ? null : shaped.clubId,
      name: shaped.name,
      description: shaped.description ?? null,
      visibility: shaped.visibility,
      status: shaped.status,
      board_count: shaped.boardCount,
      source_label: shaped.sourceLabel,
      dedupe_key: shaped.dedupeKey
    };
  }

  // ── ATTEMPTS (self-scoped by construction) ───────────────────────────────
  /**
   * The caller's own attempts, and only their own: `userId` is the session id the route proved, and it
   * is re-asserted on every row. There is no route that lists another person's attempts, so there is
   * deliberately no way to ask this method for one.
   */
  async function listAttempts({ tournamentId, userId, boardNumber = null, page = 1, limit = 25 }) {
    const size = Math.min(Number(limit) || 25, schema.rowLimit);
    const read = await attemptRows({ tournamentId, userId, boardNumber: boardNumber === null ? null : eq(boardNumber) });
    if (read.error) return { error: read.error, detail: read.detail };
    const shaped = read.rows.map((row) => ({
      id: eq(row[C.attempts.id]),
      board_number: eq(row[C.attempts.boardNumber]),
      recorded_hand_id: eq(row[C.attempts.recordedHandId]),
      original_seat: eq(row[C.attempts.originalSeat]),
      user_id: eq(row[C.attempts.userId])
    }));
    const start = (Math.max(1, Number(page) || 1) - 1) * size;
    return { attempts: shaped.slice(start, start + size), total: shaped.length };
  }

  /**
   * The provenance tuple of one attempt row, as DATA, so the write path can re-assert every part of it
   * against the row storage actually holds instead of trusting the filter it asked with.
   *
   * `original_seat` is deliberately NOT in this set. It is presentation, not provenance: no
   * authorization rule, standings figure or attribution reads it, and refusing a write because one
   * deployment's column preserved a spelling differently would be a 502 on a play that is genuinely
   * fine. It is still ANSWERED from the stored row rather than echoed, so the client is never told a
   * seat storage does not hold.
   *
   * `recordedHandId` is in the set only when the caller of the guard expects the row to hold a hand id.
   * Under the lifecycle below an `authorized` row legitimately has none, so the start guard checks the
   * three identity roles plus the three provenance roles, and the bind guard checks the hand id too.
   *
   * The three provenance roles join the set only when the deployment declared them: a guard that compared
   * an undeclared column would report `undefined !== ''` divergence on every write, which is a 502 for a
   * schema the store already refuses to write to.
   */
  function attemptProvenanceFields() {
    const fields = ['tournamentId', 'boardNumber', 'recordedHandId', 'userId'];
    if (PROVENANCE_ON) fields.push('provenanceSource', 'provenanceState', 'provenanceBoardFp');
    return fields;
  }

  /**
   * Compares the row storage handed back against what THIS authorized request was allowed to write, and
   * returns the names of the roles that diverge (empty means agreement). Only role NAMES are returned,
   * never the values: a divergent row can belong to another player, and echoing its contents into a
   * response body would publish somebody else's identifiers to the caller who tripped the check.
   */
  function attemptProvenanceDivergence(row, expected) {
    const guardable = attemptProvenanceFields();
    return Object.keys(expected ?? {})
      .filter((field) => guardable.includes(field))
      .filter((field) => eq(row?.[C.attempts[field]]) !== eq(expected[field]))
      .map((field) => C.attempts[field]);
  }

  /** The answer this store gives about an attempt: always the STORED row, never the request. */
  function shapeAttempt(row, { replayed = false } = {}) {
    const out = {
      id: eq(row[C.attempts.id]),
      tournament_id: eq(row[C.attempts.tournamentId]),
      board_number: eq(row[C.attempts.boardNumber]),
      recorded_hand_id: eq(row[C.attempts.recordedHandId]),
      original_seat: eq(row[C.attempts.originalSeat]),
      user_id: eq(row[C.attempts.userId])
    };
    if (PROVENANCE_ON) {
      // The server's own record, carried out as data so a client (and a gate) can see WHICH attempt this
      // is rather than being asked to trust that a row with an id is an attempt. `recorded_hand_id` empty
      // plus `state:'authorized'` is an open, unfilled start; that is a true state, not a failure.
      out.provenance = {
        source: eq(row[C.attempts.provenanceSource]),
        state: eq(row[C.attempts.provenanceState]),
        board_fingerprint: eq(row[C.attempts.provenanceBoardFp]),
        hand: eq(row[C.attempts.provenanceHand]),
        schema_version: PROVENANCE.schemaVersion
      };
    }
    if (replayed) out.replayed = true;
    return out;
  }

  /** The one refusal shape every "this deployment cannot hold provenance" answer takes. */
  function provenanceUnavailable() {
    return {
      error: 'provenance_storage_unconfigured',
      detail: `the deployment schema names none of the attempt provenance columns (${PROVENANCE.requiredAttemptRoles.join(', ')}), so an attempt here could not record the server-authorized origin it depends on; nothing was written. Add the columns and declare them in the schema config, or leave tournament play off.`
    };
  }

  /**
   * The single attempt row for one (tournament, board, account) — the row the authorized start wrote.
   * Read by ALL THREE scope roles in the query AND re-checked on each returned row, because a filter this
   * vendor may ignore is exactly the failure this store has to survive: `getBoard`, `listAttempts` and the
   * header reads all re-assert scope on the row for the same reason.
   *
   * More than one matching row is `{ conflict: true }`, not "take the first": two authorized rows for one
   * player and one board means the unique the lifecycle depends on is missing, and binding to either one
   * would file a result against an identity this read cannot establish.
   */
  async function findAttemptRow({ tournamentId, boardNumber, userId }) {
    const found = await rowsOrRefusal(T.attempts,
      `${C.attempts.tournamentId}=${encodeURIComponent(eq(tournamentId))}`
      + `&${C.attempts.boardNumber}=${encodeURIComponent(eq(boardNumber))}`
      + `&${C.attempts.userId}=${encodeURIComponent(eq(userId))}&limit=3`);
    if (found.refusal) return { unavailable: true, reason: found.refusal, detail: found.detail };
    const owned = (found.rows ?? []).filter((row) => eq(row[C.attempts.tournamentId]) === eq(tournamentId)
      && eq(row[C.attempts.boardNumber]) === eq(boardNumber)
      && eq(row[C.attempts.userId]) === eq(userId));
    if (owned.length > 1) return { conflict: true };
    return { row: owned[0] ?? null };
  }

  /**
   * THE AUTHORIZED START. Called by the play route, which has already proved the session, read the header
   * row from storage, required it to be `published`, fetched the board row and re-validated the stored
   * deal. Nothing in the body names a player, a tournament or a deal, so this write is the server
   * recording what the server itself decided.
   *
   * It is durable and it is an upsert-without-an-upsert (this vendor offers no conditional write): an
   * open start is returned as-is so a client that reloads a board keeps one attempt row, and a second
   * start after a bind is refused by name rather than silently re-opening a filed attempt.
   *
   * `provenance_board_fp` comes from the board row the route read, never from the caller, which is what
   * makes a later re-import observable as `board_deal_changed` instead of a silent re-pointing.
   */
  async function startAttempt({ tournamentId, boardNumber, originalSeat, userId, board }) {
    if (!PROVENANCE_ON) return provenanceUnavailable();
    const dealFingerprint = boardDealFingerprint(board);
    if (dealFingerprint === '') return { error: 'board_not_found', detail: 'the board row this start was authorized against has no readable deal; nothing was written' };
    const scope = { tournamentId: eq(tournamentId), boardNumber: eq(boardNumber), userId: eq(userId) };
    if (scope.userId === '') return { error: 'bad_request', detail: 'the verified caller identity is required to authorize an attempt' };

    const existing = await findAttemptRow(scope);
    if (existing.unavailable) return { error: existing.reason ?? 'tournament_read_unreadable', detail: existing.detail };
    if (existing.conflict) {
      return {
        error: 'attempt_identity_unverified',
        detail: `storage holds more than one attempt row for this player and board, so no single authorized start can be named; nothing was written and nothing was deleted; the migration's ${PROVENANCE.startUnique.table} unique on (${scope.tournamentId}, ${scope.boardNumber}, ${scope.userId}) is what prevents this state`,
        retryable: false,
        requires: 'operator'
      };
    }
    if (existing.row) {
      const divergence = attemptProvenanceDivergence(existing.row, {
        ...scope,
        provenanceSource: 'server_start',
        recordedHandId: eq(existing.row[C.attempts.recordedHandId])
      });
      if (divergence.length > 0) {
        return {
          error: 'attempt_identity_unverified',
          detail: `the stored start row does not hold the identity this request authorized (divergent column(s): ${divergence.join(', ')}); no start is reported and nothing was deleted`,
          retryable: false,
          requires: 'operator'
        };
      }
      // STATE AGAINST HAND ID, the same contradiction test the bind applies: a row this lifecycle wrote is
      // `authorized` with no recording or `recorded` with one, and anything else was changed by something
      // outside this relay. The state is refused BEFORE the filed-row answer below, so a row that claims to
      // be recorded without a recording cannot be re-opened by starting it again.
      const rowState = eq(existing.row[C.attempts.provenanceState]);
      const contradiction = (rowState === 'authorized') !== (eq(existing.row[C.attempts.recordedHandId]) === '')
        || !PROVENANCE.state.includes(rowState);
      if (contradiction) {
        return {
          error: 'attempt_identity_unverified',
          detail: `the stored row for this player and board carries a lifecycle state this relay never writes for it (${rowState || 'empty'}); it is neither reported as an authorized start nor re-opened, and nothing was changed`,
          retryable: false,
          requires: 'operator'
        };
      }
      if (eq(existing.row[C.attempts.recordedHandId]) !== '') {
        // Filed already. Re-opening it would erase the recording link, so this refuses rather than
        // inventing a second start the table's own unique forbids.
        return {
          error: 'attempt_already_recorded',
          detail: `this account's attempt on board ${scope.boardNumber} of this tournament is already recorded; one attempt row per player per board is the rule the authorized-start lifecycle runs on`,
          recorded_hand_id: eq(existing.row[C.attempts.recordedHandId])
        };
      }
      if (eq(existing.row[C.attempts.provenanceBoardFp]) !== dealFingerprint) {
        return {
          error: 'board_deal_changed',
          detail: `the open start on board ${scope.boardNumber} was authorized against a deal that is no longer the stored one (the set was re-imported or edited); re-starting would file a play of one board's deal under another's identity, so it is refused; file the attempt on a fresh start after the operator clears this row`,
          retryable: false,
          requires: 'operator'
        };
      }
      return shapeAttempt(existing.row, { replayed: true });
    }

    const body = {
      [C.attempts.tournamentId]: scope.tournamentId,
      [C.attempts.boardNumber]: scope.boardNumber,
      [C.attempts.originalSeat]: eq(originalSeat),
      [C.attempts.userId]: scope.userId,
      // NULL, deliberately, and the DDL has to keep the column nullable: an authorized start has no
      // recording yet, and an empty string here would collide with every OTHER open start on the existing
      // UNIQUE(recorded_hand_id) — two players starting two different boards would be refused as
      // duplicates of each other.
      [C.attempts.recordedHandId]: null,
      [C.attempts.provenanceSource]: 'server_start',
      [C.attempts.provenanceState]: 'authorized',
      [C.attempts.provenanceBoardFp]: dealFingerprint,
      [C.attempts.provenanceHand]: 'unverified'
    };
    const created = await run(CREATE(T.attempts, body));
    if (!created.ok) {
      if (created.duplicate) {
        // Either the (tournament, board, player) unique fired under a concurrent start — the honest answer
        // is "the start exists, read it", and this re-read is what makes the pair of concurrent starts
        // converge on ONE row — or the vendor refused for a reason this relay cannot tell apart. It never
        // reports success on a write it did not see land.
        const raced = await findAttemptRow(scope);
        if (raced.row && !raced.conflict) return shapeAttempt(raced.row, { replayed: true });
        return { error: 'duplicate_attempt_start', detail: 'an attempt start row for this player and board already exists' };
      }
      return { error: created.reason, detail: created.detail };
    }
    const startId = newIdOf(created.body);
    const confirmed = startId
      ? await one(T.attempts, `${C.attempts.id}=${encodeURIComponent(startId)}`)
      : await one(T.attempts, `${C.attempts.tournamentId}=${encodeURIComponent(scope.tournamentId)}&${C.attempts.boardNumber}=${encodeURIComponent(scope.boardNumber)}&${C.attempts.userId}=${encodeURIComponent(scope.userId)}`);
    if (!confirmed || confirmed.unavailable) {
      return { error: 'write_unverified', detail: 'the authorized start row could not be read back' };
    }
    const divergence = attemptProvenanceDivergence(confirmed, {
      ...scope,
      // The row this request created must hold NO recording: an authorized start that read back with a
      // hand id attached is not a start, it is a filed attempt somebody opened from outside this relay.
      recordedHandId: '',
      provenanceSource: 'server_start',
      provenanceState: 'authorized',
      provenanceBoardFp: dealFingerprint
    });
    if (divergence.length > 0) {
      return {
        error: 'attempt_identity_unverified',
        detail: `the start row read back does not carry the provenance this authorized play wrote (divergent column(s): ${divergence.join(', ')}); it is not reported as an authorized start, and it is left in storage for an operator because this request cannot tell whose row it is`,
        retryable: false,
        requires: 'operator'
      };
    }
    return shapeAttempt(confirmed);
  }

  /**
   * THE BIND: a session that the server already authorized to play this board names the recording of that
   * play. This method no longer CREATES an attempt row — `startAttempt` did, from server-derived bytes,
   * before this request existed — and that inversion is the whole of the provenance change:
   *
   *   · a submission with NO authorized start behind it is refused (`attempt_not_authorized`). Personal-library
   *     hands, ordinary random games, club plays and anything else a browser can name arrive as submissions,
   *     and a submission cannot open a tournament attempt;
   *   · a hand id the caller does not own, or that no recorded-hand bridge can resolve, is refused
   *     (`recorded_hand_unverified`), and the two answers are BYTE-IDENTICAL so the route stays what it
   *     always was — not an existence oracle over other people's recordings;
   *   · a hand the caller owns but whose own board reference contradicts the authorized
   *     tournament/board is refused (`recorded_hand_scope_mismatch`) — reachable only for the caller's own
   *     recording, so it discloses nothing about anybody else's;
   *   · the write is an UPDATE of the server's own row, so `provenance_source`, `provenance_state` and
   *     `provenance_board_fp` are never taken from a body, and the request surface is unchanged:
   *     `board_number`, `original_seat`, `recorded_hand_id`, nothing else (`client_identity_refused`).
   *
   * The narrow recorded-hand read is an OWNERSHIP/CONSISTENCY check, not the origin proof — the origin
   * proof is the start row. A deployment that has not wired that read still records server-authoritative
   * origin; it records `provenance_hand:'unverified'` instead of claiming a check it did not run.
   *
   * THE READ-BACK IS EVIDENCE, NOT A CONFIRMATION (unchanged from 2026-12-02): every role the route
   * derived is re-asserted on the stored row, and divergence answers `attempt_identity_unverified` (502,
   * `retryable:false`, `requires:'operator'`) rather than reporting a recorded attempt. The divergent row
   * is left in place for the reason stated there — deleting a row this method cannot attribute would be an
   * unauthorized write of its own.
   */
  async function recordAttempt({ tournamentId, boardNumber, recordedHandId, originalSeat, userId, board = null }) {
    const handId = eq(recordedHandId);
    if (handId === '') return { error: 'invalid_recorded_hand_id', detail: 'recorded_hand_id is required' };
    if (!PROVENANCE_ON) return provenanceUnavailable();
    const scope = { tournamentId: eq(tournamentId), boardNumber: eq(boardNumber), userId: eq(userId) };
    if (scope.userId === '') return { error: 'bad_request', detail: 'the verified caller identity is required to record an attempt' };

    // ── 1. the server-authorized start this submission is allowed to complete ─────────────
    const located = await findAttemptRow(scope);
    if (located.unavailable) return { error: located.reason ?? 'tournament_read_unreadable', detail: located.detail };
    if (located.conflict) {
      return {
        error: 'attempt_identity_unverified',
        detail: `storage holds more than one attempt row for this player and board, so this submission cannot be bound to a single authorized start; nothing was written and nothing was deleted; the migration's ${PROVENANCE.startUnique.table} unique on (tournament_id, board_number, player_user_id) is what prevents this state`,
        retryable: false,
        requires: 'operator'
      };
    }
    const start = located.row;
    if (!start) {
      return {
        error: 'attempt_not_authorized',
        detail: `this session has no server-authorized start on board ${scope.boardNumber} of this tournament, so the named recording cannot be filed as a tournament attempt; play the board through the start route, which authorizes the session, the set, the board and the stored deal, then record the attempt against that start`,
        retryable: false
      };
    }
    const startDivergence = attemptProvenanceDivergence(start, {
      ...scope,
      provenanceSource: 'server_start',
      recordedHandId: eq(start[C.attempts.recordedHandId])
    });
    if (startDivergence.length > 0) {
      return {
        error: 'attempt_identity_unverified',
        detail: `the start row this submission was bound to does not hold the identity this request authorized (divergent column(s): ${startDivergence.join(', ')}); nothing is reported and nothing was deleted`,
        retryable: false,
        requires: 'operator'
      };
    }
    /* THE STATE HAS TO AGREE WITH THE HAND ID, and this is the check that makes "unknown provenance fails
     * closed" a property of the row rather than of a code path. `authorized` with a hand id, `recorded`
     * without one, and any value the relay never writes are all contradictions: something other than this
     * lifecycle changed the row, so it is not an authorization this request may complete. They are refused
     * as a group, with the state NAMED but no other column's value echoed, because a divergent row can
     * hold another player's identifiers. */
    const startState = eq(start[C.attempts.provenanceState]);
    const stateContradiction = (startState === 'authorized' && eq(start[C.attempts.recordedHandId]) !== '')
      || (startState === 'recorded' && eq(start[C.attempts.recordedHandId]) === '')
      || !PROVENANCE.state.includes(startState);
    if (stateContradiction) {
      return {
        error: 'attempt_identity_unverified',
        detail: `the row this submission was bound to carries a lifecycle state this relay never writes for it (${startState || 'empty'}), so it is not a server-authorized start; nothing is reported and nothing was deleted; an operator has to decide what that row is`,
        retryable: false,
        requires: 'operator'
      };
    }
    const alreadyFiled = eq(start[C.attempts.recordedHandId]) !== '';
    if (alreadyFiled && eq(start[C.attempts.recordedHandId]) !== handId) {
      return {
        error: 'attempt_already_recorded',
        detail: `board ${scope.boardNumber} of this tournament is already recorded for this account against a different recording; one attempt row per player per board is the rule the authorized-start lifecycle runs on, so a second recording is refused rather than filed beside the first`,
        retryable: false
      };
    }
    const startedAgainst = eq(start[C.attempts.provenanceBoardFp]);

    // ── 2. the recording relationship, as far as a NARROW READ can carry it ───────────────
    // One refusal name for "absent", "not yours" and "unreadable-by-you": distinguishing them would turn
    // this route into an oracle over whether somebody else holds a recording with that id.
    let handVerified = false;
    let handScope = null;
    if (handBridge) {
      let resolved = null;
      try {
        resolved = await handBridge.resolveHand({ handId, userId: scope.userId });
      } catch {
        resolved = { unavailable: true };
      }
      if (resolved?.unavailable) {
        // Fail closed. A bridge that cannot answer is not a bridge that found nothing, and filing an
        // attempt while claiming the recording was checked would be the invention this whole path exists
        // to stop. The start row is left open, so the player can retry once the read is working.
        return {
          error: 'provenance_bridge_unavailable',
          detail: 'the recorded-hand ownership read this deployment configured for tournament attempts could not be consulted, so the recording was not verified and the attempt was not filed; the authorized start remains open',
          retryable: true
        };
      }
      // The bridge is asked for `handId`, so the id is the lookup key and not evidence that can be
      // independently contradicted. What IS evidence is the OWNER column of the row it handed back.
      const owner = eq(resolved?.user_id ?? resolved?.userId);
      if (!resolved || owner === '' || owner !== scope.userId) {
        return {
          error: 'recorded_hand_unverified',
          detail: `the recorded hand named by this submission is not one this session can show, or it could not be resolved at all; it is not filed as a tournament attempt, and the authorized start remains open`,
          retryable: false
        };
      }
      handVerified = true;
      handScope = resolved.board_ref ?? resolved.boardRef ?? null;
    }
    if (handBridge) {
      const namedTournament = handScope ? eq(handScope.tournament_id ?? handScope.tournamentId) : '';
      const namedBoard = handScope ? eq(handScope.board_number ?? handScope.boardNumber) : '';
      const namesAnotherFamily = handScope
        ? eq(handScope.club_id ?? handScope.clubId) !== '' || eq(handScope.collection_id ?? handScope.collectionId) !== ''
        : false;
      const mismatch = !handScope
        || namedTournament === '' || namedBoard === ''
        || namesAnotherFamily
        || namedTournament !== scope.tournamentId
        || namedBoard !== scope.boardNumber;
      if (mismatch) {
        /* A recording that does not identify THIS tournament and THIS board is not the other half of the
         * provenance, whatever else is true about it — including the case where it is the caller's own hand
         * from their personal library or an ordinary random game and simply names no board at all. That is
         * the shape of "a hand from somewhere else, filed here", which is the incident this path exists to
         * prevent, so the absence is refused rather than read as consent.
         *
         * The consequence is stated plainly because it is a deployment decision: configuring a hand bridge
         * means requiring the recording to carry a resolvable board reference. A deployment whose recorded
         * hands carry none must leave the bridge unwired and accept `provenance_hand:'unverified'` —
         * origin still proven by the start row, the recording relationship honestly not claimed. */
        return {
          error: 'recorded_hand_scope_mismatch',
          detail: 'the recorded hand named by this submission does not identify the tournament and board this session was authorized to play, so it is not filed as that board\u2019s attempt; the authorized start remains open',
          retryable: false
        };
      }
    }

    // ── 3. the replay answer, from the row, never from the request ────────────────────────
    if (alreadyFiled) {
      // Same hand id on the same row: the attempt the caller is re-sending. The hand id is RE-ASSERTED on
      // the row rather than assumed, and the provenance roles are checked again after the read.
      const replayDivergence = attemptProvenanceDivergence(start, {
        ...scope,
        recordedHandId: handId,
        provenanceSource: 'server_start',
        provenanceState: 'recorded',
        provenanceBoardFp: startedAgainst
      });
      if (replayDivergence.length > 0) {
        return {
          error: 'attempt_identity_unverified',
          detail: `a row was found for that recorded_hand_id but it does not hold the attempt this request authorized (divergent column(s): ${replayDivergence.join(', ')}); no attempt is reported and nothing was deleted; retrying the same request reaches this same row and answers the same way`,
          retryable: false,
          requires: 'operator'
        };
      }
      return shapeAttempt(start, { replayed: true });
    }

    // ── 4. the bind itself ───────────────────────────────────────────────────────────────
    const changes = {
      [C.attempts.recordedHandId]: handId,
      [C.attempts.provenanceState]: 'recorded',
      [C.attempts.provenanceHand]: handVerified ? 'verified' : 'unverified'
    };
    // The seat the caller named is filled in only if the start left it empty: it is presentation, and a
    // row the server wrote at start is the row that says what was played.
    if (eq(originalSeat) !== '' && eq(start[C.attempts.originalSeat]) === '') {
      changes[C.attempts.originalSeat] = eq(originalSeat);
    }
    const written = await run(UPDATE(T.attempts, eq(start[C.attempts.id]), changes));
    if (!written.ok) {
      if (written.duplicate) {
        const holder = await one(T.attempts, `${C.attempts.recordedHandId}=${encodeURIComponent(handId)}`);
        if (holder && !holder.unavailable && eq(holder[C.attempts.id]) === eq(start[C.attempts.id])) {
          return shapeAttempt(holder, { replayed: true });
        }
        return { error: 'bad_request', detail: `recorded_hand_id "${handId}" is already recorded as a different attempt` };
      }
      return { error: written.reason, detail: written.detail };
    }
    const confirmed = await one(T.attempts, `${C.attempts.id}=${encodeURIComponent(eq(start[C.attempts.id]))}`);
    if (!confirmed || confirmed.unavailable) {
      // Deliberately WITHOUT `retryable: false`. This is the genuinely-possibly-transient case — a read
      // that failed or returned nothing — and it is the discriminator that makes the flag mean something
      // on the guards beside it. If every 502 on this path carried the flag, it would be a constant and a
      // client branching on it would learn nothing.
      return { error: 'write_unverified', detail: 'the attempt row could not be read back' };
    }
    // THE POINT OF THIS GUARD (unchanged): "a row came back" is not "the row that came back is the one
    // this session was authorized to write". Every expected value was derived by the ROUTE or written by
    // the SERVER at start — the tournament from the header row it read, the player from the authenticated
    // session, the board from the board row that had to exist, the deal fingerprint from the stored deal —
    // so nothing here depends on a browser-supplied provenance field.
    const divergence = attemptProvenanceDivergence(confirmed, {
      ...scope,
      recordedHandId: handId,
      provenanceSource: 'server_start',
      provenanceState: 'recorded',
      provenanceBoardFp: startedAgainst,
      provenanceHand: handVerified ? 'verified' : 'unverified'
    });
    if (divergence.length > 0) {
      return {
        error: 'attempt_identity_unverified',
        detail: `the attempt row read back does not match what this session was authorized to write (divergent column(s): ${divergence.join(', ')}); it is not reported as a recorded attempt, and it is left in storage for an operator because this request cannot tell whose row it is; retrying the same request reaches this same row and answers the same way`,
        retryable: false,
        requires: 'operator'
      };
    }
    return shapeAttempt(confirmed);
  }

  /**
   * The state a management screen shows beside a tournament, and the only place a board count is
   * counted for display. `MAX_BOARD_NUMBER_CHARS` is exported through the module below so the route can
   * bound a path parameter with the same grammar the store wrote it with.
   */
  async function tournamentBoardCount(tournamentId) {
    const read = await boardRows({ tournamentId });
    if (read.error) return { error: read.error, detail: read.detail };
    return { count: read.boards.length };
  }

  return {
    // authority reads
    tournamentScope,
    listTournaments,
    readMembership,
    readClubStatus,
    readSuperAdmin,
    // boards
    listBoards,
    getBoard,
    tournamentBoardCount,
    // writes
    importTournament,
    renameTournament,
    setVisibility,
    setStatus,
    deleteTournament,
    // attempts — THE SERVER-AUTHORIZED LIFECYCLE. `startAttempt` is the write that creates the row and its
    // provenance; `recordAttempt` completes the row the server created and cannot create one of its own.
    listAttempts,
    startAttempt,
    recordAttempt,
    // management aggregates derived from the same attempt rows (no new storage)
    listParticipants,
    // diagnostics: names and counts, never row contents, never a credential
    diagnostics: () => ({ failures: failures.slice(-20), verifiedTournaments: [...verified] }),
    verifiedTournaments: verified
  };
}

module.exports = {
  createTournamentNcbStore,
  rowsOf,
  DUPLICATE_KEY,
  // Exported for the gate on the same footing as `rowsOf` and `DUPLICATE_KEY`: the deal fingerprint is the
  // byte the provenance guard compares, so an arm must exercise THE FUNCTION THE STORE USED to write it,
  // not a re-implementation that can drift and certify a stale start as unchanged.
  boardDealFingerprint,
  PROVENANCE,
  // Exported for the gate on the same footing as `rowsOf` and `DUPLICATE_KEY`: the arms must exercise
  // THE RULE THE STORE ACTUALLY USES, not a copy of it that can drift. `containsSensitiveShape` is the
  // gate, so a test that only checks rendered output could pass while the gate itself rot.
  safeUpstreamFragment,
  classifyUpstream,
  containsSensitiveShape,
  UPSTREAM_CATEGORIES
};
