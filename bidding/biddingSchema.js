'use strict';

/*
 * BIDDING CONTENT SCHEMA — the role config the `/bidding` mount reads at boot.
 *
 * Same contract the club, tournament and personal mounts already honour (`personal/personalSchema.js`
 * is the closest precedent): table and column NAMES arrive from deployment config as stable ROLE keys,
 * a partially configured schema yields `{ ok: false, problems }`, the mount builds NO store, and every
 * route answers a NAMED 503. An unconfigured content store never degrades into an empty library — an
 * empty list is a statement about the content ("there is nothing for you") and the relay has not
 * earned the right to make it. `bidding_content_store_unconfigured` is the truth: the routes exist,
 * the store does not.
 *
 * ONE OF, NEVER BOTH: `BIDDING_NCB_SCHEMA_JSON` or `BIDDING_NCB_SCHEMA_FILE`. Both set is a REFUSAL
 * rather than a precedence rule, because a deployment that silently prefers one of two live configs is
 * a deployment whose operator cannot say which schema the running process obeyed. (The personal family
 * reads them as an if/else chain; this family is stricter on advice of the same incident review that
 * made the boot-time refusal the load-bearing one, and the difference is documented in
 * docs/BIDDING-CONTENT-STORE-CONTRACT.md §1.)
 *
 * THE OWNERSHIP TRAP, REFUSED TWICE. `user_id` on this vendor is NCB's row-ownership stamp of the
 * WRITING session. NodeSend writes content AND relays learner history through its dedicated service
 * account, so on a relay-written row `user_id` names the service account for every row — filtering
 * history on it matches everything or nothing, and the "nothing" branch is invisible because an empty
 * history looks like a successful answer. That is the 2026-11-19/21 incident class: it failed SILENTLY,
 * with a 200. So this file refuses `columns.owner = "user_id"` at boot, the store re-asserts the owner
 * per returned row, and the gate proves the trap is real by asserting that a writer-stamp filter
 * returns ZERO rows for a learner whose history demonstrably exists.
 *
 * THE ENUMERATIONS ARE CONFIG, NOT CODE. Contract §1 makes category, difficulty, bidding system and
 * convention card members of the FRONTEND's existing vocabularies (`PRACTICE_CATEGORIES`,
 * `PRACTICE_DIFFICULTIES`, `conventionRegistry`), and makes a value outside them a layer-1 failure
 * rather than a fallback. This repository does not own those lists, so it does not copy them — a copy
 * is a second authority that drifts the first time the frontend adds a category. The deployment supplies
 * them, and a bank item naming a value outside them is refused by name (`unknown_enumeration`). Missing
 * enumerations are themselves a boot refusal: a store that cannot check §1 must not serve §1 content.
 */

const NCB_ROW_OWNER_COLUMN = 'user_id';
const ROLE_TABLES = ['banks', 'questions', 'decisions', 'attempts'];
const ID_TABLE = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const ENUM_FIELDS = ['categories', 'difficulties', 'bidding_systems', 'convention_cards'];
const canonical = (value) => String(value ?? '').trim().toLowerCase();

const DEFAULT_LIMITS = Object.freeze({
  // A page is what ONE session fetch sees. The scan bound is how many shard reads one selection may
  // issue before it must answer; together they are the reason no request is ever "the whole library".
  page_size: 20,
  max_page_size: 50,
  max_scan_reads: 8,
  // Shard reads a selection may issue while the page is STILL EMPTY. Once anything has been served the
  // budget falls back to `max_scan_reads`, so a wide page can never become a library scan; the extra
  // headroom exists because an empty answer to a request for one board is a delivery failure wearing the
  // clothes of a bound (measured 2026-12-09 on the browser's warm path).
  max_fill_reads: 24,
  shard_count: 64,
  max_rows_per_scan: 200,
  recent_window: 200,
  // How many recently-SHOWN uids one selection consults. The client's recency ledger is smaller than
  // this by construction (`practiceRecency` MAX_LEDGER 60 / AVOID_RECENT 24), so a normal request is
  // never clamped; the ceiling exists so a caller cannot widen the exclusion list into an unbounded
  // query string. Oversize is clamped at the newest entries and REPORTED (`selection.recentDropped`).
  recent_list_max: 60,
  max_attempts_per_owner: 50000
});

/**
 * @param {object} env
 * Reads BIDDING_NCB_SCHEMA_FILE | BIDDING_NCB_SCHEMA_JSON:
 *   {
 *     "tables": { "banks": "bidding_question_banks", "questions": "bidding_questions",
 *                 "decisions": "bidding_question_decisions", "attempts": "bidding_question_attempts" },
 *     "columns": { "owner": "owner_user_id" },
 *     "bank": { "bank_uid": "greta-bidding-practice" },
 *     "enumerations": { "categories": ["opening","response","competitive","double","slam"],
 *                       "difficulties": ["easy","medium","difficult"],
 *                       "bidding_systems": ["sayc","precision"],
 *                       "convention_cards": ["none","responsive_responses_after_double","…"] },
 *     "limits": { "page_size": 20, "shard_count": 64 }            // optional, bounds-checked below
 *   }
 * Every other column name is FIXED by the frozen contract below, for the reason `personalSchema.js`
 * gives: a deployment that could rename `active_slot` could also rename it out of the unique that makes
 * exactly-one-current-revision true, and that key is the whole point of the revision design.
 */
function readBiddingSchemaConfig(env = {}) {
  const problems = [];
  const rawInline = String(env.BIDDING_NCB_SCHEMA_JSON ?? '').trim();
  const filePath = String(env.BIDDING_NCB_SCHEMA_FILE ?? '').trim();
  let parsed = null;

  if (rawInline !== '' && filePath !== '') {
    problems.push('BIDDING_NCB_SCHEMA_JSON and BIDDING_NCB_SCHEMA_FILE are both set; exactly one is allowed, so the running process cannot be ambiguous about which schema it obeyed');
    return { ok: false, schema: null, problems };
  }
  if (rawInline !== '') {
    try {
      parsed = JSON.parse(rawInline);
    } catch {
      problems.push('BIDDING_NCB_SCHEMA_JSON is not valid JSON');
    }
  } else if (filePath !== '') {
    try {
      const fs = require('node:fs');
      parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    } catch (error) {
      problems.push(`BIDDING_NCB_SCHEMA_FILE unreadable (${error?.name || 'error'})`);
    }
  } else {
    problems.push('no bidding content schema configured (set BIDDING_NCB_SCHEMA_JSON or BIDDING_NCB_SCHEMA_FILE)');
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    // A syntactically-present but non-object body is the same class of failure as a missing one: the
    // roles below cannot be read, so nothing is guessed and every problem already collected is named.
    return { ok: false, schema: null, problems };
  }

  const tables = parsed.tables ?? {};
  const names = [];
  for (const role of ROLE_TABLES) {
    const name = String(tables[role] ?? '').trim();
    if (name === '') {
      problems.push(`schema.tables.${role} is missing`);
      continue;
    }
    if (!ID_TABLE.test(name)) problems.push(`schema.tables.${role} is not a table identifier: ${name.slice(0, 64)}`);
    if (names.includes(name)) problems.push(`schema table names must be distinct (${name} used twice)`);
    names.push(name);
    tables[role] = name;
  }

  const owner = String((parsed.columns ?? {}).owner ?? '').trim();
  if (owner === '') problems.push('schema.columns.owner is missing');
  if (owner === NCB_ROW_OWNER_COLUMN) {
    problems.push(`schema.columns.owner may not be "${NCB_ROW_OWNER_COLUMN}": on this vendor that column is NCB's row-ownership stamp of the WRITING session — the service account for everything this relay writes — so learner history filtered on it answers "no history" for every real learner. Point it at an application column (proposed: owner_user_id).`);
  }

  const bankUid = String((parsed.bank ?? {}).bank_uid ?? '').trim();
  if (bankUid === '') problems.push('schema.bank.bank_uid is missing (the served library must name the bank it reads; there is no default bank)');
  // The CONTENT owner: whose rows these are in the application's own accounting, written by the import
  // service from deployment config. It is NOT a session value and NOT the vendor stamp; a deployment
  // that could point it at `user_id` would re-open the trap the owner column above refuses.
  const bankOwner = String((parsed.bank ?? {}).owner_user_id ?? '').trim();
  if (bankOwner === '') problems.push('schema.bank.owner_user_id is missing (content rows name an application owner; there is no default)');
  if (bankOwner === NCB_ROW_OWNER_COLUMN) problems.push('schema.bank.owner_user_id must be a user id, not the column name "user_id"');

  const enums = parsed.enumerations ?? {};
  const clean = {};
  for (const field of ENUM_FIELDS) {
    const list = enums[field];
    if (!Array.isArray(list) || list.length === 0) {
      problems.push(`schema.enumerations.${field} is missing or empty (contract §1 refuses a bank value outside the app's vocabulary, which requires knowing that vocabulary)`);
      continue;
    }
    const values = list.map(canonical).filter((v) => v !== '');
    if (new Set(values).size !== values.length) problems.push(`schema.enumerations.${field} has duplicates`);
    // E4 (errata): difficulty is a MEMBER of the app PRACTICE_DIFFICULTIES vocabulary
    // ('easy'|'medium'|'difficult'), NOT an integer. Contract v2 §5 wrote `difficulty: 1` and §7 typed the
    // column INT, which contradicts §1's own rule. A numeric scale kept "for ordering" would be the
    // second authority §5 forbids, so the value stored is the token and any ordering is the query's or
    // the adapter's mapping. The shape check below therefore refuses digits-as-tokens silently accepted
    // as numbers and requires a lowercase word.
    for (const value of values) {
      // The bound is the column width (VARCHAR(64)), not a guess at how long a word may be: real
      // registry ids are long (`responsive_responses_after_double` is 33 characters), and a shape rule
      // that silently rejected one would refuse the whole deployment's config.
      if (!/^[a-z][a-z0-9_]{0,63}$/.test(value)) problems.push(`schema.enumerations.${field} member "${value.slice(0, 70)}" is not a lowercase vocabulary token`);
    }
    clean[field] = values;
  }

  const limits = { ...DEFAULT_LIMITS, ...(parsed.limits ?? {}) };
  const boundChecks = [
    ['page_size', 1, 50], ['max_page_size', 1, 200], ['max_scan_reads', 1, 32],
    ['max_fill_reads', 1, 64],
    ['shard_count', 4, 1024], ['max_rows_per_scan', 10, 1000], ['recent_window', 10, 2000],
    ['recent_list_max', 1, 200]
  ];
  for (const [key, min, max] of boundChecks) {
    const value = Number(limits[key]);
    if (!Number.isInteger(value) || value < min || value > max) {
      problems.push(`schema.limits.${key} must be an integer in ${min}..${max} (got ${JSON.stringify(limits[key])})`);
      limits[key] = DEFAULT_LIMITS[key];
    }
  }
  if (Number(limits.page_size) > Number(limits.max_page_size)) {
    problems.push(`schema.limits.page_size (${limits.page_size}) exceeds max_page_size (${limits.max_page_size})`);
  }
  // The selection bound that makes "never the whole library" arithmetic rather than intent: a page is
  // filled from at most max_scan_reads shard reads of at most max_rows_per_scan rows each. `fillCeiling`
  // is the wider worst case that applies only while the page is still EMPTY (see max_fill_reads), and it
  // is reported alongside so an operator can read both numbers off the payload instead of reconstructing
  // them from config.
  const scanCeiling = Number(limits.max_scan_reads) * Number(limits.max_rows_per_scan);
  const fillCeiling = Number(limits.max_fill_reads) * Number(limits.max_rows_per_scan);

  if (problems.length === 0) {
    return {
      ok: true,
      problems: [],
      schema: {
        tables: Object.freeze({
          banks: tables.banks, questions: tables.questions, decisions: tables.decisions, attempts: tables.attempts
        }),
        columns: Object.freeze({ owner, ncbRowOwner: NCB_ROW_OWNER_COLUMN }),
        bank: Object.freeze({ bankUid, ownerUserId: bankOwner, ownerValue: bankOwner }),
        enumerations: Object.freeze({
          categories: Object.freeze(clean.categories),
          difficulties: Object.freeze(clean.difficulties),
          bidding_systems: Object.freeze(clean.bidding_systems),
          convention_cards: Object.freeze(clean.convention_cards)
        }),
        limits: Object.freeze(limits),
        scanCeiling,
        fillCeiling,
        // The fixed column grammar of the proposed §7 v2 schema, named here so no caller can invent a
        // column per request. `active_slot` and `select_shard` are the two the revision and pagination
        // designs depend on; both are PROPOSED (reports/h18/STORE/CONTENT-DDL-PROPOSAL.md).
        bankColumns: Object.freeze({
          id: 'id', owner: owner, bankUid: 'bank_uid', bankVersion: 'bank_version', channel: 'channel',
          contractVersion: 'contract_version', digestAlg: 'digest_alg', contentDigest: 'content_digest',
          itemCount: 'item_count', coverageJson: 'coverage_json', publishedAt: 'published_at',
          createdAt: 'created_at', updatedAt: 'updated_at'
        }),
        questionColumns: Object.freeze({
          id: 'id', bankId: 'bank_id', owner: owner, questionUid: 'question_uid', revision: 'revision',
          activeSlot: 'active_slot', status: 'status', difficulty: 'difficulty',
          biddingSystem: 'bidding_system', categoriesCsv: 'categories_csv', conventionCard: 'convention_card',
          dealJson: 'deal_json', branchGraphJson: 'branch_graph_json', structureDigest: 'structure_digest',
          contentDigest: 'content_digest', digestAlg: 'digest_alg', metaJson: 'meta_json',
          reviewBy: 'review_by', reviewedOn: 'reviewed_on',
          publishedAt: 'published_at', withdrawnAt: 'withdrawn_at', selectShard: 'select_shard',
          createdAt: 'created_at', updatedAt: 'updated_at'
        }),
        decisionColumns: Object.freeze({
          id: 'id', questionRowId: 'question_row_id', decisionUid: 'decision_uid', seq: 'seq',
          learnerSeat: 'learner_seat', dealer: 'dealer', auctionJson: 'auction_json', bandsJson: 'bands_json',
          explanationJson: 'explanation_json', promptJson: 'prompt_json', nextJson: 'next_json',
          createdAt: 'created_at', updatedAt: 'updated_at'
        }),
        attemptColumns: Object.freeze({
          id: 'id', owner: owner, bankId: 'bank_id', questionRowId: 'question_row_id',
          questionUid: 'question_uid', revision: 'revision', contentDigest: 'content_digest',
          decisionUid: 'decision_uid', learnerSeat: 'learner_seat', chosenCall: 'chosen_call',
          band: 'band', verdict: 'verdict', gradingAuthority: 'grading_authority',
          answeredAt: 'answered_at', createdAt: 'created_at', updatedAt: 'updated_at'
        })
      }
    };
  }
  return { ok: false, schema: null, problems };
}

module.exports = { readBiddingSchemaConfig, NCB_ROW_OWNER_COLUMN, ROLE_TABLES, DEFAULT_LIMITS, canonical };
