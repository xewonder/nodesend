'use strict';

/*
 * PERSONAL LIBRARY SCHEMA — the role config the mount reads at boot.
 *
 * Same contract shape the club and tournament mounts already honour: table and column NAMES arrive
 * from deployment config as stable ROLE keys, and an unconfigured or partially configured schema
 * yields `{ ok: false, problems }` so the mount answers a named 503. A schema is never guessed to
 * make a screen happy.
 *
 * THE ONE REFUSAL THAT IS LOAD-BEARING FOR PRIVACY: the owner role may not be mapped onto `user_id`.
 * On this vendor `user_id` is the row-ownership slot NCB stamps with the WRITING session, and NodeSend
 * writes every personal row through its dedicated service account — so `user_id` on a personal row is
 * the service account for all rows, and authorising against it would either match everything (every
 * account sees every library) or nothing (every account sees an empty one). Both are the defect
 * `tournaments/tournamentSchema.js` documents; this file refuses it at boot, and the store re-checks
 * it at query time. The proposed application column is `owner_user_id`, carrying the SESSION user id
 * the relay read from `resolveSessionUser` — never a browser-supplied value.
 */

const NCB_ROW_OWNER_COLUMN = 'user_id';
const ROLE_TABLES = ['collections', 'boards', 'plays'];
const ID_TABLE = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;

/**
 * @param {object} env
 * Reads PERSONAL_NCB_SCHEMA_FILE | PERSONAL_NCB_SCHEMA_JSON:
 *   {
 *     "tables": { "collections": "personal_collections", "boards": "personal_boards",
 *                 "plays": "personal_board_plays" },
 *     "columns": { "owner": "owner_user_id" }
 *   }
 * Column roles beyond `owner` are fixed by the frozen client contract (the frontend repository port
 * and §3 of the migration proposal name them), so they are NOT configurable here: a deployment that
 * could rename `board_number` could also rename it out of the composite unique, and the whole point
 * of that key is that it cannot drift.
 */
function readPersonalSchemaConfig(env = {}) {
  const problems = [];
  const rawInline = String(env.PERSONAL_NCB_SCHEMA_JSON ?? '').trim();
  const filePath = String(env.PERSONAL_NCB_SCHEMA_FILE ?? '').trim();
  let parsed = null;

  if (rawInline !== '') {
    try {
      parsed = JSON.parse(rawInline);
    } catch {
      problems.push('PERSONAL_NCB_SCHEMA_JSON is not valid JSON');
    }
  } else if (filePath !== '') {
    try {
      const fs = require('node:fs');
      parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    } catch (error) {
      problems.push(`PERSONAL_NCB_SCHEMA_FILE unreadable (${error?.name || 'error'})`);
    }
  } else {
    problems.push('no personal schema configured (set PERSONAL_NCB_SCHEMA_JSON or PERSONAL_NCB_SCHEMA_FILE)');
  }

  if (parsed && typeof parsed === 'object') {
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
      problems.push(`schema.columns.owner may not be "${NCB_ROW_OWNER_COLUMN}": on this vendor that column is NCB's row-ownership stamp of the WRITING session — the service account here — and cannot identify the person a private library belongs to. Point it at an application column (proposed: owner_user_id).`);
    }
    if (problems.length === 0) {
      return {
        ok: true,
        problems: [],
        schema: {
          tables: { collections: tables.collections, boards: tables.boards, plays: tables.plays },
          columns: { owner },
          // The fixed column grammar of §3 of the migration proposal. Naming them here (rather than
          // letting a caller invent them per request) is what keeps the composite-unique rule real.
          boardColumns: Object.freeze({
            id: 'id', collectionId: 'collection_id', boardNumber: 'board_number',
            boardNumberSource: 'board_number_source', sourceOrdinal: 'source_ordinal',
            dealer: 'dealer', vulnerability: 'vulnerability', vulnerabilitySource: 'vulnerability_source',
            handsJson: 'hands_json', dealFingerprint: 'deal_fingerprint', sourceJson: 'source_json',
            sourceFilename: 'source_filename', importedAt: 'imported_at'
          }),
          collectionColumns: Object.freeze({
            id: 'id', name: 'name', visibility: 'visibility',
            contractVersion: 'contract_version', createdAt: 'created_at', updatedAt: 'updated_at'
          }),
          playColumns: Object.freeze({
            id: 'id', boardId: 'board_id', collectionId: 'collection_id',
            recordedHandId: 'recorded_hand_id', outcomeJson: 'outcome_json', playedAt: 'played_at'
          })
        }
      };
    }
  }

  return { ok: false, schema: null, problems };
}

module.exports = { readPersonalSchemaConfig, NCB_ROW_OWNER_COLUMN, ROLE_TABLES };
