'use strict';

/*
 * PERSONAL LIBRARY — the mount point bridge.js uses.
 *
 *   buildPersonalMount({ env, authenticate, clubAccount })  ->  { router, configured, reason, status() }
 *
 * Mounted UNCONDITIONALLY, for the reason `clubs/index.js` states and tournaments inherit: an
 * unconfigured deployment that answers 404 reads as "NodeSend has no personal library", which is a
 * false statement; mounted-always with a named 503 tells the truth — the routes are here, the storage
 * is not. That named 503 is also the state the frontend's `createServerPersonalLibraryRepository`
 * mirrors with `not_migrated`, so the two halves of the port agree without either reading the other.
 *
 * A STORE IS BUILT ONLY WHEN BOTH HALVES ARE PRESENT AND VALID:
 *   1. CLUB_NCB_EMAIL + CLUB_NCB_PASSWORD (the dedicated service account, the same credential pool —
 *      one sign-in, one cooldown, exactly the arrangement tournaments/index.js documents);
 *   2. PERSONAL_NCB_SCHEMA_FILE | PERSONAL_NCB_SCHEMA_JSON (the three-table role config, validated by
 *      personal/personalSchema.js, which REFUSES `user_id` as the owner mapping).
 *
 * THE AUTHORITY MODEL, in one paragraph, because this is a privacy feature and the alternative is a
 * sentence that reads like one: identity comes from `resolveSessionUser` via the `authenticate`
 * adapter — never a body field, never a query field, never the vendor-stamped `user_id` column, which
 * on this deployment names the service account on every row the relay wrote. The row's owner is read
 * FROM STORAGE before any decision, and the generic relay is blocked from these tables by name
 * (`ncb/personalTables.js`, armed in `ncb/gateway.js`) so there is no second, weaker door. RLS on the
 * vendor side is containment, not authority — `1b3759b` measured why.
 */

const { createNcbAccountClient, readClubAccountConfig, assertNotFrontendFacing } = require('../clubs/ncbAccountClient.js');
const { readPersonalSchemaConfig } = require('./personalSchema.js');
const { createPersonalNcbStore } = require('./personalNcbStore.js');
const { createPersonalRouter, PERSONAL_ROUTES } = require('./personalAuthorization.js');

function buildPersonalMount({ env = process.env, authenticate, clubAccount = null, fetchImpl, limits = {} } = {}) {
  if (typeof authenticate !== 'function') {
    throw new TypeError('buildPersonalMount needs the relay session authenticator');
  }

  const account = readClubAccountConfig(env);
  if (!account.ok) return finish({ store: null, client: null, reason: account.reason, detail: account.detail });
  const frontend = assertNotFrontendFacing(env);
  if (!frontend.ok) return finish({ store: null, client: null, reason: frontend.reason, detail: frontend.detail });

  let client = clubAccount && clubAccount.configured === true ? clubAccount : null;
  if (!client) {
    const built = createNcbAccountClient({ env, ...(fetchImpl ? { fetchImpl } : {}) });
    if (built.unavailable) {
      return finish({ store: null, client: null, reason: built.unavailable.reason, detail: built.unavailable.detail });
    }
    client = built;
  }
  if (!client?.configured) {
    return finish({ store: null, client: null, reason: 'personal_account_unconfigured', detail: 'The dedicated service-account client is not usable.' });
  }

  const schema = readPersonalSchemaConfig(env);
  if (!schema.ok) {
    return finish({ store: null, client, reason: 'personal_schema_unconfigured', detail: schema.problems.join('; ') });
  }

  let store = null;
  let reason = null;
  let detail = '';
  try {
    store = createPersonalNcbStore({ client, schema: schema.schema });
  } catch (error) {
    store = null;
    reason = 'personal_store_construction_failed';
    detail = String(error?.name || error || 'failed');
  }
  return finish({ store, client, reason, detail });

  function finish({ store: builtStore, client: builtClient, reason: why, detail: whyDetail }) {
    return {
      router: createPersonalRouter({ store: builtStore, authenticate, limits }),
      configured: Boolean(builtStore),
      reason: builtStore ? null : (why || 'personal_store_unavailable'),
      detail: builtStore ? '' : String(whyDetail || ''),
      routes: PERSONAL_ROUTES,
      store: builtStore,
      status() {
        return {
          configured: Boolean(builtStore),
          reason: builtStore ? null : (why || 'personal_store_unavailable'),
          // Presence flags only: no email, no password, no token, no table contents.
          account: builtClient ? builtClient.status() : { configured: false, sessionActive: false, identityVerified: false },
          routes: PERSONAL_ROUTES.length
        };
      }
    };
  }
}

function describePersonalStoreState(env = process.env) {
  const account = readClubAccountConfig(env);
  if (!account.ok) return `personal library storage INACTIVE — ${account.reason}`;
  const schema = readPersonalSchemaConfig(env);
  if (!schema.ok) return `personal library storage INACTIVE — personal_schema_unconfigured (${schema.problems[0]})`;
  return 'personal library storage CONFIGURED (signs in lazily on first personal request)';
}

function personalHealth(mount) {
  if (!mount) return { configured: false, reason: 'personal_mount_not_built', routes: 0 };
  const state = mount.status();
  return {
    configured: state.configured,
    reason: state.reason,
    routes: state.routes,
    sessionActive: state.account.sessionActive === true,
    identityVerified: state.account.identityVerified === true
  };
}

module.exports = { buildPersonalMount, describePersonalStoreState, personalHealth, PERSONAL_ROUTES };
