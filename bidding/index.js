'use strict';

/*
 * BIDDING PRACTICE — the mount point bridge.js uses. Same shape as `personal/index.js`, for the same
 * reason: the router is mounted UNCONDITIONALLY so that an unconfigured deployment answers a NAMED 503
 * instead of a 404. A 404 says "NodeSend has no bidding content routes", which is false; the 503 says
 * "the routes are here and the content store is not", which is the truth the frontend's repository port
 * mirrors (docs/BIDDING-CONTENT-STORE-CONTRACT.md §2).
 *
 * A STORE IS BUILT ONLY WHEN EVERY HALF IS PRESENT AND VALID:
 *   1. CLUB_NCB_EMAIL + CLUB_NCB_PASSWORD — the same dedicated service account the club, tournament and
 *      personal mounts sign in with. One sign-in, one cooldown; a second credential pool for the same
 *      vendor would be a second rate limit to trip and a second identity to audit.
 *   2. BIDDING_NCB_SCHEMA_JSON XOR BIDDING_NCB_SCHEMA_FILE — validated by bidding/biddingSchema.js, which
 *      REFUSES `user_id` as the owner mapping, refuses an ambiguous both-set config, requires the
 *      contract §1 enumerations, and names every missing role.
 * A failure in either half yields `store: null`, and the routes refuse with `bidding_store_unavailable`
 * plus the schema's own problem list in the detail. No empty library is ever invented because a table
 * was missing, and no generic NCB fallback is attempted.
 */

const { createNcbAccountClient, readClubAccountConfig, assertNotFrontendFacing } = require('../clubs/ncbAccountClient.js');
const { readBiddingSchemaConfig } = require('./biddingSchema.js');
const { createBiddingNcbStore } = require('./biddingNcbStore.js');
const { createBiddingContentService } = require('./biddingContentService.js');
const { createBiddingRouter, BIDDING_ROUTES } = require('./biddingAuthorization.js');

function buildBiddingMount({ env = process.env, authenticate, clubAccount = null, fetchImpl, now = Date.now } = {}) {
  if (typeof authenticate !== 'function') throw new TypeError('buildBiddingMount needs the relay session authenticator');

  const schemaConfig = readBiddingSchemaConfig(env);
  const account = readClubAccountConfig(env);
  const frontend = assertNotFrontendFacing(env);

  const finish = ({ store, service, client, reason, detail }) => ({
    router: createBiddingRouter({ store, service, authenticate, env, schema: schemaConfig.schema }),
    configured: Boolean(store),
    reason: store ? null : (reason || 'bidding_store_unavailable'),
    detail: store ? '' : String(detail || ''),
    routes: BIDDING_ROUTES,
    store, service,
    status() {
      return {
        configured: Boolean(store),
        reason: store ? null : (reason || 'bidding_store_unavailable'),
        // Presence flags only: no email, no password, no token, no table contents, no schema values.
        account: client ? client.status() : { configured: false, sessionActive: false, identityVerified: false },
        schema: schemaConfig.ok ? { configured: true, problems: [] } : { configured: false, problems: schemaConfig.problems },
        serviceWrites: eq(env.BIDDING_SERVICE_TOKEN) === '' ? 'refused (bidding_service_unconfigured)' : 'token configured',
        routes: BIDDING_ROUTES.length
      };
    }
  });

  if (!account.ok) return finish({ store: null, service: null, client: null, reason: account.reason, detail: account.detail });
  if (!frontend.ok) return finish({ store: null, service: null, client: null, reason: frontend.reason, detail: frontend.detail });
  if (!schemaConfig.ok) {
    return finish({
      store: null, service: null, client: null,
      reason: 'bidding_schema_unconfigured',
      detail: schemaConfig.problems.join('; ')
    });
  }

  let client = clubAccount && clubAccount.configured === true ? clubAccount : null;
  if (!client) {
    const built = createNcbAccountClient({ env, ...(fetchImpl ? { fetchImpl } : {}) });
    if (built.unavailable) {
      return finish({ store: null, service: null, client: null, reason: built.unavailable.reason, detail: built.unavailable.detail });
    }
    client = built;
  }
  if (!client?.configured) {
    return finish({ store: null, service: null, client, reason: 'bidding_account_unconfigured', detail: 'The dedicated service-account client is not usable.' });
  }

  try {
    const store = createBiddingNcbStore({ client, schema: schemaConfig.schema, now });
    const service = createBiddingContentService({ store, schema: schemaConfig.schema, now });
    return finish({ store, service, client, reason: null, detail: '' });
  } catch (error) {
    return finish({
      store: null, service: null, client,
      reason: 'bidding_store_construction_failed',
      detail: String(error?.name || error || 'failed')
    });
  }
}

const eq = (value) => String(value ?? '').trim();

function describeBiddingStoreState(env = process.env) {
  const schema = readBiddingSchemaConfig(env);
  if (!schema.ok) return `bidding content store INACTIVE — bidding_schema_unconfigured (${schema.problems[0]})`;
  const account = readClubAccountConfig(env);
  if (!account.ok) return `bidding content store INACTIVE — ${account.reason}`;
  return 'bidding content store CONFIGURED (signs in lazily on the first /bidding request; content writes need BIDDING_SERVICE_TOKEN)';
}

function biddingHealth(mount) {
  if (!mount) return { configured: false, reason: 'bidding_mount_not_built', routes: 0 };
  const state = mount.status();
  return {
    configured: state.configured,
    reason: state.reason,
    routes: state.routes,
    playerRoutes: BIDDING_ROUTES.filter((route) => route.actor === 'player').length,
    serviceRoutes: BIDDING_ROUTES.filter((route) => route.actor === 'service').length,
    sessionActive: state.account?.sessionActive === true,
    identityVerified: state.account?.identityVerified === true
  };
}

module.exports = { buildBiddingMount, describeBiddingStoreState, biddingHealth, BIDDING_ROUTES };
