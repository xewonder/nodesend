'use strict';

/*
 * THE BIDDING CONTENT TABLE NAMES, in one file, for the same reason `ncb/personalTables.js` exists:
 * TWO modules must refuse them identically — `ncb/gateway.js` (blocked by name on every verb of the
 * generic relay and on the anonymous public-data read) and `bidding/` (the only path allowed to serve
 * them). A constant defined twice is a constant that drifts.
 *
 * WHY THE BLOCK IS LOAD-BEARING HERE AND NOT MERELY TIDY. The four tables split into two security
 * families and the generic relay cannot tell them apart:
 *   · `bidding_question_banks`, `bidding_questions`, `bidding_question_decisions` are SHARED CONTENT
 *     written by the service account. Exposure rules (only `status='validated'` inside a
 *     `channel='published'` bank; draft / needs_review / withdrawn unreachable) are computed by the
 *     `/bidding` routes. Through `/ncb/data/read/bidding_questions` a browser would get raw rows —
 *     including unreleased drafts, which is the content-side equivalent of shipping the answer key.
 *   · `bidding_question_attempts` is PLAYER HISTORY, and vendor row isolation is absent on this
 *     deployment (`1b3759b`), so a generic read of it hands one account another account's record of
 *     what they got wrong.
 * There is therefore no verb of these tables that belongs on a browser-reachable generic path. The
 * dedicated routes answer content reads and the learner's OWN history writes; import, correction and
 * withdrawal are service-authenticated (`bidding/biddingAuthorization.js`), never browser writes.
 */

const BIDDING_TABLES = Object.freeze([
  'bidding_question_banks', 'bidding_questions', 'bidding_question_decisions', 'bidding_question_attempts'
]);
const BIDDING_GATEWAY_REFUSAL = 'bidding_via_gateway_only';
const BIDDING_GATEWAY_DETAIL = 'bidding content and attempt history are served only by the /bidding routes, which apply the published/validated exposure rule and derive history ownership from the validated session; the generic table relay refuses them on every verb';

module.exports = { BIDDING_TABLES, BIDDING_GATEWAY_REFUSAL, BIDDING_GATEWAY_DETAIL };
