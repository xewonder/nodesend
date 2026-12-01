'use strict';

/*
 * THE PERSONAL TABLE NAMES, in one file, because TWO modules must refuse them identically:
 * `ncb/gateway.js` (blocked by name on every verb of the generic relay, and on the anonymous
 * public-data read) and `personal/` (which is the ONLY path allowed to serve them). A constant
 * defined twice is a constant that drifts; the tournament family learned that as a defect
 * (`1b3759b`), and this file is the personal family not repeating it.
 */

const PERSONAL_TABLES = Object.freeze(['personal_collections', 'personal_boards', 'personal_board_plays']);
const PERSONAL_GATEWAY_REFUSAL = 'personal_via_gateway_only';
const PERSONAL_GATEWAY_DETAIL = 'personal library rows are served only by the /personal routes, which derive ownership from the validated session and read the row owner from storage; the generic table relay refuses them on every verb';

module.exports = { PERSONAL_TABLES, PERSONAL_GATEWAY_REFUSAL, PERSONAL_GATEWAY_DETAIL };
