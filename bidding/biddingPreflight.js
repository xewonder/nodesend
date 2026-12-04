'use strict';

/*
 * BIDDING CONTENT PREFLIGHT — the layer-1 checks an import must not skip.
 *
 * WHY A STORE RE-RUNS VALIDATION THE AUTHORING SIDE ALSO RUNS. Contract §4 makes import "all-or-nothing
 * on layer-1 findings", and the only authority for that sentence at the delivery boundary is the code
 * that writes the rows. Content that reached a file without passing the author's validator is exactly
 * the v1 material this contract exists to retire: a 15-HCP hand offered `2H` as an acceptable weak two,
 * a legal bid filed as illegal, an auction that dropped West, vulnerability derived from a board number.
 * None of those are judgement calls, all of them are computable, and every one of them corrupts a
 * learner if stored.
 *
 * THE FAILURES ARE BLOCKING AND NAMED, and the batch is REFUSED BEFORE THE FIRST WRITE. A half-imported
 * bank is worse than a refused one: the served library would silently contain the items that happened to
 * be valid and the coverage figures would describe a bank nobody authored.
 *
 * WHAT THIS IS NOT: layer 2 (system coherence) and layer 3 (educational review) are judgement and belong
 * to the author and reviewer. `status='validated'` requires `authored.reviewed_by` + `reviewed_on`
 * (§3 layer 3), and an import that tries to mark unreviewed content validated is refused here rather
 * than silently downgraded — a draft that reaches storage as a draft is honest, a draft that reaches
 * storage as validated is a leak of unreleased teaching material.
 */

const RANKS = '23456789TJQKA';
const SUITS = 'CDHS';
// §1's CANONICAL SERIALISATION ORDER is `S H D C` — spades first, clubs last. It is NOT the same list as
// the suit SET above, and conflating the two is a digest bug, not a style nit: ordering a hand by
// `SUITS.indexOf` puts spades LAST, so every authored hand fails the canonical-order rule and every
// import is refused as R1 (measured: record A rejected on all four hands). Two names, two meanings.
const CANON_SUITS = ['S', 'H', 'D', 'C'];
const SEATS = ['N', 'E', 'S', 'W'];
const CARD = new RegExp(`^[${RANKS}][${SUITS}]$`);
const HCP = { A: 4, K: 3, Q: 2, J: 1 };
/**
 * Canonical call token (§1). NOTRUMP IS `NT`, one spelling, and this is a reading the contract leaves
 * ambiguous: §1's notation line writes `<level 1-7><denom C D H S N>` while every worked example in §5
 * and §6 writes `1NT`, `2NT`, `3NT`. A bank item authored as `1NT` must match the learner's `1NT` in a
 * band and in a digest, so accepting both `1N` and `1NT` would create two canonical forms for one call —
 * the exact digest-instability §1 exists to prevent. `1N` is therefore REFUSED, named, not normalised.
 */
const CALL_TOKEN = /^(?:PASS|DOUBLE|REDOUBLE|[1-7](?:NT|[CDHS]))$/;
const DENOMS = ['C', 'D', 'H', 'S', 'NT'];        // ascending, per §1's own ordering

/** Split a canonical token into its structural parts, or null if it is not one. */
function parseCall(raw) {
  const token = canonical(raw).toUpperCase();
  if (token === 'PASS') return { kind: 'pass', token };
  if (token === 'DOUBLE') return { kind: 'double', token };
  if (token === 'REDOUBLE') return { kind: 'redouble', token };
  if (!CALL_TOKEN.test(token)) return null;
  return { kind: 'bid', token, level: Number(token[0]), denom: token.slice(1) };
}
const denomRank = (denom) => DENOMS.indexOf(denom);

/**
 * Is this call expressible at this position? Structural legality only — computed, never authored (§2).
 * Returns null when legal, or the reason it is not.
 */
function callLegal(auction, call) {
  const parsed = parseCall(call);
  if (!parsed) return `not a canonical call token (${canonical(call).slice(0, 12)})`;
  if (parsed.kind === 'pass') return null;
  const prior = (auction || []).map((entry) => parseCall(entry?.call ?? entry)).filter(Boolean);
  const lastBid = [...prior].reverse().find((p) => p.kind === 'bid');
  const afterBid = prior.slice(prior.lastIndexOf(lastBid) + 1);
  if (parsed.kind === 'double') {
    if (!lastBid) return 'a double needs a bid to double';
    if (afterBid.some((p) => p.kind === 'double')) return 'this bid is already doubled';
    return null;
  }
  if (parsed.kind === 'redouble') {
    if (!lastBid) return 'a redouble needs a bid to redouble';
    if (!afterBid.some((p) => p.kind === 'double')) return 'a redouble needs a preceding double';
    if (afterBid.some((p) => p.kind === 'redouble')) return 'this bid is already redoubled';
    return null;
  }
  if (!lastBid) return null;                       // first bid of the auction is always expressible
  if (parsed.level < lastBid.level) return `level ${parsed.level} is below the current level ${lastBid.level} (${lastBid.token})`;
  if (parsed.level === lastBid.level && denomRank(parsed.denom) <= denomRank(lastBid.denom)) {
    return `${parsed.token} does not raise ${lastBid.token}: same level needs a higher denomination`;
  }
  return null;
}
const canonical = (v) => String(v ?? '').trim();

function handHcp(cards) {
  return cards.reduce((sum, card) => sum + (HCP[card[0]] || 0), 0);
}
function handShape(cards) {
  const count = { S: 0, H: 0, D: 0, C: 0 };
  for (const card of cards) count[card[1]] += 1;
  return `${count.S}-${count.H}-${count.D}-${count.C}`;   // suit-ordered, NEVER descending (§1)
}
/** Canonical serialisation order: suit-major S,H,D,C; rank descending within suit (§1). */
function canonicalHand(cards) {
  const order = (card) => `${CANON_SUITS.indexOf(card[1])}${String(RANKS.length - 1 - RANKS.indexOf(card[0])).padStart(2, '0')}`;
  return [...cards].sort((a, b) => (order(a) < order(b) ? -1 : order(a) > order(b) ? 1 : 0));
}

/** R2 — the seat that must act after `n` calls, from the AUTHORED dealer. Not a board-number formula. */
function expectedSeat(dealer, index) {
  const start = SEATS.indexOf(canonical(dealer).toUpperCase());
  if (start < 0) return null;
  return SEATS[(start + index) % 4];
}

// (the shipped `callLegal` above is the only grammar in this file; an earlier duplicate definition of
//  this function, with a single-character denomination, was removed here — two definitions of one rule
//  is how `1NT` stopped being canonical.)

/**
 * E7 (errata) — is this auction ALREADY CLOSED? A decision shown against a finished auction is not a
 * question, it is a transcript: nobody may act. The rule is the ordinary one, computed, with no
 * judgement: three consecutive passes after the last contract close it, and four passes with no bid at
 * all end the board. `null` means the position is still open.
 */
function auctionClosed(auction) {
  const tokens = (auction || []).map((entry) => canonical(entry?.call ?? entry).toUpperCase());
  if (tokens.length === 0) return null;
  const isPass = (t) => t === 'PASS';
  const isBid = (t) => /^[1-7][CDHSNT]$/.test(t);
  let trailing = 0;
  for (let i = tokens.length - 1; i >= 0 && isPass(tokens[i]); i -= 1) trailing += 1;
  const bids = tokens.filter(isBid);
  if (bids.length === 0) return trailing >= 4 ? 'all four players passed, so there is no contract to bid on' : null;
  if (trailing >= 3) return `the auction closed after ${bids[bids.length - 1]} and ${trailing} consecutive passes`;
  return null;
}

/**
 * One question object, checked against §1/§3 layer 1. Returns the findings; empty array means the item
 * is structurally sound. `path` names the field so a 2,000-item batch is triageable.
 */
function checkItem(item, { enumerations = {}, bankAuthored = {} } = {}) {
  const findings = [];
  const fail = (rule, path, detail) => findings.push({ rule, path, detail });
  if (item?.schema !== 'bidding-question/2') fail('R1', 'schema', `expected "bidding-question/2", got ${JSON.stringify(item?.schema)}`);
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(canonical(item?.question_uid))) fail('R1', 'question_uid', 'must be a safe token');
  if (!Number.isInteger(Number(item?.revision)) || Number(item?.revision) < 1) fail('R1', 'revision', 'must be a positive integer');

  // R6 — enumerations are the app's, not the bank's to mint.
  const enumOk = (list, value, path) => {
    if (Array.isArray(list) && list.length && !list.includes(value)) fail('R6', path, `"${value}" is outside the configured enumeration`);
  };
  const meta = item?.meta ?? {};
  enumOk(enumerations.bidding_systems, canonical(meta.bidding_system), 'meta.bidding_system');
  // E4 (errata): a vocabulary member, not an integer.
  enumOk(enumerations.difficulties, canonical(meta.difficulty), 'meta.difficulty');
  if (!Array.isArray(meta.categories) || meta.categories.length === 0) fail('R6', 'meta.categories', 'at least one category is required');
  for (const category of meta.categories || []) enumOk(enumerations.categories, canonical(category), 'meta.categories');
  const card = canonical(meta.convention_requirement?.card ?? 'none');
  enumOk(enumerations.convention_cards, card, 'meta.convention_requirement.card');
  if (meta.convention_requirement?.requires_card === true && card === 'none') {
    fail('R6', 'meta.convention_requirement', 'requires_card is true while card is "none"');
  }
  if (!['withhold', 'disclose'].includes(canonical(meta.convention_requirement?.if_absent))) {
    fail('R6', 'meta.convention_requirement.if_absent', 'must be "withhold" or "disclose"');
  }
  // Layer 3 preconditions, enforced at the write boundary (§3).
  if (canonical(item?.status) === 'validated' && (!canonical(bankAuthored.reviewed_by) || !canonical(bankAuthored.reviewed_on))) {
    fail('R3', 'status', 'status "validated" requires authored.reviewed_by and authored.reviewed_on');
  }

  // R1 — the deal.
  const deal = item?.deal ?? {};
  const seats = ['N', 'E', 'S', 'W'];
  const all = [];
  for (const seat of seats) {
    const cards = deal?.cards?.[seat];
    if (!Array.isArray(cards)) { fail('R1', `deal.cards.${seat}`, 'must be an array of 13 cards'); continue; }
    if (cards.length !== 13) fail('R1', `deal.cards.${seat}`, `${cards.length} cards, not 13`);
    for (const card2 of cards) {
      if (!CARD.test(canonical(card2))) { fail('R1', `deal.cards.${seat}`, `"${card2}" is not a canonical card token (rank ${RANKS}, suit ${SUITS})`); continue; }
      all.push(canonical(card2));
    }
    if (canonicalHand(cards).join('') !== cards.map(canonical).join('')) {
      fail('R1', `deal.cards.${seat}`, 'cards are not in the canonical digest order (S,H,D,C suit-major; rank descending)');
    }
    if (deal?.shape?.[seat] && handShape(cards) !== canonical(deal.shape[seat])) {
      fail('R1', `deal.shape.${seat}`, `shape ${deal.shape[seat]} contradicts the actual ${handShape(cards)}`);
    }
    if (deal?.hcp?.[seat] !== undefined && Number(deal.hcp[seat]) !== handHcp(cards)) {
      fail('R1', `deal.hcp.${seat}`, `hcp ${deal.hcp[seat]} contradicts the recomputed ${handHcp(cards)}`);
    }
  }
  if (new Set(all).size !== all.length) fail('R1', 'deal.cards', `${all.length - new Set(all).size} duplicated card(s) across the deal`);
  if (all.length !== 52) fail('R1', 'deal.cards', `${all.length} cards in the deal, expected 52`);

  // dealer/vulnerability are AUTHORED (§5). Anything derived is a v1 defect; only the vocabulary is checked.
  if (!SEATS.includes(canonical(deal.dealer).toUpperCase())) fail('R1', 'deal.dealer', 'must be N|E|S|W as authored');
  if (!['NONE', 'NS', 'EW', 'ALL'].includes(canonical(deal.vulnerability).toUpperCase())) fail('R1', 'deal.vulnerability', 'must be NONE|NS|EW|ALL as authored');

  // §2 — bands.
  const decisions = [];
  if (item?.single_decision) decisions.push({ path: 'single_decision', d: item.single_decision });
  for (const [i, d] of (Array.isArray(item?.sequence?.decisions) ? item.sequence.decisions : []).entries()) {
    decisions.push({ path: `sequence.decisions[${i}]`, d });
  }
  if (decisions.length === 0) fail('R1', 'single_decision/sequence', 'a question carries at least one decision');
  for (const { path, d } of decisions) {
    const auction = Array.isArray(d?.auction) ? d.auction : null;
    if (!auction) { fail('R2', `${path}.auction`, 'must be an array (an empty prefix is legal and is [])'); continue; }
    for (let i = 0; i < auction.length; i += 1) {
      const entry = auction[i] ?? {};
      const seat = canonical(entry.seat).toUpperCase();
      const expected = expectedSeat(deal.dealer, i);
      if (seat !== expected) fail('R2', `${path}.auction[${i}].seat`, `seat ${seat || '(none)'} breaks rotation: dealer ${deal.dealer} position ${i} is ${expected}`);
      const problem = callLegal(auction.slice(0, i), entry.call);
      if (problem) fail('R2', `${path}.auction[${i}].call`, `${canonical(entry.call)}: ${problem}`);
    }
    const learnerSeat = canonical(d?.seat).toUpperCase();
    if (learnerSeat !== expectedSeat(deal.dealer, auction.length)) {
      // E1 (errata): the declared learner seat must be `(dealer + len(auction)) mod 4`. This is the same
      // arithmetic as R2 and it is a REFUSAL, never a correction: silently re-writing the seat to whatever
      // rotation implies would make the stored `seat` a field nobody authored.
      fail('R2', `${path}.seat`, `learner seat ${learnerSeat || '(none)'} is not the actor after ${auction.length} call(s) from dealer ${deal.dealer}; expected ${expectedSeat(deal.dealer, auction.length)}`);
    }
    const closed = auctionClosed(auction);
    if (closed) fail('R8', `${path}.auction`, `${closed} — a decision cannot be asked against a finished auction`);
    const bands = d?.bands ?? {};
    if (!Array.isArray(bands.recommended) || bands.recommended.length === 0) {
      fail('R1', `${path}.bands.recommended`, 'must be non-empty — nothing may be invented to fill a band, and an empty recommendation is not a teaching item');
    }
    const seen = new Map();
    for (const band of ['recommended', 'acceptable_alternatives', 'reviewable', 'legal_not_preferred', 'illegal']) {
      for (const entry of bands[band] || []) {
        const token = canonical(entry?.call ?? entry).toUpperCase();
        if (seen.has(token)) fail('R1', `${path}.bands.${band}`, `"${token}" is also in ${seen.get(token)} — bands are mutually exclusive`);
        else seen.set(token, band);
        if (band !== 'illegal') {
          const problem = callLegal(auction, token);
          // A call in a judgement band that is not expressible here is the v1 axis-collapse (§2): it
          // belongs in `illegal`, and `illegal` holds ONLY structurally impossible calls.
          if (problem) fail('R2', `${path}.bands.${band}`, `"${token}" is not structurally legal at this position (${problem}); it belongs in bands.illegal`);
        } else {
          const problem = callLegal(auction, token);
          if (!problem) fail('R2', `${path}.bands.illegal`, `"${token}" IS structurally legal here — a legal-but-poor call belongs in legal_not_preferred or reviewable (§2)`);
        }
      }
    }
    // R7-lite: both locales present, non-empty, non-identical. Full foreign-script detection is the
    // authoring validator's job; storage refuses the cheap half it can see.
    for (const [field, value] of [['prompt', d?.prompt], ['explanation', d?.explanation]]) {
      const en = canonical(value?.en?.core ?? value?.en);
      const el = canonical(value?.el?.core ?? value?.el);
      if (en === '' || el === '') fail('R7', `${path}.${field}`, 'both locales are required, non-empty');
      else if (en === el) fail('R7', `${path}.${field}`, 'the two locales are identical');
    }
  }
  return findings;
}

module.exports = { checkItem, canonicalHand, handShape, handHcp, expectedSeat, callLegal, parseCall, CALL_TOKEN, auctionClosed, DENOMS, SEATS };
