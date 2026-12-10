'use strict';

/*
 * BIDDING CONTENT SERVICE — import, correction, withdrawal. THE ONLY writer of content rows, and it
 * sits behind a SERVICE CREDENTIAL (`bidding/biddingAuthorization.js`), never behind a player session.
 *
 * WHY BROWSERS GET NO WRITE PATH TO CONTENT. A bank item is curriculum: its bands ARE the verdict
 * (`grading_authority: "bank"`, contract §2). If a session could create, edit or withdraw an item, the
 * learner could rewrite the answer key, and every exposure rule in `biddingNcbStore.js` would be
 * decorating a door nobody locked. So the verbs exist exactly once, they authenticate as the import
 * operator, and the player routes are GET-only plus the learner's OWN attempt rows.
 *
 * IDEMPOTENCY IS THE BATCH DIGEST, NOT A LUCKY UNIQUE KEY. Contract §4: re-importing an identical
 * `batch_digest` is a NO-OP, not a duplicate. The digest is computed here over the §1 canonical
 * serialisation (see CONTENT-DDL-PROPOSAL.md §7 for the canonicalisation rule and the cross-repo open
 * item that the authoring side must agree to it), which is why §1's encodings are normative: `T` vs
 * `10`, `AS` vs `A S`, descending vs suit-ordered shapes all change the digest, and an unstable digest
 * makes an idempotent import impossible to prove.
 *
 * ALL-OR-NOTHING, THEN ROLL BACK WITH READ-BACK. Layer-1 findings abort BEFORE the first write, so a
 * refused batch leaves nothing behind. If a write fails mid-import, the rows this call created are
 * removed — their ids are known, so no sweep of anything else runs — and each removal is CONFIRMED BY
 * RE-READING, because the club-publish lesson in this repository is that a delete the backend accepts
 * and ignores reports success while the rows stay. An unconfirmed rollback is returned as `partial`,
 * never as a clean failure.
 *
 * CORRECTION WITHOUT REDEPLOY is the whole point of this phase: `correctQuestion` appends a revision
 * and MOVES THE ACTIVE POINTER. Nothing in the application changes, no bundle is rebuilt, and the next
 * served page carries the new revision, while every stored attempt still names the immutable revision it
 * was answered against.
 */

const crypto = require('node:crypto');
const { checkItem, canonicalHand } = require('./biddingPreflight.js');
const { toBiddingVendorUtc } = require('./biddingTimestamp.js');
// ONE definition of the pagination shard, imported rather than restated: `biddingNcbStore.js` starts a
// walk at the shard of a due revision, and if the two files computed the shard differently the item
// would be looked for in a shard it was never written to — a page that silently loses questions.
const { shardOf } = require('./biddingSelection.js');

const eq = (v) => String(v ?? '').trim();
const canonical = (v) => eq(v).toLowerCase();

/** The §1-canonical form the digest is taken over. Keys sorted, hands in canonical order, nothing
 *  author-visible dropped: two items that differ in ANY served field must differ in digest. */
function canonicalItem(item) {
  const sortKeys = (value) => {
    if (Array.isArray(value)) return value.map(sortKeys);
    if (value && typeof value === 'object') {
      return Object.fromEntries(Object.keys(value).sort().map((key) => [key, sortKeys(value[key])]));
    }
    return value;
  };
  const copy = JSON.parse(JSON.stringify(item ?? {}));
  for (const seat of ['N', 'E', 'S', 'W']) {
    const cards = copy?.deal?.cards?.[seat];
    if (Array.isArray(cards)) copy.deal.cards[seat] = canonicalHand(cards.map(eq));
  }
  return JSON.stringify(sortKeys(copy));
}
const digestOf = (text, alg = 'sha256') => crypto.createHash(alg).update(text, 'utf8').digest('hex');

function createBiddingContentService({ store, schema, now = Date.now }) {
  // THE SAME PRECONDITION THE STORE ENFORCES, asserted here too rather than assumed from the caller.
  // This service destructures the column grammar on its first lines, so an unvalidated or missing
  // schema used to arrive as `TypeError: Cannot destructure property 'bankColumns' of ... as it is null`
  // — a crash with a stack trace, which is neither the named refusal this feature's own conventions
  // require nor an honest empty result. A refusal that NAMES the missing roles is the fix; the gate
  // arm (1n) is the negative control that proves the crash is gone.
  if (!store || typeof store.insertQuestion !== 'function') {
    throw new TypeError('bidding_service_needs_a_store: createBiddingContentStore requires the content store adapter, not a null or partial object');
  }
  if (!schema?.tables || !schema?.columns?.owner || !schema?.questionColumns || !schema?.bankColumns
    || !schema?.decisionColumns || !schema?.attemptColumns || !schema?.limits || !schema?.enumerations) {
    throw new TypeError('bidding_service_needs_a_validated_schema: the schema argument must come from readBiddingSchemaConfig().schema (ok:true), which names every missing role instead of letting a caller assume the config succeeded');
  }
  const QC = schema.questionColumns;
  const BK = schema.bankColumns;
  const DC = schema.decisionColumns;
  const T = schema.tables;

  // ── batch import ──────────────────────────────────────────────────────────

  /**
   * @param {object} batch  contract §4 shape: { contract_version, bank, items, manifest }
   * @returns {object} { imported } | { noop } | { refusal, findings }
   */
  async function importBatch(batch) {
    const problems = [];
    if (Number(batch?.contract_version) !== 2) problems.push({ rule: 'R1', path: 'contract_version', detail: `expected 2, got ${JSON.stringify(batch?.contract_version)}` });
    const bankMeta = batch?.bank ?? {};
    const bankUid = eq(bankMeta.bank_uid) || eq(schema.bank.bankUid);
    if (bankUid !== eq(schema.bank.bankUid)) {
      problems.push({ rule: 'R1', path: 'bank.bank_uid', detail: `this content store serves bank "${schema.bank.bankUid}"; "${bankUid}" is not configured` });
    }
    const bankVersion = eq(bankMeta.bank_version);
    if (!/^[A-Za-z0-9._-]{1,32}$/.test(bankVersion)) problems.push({ rule: 'R1', path: 'bank.bank_version', detail: 'must be a safe token' });
    const items = Array.isArray(batch?.items) ? batch.items : null;
    if (!items || items.length === 0) problems.push({ rule: 'R1', path: 'items', detail: 'a batch carries at least one item' });
    const declared = Number(batch?.manifest?.count);
    if (Number.isInteger(declared) && items && declared !== items.length) {
      problems.push({ rule: 'R1', path: 'manifest.count', detail: `manifest declares ${declared}, items array holds ${items.length}` });
    }
    const alg = canonical(batch?.manifest?.digest_alg) || 'sha256';
    if (!['sha256', 'sha384', 'sha512'].includes(alg)) problems.push({ rule: 'R1', path: 'manifest.digest_alg', detail: `${alg} is not an accepted digest algorithm` });
    if (problems.length) return { refusal: 'layer1_findings', findings: problems, imported: 0 };

    const uids = items.map((item) => eq(item?.question_uid));
    const dupe = uids.filter((uid, index) => uids.indexOf(uid) !== index);
    if (dupe.length) return { refusal: 'duplicate_question_uid', detail: [...new Set(dupe)].join(','), imported: 0 };

    // Layer 1 across the WHOLE batch before the first write.
    const findings = [];
    for (const item of items) {
      for (const finding of checkItem(item, { enumerations: schema.enumerations, bankAuthored: bankMeta.authored ?? {} })) {
        findings.push({ ...finding, question_uid: eq(item?.question_uid) });
      }
      if (findings.length > 50) break;
    }
    if (findings.length) return { refusal: 'layer1_findings', findings, imported: 0, abortedBeforeFirstWrite: true };

    const digests = items.map((item) => digestOf(canonicalItem(item), alg));
    const batchDigest = digestOf(items.map((item, i) => `${eq(item.question_uid)}:${digests[i]}`).sort().join('\n'), alg);

    // IDEMPOTENCY: same bank_version + same batch digest is a no-op, and says so.
    const existing = await store.findBankRow({ bankUid, bankVersion });
    if (existing?.unavailable) return { refusal: existing.reason, detail: existing.detail };
    if (existing.row && eq(existing.row[BK.contentDigest]) === batchDigest) {
      return { noop: true, reason: 'identical_batch_digest', bankUid, bankVersion, batchDigest, itemDigests: null };
    }

    const coverage = coverageOf(items);
    const bankRow = {
      [BK.id]: eq(existing.row?.id) || `${bankUid}-${bankVersion}`.slice(0, 64),
      // The application owner is deployment config, never a browser value; the vendor's own stamp on
      // the row it is about to write is NOT consulted anywhere in this file.
      [BK.owner]: eq(schema.columns.ownerValue),
      [BK.bankUid]: bankUid, [BK.bankVersion]: bankVersion,
      // A new bank lands as DRAFT. Serving is a separate, explicit act (`publishBank`), so an import
      // can never be the moment unreleased content becomes reachable.
      [BK.channel]: 'draft', [BK.contractVersion]: 2, [BK.digestAlg]: alg,
      [BK.contentDigest]: batchDigest, [BK.itemCount]: items.length,
      [BK.coverageJson]: JSON.stringify(coverage)
    };
    const created = existing.row
      ? await store.updateBankRow(bankRow[BK.id], bankRow)
      : await store.createBankRow(bankRow);
    if (created?.error) return { refusal: created.error, detail: created.detail };

    const bankId = bankRow[BK.id];
    const written = { questions: [], decisions: [], bankRow: existing.row ? null : bankId };
    for (let index = 0; index < items.length; index += 1) {
      const outcome = await writeQuestion(items[index], {
        bankId, ownerUserId: bankRow[BK.owner], digestAlg: alg, contentDigest: digests[index],
        authored: bankMeta.authored ?? {}, revision: 1, written, activeSlot: eq(items[index].question_uid)
      });
      if (outcome?.error) {
        const rollback = await rollBack(bankId, written);
        // The bank header this call created goes back too: a draft bank whose items were refused would
        // otherwise sit in storage claiming an item count nothing supports.
        if (written.bankRow) await store.removeBankRow(written.bankRow);
        return {
          refusal: 'bidding_import_failed', detail: outcome.error, attempted: items.length,
          rolledBack: rollback.rolledBack, rollbackFailures: rollback.failures, partial: rollback.failures.length > 0
        };
      }
    }
    return { imported: items.length, bankUid, bankVersion, bankId, batchDigest, coverage, channel: 'draft' };
  }

  async function writeQuestion(item, { bankId, ownerUserId, digestAlg, contentDigest, authored, revision, written, activeSlot = null }) {
    // The row id carries the BANK. A bare `<uid>@<revision>` collides across banks under
    // PRIMARY KEY(id) — which is E6's defect wearing a different hat: two banks may each hold a live
    // copy of `bp-000007`, and the second import would be refused by a key that has nothing to do with
    // the bank it belongs to. Measured: the cross-bank import failed with duplicate_question_revision.
    const rowId = `${bankId}#${eq(item.question_uid)}@${revision}`.slice(0, 64);
    const deal = item.deal ?? {};
    const row = {
      [QC.id]: rowId, [QC.bankId]: bankId, [QC.owner]: ownerUserId,
      [QC.questionUid]: eq(item.question_uid), [QC.revision]: revision,
      // `UNIQUE(active_slot)` is global on the value, so a correction must land INACTIVE and be
      // activated only after the row it supersedes has released the slot. Inserting an active second
      // revision is not a race the design may lose politely: it is a constraint violation.
      [QC.activeSlot]: activeSlot, [QC.status]: canonical(item.status) || 'draft',
      /* A row created ACTIVE is live content, so it carries its own publication stamp at creation; a row
         created INACTIVE (a correction awaiting the pointer swap) stays unstamped and is stamped when it
         is activated. Without this the import path produced live rows with an empty `published_at`, and
         the read-side rule that requires a publication timestamp would refuse content this very relay
         published — found by the 2026-12-10 P0 audit when arm 10 of verify-bidding-store crashed. */
      [QC.publishedAt]: activeSlot ? toBiddingVendorUtc(new Date(now())) : null,
      // E4 (errata): the vocabulary token, verbatim. Nothing here coerces difficulty to a number, so the
      // column cannot become a second authority for the frontend's `PRACTICE_DIFFICULTIES` list.
      [QC.difficulty]: canonical(item.meta?.difficulty),
      [QC.biddingSystem]: canonical(item.meta?.bidding_system),
      [QC.categoriesCsv]: (item.meta?.categories || []).map(canonical).join(','),
      [QC.conventionCard]: canonical(item.meta?.convention_requirement?.card ?? 'none'),
      [QC.dealJson]: JSON.stringify({
        cards: deal.cards,
        hcp: deal.hcp,
        shape: deal.shape,
        // One field per line, and each value read off `deal` alone. `dealer` and `vulnerability` are
        // AUTHORED (§5); the gate scans this family for any line that assigns either from a board
        // label/number, and a shared line would make that scan useless.
        dealer: eq(deal.dealer),
        vulnerability: eq(deal.vulnerability),
        board_label: eq(deal.board_label)
      }),
      [QC.branchGraphJson]: JSON.stringify(branchGraphOf(item)),
      [QC.metaJson]: JSON.stringify({
        teaching_point: item.meta?.teaching_point ?? null,
        convention_requirement: item.meta?.convention_requirement ?? null,
        provenance: item.provenance ?? null, grading_authority: item.grading_authority ?? 'bank'
      }),
      [QC.structureDigest]: digestOf(JSON.stringify(structureOf(item)), digestAlg),
      [QC.contentDigest]: contentDigest, [QC.digestAlg]: digestAlg,
      [QC.reviewBy]: eq(authored.reviewed_by) || null,
      [QC.reviewedOn]: eq(authored.reviewed_on) ? toBiddingVendorUtc(`${eq(authored.reviewed_on)} 00:00:00`) ?? null : null,
      [QC.selectShard]: shardOf(eq(item.question_uid), schema.limits.shard_count)
    };
    const inserted = await store.insertQuestion(row);
    if (inserted?.error) return { error: inserted.error, detail: inserted.detail };
    written.questions.push(rowId);
    for (const decision of decisionsOf(item)) {
      const decisionRow = {
        [DC.id]: `${rowId}#${decision.decision_uid}`.slice(0, 64),
        [DC.questionRowId]: rowId, [DC.decisionUid]: decision.decision_uid, [DC.seq]: decision.seq,
        [DC.learnerSeat]: decision.learner_seat, [DC.dealer]: decision.dealer,
        [DC.auctionJson]: JSON.stringify(decision.auction), [DC.bandsJson]: JSON.stringify(decision.bands),
        [DC.explanationJson]: JSON.stringify(decision.explanation), [DC.promptJson]: JSON.stringify(decision.prompt),
        [DC.nextJson]: decision.next === null || decision.next === undefined ? null : JSON.stringify(decision.next)
      };
      const made = await store.insertDecision(decisionRow);
      if (made?.error) return { error: made.error, detail: made.detail };
      written.decisions.push(decisionRow[DC.id]);
    }
    return { rowId };
  }

  async function rollBack(bankId, written) {
    const failures = [];
    let rolledBack = 0;
    for (const id of written.questions) {
      const gone = await store.removeQuestionRow(id);
      const still = gone.ok ? await store.readQuestionRow(id) : { unavailable: true };
      if (gone.ok && !still?.row) rolledBack += 1;
      else failures.push({ id, table: T.questions, detail: gone.ok ? 'delete accepted, row still present on read-back' : gone.detail });
    }
    for (const id of written.decisions) {
      const gone = await store.removeDecisionRow(id);
      const still = gone.ok ? await store.readDecisionRow(id) : { unavailable: true };
      if (gone.ok && !still?.row) rolledBack += 1;
      else failures.push({ id, table: T.decisions, detail: gone.ok ? 'delete accepted, row still present on read-back' : gone.detail });
    }
    void bankId;
    return { rolledBack, failures };
  }

  // ── publishing: the moment content becomes reachable ──────────────────────

  async function publishBank({ bankUid = null, bankVersion }) {
    const found = await store.findBankRow({ bankUid, bankVersion });
    if (found?.unavailable) return { refusal: found.reason, detail: found.detail };
    if (!found.row) return { refusal: 'bidding_bank_not_found' };
    const stamp = toBiddingVendorUtc(new Date(now()));
    const done = await store.updateBankRow(eq(found.row[BK.id]), { [BK.channel]: 'published', [BK.publishedAt]: stamp });
    if (done?.error) return { refusal: done.error, detail: done.detail };
    const again = await store.findBankRow({ bankUid, bankVersion });
    if (canonical(again?.row?.[BK.channel]) !== 'published') {
      // READ-BACK, not "the PUT said 200". A publish that the vendor accepted and ignored would leave
      // the operator believing content is live when the routes still answer `bidding_no_published_bank`.
      return { refusal: 'bidding_publish_unconfirmed', detail: `channel reads ${canonical(again?.row?.[BK.channel]) || '(none)'}` };
    }
    return { published: true, bankId: eq(found.row[BK.id]), bankVersion: eq(found.row[BK.bankVersion]), publishedAt: stamp };
  }

  // ── correction: append a revision, move the pointer ───────────────────────

  /**
   * The pointer move is two writes with a rollback between them, and it is deliberately ordered so the
   * window in which a uid has NO active row is as short as the design can make it, and is repaired if
   * the second write fails. `UNIQUE(active_slot)` is what makes "exactly one current revision" a
   * storage fact rather than a convention; MySQL's many-NULLs rule is what keeps the superseded rows as
   * history, which is why v1's `unique(bank_id, question_uid)` had to go.
   */
  async function correctQuestion(questionUid, item, { authored = {} } = {}) {
    const uid = eq(questionUid);
    if (eq(item?.question_uid) !== uid) return { refusal: 'revision_uid_mismatch', detail: 'the replacement item names a different question_uid' };
    const revisions = await store.revisionsOf(uid);
    if (revisions?.unavailable) return { refusal: revisions.reason, detail: revisions.detail };
    if (!Array.isArray(revisions) || revisions.length === 0) return { refusal: 'bidding_question_not_found' };
    const highest = Math.max(...revisions.map((row) => Number(row[QC.revision]) || 1));
    const active = revisions.find((row) => eq(row[QC.activeSlot]) === uid) ?? null;
    if (!active) return { refusal: 'bidding_no_active_revision', detail: `${uid} has no row holding active_slot; refusing to guess which revision is current` };
    if (revisions.filter((row) => eq(row[QC.activeSlot]) === uid).length > 1) {
      return { refusal: 'bidding_active_revision_ambiguous', detail: 'more than one row holds the active slot' };
    }

    const findings = checkItem(item, { enumerations: schema.enumerations, bankAuthored: { ...authored, reviewed_by: authored.reviewed_by ?? active[QC.reviewBy], reviewed_on: authored.reviewed_on ?? active[QC.reviewedOn] } });
    if (findings.length) return { refusal: 'layer1_findings', findings, abortedBeforeFirstWrite: true };

    const digest = digestOf(canonicalItem(item), eq(active[QC.digestAlg]) || 'sha256');
    if (digest === eq(active[QC.contentDigest])) return { noop: true, reason: 'identical_content_digest', revision: highest };

    const written = { questions: [], decisions: [], bankRow: null };
    const nextRevision = highest + 1;
    // 1. Land the new revision INACTIVE, with its decisions. A half-written revision is invisible to
    //    players because it holds no active slot, which is the property this ordering buys.
    const made = await writeQuestion(item, {
      bankId: eq(active[QC.bankId]), ownerUserId: eq(active[QC.owner]),
      digestAlg: eq(active[QC.digestAlg]) || 'sha256', contentDigest: digest,
      authored: { reviewed_by: authored.reviewed_by ?? active[QC.reviewBy], reviewed_on: authored.reviewed_on ?? active[QC.reviewedOn] },
      revision: nextRevision, written, activeSlot: null
    });
    if (made?.error) {
      const rollback = await rollBack(eq(active[QC.bankId]), written);
      return { refusal: 'bidding_correction_failed', detail: made.error, rolledBack: rollback.rolledBack, rollbackFailures: rollback.failures, partial: rollback.failures.length > 0 };
    }
    // 2. Supersede the old row (its slot goes NULL, its content and revision stay).
    const superseded = await store.patchQuestion(eq(active[QC.id]), { [QC.activeSlot]: null });
    if (superseded?.error) {
      await store.removeQuestionRow(made.rowId);
      return { refusal: 'bidding_correction_failed', detail: `could not supersede revision ${active[QC.revision]}: ${superseded.detail}`, activeRowUnchanged: true };
    }
    // 3. Hand the slot to the new revision.
    const activated = await store.patchQuestion(made.rowId, {
      [QC.activeSlot]: uid,
      [QC.status]: canonical(item.status) || eq(active[QC.status]),
      [QC.publishedAt]: eq(active[QC.publishedAt]) || toBiddingVendorUtc(new Date(now()))
    });
    if (activated?.error) {
      // Roll the pointer back so the question is still served at its previous revision — a correction
      // that fails must not cost the learner a card they had.
      await store.patchQuestion(eq(active[QC.id]), { [QC.activeSlot]: uid });
      await store.removeQuestionRow(made.rowId);
      const check = await store.activeRowOf(uid, eq(active[QC.bankId]));
      return {
        refusal: 'bidding_correction_failed', detail: activated.detail,
        activeRestored: Boolean(check?.row) && eq(check?.row?.[QC.revision]) === eq(active[QC.revision])
      };
    }
    const verified = await store.activeRowOf(uid, eq(active[QC.bankId]));
    if (eq(verified?.row?.[QC.revision]) !== String(nextRevision)) {
      return { refusal: 'bidding_correction_unconfirmed', detail: `active revision reads ${eq(verified?.row?.[QC.revision]) || '(none)'} after moving to ${nextRevision}` };
    }
    return {
      corrected: true, questionUid: uid, revision: nextRevision, supersededRevision: Number(active[QC.revision]) || 1,
      contentDigest: digest, previousDigest: eq(active[QC.contentDigest]), historyRetained: revisions.length + 1
    };
  }

  // ── withdrawal ────────────────────────────────────────────────────────────

  /** Withdraw = status + slot release + timestamp, then READ BACK. A withdrawn item must be unreachable
   *  by selection AND by direct uid lookup; the read-back is what proves the first of those happened. */
  async function withdrawQuestion(questionUid, { reason = '', bankVersion = null } = {}) {
    const uid = eq(questionUid);
    // E6 (errata): `active_slot` is unique PER BANK, so two banks may each hold a live copy of the same
    // uid. The pointer is therefore looked up inside one bank — the configured published bank unless the
    // caller names a version — and never globally, which would otherwise be an ambiguity the service had
    // to guess its way out of.
    const bank = await store.publishedBank({ bankVersion });
    if (bank?.unavailable) return { refusal: bank.reason, detail: bank.detail };
    if (!bank.bank) return { refusal: 'bidding_no_published_bank' };
    const active = await store.activeRowOf(uid, bank.bank.id);
    if (active?.unavailable) return { refusal: active.reason, detail: active.detail };
    if (!active.row) return { refusal: 'bidding_question_not_found' };
    const stamp = toBiddingVendorUtc(new Date(now()));
    const done = await store.patchQuestion(eq(active.row[QC.id]), {
      [QC.status]: 'withdrawn', [QC.activeSlot]: null, [QC.withdrawnAt]: stamp
    });
    if (done?.error) return { refusal: done.error, detail: done.detail };
    const again = await store.activeRowOf(uid, bank.bank.id);
    if (again?.row) return { refusal: 'bidding_withdrawal_unconfirmed', detail: 'active_slot still names this question after withdrawal' };
    const readable = await store.getPublishedQuestion(uid);
    if (readable?.question) return { refusal: 'bidding_withdrawn_still_readable', detail: 'the exposure gate still serves a withdrawn row' };
    void reason;
    return { withdrawn: true, questionUid: uid, revision: Number(active.row[QC.revision]) || 1, withdrawnAt: stamp, unreachable: true };
  }

  return { importBatch, publishBank, correctQuestion, withdrawQuestion, shardOf, canonicalItem, digestOf, decisionsOf, branchGraphOf, structureOf, coverageOf };
}

// ── item -> rows projections (pure; exported so the gate can pin them) ──────

function decisionsOf(item) {
  const out = [];
  const single = item?.single_decision;
  if (single) {
    out.push(projectDecision(single, 'd1', 1, item?.deal?.dealer));
  }
  const seq = Array.isArray(item?.sequence?.decisions) ? item.sequence.decisions : [];
  seq.forEach((d, index) => out.push(projectDecision(d, eq(d?.decision_uid) || `d${index + 1}`, index + 1, item?.deal?.dealer)));
  return out;
}
function projectDecision(d, decisionUid, seq, dealer) {
  return {
    decision_uid: eq(decisionUid), seq: Number(seq) || 1,
    learner_seat: eq(d?.seat).toUpperCase(), dealer: eq(dealer).toUpperCase(),
    auction: Array.isArray(d?.auction) ? d.auction : [],
    bands: d?.bands ?? {}, explanation: d?.explanation ?? {}, prompt: d?.prompt ?? {},
    next: d?.next ?? null
  };
}
/** The branch graph is the ONLY place a continuation target is recorded; §3 R3 requires the targets to
 *  exist and be validated, and the graph is what makes that checkable without a join. */
function branchGraphOf(item) {
  const decisions = decisionsOf(item);
  return {
    entry: decisions[0]?.decision_uid ?? null,
    nodes: decisions.map((d) => ({ decision_uid: d.decision_uid, seq: d.seq, learner_seat: d.learner_seat, next: d.next ?? null }))
  };
}
/** Structure without the prose: two items that teach the same thing but differ only in wording must
 *  differ in content_digest and agree in structure_digest, which is what makes the pair worth storing. */
function structureOf(item) {
  const deal = item?.deal ?? {};
  return {
    dealer: eq(deal.dealer), vulnerability: eq(deal.vulnerability),
    cards: Object.fromEntries(['N', 'E', 'S', 'W'].map((seat) => [seat, canonicalHand((deal.cards?.[seat] || []).map(eq)).join('')])),
    decisions: decisionsOf(item).map((d) => ({ uid: d.decision_uid, seat: d.learner_seat, calls: Object.keys(d.bands ?? {}).map((band) => `${band}:${(d.bands[band] || []).map((e) => eq(e?.call ?? e)).sort().join('+')}`).sort().join('|') }))
  };
}
function coverageOf(items) {
  const by = (pick) => items.reduce((acc, item) => {
    for (const value of pick(item)) acc[canonical(value)] = (acc[canonical(value)] || 0) + 1;
    return acc;
  }, {});
  return {
    by_category: by((item) => item?.meta?.categories || []),
    by_difficulty: by((item) => [item?.meta?.difficulty]),
    by_system: by((item) => [item?.meta?.bidding_system])
  };
}

module.exports = { createBiddingContentService, shardOf, canonicalItem, digestOf, decisionsOf, branchGraphOf, structureOf, coverageOf };
