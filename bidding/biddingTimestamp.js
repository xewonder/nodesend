'use strict';

/*
 * BIDDING CONTENT TIMESTAMP BOUNDARY — the same §6.2 wire contract the personal family closed
 * (`personal/personalTimestamp.js`), re-declared for this family because that module states its own
 * scope as "personal/-family writes only" and is deliberately not imported elsewhere. Two directions
 * live here, because a content store READS as much as it writes and the read half is where a naive
 * parse silently shifts the answer by the device offset:
 *
 *   WRITE  `toBiddingVendorUtc(instant)` -> `YYYY-MM-DD HH:MM:SS` UTC, or null (refused).
 *          No `T`, no fractional seconds, no `Z`. Every content write this relay makes —
 *          bank `created_at`/`updated_at`, question `published_at`/`withdrawn_at`/`reviewed_on`,
 *          decision timestamps and the learner's `answered_at` — goes through this ONE function.
 *          An input that is not an unambiguous instant returns null and the caller refuses the
 *          write (`invalid_answered_at` / `invalid_instant`); nothing is ever coerced into a
 *          plausible date, which is the failure family the zero-date trap belongs to.
 *
 *   READ   `fromBiddingVendorUtc(text)` -> epoch ms, or null (refused). The column is DOCUMENTED
 *          UTC, so the stored text carries no zone marker and the READER must supply it. A
 *          `new Date("2026-12-04 09:00:00")` parses that text as DEVICE-LOCAL (V8 extension), so
 *          "recent exposure in the last 30 minutes" and "newest first" would drift by the operator's
 *          offset, and a learner in UTC+2 would get a different avoidance window than one in UTC-5.
 *          This function parses the wire form as UTC and REFUSES any other spelling — including the
 *          zone-less `T` form and a digit string — rather than guessing which of them was meant.
 *
 * `BIDDING_VENDOR_UTC_DATETIME` is the shape the gate grades, so the claim under test is the shape the
 * writer actually produces, not a description of it.
 */

const BIDDING_VENDOR_UTC_DATETIME = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/;
const WIRE_PARTS = /^(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})$/;
const ISO_INSTANT_WITH_ZONE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/;

const DAYS_IN_MONTH = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
const isLeap = (y) => (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;

function validParts(y, mo, d, h, mi, s) {
  if (!(y >= 1000 && y <= 9999)) return false; // MySQL DATETIME domain; keeps the zero-date family out
  if (!(mo >= 1 && mo <= 12)) return false;
  if (!(d >= 1 && d <= DAYS_IN_MONTH[mo - 1] + (mo === 2 && isLeap(y) ? 1 : 0))) return false;
  return h <= 23 && mi <= 59 && s <= 59; // hour 24 and second 60 are refused, not rolled over
}

const pad = (n, w) => String(n).padStart(w, '0');

function formatUtc(date) {
  return `${pad(date.getUTCFullYear(), 4)}-${pad(date.getUTCMonth() + 1, 2)}-${pad(date.getUTCDate(), 2)} `
    + `${pad(date.getUTCHours(), 2)}:${pad(date.getUTCMinutes(), 2)}:${pad(date.getUTCSeconds(), 2)}`;
}

/** Serialize one instant to the family's vendor wire form, or refuse it. */
function toBiddingVendorUtc(value) {
  if (value instanceof Date) return Number.isFinite(value.getTime()) ? formatUtc(value) : null;
  if (typeof value === 'number') return Number.isFinite(value) ? formatUtc(new Date(value)) : null;
  if (typeof value !== 'string') return null;
  const raw = value.trim();
  if (BIDDING_VENDOR_UTC_DATETIME.test(raw)) {
    const m = WIRE_PARTS.exec(raw);
    return validParts(+m[1], +m[2], +m[3], +m[4], +m[5], +m[6]) ? raw : null;
  }
  const m = ISO_INSTANT_WITH_ZONE.exec(raw);
  if (!m) return null; // includes the zone-less `T` form, digit strings, and everything else unnamed
  const y = +m[1], mo = +m[2], d = +m[3], h = +m[4], mi = +m[5], s = +m[6];
  if (!validParts(y, mo, d, h, mi, s)) return null;
  let offsetMinutes = 0;
  if (m[7] !== 'Z') {
    const sign = m[7][0] === '-' ? -1 : 1;
    offsetMinutes = sign * (Number(m[7].slice(1, 3)) * 60 + Number(m[7].slice(4, 6)));
    if (!Number.isFinite(offsetMinutes) || Math.abs(offsetMinutes) >= 24 * 60) return null;
  }
  const instant = Date.UTC(y, mo - 1, d, h, mi, s) - offsetMinutes * 60_000;
  return Number.isFinite(instant) ? formatUtc(new Date(instant)) : null;
}

/**
 * Parse the documented-UTC wire form to epoch milliseconds, or refuse it.
 * @returns {number|null} epoch ms (UTC, so a caller may render it however it likes) or null.
 */
function fromBiddingVendorUtc(value) {
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (value instanceof Date) return Number.isFinite(value.getTime()) ? value.getTime() : null;
  if (typeof value !== 'string') return null;
  const raw = value.trim();
  if (BIDDING_VENDOR_UTC_DATETIME.test(raw)) {
    const m = WIRE_PARTS.exec(raw);
    if (!validParts(+m[1], +m[2], +m[3], +m[4], +m[5], +m[6])) return null;
    return Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
  }
  const m = ISO_INSTANT_WITH_ZONE.exec(raw);
  if (!m) return null; // a zone-less `T` is ambiguous, not a slightly different spelling of UTC
  const y = +m[1], mo = +m[2], d = +m[3], h = +m[4], mi = +m[5], s = +m[6];
  if (!validParts(y, mo, d, h, mi, s)) return null;
  if (m[7] === 'Z') return Date.UTC(y, mo - 1, d, h, mi, s);
  const sign = m[7][0] === '-' ? -1 : 1;
  const offsetMinutes = sign * (Number(m[7].slice(1, 3)) * 60 + Number(m[7].slice(4, 6)));
  if (!Number.isFinite(offsetMinutes) || Math.abs(offsetMinutes) >= 24 * 60) return null;
  return Date.UTC(y, mo - 1, d, h, mi, s) - offsetMinutes * 60_000;
}

module.exports = {
  BIDDING_VENDOR_UTC_DATETIME, toBiddingVendorUtc, fromBiddingVendorUtc
};
