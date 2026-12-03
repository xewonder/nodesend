'use strict';

/*
 * PERSONAL VENDOR TIMESTAMP SERIALIZATION — the §6.2 closure boundary.
 *
 * THE DEFECT THIS CLOSES (docs/PERSONAL-PBN-STORAGE-SCHEMA.md §6.2, left open by M12 and named in
 * the personalAuthorization.js recordPlay comment): the personal store used to hand the vendor
 * `new Date().toISOString()` — `2026-12-01T09:00:00.000Z`, a `T`, milliseconds and a `Z` — against
 * `DATETIME` columns whose acceptance of that spelling was measured nowhere, and this cycle may not
 * measure it live. The remedy §6.2 itself names second — emitting `YYYY-MM-DD HH:MM:SS` relay-side,
 * a wire-format change with no schema impact — is what this module implements.
 *
 * THE CONTRACT: `toPersonalVendorUtc` is the SINGLE serialization boundary for every instant the
 * personal store writes to the vendor — `personal_collections.created_at`/`updated_at`,
 * `personal_boards.imported_at`, `personal_board_plays.played_at`, including the relay-side
 * `played_at` default. Output is exactly `YYYY-MM-DD HH:MM:SS`, UTC: no `T`, no fractional seconds,
 * no `Z`. The column is DOCUMENTED UTC (this file's contract and the schema doc), so a stored value
 * with no zone marker is still unambiguous: the WRITER carries the zone, and every reader applies the
 * documented UTC convention (the FE-side parse decision is the same step's cross-repo half).
 *
 * REFUSED, NEVER COERED: an input that is not an unambiguous instant — a naive `T` spelling with no
 * zone (local in some parsers, UTC in others, i.e. exactly the ambiguity §6.2 refuses to guess), an
 * epoch-looking digit string, an out-of-range calendar field (`2026-13-45`, `25:61:61`), a non-finite
 * number, an unparseable Date — returns `null`, and the caller MUST refuse the write
 * (`invalid_played_at` / `invalid_imported_at`). Silently rounding a bad string into a plausible date
 * is how a ledger starts lying; the same family of assumption produced the zero-date trap §6.2 cites.
 * Second-precision TRUNCATION of a VALID instant (`.123` drops; the column carries no fractional
 * part) is the documented consequence of the contract, not a coercion.
 *
 * SCOPE: `personal/`-family writes only. The tournament/club/quota writers keep their own
 * conventions untouched (bridge.js `quotaSqlDate` is theirs); this module is not imported there.
 */

// The wire form itself, asserted verbatim by verify-personal-library-gateway.mjs (arms 6t1–6t7) and
// by PERSONAL-PBN-SCHEMA-DELTA.md. Exported so the gate grades THE SAME shape the writer produces.
const PERSONAL_VENDOR_UTC_DATETIME = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/;

// `YYYY-MM-DD HH:MM:SS` with capturable fields, for the range check behind the shape check.
const WIRE_PARTS = /^(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})$/;
// An ISO-8601 instant ONLY with an explicit zone (`Z` or `±HH:MM`); optional fractional part, which
// the boundary truncates by contract. The zone-less `T` form is deliberately NOT accepted — see above.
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

function formatUtcDateTime(date) {
  return `${pad(date.getUTCFullYear(), 4)}-${pad(date.getUTCMonth() + 1, 2)}-${pad(date.getUTCDate(), 2)} `
    + `${pad(date.getUTCHours(), 2)}:${pad(date.getUTCMinutes(), 2)}:${pad(date.getUTCSeconds(), 2)}`;
}

/**
 * Serialize one instant to the personal-family vendor wire form, or refuse it.
 * @param {Date|number|string} value Date (valid), epoch milliseconds (finite number), a wire-form
 *   string (idempotent — a stored row may be re-submitted), or an ISO-8601 instant WITH explicit
 *   zone. Anything else, and every ambiguous or out-of-range spelling, returns `null`: the caller
 *   must refuse the write rather than guess.
 * @returns {string|null} `YYYY-MM-DD HH:MM:SS` (documented UTC) or null.
 */
function toPersonalVendorUtc(value) {
  if (value instanceof Date) return Number.isFinite(value.getTime()) ? formatUtcDateTime(value) : null;
  if (typeof value === 'number') return Number.isFinite(value) ? formatUtcDateTime(new Date(value)) : null;
  if (typeof value !== 'string') return null;
  const raw = value.trim();

  // Idempotent fast path: a value ALREADY in the wire form is the shape the store itself emits, so it
  // round-trips unchanged — but only after the range check, so `2026-13-45 25:61:61` cannot survive
  // the shape match and re-enter storage as a lie.
  if (PERSONAL_VENDOR_UTC_DATETIME.test(raw)) {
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
    if (!Number.isFinite(offsetMinutes) || Math.abs(offsetMinutes) >= 24 * 60) return null; // ±HH:MM out of ISO range is not an instant
  }
  const instant = Date.UTC(y, mo - 1, d, h, mi, s) - offsetMinutes * 60_000;
  if (!Number.isFinite(instant)) return null;
  return formatUtcDateTime(new Date(instant));
}

module.exports = { toPersonalVendorUtc, PERSONAL_VENDOR_UTC_DATETIME };
