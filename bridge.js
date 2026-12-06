/**
 * NodeSend / BridgeMind relay — bridge.js
 *
 * Preserves the existing /send, /rocketchat, /ai/models, /ai/test and /ai/chat
 * request/response contracts. Adds cancellable AI upstream requests,
 * sanitized request-level timing and an optional authoritative /quota adapter.
 *
 * Runtime: Node.js >= 18 (native fetch, AbortController).
 * Dependencies: express, cors, nodemailer.
 *
 * QUOTA CONTRACT — NodeSend is the ONLY quota backend:
 * AI endpoints (/ai/models, /ai/test, /ai/chat, GET /ai/quota,
 * GET|PUT /ai/quota/config) are authenticated by the caller's BridgeMind Bearer
 * session, validated server-side against the NCB proxy (/auth/get-session). The
 * identity used for quota comes from that validated session, NEVER from a
 * user_id in the request body or query string.
 *
 * The same NCB proxy is also the quota STORAGE, addressed with the caller's own
 * bearer: there is no service credential and no second backend. NodeSend resolves
 * the configuration, the per-user limit and the usage row, keeps the period
 * arithmetic, and writes the counter itself. The counter is reserved BEFORE the
 * provider is contacted; a denial or unreadable/unwritable quota returns 429/503
 * and the provider is not called. Missing, duplicate or malformed quota rows fail
 * CLOSED (503) — the count is never guessed and never defaulted to "unlimited".
 *
 * One logical AI decision costs at most one call: `x-ai-decision-key` is an
 * idempotency key held against a reservation ledger, durable when
 * AI_QUOTA_RESERVATION_TABLE is configured. The key is a billing label — never
 * authentication, never identity.
 *
 * This correctness depends on there being EXACTLY ONE replica of this process:
 * NCB offers no atomic increment and no compare-and-swap, so two replicas reading,
 * then writing the same row lose updates. Multi-replica quota counting is
 * unsupported. GET /health reports this as `quota.replicas`.
 *
 * GET|PUT /ai/quota/config additionally require the validated session's admin
 * role and are applied here: an ordinary user gets 403 before any NCB call, a
 * rejected write is never reported as saved, and no backend detail is returned.
 *
 * The generic /quota adapter below is a SEPARATE surface: it is the
 * server-account adapter and still uses requireApiKey. It is not per-user quota.
 *
 * GENERIC SERVER-ACCOUNT /quota CONTRACT:
 * There is no inferred/estimated provider balance here. To make /quota work,
 * configure NODESEND_QUOTA_URL as a trusted HTTPS service returning:
 *   {"available":true,"remaining":123,"limit":1000,"unit":"credits",
 *    "resetAt":"2026-10-01T00:00:00Z","scope":"server-account"}
 * NODESEND_QUOTA_BEARER_TOKEN is an optional server-side credential.
 * If absent, unreachable or malformed, /quota fails closed with HTTP 503.
 * An account-specific balance must not be used as proof of another user's quota.
 */

"use strict";

const express = require("express");
const cors = require("cors");
const nodemailer = require("nodemailer");
const crypto = require("crypto");
// Clubs lives in its own directory rather than inline here, so the authority rules, the dedicated
// account client and the storage adapter can be read and tested without wading through the relay.
// bridge.js contributes one thing this file cannot: its own session resolver.
const { buildClubMount, describeClubStoreState, clubHealth } = require("./clubs");
// Tournaments is the same shape of feature on the same account: its routes, authority rules and storage
// adapter live in `tournaments/`, and its club-membership and super-admin facts come from the club store
// rather than from a second rule. What it needs from this file is the session resolver and the club
// mount's already-built account client, so one credential pool serves both features.
const { buildTournamentMount, describeTournamentStoreState, tournamentHealth } = require("./tournaments");
const { buildPersonalMount, describePersonalStoreState, personalHealth } = require("./personal");
// BIDDING PRACTICE CONTENT (Phase 4) — the published-question store adapter, its service-managed write
// path and its route family. Same shape as the personal mount, same credential pool, same fail-closed
// named 503. See bidding/index.js and docs/BIDDING-CONTENT-STORE-CONTRACT.md.
const { buildBiddingMount, describeBiddingStoreState, biddingHealth } = require("./bidding");
// System Admin permanent game deletion. It rides the SAME dedicated service account and the SAME
// `system_admins` authority as Clubs and Tournaments, and it is the only path that may destroy a
// recorded game: the generic relay's `delete/recorded_hands` authorizes nothing on this deployment
// (the table is `shared_readwrite`, so a bearer proves a session and not a permission).
const { buildGameDeletionMount, gameDeletionHealth } = require("./games");
const { buildNcbGateway, createCorsResolver, INVITATION_REFUSAL_CONTRACT } = require("./ncb/gateway");
const { createInvitationClaim } = require("./ncb/invitationClaim");
const { createInvitationReservations } = require("./ncb/invitationReservations");
const { normalizeInvitationCode: sharedInvitationCode } = require("./ncb/invitationCode.js");
const { createNcbSessionAuthority, looksSealed } = require("./ncb/sessionAuthority.js");
const { createNcbNativeClient } = require("./ncb/nativeClient.js");
// One definition of "which transport, and is it configured enough to use", shared with the club
// account client: two answers to that question is how a deployment ends up sending a browser's
// credential to one backend and a service account's to another.
const { readTransport } = require("./clubs/ncbNativeAccountClient.js");

const app = express();
// `x-quota-reservation` is exposed so a browser can read whether its call was charged or
// deduplicated. allowedHeaders is deliberately NOT narrowed: cors() reflects whatever the
// preflight asks about, which is what lets a caller send `x-ai-decision-key` at all, and
// listing a fixed set here would break any client that sends a header this file doesn't know.
//
// The origin argument is new, and it is a pass-through for every path except /ncb: `ncbCors`
// returns the option object exactly as it was for anything that is not the player gateway, and
// narrows only the /ncb namespace to the named NCB_GATEWAY_ALLOWED_ORIGINS list. It has to happen
// here rather than inside the gateway router because cors() is mounted first, answers every
// preflight itself, and writes Access-Control-Allow-Origin on the way out — a router further down
// can refuse a request but cannot remove a header this call already set. See ncb/gateway.js
// (`createCorsResolver`). The namespace is spelled without a trailing star here on purpose: a
// forward-slash-star sequence inside a line comment reads as a block comment to any tool that
// strips comments mechanically, and one of the release gates does exactly that to this file.
const EXPOSED_CORS_HEADERS = ["X-Request-Id", "Server-Timing", "x-quota-reservation"];
app.use(cors(createCorsResolver({ env: process.env, exposedHeaders: EXPOSED_CORS_HEADERS })));
app.use(express.json({ limit: "1mb" }));

const PORT = Number(process.env.PORT || 3001);
const BRIDGE_API_KEY = process.env.BRIDGE_API_KEY || "";
const ROCKETCHAT_WEBHOOK_URL = process.env.ROCKETCHAT_WEBHOOK_URL || "";
const OPENAI_BASE_URL = "https://api.openai.com/v1";
// v9 = NodeSend is the only quota backend. The decision algorithm that used to sit behind
// an external HTTPS service now runs in this process and reads and writes the quota tables
// in NCB directly with the caller's own bearer, so the external reserve/status/config hop
// and the variable that configured it are gone. `/ai/chat` still reserves before it
// dispatches and is still charged however the provider call turns out, and the caller's
// `x-ai-decision-key` header is still the idempotency key that makes one logical decision
// cost one call however many times a transport retries it. What did NOT move: session
// authentication, the decision contract the caller sees, fail-closed behaviour, and the
// provider dispatch order. One authoritative version constant — `/`, `/health` and every
// gate read it, so an operator can confirm from outside which build is answering.
const NODESEND_VERSION = "bridge-nodesend-quota-v9";
const ALLOW_PLAINTEXT_AI_KEYS =
  String(process.env.ALLOW_PLAINTEXT_AI_KEYS || "false").toLowerCase() === "true";

// Separate upstream timeout, not a generation-parameter override.
// Set higher than BridgeMind's own client timeout when desired; the disconnect
// handler should abort earlier if the proxy conveys the client's disconnect.
const UPSTREAM_TIMEOUT_MS = boundedInt(
  process.env.NODESEND_UPSTREAM_TIMEOUT_MS,
  90000, 1000, 600000
);
const QUOTA_TIMEOUT_MS = boundedInt(
  process.env.NODESEND_QUOTA_TIMEOUT_MS,
  5000, 500, 30000
);
const NODESEND_QUOTA_URL = String(process.env.NODESEND_QUOTA_URL || "").trim();
const NODESEND_QUOTA_BEARER_TOKEN = process.env.NODESEND_QUOTA_BEARER_TOKEN || "";
const PRIVATE_KEY_B64 = String(process.env.NODESEND_PRIVATE_KEY_B64 || "").trim();
const PRIVATE_KEY_PEM_RAW = String(process.env.NODESEND_PRIVATE_KEY_PEM || "").trim();
/* KEY RING — the second half of a rotation, and the reason a rotation is reversible.
   A stored credential is RSA-OAEP ciphertext under whatever relay key was current when it was written,
   and the column carries no version marker. With only the current key loadable, rotating is DESTRUCTIVE
   rather than hardening: every old ciphertext fails to decrypt, the legacy-plaintext classifier cannot
   tell an old ciphertext from a plaintext key, and the repair path then re-encrypts the ciphertext as
   though it were the key itself. The row is overwritten, the original plaintext is unrecoverable, and
   the value that finally reaches the provider is the old base64 blob dressed up as a key. Reproduced
   offline in `verify-personal-credential-isolation.mjs` (arms CR-1..CR-4), not asserted.
   So a deployment rotates by MOVING the outgoing key into the previous slot rather than deleting it:
   `NODESEND_PREVIOUS_PRIVATE_KEY_*` keeps the old half readable through the window, and rollback is the
   reverse edit. No stored format changes, so every row written to date reads unchanged. */
const PRIVATE_KEY_PREV_B64 = String(process.env.NODESEND_PREVIOUS_PRIVATE_KEY_B64 || "").trim();
const PRIVATE_KEY_PREV_PEM_RAW = String(process.env.NODESEND_PREVIOUS_PRIVATE_KEY_PEM || "").trim();

// BridgeMind session authority. AI endpoints are authenticated by the caller's
// BridgeMind Bearer session, validated here against NCB — never by a shared
// browser-visible key. These default to the same proxy/instance BridgeMind uses.
// This is the ONLY NCB access in this file: NCB owns the application data, and
// quota is decided by the BridgeMind quota service, not by a read here.
const NCB_PROXY_BASE = String(process.env.NCB_PROXY_BASE ||
  "https://rmvzorxcl35mttidiexhtp5g2m0hpsqo.lambda-url.us-east-2.on.aws").trim();
const NCB_INSTANCE = String(process.env.NCB_INSTANCE || "55954_bridgemind").trim();
const NCB_TIMEOUT_MS = boundedInt(process.env.NODESEND_NCB_TIMEOUT_MS, 8000, 500, 30000);

/* THE CALLER TRANSPORT, and it has two shapes because the vendor has two credential channels.

   `proxy` (the default, and the one every route here was built against): the AWS gateway took the
   browser's `Authorization: Bearer <token>` and held the NCB session behind it. That service is dead
   — 403 on every path — but the code path stays until the replacement is proven in production, which
   is why it is still the default and not a deletion.

   `native`: the browser holds a NodeSend SEALED handle. `resolveSessionUser` opens it, asks NCB
   `get-session` with the wrapped cookie, and puts the result on `req.ncbCaller`. From then on every
   data call this process makes FOR THAT REQUEST carries that player's own cookie and NO Authorization
   header — which is what keeps the vendor's per-user row scoping real, because the alternative is the
   database secret, a credential that sees every row and therefore authorises nothing.

   The two never mix on one request: a sealed caller is only ever served natively, and an unsealed one
   only ever goes to the proxy. There is no code path in which a browser-supplied value is placed in
   the secret slot. */
const NCB_TRANSPORT = readTransport(process.env);
const ncbNative = createNcbNativeClient({ env: process.env, timeoutMs: NCB_TIMEOUT_MS });
const ncbAuthority = createNcbSessionAuthority({
  env: process.env,
  // Resolved at call time rather than captured: a harness that replaces the logger after loading
  // this module must see its own, or the leak assertions test a function nothing calls.
  log: (name, data) => safeEvent(name, data)
});

/**
 * The transport state, for `/` and `/health`. Deliberately three facts and nothing else: which
 * transport is live, whether the native bases are usable, and whether a browser credential can be
 * verified at all. No URL (a published base is a map of the internal hop), no table, no secret, and
 * no cookie — `/health` is unauthenticated, as every other route in this relay assumes.
 */
function ncbTransportHealth() {
  return {
    transport: NCB_TRANSPORT.transport,
    nativeBasesUsable: NCB_TRANSPORT.transport === 'native' ? !NCB_TRANSPORT.reason : null,
    reason: NCB_TRANSPORT.reason ?? null,
    // Whether THIS process can mint and open the credential a browser holds. False is a deployment
    // fault with a named cause, not a player being signed out.
    sealedSessions: ncbAuthority.configured,
    sealedSessionsReason: ncbAuthority.reason,
    // Which claim contract this process is honouring, read at call time so it cannot drift from the
    // wiring below. `atomic-only` is the default and means registration is refused rather than
    // attempted on a non-atomic write — see the INVITATION_CLAIM_MODE block near the club mount.
    invitationClaim: typeof INVITATION_CLAIM_MODE === 'string' ? INVITATION_CLAIM_MODE : 'atomic-only',
    // The reservation store separately, because `reservation` mode WITHOUT a store is a deployment
    // that will refuse every claim for a reason that is invisible from the mode alone. Table NAME is
    // reported, never contents: it is configuration, and it is what an operator needs to see to know
    // the arbitration is happening in the database and not in this process's memory.
    reservationStoreWired: typeof invitationReservations !== 'undefined' ? Boolean(invitationReservations) : false,
    reservationTable: invitationReservations?.table ?? null,
    reservationKeyConfigured: typeof process.env.INVITATION_RESERVATION_HMAC_KEY === 'string'
      && String(process.env.INVITATION_RESERVATION_HMAC_KEY).trim().length >= 32
  };
}

const ALIBABA_ALLOWED_HOSTS = String(process.env.ALIBABA_ALLOWED_HOSTS || "")
  .split(",").map(x => x.trim().toLowerCase()).filter(Boolean);

const ALIBABA_TOKEN_PLAN_MODELS = [
  { id: "qwen3.8-flash", name: "Qwen 3.8 Flash" },
  { id: "qwen3.8-max", name: "Qwen 3.8 Max" }
];

function boundedInt(value, fallback, min, max) {
  const n = Number(value);
  return Number.isSafeInteger(n) && n >= min && n <= max ? n : fallback;
}

function requireApiKey(req, res, next) {
  if (!BRIDGE_API_KEY) {
    return res.status(500).json({ success: false, error: "BRIDGE_API_KEY is not configured" });
  }
  const supplied = req.get("x-api-key") || "";
  const a = Buffer.from(supplied);
  const b = Buffer.from(BRIDGE_API_KEY);
  if (!a.length || a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(403).json({ success: false, error: "Forbidden" });
  }
  next();
}

function buildNcbUrl(path) {
  const url = new URL(path, NCB_PROXY_BASE);
  url.searchParams.set("Instance", NCB_INSTANCE);
  return url.toString();
}

/* A SEPARATE URL builder for the one anonymous read in this relay, rather than a flag on
   `buildNcbUrl`. The name is the security property: a transport whose name begins with
   `Public` can be asserted — by the gates and by a reader — never to carry the caller's
   session. Two callers sharing one builder with a boolean would let a future edit pass a
   bearer down the public path without changing any call site. */
function buildNcbPublicUrl(path) {
  const url = new URL(path, NCB_PROXY_BASE);
  url.searchParams.set("Instance", NCB_INSTANCE);
  return url.toString();
}

function getBearerToken(req) {
  const authorization = req.get("authorization") || "";
  return authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
}

// NCB is called with the caller's own session token, exactly as the BridgeMind Express
// proxy used to do. That one helper now serves everything NCB-side: the session lookup and
// the quota reads and writes. No service credential is invented here — which is also why
// the counting is only correct while this process is the only one doing it: every call is
// authorised as the caller, so a request that never arrives cannot be counted.
async function ncbRequest(req, path, options = {}) {
  // A caller whose identity was proven through a sealed handle is served natively, as themselves.
  // `req.ncbCaller` is set only by `resolveSessionUser`, from NCB's own `get-session` answer, so
  // there is no path by which a request body or a header can install one.
  //
  // The path is passed through unchanged. Every call site already spells the verb into it
  // (`/data/read/ai_quota_usage?...`), and `dataPath` parses that form — rebuilding the path from
  // `options.method` here would produce `/data/read/read/...` and turn a working quota read into a
  // 404 on a table named `read`.
  if (req && req.ncbCaller && req.ncbCaller.cookie && String(path).startsWith("/data/")) {
    return await ncbNative.dataPath(path, {
      cookie: req.ncbCaller.cookie,
      body: options.body === undefined ? undefined : safeJsonParse(options.body, options.body)
    });
  }
  // No proven sealed caller on a `native` deployment: refuse rather than send somebody's bearer to
  // the AWS proxy. Reaching this line means a route forgot `requireBridgeSession`, and the answer it
  // must give is a transport fault it can report, not a request to a service that no longer exists.
  if (NCB_TRANSPORT.transport === "native") {
    safeEvent("ncb_native_caller_absent", { path: String(path).split("?")[0] });
    return { ok: false, status: 0, json: async () => null, kind: "caller_unauthenticated" };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), NCB_TIMEOUT_MS);
  timer.unref?.();
  try {
    return await fetch(buildNcbUrl(path), {
      ...options,
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${getBearerToken(req)}`,
        ...options.headers
      },
      signal: controller.signal
    });
  } finally {
    clearTimeout(timer);
  }
}

// `JSON.stringify` at the call sites, `parse` here: the native transport takes an object and the
// proxy transport takes the string it was given, and a re-serialization failure must not become a
// silently empty body on either side.
function safeJsonParse(value, fallback) {
  try { return JSON.parse(value); } catch { return fallback; }
}

// Resolves the owner of the presented session. The token itself is never
// logged, and a user_id in the request body is never consulted.
async function resolveSessionUser(req) {
  const presented = getBearerToken(req);
  if (!presented) {
    return { ok: false, status: 401, code: "auth_error", error: "Authentication required" };
  }
  // THE SEALED HANDLE, which is what this relay issues and what a browser holds after signing in
  // through the gateway's auth routes. The identity is whatever NCB's own `get-session` answers for
  // the cookie inside the handle — never the copy the handle carries, and never a `user_id` in a body.
  if (looksSealed(presented)) {
    const resolved = await ncbAuthority.resolve(presented);
    if (!resolved.ok) {
      return {
        ok: false, status: resolved.status, code: resolved.code, reason: resolved.reason,
        error: resolved.status === 503 ? "Session could not be verified" : "Authentication required"
      };
    }
    // Carried on the request so the data calls for THIS request are made as this player. Nothing
    // downstream re-derives the identity, and nothing here returns the cookie to a caller.
    req.ncbCaller = { userId: resolved.userId, role: resolved.role, cookie: resolved.cookie };
    // The email is carried for one purpose: an interrupted registration is recovered by the account
    // the VENDOR says this session belongs to. It is never taken from a body field, and it is never
    // the sole credential — knowing an address is not owning an account, which is why the reservation
    // digest is only how a candidate is found and the authenticated session is what authorizes it.
    return { ok: true, userId: resolved.userId, role: resolved.role, email: resolved.email || "", via: "sealed_handle" };
  }
  // A deployment that has declared itself `native` does not dial the AWS proxy at all — not even to
  // fail. Anything that is not a sealed handle is therefore a credential this relay does not accept,
  // which is an honest 401: it heals on the next sign-in, and it can never be mistaken for an outage.
  // Under the default `proxy` transport the legacy path below is untouched, so a deployment that has
  // not switched over behaves exactly as it does today.
  if (NCB_TRANSPORT.transport === "native") {
    safeEvent("session_credential_unsupported", { kind: "not_a_sealed_handle" });
    return {
      ok: false, status: 401, code: "auth_error", reason: "unsupported_credential",
      error: "Authentication required"
    };
  }
  let response;
  try {
    response = await ncbRequest(req, "/auth/get-session");
  } catch {
    // Session authority unreachable is not the same as signed out: fail closed
    // with 503 so the client signs in again only when it is genuinely invalid.
    return {
      ok: false, status: 503, code: "session_service_unavailable",
      error: "Session could not be verified"
    };
  }
  const body = await response.json().catch(() => ({}));
  // THE STATUS IS THE ANSWER, NOT THE TOKEN. This function used to treat "the authority answered
  // anything other than 2xx" as "this session is invalid", which is a 401 — and a 401 tells the client
  // to throw away a working login. When the Lambda gateway went dark and answered 403 to every path,
  // that converted an outage into a mass sign-out for players who were fine. A refused or failed
  // authority is UNVERIFIABLE, which is 503; only a genuine 401 from the authority means "signed out".
  if (response.status === 401) {
    return { ok: false, status: 401, code: "auth_error", error: "Authentication required" };
  }
  if (!response.ok) {
    safeEvent("session_authority_refused", { status: response.status });
    return {
      ok: false, status: 503, code: "session_service_unavailable",
      error: "Session could not be verified"
    };
  }
  const user = body?.data?.user || body?.user || null;
  if (!user?.id) {
    // A 2xx that names no user is an invalid session, not an outage: the authority answered and said
    // "nobody", which is exactly what a signed-out get-session does.
    return { ok: false, status: 401, code: "auth_error", error: "Authentication required" };
  }
  return { ok: true, userId: String(user.id), role: String(user.role || ""), email: String(user.email || "") };
}

// Only the validated identity is attached; nothing else from the session is.
async function requireBridgeSession(req, res, next) {
  const requestId = requestIdentity(req, res);
  req.nodeSendRequestId = requestId;
  const resolved = await resolveSessionUser(req);
  if (!resolved.ok) {
    safeEvent("session_rejected", { requestId, code: resolved.code, status: resolved.status });
    return res.status(resolved.status).json({
      success: false, status: resolved.code, error: resolved.error, requestId
    });
  }
  // `email` is here for the same reason it is on `ncbCaller`: recovery of an interrupted registration
  // must be authorized by what the vendor's session says, and a body-supplied address is not that.
  req.bridgeUser = { id: resolved.userId, role: resolved.role, email: resolved.email || "" };
  return next();
}

function loadPrivateKeyPem() {
  if (PRIVATE_KEY_B64) {
    const pem = Buffer.from(PRIVATE_KEY_B64, "base64").toString("utf8").trim();
    if (!pem.includes("-----BEGIN") || !pem.includes("PRIVATE KEY-----")) {
      throw new Error("NODESEND_PRIVATE_KEY_B64 does not decode to a private PEM key");
    }
    return pem;
  }
  return PRIVATE_KEY_PEM_RAW.replace(/\\n/g, "\n").trim();
}

function getNodeSendPrivateKey() {
  const pem = loadPrivateKeyPem();
  if (!pem) throw new Error("NodeSend RSA private key is not configured");
  try { return crypto.createPrivateKey({ key: pem, format: "pem" }); }
  catch { throw new Error("NodeSend RSA private key is invalid"); }
}

function isEncryptionConfigured() {
  try { crypto.createPublicKey(getNodeSendPrivateKey()); return true; }
  catch { return false; }
}

function keyFromPemSource(b64, rawPem) {
  let pem = "";
  if (b64) {
    pem = Buffer.from(b64, "base64").toString("utf8");
    if (!pem.includes("-----BEGIN") || !pem.includes("PRIVATE KEY-----")) return null;
  } else if (rawPem) {
    pem = rawPem.replace(/\\n/g, "\n");
  } else return null;
  try { return crypto.createPrivateKey({ key: pem, format: "pem" }); }
  catch { return null; }
}

// How many bytes this key's ciphertext occupies. Measured by encrypting once rather than read out of
// the key, because the number that matters is exactly the length a real ciphertext of this key has.
function rsaCipherBytes(publicKey) {
  try {
    return crypto.publicEncrypt({
      key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256"
    }, Buffer.from("x", "utf8")).length;
  } catch { return 0; }
}

/* Every relay key that may still be holding a stored credential, current first.
   One entry when nothing is configured for the previous slot — which is every deployment today — so
   adding the ring changes no existing behaviour. The same key material in both slots collapses to one
   entry rather than being tried twice. */
function credentialKeyRing() {
  const ring = [];
  const add = (b64, rawPem) => {
    const key = keyFromPemSource(b64, rawPem);
    if (!key) return;
    let publicKey = null;
    try { publicKey = crypto.createPublicKey(key); } catch { return; }
    const spki = publicKey.export({ type: "spki", format: "pem" });
    if (ring.some((entry) => entry.spki === spki)) return;
    ring.push({ key, publicKey, spki, cipherBytes: rsaCipherBytes(publicKey) });
  };
  add(PRIVATE_KEY_B64, PRIVATE_KEY_PEM_RAW);
  add(PRIVATE_KEY_PREV_B64, PRIVATE_KEY_PREV_PEM_RAW);
  return ring;
}

// The error CODE contract and the ciphertext-shape test live beside `decryptProviderApiKey`, which is
// the only place that can tell the two failure kinds apart.

/* RSA-OAEP/SHA-256 encryption with this relay's OWN public key — the exact inverse of
   `decryptProviderApiKey`, and deliberately the same scheme rather than a second one. Adding an
   AES key here would create two formats in one column and a reader could not tell which row used
   which; the existing keypair is the only secret material this relay already holds for this
   purpose. The public key is derived from the private key rather than configured separately, so a
   rotation cannot leave the encryptor pointing at the old half.
   The OUTPUT FORMAT IS DELIBERATELY UNCHANGED — bare base64, no version marker. Rows already stored
   stay byte-identical, every harness that re-derives the value with its own crypto keeps working, and
   rotation is carried by the decrypt ring instead of by a new encoding. A second format in this column
   would be a second bug class: a reader could not tell which rows used which. */
function encryptProviderApiKeyLocal(plaintextKey) {
  const value = String(plaintextKey ?? "");
  if (!value) throw new Error("provider API key is empty");
  const publicKey = crypto.createPublicKey(getNodeSendPrivateKey());
  return crypto.publicEncrypt({
    key: publicKey,
    padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
    oaepHash: "sha256"
  }, Buffer.from(value, "utf8")).toString("base64");
}

/* Is this stored value ciphertext this relay can read?
   Two tests, both cheap and both necessary. The base64 shape is checked first because
   `decryptProviderApiKey` already rejects a non-conforming string on that basis, and then a real
   decrypt attempt decides: a legacy plaintext key is arbitrary text that will not happen to be
   valid base64 AND decryptable. Only a successful decrypt counts as ciphertext — guessing from
   length or character class is how a key that happens to look like base64 gets misclassified.
   The boolean stays "I can read this". It is NOT the migration decision; see
   `classifyStoredCredential`, which is the one that must not call an unreadable ciphertext plaintext. */
function storedValueIsCiphertext(value) {
  const encoded = String(value ?? "").trim();
  if (!encoded) return false;
  try {
    return Boolean(decryptProviderApiKey(encoded));
  } catch {
    return false;
  }
}

/* The three states a stored credential can be in, and the whole migration policy hangs on telling them
   apart. `legacy-plaintext` is the only one the relay may rewrite:
     · ciphertext                 — readable with a key in the ring. Normal path.
     · unverifiable-ciphertext    — structurally RSA ciphertext (its length says so) that no key this
       deployment holds can read, whether because a key was dropped or the value is corrupt. REFUSED,
       never rewritten: overwriting it with a re-encryption of its own blob is unrecoverable data loss
       and reports success while doing it, which is the failure mode a rotation introduced here.
     · legacy-plaintext           — rows written before the credential routes existed. Repaired by the
       owner's own resolve, which is the dual-read window this file is designed around. */
function classifyStoredCredential(value) {
  const encoded = String(value ?? "").trim();
  if (!encoded) return "absent";
  try {
    return decryptProviderApiKey(encoded) ? "ciphertext" : "legacy-plaintext";
  } catch (error) {
    return error?.code === CRED_UNKNOWN_KEY ? "unverifiable-ciphertext" : "legacy-plaintext";
  }
}

// The error CODE is the contract, and it is the only thing that distinguishes two failures which must
// not be handled alike: "this value is not ciphertext" (the legacy row may be repaired) versus "this
// value IS ciphertext and I cannot read it" (the row must be left alone). Message-only errors forced
// the second case into the first branch, which is how a rotation destroyed credentials.
const CRED_UNKNOWN_KEY = "unknown_key_version";
// Byte lengths RSA ciphertext can occupy for any realistic modulus. The ring covers the keys this
// deployment still holds; this set covers a key that was dropped, whose 256-byte output is otherwise
// indistinguishable from a plaintext that happens to look like base64.
const RSA_CIPHERTEXT_SIZES = new Set([128, 256, 384, 512, 688, 1024]);

function isRsaCiphertextShaped(byteLength, ring) {
  if (RSA_CIPHERTEXT_SIZES.has(byteLength)) return true;
  return ring.some((entry) => entry.cipherBytes && entry.cipherBytes === byteLength);
}

function decryptProviderApiKey(encryptedApiKey) {
  if (typeof encryptedApiKey !== "string" || !encryptedApiKey.trim()) {
    throw new Error("encryptedApiKey is required");
  }
  // Buffer.from(..., 'base64') is permissive. Reject malformed ciphertext.
  const encoded = encryptedApiKey.trim();
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)) {
    throw new Error("encryptedApiKey is not valid base64");
  }
  const raw = Buffer.from(encoded, "base64");
  const attempt = (key) => {
    try {
      return crypto.privateDecrypt({
        key, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256"
      }, raw);
    } catch { return null; }
  };
  // The configured key is tried FIRST, in exactly the form this function has always used: unchanged
  // behaviour, unchanged cost, and unchanged auditability for any harness that pins the call shape, for
  // every row this deployment has ever written. The ring is consulted only after that fails, so a
  // deployment with no previous key configured never pays for rotation support it is not using.
  let plaintext = null;
  try {
    plaintext = crypto.privateDecrypt({
      key: getNodeSendPrivateKey(),
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256"
    }, raw);
  } catch { plaintext = null; }
  if (plaintext === null) {
    for (const entry of credentialKeyRing()) {
      plaintext = attempt(entry.key);
      if (plaintext !== null) break;
    }
  }
  if (plaintext === null) {
    if (isRsaCiphertextShaped(raw.length, credentialKeyRing())) {
      throw Object.assign(new Error("Provider API key is ciphertext under an unavailable key version"),
        { code: CRED_UNKNOWN_KEY });
    }
    throw new Error("Provider API key decryption failed");
  }
  const apiKey = plaintext.toString("utf8").trim();
  if (!apiKey) throw new Error("Decrypted provider API key is empty");
  return apiKey;
}

function resolveProviderApiKey(config) {
  if (config?.encryptedApiKey) return decryptProviderApiKey(config.encryptedApiKey);
  if (config?.apiKey && ALLOW_PLAINTEXT_AI_KEYS) {
    const key = String(config.apiKey).trim();
    if (!key) throw new Error("Plaintext AI provider API key is empty");
    console.warn("[NodeSend] Legacy plaintext provider key received (never logged)");
    return key;
  }
  if (config?.apiKey) {
    throw new Error("Plaintext AI provider API keys are disabled. Send config.encryptedApiKey.");
  }
  throw new Error("AI provider API key is required");
}

function isAllowedAlibabaBaseUrl(baseUrl) {
  try {
    const url = new URL(baseUrl);
    if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) return false;
    const hostname = url.hostname.toLowerCase();
    if (ALIBABA_ALLOWED_HOSTS.length) return ALIBABA_ALLOWED_HOSTS.includes(hostname);
    return hostname.endsWith(".maas.aliyuncs.com") || [
      "dashscope-intl.aliyuncs.com",
      "dashscope.aliyuncs.com",
      "dashscope-us.aliyuncs.com",
      "cn-hongkong.dashscope.aliyuncs.com"
    ].includes(hostname);
  } catch { return false; }
}

function providerEndpoint(provider, config, path) {
  if (provider === "openai") return `${OPENAI_BASE_URL}${path}`;
  if (provider !== "alibaba") throw Object.assign(new Error("Unsupported AI provider"), { status: 400 });
  const baseUrl = String(config?.baseUrl || "").trim().replace(/\/+$/, "");
  if (!baseUrl) throw Object.assign(new Error("Alibaba baseUrl is required"), { status: 400 });
  if (!isAllowedAlibabaBaseUrl(baseUrl)) {
    throw Object.assign(new Error("Alibaba base URL is not allowed"), { status: 400 });
  }
  return `${baseUrl}${path}`;
}

// Only the NodeSend routing envelope is removed. No temperature, token, or
// reasoning settings are invented or rewritten by this relay.
function buildProviderBody(input = {}) {
  const { provider, config, ...providerBody } = input;
  return providerBody;
}

function requestIdentity(req, res) {
  // New ID per NodeSend HTTP attempt, even when the caller retries using the
  // same client correlation ID. The caller may log both for reconciliation.
  // A session-guard id created before the handler is reused so one attempt logs
  // under one id rather than appearing as two unrelated requests.
  if (req.nodeSendRequestId) {
    res.setHeader("X-Request-Id", req.nodeSendRequestId);
    return req.nodeSendRequestId;
  }
  const id = crypto.randomUUID();
  res.setHeader("X-Request-Id", id);
  return id;
}

function safeEvent(name, data) {
  // Callers must provide only whitelisted scalar metadata, never bodies,
  // messages, keys, prompts, hidden hands or upstream errors verbatim.
  console.info(`[NodeSend] ${name}`, JSON.stringify(data));
}

function requestLifecycle(req, res, requestId) {
  const started = performance.now();
  const controller = new AbortController();
  let cause = null;
  const disconnect = () => {
    if (!res.writableEnded && !controller.signal.aborted) {
      cause = "client_disconnected";
      controller.abort(new Error(cause));
      safeEvent("client_disconnected", { requestId, elapsedMs: Math.round(performance.now() - started) });
    }
  };
  res.once("close", disconnect);
  req.once("aborted", disconnect);
  const timer = setTimeout(() => {
    if (!controller.signal.aborted) {
      cause = "upstream_timeout";
      controller.abort(new Error(cause));
    }
  }, UPSTREAM_TIMEOUT_MS);
  timer.unref?.();
  return {
    signal: controller.signal,
    get cause() { return cause; },
    elapsed() { return performance.now() - started; },
    dispose() {
      clearTimeout(timer);
      res.off("close", disconnect);
      req.off("aborted", disconnect);
    }
  };
}

function timeHeader({ upstreamHeadersMs, upstreamBodyMs, relayTotalMs }) {
  const entries = [];
  const add = (name, value) => {
    if (Number.isFinite(value) && value >= 0) entries.push(`${name};dur=${value.toFixed(1)}`);
  };
  add("upstream_headers", upstreamHeadersMs);
  add("upstream_body", upstreamBodyMs);
  add("relay_total", relayTotalMs);
  return entries.join(", ");
}

async function requestProvider({ provider, config, resolvedApiKey, path, method = "POST", body, lifecycle, requestId }) {
  const url = providerEndpoint(provider, config, path);
  const apiKey = resolvedApiKey || resolveProviderApiKey(config);
  const sentAt = performance.now();
  const sanitized = {
    requestId, provider, method, path,
    requestBytes: body === undefined ? 0 : Buffer.byteLength(JSON.stringify(body)),
    messageCount: Array.isArray(body?.messages) ? body.messages.length : 0,
    model: typeof body?.model === "string" && /^[A-Za-z0-9_.-]{1,80}$/.test(body.model)
      ? body.model : null,
    generationSettings: {
      hasMaxTokens: body?.max_tokens !== undefined,
      hasMaxCompletionTokens: body?.max_completion_tokens !== undefined,
      reasoningEffort: ["none", "minimal", "low", "medium", "high", "xhigh"]
        .includes(body?.reasoning_effort) ? body.reasoning_effort : null,
      enableThinking: typeof body?.enable_thinking === "boolean" ? body.enable_thinking : null
    }
  };
  safeEvent("upstream_start", sanitized);
  const response = await fetch(url, {
    method,
    headers: { Authorization: `Bearer ${apiKey}`, "Content-Type": "application/json" },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    signal: lifecycle.signal
  });
  const headersAt = performance.now();
  // Signal stays attached while the body is being received/decoded.
  const raw = await response.text();
  const bodyAt = performance.now();
  let parsed;
  try { parsed = JSON.parse(raw); } catch { parsed = raw; }
  const metrics = {
    upstreamHeadersMs: headersAt - sentAt,
    upstreamBodyMs: bodyAt - headersAt,
    // Relay total is finalized immediately before writing the outer response.
    relayTotalMs: lifecycle.elapsed()
  };
  safeEvent("upstream_complete", {
    requestId, provider, status: response.status,
    upstreamHeadersMs: Math.round(metrics.upstreamHeadersMs),
    upstreamBodyMs: Math.round(metrics.upstreamBodyMs),
    relayElapsedMs: Math.round(metrics.relayTotalMs),
    usagePresent: Boolean(parsed && typeof parsed === "object" && parsed.usage)
  });
  /* One header is carried out of the provider response and it is the only one the relay has a use
     for: `retry-after` is an instruction, and without it the caller cannot know how long to wait.
     The header map itself is NOT returned — a provider response header set routinely contains an
     account label, a request id and a plan name, and nothing downstream needs them. */
  return {
    ok: response.ok, status: response.status, body: parsed, metrics,
    retryAfterHeader: readRetryAfterHeader(response)
  };
}

/* Reads a numeric `Retry-After` only. An HTTP-date is left uninterpreted rather than turned into a
   countdown, because parsing one here would make the relay's clock an untestable dependency of the
   player's wait, and every caller already treats an absent value as "no instruction". */
function readRetryAfterHeader(response) {
  try {
    const raw = response?.headers?.get?.("retry-after");
    if (typeof raw !== "string") return null;
    const trimmed = raw.trim();
    if (!/^\d{1,7}$/.test(trimmed)) return null;
    const seconds = Number(trimmed);
    return Number.isSafeInteger(seconds) ? seconds : null;
  } catch {
    return null;
  }
}

/* ── PROVIDER FAILURE CAUSE (the answer to "why did the provider say no") ─────
   A provider refusal used to be classified by HTTP status alone, and status cannot carry this
   distinction: an exhausted monthly token plan and a two-second burst throttle BOTH arrive as 429.
   The first is unfixable by waiting inside the current period, the second is fixed by waiting a
   moment — so one shared answer is wrong for one of them whichever way it is written. This module
   mints the cause name once, at the transport boundary, and every caller above it forwards that
   name instead of re-deriving it from the status.

   IT READS CODES, NEVER PROSE. The cause comes from a machine-readable `code`/`type` token compared
   against the closed sets below. Provider `message` text is never a classification input and is
   never forwarded: it is the one field that reliably contains a request id, an account name or an
   echoed key fragment, and matching on its wording is the format-recognising scrubber that leaks a
   payload carrying no marker while blanking legitimate text that does. The same rule is already
   `verify-ncb-gateway.mjs` arm 17b's ("a code is a token, never prose"); this is that rule applied
   to the AI transport.

   UNKNOWN IS AN ANSWER, NOT A FALLBACK TO RETRYABLE. A 429 whose code this vocabulary does not know
   is reported as a temporary rate limit — the pre-existing behaviour, kept because a throttle really
   is the common case and a wrong-but-bounded wait is survivable. A status this vocabulary does not
   classify at all is reported as `provider_failure_unknown` with `retryable: false`, because
   advertising a retry the app has no evidence for is the defect that started this change. */
const PROVIDER_CAUSE = Object.freeze({
  QUOTA_EXHAUSTED: "provider_quota_exhausted",
  RATE_LIMITED: "provider_rate_limited",
  CREDENTIAL_INVALID: "provider_credential_invalid",
  TIMEOUT: "provider_timeout",
  UNAVAILABLE: "provider_unavailable",
  MODEL_UNSUPPORTED: "provider_model_unsupported",
  CONFIG_UNSUPPORTED: "provider_configuration_unsupported",
  UNKNOWN: "provider_failure_unknown"
});

// Exactly which causes may be retried, and by whom. `false` means "retrying within this period
// cannot change the answer", which is a different instruction to the player than "wait a moment".
const PROVIDER_CAUSE_RETRYABLE = Object.freeze({
  [PROVIDER_CAUSE.QUOTA_EXHAUSTED]: false,
  [PROVIDER_CAUSE.RATE_LIMITED]: true,
  [PROVIDER_CAUSE.CREDENTIAL_INVALID]: false,
  [PROVIDER_CAUSE.TIMEOUT]: true,
  [PROVIDER_CAUSE.UNAVAILABLE]: true,
  [PROVIDER_CAUSE.MODEL_UNSUPPORTED]: false,
  [PROVIDER_CAUSE.CONFIG_UNSUPPORTED]: false,
  [PROVIDER_CAUSE.UNKNOWN]: false
});

/* Closed token sets, compared after normalisation. Deliberately NOT substrings of a message:
   `insufficient_quota` matches a code field, never a sentence that happens to contain it. */
const PROVIDER_QUOTA_CODES = new Set([
  "insufficient_quota", "insufficient_quota_limit", "quota_exceeded", "quota_exhausted",
  "exceeded_quota", "exceeded_current_quota", "out_of_quota", "quota_overflow",
  "throttling.allocationquota", "allocationquota", "allocation_quota", "token_plan_exhausted",
  "insufficient_credits", "no_credit", "billing_not_active", "account_depleted"
]);
const PROVIDER_RATE_CODES = new Set([
  "rate_limit_exceeded", "rate_limit", "ratelimit", "requests_throttled", "request_throttled",
  "too_many_requests", "throttling", "throttling.user", "throttling.ratequota", "rate_quota",
  "burst_rate", "requests_limit_exceeded"
]);
const PROVIDER_CREDENTIAL_CODES = new Set([
  "invalid_api_key", "invalid_apikey", "invalid_key", "apikey_expired", "key_expired",
  "expired_key", "invalid_authentication_error", "authentication_error", "unauthorized",
  "invalid_token", "no_api_key_provided", "missing_api_key", "access_denied_unauthorized"
]);
const PROVIDER_MODEL_CODES = new Set([
  "model_not_found", "model_not_available", "model_does_not_exist", "invalid_model",
  "unsupported_model", "unknown_model", "deployment_not_found"
]);
const PROVIDER_CONFIG_CODES = new Set([
  "unsupported_parameter", "invalid_request_error", "unsupported_params",
  "parameter_not_supported", "context_length_exceeded", "invalid_parameter"
]);

/** Normalises one candidate field into a comparable token, or null. A code is at most 64 chars of
 *  [a-z0-9._-]; anything longer or shaped differently is prose and is dropped, not truncated. */
function providerCodeToken(value) {
  if (typeof value !== "string") return null;
  const trimmed = value.trim().toLowerCase();
  if (!trimmed || trimmed.length > 64) return null;
  if (!/^[a-z0-9._-]+$/.test(trimmed)) return null;
  return trimmed;
}

/** The machine-readable code fields a provider failure may carry, in the shapes the two supported
 *  providers actually use (OpenAI-compatible `error.code`, DashScope top-level `code`). */
function providerCodeCandidates(body) {
  if (!body || typeof body !== "object") return [];
  const error = body.error && typeof body.error === "object" ? body.error : {};
  return [
    body.code, body.error_code, body.type,
    error.code, error.type, error.param
  ];
}

/* A quota reset is shown ONLY when the provider stated it in a named field AND that field is a
   date this function can parse without guessing. There is deliberately no fallback that infers a
   date: the previous copy ("Tutor is unavailable until next month") asserted a calendar the relay
   had never been told, and a player who is told "next month" will not retry before then. When
   nothing parses, `resetAt` is null and the UI says only that the limit is reached. */
const PROVIDER_RESET_FIELDS = ["reset_at", "quota_reset_at", "resets_at", "reset_time", "quota_reset_time"];
function providerResetAt(body) {
  if (!body || typeof body !== "object") return null;
  const containers = [body.error, body].filter((v) => v && typeof v === "object");
  for (const container of containers) {
    for (const field of PROVIDER_RESET_FIELDS) {
      const value = container[field];
      if (typeof value !== "string" && typeof value !== "number") continue;
      const iso = normalisedResetValue(value);
      if (iso) return iso;
    }
  }
  return null;
}

function normalisedResetValue(value) {
  // A number is accepted only as epoch seconds or milliseconds, and only in a plausible range.
  if (typeof value === "number") {
    if (!Number.isFinite(value) || value <= 0) return null;
    const ms = value > 1e11 ? value : value * 1000;
    return plausibleResetEpoch(ms);
  }
  const text = value.trim();
  /* A value that is already an ISO date or instant is forwarded VERBATIM, not re-serialised. The
     first version normalised through `new Date(...).toISOString()`, which silently rewrote the
     provider's `2027-01-01T00:00:00Z` as `2027-01-01T00:00:00.000Z` and turned a bare `2027-01-15`
     into a midnight-Zero UTC instant — a precision the provider never claimed, and a timezone it
     never named. What is validated here is the SHAPE; what is sent on is the statement. */
  if (/^\d{4}-\d{2}-\d{2}$/.test(text)) return text;
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:?\d{2})$/.test(text)) {
    return Number.isFinite(Date.parse(text)) ? text : null;
  }
  return null;
}

function plausibleResetEpoch(ms) {
  // Rejects anything outside 2000-2100: a zero, a negative, a board number or a token count must
  // never be rendered to a player as a date.
  if (!Number.isFinite(ms) || ms < 946_684_800_000 || ms > 4_102_444_800_000) return null;
  return new Date(ms).toISOString();
}

/** The single classification entry point. `status` is the genuine upstream HTTP status, or null
 *  when no response was received at all (a transport throw), in which case `transportCause` names
 *  it as "timeout" or "unreachable". */
function classifyProviderFailure({ status, body, retryAfterSeconds, transportCause }) {
  const codes = providerCodeCandidates(body).map(providerCodeToken).filter(Boolean);
  const matchedCode = codes.find((code) => PROVIDER_QUOTA_CODES.has(code)
    || PROVIDER_RATE_CODES.has(code) || PROVIDER_CREDENTIAL_CODES.has(code)
    || PROVIDER_MODEL_CODES.has(code) || PROVIDER_CONFIG_CODES.has(code)) ?? null;

  let cause;
  if (transportCause === "timeout") cause = PROVIDER_CAUSE.TIMEOUT;
  else if (transportCause === "unreachable") cause = PROVIDER_CAUSE.UNAVAILABLE;
  else if (codes.some((code) => PROVIDER_QUOTA_CODES.has(code))) {
    // A named quota code wins over the status: some providers answer plan exhaustion with a
    // 400 or a 403, and honouring 429-only here is the exact flattening being repaired.
    cause = PROVIDER_CAUSE.QUOTA_EXHAUSTED;
  } else if (codes.some((code) => PROVIDER_CREDENTIAL_CODES.has(code))) {
    cause = PROVIDER_CAUSE.CREDENTIAL_INVALID;
  } else if (codes.some((code) => PROVIDER_MODEL_CODES.has(code))) {
    cause = PROVIDER_CAUSE.MODEL_UNSUPPORTED;
  } else if (codes.some((code) => PROVIDER_CONFIG_CODES.has(code))) {
    cause = PROVIDER_CAUSE.CONFIG_UNSUPPORTED;
  } else if (codes.some((code) => PROVIDER_RATE_CODES.has(code))) {
    cause = PROVIDER_CAUSE.RATE_LIMITED;
  } else if (status === 401 || status === 403) {
    cause = PROVIDER_CAUSE.CREDENTIAL_INVALID;
  } else if (status === 404) {
    cause = PROVIDER_CAUSE.MODEL_UNSUPPORTED;
  } else if (status === 408) {
    cause = PROVIDER_CAUSE.TIMEOUT;
  } else if (status === 429) {
    cause = PROVIDER_CAUSE.RATE_LIMITED;
  } else if (typeof status === "number" && status >= 500) {
    cause = PROVIDER_CAUSE.UNAVAILABLE;
  } else {
    cause = PROVIDER_CAUSE.UNKNOWN;
  }

  const retryable = PROVIDER_CAUSE_RETRYABLE[cause] === true;
  const reset = cause === PROVIDER_CAUSE.QUOTA_EXHAUSTED ? providerResetAt(body) : null;
  return {
    cause, retryable,
    retryAfterSeconds: Number.isFinite(retryAfterSeconds) && retryAfterSeconds >= 0 ? retryAfterSeconds : null,
    resetAt: reset,
    // The matched token only, so an operator can see WHY the cause was chosen. Never a message.
    providerCode: matchedCode
  };
}

/* The failure body, built in one place so a player-facing 429 and an administrator's connection
   test cannot drift apart. The genuine upstream status is preserved twice — as the HTTP status the
   relay answers with, and as `upstreamStatus` in the body — because a caller that reads the body
   must be able to tell "the relay refused" from "the provider refused", which is the distinction
   this whole change exists to protect. */
function providerFailurePayload(failure, extra = {}) {
  return {
    success: false,
    ...extra,
    cause: failure.cause,
    error: failure.cause,
    retryable: failure.retryable,
    upstreamStatus: failure.upstreamStatus ?? null,
    ...(failure.retryAfterSeconds != null ? { retryAfterSeconds: failure.retryAfterSeconds } : {}),
    ...(failure.resetAt ? { resetAt: failure.resetAt } : {}),
    ...(failure.providerCode ? { providerCode: failure.providerCode } : {})
  };
}

function classifyResponseFailure(result) {
  const failure = classifyProviderFailure({
    status: result?.status,
    body: result?.body,
    retryAfterSeconds: result?.retryAfterHeader
  });
  failure.upstreamStatus = result?.status ?? null;
  return failure;
}

/* ── LAST-KNOWN SYSTEM PROVIDER HEALTH (in-process, scoped, bounded) ──────────
   A credential/configuration existence check is not proof of provider health, and `/ai/system-status`
   used to answer `available` from exactly that check. This map holds the OTHER half: what the last
   real System call to this provider actually said. It is not a probe — nothing here dials a provider
   that the app was not already going to dial (requirement: no new paid health check) — it is a record
   of calls that already happened.

   THREE PROPERTIES IT MUST HAVE, each because a plausible alternative was wrong:

   • Scoped to usage + provider + model + credential id. Keyed on `usage` alone, one exhausted Tutor
     plan would mark Gameplay unhealthy. Keyed without the credential, rotating a key would leave the
     NEW credential inheriting the OLD one's failure, and an administrator who fixed the problem would
     still be told it is broken.

   • System-only. `recordSystemAiProviderOutcome` is a no-op unless the call ran on the deployment's
     System credential. A personal key belongs to one account; writing its outcome into a map that a
     shared player-facing route reads would expose one account's provider status to another.

   • Bounded and self-clearing. A success clears the entry, the TTL expires it, and a configuration
     save deletes every entry for that usage. So no single failed request can permanently mark
     anything unavailable, and recovery after a change is a property of the design, not a hope.

   The credential id is part of the KEY only. It is never returned in a body, and the public projection
   below reports state and cause, not identity. */
const SYSTEM_AI_HEALTH_TTL_MS = Number.isFinite(Number(process.env.NODESEND_SYSTEM_AI_HEALTH_TTL_MS))
  ? Math.min(Math.max(Math.round(Number(process.env.NODESEND_SYSTEM_AI_HEALTH_TTL_MS)), 0), 3_600_000)
  : 900_000;
const systemAiProviderHealth = new Map();

function systemAiHealthKey(scope) {
  return [scope?.usage ?? "", scope?.provider ?? "", scope?.model ?? "", scope?.credentialId ?? ""].join("|");
}

function recordSystemAiProviderOutcome(scope, failure) {
  if (!scope || !scope.usage) return;
  const key = systemAiHealthKey(scope);
  if (failure?.ok === true) {
    systemAiProviderHealth.delete(key);
    return;
  }
  if (!failure?.cause) return;
  systemAiProviderHealth.set(key, {
    cause: failure.cause,
    retryable: failure.retryable === true,
    resetAt: typeof failure.resetAt === "string" ? failure.resetAt : null,
    observedAt: Date.now(),
    usage: scope.usage, provider: scope.provider ?? null, model: scope.model ?? null
  });
}

/* The public shape: state + cause + whether a retry can help, and NOTHING that identifies a
   credential or an account. `not_observed` is an explicit value rather than an absent field so a
   client cannot read "no health record" as "healthy" — the two are different claims, and in this
   process a restart erases every record. */
function systemAiHealthView(scope, now = Date.now()) {
  if (!scope || !scope.usage) return { state: "not_observed" };
  const entry = systemAiProviderHealth.get(systemAiHealthKey(scope));
  if (!entry) return { state: "not_observed" };
  if (now - entry.observedAt > SYSTEM_AI_HEALTH_TTL_MS) {
    systemAiProviderHealth.delete(systemAiHealthKey(scope));
    return { state: "not_observed" };
  }
  return {
    state: "last_provider_failure", cause: entry.cause, retryable: entry.retryable,
    observedAt: entry.observedAt,
    // Forwarded only because the provider itself stated it; absent means the UI must not show a date.
    ...(entry.resetAt ? { resetAt: entry.resetAt } : {})
  };
}

/* The view for a route that knows the usage/provider/model but NOT the credential id — which is
   exactly `/ai/system-status`, deliberately built that way so a player-facing answer never names a
   credential. It matches on the three facts the route is allowed to know and returns the freshest
   entry, or `not_observed`. Credential rotation is covered by `clearSystemAiProviderHealth`, which
   the save route calls, so a status read can never report a retired configuration's failure. */
function systemAiHealthViewFor({ usage, provider, model }, now = Date.now()) {
  if (!usage) return { state: "not_observed" };
  let best = null;
  for (const [key, entry] of systemAiProviderHealth) {
    if (now - entry.observedAt > SYSTEM_AI_HEALTH_TTL_MS) {
      systemAiProviderHealth.delete(key);
      continue;
    }
    if (entry.usage !== usage) continue;
    if (provider !== undefined && entry.provider !== (provider ?? null)) continue;
    if (model !== undefined && entry.model !== (model ?? null)) continue;
    if (!best || entry.observedAt > best.observedAt) best = entry;
  }
  if (!best) return { state: "not_observed" };
  return {
    state: "last_provider_failure", cause: best.cause, retryable: best.retryable,
    observedAt: best.observedAt,
    ...(best.resetAt ? { resetAt: best.resetAt } : {})
  };
}

/* A configuration or credential change makes every earlier provider verdict about that usage
   obsolete, whatever the new provider/model/credential id happens to be — the old entry would
   otherwise keep failing a configuration that has never been tried. Deleting by usage prefix (rather
   than by the single key that changed) is what makes recovery after an edit actually reachable. */
function clearSystemAiProviderHealth(usage) {
  let cleared = 0;
  for (const key of [...systemAiProviderHealth.keys()]) {
    if (key.split("|")[0] === usage) {
      systemAiProviderHealth.delete(key);
      cleared += 1;
    }
  }
  return cleared;
}


/* The chat/test/models key resolver, in the order the migration needs.

   The INLINE ciphertext wins whenever it is present, and that ordering is load-bearing rather
   than cosmetic. The System AI path supplies both a credential id AND the ciphertext it fetched
   itself, and that id names an admin-owned row — so a resolver that preferred the id would try
   to read somebody else's credential and refuse the request, turning every System AI call into a
   403. Preferring the inline value keeps System AI on exactly the path it has always used, and
   leaves `credentialId` meaningful for the case where the caller holds no key material at all:
   an Own-AI account whose credential now lives only here.

   The inline branch is also the deployment-skew path — the shipped bundle still sends it — and
   it carries ciphertext, never a plaintext key, so keeping it is not a weakening. Once the new
   frontend is verified in production this branch becomes dead code and should be deleted rather
   than left as a second way in. */
/* The chat/test/models key resolver.

   The inline ciphertext wins whenever it is present, and that ordering is load-bearing rather
   than cosmetic. The System AI path supplies a credential id AND the ciphertext it fetched
   itself, and that id names an admin-owned row — a resolver that preferred the id would try to
   read somebody else's credential and answer 403, breaking every System AI call. Preferring the
   inline value keeps System AI on exactly the path it has always used, and leaves
   `credentialId` meaningful for the case where the caller holds no key material at all: an
   Own-AI account whose credential now lives only here.

   The inline branch is also the deployment-skew path — the shipped bundle still sends it. No
   nested-ciphertext tolerance was added for the transition, because the deployed key cannot
   produce one: it is 3072-bit, RSA-OAEP/SHA-256 carries at most 318 bytes under it, and its own
   ciphertext base64-encodes to 512. An old bundle that read a repaired row therefore fails
   loudly at encrypt time in its own process rather than sending a double-wrapped blob this
   relay would have to unfold. verify-session-quota asserts that bound, so if the key is ever
   rotated to 4096 or larger the assumption is caught as a red check instead of silently
   becoming true. */
async function resolveRequestApiKey(req, config) {
  const inlineKey = String(config?.encryptedApiKey ?? "").trim();
  if (inlineKey) return resolveProviderApiKey(config);
  const credentialId = String(config?.credentialId ?? "").trim();
  if (credentialId) return (await resolveStoredCredential(req, credentialId)).apiKey;
  return resolveProviderApiKey(config);
}

async function relayAI(req, res, operation) {
  const requestId = requestIdentity(req, res);
  const lifecycle = requestLifecycle(req, res, requestId);
  /* Declared outside the try because the error handler has to reach it: `systemOn` and `authority`
     are block-scoped to the try, so naming either from the catch would raise a ReferenceError inside
     the block that exists to report an error. This carries the SCOPED health key only — usage,
     provider, model, credential id — and nothing that could be a secret. It is set once the authority
     is decided, which happens before any provider call can be issued. */
  let systemHealthScope = null;
  try {
    const input = req.body || {};
    const { provider, config, model, messages } = input;
    if (!["alibaba", "openai"].includes(provider)) {
      return res.status(400).json({ success: false, error: "Unsupported AI provider", requestId });
    }

    /* The authority for this call, decided BEFORE any credential is resolved or any quota is spent.
       A mismatch between what the browser asked for and what the deployment configured is REFUSED
       rather than redirected: silently swapping the provider or the model would send a request to a
       system the caller never chose, under a key they never approved, and every log line downstream
       would look like the intended thing happened. */
    const authority = await resolveSystemAiAuthority(req, config);
    if (authority.error) {
      safeEvent("system_ai_use_refused", {
        code: authority.error.code, operation,
        userId: req.bridgeUser?.id ?? null, requestId
      });
      return res.status(authority.error.status).json({
        success: false, status: authority.error.code, error: authority.error.code,
        // Operator-facing only, and only where the resolver has something specific to say. A client
        // that ignores unknown fields is unaffected.
        ...(authority.error.detail ? { detail: authority.error.detail } : {}),
        requestId
      });
    }
    const systemOn = authority.system === true;
    /* The health key is scoped to the exact combination that produced the outcome. `usage` alone is
       not enough: a Tutor quota exhaustion says nothing about the Gameplay configuration, and a
       rotated credential invalidates whatever was learned about the old one. The credential id is
       carried into the key and NEVER into a response body — `publicStatus` exists precisely so a
       player route does not name credentials. */
    if (systemOn) {
      systemHealthScope = {
        usage: authority.scope ?? null, provider: authority.provider ?? null,
        model: authority.model ?? null, credentialId: authority.credentialId ?? null
      };
    }
    if (systemOn && provider !== authority.provider) {
      safeEvent("system_ai_use_provider_mismatch", { requestId, userId: req.bridgeUser?.id ?? null });
      return res.status(403).json({
        success: false, status: "system_ai_provider_mismatch", error: "system_ai_provider_mismatch",
        detail: "The configured System AI provider differs from the one requested.", requestId
      });
    }
    if (systemOn && typeof model === "string" && model.trim() !== "" && model.trim() !== authority.model) {
      safeEvent("system_ai_use_model_mismatch", { requestId, userId: req.bridgeUser?.id ?? null });
      return res.status(403).json({
        success: false, status: "system_ai_model_mismatch", error: "system_ai_model_mismatch",
        detail: "The configured System AI model differs from the one requested.", requestId
      });
    }
    /* The endpoint is the server's, with no exception left open. `resolveSystemAiAuthority` refuses a
       System call whose stored endpoint is blank or disallowed, so `authority.endpoint` is always a
       decided URL by here — and the fallback this line used to carry (`|| config?.baseUrl`) would have
       spent the deployment's key on an address the browser picked, which is exactly the substitution
       the rest of this function exists to prevent. A personal call keeps its own config untouched. */
    const effConfig = systemOn ? { ...config, baseUrl: authority.endpoint } : config;
    // One key source per call, and for a System call there is exactly one possible answer: the
    // credential the relay resolved itself. `config.encryptedApiKey` and `config.credentialId` are
    // not consulted on that path, so they cannot override it even when a client sends them.
    const keyForThisCall = async () => (systemOn ? authority.apiKey : await resolveRequestApiKey(req, effConfig));
    let result;
    if (operation === "models") {
      if (provider === "alibaba") {
        return res.json({
          success: true, provider: "alibaba", source: "local-token-plan-list",
          models: ALIBABA_TOKEN_PLAN_MODELS
        });
      }
      // Model discovery is a provider call too, so a credential referenced by id must be
      // resolved here rather than left to the inline path. A failure is reported the same way
      // the request above reports it, and never as an empty model list.
      const discoveredKey = await keyForThisCall();
      result = await requestProvider({
        provider, config: effConfig, resolvedApiKey: discoveredKey, path: "/models", method: "GET", lifecycle, requestId
      });
      if (!result.ok) {
        res.setHeader("Server-Timing", timeHeader({ ...result.metrics, relayTotalMs: lifecycle.elapsed() }));
        // Same rule as the chat path: the cause is named, the provider document is not forwarded.
        const failure = classifyResponseFailure(result);
        recordSystemAiProviderOutcome(systemHealthScope, failure);
        return res.status(result.status).json(providerFailurePayload(failure, { provider }));
      }
      const models = Array.isArray(result.body?.data)
        ? result.body.data.filter(x => x?.id).map(x => ({
          id: x.id, name: x.id, created: x.created || null, ownedBy: x.owned_by || null
        })).sort((a, b) => a.id.localeCompare(b.id)) : [];
      res.setHeader("Server-Timing", timeHeader({ ...result.metrics, relayTotalMs: lifecycle.elapsed() }));
      return res.json({ success: true, provider: "openai", source: "openai-api", total: models.length, models });
    }
    if (typeof model !== "string" || !model.trim()) {
      return res.status(400).json({ success: false, error: "model is required" });
    }
    let providerBody;
    if (operation === "test") {
      providerBody = buildProviderBody(input);
      delete providerBody.model;
      delete providerBody.messages;
      providerBody = {
        model, messages: [{ role: "user", content: "Reply only with OK" }], ...providerBody
      };
    } else {
      if (!Array.isArray(messages) || messages.length === 0 || messages.length > 100) {
        return res.status(400).json({ success: false, error: "messages must contain 1–100 entries" });
      }
      providerBody = buildProviderBody(input);
      providerBody.model = model;
      providerBody.messages = messages;
    }
    // Reservation order for /ai/chat: the provider credential is resolved and the
    // model validated BEFORE any quota is spent, so a request the provider would
    // simply reject costs the user nothing. A denied reservation returns here and
    // the provider is never contacted.
    let reservation = null;
    let resolvedApiKey = null;
    if (operation === "test") {
      // The connectivity probe spends no quota, but it still needs a key, and the key may now
      // live only in this relay. Failing here is the correct answer: an admin must not be told
      // a credential works when it cannot be resolved.
      resolvedApiKey = await keyForThisCall();
    }
    if (operation === "chat") {
      resolvedApiKey = await keyForThisCall();
      reservation = await reserveAiCall(req, res);
      if (!reservation.allowed) {
        const status = reservation.reason === "quota_service_unavailable" || reservation.reason === "auth_required"
          ? 503 : 429;
        safeEvent("quota_denied", {
          requestId, operation, reason: reservation.reason,
          // Identity only — never the bearer token that resolved it.
          userId: req.bridgeUser?.id || null,
          elapsedMs: Math.round(lifecycle.elapsed())
        });
        res.setHeader("Server-Timing", timeHeader({ relayTotalMs: lifecycle.elapsed() }));
        return res.status(status).json({
          success: false, status: reservation.reason, error: reservation.reason,
          quota: reservation.quota, requestId
        });
      }
      // Whether this call was charged or an earlier one was reused is a header, never a
      // body field: the provider body stays byte-identical and clients that ignore
      // headers are unaffected. Absent on a request that carries no decision key,
      // because then there is nothing to distinguish.
      if (reservation.reservation) res.setHeader("x-quota-reservation", reservation.reservation);
    }

    result = await requestProvider({
      provider, config: effConfig, resolvedApiKey,
      path: "/chat/completions", body: providerBody, lifecycle, requestId
    });
    // Browser callers can inspect these headers if the request completes.
    res.setHeader("Server-Timing", timeHeader({ ...result.metrics, relayTotalMs: lifecycle.elapsed() }));
    if (!result.ok) {
      /* The cause is minted here and nowhere else on this path. `details: result.body` is GONE:
         forwarding the provider document is what put an account label and an echoed key fragment
         into a browser response body, and the player never needed it — the named cause is the
         whole of what the UI branches on. The genuine upstream status stays, both as the HTTP
         status and as `upstreamStatus`. Usage accounting is untouched: a reservation was already
         taken before this call and is settled by the accounting block below, exactly as before. */
      const failure = classifyResponseFailure(result);
      recordSystemAiProviderOutcome(systemHealthScope, failure);
      if (failure.retryAfterSeconds != null) {
        res.setHeader("Retry-After", String(failure.retryAfterSeconds));
      }
      return res.status(result.status).json(providerFailurePayload(failure, { provider, model }));
    }
    if (operation === "test") {
      return res.json({
        success: true, provider, model, response: result.body?.choices?.[0]?.message?.content ?? null
      });
    }
    // Complete provider body is preserved, including usage when supplied.
    // The reservation summary rides alongside it so the client's quota badge
    // updates from the same authoritative response that granted the call.
    // A success clears this configuration's last-known failure: without it the record would only
    // ever age out via the TTL, and "the administrator fixed the key" would not be visible until it
    // did. This is the recovery half of the health contract, not a bonus.
    recordSystemAiProviderOutcome(systemHealthScope, { ok: true });
    return res.json({
      success: true, provider, model, response: result.body,
      ...(reservation?.quota ? { quota: reservation.quota } : {})
    });
  } catch (error) {
    if (lifecycle.cause === "client_disconnected" || res.destroyed) {
      // There is no connected caller left to receive a JSON response.
      return;
    }
    const timeout = lifecycle.cause === "upstream_timeout";
    // A credential this relay could not resolve is a REFUSAL with a known status — 403 for a
    // row belonging to somebody else, 400 for a unusable id, 503 when storage did not answer.
    // Falling through to the generic 502 would tell the client the upstream failed when the
    // request never left, and 502 is a code a caller may retry.
    const refusedStatus = Number(error?.status || 0);
    const refused = [400, 403, 503].includes(refusedStatus);
    const invalid = refused || error?.status === 400
      || (/required|disabled|invalid|decryption|not allowed|not configured/i).test(error?.message || "");
    safeEvent("request_failed", {
      requestId, operation, provider: req.body?.provider || null,
      cause: timeout ? "upstream_timeout" : invalid ? "validation" : "upstream_or_network_error",
      elapsedMs: Math.round(lifecycle.elapsed())
    });
    if (res.headersSent) return;
    if (refused) {
      res.setHeader("Server-Timing", timeHeader({ relayTotalMs: lifecycle.elapsed() }));
      /* A credential this relay could not prepare is a CONFIGURATION fault, not a provider verdict
         and not a service blip: waiting cannot fix it and the provider was never contacted. Naming it
         `provider_unavailable` would invite exactly the retry that cannot succeed, which is the class
         of error this change is repairing on the 429 side. */
      const configFailure = {
        cause: PROVIDER_CAUSE.CONFIG_UNSUPPORTED, retryable: false,
        retryAfterSeconds: null, resetAt: null, providerCode: null, upstreamStatus: null
      };
      recordSystemAiProviderOutcome(systemHealthScope, configFailure);
      return res.status(refusedStatus).json({
        ...providerFailurePayload(configFailure, { provider: req.body?.provider ?? null }),
        error: error.message,
        code: refusedStatus === 403 ? "CREDENTIAL_FORBIDDEN"
          : refusedStatus === 503 ? "CREDENTIAL_UNAVAILABLE" : "INVALID_CREDENTIAL",
        requestId
      });
    }
    const thrownFailure = classifyProviderFailure({
      status: null, body: null, retryAfterSeconds: null,
      transportCause: timeout ? "timeout" : invalid ? null : "unreachable"
    });
    const thrownCause = invalid ? PROVIDER_CAUSE.CONFIG_UNSUPPORTED : thrownFailure.cause;
    const finalFailure = {
      ...thrownFailure, cause: thrownCause,
      retryable: thrownCause === PROVIDER_CAUSE.CONFIG_UNSUPPORTED ? false : thrownFailure.retryable,
      upstreamStatus: null
    };
    recordSystemAiProviderOutcome(systemHealthScope, finalFailure);
    return res.status(timeout ? 504 : invalid ? 400 : 502).json({
      ...providerFailurePayload(finalFailure, { provider: req.body?.provider ?? null }),
      error: timeout ? "NodeSend upstream timeout" : invalid ? error.message : "AI upstream request failed",
      code: timeout ? "UPSTREAM_TIMEOUT" : invalid ? "INVALID_REQUEST" : "UPSTREAM_ERROR",
      requestId
    });
  } finally {
    lifecycle.dispose();
  }
}

// ── NODESEND QUOTA AUTHORITY (sole backend, NCB storage) ──────────────────
// Architecture, corrected 2026-10-04. NodeSend is the ONLY per-user quota authority:
// it decides, it stores, and it answers. NCB holds the state; BridgeMind is a static
// frontend that calls these routes and nothing else. The retired design forwarded every
// decision to an external service over a configured URL — that hop is gone, along with its
// endpoint builder, its remote state probe, its response allowlist and the environment
// variable that configured it. There is no second quota implementation here, and nothing in
// this file calls another backend for quota.
//
// SEMANTICS PORTED FROM the proven BridgeMind authority (server/quotaApi.js), kept
// deliberately identical so one rule set governs billing wherever it runs:
//   • identity comes ONLY from the validated session bearer (req.bridgeUser), never from
//     a body, query or header-supplied user id;
//   • global config -> per-user override -> usage for the current UTC period;
//   • quota_enabled false = unlimited and nothing is written;
//   • missing/duplicate/malformed config, override or usage rows fail CLOSED as 503 —
//     never a fabricated allowance, and never a `limit=1` that hides a duplicate;
//   • the reservation claim is taken BEFORE the counter is touched and released on every
//     failure exit, so a decision that was not billed is never left looking prepaid;
//   • a retry of an already-billed decision is allowed even at the cap;
//   • the caller's decision key travels in a request header and never in a body, because
//     buildProviderBody forwards every unrecognised body field straight to the provider.
//
// ONE REPLICA, STATED NOT CLAIMED. The NCB runtime Data API offers no atomic increment,
// no conditional arithmetic, no upsert, no SQL/RPC and no aggregation, so the counter is
// read-check-written here and `userLocks` is an in-memory Map. Two NodeSend replicas
// would each hold their own mutex, lose increments and silently exceed the cap. This is
// a deployment constraint the code cannot enforce — it is printed at startup and
// reported by /health so the assumption is never buried.
const QUOTA_TABLES = {
  config: String(process.env.AI_QUOTA_CONFIG_TABLE || "ai_quota_config").trim(),
  override: String(process.env.AI_QUOTA_USER_OVERRIDE_TABLE || "ai_quota_user_override").trim(),
  usage: String(process.env.AI_QUOTA_USAGE_TABLE || "ai_quota_usage").trim(),
  // The one table that may legitimately be switched OFF, so "set to empty" must not be
  // silently re-defaulted the way the other three are: `env || fallback` treats an empty
  // string as absent, which would make the process-only branch unreachable by
  // configuration and leave the startup warning dead. Unset therefore means the production
  // table (durable), and AI_QUOTA_RESERVATION_TABLE= means "no ledger, process-only".
  reservation: String(
    process.env.AI_QUOTA_RESERVATION_TABLE === undefined
      ? "ai_quota_reservation" : process.env.AI_QUOTA_RESERVATION_TABLE
  ).trim()
};
const QUOTA_ADMIN_ROLES = ["admin", "administrator"];
const QUOTA_LIMIT_MIN = 1;
const QUOTA_LIMIT_MAX = 100000;
const QUOTA_PERIOD_TYPE = "monthly";
const QUOTA_CONFIG_FIELDS = ["quota_enabled", "default_call_limit", "period_type"];
const QUOTA_UNAVAILABLE = "quota_service_unavailable";
const DECISION_KEY_HEADER = "x-ai-decision-key";
const DECISION_KEY_MAX_LENGTH = 128;
const DECISION_KEY_PATTERN = /^[A-Za-z0-9][A-Za-z0-9 ._:#+-]{0,127}$/u;
// Refused as "no usable key" rather than trusted as one: a client that stringifies a
// missing value sends these words, and accepting them would make every one of that
// client's decisions share one key — the ledger would then report "already billed" for
// genuinely new work. Dropping a key costs a dedupe; it never buys a free call.
const DECISION_KEY_UNSET_WORDS = /^(?:undefined|null|nan|\{\}|object|string)$/iu;
/* Which AI configuration is paying for this call, as a HEADER — like the decision key, and
   for the same mechanical reason: `buildProviderBody` removes only `provider` and `config`
   and forwards everything else to the provider, so a marker in the body would be sent to
   Alibaba/OpenAI as a parameter.

   DIAGNOSTIC ONLY, WITH ZERO BILLING AUTHORITY. Whether this account is governed by the
   System AI quota is decided server-side from `user_settings.ai_source`, resolved for the
   user id the SESSION authenticated (`resolveUserAiSource`), and by nothing else on this
   request: not this header, not a body field, not a credential, not a claimed role. That is
   the whole reason it cannot be decisional — the party that benefits from claiming "user"
   is the party writing the request.

   A value that disagrees with the stored source is logged as `ai_source_claim_mismatch` in
   BOTH directions and acted on in NEITHER. Forged values can therefore neither waive a
   charge nor impose one. Absent or unrecognised means "system", which is both BridgeMind's
   own default for an unset preference and the conservative answer for money: an old client
   keeps being billed rather than quietly escaping the counter.

   BridgeMind's current source no longer sends this header at all; a previously deployed
   build may still send one, and it is treated exactly like any other forged value — logged,
   never believed. */
const BILLING_SOURCE_HEADER = "x-ai-billing-source";
const BILLING_SOURCE_SYSTEM = "system";
const BILLING_SOURCE_USER = "user";

function requestBillingSource(req) {
  const raw = String(req.get(BILLING_SOURCE_HEADER) ?? "").trim().toLowerCase();
  return raw === BILLING_SOURCE_USER ? BILLING_SOURCE_USER : BILLING_SOURCE_SYSTEM;
}

const QUOTA_PROCESS_LEDGER_LIMIT = 5000;
const QUOTA_WRITE_METHODS = { create: "POST", update: "PUT", remove: "DELETE" };
// The deployment requirement, named once. NCB gives this process no atomic increment and no
// compare-and-swap, so the counter is only correct while exactly one replica runs it. Two
// replicas reading then writing the same row lose updates, and nothing in this file can
// detect a second replica — which is why the invariant is PRINTED (root, /health, startup)
// rather than merely asserted in code.
const QUOTA_SINGLE_REPLICA_INVARIANT = "exactly-one-quota-service-replica";

function isQuotaAdministratorRole(role) {
  return QUOTA_ADMIN_ROLES.includes(String(role ?? "").trim().toLowerCase());
}

// UTC calendar period key ("2026-10") and the first instant of the next UTC month.
// Both computed from an injected clock so the boundaries are testable, exactly as the
// ported implementation does.
function quotaPeriodKey(now = new Date()) {
  const y = now.getUTCFullYear();
  const m = String(now.getUTCMonth() + 1).padStart(2, "0");
  return `${y}-${m}`;
}

function quotaPeriodReset(periodKey) {
  const parts = String(periodKey).split("-").map(Number);
  return new Date(Date.UTC(parts[0], parts[1], 1)).toISOString();
}

function quotaSqlDate(value) {
  return String(value).replace("T", " ").slice(0, 19);
}

function sanitizeDecisionKey(value) {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > DECISION_KEY_MAX_LENGTH) return null;
  if (DECISION_KEY_UNSET_WORDS.test(trimmed)) return null;
  return DECISION_KEY_PATTERN.test(trimmed) ? trimmed : null;
}

function decisionKeyValue(req) {
  return sanitizeDecisionKey(typeof req?.get === "function" ? req.get(DECISION_KEY_HEADER) : null);
}

// NCB hands MySQL numerics back as strings and flags as 0/1 or true/false depending on
// the driver. Both are accepted; anything else is a malformed row, not a default.
function storedFlag(value) {
  if (typeof value === "boolean") return value ? 1 : 0;
  if (value === 0 || value === 1) return value;
  if (value === "0" || value === "1") return Number(value);
  return null;
}

function storedCount(value) {
  if (typeof value === "number" && Number.isInteger(value) && value >= 0) return value;
  if (typeof value === "string" && /^\d+$/.test(value.trim())) return Number(value.trim());
  return null;
}

// Strict on purpose: no coercion of "true" or "1". A client sending the wrong type is a
// bug that must answer 400 rather than silently write a flag.
function bodyFlag(value) {
  return typeof value === "boolean" ? (value ? 1 : 0) : null;
}

function bodyLimit(value) {
  return typeof value === "number" && Number.isInteger(value) ? value : null;
}

// The measured NCB envelope is { status: "success", data: [...], metadata: {...} }.
// A status that contradicts a 2xx is refused rather than read as an empty table, which
// is what would otherwise turn a storage error into a fabricated allowance.
function envelopeRows(result) {
  if (!result?.ok) return { ok: false, reason: result?.reason || QUOTA_UNAVAILABLE };
  const payload = result.payload;
  if (payload && typeof payload === "object" && "status" in payload && payload.status !== "success") {
    return { ok: false, reason: "malformed_envelope" };
  }
  const rows = Array.isArray(payload?.data) ? payload.data : null;
  if (rows === null) return { ok: false, reason: "malformed_envelope" };
  return { ok: true, rows };
}

// ── the NCB data layer, called with the caller's own session bearer ────────
// Same transport, same proxy, same Instance parameter and the same caller token that
// /auth/get-session already uses — no service credential is invented and no second auth
// path exists. Table names and filters are the only additions, and the filter spelling is
// the one every working read in this application already uses.
async function quotaRead(req, path) {
  try {
    const response = await ncbRequest(req, path);
    if (!response?.ok) return { ok: false, reason: QUOTA_UNAVAILABLE };
    const payload = await response.json().catch(() => null);
    return payload === null ? { ok: false, reason: QUOTA_UNAVAILABLE } : { ok: true, payload };
  } catch {
    return { ok: false, reason: QUOTA_UNAVAILABLE };
  }
}

// The refusal reason is supplied by the operation, not invented here: "the counter row
// could not be created" and "the claim could not be recorded" are different facts, and an
// operator reading a quota_ audit line has to be able to tell them apart.
async function quotaWrite(req, method, path, body, failedReason) {
  try {
    const response = await ncbRequest(req, path, { method, body: JSON.stringify(body) });
    return response?.ok ? { ok: true } : { ok: false, reason: failedReason };
  } catch {
    return { ok: false, reason: failedReason };
  }
}

function quotaFilter(params) {
  return Object.keys(params)
    .map((key) => `${encodeURIComponent(key)}=${encodeURIComponent(params[key])}`)
    .join("&");
}

const quotaStore = {
  readConfig: (req) => quotaRead(req, `/data/read/${QUOTA_TABLES.config}`),
  readOverride: (req, userId) => quotaRead(req,
    `/data/read/${QUOTA_TABLES.override}?${quotaFilter({ user_id: userId })}`),
  // The override WRITE side, added for the administrator per-user limit route. Same
  // transport, same envelope, same absolute-value semantics as the counter write:
  // there is no increment here to lose, and a rejected write is reported, never
  // retried blind. `create`/`update` are chosen by whether a row already exists,
  // which the caller learns from `readOverride` in the same critical section.
  createOverride: (req, row) => quotaWrite(req, QUOTA_WRITE_METHODS.create,
    `/data/create/${QUOTA_TABLES.override}`, row, "override_create_failed"),
  updateOverride: (req, id, patch) => quotaWrite(req, QUOTA_WRITE_METHODS.update,
    `/data/update/${QUOTA_TABLES.override}/${encodeURIComponent(id)}`, patch, "override_update_failed"),
  readUsage: (req, userId, periodKey) => quotaRead(req,
    `/data/read/${QUOTA_TABLES.usage}?${quotaFilter({ user_id: userId, period_key: periodKey })}`),
  createUsage: (req, row) => quotaWrite(req, QUOTA_WRITE_METHODS.create,
    `/data/create/${QUOTA_TABLES.usage}`, row, "create_failed"),
  updateUsage: (req, id, patch) => quotaWrite(req, QUOTA_WRITE_METHODS.update,
    `/data/update/${QUOTA_TABLES.usage}/${encodeURIComponent(id)}`, patch, "update_failed"),
  updateConfig: (req, id, patch) => quotaWrite(req, QUOTA_WRITE_METHODS.update,
    `/data/update/${QUOTA_TABLES.config}/${encodeURIComponent(id)}`, patch, "update_failed"),
  // Existence-based lookup that also returns the row id, because a claim that has to be
  // withdrawn is deleted by id. Duplicate rows for one decision key are tolerated here:
  // two rows mean "already billed", which is a correct answer, not an integrity fault.
  findReservation: async (req, identity) => {
    const result = await quotaRead(req, `/data/read/${QUOTA_TABLES.reservation}?${quotaFilter({
      user_id: identity.userId, period_key: identity.periodKey, decision_key: identity.decisionKey
    })}`);
    if (!result.ok) return result;
    const rows = Array.isArray(result.payload?.data) ? result.payload.data : null;
    if (rows === null) return { ok: false, reason: "malformed_envelope" };
    if (rows.length === 0) return { ok: true, found: false, rowId: null };
    const rowId = rows[0]?.id;
    return { ok: true, found: true, rowId: rowId === undefined || rowId === null ? null : rowId };
  },
  createReservation: async (req, identity) => {
    const result = await quotaWrite(req, QUOTA_WRITE_METHODS.create,
      `/data/create/${QUOTA_TABLES.reservation}`, {
        user_id: identity.userId,
        period_key: identity.periodKey,
        decision_key: identity.decisionKey,
        created_at: quotaSqlDate(new Date().toISOString())
      }, "record_failed");
    // A rejected create is not an error yet: the caller re-reads the exact tuple to find
    // out whether someone else already holds this claim, so the response body is not
    // trusted to say which. The id of a row this request did create is passed back when
    // the surface happens to give one, and null otherwise.
    return result.ok ? { ok: true, rowId: result.rowId ?? null } : result;
  },
  deleteReservation: (req, rowId) => quotaWrite(req, QUOTA_WRITE_METHODS.remove,
    `/data/delete/${QUOTA_TABLES.reservation}/${encodeURIComponent(rowId)}`, undefined, "release_failed")
};

// Capability is all-or-nothing. A ledger that can be created but not deleted cannot
// support a rollback, so it is treated as no ledger at all rather than as half of one.
const quotaLedgerDurable = typeof quotaStore.findReservation === "function"
  && typeof quotaStore.createReservation === "function"
  && typeof quotaStore.deleteReservation === "function"
  && QUOTA_TABLES.reservation !== "";
const QUOTA_IDEMPOTENCY_MODE = quotaLedgerDurable ? "durable" : "process-only";

function quotaLedgerState() {
  return {
    authority: "nodesend", storage: "ncb",
    idempotency: QUOTA_IDEMPOTENCY_MODE,
    replicas: QUOTA_SINGLE_REPLICA_INVARIANT,
    note: "multi-replica quota counting unsupported"
  };
}

// The same facts under the field names an operator greps for, so /health and the startup
// line are readable without unfolding an object.
function quotaLedgerFields() {
  return {
    quotaAuthority: "nodesend",
    quotaStorage: "ncb",
    quotaIdempotency: QUOTA_IDEMPOTENCY_MODE,
    quotaReplicas: QUOTA_SINGLE_REPLICA_INVARIANT,
    quotaMultiReplica: "unsupported"
  };
}

// Audit lines carry a fixed label and a reason code only: never a bearer, a table name,
// a row id, a decision key or an NCB response.
function quotaAudit(event, detail) {
  safeEvent(`quota_${event}`, { reason: String(detail?.reason ?? "unknown") });
}

async function resolveQuotaConfig(req) {
  const resolved = envelopeRows(await quotaStore.readConfig(req));
  if (!resolved.ok) return resolved;
  const rows = resolved.rows;
  if (rows.length === 0) return { ok: false, reason: "config_missing" };
  if (rows.length > 1) return { ok: false, reason: "config_duplicate" };
  const row = rows[0] || {};
  const enabled = storedFlag(row.quota_enabled);
  if (enabled === null) return { ok: false, reason: "malformed_flag" };
  const limit = storedCount(row.default_call_limit);
  if (limit === null || limit < QUOTA_LIMIT_MIN || limit > QUOTA_LIMIT_MAX) {
    return { ok: false, reason: "malformed_limit" };
  }
  if (String(row.period_type ?? QUOTA_PERIOD_TYPE) !== QUOTA_PERIOD_TYPE) {
    return { ok: false, reason: "unsupported_period" };
  }
  return {
    ok: true, rowId: row.id,
    config: {
      quota_enabled: enabled === 1,
      default_call_limit: limit,
      period_type: QUOTA_PERIOD_TYPE,
      updated_at: row.updated_at ?? null
    }
  };
}

async function resolveQuotaLimit(req, userId, config) {
  const resolved = envelopeRows(await quotaStore.readOverride(req, userId));
  if (!resolved.ok) return resolved;
  const rows = resolved.rows;
  if (rows.length === 0) return { ok: true, limit: config.default_call_limit, source: "default" };
  if (rows.length > 1) return { ok: false, reason: "override_duplicate" };
  const row = rows[0] || {};
  const enabled = storedFlag(row.enabled);
  if (enabled === null) return { ok: false, reason: "malformed_flag" };
  if (enabled === 0) return { ok: true, limit: config.default_call_limit, source: "default" };
  const limit = storedCount(row.call_limit);
  if (limit === null || limit < QUOTA_LIMIT_MIN || limit > QUOTA_LIMIT_MAX) {
    return { ok: false, reason: "malformed_limit" };
  }
  return { ok: true, limit, source: "override" };
}

// One usage row per (user, period) is required. Duplicates are reported, never resolved
// by picking the first row, because silently billing one of two rows is exactly the
// defect a guard must refuse to hide.
// ── AUTHORITATIVE AI SOURCE: who is paying for this account's AI ───────────
// SECURITY: the System-AI quota may only ever be waived on the strength of THIS
// lookup. A client-supplied header, body field, credential or role is a HINT with
// zero billing authority, because the party that benefits from being marked "own AI"
// is the party writing the request. A forged `x-ai-billing-source: user` while still
// using the System's credential must therefore be billed anyway — that is the whole
// reason this function exists and the reason it is read here rather than trusted
// from the request.
//
// The authority is the same column the app itself uses: `user_settings.ai_source`,
// written as the literal 'user' only when the player chose their own AI
// (settingsService.js:49) and read back the same way (:72). So the semantics are
// the app's, not invented here: literal 'user' ⇒ Own AI; everything else, including
// no row, an unrecognised value, a malformed row or a failed read, ⇒ System AI.
//
// Every ambiguity resolves toward BILLING, never toward free usage:
//   read failure        → system   (the quota still applies)
//   no settings row     → system   (an account that never chose has the app default)
//   unrecognised value  → system
//   duplicate rows      → system   (never exempt on an ambiguous record; and unlike
//                                   config/override duplicates this cannot 503 a chat,
//                                   because refusing a call that was perfectly payable
//                                   would be a worse answer than charging it)
// This adds NO new transport call site: the lookup goes through the same read-only
// `quotaRead` the config, override and usage reads already use, so the relay still has
// exactly three awaited `ncbRequest` sites (session, read, write) — now over a fifth
// table. `verify-session-quota.mjs` pins that count and additionally pins that
// `user_settings` is only ever READ, never written, from this process.
const USER_SETTINGS_TABLE = "user_settings";
const AI_SOURCE_SYSTEM = "system";
const AI_SOURCE_OWN = "user";
const AI_SOURCE_CACHE_TTL_MS = 45000;     // in-range: 30–60s, so an admin/user change lands quickly
const AI_SOURCE_FAILURE_CACHE_TTL_MS = 5000; // a blip must not stick for a whole TTL
const aiSourceCache = new Map();
const aiSourceInFlight = new Map();

function aiSourceFromRows(rows) {
  if (!Array.isArray(rows) || rows.length === 0) {
    return { aiSource: AI_SOURCE_SYSTEM, cached: true, reason: "no_settings_row" };
  }
  if (rows.length > 1) {
    return { aiSource: AI_SOURCE_SYSTEM, cached: true, reason: "settings_duplicate" };
  }
  const raw = rows[0]?.ai_source;
  if (raw === undefined || raw === null || raw === "") {
    return { aiSource: AI_SOURCE_SYSTEM, cached: true, reason: "no_settings_row" };
  }
  const value = typeof raw === "string" ? raw.trim().toLowerCase() : raw;
  if (value === AI_SOURCE_OWN) return { aiSource: AI_SOURCE_OWN, cached: true, reason: null };
  if (value === AI_SOURCE_SYSTEM) return { aiSource: AI_SOURCE_SYSTEM, cached: true, reason: null };
  return { aiSource: AI_SOURCE_SYSTEM, cached: true, reason: "unrecognised_value" };
}

// The lookup itself, with no cache, so the cache can be tested against it.
async function readUserAiSource(req, userId) {
  const result = await quotaRead(req,
    `/data/read/${USER_SETTINGS_TABLE}?${quotaFilter({ user_id: userId })}`);
  if (!result.ok) return { aiSource: AI_SOURCE_SYSTEM, cached: false, reason: result.reason || QUOTA_UNAVAILABLE };
  const resolved = envelopeRows(result);
  if (!resolved.ok) return { aiSource: AI_SOURCE_SYSTEM, cached: false, reason: resolved.reason };
  return aiSourceFromRows(resolved.rows);
}

async function resolveUserAiSource(req, userId, { force = false } = {}) {
  const key = userId == null ? "" : String(userId).trim();
  // No identity, no exemption. Every caller of this is on a path that has already
  // authenticated, so this branch is a guard against a future misuse rather than a
  // live route, and it answers System AI for the same reason everything else does.
  if (!key) return { aiSource: AI_SOURCE_SYSTEM, cached: false, reason: "no_identity" };
  const now = Date.now();
  if (!force) {
    const hit = aiSourceCache.get(key);
    if (hit && hit.expiresAt > now) return { aiSource: hit.aiSource, cached: true, reason: hit.reason ?? null };
  }
  // One read per user across concurrent requests: the cache is the point, and N
  // simultaneous calls without a join would be N reads that all answer the same.
  const pending = aiSourceInFlight.get(key);
  if (pending) return pending;
  const run = (async () => {
    const outcome = await readUserAiSource(req, key);
    // A failure is remembered only briefly, and never as an exemption: the cached
    // value on a failed read is System AI, so the worst a blip can do is keep
    // charging an account for a few more seconds.
    aiSourceCache.set(key, {
      aiSource: outcome.aiSource,
      expiresAt: now + (outcome.cached ? AI_SOURCE_CACHE_TTL_MS : AI_SOURCE_FAILURE_CACHE_TTL_MS),
      reason: outcome.reason ?? null
    });
    return { aiSource: outcome.aiSource, cached: outcome.cached, reason: outcome.reason ?? null };
  })().finally(() => {
    aiSourceInFlight.delete(key);
  });
  aiSourceInFlight.set(key, run);
  return run;
}

// The exemption test, spelled once so no call site can "forget" the authority and
// read a header instead.
async function quotaIsApplicableToUser(req, userId) {
  const resolved = await resolveUserAiSource(req, userId);
  return { quotaApplies: resolved.aiSource !== AI_SOURCE_OWN, resolved };
}

// Test seam, and the hook a future settings-write notification would use. Dropping one
// entry is enough for the next request to re-read, which is how a change made through
// a path this relay can observe would propagate without waiting out the TTL.
function resetAiSourceCache(userId) {
  if (userId === undefined || userId === null || userId === "") {
    aiSourceCache.clear();
    aiSourceInFlight.clear();
    return 0;
  }
  const key = String(userId).trim();
  const had = aiSourceCache.delete(key);
  aiSourceInFlight.delete(key);
  return had ? 1 : 0;
}

async function resolveQuotaUsage(req, userId, periodKey) {
  const resolved = envelopeRows(await quotaStore.readUsage(req, userId, periodKey));
  if (!resolved.ok) return resolved;
  const rows = resolved.rows;
  if (rows.length === 0) return { ok: true, row: null, used: 0 };
  if (rows.length > 1) return { ok: false, reason: "usage_duplicate" };
  const used = storedCount(rows[0]?.calls_used);
  if (used === null) return { ok: false, reason: "malformed_usage" };
  const rowId = rows[0]?.id;
  if (rowId === undefined || rowId === null || rowId === "") {
    return { ok: false, reason: "usage_unaddressable" };
  }
  return { ok: true, row: rows[0], rowId, used };
}

function quotaView(fields) {
  const period = quotaPeriodKey();
  return {
    enabled: fields.enabled, unlimited: fields.unlimited, used: fields.used,
    limit: fields.limit, remaining: fields.remaining, percentage: fields.percentage,
    period, resetAt: quotaPeriodReset(period)
  };
}

function quotaDisabledView() {
  return quotaView({ enabled: false, unlimited: true, used: 0, limit: null, remaining: null, percentage: 0 });
}

/* The System AI quota bounds what the SYSTEM pays for. A call the account funds with its
   own provider key is outside that ledger entirely, so it is none of: "0 used", "not
   exhausted", or "unlimited" — each of those is a statement about a counter this request
   never touched. Every figure is null, exactly as an unreadable counter reports itself,
   and the single positive fact carried is the reason. `allowed` is true because nothing
   about the call is refused; the quota simply does not apply to it. */
function quotaNotApplicableView() {
  return {
    allowed: true,
    quota_applies: false,
    reason: "billing_source_own_ai",
    enabled: false,
    unlimited: false,
    used: null,
    limit: null,
    remaining: null,
    percentage: null,
    period: null,
    resetAt: null
  };
}

function quotaBoundedView(used, limit) {
  return quotaView({
    enabled: true, unlimited: false, used, limit,
    remaining: Math.max(0, limit - used),
    percentage: limit > 0 ? Math.round((used / limit) * 100) : 0
  });
}

// An outage carries no numbers at all, so nothing can be read as headroom. It also
// carries no bespoke cause: a reason the caller does not know would be coerced into
// exhaustion and tell a user they ran out when our own storage is unreachable.
function quotaUnavailable() {
  return { allowed: false, reason: QUOTA_UNAVAILABLE };
}

// The ONLY mutex over the quota ledger, and the only writer of ai_quota_usage.
const userLocks = new Map();

async function withUserLock(userId, run) {
  while (userLocks.has(userId)) {
    await userLocks.get(userId);
  }
  let release;
  const pending = new Promise((resolve) => { release = resolve; });
  userLocks.set(userId, pending);
  try {
    return await run();
  } finally {
    userLocks.delete(userId);
    release();
  }
}

const processLedger = new Map();
const ledgerEntry = (userId, period, key) => `${userId}\u0000${period}\u0000${key}`;

// Introspection for the harness only — no route reads or clears these. A gate must be able
// to start a scenario from an empty ledger, and no HTTP route can reset process state.
// userLockCount is how a gate proves the mutex is one lock per user, not a queue per
// request: two concurrent calls for the same user never show depth two at once. The locks
// map is deliberately NOT clearable: a lock is held only for the duration of one decision,
// so clearing it could only ever corrupt a running process.
function resetQuotaProcessLedger() {
  processLedger.clear();
}
function quotaProcessLedgerSize() {
  return processLedger.size;
}
function userLockCount() {
  return userLocks.size;
}

async function findReservation(req, userId, period, key) {
  if (!key) return { ok: true, found: false, rowId: null };
  if (quotaLedgerDurable) {
    const result = await quotaStore.findReservation(req, { userId, periodKey: period, decisionKey: key });
    if (!result?.ok) return { ok: false, reason: result?.reason || QUOTA_UNAVAILABLE };
    return { ok: true, found: result.found === true, rowId: result.rowId ?? null };
  }
  const entry = processLedger.get(ledgerEntry(userId, period, key));
  return { ok: true, found: entry !== undefined, rowId: entry ?? null };
}

// Takes the claim before anything touches the counter. It never increments, never
// creates a usage row and never decides the limit. A rejected create is not an error yet:
// it may mean another request holds this exact tuple, so the tuple is re-read and a found
// row becomes REUSED rather than a charge.
async function claimReservation(req, userId, period, key) {
  if (!key) return { ok: true, claimed: false, rowId: null, reason: "no_key" };
  if (quotaLedgerDurable) {
    const created = await quotaStore.createReservation(req, { userId, periodKey: period, decisionKey: key });
    if (created?.ok) return { ok: true, claimed: true, rowId: created.rowId ?? null, reason: null };
    const after = await findReservation(req, userId, period, key);
    if (!after.ok) return { ok: false, claimed: false, rowId: null, reason: after.reason };
    return after.found
      ? { ok: true, claimed: false, rowId: after.rowId, reason: "already_claimed" }
      : { ok: false, claimed: false, rowId: null, reason: created?.reason || "record_failed" };
  }
  const entry = ledgerEntry(userId, period, key);
  if (processLedger.has(entry)) return { ok: true, claimed: false, rowId: entry, reason: "already_claimed" };
  if (processLedger.size >= QUOTA_PROCESS_LEDGER_LIMIT) {
    processLedger.delete(processLedger.keys().next().value);
  }
  processLedger.set(entry, entry);
  return { ok: true, claimed: true, rowId: entry, reason: null };
}

// Withdraws a claim whose charge did not land. A claim surviving an unbilled decision is
// the one outcome that must never be silent, so a failed release is reported to the
// caller as release_refused and logged; the request still answers with the real failure.
async function releaseReservation(req, userId, period, key, claim) {
  if (!claim?.claimed) return { ok: true, released: false, reason: "nothing_claimed" };
  if (!quotaLedgerDurable) {
    if (claim.rowId) processLedger.delete(claim.rowId);
    return { ok: true, released: true, reason: null };
  }
  // The id is resolved on this rare path rather than paid for on every successful
  // reservation: a create normally hands no id back.
  let rowId = claim.rowId;
  if (rowId === null || rowId === undefined || rowId === "") {
    const located = await quotaStore.findReservation(req, { userId, periodKey: period, decisionKey: key });
    if (!located?.ok) return { ok: false, released: false, reason: located?.reason || "release_unaddressable" };
    if (located.found !== true) return { ok: true, released: false, reason: "already_gone" };
    rowId = located.rowId ?? null;
    if (rowId === null) return { ok: false, released: false, reason: "claim_unaddressable" };
  }
  const deleted = await quotaStore.deleteReservation(req, rowId);
  return deleted?.ok
    ? { ok: true, released: true, reason: null }
    : { ok: false, released: false, reason: deleted?.reason || "release_failed" };
}

// One logical AI decision spends at most one unit. The request BODY is never read for
// identity, so a user_id planted in it cannot impersonate anybody, and a malformed key is
// validated to nothing rather than trusted. Outcomes (`reservation`, `claim`) live on the
// result object only, never in a response body.
//
// The increment lives in exactly one place. Both the ordinary charge and the multiplayer commit call this,
// so a second copy of the create-or-update arithmetic cannot drift its unit and silently start writing
// half-decisions into the counter.
async function applyQuotaIncrement(req, userId, period, limit) {
  const usage = await resolveQuotaUsage(req, userId, period);
  if (!usage.ok) return { ok: false, reason: usage.reason };
  if (usage.row === null) {
    const created = await quotaStore.createUsage(req, {
      user_id: userId, period_key: period, calls_used: 1, applied_limit: limit
    });
    return created?.ok
      ? { ok: true, used: 1 }
      : { ok: false, reason: created?.reason || "create_failed" };
  }
  const next = usage.used + 1;
  const updated = await quotaStore.updateUsage(req, usage.rowId, {
    calls_used: next, applied_limit: limit,
    updated_at: quotaSqlDate(new Date().toISOString())
  });
  return updated?.ok ? { ok: true, used: next } : { ok: false, reason: updated?.reason || "update_failed" };
}

async function reserveQuotaDecision(req, user, policy = null) {
  const key = decisionKeyValue(req);
  // `claim` takes the reservation without touching the counter, `commit` charges a claim already held, and
  // `release` withdraws one whose decision never landed. Only the multiplayer path can ask for those; every
  // other caller keeps the single historical behaviour, which is what `phase === "charge"` means here.
  const phase = policy?.multiplayer === true ? String(policy.phase || "claim") : "charge";
  // Own-key accounts stop here, BEFORE any storage read: no config read, no override
  // read, no reservation, no increment. A request that is not spending the System's
  // money must not touch the System's ledger even to discover it is exempt.
  //
  // SECURITY: the exemption is granted ONLY by `resolveUserAiSource`, which reads
  // user_settings.ai_source for the id the SESSION resolved. Nothing on this request —
  // not a header, not a body field, not a credential, not a claimed role — can move
  // this decision, because the party that benefits from claiming "own AI" is the party
  // writing the request. A forged header is at most a log line (see below).
  const applicability = await quotaIsApplicableToUser(req, user?.id);
  const authoritative = applicability.resolved.aiSource;
  const claimed = requestBillingSource(req);
  // Diagnostic, in BOTH directions, and never decisional. The interesting case is
  // `claimed=user` with `authoritative=system`: somebody trying to step outside the
  // quota while still spending the System's credential. Recording it is worth one
  // line; acting on it would hand the attacker the switch.
  if (claimed !== authoritative) {
    quotaAudit("ai_source_claim_mismatch", { userId: user?.id ?? null, claimed, authoritative });
  }
  // MULTIPLAYER BILLING POLICY: a hosted Trickster decision is never waived, because the
  // account's own provider key is not what answers it — the operator's Trickster service does.
  // The exemption stays exactly as it was for every other caller: `policy` defaults to null, so
  // /ai/chat and the ordinary routes run the identical branch they always did, and only a server
  // path that has already verified the multiplayer scope can pass the flag. It is not readable
  // from a header, body field or role; nothing on the request can set it.
  const quotaApplies = policy?.multiplayer === true ? true : applicability.quotaApplies;
  if (policy?.multiplayer === true && applicability.quotaApplies !== true) {
    quotaAudit("mp_waiver_declined", { userId: user?.id ?? null, authoritative });
  }
  if (!quotaApplies) {
    quotaAudit("reserve_not_applicable", { userId: user?.id ?? null, key: key ?? null });
    return { status: 200, body: quotaNotApplicableView(), reservation: "unbilled" };
  }
  const config = await resolveQuotaConfig(req);
  if (!config.ok) {
    quotaAudit("reserve_refused", config);
    return { status: 503, body: quotaUnavailable(), cause: config.reason };
  }
  if (!config.config.quota_enabled) {
    return { status: 200, body: { allowed: true, ...quotaDisabledView() }, reservation: "unbilled" };
  }
  const limit = await resolveQuotaLimit(req, user.id, config.config);
  if (!limit.ok) {
    quotaAudit("reserve_refused", limit);
    return { status: 503, body: quotaUnavailable(), cause: limit.reason };
  }
  const period = quotaPeriodKey();
  // Lookup, claim, cap test, read and write all sit inside one per-user lock, and the
  // claim precedes the charge. Charge-then-claim left a crash window in which a billed
  // decision had no record, so a restart charged the same decision twice.
  const answer = await withUserLock(user.id, async () => {
    // The multiplayer halves that run AFTER a dispatch decision are made on a hold this function issued,
    // never on anything the request carries: a caller cannot commit a claim it does not own.
    if (phase === "commit" || phase === "release") {
      const hold = policy.hold;
      if (!hold || hold.userId !== user.id || hold.key !== key) {
        return { status: 503, body: quotaUnavailable(), cause: "mp_hold_unusable" };
      }
      if (phase === "release") {
        const back = await releaseReservation(req, user.id, hold.period, hold.key, hold.claim);
        return back?.ok
          ? { status: 200, body: { allowed: true, released: true }, claim: "released" }
          : { status: 503, body: quotaUnavailable(), cause: back?.reason || "release_failed", claim: "release_refused" };
      }
      const charged = await applyQuotaIncrement(req, user.id, hold.period, hold.limitValue);
      return charged.ok
        ? {
          status: 200, body: { allowed: true, ...quotaBoundedView(charged.used, hold.limitValue) },
          reservation: "created", claim: "held"
        }
        : { status: 503, body: quotaUnavailable(), cause: charged.reason, claim: "held" };
    }

    const prior = await findReservation(req, user.id, period, key);
    if (!prior.ok) return { status: 503, body: quotaUnavailable(), cause: prior.reason };
    // A multiplayer CLAIM differs from the human path on purpose. Already claimed there means already billed,
    // so the answer is served; here it means another request owns this exact decision, and serving a second
    // one would spend a second upstream call. So the claim is refused, not reused.
    if (prior.found && phase === "claim") {
      return { status: 409, body: { allowed: false, reason: "mp_decision_already_claimed" }, claim: "none" };
    }
    if (prior.found) return reusedQuotaAnswer(req, user.id, period, limit.limit);

    const claim = await claimReservation(req, user.id, period, key);
    if (!claim.ok) {
      quotaAudit("claim_refused", claim);
      return { status: 503, body: quotaUnavailable(), cause: claim.reason, claim: "none" };
    }
    if (claim.reason === "already_claimed") {
      // Two requests raced for one decision and durable storage settled it: exactly one create won. The
      // ordinary path reuses the winner's stored answer. A multiplayer CLAIM must not: the winner has only
      // reserved, its answer is still upstream, so reusing here would hand out an unrelated older reply and
      // — because reuse carries no hold — would then dispatch a SECOND free decision. Refuse the loser.
      if (phase === "claim") {
        return { status: 409, body: { allowed: false, reason: "mp_decision_already_claimed" }, claim: "none" };
      }
      return reusedQuotaAnswer(req, user.id, period, limit.limit);
    }

    const release = async () => {
      const back = await releaseReservation(req, user.id, period, key, claim);
      if (!back.ok) {
        quotaAudit("claim_release_refused", back);
        return "release_refused";
      }
      return back.released ? "released" : "none";
    };

    const usage = await resolveQuotaUsage(req, user.id, period);
    if (!usage.ok) {
      const claimState = await release();
      return { status: 503, body: quotaUnavailable(), cause: usage.reason, claim: claimState };
    }
    if (usage.used >= limit.limit) {
      const claimState = await release();
      return {
        status: 429,
        body: { allowed: false, reason: "quota_exhausted", ...quotaBoundedView(usage.used, limit.limit) },
        reservation: "unreserved", claim: claimState
      };
    }

    // A multiplayer claim stops HERE: the reservation is taken, the cap is checked, and the counter is not
    // touched. The charge happens only in the commit phase, once an answer has actually landed, so a failed
    // Trickster call cannot consume quota. The ordinary path falls straight through to the same increment.
    if (phase === "claim") {
      return {
        status: 200,
        body: { allowed: true, ...quotaBoundedView(usage.used, limit.limit) },
        reservation: "claimed", claim: "held",
        hold: { userId: user.id, period, key, claim, limitValue: limit.limit }
      };
    }

    // One increment, one owner. `charge` (every pre-existing caller) and `commit` (a landed multiplayer
    // answer) both reach the counter through this single call, so there is no second writer to drift.
    const charged = await applyQuotaIncrement(req, user.id, period, limit.limit);
    if (!charged.ok) {
      const claimState = await release();
      return {
        status: 503, body: quotaUnavailable(),
        cause: charged.reason, claim: claimState
      };
    }

    return {
      status: 200, body: { allowed: true, ...quotaBoundedView(charged.used, limit.limit) },
      reservation: key ? "created" : "charged", claim: key ? "held" : "none"
    };
  });
  if (answer.cause) quotaAudit("reserve_refused", { reason: answer.cause });
  return answer;
}

// Already claimed means already billed: the counter is READ, never written, and the call
// is allowed even at the cap — refusing now would discard paid-for work and punish the
// retry the transport is obliged to make.
async function reusedQuotaAnswer(req, userId, period, limit) {
  const current = await resolveQuotaUsage(req, userId, period);
  if (!current.ok) return { status: 503, body: quotaUnavailable(), cause: current.reason };
  return {
    status: 200, body: { allowed: true, ...quotaBoundedView(current.used, limit) },
    reservation: "reused", claim: "none"
  };
}

async function quotaStatusDecision(req, user) {
  const config = await resolveQuotaConfig(req);
  if (!config.ok) {
    quotaAudit("status_refused", config);
    return { status: 503, body: quotaUnavailable(), cause: config.reason };
  }
  if (!config.config.quota_enabled) {
    return { status: 200, body: { allowed: true, ...quotaDisabledView() } };
  }
  const limit = await resolveQuotaLimit(req, user.id, config.config);
  if (!limit.ok) {
    quotaAudit("status_refused", limit);
    return { status: 503, body: quotaUnavailable(), cause: limit.reason };
  }
  const usage = await resolveQuotaUsage(req, user.id, quotaPeriodKey());
  if (!usage.ok) {
    quotaAudit("status_refused", usage);
    return { status: 503, body: quotaUnavailable(), cause: usage.reason };
  }
  return {
    status: 200,
    body: { allowed: usage.used < limit.limit, ...quotaBoundedView(usage.used, limit.limit) }
  };
}

async function quotaConfigReadDecision(req, user) {
  if (!user) return { status: 401, body: { error: "Authentication required" } };
  if (!isQuotaAdministratorRole(user.role)) return { status: 403, body: { error: "Admin access required" } };
  const config = await resolveQuotaConfig(req);
  if (!config.ok) {
    quotaAudit("config_read_refused", config);
    return { status: 503, body: quotaUnavailable(), cause: config.reason };
  }
  return { status: 200, body: config.config };
}

// Partial update: an absent field keeps its stored value, so flipping the switch cannot
// silently reset the cap. An unrecognised field answers 400 instead of being dropped, and
// the stored row is read back and compared before anything is reported as saved.
async function quotaConfigWriteDecision(req, user, requestBody) {
  if (!user) return { status: 401, body: { error: "Authentication required" } };
  if (!isQuotaAdministratorRole(user.role)) return { status: 403, body: { error: "Admin access required" } };
  const body = requestBody && typeof requestBody === "object" && !Array.isArray(requestBody) ? requestBody : {};
  const keys = Object.keys(body).filter((key) => body[key] !== undefined);
  if (keys.some((key) => !QUOTA_CONFIG_FIELDS.includes(key))) {
    return { status: 400, body: { error: "Unrecognised quota config field" } };
  }
  const current = await resolveQuotaConfig(req);
  if (!current.ok) {
    quotaAudit("config_write_refused", current);
    return { status: 503, body: quotaUnavailable(), cause: current.reason };
  }
  const next = { ...current.config };
  if (keys.includes("quota_enabled")) {
    const flag = bodyFlag(body.quota_enabled);
    if (flag === null) return { status: 400, body: { error: "quota_enabled must be a boolean" } };
    next.quota_enabled = flag === 1;
  }
  if (keys.includes("default_call_limit")) {
    const value = bodyLimit(body.default_call_limit);
    if (value === null || value < QUOTA_LIMIT_MIN || value > QUOTA_LIMIT_MAX) {
      return { status: 400, body: { error: "default_call_limit must be an integer between 1 and 100000" } };
    }
    next.default_call_limit = value;
  }
  if (keys.includes("period_type")) {
    if (body.period_type !== QUOTA_PERIOD_TYPE) {
      return { status: 400, body: { error: "period_type supports monthly only" } };
    }
    next.period_type = QUOTA_PERIOD_TYPE;
  }
  const written = await quotaStore.updateConfig(req, current.rowId, {
    quota_enabled: next.quota_enabled ? 1 : 0,
    default_call_limit: next.default_call_limit,
    period_type: next.period_type,
    updated_at: quotaSqlDate(new Date().toISOString())
  });
  if (!written?.ok) {
    quotaAudit("config_write_refused", { reason: written?.reason || "update_failed" });
    return { status: 503, body: quotaUnavailable(), cause: written?.reason || "update_failed" };
  }
  const readBack = await resolveQuotaConfig(req);
  if (!readBack.ok) {
    quotaAudit("config_readback_refused", readBack);
    return { status: 503, body: quotaUnavailable(), cause: readBack.reason };
  }
  if (readBack.config.quota_enabled !== next.quota_enabled
    || readBack.config.default_call_limit !== next.default_call_limit
    || readBack.config.period_type !== next.period_type) {
    quotaAudit("config_write_refused", { reason: "readback_mismatch" });
    return { status: 503, body: quotaUnavailable(), cause: "readback_mismatch" };
  }
  return { status: 200, body: readBack.config };
}

// ── route-facing adapters ─────────────────────────────────────────────────
// Names and return shapes are the ones relayAI and the routes already used, so the
// provider-dispatch ordering did not change with the storage: only the inside moved.
// Called BEFORE provider dispatch; a denial must never reach a provider.
async function reserveAiCall(req, res) {
  if (!req.bridgeUser?.id) return { allowed: false, reason: "auth_required", quota: null };
  const decision = await reserveQuotaDecision(req, req.bridgeUser);
  const body = decision.body || {};
  if (body.allowed === true) {
    const { allowed, reason, ...summary } = body;
    return {
      allowed: true, reason: summary.unlimited === true ? "quota_disabled" : null, quota: summary,
      // Kept out of the JSON body — the ledger is a server-side concern — and reported to
      // the caller as `x-quota-reservation` so it can tell a charge from a reuse.
      reservation: decision.reservation ?? null, claim: decision.claim ?? null
    };
  }
  const reason = body.reason === "quota_exhausted" ? "quota_exhausted" : QUOTA_UNAVAILABLE;
  const { allowed, reason: _reason, ...summary } = body;
  return {
    allowed: false,
    reason,
    // An outage reports no figures at all, so a failure can never be drawn as headroom.
    quota: reason === "quota_exhausted" ? summary : null
  };
}

async function getQuotaStatus(req, res) {
  if (!req.bridgeUser?.id) return { enabled: false, unlimited: false, error: "auth_required" };
  const decision = await quotaStatusDecision(req, req.bridgeUser);
  const body = decision.body || {};
  if (decision.status === 503) {
    return {
      enabled: true, unlimited: false, error: QUOTA_UNAVAILABLE,
      used: null, limit: null, remaining: null, percentage: null
    };
  }
  const { allowed, ...summary } = body;
  return summary;
}

// ── ADMIN QUOTA CONFIG (owned here, role-gated on the validated session) ───
// An ordinary user is refused before any NCB call is made, so a denied admin action
// cannot cost a read or a write.
// The role still comes from the validated session only, and both spellings the
// app's own isAdministrator() accepts are honoured, so a user the admin UI shows
// as an administrator is never locked out of the panel.
// ── ADMIN PER-USER QUOTA: authoritative view, and the custom limit ──────────
// Both decisions take the TARGET user id from the route and the CALLER's right to ask
// from the validated session role (`requireBridgeAdmin` runs before either handler).
// The target's AI source is resolved from `user_settings` here — never from the
// frontend's label, which is a display value the browser chose, and never from a
// header. A non-admin therefore cannot enumerate anybody's quota, and an admin cannot
// be talked into editing a limit that the quota will never consult.
async function quotaOverrideRow(req, userId) {
  const resolved = envelopeRows(await quotaStore.readOverride(req, userId));
  if (!resolved.ok) return resolved;
  const rows = resolved.rows;
  if (rows.length === 0) return { ok: true, row: null };
  // Duplicates are reported, never resolved by taking the first: `resolveQuotaLimit`
  // already refuses to bill against an ambiguous override, so the admin view must
  // refuse to describe one too.
  if (rows.length > 1) return { ok: false, reason: "override_duplicate" };
  const row = rows[0] || {};
  return {
    ok: true,
    row: {
      id: row.id ?? null,
      enabled: storedFlag(row.enabled),
      callLimit: storedCount(row.call_limit)
    }
  };
}

async function quotaAdminStatusDecision(req, targetUserId) {
  const userId = String(targetUserId ?? "").trim();
  if (!userId) return { status: 400, body: { error: "user_id is required" } };
  const source = await resolveUserAiSource(req, userId, { force: true });
  const base = { userId, aiSource: source.aiSource, sourceReason: source.reason ?? null };
  const override = await quotaOverrideRow(req, userId);
  if (!override.ok) return { status: 503, body: { error: QUOTA_UNAVAILABLE, reason: override.reason } };

  if (source.aiSource === AI_SOURCE_OWN) {
    // No System figures exist for this account, so none are invented. The stored
    // override is still reported — that is how an admin sees that a limit survived
    // the switch to personal AI and will apply again if the account returns.
    return {
      status: 200,
      body: {
        ...base,
        quotaApplies: false,
        period: null,
        globalLimit: null,
        used: null,
        overrideEnabled: override.row ? override.row.enabled : null,
        overrideLimit: override.row ? override.row.callLimit : null,
        effectiveLimit: null,
        remaining: null,
        percentage: null,
        dormantOverride: Boolean(override.row && override.row.enabled === 1)
      }
    };
  }

  const config = await resolveQuotaConfig(req);
  if (!config.ok) return { status: 503, body: { error: QUOTA_UNAVAILABLE, reason: config.reason } };
  const limit = await resolveQuotaLimit(req, userId, config.config);
  if (!limit.ok) return { status: 503, body: { error: QUOTA_UNAVAILABLE, reason: limit.reason } };
  const usage = await resolveQuotaUsage(req, userId, quotaPeriodKey());
  if (!usage.ok) return { status: 503, body: { error: QUOTA_UNAVAILABLE, reason: usage.reason } };
  const used = usage.used ?? 0;
  const effective = limit.limit;
  return {
    status: 200,
    body: {
      ...base,
      quotaApplies: true,
      period: quotaPeriodKey(),
      globalLimit: config.config.default_call_limit,
      used,
      overrideEnabled: override.row ? override.row.enabled : null,
      overrideLimit: override.row ? override.row.callLimit : null,
      // `source` is 'override' | 'default' straight from the resolver the counter uses,
      // so the number an admin reads here is computed by the same code that decides
      // whether a call is exhausted — not by a second calculation that could drift.
      effectiveLimit: effective,
      limitSource: limit.source,
      remaining: Math.max(0, effective - used),
      percentage: effective > 0 ? Math.round((used / effective) * 100) : 0,
      dormantOverride: false
    }
  };
}

/* Write (or clear) one account's custom limit.
   Ordering matters: the authoritative source check happens BEFORE any mutation, so a
   request aimed at an Own-AI account cannot reach storage at all — the answer is a
   409 that names why, not a row that silently does nothing. `enabled` is the flag the
   existing resolver already honours (`resolveQuotaLimit` returns the global default for
   enabled = 0), so "return to global" is written the same way the quota reads it, and
   no delete verb is invented to get there. The usage counter is never touched. */
async function quotaAdminLimitDecision(req, targetUserId, body) {
  const userId = String(targetUserId ?? "").trim();
  if (!userId) return { status: 400, body: { error: "user_id is required" } };
  const enabled = bodyFlag(body?.enabled);
  if (enabled === null) return { status: 400, body: { error: "enabled must be a boolean" } };
  let callLimit = null;
  if (enabled === 1) {
    callLimit = bodyLimit(body?.call_limit);
    if (callLimit === null || callLimit < QUOTA_LIMIT_MIN || callLimit > QUOTA_LIMIT_MAX) {
      return { status: 400, body: { error: "call_limit must be an integer within the allowed range" } };
    }
  }
  const source = await resolveUserAiSource(req, userId, { force: true });
  if (source.aiSource !== AI_SOURCE_SYSTEM) {
    return { status: 409, body: { reason: "user_not_using_system_ai", aiSource: source.aiSource } };
  }
  const existing = await quotaOverrideRow(req, userId);
  if (!existing.ok) {
    return { status: 503, body: { error: QUOTA_UNAVAILABLE, reason: existing.reason } };
  }
  const row = existing.row;
  const patch = { enabled, call_limit: enabled === 1 ? callLimit : 0 };
  const written = row && row.id !== null && row.id !== undefined
    ? await quotaStore.updateOverride(req, row.id, patch)
    : await quotaStore.createOverride(req, { user_id: userId, ...patch });
  if (!written.ok) {
    return { status: 503, body: { error: QUOTA_UNAVAILABLE, reason: written.reason || "write_failed" } };
  }
  // Read back and compare, exactly as the global config write does: a stored value
  // that differs from what was sent is an outage-shaped answer, not a success.
  const after = await quotaOverrideRow(req, userId);
  if (!after.ok) return { status: 503, body: { error: QUOTA_UNAVAILABLE, reason: after.reason } };
  const storedEnabled = after.row ? after.row.enabled : null;
  const storedLimit = after.row ? after.row.callLimit : null;
  const matches = storedEnabled === enabled
    && (enabled === 0 || storedLimit === callLimit);
  if (!matches) {
    return { status: 503, body: { error: QUOTA_UNAVAILABLE, reason: "readback_mismatch" } };
  }
  const config = await resolveQuotaConfig(req);
  if (!config.ok) return { status: 503, body: { error: QUOTA_UNAVAILABLE, reason: config.reason } };
  const effective = await resolveQuotaLimit(req, userId, config.config);
  if (!effective.ok) return { status: 503, body: { error: QUOTA_UNAVAILABLE, reason: effective.reason } };
  return {
    status: 200,
    body: {
      userId,
      aiSource: AI_SOURCE_SYSTEM,
      quotaApplies: true,
      overrideEnabled: enabled,
      overrideLimit: enabled === 1 ? callLimit : null,
      globalLimit: config.config.default_call_limit,
      effectiveLimit: effective.limit,
      limitSource: effective.source
    }
  };
}

function isBridgeAdminRole(role) {
  const normalized = String(role || "").trim().toLowerCase();
  return normalized === "admin" || normalized === "administrator";
}

function requireBridgeAdmin(req, res, next) {
  if (!isBridgeAdminRole(req.bridgeUser?.role)) {
    const requestId = req.nodeSendRequestId || requestIdentity(req, res);
    safeEvent("quota_admin_denied", { requestId, userId: req.bridgeUser?.id || null });
    return res.status(403).json({
      success: false, status: "forbidden", error: "Admin access required", requestId
    });
  }
  return next();
}

// ── INVITATION CODES — app-surface reduction, NOT a storage fix ─────────────
// Read the policy first: `user_codes` carries `public_read,shared_readwrite` in this
// instance (measured 2026-10-05 against NCB's own policy list), and the columns include
// `secret_key`. Until that policy changes, ANY anonymous caller that knows the proxy URL
// can read the whole table directly, and nothing in this file prevents that. What these
// routes DO change is what BridgeMind's own browser code receives: the page stops
// downloading rows and instead gets one boolean. That is a real reduction in exposure of
// secret material in a client we control, and it is also the precondition for tightening
// the policy later — but it is NOT hardening at the storage layer, and must never be
// described as such.
//
// Why the read here is anonymous: validation happens BEFORE sign-up, so there is no
// session to present. It therefore goes through NCB's public data route, which is the same
// route and the same table policy `Login.jsx` was already using. No service credential is
// invented, and none exists: see `ncbRequest`, which carries only the caller's bearer.
const USER_CODES_TABLE = String(process.env.USER_CODES_TABLE || "user_codes").trim();
// Read FROM the shared validator rather than restated here, so the bound this relay exports and the
// bound that rejects a request can never disagree — which is precisely the failure this line used to
// be part of (128 here, 64 in the gateway, 4 as a floor in the lookup route).
const { INVITATION_CODE_MAX_LENGTH } = require("./ncb/invitationCode.js");
// Abuse control for a pre-registration endpoint. There is no existing limiter in this
// relay, so this is the same shape the quota code already uses for process-local state:
// one bounded Map, oldest-key eviction, and an explicit statement of what it cannot do.
// It is per-process only — it does not survive a restart, and it is not shared between
// replicas — so it slows down a caller who keeps hitting THIS worker from THIS address.
// It is not a distributed throttle and must not be reported as one.
const INVITATION_RATE_WINDOW_MS = boundedInt(
  process.env.INVITATION_RATE_WINDOW_MS, 60000, 1000, 3600000
);
const INVITATION_RATE_MAX = boundedInt(process.env.INVITATION_RATE_MAX, 20, 1, 10000);
const INVITATION_RATE_BUCKETS_LIMIT = 5000;
// How many records for ONE code value one claim is allowed to look at. A bulk issue of ten rows is the
// documented shape; this is the ceiling at which a pool stops being fully visible to a single read,
// and past it `invitation_pool_unpaged` is reported rather than a false exhaustion.
const INVITATION_POOL_PAGE = boundedInt(process.env.INVITATION_POOL_PAGE, 200, 10, 1000);
const invitationBuckets = new Map();

/* A read with NO credential of any kind. Deliberately its own helper rather than a flag on
   `ncbRequest`: the bearer-carrying transport is pinned by the gates as the only path that
   can present the caller's session, and an anonymous public read must not look like, or be
   able to become, a credentialed one. Untouched, because it is the AWS-era contract and the gates
   assert it; the native alternative is `invitationCodeRead`, chosen below. */
async function ncbPublicRead(path) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), NCB_TIMEOUT_MS);
  timer.unref?.();
  try {
    const response = await fetch(buildNcbPublicUrl(path), {
      headers: { "Content-Type": "application/json" },
      signal: controller.signal
    });
    if (!response.ok) return { ok: false, reason: "invitation_service_unavailable" };
    const payload = await response.json().catch(() => null);
    return payload === null
      ? { ok: false, reason: "invitation_service_unavailable" }
      : { ok: true, payload };
  } catch {
    return { ok: false, reason: "invitation_service_unavailable" };
  } finally {
    clearTimeout(timer);
  }
}

/* Named functions, not arrow properties in the export object: a harness that loads this module
   through `import()` sees only identifier exports, and an inline `key: () => …` is invisible to
   it. Both of these exist so the rate limiter is observable and resettable between scenarios —
   without them the only way to test the throttle is to burn twenty requests per run. */
function resetInvitationRateBuckets() {
  invitationBuckets.clear();
}

function invitationBucketCount() {
  return invitationBuckets.size;
}

// ONE RULE, IMPORTED (ncb/invitationCode.js). This function used to be its own opinion — 1..128
// characters — while the gateway's public lookup allowed 4..64 of [A-Za-z0-9-] and the claim module
// allowed 1..64 with a wider punctuation set. The deployed effect was measurable: code `777` returned
// `valid:true` from this route and `400 bad_code` from the lookup the browser actually calls.
//
// The 128 ceiling is deliberately narrowed to 64. No code longer than 64 could ever have been spent
// through the public route, so the wider bound was not a compatibility the deployment had — it was a
// second answer to the same question. Codes at or under 64 characters, of any case and any of the
// punctuation NCB itself accepts in a string column, keep working exactly as before.
function normalizeInvitationCode(value) {
  return sharedInvitationCode(value);
}

/* Best-effort, in-process, per-address window. Returns the seconds the caller must wait,
   or 0 when the attempt is allowed. The key is the socket address, which behind a proxy may
   be the proxy's own — another reason this is throttling, not access control. */
function invitationRateHit(ip) {
  const now = Date.now();
  const key = String(ip || "unknown");
  const entry = invitationBuckets.get(key);
  if (!entry || now - entry.startedAt >= INVITATION_RATE_WINDOW_MS) {
    if (invitationBuckets.size >= INVITATION_RATE_BUCKETS_LIMIT) {
      // Bounded, like the quota ledger: a long-lived process cannot grow without limit.
      const oldest = invitationBuckets.keys().next().value;
      if (oldest !== undefined) invitationBuckets.delete(oldest);
    }
    invitationBuckets.set(key, { startedAt: now, count: 1 });
    return 0;
  }
  entry.count += 1;
  if (entry.count <= INVITATION_RATE_MAX) return 0;
  return Math.max(1, Math.ceil((INVITATION_RATE_WINDOW_MS - (now - entry.startedAt)) / 1000));
}

/* THE INVITATION READ, and the only place that decides which transport it travels on.

   Under `proxy` this is the anonymous public read the AWS gateway served. Under `native` there is
   nothing to be anonymous about — the vendor host serves no public family (four candidate paths, each
   an HTML 404) — so the lookup is made on the relay's own club service account: a real NCB session,
   with that account's own row scope, and never the database secret. `readClubAccountConfig` supplies
   it; if the account is not configured the answer is a named 503 rather than a guess.

   The shape it returns is the same vendor envelope `ncbPublicRead` produced, so no caller had to change.
   The PREDICATE in `findUsableInvitationRow` is NOT the old one, and the comment that used to say
   "exact code match, unused flag, duplicates refused" was describing a rule that had already been
   retired: a code value is a PROMOTIONAL POOL (up to a hundred rows carrying `AOMB`, each one
   redemption), so more than one match is the normal case, never a fault. What the predicate enforces is
   exact case-sensitive code match, an unused flag, no allocation to a different account, and the lowest
   record id among the eligible rows. */
async function invitationRowRead({ code = "", id = "", registeredUserId = "" } = {}) {
  /* ONE FILTER NAME, CHOSEN FROM THREE. The value is always URL-encoded and the name is never taken
     from the caller, so a route cannot smuggle a fourth column name into a privileged read: NCB's
     read grammar treats every unrecognized query name as a column and answers 500 for it, which makes
     an open name a reliability hazard as well as an information one. `registered_user_id` is here for
     exactly one caller — the claim's recovery path, asking whether the authenticated account already
     owns a record — and it is answered server-side; the projection that follows keeps the caller from
     seeing anything beyond the four fields the flow reads. */
  let filterName = "code";
  let filterValue = code ? String(code) : "";
  if (!filterValue && id !== "" && id !== null && id !== undefined) { filterName = "id"; filterValue = String(id); }
  if (!filterValue && registeredUserId) { filterName = "registered_user_id"; filterValue = String(registeredUserId); }
  if (!filterValue) return { ok: false, reason: "invitation_service_unavailable" };
  /* THE PAGE IS DECLARED, NOT INHERITED. `user_codes` has no filter on this read beyond the code
     value, and a code may carry an arbitrary number of records — so leaving the page size to the
     vendor's default would decide silently how large a bulk pool can be before the claim stops
     seeing all of it. `truncated` is reported with the rows so the claim can tell "every record for
     this value is spent" apart from "the records I was allowed to see are spent"; the second is a
     deployment fault, never an exhaustion, and treating it as exhaustion is how a valid code gets
     locked out of registration permanently. */
  const query = `${filterName}=${encodeURIComponent(filterValue)}&limit=${INVITATION_POOL_PAGE}`;
  if (NCB_TRANSPORT.transport !== "native") {
    return ncbPublicRead(`/public-data/read/${USER_CODES_TABLE}?${query}`);
  }
  const account = clubMount && clubMount.account;
  if (!account || account.configured !== true) {
    safeEvent("invitation_reader_unconfigured", {});
    return { ok: false, reason: "invitation_service_unavailable" };
  }
  const read = await account.request({
    group: "data", path: `read/${USER_CODES_TABLE}`, query, method: "GET"
  });
  if (!read || read.ok !== true) {
    // The reason is this relay's own vocabulary, never the upstream body: an NCB error can echo what
    // it was sent, and what it was sent is a live invitation code.
    safeEvent("invitation_reader_refused", { reason: read?.reason || "read_failed" });
    return { ok: false, reason: "invitation_service_unavailable" };
  }
  const rows = Array.isArray(read.body?.data) ? read.body.data : null;
  if (rows === null) return { ok: false, reason: "invitation_service_unavailable" };
  return { ok: true, payload: { data: rows }, truncated: rows.length >= INVITATION_POOL_PAGE };
}

async function invitationCodeRead(code) {
  return invitationRowRead({ code });
}

/* THE POOL RULE. A code value may legitimately appear in many rows — ten rows carrying `123` is how a
   bulk invitation is issued, on the owner's explicit 2026-11-20 decision — so "usable" means AT LEAST
   ONE row that is unused and unallocated to somebody else, and the row spent is the FIRST such row by
   ascending numeric id.

   What used to live here was the opposite: more than one match was reported as `invitation_duplicate`
   and the route answered 503. That made every multi-row code in the table unusable, which is why this
   function no longer counts matches as a fault. A UNIQUE constraint anywhere in this feature belongs on
   the record id (ncb/invitationReservations.js), never on the shared code string. */
async function findUsableInvitationRow(req, code) {
  const read = await invitationCodeRead(code);
  if (!read.ok) return { ok: false, reason: read.reason };
  const rows = Array.isArray(read.payload?.data) ? read.payload.data : [];
  const matches = rows
    .filter((row) => String(row?.code ?? "") === code && !Number(row?.used ?? 0))
    // An row already allocated to a DIFFERENT account is not available; one allocated to nobody is.
    .filter((row) => !String(row?.registered_user_id ?? "").trim())
    .sort(invitationRecordOrder);
  return { ok: true, row: matches[0] ?? null, available: matches.length, records: matches.length };
}

// Ascending numeric id where the vendor gives one, stable and last where it does not: "the first
// available record" has to mean the same thing in every route and on every restart.
function invitationRecordOrder(a, b) {
  const an = Number(a?.id); const bn = Number(b?.id);
  const aNum = Number.isFinite(an); const bNum = Number.isFinite(bn);
  if (aNum && bNum) return an - bn;
  if (aNum) return -1;
  if (bNum) return 1;
  return String(a?.id ?? "").localeCompare(String(b?.id ?? ""));
}

async function validateInvitationDecision(req, body) {
  const code = normalizeInvitationCode(body?.code);
  if (!code) return { status: 400, body: { error: "code is required" } };
  const found = await findUsableInvitationRow(req, code);
  if (!found.ok) return { status: 503, body: { error: found.reason } };
  // The answer is a boolean and nothing else: no row id, no secret_key, no user_id, no stored code
  // object, and no count of how many records are left — that count would make this route an oracle for
  // how many invitations remain valid for a value someone already holds.
  return { status: 200, body: { valid: found.available > 0 } };
}

/* FINISH THE REGISTRATION THIS ACCOUNT STARTED, and nothing else.

   The route is recovery, not a general "spend a code" endpoint. What makes it safe is where every
   input comes from: the account is the id NCB reported for this session, the address it is matched on
   is the address in that same session answer, and the record is whichever one a PENDING RESERVATION
   already holds for that address. The request body contributes nothing — a `code` field is accepted so
   a deployed frontend does not break, and is then ignored, because a caller choosing a record id or a
   code string would be an invitation to spend something that was never theirs.

   Knowing an email address is not proof of owning an account, so the reservation digest is used only
   to FIND candidates; the authorization is the vendor-authenticated session behind them. A reservation
   belonging to a different address, or one already completed, is invisible to this route. */
async function consumeInvitationDecision(req) {
  const userId = req.bridgeUser?.id;
  const email = String(req.bridgeUser?.email || "").trim();
  if (!userId) return { status: 401, body: { error: "Authentication required" } };
  // The owner's contract for this endpoint, kept exactly: no atomic store configured is a VISIBLE
  // failure, never a silent downgrade to a read-then-write the caller cannot trust.
  if (!invitationClaim) {
    safeEvent("invitation_claim_mode_refused", { mode: INVITATION_CLAIM_MODE });
    return { status: 503, body: { error: "invitation_claim_unavailable" } };
  }
  if (!email) {
    // No verified address to match on. Refusing is the only honest answer: falling back to the body
    // would be the impersonation this route exists to prevent.
    safeEvent("invitation_recovery_identity_unavailable", { requestId: req.nodeSendRequestId ?? null });
    // A code and key here too, because this is the one refusal that CANNOT be distinguished from
    // "your code is invalid" by a client that only reads `error` — and they are opposite messages to a
    // player: one says the code is wrong, the other says this deployment could not prove who they are.
    return { status: 409, body: { error: "invitation_recovery_identity_unverified",
      code: "INVITATION_RECOVERY_IDENTITY_UNVERIFIED", messageKey: "auth.recovery_identity_unverified", fields: [] } };
  }
  const outcome = await invitationClaim.recover({ email, userId: String(userId) });
  // THE SAME CONTRACT AS /ncb/auth/*. This route is part of registration, so a frontend that has to
  // learn two vocabularies — one for sign-up and one for the retry that finishes it — is a frontend
  // that will special-case one of them wrong. The codes come from the gateway's own table rather than
  // a copy here, because two lists of the same names drift apart by construction. `success` and
  // `reason` are untouched: an existing caller keeps working, and a code and key are added beside them.
  // Only code, messageKey and fields are picked. The table also carries the status a /ncb route would
  // answer, and spreading it in here would put a `status` key in a body that has never had one — a
  // field the caller could easily read as the HTTP status, which this route decides for itself.
  const contractFor = (key) => {
    const row = INVITATION_REFUSAL_CONTRACT[key];
    return row
      ? { code: row.code, messageKey: row.messageKey, fields: row.fields }
      : { code: "INVITATION_CLAIM_UNAVAILABLE", messageKey: "auth.request_failed", fields: [] };
  };
  if (outcome.ok) {
    const claimed = outcome.outcome === "already_claimed";
    /* `recordId` is the row this account's claim spent, and it is carried because the alternative is the
       client re-finding the row BY CODE — and a promotional code legitimately names up to a hundred
       rows, any of which may be somebody else's spent record. A first-match lookup on a pool answers
       "not mine" about a claim that succeeded, which is precisely how a spent code ends up displayed as
       "invalid or already used". The id is the caller's own row, on a session-guarded route; the
       anonymous validate route still returns a bare boolean and never an id or a count. */
    return { status: 200, body: {
      success: true, recovered: outcome.recovered === true, alreadyClaimed: claimed,
      ...(outcome.recordId !== null && outcome.recordId !== undefined ? { recordId: outcome.recordId } : {}),
      ...(Array.isArray(outcome.strayReservationsReleased) && outcome.strayReservationsReleased.length
        ? { strayReservationsReleased: outcome.strayReservationsReleased } : {}),
      code: claimed ? "INVITATION_ALREADY_CLAIMED" : "INVITATION_CLAIMED",
      messageKey: claimed ? "auth.invitation_claimed" : "auth.invitation_claimed_now", fields: []
    } };
  }
  switch (outcome.outcome) {
    case "code_not_found":
      // Nothing pending for this account. The plain registration path already covers a fresh code, so
      // this is a decline, not an outage — and it must not be reported as one.
      return { status: 200, body: { success: false, reason: "invitation_not_found",
        code: "INVITATION_NOT_FOUND", messageKey: "auth.invitation_not_found", fields: [] } };
    case "claim_unavailable":
      return { status: 503, body: { error: "invitation_claim_unavailable", ...contractFor("claim_unavailable") } };
    case "reservation_store_unavailable":
    case "invitation_read_failed":
    case "invitation_pool_unpaged":
      return { status: 503, body: { error: outcome.outcome, ...contractFor(outcome.outcome) } };
    case "claim_conflict":
      return { status: 409, body: { error: "invitation_claim_conflict", ...contractFor("claim_conflict") } };
    case "claim_write_failed":
    case "claim_unconfirmed":
      return { status: 503, body: { error: outcome.outcome === "claim_unconfirmed" ? "invitation_write_unconfirmed" : outcome.outcome,
        ...contractFor(outcome.outcome) } };
    default:
      // An outcome this switch has never seen answers as a deployment fault, never as a player error,
      // and never with a code invented here: the generic one is honest about not knowing.
      return { status: 503, body: { error: outcome.outcome, code: "INVITATION_CLAIM_UNAVAILABLE",
        messageKey: "auth.request_failed", fields: [] } };
  }
}

async function validateInvitationHandler(req, res) {
  const requestId = requestIdentity(req, res);
  const retryAfter = invitationRateHit(req.ip);
  if (retryAfter > 0) {
    res.setHeader("Retry-After", String(retryAfter));
    safeEvent("invitation_rate_limited", { requestId });
    return res.status(429).json({
      success: false, status: "invitation_rate_limited", error: "Too many attempts", requestId
    });
  }
  const decision = await validateInvitationDecision(req, req.body);
  if (decision.status !== 200) {
    safeEvent("invitation_validation_unavailable", { requestId, status: decision.status });
    // The 400 here means "you did not give me a code I could even look up"; a 503 means the lookup
    // could not be performed. They have looked identical in this response for as long as the route
    // existed, which is how a vendor outage ends up displayed to a player as a bad invitation code.
    //
    // NOT `INVITATION_REQUIRED`: this branch answers for an absent value and for one that is present
    // but unusable (empty, over-long, a control word). Telling someone who pasted a 400-character
    // string that they forgot to enter a code is the same class of unhelpful answer this task exists
    // to remove, and the middleware's 403 is where "none was supplied" is actually decided.
    const validationFault = decision.status === 400
      ? { code: "INVITATION_CODE_INVALID", messageKey: "auth.invitation_invalid" }
      : { code: "INVITATION_READ_FAILED", messageKey: "auth.invitation_lookup_failed" };
    return res.status(decision.status).json({
      success: false,
      status: decision.status === 400 ? "invalid_invitation_code" : decision.body.error,
      error: decision.body.error, ...validationFault, fields: [], requestId
    });
  }
  safeEvent("invitation_validated", { requestId, valid: decision.body.valid });
  return res.status(200).json({ success: true, ...decision.body, requestId });
}

async function consumeInvitationHandler(req, res) {
  const requestId = req.nodeSendRequestId || requestIdentity(req, res);
  const decision = await consumeInvitationDecision(req, req.body);
  if (decision.status !== 200) {
    safeEvent("invitation_consume_failed", {
      requestId, status: decision.status, reason: String(decision.body.error ?? "rejected"),
      userId: req.bridgeUser?.id ?? null
    });
    // `code` and `messageKey` are carried, not recomposed. This handler builds its own envelope, and
    // an earlier revision of this change put the contract only in the decision — which meant every
    // field was computed correctly and then dropped on the way out. A green unit test would have
    // described the decision function while the wire still carried nothing but `error`.
    return res.status(decision.status).json({
      success: false, status: decision.body.error, error: decision.body.error,
      code: decision.body.code, messageKey: decision.body.messageKey, fields: decision.body.fields ?? [],
      requestId
    });
  }
  safeEvent("invitation_consumed", { requestId, userId: req.bridgeUser?.id ?? null,
    success: decision.body.success === true, reason: decision.body.reason ?? null });
  // `alreadyClaimed` is carried through because it is a different fact from `success`: the client
  // needs to know the code was already ITS own, not that this call did the work. Dropping it would
  // make a recovered registration look like a fresh one and invite a pointless second write.
  return res.status(200).json({ success: decision.body.success === true,
    ...(decision.body.reason ? { reason: decision.body.reason } : {}),
    ...(decision.body.alreadyClaimed === true ? { alreadyClaimed: true } : {}),
    // A success carries a code too. "This call spent your code" and "a previous call did, this one
    // finished the bookkeeping" are different facts, and a client that only has `success: true` cannot
    // tell the player which one happened — the same ambiguity that made the original error unclear.
    ...(decision.body.code ? { code: decision.body.code } : {}),
    ...(decision.body.messageKey ? { messageKey: decision.body.messageKey } : {}),
    fields: decision.body.fields ?? [],
    // `recovered` is the difference between "this call spent a code" and "this call finished a
    // registration a previous call had already reserved". A client that cannot tell them apart
    // cannot report the truth to the person waiting on the screen.
    ...(decision.body.recovered === true ? { recovered: true } : {}),
    // `recordId` names the row that was spent, and it is forwarded HERE rather than left in the
    // decision: this handler builds its own envelope, and a field that is computed and then dropped on
    // the way out is indistinguishable from a field that was never decided. The client needs the id
    // because a promotional code legitimately names up to a hundred rows — verifying a claim by
    // re-reading the code and taking the first match answers "not mine" about a claim that succeeded.
    ...(decision.body.recordId !== undefined && decision.body.recordId !== null
      ? { recordId: decision.body.recordId } : {}),
    ...(Array.isArray(decision.body.strayReservationsReleased) && decision.body.strayReservationsReleased.length
      ? { strayReservationsReleased: decision.body.strayReservationsReleased } : {}),
    requestId });
}

// ── PER-USER AI CREDENTIALS — the one Stage 1 surface that can really tighten ─
// `ai_provider_credentials_1770000000` holds each account's OWN provider key. WHAT IS ACTUALLY IN THE
// COLUMN IS NOT UNIFORMLY CIPHERTEXT, and this file used to say otherwise. Two write histories coexist
// in it: rows created through the browser routes carry RSA-OAEP ciphertext produced in the browser with
// this relay's public key (`GET /crypto/public-key`), while rows written before those routes existed —
// and any client that posted a key directly — hold the PROVIDER KEY IN PLAINTEXT in the same column.
// The column name is not an encryption guarantee; `classifyStoredCredential` is what distinguishes the
// three real states (ciphertext / unverifiable ciphertext / legacy plaintext), and the legacy rows are
// repaired to ciphertext on their owner's next resolve. A stored value is never logged and never
// returned, whichever state it is in.
//
// What this section changes is who is allowed to see a stored value and who is allowed to write one:
//
//   before — the browser read the table, received the ciphertext, passed it back on every
//            /ai/chat call, and wrote rows itself;
//   after  — the browser sees metadata only, and this relay resolves the ciphertext itself
//            and decrypts it at the moment a provider call is made.
//
// This table is different from `user_codes` and `system_ai_credentials` in one decisive way:
// every row is owned by exactly one account, and the owner is the very session whose bearer
// this relay presents. So when NCB's policy on it becomes `private`
// (`WHERE user_id = session_user`), the reads below keep working UNCHANGED — the filter this
// code applies by hand is the filter NCB would then apply itself. That is why tightening this
// table is a real recommendation and the other two are not.
//
// Honest scope of the protection today: while the policy stays `shared_readwrite`, a session
// that addresses NCB directly can still read or overwrite another account's row. These routes
// stop BRIDGEMIND from doing that, and they stop the stored value from travelling through the
// client at all; they do not enforce it at the storage layer, and must not be described as
// doing so. Encryption AT REST is therefore not a property of this table — the relay holds the
// only key and the vendor is the storage; what exists is ciphertext-by-convention plus a repair
// path, and the vendor-side half is the proposal in docs/NCB-CHANGE-SET-PERSONAL-CREDENTIALS.md.
const AI_CREDENTIALS_TABLE = String(
  process.env.AI_CREDENTIALS_TABLE || "ai_provider_credentials_1770000000"
).trim();
const AI_CREDENTIAL_USAGE_SCOPES = ["gameplay", "tutor"];
const AI_PROVIDER_NAMES = ["alibaba", "openai"];

function normalizeUsageScope(value) {
  const usage = String(value ?? "").trim().toLowerCase();
  return AI_CREDENTIAL_USAGE_SCOPES.includes(usage) ? usage : null;
}

/* The ONLY shape this relay hands back about a credential. `encrypted_api_key` is not in it
   and cannot be added by accident: the field list is explicit, and the gate asserts both
   that this function names no key field and that no serialized response of these routes
   ever contains the stored ciphertext. */
function credentialMetadata(row) {
  return {
    id: row?.id ?? null,
    provider: String(row?.provider ?? ""),
    model: String(row?.model ?? ""),
    endpoint: String(row?.endpoint ?? ""),
    usage: normalizeUsageScope(row?.usage) ?? "gameplay",
    credentialPresent: Boolean(String(row?.encrypted_api_key ?? "").trim()),
    updatedAt: row?.updated_at ?? null
  };
}

function credentialRows(payload) {
  return Array.isArray(payload?.data) ? payload.data : [];
}

// Reads are always filtered by the SESSION's user id. A caller-supplied user_id is not
// merely ignored here — it is never even read — so "User A asks for User B" has no path to
// exist, whichever spelling it tries (body, query, or a row id that happens to be B's).
async function readOwnCredentialRows(req, userId, usage) {
  const filter = usage ? { user_id: userId, usage } : { user_id: userId };
  const read = await quotaRead(req, `/data/read/${AI_CREDENTIALS_TABLE}?${quotaFilter(filter)}`);
  if (!read.ok) return { ok: false, reason: read.reason };
  return { ok: true, rows: credentialRows(read.payload) };
}

async function listOwnCredentialsDecision(req) {
  const userId = req.bridgeUser?.id;
  if (!userId) return { status: 401, body: { error: "Authentication required" } };
  const found = await readOwnCredentialRows(req, userId, null);
  if (!found.ok) return { status: 503, body: { error: found.reason } };
  // Stable order, so a client that renders this list does not reshuffle between polls.
  const credentials = found.rows
    .map(credentialMetadata)
    .sort((a, b) => `${a.usage}:${a.id}`.localeCompare(`${b.usage}:${b.id}`));
  return { status: 200, body: { credentials } };
}

/* Store or replace the caller's own credential for one usage scope.
   Two rules carry the security property: the owner is the session and nothing else, and the
   key travels only as ciphertext. A plaintext key is REFUSED outright — the relay will not
   become the thing that puts a raw provider key into a request body, a log line or NCB.
   When no key is supplied, the stored ciphertext is left alone, because the Settings screen
   has to be able to change a model without the user retyping a secret they cannot see. */
async function saveOwnCredentialDecision(req, body) {
  const userId = req.bridgeUser?.id;
  if (!userId) return { status: 401, body: { error: "Authentication required" } };
  const usage = normalizeUsageScope(body?.usage);
  if (!usage) return { status: 400, body: { error: "usage must be gameplay or tutor" } };
  const provider = String(body?.provider ?? "").trim().toLowerCase();
  if (!AI_PROVIDER_NAMES.includes(provider)) {
    return { status: 400, body: { error: "Unsupported AI provider" } };
  }
  const model = String(body?.model ?? "").trim().slice(0, 200);
  const endpoint = String(body?.endpoint ?? "").trim().slice(0, 500);
  const suppliedKey = typeof body?.encryptedApiKey === "string" ? body.encryptedApiKey.trim() : "";

  if (body?.apiKey !== undefined && body?.apiKey !== null && String(body.apiKey).trim() !== "") {
    // Explicitly refused rather than silently dropped: a client that sends a plaintext key
    // has misunderstood the contract, and accepting it would hide that.
    return { status: 400, body: { error: "Plaintext provider keys are not accepted. Send encryptedApiKey." } };
  }

  if (suppliedKey) {
    // Validate before storing. A blob this relay cannot decrypt is a broken credential, and
    // discovering that at save time is far better than discovering it inside a hand.
    // The value itself is never logged and never returned.
    try {
      decryptProviderApiKey(suppliedKey);
    } catch {
      return { status: 400, body: { error: "encryptedApiKey could not be decrypted with this relay's key" } };
    }
  }

  const found = await readOwnCredentialRows(req, userId, usage);
  if (!found.ok) return { status: 503, body: { error: found.reason } };
  const rows = found.rows;
  if (rows.length > 1) {
    // Never resolved by taking the first, exactly as the quota override read behaves: two
    // rows for one (user, usage) mean the answer is unknown, not that one of them is right.
    return { status: 503, body: { error: "credential_duplicate" } };
  }

  const patch = { provider, model, endpoint, usage };
  if (suppliedKey) patch.encrypted_api_key = suppliedKey;

  let written;
  if (rows.length === 1) {
    written = await quotaWrite(req, QUOTA_WRITE_METHODS.update,
      `/data/update/${AI_CREDENTIALS_TABLE}/${encodeURIComponent(rows[0].id)}`, patch,
      "credential_update_failed");
  } else {
    written = await quotaWrite(req, QUOTA_WRITE_METHODS.create,
      `/data/create/${AI_CREDENTIALS_TABLE}`, { ...patch, user_id: userId },
      "credential_create_failed");
  }
  if (!written.ok) return { status: 503, body: { error: written.reason } };

  // Read back and compare the metadata, the same way the quota config write does. A stored
  // row that disagrees with what was sent is an outage-shaped answer, not a success.
  const after = await readOwnCredentialRows(req, userId, usage);
  if (!after.ok) return { status: 503, body: { error: after.reason } };
  const stored = after.rows.length === 1 ? credentialMetadata(after.rows[0]) : null;
  if (!stored || stored.provider !== provider || stored.usage !== usage || stored.model !== model) {
    return { status: 503, body: { error: "credential_write_unconfirmed" } };
  }
  if (suppliedKey && stored.credentialPresent !== true) {
    return { status: 503, body: { error: "credential_write_unconfirmed" } };
  }
  return { status: 200, body: { credential: stored } };
}

/* Remove the caller's own credential for one usage scope. Row ids come from the
   session-filtered read above and never from the request, so the only rows this can reach are
   the caller's. `removeUserCredentialForUsage` in the browser used to delete by an id it had
   read itself — the same effect, but the authority was the client. */
async function deleteOwnCredentialDecision(req, body, query) {
  const userId = req.bridgeUser?.id;
  if (!userId) return { status: 401, body: { error: "Authentication required" } };
  const usage = normalizeUsageScope(body?.usage ?? query?.usage);
  if (!usage) return { status: 400, body: { error: "usage must be gameplay or tutor" } };
  const found = await readOwnCredentialRows(req, userId, usage);
  if (!found.ok) return { status: 503, body: { error: found.reason } };
  const rows = found.rows;
  if (rows.length === 0) return { status: 200, body: { removed: 0 } };
  let removed = 0;
  for (const row of rows) {
    const written = await quotaWrite(req, QUOTA_WRITE_METHODS.remove,
      `/data/delete/${AI_CREDENTIALS_TABLE}/${encodeURIComponent(row.id)}`, {},
      "credential_delete_failed");
    if (!written.ok) return { status: 503, body: { error: written.reason } };
    removed += 1;
  }
  const after = await readOwnCredentialRows(req, userId, usage);
  if (!after.ok) return { status: 503, body: { error: after.reason } };
  if (after.rows.length !== 0) {
    return { status: 503, body: { error: "credential_delete_unconfirmed" } };
  }
  return { status: 200, body: { removed } };
}

/* The chat path's own resolver: turn a credential id into a usable provider key, or refuse.
   Ownership is checked against the row's `user_id`, so a caller that names somebody else's
   credential id is denied rather than served — the row is never read past the filter, and no
   ciphertext crosses the response either way.

   LEGACY PLAINTEXT UPGRADE, in this path and nowhere else. Rows written before the credential
   routes existed hold the provider key as PLAINTEXT in `encrypted_api_key`, while the table
   policy let any session read it. When the OWNER resolves such a row, this rewrites the same
   row as ciphertext and only then continues. Four properties are load-bearing:
   • it runs only after the ownership check, so no caller can make the relay rewrite a row that
     is not theirs;
   • it is idempotent — the rewritten value decrypts, so the next call takes the normal path;
   • it never creates a row, so a user cannot accumulate two credentials by being migrated;
   • if the rewrite fails, the request FAILS CLOSED rather than continuing on a plaintext row.
     Serving the key anyway would trade the one chance to repair the row for one call that was
     going to work regardless, and a repair path that gives up under a storage blip is a path
     that never finishes. */
async function resolveStoredCredential(req, credentialId) {
  const userId = req.bridgeUser?.id;
  const id = String(credentialId ?? "").trim();
  if (!userId || !id || /^\d+$/.test(id) === false) {
    throw Object.assign(new Error("A usable credential id is required"), { status: 400 });
  }
  // Scoped by the SESSION's user id as well as the row id, so a foreign credential's ciphertext is
  // never fetched into this process. The comparison against `row.user_id` below stays: it checks what
  // actually arrived rather than trusting that the filter was honoured, and the two are different
  // claims about a vendor that this relay does not control.
  const read = await quotaRead(req, `/data/read/${AI_CREDENTIALS_TABLE}?${quotaFilter({ user_id: userId, id })}`);
  if (!read.ok) {
    throw Object.assign(new Error("AI credential is unavailable"), { status: 503 });
  }
  const row = credentialRows(read.payload)[0] ?? null;
  if (!row || String(row.user_id ?? "") !== String(userId)) {
    // The same answer for "no such row" and "somebody else's row": neither the existence of
    // another account's credential nor its shape is observable through this route.
    throw Object.assign(new Error("AI credential is unavailable"), { status: 403 });
  }
  const stored = String(row.encrypted_api_key ?? "").trim();
  if (!stored) {
    throw Object.assign(new Error("AI provider API key is required"), { status: 400 });
  }

  const shape = classifyStoredCredential(stored);
  if (shape === "unverifiable-ciphertext") {
    // Ciphertext sealed under a key this deployment no longer holds. REFUSE and leave the row alone.
    // This is the fail-closed half of rotation-with-rollback: answering 503 is recoverable by putting
    // the key back, whereas rewriting the blob as if it were plaintext is not recoverable at all —
    // and the old code did exactly that, reporting a successful repair while destroying the credential.
    safeEvent("credential_key_unavailable", { userId, credentialId: row.id });
    throw Object.assign(new Error("AI credential is sealed under an unavailable key"), { status: 503 });
  }
  let usable = stored;
  if (shape === "legacy-plaintext") {
    // Legacy plaintext. Encrypt with this relay's own public key and put the ciphertext back on
    // the SAME row. The plaintext never leaves this function, is never logged, and is never
    // returned to the caller.
    let repaired;
    try {
      repaired = encryptProviderApiKeyLocal(stored);
    } catch {
      throw Object.assign(new Error("AI credential is unavailable"), { status: 503 });
    }
    const written = await quotaWrite(req, QUOTA_WRITE_METHODS.update,
      `/data/update/${AI_CREDENTIALS_TABLE}/${encodeURIComponent(row.id)}`,
      { encrypted_api_key: repaired }, "credential_repair_failed");
    if (!written.ok) {
      safeEvent("credential_legacy_repair_failed", { userId, credentialId: row.id });
      throw Object.assign(new Error("AI credential is unavailable"), { status: 503 });
    }
    // Read the row back before believing the repair: an acknowledged write that did not land
    // would otherwise leave the next request starting from plaintext again, and this call would
    // have reported success on a repair that never happened.
    const after = await quotaRead(req, `/data/read/${AI_CREDENTIALS_TABLE}?${quotaFilter({ user_id: userId, id })}`);
    const afterRow = after.ok ? credentialRows(after.payload)[0] ?? null : null;
    const afterValue = String(afterRow?.encrypted_api_key ?? "").trim();
    if (!afterValue || classifyStoredCredential(afterValue) !== "ciphertext") {
      safeEvent("credential_legacy_repair_unconfirmed", { userId, credentialId: row.id });
      throw Object.assign(new Error("AI credential is unavailable"), { status: 503 });
    }
    safeEvent("credential_legacy_repaired", { userId, credentialId: row.id });
    usable = afterValue;
  }

  return {
    apiKey: decryptProviderApiKey(usable),
    provider: String(row.provider ?? ""),
    endpoint: String(row.endpoint ?? "")
  };
}

async function credentialsListHandler(req, res) {
  const requestId = req.nodeSendRequestId || requestIdentity(req, res);
  const decision = await listOwnCredentialsDecision(req);
  if (decision.status !== 200) {
    safeEvent("ai_credentials_refused", { requestId, status: decision.status, userId: req.bridgeUser?.id ?? null });
    return res.status(decision.status).json({
      success: false, status: decision.status === 400 ? "invalid_request" : "ai_credentials_unavailable",
      error: decision.body.error, requestId
    });
  }
  safeEvent("ai_credentials_served", { requestId, userId: req.bridgeUser?.id ?? null });
  return res.status(200).json({ success: true, ...decision.body, requestId });
}

async function credentialsSaveHandler(req, res) {
  const requestId = req.nodeSendRequestId || requestIdentity(req, res);
  const decision = await saveOwnCredentialDecision(req, req.body);
  if (decision.status !== 200) {
    safeEvent("ai_credentials_rejected", {
      requestId, status: decision.status, reason: String(decision.body.error ?? "rejected"),
      userId: req.bridgeUser?.id ?? null
    });
    return res.status(decision.status).json({
      success: false, status: decision.status === 400 ? "invalid_credential" : "ai_credentials_unavailable",
      error: decision.body.error, requestId
    });
  }
  safeEvent("ai_credentials_saved", {
    requestId, userId: req.bridgeUser?.id ?? null,
    // Usage and presence only. Never the key, and not even its length.
    usage: decision.body.credential.usage, credentialPresent: decision.body.credential.credentialPresent
  });
  return res.status(200).json({ success: true, ...decision.body, requestId });
}

async function credentialsDeleteHandler(req, res) {
  const requestId = req.nodeSendRequestId || requestIdentity(req, res);
  const decision = await deleteOwnCredentialDecision(req, req.body, req.query);
  if (decision.status !== 200) {
    safeEvent("ai_credentials_delete_failed", {
      requestId, status: decision.status, reason: String(decision.body.error ?? "rejected"),
      userId: req.bridgeUser?.id ?? null
    });
    return res.status(decision.status).json({
      success: false, status: decision.status === 400 ? "invalid_request" : "ai_credentials_unavailable",
      error: decision.body.error, requestId
    });
  }
  safeEvent("ai_credentials_deleted", { requestId, userId: req.bridgeUser?.id ?? null, removed: decision.body.removed });
  return res.status(200).json({ success: true, ...decision.body, requestId });
}

// Thin HTTP wrappers over the two config decisions above: authenticate from the session,
// run the decision, send its status and its bounded body. The storage is never described
// to the caller — no row id, no table name, no NCB response, no free-text database error.
async function readQuotaConfigHandler(req, res) {
  const requestId = req.nodeSendRequestId || requestIdentity(req, res);
  const decision = await quotaConfigReadDecision(req, req.bridgeUser);
  if (decision.status !== 200) {
    safeEvent("quota_configuration_unavailable", { requestId, status: decision.status });
    return res.status(decision.status).json({
      success: false, status: decision.status === 503 ? QUOTA_UNAVAILABLE : "forbidden",
      error: decision.body?.error || "Quota configuration unavailable", requestId
    });
  }
  safeEvent("quota_configuration_served", { requestId, userId: req.bridgeUser?.id ?? null });
  return res.status(200).json({ success: true, ...decision.body, requestId });
}

async function writeQuotaConfigHandler(req, res) {
  const requestId = req.nodeSendRequestId || requestIdentity(req, res);
  const decision = await quotaConfigWriteDecision(req, req.bridgeUser, req.body);
  if (decision.status !== 200) {
    // The status and a stable code tell an admin the truth — the write was refused — and
    // the reason stays in the log. A validation refusal must never be reported as saved.
    safeEvent("quota_configuration_rejected", {
      requestId, status: decision.status, reason: String(decision.cause ?? decision.body?.error ?? "rejected")
    });
    return res.status(decision.status).json({
      success: false, status: decision.status === 400 ? "invalid_quota_configuration"
        : decision.status === 503 ? QUOTA_UNAVAILABLE : "forbidden",
      error: decision.body?.error || "Quota configuration could not be saved", requestId
    });
  }
  safeEvent("quota_configuration_updated", {
    requestId, userId: req.bridgeUser?.id ?? null,
    quota_enabled: typeof decision.body.quota_enabled === "boolean" ? decision.body.quota_enabled : null,
    default_call_limit: Number.isFinite(Number(decision.body.default_call_limit))
      ? Number(decision.body.default_call_limit) : null
  });
  return res.status(200).json({ success: true, ...decision.body, requestId });
}

// The two administrator per-user quota routes. `requireBridgeAdmin` runs before these,
// so a denied caller is refused before any NCB read — enumeration costs nothing without
// the role. The TARGET id is read here and nowhere else: it names whose quota to look
// at, it is never whose quota to BILL (that stays `req.bridgeUser.id`), and it is never
// taken from a chat request at all.
async function quotaAdminStatusHandler(req, res) {
  const requestId = req.nodeSendRequestId || requestIdentity(req, res);
  const decision = await quotaAdminStatusDecision(req, req.query?.user_id);
  if (decision.status !== 200) {
    safeEvent("quota_admin_status_unavailable", {
      requestId, target: String(req.query?.user_id ?? "").slice(0, 64), status: decision.status,
      reason: String(decision.body?.reason ?? decision.body?.error ?? "unavailable")
    });
    return res.status(decision.status).json({
      success: false, status: decision.status === 400 ? "invalid_user" : QUOTA_UNAVAILABLE,
      // The stable reason travels to the admin as well as to the log: "the override
      // row is duplicated" and "storage did not answer" are different things to
      // investigate, and an admin looking at a 503 should not have to guess which.
      reason: decision.body?.reason ?? null,
      error: decision.body?.error || "Quota status unavailable", requestId
    });
  }
  safeEvent("quota_admin_status_served", {
    requestId, userId: req.bridgeUser?.id ?? null,
    target: decision.body.userId, aiSource: decision.body.aiSource, quotaApplies: decision.body.quotaApplies
  });
  return res.status(200).json({ success: true, status: "success", ...decision.body, requestId });
}

async function quotaAdminLimitHandler(req, res) {
  const requestId = req.nodeSendRequestId || requestIdentity(req, res);
  const decision = await quotaAdminLimitDecision(req, req.body?.user_id, req.body);
  if (decision.status === 409) {
    safeEvent("quota_admin_limit_refused", {
      requestId, target: decision.body.userId, reason: decision.body.reason, aiSource: decision.body.aiSource
    });
    // The reason is a stable code, not prose: the admin UI explains WHY the limit was
    // not set, and an Own-AI account is told it is not governed by this quota.
    return res.status(409).json({
      success: false, status: "conflict", reason: decision.body.reason,
      aiSource: decision.body.aiSource, error: "This account is not using System AI, so its System AI limit does not apply.",
      requestId
    });
  }
  if (decision.status !== 200) {
    safeEvent("quota_admin_limit_failed", {
      requestId, status: decision.status, reason: String(decision.body?.reason ?? decision.body?.error ?? "failed")
    });
    return res.status(decision.status).json({
      success: false, status: decision.status === 400 ? "invalid_limit" : QUOTA_UNAVAILABLE,
      error: decision.body?.error || "Quota limit could not be saved",
      reason: decision.body?.reason ?? null, requestId
    });
  }
  safeEvent("quota_admin_limit_updated", {
    requestId, userId: req.bridgeUser?.id ?? null, target: decision.body.userId,
    overrideEnabled: decision.body.overrideEnabled, effectiveLimit: decision.body.effectiveLimit
  });
  return res.status(200).json({ success: true, status: "success", ...decision.body, requestId });
}

async function quotaHandler(req, res) {
  const requestId = requestIdentity(req, res);
  if (!NODESEND_QUOTA_URL) {
    return res.status(503).json({
      success: false, available: false, code: "QUOTA_SERVICE_UNAVAILABLE",
      error: "An authoritative quota service is not configured", requestId
    });
  }
  let quotaUrl;
  try {
    quotaUrl = new URL(NODESEND_QUOTA_URL);
    if (quotaUrl.protocol !== "https:" || quotaUrl.username || quotaUrl.password || quotaUrl.hash) {
      throw new Error("Invalid quota URL");
    }
  } catch {
    return res.status(503).json({ success: false, available: false,
      code: "QUOTA_SERVICE_UNAVAILABLE", requestId });
  }
  const started = performance.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), QUOTA_TIMEOUT_MS);
  timer.unref?.();
  const disconnect = () => { if (!res.writableEnded) controller.abort(); };
  res.once("close", disconnect);
  try {
    const headers = { Accept: "application/json" };
    if (NODESEND_QUOTA_BEARER_TOKEN) {
      headers.Authorization = `Bearer ${NODESEND_QUOTA_BEARER_TOKEN}`;
    }
    const upstream = await fetch(quotaUrl.href, { method: "GET", headers, signal: controller.signal });
    if (!upstream.ok) throw new Error("Quota service returned a non-success response");
    const data = await upstream.json();
    if (!data || typeof data !== "object" ||
        typeof data.available !== "boolean" ||
        (data.remaining !== undefined && (!Number.isFinite(data.remaining) || data.remaining < 0)) ||
        (data.limit !== undefined && (!Number.isFinite(data.limit) || data.limit < 0))) {
      throw new Error("Quota response does not meet contract");
    }
    if (data.available === false || data.remaining === 0) {
      res.setHeader("Server-Timing", timeHeader({ relayTotalMs: performance.now() - started }));
      return res.status(429).json({
        success: false, available: false, code: "QUOTA_EXHAUSTED", requestId,
        ...(Number.isFinite(data.remaining) ? { remaining: data.remaining } : {}),
        ...(typeof data.resetAt === "string" ? { resetAt: data.resetAt } : {})
      });
    }
    if (data.remaining === undefined) {
      // A mere 'available' boolean alone is not enough to enforce a numerical
      // limit for every app. Return the availability without inventing balance.
      safeEvent("quota_available_without_balance", { requestId });
    }
    const result = {
      success: true, available: true, source: "configured-authoritative-quota-service",
      requestId,
      ...(Number.isFinite(data.remaining) ? { remaining: data.remaining } : {}),
      ...(Number.isFinite(data.limit) ? { limit: data.limit } : {}),
      ...(typeof data.unit === "string" ? { unit: data.unit } : {}),
      ...(typeof data.resetAt === "string" ? { resetAt: data.resetAt } : {}),
      ...(typeof data.scope === "string" ? { scope: data.scope } : {})
    };
    res.setHeader("Server-Timing", timeHeader({ relayTotalMs: performance.now() - started }));
    safeEvent("quota_checked", { requestId, available: true, elapsedMs: Math.round(performance.now() - started) });
    return res.json(result);
  } catch {
    safeEvent("quota_unavailable", { requestId, elapsedMs: Math.round(performance.now() - started) });
    if (res.destroyed) return;
    return res.status(503).json({
      success: false, available: false, code: "QUOTA_SERVICE_UNAVAILABLE",
      error: "Quota could not be verified", requestId
    });
  } finally {
    clearTimeout(timer);
    res.off("close", disconnect);
  }
}

app.get("/", (req, res) => res.json({
  success: true, service: "NodeSend", version: NODESEND_VERSION,
  endpoints: {
    health: "GET /health", publicKey: "GET /crypto/public-key",
    email: "POST /send", rocketchat: "POST /rocketchat",
    aiModels: "POST /ai/models", aiTest: "POST /ai/test",
    aiChat: "POST /ai/chat", aiQuota: "GET /ai/quota",
    aiQuotaConfig: "GET|PUT /ai/quota/config",
    tricksterBidHealth: "GET /trickster/bid/health",
    tricksterBidSuggest: "POST /trickster/bid/suggest-bid",
    tricksterPlayHealth: "GET /trickster/play/health",
    tricksterPlaySuggest: "POST /trickster/play/suggest-card",
    // The capability reads, listed with the same visibility as the routes above. They are named
    // apart in the comment because they are a different kind of thing: a list of what the engine
    // can do, not a decision, and no table is ever read from here.
    tricksterBidBiddingOptions: "GET /trickster/bid/bidding-options",
    tricksterPlayBiddingCapabilities: "GET /trickster/play/bidding-capabilities",
    // Named so an operator can see the surface exists. No table name appears here or in
    // any response body: the route is described by what it does, not by where it reads.
    invitationValidate: "POST /auth/validate-invitation",
    invitationConsume: "POST /auth/consume-invitation",
    quota: "GET|POST /quota",
    // The player gateway, named as a family rather than route by route: the browser's own transport
    // (`src/api.js`) builds `/auth/…` and `/data/…` under this prefix, so an operator verifying the
    // migration needs to see that the family is served here at all. `GET /health` carries its exact
    // route and table counts.
    playerGateway: "POST /ncb/auth/sign-in/email|sign-up/email|sign-out|change-password, GET /ncb/auth/get-session, GET|POST|PUT|DELETE /ncb/data/{read,create,update,delete}/:table[/:id], GET /ncb/public-data/read/user_codes, GET /ncb/whoami",
    // Named so an operator can see the surface exists. The club routes are unprefixed like every
    // other route here — the browser-side transport strips the `/api` prefix it uses against the
    // local Express server, so the two applications agree on `/clubs/...` and `/me/club/...`.
    clubs: "GET|POST /clubs, PATCH /clubs/:clubId, POST /clubs/:clubId/status",
    clubMembers: "GET /clubs/:clubId/members, POST /clubs/:clubId/members/:userId/status, POST /clubs/:clubId/admins, DELETE /clubs/:clubId/admins/:userId",
    clubCollections: "GET|POST /clubs/:clubId/board-collections, PATCH|DELETE /clubs/collections/:collectionId, POST /clubs/collections/:collectionId/publish|unpublish",
    clubBoards: "GET /clubs/collections/:collectionId/boards, POST /clubs/collections/:collectionId/boards/:boardNumber/start",
    myClub: "GET|POST|DELETE /me/club, GET /me/club/board-collections, GET /clubs/options"
  },
  auth: {
    ai: "BridgeMind Bearer session", aiQuotaConfig: "Bearer session + admin role",
    relay: "x-api-key",
    // Stated plainly, because the difference matters to anyone reading this for security
    // reasons: validation is unauthenticated by necessity (it runs before sign-up) and
    // answers a boolean only; consumption requires the session.
    invitationValidate: "none (pre-registration) — boolean answer only",
    invitationConsume: "BridgeMind Bearer session",
    // The caller's session decides WHO; the dedicated club account decides nothing about the
    // caller and is used only to read and write the club rows. Both halves are required, and a
    // client-supplied role or user id is refused rather than consulted.
    clubs: "BridgeMind Bearer session + server-side club membership (system_admins / club_memberships)"
  },
  trickster: { routes: TRICKSTER_ROUTE_COUNT, auth: "BridgeMind Bearer session", upstreams: tricksterConfiguredState(), timeoutMs: tricksterTimeoutMs(), apiKeyConfigured: Boolean(process.env.TRICKSTER_API_KEY) },
  // Listed apart from `trickster` because the two surfaces differ in the two ways an operator needs to see:
  // this one charges quota, and it demands a second proof beyond the session.
  multiplayer: mpGatewayHealth(),
  quota: quotaLedgerState(),
  // WHICH NCB TRANSPORT IS LIVE, because it is the fact an operator needs before touching the
  // frontend's base URL: under `proxy` a browser bearer still goes to the AWS gateway, under `native`
  // only a sealed handle is accepted at all and nothing is sent there. No URL, no table, no secret.
  ncb: ncbTransportHealth(),
  providers: ["alibaba", "openai"]
}));

app.get("/health", (req, res) => res.json({
  success: true, service: "NodeSend", version: NODESEND_VERSION,
  status: "healthy", encryptionConfigured: isEncryptionConfigured(),
  privateKeySource: PRIVATE_KEY_B64 ? "base64" : PRIVATE_KEY_PEM_RAW ? "pem" : "none",
  plaintextAIKeysAllowed: ALLOW_PLAINTEXT_AI_KEYS,
  rocketchatConfigured: Boolean(ROCKETCHAT_WEBHOOK_URL),
  aiProxyConfigured: true, quotaConfigured: Boolean(NODESEND_QUOTA_URL),
  // Operator visibility for the Trickster gateway: hosts and configuration only,
  // never a key. The two upstream hosts are public by nature; the API key is
  // reported as configured/not configured and is never read out.
  trickster: { routes: TRICKSTER_ROUTE_COUNT, auth: "BridgeMind Bearer session", upstreams: tricksterConfiguredState(), timeoutMs: tricksterTimeoutMs(), apiKeyConfigured: Boolean(process.env.TRICKSTER_API_KEY) },
  // The multiplayer surface is reported separately from the human one precisely because the two differ in
  // the ways that matter to an operator: this one is metered, and it needs a second, server-held proof.
  // `ticketSecretConfigured:false` means the routes exist but refuse everything, which is the intended
  // fail-closed state until a deploy wires the shared secret.
  multiplayer: mpGatewayHealth(),
  // Per-user quota is decided here, on NCB, with the caller's own session bearer. There is
  // no second quota service to report the state of, so this is the real configuration of
  // the authority — including whether the idempotency ledger is durable. `quotaConfigured`
  // above is the unrelated generic server-account /quota adapter.
  //
  // `replicas` is a deployment requirement, not a status: the reservation ledger has no
  // compare-and-swap, so counting is correct for one replica only. Running two of these
  // makes the count wrong — multi-replica quota counting is unsupported.
  ...quotaLedgerFields(),
  quota: quotaLedgerState(),
  // Clubs reports its own state apart from everything else, because its two failure modes look
  // identical from the outside and are not: `configured:false` means the account or the agreed
  // schema has not been supplied (a deployment fact, nothing to page about), while
  // `configured:true, sessionActive:false` means a sign-in is not currently held (a live fact).
  // No credential, email, table name or row ever appears here.
  clubs: clubHealth(clubMount),
  // Tournaments reports the same three facts apart from Clubs, plus one that is specific to it:
  // `membershipBridge` names WHERE the club and super-admin facts come from, so an operator can see that
  // this feature has no second membership rule to configure. Still no credential, email, table name or
  // row content.
  tournaments: tournamentHealth(tournamentMount),
  // The personal library reports the same shape: configured / reason / routes / session flags. The
  // feature's privacy claim is that its routes EXIST and fail closed with names; an operator sees
  // exactly that here, and nothing about whose collections exist.
  personalLibrary: personalHealth(personalMount),
  // Bidding content reports the same three facts, plus the player/service route split — the split IS
  // the privacy claim here ("no browser write path to content"), so an operator can see it without
  // reading the router. Still no table names, no bank contents and no token presence beyond a word.
  biddingPractice: biddingHealth(biddingMount),
  // Game deletion reports the same three facts apart from the others. Deliberately NO table names, ids,
  // or anything about which games exist: /health is unauthenticated on this deployment.
  gameDeletion: gameDeletionHealth(gameDeletionMount),
  /* Which USE rule this process enforces, and whether it has a privileged channel to enforce it with.
     Two booleans and no name, no table and no host: `required` is the half of the row-level-security
     migration that lives in this container, and an operator proving a deploy needs to SEE it land
     rather than infer it from a 503 that only appears when a row goes missing. */
  systemAi: { required: systemAiRequired(), channelConfigured: Boolean(getSystemAi()) },
  // The player gateway reports what an operator actually needs to page on: whether it can mint a
  // session handle at all, and how wide it is allowed to be. Counts and booleans only — no origin,
  // no table name, no key, and never the upstream cookie or a sealed handle.
  // `configured:false` with reason `ncb_session_seal_key_unconfigured` is a deployment fact (every
  // /ncb route then answers 503 rather than minting a forgeable handle), which is why it is reported
  // apart from the live-failure fields above it.
  ncbGateway: ncbMount.health(),
  // Which NCB transport this process dials. `proxy` means browser bearers still go to the AWS gateway
  // (dead) and the frontend must not yet hold sealed handles; `native` means only a sealed handle is
  // accepted and nothing at all is sent to the proxy. The frontend's base URL should be switched to
  // match this value, and this is the field that proves it.
  ncb: ncbTransportHealth(),
  providers: { alibaba: true, openai: true }
}));

// Public RSA key is intentionally accessible without the private x-api-key.
app.get("/crypto/public-key", (req, res) => {
  try {
    const publicKey = crypto.createPublicKey(getNodeSendPrivateKey()).export({
      type: "spki", format: "pem"
    });
    return res.json({
      success: true, algorithm: "RSA-OAEP", hash: "SHA-256", encoding: "PEM-SPKI", publicKey
    });
  } catch {
    return res.status(500).json({ success: false, error: "NodeSend encryption is not configured" });
  }
});

// Existing SMTP contract preserved; AI-key encryption does not affect SMTP.
app.post("/send", requireApiKey, async (req, res) => {
  try {
    const { config, email } = req.body || {};
    if (!config || !email) {
      return res.status(400).json({ success: false, error: "Both config and email are required" });
    }
    const host = String(config.host || "").trim();
    const port = Number(config.port);
    const username = String(config.username || "").trim();
    const password = String(config.password || "");
    const from = String(email.from || "").trim();
    const to = email.to;
    const subject = String(email.subject || "");
    if (!host || !port || !username || !password) {
      return res.status(400).json({ success: false,
        error: "SMTP host, port, username and password are required" });
    }
    if (!from || !to || !subject) {
      return res.status(400).json({ success: false, error: "Email from, to and subject are required" });
    }
    if (!email.text && !email.html) {
      return res.status(400).json({ success: false, error: "Email text or html content is required" });
    }
    const transporter = nodemailer.createTransport({
      host, port, secure: port === 465, auth: { user: username, pass: password }
    });
    await transporter.verify();
    const sent = await transporter.sendMail({
      from, to, cc: email.cc, bcc: email.bcc,
      subject, text: email.text, html: email.html
    });
    return res.json({
      success: true, messageId: sent.messageId,
      accepted: sent.accepted, rejected: sent.rejected
    });
  } catch (error) {
    // Existing SMTP response contract; do not log passwords/config/body.
    console.error("[NodeSend] SMTP request failed", error?.name || "Error");
    return res.status(500).json({ success: false, error: "Email could not be sent" });
  }
});

app.post("/rocketchat", requireApiKey, async (req, res) => {
  if (!ROCKETCHAT_WEBHOOK_URL) {
    return res.status(500).json({ success: false,
      error: "ROCKETCHAT_WEBHOOK_URL is not configured" });
  }
  const { text, channel, username, emoji, avatar, alias, attachments } = req.body || {};
  if (!text) return res.status(400).json({ success: false, error: "text is required" });
  const payload = { text };
  for (const [key, value] of Object.entries({ channel, username, emoji, avatar, alias, attachments })) {
    if (value) payload[key] = value;
  }
  try {
    const upstream = await fetch(ROCKETCHAT_WEBHOOK_URL, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    const raw = await upstream.text();
    let parsed;
    try { parsed = JSON.parse(raw); } catch { parsed = raw; }
    if (!upstream.ok) return res.status(upstream.status).json({
      success: false, error: "Rocket.Chat rejected the request", details: parsed
    });
    return res.json({ success: true, rocketchat: parsed });
  } catch {
    return res.status(500).json({ success: false, error: "Rocket.Chat message could not be sent" });
  }
});

// AI endpoints authenticate the BridgeMind Bearer session and enforce per-user quota
// here, because a static frontend has no trusted server of its own and no secret to
// read quota with. NodeSend now MAKES that decision rather than asking for it: it owns
// the session check, the counting, the idempotency ledger and the admin gate, and the
// quota tables in NCB are the only storage. There is exactly one such authority — a
// second process counting the same tables would count wrong, see GET /health `quota`.
// /send, /rocketchat and the generic /quota adapter keep requireApiKey: they are
// server-to-server surfaces with no BridgeMind session behind them.
app.post("/ai/models", requireBridgeSession, (req, res) => relayAI(req, res, "models"));
app.post("/ai/test", requireBridgeSession, (req, res) => relayAI(req, res, "test"));
app.post("/ai/chat", requireBridgeSession, (req, res) => relayAI(req, res, "chat"));
app.get("/ai/quota", requireBridgeSession, async (req, res) => {
  const requestId = requestIdentity(req, res);
  try {
    const status = await getQuotaStatus(req, res);
    if (status?.error === "quota_service_unavailable" || status?.error === "auth_required") {
      // Fail closed on the read surface too: an unverifiable quota is reported
      // as unavailable rather than as a clean 0 / limit.
      safeEvent("quota_status_unavailable", { requestId, userId: req.bridgeUser?.id, reason: status.error });
      return res.status(status.error === "auth_required" ? 401 : 503).json({ ...status, requestId });
    }
    safeEvent("quota_status_served", { requestId, userId: req.bridgeUser?.id, period: status.period || null });
    return res.json({ ...status, requestId });
  } catch {
    // Logged defensively: a throw inside this catch block would become an unhandled
    // rejection and take the whole relay down, so nothing here assumes the session
    // middleware attached anything.
    safeEvent("quota_status_unavailable", { requestId, userId: req.bridgeUser?.id ?? null, reason: "exception" });
    return res.status(503).json({
      success: false, error: "quota_service_unavailable",
      enabled: true, unlimited: false, used: null, limit: null,
      remaining: null, percentage: null, requestId
    });
  }
});
// Admin quota configuration is a third surface: session-authenticated AND role-gated
// here, then applied straight to the configuration row. An ordinary user gets 403
// before any NCB call is made.
app.get("/ai/quota/config", requireBridgeSession, requireBridgeAdmin, readQuotaConfigHandler);
app.put("/ai/quota/config", requireBridgeSession, requireBridgeAdmin, writeQuotaConfigHandler);
// Per-account quota, administrator-only, and authoritative about the target's AI
// source. The routes sit beside the config pair because they share its guard: session
// first, role second, refusal before any storage call.
app.get("/ai/quota/status", requireBridgeSession, requireBridgeAdmin, quotaAdminStatusHandler);
app.put("/ai/quota/user", requireBridgeSession, requireBridgeAdmin, quotaAdminLimitHandler);
// Invitation codes. Validation runs BEFORE sign-up, so it has no session to guard it and is
// deliberately the only unauthenticated AI-adjacent route here: it answers one boolean and
// nothing else, and it is rate-limited per address in-process. Consumption needs the
// brand-new session, because the account the code is spent on is the one the bearer resolves
// to — a body field never names it.
app.post("/auth/validate-invitation", validateInvitationHandler);
app.post("/auth/consume-invitation", requireBridgeSession, consumeInvitationHandler);
// The caller's OWN provider credentials. Session-guarded, never role-guarded: the whole
// authority of these routes is that the account is the one the bearer resolved to, so there
// is no admin dimension to them and no user_id for a caller to forge.
app.get("/ai/credentials", requireBridgeSession, credentialsListHandler);
app.put("/ai/credentials", requireBridgeSession, credentialsSaveHandler);
app.delete("/ai/credentials", requireBridgeSession, credentialsDeleteHandler);
app.get("/quota", requireApiKey, quotaHandler);
app.post("/quota", requireApiKey, quotaHandler);

// ── TRICKSTER GATEWAY ──────────────────────────────────────────────────────
// BridgeMind's frontend is a STATIC Vite build with no server of its own, and the
// two TRICKSTER services (bidding, card play) send no CORS headers and answer a
// preflight with 405, so a browser page can neither host these routes nor call the
// services directly. These routes are the way in: the health and suggest pairs below,
// plus the two read-only capability reads further down. They are a transport, not a
// player: the incoming JSON body is forwarded unchanged, the upstream status is
// preserved, and the documented response shape is validated before anything is
// handed back. No bid and no card is ever decided here, and nothing falls back to
// the AI when a service is down — a failed decision is returned as a failure so the
// table can show it and let the player retry.
//
// Authentication is the existing BridgeMind Bearer session, the same
// requireBridgeSession that guards /ai/chat. Not BRIDGE_API_KEY: that key is
// browser-visible by design for the server-to-server relay surfaces, and an
// open relay to a third party is exactly what this must not become. The
// authenticated user comes only from the validated session (req.bridgeUser),
// never from a request body.
const TRICKSTER_UPSTREAMS = {
  bid: {
    env: "TRICKSTER_BID_URL", default: "https://bid.bridgemind.app",
    endpoints: { health: "/health", suggest: "/suggest-bid", "bidding-options": "/bidding-options" }
  },
  play: {
    env: "TRICKSTER_PLAY_URL", default: "https://play.bridgemind.app",
    endpoints: { health: "/health", suggest: "/suggest-card", "bidding-capabilities": "/bidding-capabilities" }
  }
};
// The authenticated, read-only capability surface: gateway path -> [service, operation], where
// the operation names the endpoint in TRICKSTER_UPSTREAMS above. It is a closed table, and it is
// the only way a capability target is chosen — there is no URL, path or service a caller can
// supply that this relay will follow. The Bidding service publishes GET /bidding-options (the
// bidding registry's own discovery answer) and the Play service publishes GET
// /bidding-capabilities (the projection of the same registry that tricksterPlay.js is pinned to);
// both are lists of what the engine can do, and neither decides anything, so neither can produce
// a bid, a card or a legality answer at a table.
const TRICKSTER_CAPABILITY_ROUTES = {
  "/trickster/bid/bidding-options": ["bid", "bidding-options"],
  "/trickster/play/bidding-capabilities": ["play", "bidding-capabilities"]
};
const TRICKSTER_CAPABILITY_KEYS = new Set(
  Object.values(TRICKSTER_CAPABILITY_ROUTES).map(([service, operation]) => `${service}:${operation}`)
);
// One place names the size of the surface, so the index route and /health cannot drift apart.
const TRICKSTER_ROUTE_COUNT = 4 + Object.keys(TRICKSTER_CAPABILITY_ROUTES).length;
// The one documented success shape per operation. Anything else is a contract
// change, and it is refused rather than forwarded into a game state.
// A capability payload is the exception, and the exception is spelled here rather than hidden in
// the proxy: the registry is versioned by the service, not by this relay, so NO key set is
// asserted and NOTHING is defaulted. An older payload that publishes no `fundamentals` claim must
// arrive exactly as it was written, because the frontend's fail-safe reads the ABSENCE as
// "withheld" — a relay that filled the field in would turn a missing claim into a granted one and
// open a product gate nobody published. The only requirements are that the answer is a JSON object
// carrying at least one key; an empty object is refused, because a 200 with nothing in it is the
// one answer a caller could mistake for "this registry has no conventions".
const TRICKSTER_CAPABILITY_SHAPE = "capability-pass-through";
const TRICKSTER_RESPONSE_SHAPES = {
  "bid:health": ["status"], "play:health": ["status"],
  "bid:suggest": ["bid"], "play:suggest": ["suit", "rank"],
  "bid:bidding-options": TRICKSTER_CAPABILITY_SHAPE,
  "play:bidding-capabilities": TRICKSTER_CAPABILITY_SHAPE
};
// Read per request, so an operator can repoint a service without a restart.
// https (or loopback for a local test) with no embedded credentials, or the
// route fails closed: a misconfigured URL must not turn into a redirect to
// somewhere unknown with a user's session behind it.
function tricksterBaseUrl(service) {
  const spec = TRICKSTER_UPSTREAMS[service];
  if (!spec) return null;
  const raw = String(process.env[spec.env] || "").trim().replace(/\/+$/, "");
  const base = raw || spec.default;
  let parsed;
  try { parsed = new URL(base); } catch { return null; }
  if (parsed.username || parsed.password) return null;
  if (parsed.protocol !== "https:" && !["localhost", "127.0.0.1"].includes(parsed.hostname)) return null;
  return base;
}
function tricksterTimeoutMs() {
  return boundedInt(process.env.TRICKSTER_TIMEOUT_MS, 15000, 500, 60000);
}
// Server-to-server credentials for the upstream services are reserved, not wired:
// the key exists only here and in one header. It is never read from a request,
// never echoed in a response, and never named by a VITE_* variable anywhere.
function tricksterUpstreamHeaders() {
  const headers = { "Content-Type": "application/json", Accept: "application/json" };
  const key = String(process.env.TRICKSTER_API_KEY || "").trim();
  if (key) headers["x-api-key"] = key;
  return headers;
}
// An upstream internal must not reach a browser: the message is only passed when
// it names a rejected field, and anything that looks like a stack, a file path or
// an exception type is replaced by a stable code.
const TRICKSTER_LEAK_MARKERS = /(stack|exception|traceback|\.cs\b|\.dll|\.py\b|\.java\b|at [A-Za-z_][\w.]*\.[A-Za-z_]\w*|\/var\/|\/app\/|[A-Za-z]:\\\\)/i;
function tricksterSafeError(parsed, status) {
  const message = typeof parsed?.error === "string" ? parsed.error.slice(0, 200) : "";
  if (message && !TRICKSTER_LEAK_MARKERS.test(message)) return message;
  return `trickster_upstream_${Number(status) || 500}`;
}
function tricksterShapeOk(shapeKey, payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return false;
  const expected = TRICKSTER_RESPONSE_SHAPES[shapeKey];
  if (!expected) return false;
  if (expected === TRICKSTER_CAPABILITY_SHAPE) return Object.keys(payload).length > 0;
  const keys = Object.keys(payload).sort();
  if (keys.length !== expected.length || keys.join() !== [...expected].sort().join()) return false;
  if (shapeKey === "bid:suggest") return typeof payload.bid === "string" && payload.bid.length > 0 && payload.bid.length <= 8;
  if (shapeKey === "play:suggest") return Number.isInteger(payload.suit) && Number.isInteger(payload.rank);
  return typeof payload.status === "string" && payload.status.length <= 64;
}
function tricksterConfiguredState() {
  const state = {};
  for (const service of Object.keys(TRICKSTER_UPSTREAMS)) {
    const base = tricksterBaseUrl(service);
    let host = "invalid";
    try { host = base ? new URL(base).host : "invalid"; } catch { /* stays invalid */ }
    state[service] = host;
  }
  return state;
}

// `fetchImpl` is a seam for the deterministic harness; production uses global fetch.
async function proxyTrickster(service, operation, req, res, fetchImpl = globalThis.fetch) {
  const requestId = req.nodeSendRequestId || requestIdentity(req, res);
  const spec = TRICKSTER_UPSTREAMS[service];
  const base = tricksterBaseUrl(service);
  if (!spec || !base) {
    safeEvent("trickster_unconfigured", { requestId, service });
    return res.status(503).json({ error: `${service === "play" ? "TRICKSTER_PLAY_URL" : "TRICKSTER_BID_URL"} is not a valid https URL` });
  }
  const isPost = req.method === "POST";
  const shapeKey = `${service}:${operation}`;
  // Read-only, enforced here and not only on the route list: a capability relay answers GET and
  // nothing else, so registering one on a write verb later cannot turn a discovery read into a
  // call that mutates an upstream service. No body is ever forwarded on this path either.
  if (TRICKSTER_CAPABILITY_KEYS.has(shapeKey) && req.method !== "GET") {
    safeEvent("trickster_read_only_refused", { requestId, service, operation, method: req.method });
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed." });
  }
  let serializedBody;
  if (isPost) {
    if (!req.body || typeof req.body !== "object" || Array.isArray(req.body)) {
      return res.status(400).json({ error: "Request body must be a JSON object." });
    }
    // Forwarded unchanged: no field is added, renamed, defaulted or removed here.
    serializedBody = JSON.stringify(req.body);
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), tricksterTimeoutMs());
  let upstream;
  try {
    upstream = await fetchImpl(base + spec.endpoints[operation], {
      method: req.method,
      headers: tricksterUpstreamHeaders(),
      ...(serializedBody === undefined ? {} : { body: serializedBody }),
      signal: controller.signal
    });
  } catch (error) {
    clearTimeout(timer);
    const timedOut = error?.name === "AbortError" || error?.name === "TimeoutError";
    safeEvent(timedOut ? "trickster_timeout" : "trickster_unreachable", { requestId, service, operation });
    return res.status(timedOut ? 504 : 502).json({ error: timedOut ? "trickster_timeout" : "trickster_unreachable" });
  }
  clearTimeout(timer);

  const text = await upstream.text().catch(() => "");
  let payload = null;
  if (text) {
    try { payload = JSON.parse(text); } catch { payload = undefined; }
  }
  if (payload === undefined) {
    // An HTML error page or a truncated body from whatever sits in front of the
    // service must never be forwarded as if it were a decision.
    safeEvent("trickster_invalid_response", { requestId, service, operation, status: upstream.status });
    return res.status(502).json({ error: "trickster_invalid_response" });
  }
  if (upstream.status !== 200) {
    // The upstream chooses the status; only its message is kept, and only when it
    // is safe. Response shape mirrors the client's documented error contract.
    safeEvent("trickster_upstream_rejected", {
      requestId, service, operation, status: upstream.status,
      // Logged in the same sanitised form the caller sees, so an upstream internal
      // cannot survive in a log line either.
      reason: tricksterSafeError(payload, upstream.status).slice(0, 120)
    });
    return res.status(upstream.status).json({
      error: tricksterSafeError(payload, upstream.status), upstreamStatus: upstream.status
    });
  }
  if (!tricksterShapeOk(shapeKey, payload)) {
    safeEvent("trickster_unexpected_shape", { requestId, service, operation, keys: payload && typeof payload === "object" ? Object.keys(payload).join(",") : typeof payload });
    return res.status(502).json({ error: "trickster_unexpected_shape" });
  }
  safeEvent("trickster_served", { requestId, service, operation, userId: req.bridgeUser?.id ?? null });
  // 200 bodies are the documented shape and nothing else: no requestId, no
  // service metadata, so the caller sees the same body either gateway serves it.
  return res.status(200).json(payload);
}

// A wrong method on a path that exists answers 405 with an Allow header, exactly
// as both upstream services do (measured: GET /suggest-card -> 405 allow=POST),
// instead of falling through to the 404 the SPA catch-all would give.
function tricksterMethodNotAllowed(req, res) {
  res.setHeader("Allow", "POST");
  return res.status(405).json({ error: "Method not allowed." });
}
// The capability mirror of the same rule. These paths publish a list and change nothing, so GET
// is the only verb that exists on them, and every other verb is refused here as well as inside
// `proxyTrickster` — a write never reaches an upstream, and never falls through to the 404 the
// SPA catch-all would give either.
function tricksterCapabilityNotAllowed(req, res) {
  res.setHeader("Allow", "GET");
  return res.status(405).json({ error: "Method not allowed." });
}

app.get("/trickster/bid/health", requireBridgeSession, (req, res) => proxyTrickster("bid", "health", req, res));
app.get("/trickster/play/health", requireBridgeSession, (req, res) => proxyTrickster("play", "health", req, res));
app.post("/trickster/bid/suggest-bid", requireBridgeSession, (req, res) => proxyTrickster("bid", "suggest", req, res));
app.post("/trickster/play/suggest-card", requireBridgeSession, (req, res) => proxyTrickster("play", "suggest", req, res));
app.get("/trickster/bid/suggest-bid", requireBridgeSession, tricksterMethodNotAllowed);
app.get("/trickster/play/suggest-card", requireBridgeSession, tricksterMethodNotAllowed);

// The capability relay. Same session guard as the four routes above — no second auth mechanism,
// no relay key, no body — and the same transport, so the one copy of the upstream contract
// (fixed base from TRICKSTER_UPSTREAMS, the reserved server-side x-api-key, the timeout, the
// sanitised error shapes) governs these reads too. They are unmetered on purpose, exactly like
// the human health and suggest routes: a capability list is not a decision, it spends no
// AI seat and no quota, and nothing on this path dispatches anything.
app.get("/trickster/bid/bidding-options", requireBridgeSession, (req, res) => proxyTrickster("bid", "bidding-options", req, res));
app.get("/trickster/play/bidding-capabilities", requireBridgeSession, (req, res) => proxyTrickster("play", "bidding-capabilities", req, res));
app.post("/trickster/bid/bidding-options", requireBridgeSession, tricksterCapabilityNotAllowed);
app.post("/trickster/play/bidding-capabilities", requireBridgeSession, tricksterCapabilityNotAllowed);
app.put("/trickster/bid/bidding-options", requireBridgeSession, tricksterCapabilityNotAllowed);
app.put("/trickster/play/bidding-capabilities", requireBridgeSession, tricksterCapabilityNotAllowed);
app.patch("/trickster/bid/bidding-options", requireBridgeSession, tricksterCapabilityNotAllowed);
app.patch("/trickster/play/bidding-capabilities", requireBridgeSession, tricksterCapabilityNotAllowed);
app.delete("/trickster/bid/bidding-options", requireBridgeSession, tricksterCapabilityNotAllowed);
app.delete("/trickster/play/bidding-capabilities", requireBridgeSession, tricksterCapabilityNotAllowed);

// ── MULTIPLAYER AI DECISION GATEWAY (metered, dedicated) ───────────────────
// BridgeMind-Live's AI seats need the same two services, but they are NOT the same kind of
// request. On the human routes the session user is asking for advice about their own play, and
// the claim is the charge: `reserveQuotaDecision` increments the counter when it grants, so a
// released claim is a released *unbilled* claim only. Reusing that here would bill a player for a
// Trickster call that timed out, which is exactly what "release reservations on failed upstream
// decisions" forbids. So this gateway keeps the same authority, the same mutex and the same
// ledger primitives, but orders them for a decision the player never asked for: deny, claim,
// dispatch, and charge only once an answer has actually landed.
//
// Nothing here is reachable with a caller-supplied claim of who is entitled. The two proofs are:
//   1. the session bearer, exactly as the human routes require, and
//   2. a seat ticket signed by BridgeMind-Live with a shared server secret, which the browser can
//      never see: Live mints it per decision, in-process, and sends it only server-to-server.
// A forged or replayed ticket buys nothing without a live session for the SAME user id, and a
// stolen session buys nothing without a ticket binding it to a seat at a real table.
const MP_TICKET_HEADER = "x-bm-seat-ticket";
const MP_TICKET_SECRET_ENV = "BRIDGEMIND_MP_TICKET_SECRET";
// A ticket is minted immediately before one upstream call, so a generous ceiling is still short:
// the point is to bound replay, not to accommodate clock drift.
const MP_TICKET_MAX_TTL_MS = 30000;
const MP_VERSION = "v1";
const MP_SEATS = ["North", "East", "South", "West"];
const MP_TABLE_PATTERN = /^[A-Za-z0-9_-]{4,64}$/u;

// Read per request like the Trickster base URLs, so a secret rotation needs no restart. Unset
// means the gateway is not enabled at all: fail closed rather than accept unsigned tickets.
function mpTicketSecret() {
  return String(process.env[MP_TICKET_SECRET_ENV] || "").trim();
}

function mpGatewayState() {
  return {
    routes: 2,
    auth: "BridgeMind Bearer session + Live-signed seat ticket",
    ticketSecretConfigured: Boolean(mpTicketSecret()),
    ticketMaxTtlMs: MP_TICKET_MAX_TTL_MS
  };
}

function mpSafeEqualHex(a, b) {
  const left = Buffer.from(String(a), "utf8");
  const right = Buffer.from(String(b), "utf8");
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

// Returns { ok, claims } or { ok:false, reason } where every reason is a stable code: no reason
// echoes any part of the ticket, because the ticket is a capability.
function verifyMpTicket(raw, sessionUserId, kind) {
  const secret = mpTicketSecret();
  if (!secret) return { ok: false, reason: "mp_gateway_unconfigured" };
  const text = String(raw || "");
  const parts = text.split(".");
  if (parts.length !== 3 || parts[0] !== MP_VERSION) return { ok: false, reason: "mp_ticket_malformed" };
  const payload = parts[1];
  const signature = parts[2];
  if (!payload || !signature || payload.length > 1024 || !/^[0-9a-f]{64}$/.test(signature)) {
    return { ok: false, reason: "mp_ticket_malformed" };
  }
  const expect = crypto.createHmac("sha256", secret).update(`${MP_VERSION}\n${payload}`, "utf8").digest("hex");
  if (!mpSafeEqualHex(signature, expect)) return { ok: false, reason: "mp_ticket_signature" };
  let claims;
  try {
    claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
  } catch {
    return { ok: false, reason: "mp_ticket_malformed" };
  }
  if (!claims || typeof claims !== "object" || Array.isArray(claims)) {
    return { ok: false, reason: "mp_ticket_malformed" };
  }
  // BILLING IDENTITY: the ticket names the table host, and the session must BE that host. Two proofs
  // have to agree, so neither can be supplied by the caller: a ticket replayed under a guest's bearer
  // is refused rather than quietly moved onto someone else's quota, and no body field or header names
  // a payer. The host pays for every AI-controlled seat; a guest is never billed for sitting down or
  // for being the next to act.
  if (String(claims.host ?? "") !== String(sessionUserId)) return { ok: false, reason: "mp_ticket_host_mismatch" };
  if (claims.v !== 1 || claims.kind !== kind) return { ok: false, reason: "mp_ticket_scope" };
  if (!MP_SEATS.includes(claims.seat)) return { ok: false, reason: "mp_ticket_seat" };
  if (typeof claims.table !== "string" || !MP_TABLE_PATTERN.test(claims.table)) {
    return { ok: false, reason: "mp_ticket_table" };
  }
  if (!Number.isInteger(claims.boardNo) || claims.boardNo < 1 || claims.boardNo > 1000) {
    return { ok: false, reason: "mp_ticket_board" };
  }
  if (!Number.isInteger(claims.seq) || claims.seq < 0) return { ok: false, reason: "mp_ticket_seq" };
  if (!Number.isFinite(claims.exp)) return { ok: false, reason: "mp_ticket_exp" };
  const remaining = claims.exp - Date.now();
  if (remaining <= 0) return { ok: false, reason: "mp_ticket_expired" };
  if (remaining > MP_TICKET_MAX_TTL_MS) return { ok: false, reason: "mp_ticket_too_long" };
  return { ok: true, claims };
}

// Derived, never accepted: a client-chosen key could widen or narrow its own dedupe, so the
// ledger identity comes only out of the verified ticket.
function mpDecisionKey(claims) {
  return sanitizeDecisionKey(
    `mp:${claims.table}:${claims.boardNo}:${claims.seq}:${claims.seat}:${claims.kind}`
  );
}

function requireMpSeatTicket(kind) {
  return function mpSeatTicketGuard(req, res, next) {
    const verified = verifyMpTicket(req.get(MP_TICKET_HEADER), req.bridgeUser?.id, kind);
    if (!verified.ok) {
      const status = verified.reason === "mp_gateway_unconfigured" ? 503 : 401;
      safeEvent("mp_ticket_rejected", {
        requestId: req.nodeSendRequestId, service: kind, userId: req.bridgeUser?.id ?? null,
        reason: verified.reason, status
      });
      return res.status(status).json({ error: verified.reason });
    }
    const key = mpDecisionKey(verified.claims);
    if (!key) {
      safeEvent("mp_ticket_rejected", {
        requestId: req.nodeSendRequestId, service: kind, userId: req.bridgeUser?.id ?? null,
        reason: "mp_decision_key_unusable", status: 400
      });
      return res.status(400).json({ error: "mp_decision_key_unusable" });
    }
    // Install the derived key AS the header the one writer already reads, overwriting whatever the caller
    // sent. Doing it here means `decisionKeyValue` inside `reserveQuotaDecision` sees the derived value with
    // no second code path, and a caller-chosen key cannot pre-pay, widen or narrow its own dedupe.
    req.mpDecision = { claims: verified.claims, key };
    if (req.headers) req.headers[DECISION_KEY_HEADER] = key;
    return next();
  };
}

// The multiplayer ledger has NO arithmetic and NO mutex of its own. Every step delegates to
// `reserveQuotaDecision`, the one entry point that already owns the per-user lock, the cap test, the claim
// and the increment, so this gateway cannot grow a second writer that drifts the unit. The three phases ask
// that one function for its three halves.
function mpClaim(req, user) {
  return reserveQuotaDecision(req, user, { multiplayer: true, phase: "claim" });
}

function mpCommit(req, user, hold) {
  return reserveQuotaDecision(req, user, { multiplayer: true, phase: "commit", hold });
}

function mpRelease(req, user, hold) {
  return reserveQuotaDecision(req, user, { multiplayer: true, phase: "release", hold });
}

// The metered decision path. The transport is NOT reimplemented here: `proxyTrickster` is called with a
// recording `res` so the one copy of the upstream contract — body forwarded unchanged, status preserved,
// HTML refused, shape validated before a 200 — also governs this route. `200` is only ever set by that
// function after the response shape passed, which is what makes it safe to treat as "a decision landed".
// Anything else, including a route that never answered at all, releases the claim and charges nothing:
// a seat must never be billed for advice that never arrived.
//
// These routes are async and Express 4 does not catch a rejected handler, so nothing may propagate: an
// escaping error would strand the claim AND leave the socket without an answer. Every exit releases first.
async function mpMeteredTrickster(service, req, res, fetchImpl = globalThis.fetch) {
  const user = req.bridgeUser;
  let claim;
  try {
    claim = await mpClaim(req, user);
  } catch (error) {
    safeEvent("mp_claim_threw", { requestId: req.nodeSendRequestId, service, name: error?.name });
    return res.status(503).json(quotaUnavailable());
  }
  // Status before body: only a 200 whose body says `allowed` is permission to spend an upstream call. A
  // 429, a 409 or a 503 that happens to carry a permissive shape is a refusal either way.
  if (claim.status !== 200 || claim.body?.allowed !== true) {
    safeEvent("mp_denied_before_dispatch", {
      requestId: req.nodeSendRequestId, service, userId: user?.id ?? null,
      status: claim.status, cause: claim.cause ?? null
    });
    const { cause, ...body } = claim.body || {};
    return res.status(claim.status || 503).json(Object.keys(body).length ? body : quotaUnavailable());
  }
  // The hold is issued by the claim phase and never read back from the request. No hold means quota is
  // switched off for this deployment: the decision is still served, and nothing was claimed or billed.
  const handle = claim.hold ?? null;
  const dispatched = { status: 0, payload: undefined };
  // The recorder CAPTURES instead of forwarding, because the answer must not reach the player before the
  // charge settles. `requestIdentity` calls `setHeader` (bridge.js:357), so that is still delegated to the
  // real response — a recorder that omitted it would throw before a single byte reached Trickster.
  const recorder = {
    status(code) { dispatched.status = code; return this; },
    json(payload) { dispatched.payload = payload; return this; },
    setHeader(...args) { return res.setHeader(...args); },
    set(...args) { return res.set(...args); },
    get(name) { return res.get(name); }
  };
  const settle = (status, payload) => res.status(status).json(payload ?? { error: "trickster_unreachable" });
  try {
    await proxyTrickster(service, "suggest", req, recorder, fetchImpl);
  } catch (error) {
    // Nothing landed, so nothing may be billed: the claim is withdrawn and the caller sees the failure.
    let released = false;
    if (handle) released = (await mpRelease(req, user, handle)).claim === "released";
    safeEvent("mp_dispatch_threw", {
      requestId: req.nodeSendRequestId, service, name: error?.name, released
    });
    return settle(502, { error: "trickster_unreachable" });
  }
  if (dispatched.status !== 200) {
    let released = false;
    if (handle) {
      const back = await mpRelease(req, user, handle);
      released = back?.claim === "released";
      // A claim that outlives an unbilled decision must not be quiet: this key answers 409 from now on,
      // so the seat stops visibly instead of being charged twice behind the scenes.
      if (back?.claim === "release_refused") {
        safeEvent("mp_claim_release_refused", {
          requestId: req.nodeSendRequestId, service, cause: back.cause ?? null
        });
      }
    }
    safeEvent("mp_unserved_claim_released", {
      requestId: req.nodeSendRequestId, service, status: dispatched.status, released
    });
    return settle(dispatched.status || 502, dispatched.payload);
  }
  if (!handle) {
    safeEvent("mp_served_unmetered", { requestId: req.nodeSendRequestId, service });
    return settle(200, dispatched.payload);
  }
  let charged;
  try {
    charged = await mpCommit(req, user, handle);
  } catch (error) {
    charged = { status: 503, cause: error?.name };
  }
  if (charged.status !== 200 || charged.body?.allowed !== true) {
    // The answer exists but cannot be billed. Withholding is the fail-closed choice: handing it over would
    // turn a storage outage into a free decision. The claim stays held, which is the limitation named in
    // the report — without a durable reservation table this key cannot be safely retried.
    safeEvent("mp_commit_refused_withheld", {
      requestId: req.nodeSendRequestId, service, status: charged.status ?? 503, cause: charged.cause ?? null
    });
    return res.status(503).json(quotaUnavailable());
  }
  safeEvent("mp_decision_charged", {
    requestId: req.nodeSendRequestId, service, userId: user?.id ?? null,
    reservation: charged.reservation ?? null
  });
  return settle(200, dispatched.payload);
}

app.post("/mp/trickster/bid/suggest", requireBridgeSession, requireMpSeatTicket("bid"),
  (req, res) => mpMeteredTrickster("bid", req, res));
app.post("/mp/trickster/play/suggest", requireBridgeSession, requireMpSeatTicket("play"),
  (req, res) => mpMeteredTrickster("play", req, res));

// The human suggestion routes above are untouched and still unmetered on purpose: there the session user
// is asking for advice about their own play, and the existing claim-is-the-charge ordering is the one
// their quota display and retry behaviour were built against. These two are the multiplayer surface, and
// an operator must be able to see which of the two is armed.
function mpGatewayHealth() {
  return { ...mpGatewayState(), metered: true, decisionKeySource: "verified seat ticket, server-derived" };
}

/* ── CLUBS ────────────────────────────────────────────────────────────────────
 * Mounted UNCONDITIONALLY, before the 404 catch-all, and deliberately so. Registering the routes
 * only once the club account and schema are configured would make an unconfigured deployment answer
 * 404, which reads as "NodeSend has no club feature" — a false statement that sends the browser to
 * "you have no club" and sends an operator looking for a deployment that never happened. With the
 * routes present and no store, every club request is authenticated, validated, and then answered
 * 503 `club_store_unavailable`. Nothing about the missing backend can be mistaken for an empty
 * result set.
 *
 * What this adds to the relay's authority surface is one thing: a second NCB identity, the dedicated
 * club account, used ONLY behind these routes and never for anything else. The caller's identity is
 * still resolved by `resolveSessionUser`, the same function every AI, quota, Trickster and
 * invitation route uses — a forged `user_id` or `role` in a body is refused by these routes'
 * positive field list before it is ever looked at.
 */
const clubMount = buildClubMount({
  env: process.env,
  // THE SAME PER-ADDRESS WINDOW the anonymous invitation route already uses, handed over as a value
  // rather than reached for: `clubs/` must not require this file (the club module is loaded from here,
  // so a require back would see this module's exports before they are assigned). `clubOptions` calls
  // it under its own `club-options:` bucket prefix, so opening the registration form cannot spend an
  // address's invitation-validation allowance, and the limiter stays one mechanism with the tuning
  // variables it already has (INVITATION_RATE_MAX / INVITATION_RATE_WINDOW_MS) — no new knob, and no
  // second throttle to reason about at 3am.
  limits: { publicRateHit: invitationRateHit },
  // The relay's ONE session resolver, adapted to the shape the club router expects. The status is
  // carried through rather than flattened: an unreachable session authority is 503, a bad token is
  // 401, and collapsing the two would make a client discard a valid session on a transient failure.
  authenticate: async (req) => {
    const resolved = await resolveSessionUser(req);
    if (!resolved.ok) return { ok: false, status: resolved.status, code: resolved.code };
    return { ok: true, id: resolved.userId, role: resolved.role };
  }
});
/* ── TOURNAMENTS ──────────────────────────────────────────────────────────────
 * Mounted UNCONDITIONALLY for the reason `clubs/index.js` states: an unconfigured deployment that
 * answers 404 reads as "NodeSend has no tournament feature", so these routes are always present and
 * answer a named 503 until the account, the club schema and the tournament schema are all supplied.
 *
 * What this closes is the defect the routes exist to fix. The three tournament tables used to be in the
 * player gateway's allow-list with write policy `full` (`ncb/gateway.js`), so any signed-in session could
 * create, rewrite or delete ANY tournament row through the generic table relay — which is why `private`
 * and `club` had no server-side meaning. Those tables are now blocked by name there and reachable only
 * through `/tournaments/...`, where identity comes from the validated session and the row's owner, club,
 * visibility and status are read from storage before any decision.
 *
 * `clubMount.account` is handed over so both features share ONE dedicated-account client — one sign-in
 * pool, one session, one cooldown — rather than each holding the same credential twice. The club and
 * super-admin facts come from the club STORE, which `tournaments/index.js` constructs over that client;
 * nothing in `tournaments/` names a club table.
 */
const tournamentMount = buildTournamentMount({
  env: process.env,
  clubAccount: clubMount.account || null,
  // The same adapter shape the club mount is given, and for the same reason: this module never reads a
  // bearer itself, so there is exactly one way any tournament route can learn who is calling, and a
  // session authority that could not be reached stays a 503 rather than becoming a "not signed in".
  authenticate: async (req) => {
    const resolved = await resolveSessionUser(req);
    if (!resolved.ok) return { ok: false, status: resolved.status, code: resolved.code };
    return { ok: true, id: resolved.userId, role: resolved.role };
  }
});
/* THE USE AUTHORITY — who decides which credential a chat is billed against.
 *
 * The caller's RECORDED aiSource, read from `user_settings` through the same resolver the quota path
 * already trusts. `config.aiSource` is never consulted: the field that decides which key the
 * deployment pays with cannot be the one the payer sends.
 *
 * The three states, and they are deliberately different:
 *   • recorded `user` (personal) -> `{ system: false }`. Nothing here reads a system table, so a
 *     personal call costs exactly what it cost before this feature and touches nothing it did not.
 *   • recorded `system` with an AUTHORITATIVE row -> server-side resolution, and the browser's
 *     credentialId / ciphertext / endpoint are not merely ignored, they cannot be reached.
 *   • `system` only as a DEFAULT (no settings row, a duplicated row, or a value this relay does not
 *     recognise — all three arrive as `reason` set) -> `{ system: false }`. That is the legacy
 *     behaviour for an installation that never configured anything, and it is the difference between
 *     serving a deployment and taking it down: refusing here would make every unconfigured account
 *     fail, which is the mistake the first attempt at this change made and 94 quota arms caught.
 *     Defaulting to system is not the same as claiming a System AI credential is configured.
 */
function systemAiUseError(category) {
  // Distinct codes for distinct facts, all 503 so no client discards a valid session over a
  // deployment problem. A single "system AI unavailable" string would make an operator choose
  // between retyping a key, fixing RLS and checking a quota, and only one of those is ever true.
  const CODES = {
    [SYSTEM_AI_CATEGORY.CONFIG_ABSENT]: "system_ai_not_configured",
    [SYSTEM_AI_CATEGORY.CREDENTIAL_REFERENCE_MISSING]: "system_ai_credential_missing",
    [SYSTEM_AI_CATEGORY.CREDENTIAL_ABSENT]: "system_ai_credential_missing",
    [SYSTEM_AI_CATEGORY.CREDENTIAL_VALUE_EMPTY]: "system_ai_credential_empty",
    [SYSTEM_AI_CATEGORY.CREDENTIAL_DECRYPT_FAILED]: "system_ai_credential_decrypt_failed",
    [SYSTEM_AI_CATEGORY.ACCESS_DENIED]: "system_ai_credential_inaccessible",
    [SYSTEM_AI_CATEGORY.STORAGE_UNREACHABLE]: "system_ai_storage_unavailable",
    [SYSTEM_AI_CATEGORY.RESPONSE_UNREADABLE]: "system_ai_storage_unreadable",
    [SYSTEM_AI_CATEGORY.DUPLICATE_ROWS]: "system_ai_configuration_ambiguous",
    config_incomplete: "system_ai_not_configured"
  };
  return { status: 503, code: CODES[category] ?? "system_ai_unavailable" };
}

/* THE ONE AMBIGUITY THIS RELAY CANNOT RESOLVE BY READING, and so must be told about.
 * An empty `system_ai_config` read has two causes, and NCB answers both with HTTP 200 and no rows:
 *   1. the installation never configured System AI;
 *   2. the rows EXIST and are hidden from this account — an ownership or row-level-security change
 *      (which is precisely what `private` on these two tables does to a row stamped to another user).
 * Cause 2 is indistinguishable from cause 1 by any read this process can make, so the difference has
 * to be a declared deployment fact rather than an inference. Left as an inference it is a billing
 * fault, not a cosmetic one: an explicit System AI request that finds no configuration falls through
 * to the caller's own provider key, the request SUCCEEDS, the screen still says System AI, and the
 * deployment pays nothing while the player does.
 *   • `SYSTEM_AI_REQUIRED` unset — the default, and every deployment running today: cause 1 and cause
 *     2 both keep the pre-feature path. Refusing here would take down an installation that never
 *     adopted System AI, which is the mistake the first attempt at this change made and 94 quota arms
 *     caught.
 *   • `SYSTEM_AI_REQUIRED` on: cause 2 is refused with its own code, and no key of the caller's is
 *     ever resolved, reserved or spent on that request.
 * Read at decision time, exactly as `INVITATION_CLAIM_MODE` is, so the rule is observable on
 * `/health` and exercisable without booting a second process.
 */
const systemAiRequired = () => /^(1|true|yes|on)$/i.test(String(process.env.SYSTEM_AI_REQUIRED ?? "").trim());

/* THE ENDPOINT DECISION, made once so TEST and USE cannot drift apart.
 *
 * A System AI call's endpoint comes from storage only — the configuration row, or the credential row
 * it references. It is NEVER completed from the caller's `config.baseUrl`: a blank column falling back
 * to the browser would send the deployment's provider key to a URL the browser chose, which is the one
 * thing the "the endpoint is the server's" rule exists to prevent. A blank endpoint is therefore its
 * own deployment fault, named, rather than a downstream 400 ("Alibaba baseUrl is required") or a
 * misleading 502 ("provider_unreachable") for a network that was never attempted.
 *
 * OpenAI is excluded because it has no per-deployment endpoint here at all: `providerEndpoint` sends
 * every OpenAI call to the server-owned OPENAI_BASE_URL, so a blank column costs it nothing.
 */
function systemAiEndpointDecision(provider, endpoint) {
  const value = String(endpoint ?? "").trim();
  if (String(provider ?? "").toLowerCase() !== "alibaba") return { ok: true, endpoint: value };
  if (!value) {
    return {
      ok: false, status: 503, code: "system_ai_endpoint_missing",
      detail: "The configured System AI scope stores no endpoint, and none was resolved from its credential row. Nothing was sent to any provider and no credential of the caller's was used. Set the endpoint with PUT /ai/system-config { usage, endpoint }."
    };
  }
  if (!isAllowedAlibabaBaseUrl(value)) {
    return {
      ok: false, status: 503, code: "system_ai_endpoint_not_allowed",
      detail: "The stored System AI endpoint is not an allowed Alibaba base URL for this relay. Nothing was sent to it."
    };
  }
  return { ok: true, endpoint: value };
}

async function resolveSystemAiAuthority(req, config) {
  const source = await resolveUserAiSource(req, req.bridgeUser?.id);
  /* WHO MAY LEAVE THE SYSTEM PATH, and it is exactly one case: a stored, literal `user`. Every other
     resolution — a recorded `system`, NO settings row at all, a NULL or unrecognised value, duplicate
     rows, an unreadable settings table, no identity — is System AI, because that is the application's
     own default and not an invention here: Greta's `normalizeAiSource` maps anything that is not
     literally 'user' to 'system', its `isSystemAiUser` treats a missing row as System AI, and its
     settings writer stores the literal 'system'. The shape this replaces returned `system: false` for
     all of them on the strength of `source.reason` merely being SET, which handed a brand-new account
     — one with no settings row yet — the caller's own provider key on a deployment that had just
     mandated System AI, silently and while the quota ledger billed it as System. That divergence is
     the defect this branch closes.

     The legacy degradation survives exactly where it belongs. With `SYSTEM_AI_REQUIRED` unset, a
     missing or ambiguous setting still falls through to the caller's credential, because refusing
     there would break every installation that never adopted System AI — an unconfigured deployment
     must degrade, not refuse. Under the flag, ambiguity resolves toward the SYSTEM configuration and
     any failure to read it is refused with its own named code, never toward a personal key.

     Nothing on this branch is client-supplied: `source` is a storage read of `user_settings.ai_source`
     scoped to the id the SESSION resolved, so a header, a body field or a forged `usage` cannot move
     it. The one thing a caller does choose — the usage scope — is validated below and cannot select
     its way out of this decision. */
  if (source?.aiSource === AI_SOURCE_OWN) return { system: false, reason: null };
  if (source?.reason && !systemAiRequired()) return { system: false, reason: source.reason };
  // Observable, because "the default was applied" is a billing fact an operator must be able to see:
  // this account had no usable recorded choice and was served as System AI anyway. Sanitized sink, id
  // and reason only, and it is the same event shape the legacy branch below already emits.
  if (source?.reason) safeEvent("system_ai_default_applied", { reason: source.reason, userId: req.bridgeUser?.id ?? null });
  const rawUsage = config?.usage;
  const blank = rawUsage === undefined || rawUsage === null || String(rawUsage).trim() === '';
  // A missing usage is the deployment-skew case (the shipped bundle predates the field) and falls
  // back to gameplay; a PRESENT but unusable usage is a client bug and is refused rather than
  // guessed at, because silently picking a scope would bill tutoring against the gameplay model.
  const scope = blank ? 'gameplay' : systemAiUsage(rawUsage);
  if (!scope) return { system: true, error: { status: 400, code: "usage_must_be_gameplay_or_tutor" } };
  const svc = getSystemAi();
  if (!svc) return { system: true, error: { status: 503, code: "system_ai_channel_unavailable" } };
  const resolved = await svc.resolve(scope);
  if (!resolved.ok) {
    /* The one category that is allowed to fall through, and it is not a fallback to personal
       credentials: CONFIG_ABSENT means this deployment has no System AI configuration row at all, so
       there is nothing server-side TO resolve and the caller's own ciphertext is the only thing that
       can work. That is the pre-feature status quo for an installation that never adopted this, not a
       bypass of it — and it is the branch `SYSTEM_AI_REQUIRED` exists to close, because an empty read
       is also exactly what a row-level-security change makes a hidden row look like. See the note
       above `systemAiRequired`.

       Every other failure is a hard refusal, because in those cases the configuration DOES exist and
       is broken — a missing, empty, undecryptable or unreachable credential, a disabled scope, an
       ambiguous pair of rows. Serving the caller's key there would be exactly the silent substitution
       this function exists to prevent: the request would succeed, be billed as System AI, and no log
       would say the configured credential was not used. */
    if (resolved.category === SYSTEM_AI_CATEGORY.CONFIG_ABSENT && !systemAiRequired()) {
      safeEvent("system_ai_use_unconfigured_legacy_path", { usage: scope });
      return { system: false, reason: "unconfigured" };
    }
    if (resolved.category === SYSTEM_AI_CATEGORY.CONFIG_ABSENT) {
      // Its own code, because the two readings of an empty read are NOT collapsed into one answer:
      // this says "this deployment mandates System AI and the configuration is not readable", which
      // an operator acts on by checking row ownership and policy — not by retyping a provider key.
      // No `apiKey` is returned from here by construction, so there is nothing for a callsite to bill.
      return {
        system: true,
        error: {
          status: 503, code: "system_ai_required_config_missing",
          detail: "SYSTEM_AI_REQUIRED is enabled and no configuration row is readable for this usage scope. An empty read and a row hidden by row-level security answer identically, so nothing was resolved and the caller's own credential was NOT used."
        }
      };
    }
    return { system: true, error: systemAiUseError(resolved.category) };
  }
  if (resolved.enabled !== true) return { system: true, error: { status: 503, code: "system_ai_disabled" } };
  const endpoint = systemAiEndpointDecision(resolved.provider, resolved.endpoint);
  if (!endpoint.ok) {
    return { system: true, error: { status: endpoint.status, code: endpoint.code, detail: endpoint.detail } };
  }
  return {
    system: true, scope, apiKey: resolved.apiKey,
    provider: resolved.provider, model: resolved.model, endpoint: endpoint.endpoint,
    /* Server-side only, and it never leaves this process in a response. It is here so a provider
       outcome can be attributed to the credential that produced it: after an administrator rotates
       the key, a failure recorded against the OLD credential id must not keep the new one marked
       unhealthy. `publicStatus` deliberately reports no credential identity to a player, and this
       field does not change that — it is consumed by the in-process health map and nothing else. */
    credentialId: resolved.credentialId ?? null
  };
}

app.use(clubMount.router);
// Registered next to the club mount and for the same reason: these are the only routes that may touch a
// tournament row, and the generic table relay refuses those three tables by name.
app.use(tournamentMount.router);
/* THE PERSONAL LIBRARY MOUNT — the only path allowed to serve the three personal tables, registered
 * HERE, well before `app.use(ncbMount.router)` at the gateway, exactly as §6 of the migration proposal
 * orders it. The design is the tournament family's, and for the reason `1b3759b` measured rather than
 * assumed: vendor row isolation is absent on this deployment, so a private collection stored behind
 * the generic `/ncb/data/*` relay would be readable by every signed-in session. Identity arrives from
 * `resolveSessionUser` — the same resolver every other route in this relay trusts — and each route
 * reads the row's owner from storage before it decides anything. No route in this family accepts an
 * owner id from a request at all, so agent F's gateway finding (a caller stamping `user_id` on create
 * across the `full` tables) has no surface here to reach.
 *
 * An unconfigured deployment answers a named 503 from every route, never a 404 and never an empty
 * list: "the personal backend is not configured" is a fact an operator can act on, while a 404 would
 * read as "the feature does not exist" and an empty list as "you own nothing". The frontend's
 * `createServerPersonalLibraryRepository` mirrors this state with `not_migrated`; both halves of the
 * port fail closed in the same direction. */
const personalMount = buildPersonalMount({
  env: process.env,
  // The dedicated service account, shared with Clubs and Tournaments: one sign-in pool, one cooldown,
  // one place a credential lives. `clubMount.account` is the live client when the club feature is
  // configured; the mount builds its own from the same credential names otherwise and fails closed.
  clubAccount: clubMount.account || null,
  authenticate: async (req) => {
    const resolved = await resolveSessionUser(req);
    if (!resolved.ok) return { ok: false, status: resolved.status, code: resolved.code };
    return { ok: true, id: resolved.userId, role: resolved.role };
  }
});
app.use(personalMount.router);
/* THE BIDDING CONTENT MOUNT — registered HERE, before `app.use(ncbMount.router)`, for the same ordered
 * reason the personal family is: the generic table relay refuses these four tables by name
 * (`ncb/biddingTables.js`), so `/bidding` is the only door. Player routes are reads plus the learner's
 * OWN attempt row; content import, publication, correction and withdrawal are service-token routes and
 * a player session is refused on them (403) rather than tolerated. An unconfigured deployment answers
 * `bidding_store_unavailable` from every route — never a 404, and never an empty library, which would be
 * a claim about the content this relay has not earned the right to make. */
const biddingMount = buildBiddingMount({
  env: process.env,
  clubAccount: clubMount.account || null,
  authenticate: async (req) => {
    const resolved = await resolveSessionUser(req);
    if (!resolved.ok) return { ok: false, status: resolved.status, code: resolved.code };
    return { ok: true, id: resolved.userId, role: resolved.role };
  }
});
app.use(biddingMount.router);
/* SYSTEM ADMIN GAME DELETION — mounted alongside the club mount, for the reason `clubs/index.js` gives:
 * an absent route answers 404, and a 404 reads as "NodeSend has no deletion feature" rather than as a
 * configuration refusal. Mounted and 503-ing tells the administrator the truth.
 *
 * The account client and the authority are the club mount's — one credential pool, one `system_admins`
 * answer, no second rule about who an administrator is. `authenticate` is the same resolver
 * `requireBridgeSession` uses, so this destructive route cannot have a weaker session check than the
 * rest of the relay. */
const gameDeletionMount = buildGameDeletionMount({
  env: process.env,
  clubAccount: clubMount.account || null,
  authenticate: async (req) => {
    const resolved = await resolveSessionUser(req);
    if (!resolved.ok) return { ok: false, status: resolved.status, code: resolved.code };
    return { ok: true, id: resolved.userId, role: resolved.role };
  },
  // Audit on the bridge log: names, counts and a timestamp only. No hand, no card data, no email, and
  // no new table — schema changes are out of scope for this work.
  onAudit: (record) => safeEvent("admin_game_deletion", record)
});
app.use(gameDeletionMount.router);

/* THE SYSTEM AI AUTHORITY.
 *
 * System AI configuration and its provider credential are administrative state, so they are read
 * and written here — on routes that authenticate the caller and then check the Bridge Admin role —
 * and never through the browser-facing table CRUD path. That path was already closed by design
 * (`ncb/gateway.js`: `system_ai_credentials` is excluded from the allow-list outright, and the write
 * policy grades `system_ai_config` read-only); the defect was that the client read the resulting 403
 * as "no credential exists". Closing the table and opening the route are two halves of ONE change,
 * which is why the gateway prohibition is untouched here and must stay untouched.
 *
 * Storage access goes through `clubMount.account`, the same privileged identity the club store and
 * the invitation claim already use, and never through the caller's bearer. That distinction is the
 * whole design: a player session must not be able to read, or to repoint, the key the deployment
 * pays with.
 *
 * NOT A SECURITY CLAIM ABOUT NCB. Both tables are `shared_readwrite` at the vendor, which means an
 * authenticated NCB session that addresses the API directly can read this ciphertext and write over
 * it. Routing the browser away from the tables removes one path; it does not make the table safe,
 * and nothing here should be described as having done so. Closing that gap is an RLS decision the
 * owner makes in NCB, not something this relay can grant itself.
 *
 * `USE` is deliberately NOT changed in this pass. `/ai/chat` still resolves the key the way it did,
 * so gameplay and tutoring keep working exactly as they do today; server-side resolution of the
 * playing path is the remaining piece and is reported as such rather than half-done here.
 */
const {
  createSystemAiCredentials, CATEGORY: SYSTEM_AI_CATEGORY
} = require("./ncb/systemAiCredentials.js");

let systemAiService = null;
function getSystemAi() {
  if (systemAiService) return systemAiService;
  // The privileged channel is optional in the same sense Clubs is: a deployment without it gets a
  // named 503 on these three routes, never a silently unguarded path.
  if (!clubMount.account || clubMount.account.configured !== true) return null;
  try {
    systemAiService = createSystemAiCredentials({
      account: clubMount.account,
      decrypt: decryptProviderApiKey,
      event: safeEvent
    });
  } catch {
    return null;
  }
  return systemAiService;
}

const SYSTEM_AI_USAGES = ["gameplay", "tutor"];
const systemAiUsage = (value) => {
  const usage = String(value ?? "").trim().toLowerCase();
  return SYSTEM_AI_USAGES.includes(usage) ? usage : null;
};

// A storage category is not an HTTP status, and collapsing them is how a policy denial gets reported
// as a missing credential. One table, spelled once.
const SYSTEM_AI_HTTP = {
  [SYSTEM_AI_CATEGORY.ACCESS_DENIED]: 403,
  [SYSTEM_AI_CATEGORY.STORAGE_UNREACHABLE]: 503,
  [SYSTEM_AI_CATEGORY.RESPONSE_UNREADABLE]: 503,
  [SYSTEM_AI_CATEGORY.DUPLICATE_ROWS]: 503,
  [SYSTEM_AI_CATEGORY.WRITE_UNCONFIRMED]: 502,
  [SYSTEM_AI_CATEGORY.WRITE_REFUSED]: 502,
  [SYSTEM_AI_CATEGORY.CONFIG_ABSENT]: 200,
  [SYSTEM_AI_CATEGORY.CREDENTIAL_REFERENCE_MISSING]: 200,
  [SYSTEM_AI_CATEGORY.CREDENTIAL_ABSENT]: 200,
  [SYSTEM_AI_CATEGORY.CREDENTIAL_VALUE_EMPTY]: 200,
  [SYSTEM_AI_CATEGORY.CREDENTIAL_DECRYPT_FAILED]: 200,
  // Client faults stay 400. `nothing_to_update` in particular must never be reportable as success: a
  // tick for a request that changed nothing is how a silent form bug survives a release.
  nothing_to_update: 400,
  bad_usage: 400,
  bad_provider: 400,
  bad_model: 400,
  bad_ciphertext: 400
};

/* THE PLAYER-FACING METADATA ROUTE.
 *
 * Session-guarded, not admin-guarded, because an ordinary player legitimately needs to know whether
 * System AI exists — that is what decides which engine a board shows and whether the model picker has
 * anything to offer. What it must not need is the table. Until now the browser read `system_ai_config`
 * itself through the gateway to find that out, and this route is what replaces the last direct read.
 *
 * It costs one config read and NO credential-table read, and the response carries no credential id,
 * reference, key metadata or endpoint value. Identity comes only from the validated session: there is
 * no user_id field here to forge, and `usage` is validated server-side.
 */
app.get("/ai/system-status", requireBridgeSession, async (req, res) => {
  const requestId = req.nodeSendRequestId || requestIdentity(req, res);
  const usage = systemAiUsage(req.query?.usage ?? "gameplay");
  if (!usage) return res.status(400).json({ success: false, error: "usage_must_be_gameplay_or_tutor", requestId });
  const svc = getSystemAi();
  if (!svc) return systemAiUnavailable(res, requestId);
  try {
    const state = await svc.publicStatus(usage);
    if (!state.ok) {
      return res.status(SYSTEM_AI_HTTP[state.category] ?? 503).json({
        success: false, error: state.category, detail: state.detail ?? "", requestId
      });
    }
    return res.json({
      success: true, usage: state.usage, configured: state.configured, enabled: state.enabled,
      available: state.available, provider: state.provider, model: state.model,
      /* `available` answers a CONFIGURATION question and must keep answering it; this answers a
         different question and is carried beside it rather than folded into it. `state` is
         `not_observed` until this process has actually seen a System call for this exact
         usage+provider+model, so the field can never manufacture a failure that was not reported, and
         it can never be read as a health check that was run — no probe is issued to produce it.
         Nothing here is per-account or personal: the map only ever holds System-credential outcomes,
         so one player cannot learn another account's provider status from this route. */
      providerHealth: systemAiHealthViewFor({
        usage: state.usage, provider: state.provider, model: state.model
      }),
      // One derived value, not the administrator's tuning document: see publicStatus.
      decisionEngine: state.decisionEngine, requestId
    });
  } catch {
    return res.status(502).json({ success: false, error: "system_ai_status_unreadable", requestId });
  }
});

/* The only record this relay keeps of a connection test, and it is in-process on purpose: there is
   no durable column for it and inventing one would be a schema change. So the answer it feeds the
   screen is explicitly per-process — "Configured" is a storage fact, "Connection tested" is not, and
   conflating the two is the bug this split exists to prevent. A container restart clears it, which is
   honest; a stale tick that survives a restart would not be. */
const systemAiTestLedger = new Map();
function systemAiTestStamp(usage) {
  const hit = systemAiTestLedger.get(usage);
  if (!hit) return { status: "not_tested", detail: "no connection test has run in this process" };
  return {
    status: hit.ok ? "tested_success" : "tested_failure", at: hit.at,
    // `category` carries the minted CAUSE name (or a system-AI configuration category), so a screen
    // branches on a cause rather than re-deriving one from a status it was never given.
    category: hit.category, cause: hit.category,
    provider: hit.provider ?? null, model: hit.model ?? null,
    // Only a test that actually reached the provider can say whether retrying helps.
    ...(hit.ok ? {} : { retryable: hit.retryable === true }),
    ...(!hit.ok && hit.resetAt ? { resetAt: hit.resetAt } : {})
  };
}

function systemAiUnavailable(res, requestId) {
  safeEvent("system_ai_channel_unavailable", { requestId });
  return res.status(503).json({
    success: false,
    error: "system_ai_channel_unavailable",
    detail: "The privileged storage channel (the club service account) is not configured on this deployment, so System AI cannot be read or written. Nothing was simulated.",
    requestId
  });
}

// ── READ (metadata only): what the admin screen is allowed to know ──────────
app.get("/ai/system-config", requireBridgeSession, requireBridgeAdmin, async (req, res) => {
  const requestId = req.nodeSendRequestId || requestIdentity(req, res);
  const usage = systemAiUsage(req.query?.usage ?? "gameplay");
  if (!usage) return res.status(400).json({ success: false, error: "usage_must_be_gameplay_or_tutor", requestId });
  const svc = getSystemAi();
  if (!svc) return systemAiUnavailable(res, requestId);
  try {
    const state = await svc.describe(usage);
    if (!state.ok) {
      return res.status(SYSTEM_AI_HTTP[state.category] ?? 502).json({
        success: false, error: state.category, detail: state.detail ?? "", requestId
      });
    }
    return res.json({
      success: true,
      usage,
      // Configured is a storage fact and Connection tested is a different one. The client is not
      // allowed to derive either from the other, so both are always present.
      configured: state.configured === true,
      enabled: state.enabled === true,
      provider: state.provider,
      model: state.model,
      endpointSet: state.endpointSet === true,
      parameterOverrides: state.parameterOverrides ?? null,
      credential: state.credential,
      connectionTest: systemAiTestStamp(usage),
      /* The credential-scoped view, available here and NOT on /ai/system-status. This is the admin
         route, so the scope can include the credential id: it distinguishes "the key currently
         referenced failed" from "a key that has since been replaced failed", which is the difference
         between rotating a credential again and leaving it alone. It reports the last outcome the
         relay actually observed; it is not a probe and running this read sends nothing anywhere. */
      providerHealth: systemAiHealthView({
        usage, provider: state.provider, model: state.model,
        credentialId: state.credential?.id ?? null
      }),
      requestId
    });
  } catch {
    return res.status(502).json({ success: false, error: "system_ai_read_failed", detail: "the System AI state could not be read", requestId });
  }
});

// ── SAVE: configuration plus in-place credential rotation, admin-only ───────
app.put("/ai/system-config", requireBridgeSession, requireBridgeAdmin, async (req, res) => {
  const requestId = req.nodeSendRequestId || requestIdentity(req, res);
  const body = req.body ?? {};
  const usage = systemAiUsage(body.usage);
  if (!usage) return res.status(400).json({ success: false, error: "usage_must_be_gameplay_or_tutor", requestId });
  // Refused explicitly rather than dropped, exactly as the personal-credential route does: a client
  // that sends a raw provider key has misunderstood the contract, and accepting it would hide that.
  if (body.apiKey !== undefined && body.apiKey !== null && String(body.apiKey).trim() !== "") {
    return res.status(400).json({
      success: false, error: "plaintext_provider_keys_are_not_accepted",
      detail: "Send encryptedApiKey, produced with GET /crypto/public-key.", requestId
    });
  }
  if (body.provider !== undefined && !["alibaba", "openai"].includes(String(body.provider).trim().toLowerCase())) {
    return res.status(400).json({ success: false, error: "unsupported_ai_provider", requestId });
  }
  const svc = getSystemAi();
  if (!svc) return systemAiUnavailable(res, requestId);
  try {
    const saved = await svc.save({
      usage,
      // Passed through RAW, not collapsed to a boolean: `enabled` absent has to mean "leave it as it
      // is", and coercing it here would flip System AI off on every save that did not mention it.
      enabled: body.enabled,
      provider: body.provider,
      model: body.model,
      endpoint: body.endpoint,
      parameterOverrides: body.parameterOverrides === undefined ? undefined : JSON.stringify(body.parameterOverrides),
      encryptedApiKey: body.encryptedApiKey
    });
    if (!saved.ok) {
      safeEvent("system_ai_save_refused", { usage, category: saved.category, requestId });
      return res.status(SYSTEM_AI_HTTP[saved.category] ?? 502).json({
        success: false, error: saved.category, detail: saved.detail ?? "",
        credentialRotated: saved.credentialRotated === true,
        configWritten: saved.configWritten !== false ? true : false,
        orphanCleanup: saved.orphanCleanup ?? "not_applicable",
        requestId
      });
    }
    // A save changes what a test would prove, so the previous stamp is dropped instead of being
    // allowed to keep claiming success for a configuration that no longer exists.
    systemAiTestLedger.delete(usage);
    // A saved change invalidates every provider verdict recorded for this usage, including ones keyed
    // on a provider/model/credential that no longer exists. Without this, fixing the thing that
    // failed would leave the screen reporting the old failure against the new configuration.
    clearSystemAiProviderHealth(usage);
    safeEvent("system_ai_saved", { usage, provider: saved.provider, credentialRotated: saved.credentialRotated, requestId });
    return res.json({
      success: true, usage, provider: saved.provider, model: saved.model, enabled: saved.enabled,
      credentialRotated: saved.credentialRotated === true,
      credentialPreserved: saved.credentialPreserved === true,
      connectionTest: systemAiTestStamp(usage), requestId
    });
  } catch {
    return res.status(502).json({ success: false, error: "system_ai_save_failed", requestId });
  }
});

// ── TEST: proves the STORED credential works, and takes nothing from the browser ──
/* One field is accepted: the usage scope. Not a credential id, not a key, not ciphertext. An
   existing saved credential must be tested as it is actually configured — accepting the material
   instead would let a caller prove that SOME key works and read it as proof that the stored one
   does, which is the opposite of what the button is for. */
app.post("/ai/system-credentials/test", requireBridgeSession, requireBridgeAdmin, async (req, res) => {
  const requestId = req.nodeSendRequestId || requestIdentity(req, res);
  const body = req.body ?? {};
  const unexpected = Object.keys(body).filter((key) => key !== "usage");
  if (unexpected.length) {
    return res.status(400).json({
      success: false, error: "client_credential_material_refused",
      detail: `This route takes only { usage }; the credential under test is the one already configured. Unexpected: ${unexpected.join(", ")}`,
      requestId
    });
  }
  const usage = systemAiUsage(body.usage);
  if (!usage) return res.status(400).json({ success: false, error: "usage_must_be_gameplay_or_tutor", requestId });
  const svc = getSystemAi();
  if (!svc) return systemAiUnavailable(res, requestId);

  let resolved = null;
  try {
    resolved = await svc.resolve(usage);
  } catch {
    return res.status(503).json({ success: false, error: SYSTEM_AI_CATEGORY.STORAGE_UNREACHABLE, requestId });
  }
  if (!resolved.ok) {
    systemAiTestLedger.set(usage, { ok: false, at: Date.now(), category: resolved.category });
    safeEvent("system_ai_test_unresolved", { usage, category: resolved.category, requestId });
    return res.status(SYSTEM_AI_HTTP[resolved.category] ?? 502).json({
      success: false, error: resolved.category, detail: resolved.detail ?? "", usage,
      subject: "saved_configuration", connectionTest: systemAiTestStamp(usage), requestId
    });
  }

  /* The same decision the playing path makes, so a Test can never prove a route that USE would not
     take. A blank or disallowed stored endpoint is answered here, BEFORE any provider call: it is a
     deployment fault with a name, not an unreachable network, and the distinction is the difference
     between an operator filling a field and an operator chasing a firewall. */
  const endpointDecision = systemAiEndpointDecision(resolved.provider, resolved.endpoint);
  if (!endpointDecision.ok) {
    systemAiTestLedger.set(usage, { ok: false, at: Date.now(), category: endpointDecision.code });
    safeEvent("system_ai_test_endpoint_unresolved", { usage, code: endpointDecision.code, requestId });
    return res.status(endpointDecision.status).json({
      success: false, error: endpointDecision.code, status: endpointDecision.code,
      detail: endpointDecision.detail, usage,
      subject: "saved_configuration", connectionTest: systemAiTestStamp(usage), requestId
    });
  }

  const lifecycle = requestLifecycle(req, res, requestId);
  try {
    const result = await requestProvider({
      provider: resolved.provider,
      // `baseUrl` is the field the provider layer actually reads; `endpoint` is the storage column
      // name. Passing only the latter left the request with no URL and the call failed as
      // provider_unreachable — the two names are not interchangeable and this is now explicit.
      config: { baseUrl: endpointDecision.endpoint, endpoint: endpointDecision.endpoint },
      resolvedApiKey: resolved.apiKey,
      path: "/chat/completions",
      body: { model: resolved.model, messages: [{ role: "user", content: "Reply only with OK" }] },
      lifecycle,
      requestId
    });
    /* Classified by CAUSE, with the same function the player path uses, so a connection test and a
       real call can never disagree about what a 429 meant. Status-only classification — what this line
       used to do — reported an exhausted monthly token plan as `provider_rate_limited`, which is the
       answer that makes an administrator wait and a player retry. The upstream body is still never
       copied into the response: an administrator needs to know WHICH thing failed, not what the
       provider wrote about it. */
    const failure = classifyResponseFailure(result);
    const category = result.ok ? "ok" : failure.cause;
    systemAiTestLedger.set(usage, {
      ok: result.ok, at: Date.now(), category, provider: resolved.provider, model: resolved.model,
      credentialId: resolved.credentialId ?? null, retryable: failure.retryable, resetAt: failure.resetAt
    });
    recordSystemAiProviderOutcome(
      { usage, provider: resolved.provider, model: resolved.model, credentialId: resolved.credentialId ?? null },
      result.ok ? { ok: true } : failure
    );
    safeEvent("system_ai_test_result", { usage, provider: resolved.provider, status: result.status, category, requestId });
    return res.json({
      success: result.ok,
      category,
      // The cause name, stated explicitly beside the legacy `category` field so an admin screen does
      // not have to re-derive a verdict from a status it was never given.
      cause: category,
      retryable: result.ok ? null : failure.retryable,
      ...(result.ok || !failure.resetAt ? {} : { resetAt: failure.resetAt }),
      provider: resolved.provider,
      model: resolved.model,
      credentialTested: true,
      // Names the subject of the proof, because the distinction is the point: this call tested the
      // configuration the deployment ALREADY HAS, not whatever is sitting unsaved in an
      // administrator's form. A screen that shows "tested" without saying which is inviting the
      // reader to believe a draft was proven.
      subject: "saved_configuration",
      connectionTest: systemAiTestStamp(usage),
      requestId
    });
  } catch (error) {
    /* `provider_unreachable` is reserved for a network that was actually attempted. A throw carrying
       the provider layer's own 400 means the URL was never usable, which the decision above should
       already have caught — so it is reported separately rather than folded into the network answer
       and sent the operator looking at firewalls. */
    const unusableEndpoint = Number(error?.status) === 400;
    const category = unusableEndpoint ? "system_ai_endpoint_unusable" : "provider_unreachable";
    systemAiTestLedger.set(usage, {
      ok: false, at: Date.now(), category,
      provider: resolved.provider ?? null, model: resolved.model ?? null,
      credentialId: resolved.credentialId ?? null,
      retryable: !unusableEndpoint, resetAt: null
    });
    recordSystemAiProviderOutcome(
      { usage, provider: resolved.provider ?? null, model: resolved.model ?? null, credentialId: resolved.credentialId ?? null },
      unusableEndpoint
        ? { cause: PROVIDER_CAUSE.CONFIG_UNSUPPORTED, retryable: false, resetAt: null }
        : { cause: PROVIDER_CAUSE.UNAVAILABLE, retryable: true, resetAt: null }
    );
    safeEvent("system_ai_test_error", { usage, name: error?.name || "Error", category, requestId });
    return res.status(unusableEndpoint ? 503 : 502).json({
      success: false, error: category, status: category, usage,
      cause: category, retryable: !unusableEndpoint,
      subject: "saved_configuration", connectionTest: systemAiTestStamp(usage), requestId
    });
  } finally {
    lifecycle.dispose();
  }
});

/* THE PRIVILEGED INVITATION CLAIM, the reservation store behind it, and the mode that gates them.

   THE RULE THIS IMPLEMENTATION IS BUILT AROUND, stated because it changed twice under pressure and the
   third version is the owner's: a code value may appear in many `user_codes` rows on purpose (ten rows
   carrying `123` is how bulk codes are issued), so single-use is a property of a RECORD, never of the
   shared string. The arbitration is therefore an INSERT into `invitation_reservations` whose
   `code_row_id` column carries a database-enforced UNIQUE constraint. Uniqueness on `code` itself is
   forbidden — it would have broken the feature while looking like it protected it.

   THREE MODES, and only two of them exist:

     reservation          the design above. The store decides who holds each record; the decision is
                          durable, so it survives this container restarting, a second replica starting
                          beside it, and Greta's own self-hosted server running the same claim. A
                          reservation whose record is already spent is never released, and nothing here
                          releases a reservation because it aged.

     atomic-only          the DEFAULT, and the shipped state of production today. There is no claim
                          writer wired at all, so `/ncb/auth/sign-up/email` answers 503
                          `invitation_claim_unavailable` even with the registration lever on and a
                          perfect code, and recovery declines too. Registration stays unavailable
                          rather than being quietly downgraded.

     privileged-rest      RETIRED, on the owner's instruction. It serialized in this process and
                          verified by read-back — which is exactly the combination that must not be
                          the sole protection, because an in-process lock dies with the container and a
                          REST update has no compare-and-set. Setting it now means `atomic-only` and
                          says so at boot; nothing is silently promoted.

   The reservation is created BEFORE the account is created. That ordering was chosen deliberately and
   its cost is stated: if the account creation fails, the record stays held until the same caller
   returns or an operator releases it. The alternative order — which this file had before — never
   strands a record but can spend a code on nobody, and it cannot be made safe without atomicity.

   `INVITATION_RESERVATION_HMAC_KEY` keys the candidate digest of the normalized invitee address. That
   digest is a LOOKUP KEY AND NOTHING MORE: it is never treated as proof that the caller owns the
   account, which is why recovery is authorized by the vendor's own session answer
   (`resolveSessionUser` → the `email` NCB reports) and refuses outright when no verified address is
   present in it. Deliberately NOT `NCB_SESSION_SEAL_KEY`: rotating the seal key would otherwise strand
   every pending reservation, and the two duties have no reason to fail together. */
const RESERVATION_MODES = ["reservation", "atomic-only"];
const INVITATION_CLAIM_MODE = (() => {
  const wanted = String(process.env.INVITATION_CLAIM_MODE || "atomic-only").trim().toLowerCase();
  if (wanted === "privileged-rest") {
    // Reported rather than honoured: a deployment that still carries the retired value must learn that
    // registration did NOT become safe, it became closed.
    return "atomic-only";
  }
  return RESERVATION_MODES.includes(wanted) ? wanted : "atomic-only";
})();

const invitationReservations = INVITATION_CLAIM_MODE === "reservation" ? createInvitationReservations({
  // The club service account's channel, the only privileged NCB identity this relay holds, and the one
  // Clubs already depends on. No database secret is ever read or sent here.
  request: async (spec) => {
    const account = clubMount.account;
    if (!account || account.configured !== true) {
      return { ok: false, reason: account?.reason || "club_account_unconfigured" };
    }
    const sent = await account.request({
      group: "data", path: `${spec.path}`, method: spec.method || "GET",
      ...(spec.query ? { query: spec.query } : {}),
      ...(spec.body === undefined ? {} : { body: spec.body })
    });
    return sent && sent.ok === true
      ? { ok: true, httpStatus: sent.httpStatus ?? 200, body: sent.body ?? null }
      : { ok: false, httpStatus: sent?.httpStatus ?? 0, reason: sent?.reason || "reservation_request_failed", detail: sent?.detail ?? null, body: sent?.body ?? null };
  },
  table: String(process.env.INVITATION_RESERVATION_TABLE || "invitation_reservations").trim() || "invitation_reservations",
  // Bounded retries, because the probe measured a DELETE that failed and then succeeded on a second
  // attempt by primary key. The back-off stays short and the attempt count stays small on purpose:
  // completion sits on the sign-up response path, and a wedged store must produce a visible failure
  // rather than a request that hangs until the browser gives up.
  storeAttempts: boundedInt(process.env.INVITATION_RESERVATION_STORE_ATTEMPTS, 3, 1, 5),
  retryDelayMs: boundedInt(process.env.INVITATION_RESERVATION_RETRY_MS, 200, 0, 2000),
  log: safeEvent
}) : null;

const invitationClaim = INVITATION_CLAIM_MODE === "reservation" ? createInvitationClaim({
  // The same reader the anonymous public route uses, so the claim and the lookup can never disagree
  // about what a record says. Server-side this sees the full row; only the four projected fields ever
  // reach a caller, and only inside the gateway's own public handler.
  readRows: async ({ code }) => {
    const read = await invitationRowRead({ code });
    return read.ok
      ? { ok: true, rows: read.payload?.data ?? [], truncated: read.truncated === true }
      : { ok: false, reason: read.reason };
  },
  // One record, by id, for recovery: the code value is read FROM THE RECORD rather than trusted from
  // a request body, so a retry cannot be steered at an arbitrary row.
  readRecord: async ({ recordId }) => {
    const read = await invitationRowRead({ id: String(recordId) });
    if (!read.ok) return { ok: false, reason: read.reason };
    const rows = Array.isArray(read.payload?.data) ? read.payload.data : [];
    const row = rows.find((r) => String(r?.id) === String(recordId)) || rows[0] || null;
    return { ok: true, row };
  },
  /* WHICH RECORDS THIS ACCOUNT ALREADY OWNS — the recovery path's substitute for a completion flag.
     It is asked only about the account the vendor's own session reported, never about an id supplied
     by a request body, so it cannot be pointed at another player's invitations; and the caller gets
     back a boolean, not these rows. Recovery needs it because `invitation_reservations` has no
     writable status column, so a registration whose bookkeeping row was deleted by hand would
     otherwise be reported to its owner as a failed code. */
  assignedTo: async ({ userId }) => {
    const account = String(userId ?? '').trim();
    if (!account) return { ok: false, reason: 'no_account_id' };
    const read = await invitationRowRead({ registeredUserId: account });
    if (!read.ok) return { ok: false, reason: read.reason };
    const rows = Array.isArray(read.payload?.data) ? read.payload.data : [];
    return { ok: true, rows: rows.filter((r) => String(r?.registered_user_id ?? '').trim() === account) };
  },
  reservations: invitationReservations,
  emailSecret: String(process.env.INVITATION_RESERVATION_HMAC_KEY || "").trim(),
  event: (name, data) => safeEvent(name, data),
  // THE PRIVILEGED WRITE, and the only place in this relay that writes an invitation row. It goes
  // through the club service account — the credential the deployment already holds for Clubs — rather
  // than the caller's session, because the caller is a brand-new account whose authority is exactly
  // what the table must not trust. It writes `registered_user_id` and `used`, and never `user_id`:
  // `user_id` is NCB's session-assigned ownership column, it is dropped on update (measured, code
  // 891), and where it is honoured it MOVES THE ROW to the writer instead of recording the invitee.
  writeRow: async ({ recordId, rowId, userId }) => {
    // `recordId` is what the claim module passes since the pool model arrived (a code can name many
    // records, so "row" is ambiguous); `rowId` is accepted only so an older caller cannot silently
    // write to `undefined`. Both are validated, because writing to a missing id is exactly the silent
    // failure this whole feature was rebuilt to remove.
    const target = recordId ?? rowId;
    if (target === null || target === undefined || target === "") {
      return { ok: false, reason: "no_record_id" };
    }
    const account = clubMount.account;
    if (!account || account.configured !== true) {
      return { ok: false, reason: account?.reason || "claim_channel_unconfigured" };
    }
    const written = await account.request({
      group: "data", path: `update/${USER_CODES_TABLE}/${encodeURIComponent(String(target))}`,
      method: "PUT", body: { used: 1, registered_user_id: String(userId) }
    });
    return written && written.ok === true
      ? { ok: true }
      : { ok: false, reason: written?.reason || "claim_write_failed" };
  },
  event: (name, data) => safeEvent(name, data)
}) : null;

/* The player gateway that replaces the dead Quest/AWS Lambda. Built once, at boot, from the
   environment, exactly like the club mount above it.
   Ordering matters and is not stylistic: these routes are mounted last, after the relay's own
   `cors()` and `express.json()` and after every existing surface, so nothing here can change what
   any AI, quota, Trickster, multiplayer or Clubs route answers to a browser on any origin it accepts
   today. The one exception is deliberate and lives at the top of this file: `createCorsResolver`
   narrows the CORS answer for the /ncb namespace alone, because cors writes its headers before any
   router runs. */
const ncbMount = buildNcbGateway({
  env: process.env,
  log: safeEvent,
  // The one anonymous read the app performs, and the only credential that can serve it natively is
  // the club service account's own session. `user_codes` and nothing else; the projection is inside
  // the gateway, so a column added to that table later cannot leak through here by accident.
  guestRead: async ({ table, code, id }) => {
    if (table !== USER_CODES_TABLE) return { ok: false, reason: "table_not_allowed" };
    const read = await invitationRowRead({ code, id });
    return read.ok ? { ok: true, rows: read.payload?.data ?? [] } : { ok: false, reason: read.reason };
  },
  // So `/ncb/auth/sign-up/email` can require and record an invitation server-side. Without this the
  // gateway refuses to register anyone even when the operator turns the lever on — see the route.
  invitationClaim
});
app.use(ncbMount.router);

app.use((req, res) => res.status(404).json({ success: false, error: "Endpoint not found" }));


if (require.main === module) {
  app.listen(PORT, "0.0.0.0", () => {
    safeEvent("startup", {
      version: NODESEND_VERSION, port: PORT,
      encryptionConfigured: isEncryptionConfigured(),
      privateKeySource: PRIVATE_KEY_B64 ? "base64" : PRIVATE_KEY_PEM_RAW ? "pem" : "none",
      plaintextAIKeysAllowed: ALLOW_PLAINTEXT_AI_KEYS,
      quotaConfigured: Boolean(NODESEND_QUOTA_URL),
      ...quotaLedgerFields(),
      // Printed at boot because "club storage is inert" must be visible to whoever starts the
      // container, not discovered by a player being told they have no club.
      clubs: describeClubStoreState(),
      // Same reasoning as Clubs: a tournament feature that cannot store anything is invisible from the
      // outside unless the container says so when it starts.
      tournaments: describeTournamentStoreState(),
      // The same visibility for the personal library. Its 503 is a designed state the frontend port
      // mirrors (`not_migrated`), and an operator must be able to SEE that at boot rather than infer
      // it from a player being told their library cannot load.
      personalLibrary: describePersonalStoreState(),
      // The bidding content store says the same thing at boot for the same reason, and names the FIRST
      // schema problem rather than a stack trace: an operator who set both BIDDING_NCB_SCHEMA_JSON and
      // BIDDING_NCB_SCHEMA_FILE, or who pointed `columns.owner` at `user_id`, must learn which.
      biddingContent: describeBiddingStoreState(),
      // Printed at boot for the same reason: an administrator whose deletion route cannot reach the
      // store must learn that at startup, not from a 503 on a destructive click.
      gameDeletion: gameDeletionHealth(gameDeletionMount),
      // Which transport the container came up on, said out loud: a deployment that means to be
      // native and forgot the variable looks identical to a working one from the outside, and the
      // first symptom is players being told to sign in forever.
      ncbTransport: NCB_TRANSPORT.transport === 'native'
        ? (NCB_TRANSPORT.reason
          ? `native INCOMPLETE — ${NCB_TRANSPORT.reason}: ${NCB_TRANSPORT.detail}`
          : 'native (sealed player sessions; the AWS proxy is not dialled)')
        : 'proxy (browser bearers go to NCB_PROXY_BASE)',
      // Same reasoning for the player gateway, with one addition that matters more: a missing seal
      // key is silent at runtime (every /ncb route answers 503, which looks like an upstream problem)
      // and is a one-line fix at deploy, so it has to be said out loud when the container starts.
      ncbGateway: ncbMount.configured
        ? `player gateway ACTIVE (${ncbMount.health().routes} routes, stateless sealed sessions)`
        : `player gateway INACTIVE — ${ncbMount.reason}`,
      // Said at boot because it decides whether registration can work at all, and because the
      // difference between "closed", "reserved against the database" and "misconfigured" must be
      // visible to whoever starts the container rather than inferred from a 503.
      invitationClaim: INVITATION_CLAIM_MODE === "reservation"
        ? (invitationReservations
          ? `reservation — atomic single-use on the record id via ${invitationReservations.table}`
          : 'reservation MODE WITH NO STORE — claims will refuse')
        : `atomic-only — no claim writer wired, so /ncb sign-up and recovery answer 503 by design${
            String(process.env.INVITATION_CLAIM_MODE || "").trim().toLowerCase() === "privileged-rest"
              ? " (the retired privileged-rest value was read and NOT honoured)" : ""}`,
      // A reservation mode with no digest key is a deployment that will refuse every recovery, and
      // the reason must not have to be discovered by a player mid-registration.
      invitationReservationKey: INVITATION_CLAIM_MODE === "reservation"
        ? (String(process.env.INVITATION_RESERVATION_HMAC_KEY || "").trim().length >= 32 ? "configured" : "MISSING_OR_TOO_SHORT")
        : "not-applicable"
    });
  });
  // No quota probe at boot, deliberately. Every quota decision is made as the caller, with
  // the caller's own session bearer, so at startup there is no identity to ask with and a
  // probe would require exactly the service credential this architecture refuses to hold.
  // Nothing is reported as "degraded" either: with NCB_PROXY_BASE set the authority is
  // ready, and the first real request proves the storage reachable.
  //
  // What DOES deserve a warning is the ledger. Without AI_QUOTA_RESERVATION_TABLE an
  // idempotency key is remembered in this process only, so a restart inside a retry window
  // can charge one logical decision twice — the deployment asked for that trade-off, so it
  // is stated out loud rather than left as a config comment.
  if (!quotaLedgerDurable) {
    process.emitWarning(
      "NodeSend quota idempotency is process-only: AI_QUOTA_RESERVATION_TABLE is unset, so "
      + "a decision key is remembered in this process and a restart can charge the same "
      + "logical AI decision twice. Set AI_QUOTA_RESERVATION_TABLE to an NCB table with a "
      + "UNIQUE(user_id, period_key, decision_key) index for durable deduplication.",
      "NodeSendQuotaIdempotencyProcessOnly"
    );
  }
}

// Exported to permit local mock-provider/disconnect tests without binding a port.
// The quota authority's own parts are exported so a harness exercises the real storage
// calls, the real mutex, the real key rule and the real view clamps instead of copies —
// and because the ledger must be resettable between scenarios, which no HTTP route can do.
module.exports = {
  app, requestLifecycle, timeHeader, isAllowedAlibabaBaseUrl,
  buildProviderBody, NODESEND_VERSION,
  QUOTA_TABLES, QUOTA_IDEMPOTENCY_MODE, quotaLedgerDurable,
  QUOTA_SINGLE_REPLICA_INVARIANT, quotaLedgerState, quotaLedgerFields,
  DECISION_KEY_HEADER, DECISION_KEY_MAX_LENGTH, sanitizeDecisionKey, decisionKeyValue,
  resolveQuotaLimit, quotaBoundedView, quotaUnavailable,
  quotaStore, withUserLock, userLockCount, resetQuotaProcessLedger, quotaProcessLedgerSize,
  QUOTA_PROCESS_LEDGER_LIMIT, reserveQuotaDecision, getQuotaStatus, reserveAiCall,
  findReservation, claimReservation, releaseReservation,
  quotaConfigReadDecision, quotaConfigWriteDecision,
  // The AI-source authority, exported for the same reason the other predicates are:
  // the harness tests the real lookup, the real cache and the real admin decisions,
  // not a copy of them. `resetAiSourceCache` is the seam that makes cache expiry and
  // in-flight deduplication observable rather than inferred.
  resolveUserAiSource, resetAiSourceCache, aiSourceFromRows, quotaIsApplicableToUser,
  AI_SOURCE_SYSTEM, AI_SOURCE_OWN, AI_SOURCE_CACHE_TTL_MS, AI_SOURCE_FAILURE_CACHE_TTL_MS,
  USER_SETTINGS_TABLE, quotaAdminStatusDecision, quotaAdminLimitDecision,
  quotaNotApplicableView, requestBillingSource, BILLING_SOURCE_HEADER,
  // Invitation codes, exported for the same reason: the harness must exercise the real
  // predicate, the real read-back and the real limiter rather than reimplement them.
  USER_CODES_TABLE, INVITATION_CODE_MAX_LENGTH, INVITATION_RATE_MAX,
  INVITATION_RATE_WINDOW_MS, normalizeInvitationCode, invitationRateHit,
  validateInvitationDecision, consumeInvitationDecision, ncbPublicRead,
  resetInvitationRateBuckets, invitationBucketCount,
  // Per-user credentials, exported for the same reason: the harness must exercise the real
  // ownership filter and the real metadata projection, not a copy of either.
  AI_CREDENTIALS_TABLE, AI_CREDENTIAL_USAGE_SCOPES, normalizeUsageScope,
  credentialMetadata, listOwnCredentialsDecision, saveOwnCredentialDecision,
  deleteOwnCredentialDecision, resolveStoredCredential, resolveRequestApiKey,
  encryptProviderApiKeyLocal, storedValueIsCiphertext, buildNcbPublicUrl,
  // The rotation contract, exported so the gate drives the REAL classifier and the REAL ring rather
  // than a copy of either. `classifyStoredCredential` is the decision that keeps an unreadable
  // ciphertext from being rewritten as if it were plaintext; a harness that reimplemented it would
  // pass while the shipped one stayed wrong, which is precisely the bug this closes.
  classifyStoredCredential, credentialKeyRing, CRED_UNKNOWN_KEY,
  // The Trickster gateway's own rules, exported so the harness can test the real
  // predicates instead of a copy of them. The routes themselves are exercised over
  // HTTP through `app`, which is what proves the session guard is attached.
  TRICKSTER_UPSTREAMS, TRICKSTER_RESPONSE_SHAPES, tricksterBaseUrl, tricksterTimeoutMs,
  tricksterUpstreamHeaders, tricksterSafeError, tricksterShapeOk, tricksterConfiguredState,
  // The capability surface and the transport it rides, exported for the same reason: the gate must
  // assert the REAL fixed route table, the REAL read-only rule inside the relay and the REAL
  // pass-through shape decision, not copies that could drift from what ships.
  TRICKSTER_CAPABILITY_ROUTES, TRICKSTER_CAPABILITY_SHAPE, TRICKSTER_ROUTE_COUNT, proxyTrickster,
  // The multiplayer gateway's own rules, exported for the same reason: the harness must reject a forged
  // ticket with the REAL verifier rather than a copy that could drift from it.
  MP_TICKET_HEADER, MP_TICKET_SECRET_ENV, MP_TICKET_MAX_TTL_MS, MP_VERSION, MP_SEATS,
  mpTicketSecret, mpGatewayState, mpGatewayHealth, verifyMpTicket, mpDecisionKey, requireMpSeatTicket,
  mpClaim, mpCommit, mpRelease, mpMeteredTrickster,
  isBridgeAdminRole,
  // Clubs: exported for the same reason every other predicate here is. The harness must exercise the
  // REAL authority decision, the REAL storage adapter and the REAL mounted router — not a copy that
  // could drift from what actually ships. `clubMount` is the live instance these routes serve.
  buildClubMount, describeClubStoreState, clubHealth, clubMount,
  clubAuthorize: require("./clubs/clubAuthorization.js").authorizeClubOperation,
  clubValidateShape: require("./clubs/clubAuthorization.js").validateRequestShape,
  clubValidateInput: require("./clubs/clubAuthorization.js").validateClubInput,
  clubRoutes: require("./clubs/clubAuthorization.js").CLUB_ROUTES,
  clubBoardValidate: require("./clubs/clubBoardValidator.js").validateBoardSubmission,
  clubBoardValidateOne: require("./clubs/clubBoardValidator.js").validateBoardRecord,
  clubAccountConfig: require("./clubs/ncbAccountClient.js").readClubAccountConfig,
  clubSchemaConfig: require("./clubs/clubSchema.js").readClubSchemaConfig,
  createClubNcbStore: require("./clubs/clubNcbStore.js").createClubNcbStore,
  createNcbAccountClient: require("./clubs/ncbAccountClient.js").createNcbAccountClient,
  // Tournaments: exported as the LIVE instance and the SHIPPED rules for the same reason Clubs is. The
  // gate must exercise the router these routes actually serve, the authority decision the relay actually
  // makes, and the schema reader the mount actually consults — not a copy that could drift from either
  // repo. `tournamentMount` is what `app.use` registered.
  buildTournamentMount, describeTournamentStoreState, tournamentHealth, tournamentMount,
  buildPersonalMount, describePersonalStoreState, personalHealth, personalMount,
  // Bidding content, exported on the same footing: the gate exercises the LIVE mount and the shipped
  // rules — the schema reader the mount consults, the store adapter the routes call, the selection
  // module that decides a page, and the service that is the only content writer.
  buildBiddingMount, describeBiddingStoreState, biddingHealth, biddingMount,
  biddingSchemaConfig: require("./bidding/biddingSchema.js").readBiddingSchemaConfig,
  biddingBodyFields: require("./bidding/biddingAuthorization.js").BIDDING_BODY_FIELDS,
  biddingRoutes: require("./bidding/biddingAuthorization.js").BIDDING_ROUTES,
  // Game deletion, exported on the same footing as every other rule here: the gate must exercise the
  // router this process actually serves and the rules the route actually applies — not a copy.
  buildGameDeletionMount, gameDeletionHealth, gameDeletionMount,
  gameDeletionRules: require("./games/gameDeletion.js"),
  gameDeletionStore: require("./games/gameDeletionStore.js"),
  tournamentAuthorize: require("./tournaments/tournamentAuthorization.js").authorizeTournamentOperation,
  tournamentAccessRule: require("./tournaments/tournamentAuthorization.js").resolveTournamentAccess,
  tournamentListScopeRule: require("./tournaments/tournamentAuthorization.js").tournamentListScope,
  tournamentCreateRule: require("./tournaments/tournamentAuthorization.js").authorizeTournamentCreate,
  tournamentVisibilityRule: require("./tournaments/tournamentAuthorization.js").authorizeVisibilityTarget,
  // The administrative preview rule (owner decision item 3, 2026-12-03), exported on the same footing as
  // the other four predicates: the gate measures the decision the route actually applies, and the
  // differential in section 17 compares THIS against the client contract's own copy.
  tournamentPreviewRule: require("./tournaments/tournamentAuthorization.js").authorizeTournamentPreview,
  tournamentPreviewEffects: require("./tournaments/tournamentAuthorization.js").TOURNAMENT_PREVIEW_EFFECTS,
  tournamentStoreMethodFor: require("./tournaments/tournamentAuthorization.js").TOURNAMENT_STORE_METHOD_FOR,
  tournamentValidateShape: require("./tournaments/tournamentAuthorization.js").validateTournamentRequestShape,
  tournamentValidateInput: require("./tournaments/tournamentAuthorization.js").validateTournamentInput,
  tournamentBodyFields: require("./tournaments/tournamentAuthorization.js").TOURNAMENT_BODY_FIELDS,
  tournamentRoutes: require("./tournaments/tournamentAuthorization.js").TOURNAMENT_ROUTES,
  tournamentStoreErrorStatus: require("./tournaments/tournamentAuthorization.js").TOURNAMENT_STORE_ERROR_STATUS,
  tournamentRefusalCopy: require("./tournaments/tournamentAuthorization.js").TOURNAMENT_REFUSAL_COPY,
  tournamentSchemaConfig: require("./tournaments/tournamentSchema.js").readTournamentSchemaConfig,
  createTournamentNcbStore: require("./tournaments/tournamentNcbStore.js").createTournamentNcbStore,
  // The player gateway: the live mount these routes serve, the builder the gate reboots with a
  // different environment, and the two primitives whose rules the gate has to be tested against
  // rather than re-implemented. Exported for the same reason every other predicate here is — the
  // harness must exercise what actually ships, not a copy of it.
  ncbMount, buildNcbGateway,
  ncbSeal: require("./ncb/sessionSeal.js").createSessionSeal,
  ncbNativeClient: require("./ncb/nativeClient.js").createNcbNativeClient,
  // The upstream-refusal status table, exported so the gate asserts the mapping the relay actually
  // uses rather than a copy of it that could drift.
  ncbAuthUpstreamStatus: require("./ncb/gateway.js").authUpstreamStatus,
  // The error contract as shipped data, so a gate asserts the vocabulary the relay actually answers
  // with instead of a transcription of it that could drift.
  ncbAuthErrorContract: require("./ncb/gateway.js").AUTH_ERROR_CONTRACT,
  ncbAuthBucketContract: require("./ncb/gateway.js").AUTH_BUCKET_CONTRACT,
  ncbInvitationRefusalContract: require("./ncb/gateway.js").INVITATION_REFUSAL_CONTRACT,
  extractUpstreamAuthCode: require("./ncb/gateway.js").extractUpstreamAuthCode,
  // The authority that turns a sealed handle into a proven NCB identity, and the transport decision
  // that decides whether it is consulted at all. Exported because the gates must assert the SHIPPED
  // behaviour — a harness that rebuilt either of these locally would be testing a copy.
  ncbSessionAuthority: require("./ncb/sessionAuthority.js").createNcbSessionAuthority,
  // The privileged invitation claim, exported as the LIVE instance rather than a builder: the gate
  // has to exercise the same object with the same reader and writer the routes use, because a
  // harness that rebuilt it locally would be testing a copy of the wiring, not the wiring.
  invitationClaim, createInvitationClaim, invitationReservations, createInvitationReservations,
  ncbTransportHealth, ncbNativeTransport: NCB_TRANSPORT,
  ncbGatewayTables: require("./ncb/gateway.js").DEFAULT_TABLES,
  ncbGatewayClubTables: require("./ncb/gateway.js").NEVER_THROUGH_THE_GATEWAY,
  // The CORS contract as shipped data, for the same reason every other table here is exported: a gate
  // that re-typed the credentialed path list would keep passing after the route it describes was renamed
  // or widened — which is how this defect reached production while every /ncb route was already correct.
  corsContractForGate: {
    credentialedBridgePaths: require("./ncb/gateway.js").CREDENTIALED_BRIDGE_PATHS,
    credentialedBridgeNamespaces: require("./ncb/gateway.js").CREDENTIALED_BRIDGE_NAMESPACES,
    isCredentialed: require("./ncb/gateway.js").isCredentialedCorsPath
  }
};
