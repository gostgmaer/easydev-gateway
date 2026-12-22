import axios from "axios";
import { config } from "../config/index.js";
import logger from "./logger.js";

const apiKey = config.iam.introspectionApiKey;
const cacheTtlMs = config.iam.introspectionCacheTtlMs;
const introspectUrl = apiKey
  ? `${config.iam.serviceUrl.replace(/\/+$/, "")}/api/v1/iam/auth/introspect`
  : null;

const cache = new Map();
const CACHE_PRUNE_THRESHOLD = 5000;
const STALE_GRACE_MS = 10 * 60 * 1000;

export function isIntrospectionEnabled() {
  return introspectUrl !== null;
}

/**
 * Returns the live session context, `null` when IAM says the session is revoked or expired, or
 * `{ unavailable: true }` when IAM could not be reached. Callers must keep the last two apart: only an
 * outage may fail open, otherwise a signed-out token keeps working until it expires.
 */
export async function getSessionContext(sessionId) {
  if (!introspectUrl || !sessionId) return { unavailable: true };

  const now = Date.now();
  const cached = cache.get(sessionId);
  if (cached && now - cached.checkedAt < cacheTtlMs) {
    return cached.context;
  }

  try {
    const res = await axios.post(
      introspectUrl,
      { sessionId },
      { headers: { "x-api-key": apiKey }, timeout: 5000 },
    );
    const data = res.data?.data ?? res.data;
    if (data?.active === true) {
      remember(sessionId, data, now);
      return data;
    }
    remember(sessionId, null, now);
    return null;
  } catch (err) {
    logger.warn(`Session context fetch failed for ${sessionId}: ${err.message}`);
    // Keep serving a session we recently confirmed through a short IAM outage, with its real permissions.
    if (cached?.context && now - cached.checkedAt < STALE_GRACE_MS) return cached.context;
    return { unavailable: true };
  }
}

/** Marks a session as signed out here at once, instead of waiting for the cache entry to expire. */
export function markSessionRevoked(sessionId) {
  if (sessionId) remember(sessionId, null, Date.now());
}

function remember(sessionId, context, now) {
  if (cache.size >= CACHE_PRUNE_THRESHOLD) {
    for (const [key, value] of cache) {
      if (now - value.checkedAt >= cacheTtlMs) cache.delete(key);
    }
  }
  cache.set(sessionId, { context, checkedAt: now });
}
