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

export function isIntrospectionEnabled() {
  return introspectUrl !== null;
}

export async function getSessionContext(sessionId) {
  if (!introspectUrl || !sessionId) return null;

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
    return null;
  }
}

function remember(sessionId, context, now) {
  if (cache.size >= CACHE_PRUNE_THRESHOLD) {
    for (const [key, value] of cache) {
      if (now - value.checkedAt >= cacheTtlMs) cache.delete(key);
    }
  }
  cache.set(sessionId, { context, checkedAt: now });
}
