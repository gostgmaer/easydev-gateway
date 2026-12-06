import { createPublicKey } from "crypto";
import { config } from "../config/index.js";
import logger from "./logger.js";

const jwksUri = config.iam.jwksUri || "";
const MIN_REFRESH_MS = 30_000;
const keys = new Map();
let lastFetch = 0;
let inFlight = null;

export function isJwksEnabled() {
  return !!jwksUri;
}

async function refresh() {
  if (inFlight) return inFlight;
  if (Date.now() - lastFetch < MIN_REFRESH_MS) return;

  inFlight = (async () => {
    try {
      const res = await fetch(jwksUri, { signal: AbortSignal.timeout(5000) });
      if (!res.ok) {
        logger.warn(`JWKS fetch failed (${res.status}) from ${jwksUri}`);
        return;
      }
      const body = await res.json();
      for (const jwk of body?.data?.keys ?? body?.keys ?? []) {
        if (!jwk.kid) continue;
        try {
          keys.set(jwk.kid, createPublicKey({ key: jwk, format: "jwk" }));
        } catch (err) {
          logger.warn(`Skipping unparseable JWK (kid=${jwk.kid}): ${err.message}`);
        }
      }
      lastFetch = Date.now();
    } catch (err) {
      logger.warn(`JWKS fetch error from ${jwksUri}: ${err.message}`);
    } finally {
      inFlight = null;
    }
  })();
  return inFlight;
}

export async function getJwksKey(kid) {
  if (!kid || !isJwksEnabled()) return null;
  const cached = keys.get(kid);
  if (cached) return cached;
  await refresh();
  return keys.get(kid) ?? null;
}
