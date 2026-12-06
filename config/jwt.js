import "dotenv/config";
import jwt from "jsonwebtoken";
import { getJwksKey, isJwksEnabled } from "../utils/jwks.js";

function getRequiredAnyEnv(...names) {
  for (const name of names) {
    const value = process.env[name];
    if (value && String(value).trim()) return String(value).trim();
  }
  throw new Error(`${names.join(" or ")} environment variable is required`);
}

function resolveJwtPublicKey() {
  const raw = process.env.JWT_PUBLIC_KEY;
  if (!raw || !String(raw).trim()) return null;
  const trimmed = String(raw).trim();
  const pem = trimmed.startsWith("-----") ? trimmed : Buffer.from(trimmed, "base64").toString("utf8");
  return pem.includes("\n") ? pem : pem.replace(/\\n/g, "\n");
}

const JWT_PUBLIC_KEY = resolveJwtPublicKey();

const JWT_HS_SECRET = (() => {
  const s = process.env.JWT_SECRET || process.env.JWT_ACCESS_SECRET;
  if (s && String(s).trim()) return String(s).trim();
  if (!JWT_PUBLIC_KEY) {
    throw new Error("JWT_SECRET or JWT_ACCESS_SECRET environment variable is required");
  }
  return null;
})();

export const JWT_ISSUER = getRequiredAnyEnv("JWT_ISSUER");
export const JWT_AUDIENCE = getRequiredAnyEnv("JWT_AUDIENCE");

export function verifyAccessToken(token) {
  const opts = { issuer: JWT_ISSUER, audience: JWT_AUDIENCE };
  if (JWT_PUBLIC_KEY) {
    try {
      return jwt.verify(token, JWT_PUBLIC_KEY, { ...opts, algorithms: ["RS256"] });
    } catch (err) {
      if (err?.name === "TokenExpiredError" || err?.name === "NotBeforeError" || !JWT_HS_SECRET) {
        throw err;
      }
    }
  }
  if (!JWT_HS_SECRET) {
    const err = new Error("No verification key configured");
    err.name = "JsonWebTokenError";
    throw err;
  }
  return jwt.verify(token, JWT_HS_SECRET, { ...opts, algorithms: ["HS256"] });
}

function extractKid(token) {
  try {
    const header = JSON.parse(Buffer.from(String(token).split(".")[0], "base64url").toString("utf8"));
    return header?.kid;
  } catch {
    return undefined;
  }
}

export async function verifyAccessTokenAsync(token) {
  if (isJwksEnabled()) {
    const kid = extractKid(token);
    if (kid) {
      const key = await getJwksKey(kid);
      if (key) {
        return jwt.verify(token, key, {
          issuer: JWT_ISSUER,
          audience: JWT_AUDIENCE,
          algorithms: ["RS256"],
        });
      }
    }
  }
  return verifyAccessToken(token);
}
