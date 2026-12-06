import crypto from "crypto";
import { config } from "../config/index.js";

function normalizePath(pathValue = "") {
  const value = String(pathValue || "").trim();
  if (!value) return "/";
  return value.startsWith("/") ? value : `/${value}`;
}

export function createGatewaySignature({
  method = "GET",
  path = "/",
  tenantId = "",
  requestId = "",
  secret,
  algorithm = config.gateway?.hmacAlgorithm || "sha256",
} = {}) {
  if (!secret) return null;

  const timestamp = Date.now().toString();
  const payload = [
    String(method || "GET").toUpperCase(),
    normalizePath(path),
    String(tenantId || ""),
    String(requestId || ""),
    timestamp,
  ].join("|");

  const hmac = crypto.createHmac(algorithm, secret).update(payload).digest("hex");
  return { hmac, timestamp };
}

export function addGatewaySignatureHeaders(
  headers = {},
  { method = "GET", path = "/", tenantId = "", requestId = "", secret, algorithm } = {},
) {
  const signature = createGatewaySignature({ method, path, tenantId, requestId, secret, algorithm });
  if (!signature) return headers;
  return {
    ...headers,
    "X-Gateway-HMAC": signature.hmac,
    "X-Gateway-Timestamp": signature.timestamp,
  };
}

export function createFileServiceHmac({
  userId = "anonymous",
  userEmail = "",
  userRole = "anonymous",
  secret,
} = {}) {
  if (!secret) return null;
  const payload = `${String(userId)}:${String(userEmail)}:${String(userRole)}`;
  return crypto.createHmac("sha256", secret).update(payload).digest("hex");
}
