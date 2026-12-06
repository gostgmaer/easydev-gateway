import { config } from "../config/index.js";

const resolvedTenantIds = new Map();

export async function resolveTenantId(ref) {
  const key = String(ref || "").trim();
  if (!key) return null;
  if (resolvedTenantIds.has(key)) return resolvedTenantIds.get(key);

  const uuidRegex = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  if (uuidRegex.test(key)) {
    resolvedTenantIds.set(key, key);
    return key;
  }

  const iamBase = config.iam?.serviceUrl;
  if (!iamBase) return null;

  const response = await fetch(
    `${iamBase}/api/v1/iam/tenants/resolve/public?ref=${encodeURIComponent(key)}`,
    { method: "GET", signal: AbortSignal.timeout(8000) },
  );
  if (!response.ok) return null;

  const body = await response.json().catch(() => ({}));
  const payload = body?.data ?? body;
  const tenantId = payload?.internalId || payload?.id || null;
  if (tenantId) resolvedTenantIds.set(key, tenantId);
  return tenantId;
}
