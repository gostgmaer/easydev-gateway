import dotenv from "dotenv";

dotenv.config();

function resolveServiceOrigin(rawUrl, fallback = "", envName = "") {
  if (!rawUrl && !fallback) {
    const msg = envName
      ? `${envName} environment variable is required`
      : "Service URL is required";
    throw new Error(msg);
  }
  const candidate = String(rawUrl || fallback || "").trim();
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(candidate)
    ? candidate
    : `http://${candidate}`;
  const parsed = new URL(withScheme);
  return `${parsed.protocol}//${parsed.host}`;
}

function getRequiredEnv(name) {
  const value = process.env[name];
  if (!value || !String(value).trim()) {
    throw new Error(`${name} environment variable is required`);
  }
  return String(value).trim();
}

function getFirstDefinedEnv(...names) {
  for (const name of names) {
    const value = process.env[name];
    if (value && String(value).trim()) return String(value).trim();
  }
  return "";
}

const authServiceOrigin = resolveServiceOrigin(
  process.env.AUTH_SERVICE_URL || process.env.IAM_SERVICE_URL,
  "",
  "AUTH_SERVICE_URL",
);

export const config = {
  tenantRef: getRequiredEnv("TENANT"),
  app: {
    nodeEnv: process.env.NODE_ENV || "development",
    name: process.env.APP_NAME || "EasyDev Gateway",
    port: process.env.PORT ? parseInt(process.env.PORT, 10) : 3000,
    frontendUrl: getFirstDefinedEnv("FRONTEND_URL") || "http://localhost:3002",
    corsOrigins: (process.env.CORS_ORIGINS || "http://localhost:3000,http://localhost:3002")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
    version: process.env.NPM_PACKAGE_VERSION || "1.0.0",
    cookieDomain: process.env.COOKIE_DOMAIN || undefined,
  },
  gateway: {
    hmacSecret: getFirstDefinedEnv("GATEWAY_HMAC_SECRET", "FILE_UPLOAD_HMAC_SECRET", "FILE_UPLOAD_SERVICE_API_KEY"),
    hmacAlgorithm: process.env.GATEWAY_HMAC_ALGORITHM || "sha256",
  },
  auth: {
    serviceUrl: authServiceOrigin,
  },
  iam: {
    serviceUrl: authServiceOrigin,
    jwksUri: process.env.IAM_JWKS_URI || `${authServiceOrigin}/api/v1/iam/.well-known/jwks.json`,
    introspectionApiKey: process.env.IAM_INTROSPECTION_API_KEY || "",
    introspectionCacheTtlMs: Number(process.env.IAM_INTROSPECTION_CACHE_TTL_MS || 30000),
    introspectionFailOpen: String(process.env.IAM_INTROSPECTION_FAIL_OPEN ?? "true") !== "false",
  },
  lead: {
    serviceUrl: getRequiredEnv("LEAD_SERVICE_URL"),
  },
  fileUpload: {
    serviceUrl: resolveServiceOrigin(process.env.FILE_UPLOAD_SERVICE_URL, "", "FILE_UPLOAD_SERVICE_URL"),
    gatewayHmacSecret: getFirstDefinedEnv("FILE_UPLOAD_HMAC_SECRET", "FILE_UPLOAD_SERVICE_API_KEY"),
  },
  notification: {
    serviceUrl: getFirstDefinedEnv("NOTIFICATION_SERVICE_URL", "EMAIL_SERVICE_URL"),
    apiKey: getFirstDefinedEnv("NOTIFICATION_SERVICE_API_KEY", "EMAIL_SERVICE_API_KEY"),
  },
  redis: {
    enabled: String(process.env.REDIS_ENABLED ?? "false") === "true",
    url: process.env.REDIS_URL || "",
  },
  logging: {
    enabled: String(process.env.ENABLE_LOGGING ?? "true") !== "false",
    level: process.env.LOG_LEVEL || "info",
  },
  performance: {
    requestTimeout: Number(process.env.REQUEST_TIMEOUT || 30000),
    shutdownTimeout: Number(process.env.SHUTDOWN_TIMEOUT || 10000),
  },
};
