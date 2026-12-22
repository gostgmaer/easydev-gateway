import "dotenv/config";
import app from "./app.js";
import logger from "./utils/logger.js";
import { config } from "./config/index.js";
import { setRuntimeTenantFallback, getRuntimeTenantFallback } from "./utils/tenantFallback.js";

const PORT = config.app.port || 3000;
const REQUEST_TIMEOUT = config.performance.requestTimeout || 30000;
const SHUTDOWN_TIMEOUT = config.performance.shutdownTimeout || 10000;

let server;
let isShuttingDown = false;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function syncDefaultTenantFromIam() {
  const iamBase = config.iam?.serviceUrl;
  const configuredTenantRef = config.tenantRef;
  const response = await fetch(
    `${iamBase}/api/v1/iam/tenants/resolve/public?ref=${encodeURIComponent(configuredTenantRef)}`,
    { method: "GET", signal: AbortSignal.timeout(8000) },
  );
  if (!response.ok) {
    throw new Error(`IAM tenant resolve returned status=${response.status}`);
  }
  const body = await response.json().catch(() => ({}));
  const payload = body?.data ?? body;
  const tenantId = payload?.internalId || payload?.id || null;
  const tenantSlug = payload?.slug || null;
  if (!tenantId) throw new Error("Resolved tenant payload missing tenant id");
  setRuntimeTenantFallback({ tenantId, tenantSlug });
  logger.info("Runtime tenant fallback synced from IAM", { configuredTenantRef, tenantId, tenantSlug });
}

async function waitForStartupDependencies() {
  for (let attempt = 1; attempt <= 20 && !isShuttingDown; attempt += 1) {
    try {
      await syncDefaultTenantFromIam();
      return;
    } catch (error) {
      logger.warn("Waiting for IAM tenant resolution", { attempt, error: error?.message });
      await sleep(3000);
    }
  }
  if (!getRuntimeTenantFallback().tenantId) {
    logger.warn("Continuing startup without cached default tenant; will resolve lazily per request");
  }
}

async function startServer() {
  server = app.listen(PORT, () => {
    logger.info(`EasyDev Gateway running on port ${PORT} [${config.app.nodeEnv}]`);
  });
  // Longer than the upstream proxy timeout, so the gateway can still answer 504 when a service is slow.
  server.timeout = REQUEST_TIMEOUT + 10000;
  server.keepAliveTimeout = 65000;
  server.headersTimeout = 66000;

  await waitForStartupDependencies();
}

async function shutdown(signal) {
  if (isShuttingDown) return;
  isShuttingDown = true;
  logger.info(`${signal} received, shutting down EasyDev Gateway`);
  const timer = setTimeout(() => process.exit(1), SHUTDOWN_TIMEOUT);
  if (server) {
    server.close(() => {
      clearTimeout(timer);
      process.exit(0);
    });
  } else {
    clearTimeout(timer);
    process.exit(0);
  }
}

process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));

startServer().catch((err) => {
  logger.error("Failed to start EasyDev Gateway", { error: err?.message });
  process.exit(1);
});
