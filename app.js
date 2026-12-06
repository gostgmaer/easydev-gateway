import express from "express";
import cors from "cors";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import compression from "compression";
import { randomUUID } from "crypto";
import "dotenv/config";

import { errorHandler, notFound } from "./middleware/errorHandler.js";
import proxyRoutes from "./routes/proxy.js";
import platformHealthRoutes from "./routes/platform-health.js";
import logger from "./utils/logger.js";
import { config } from "./config/index.js";
import { getRuntimeTenantFallback } from "./utils/tenantFallback.js";
import { resolveTenantId } from "./utils/tenantResolver.js";
import { buildOriginAllowlist, isOriginAllowed } from "./utils/originAllowlist.js";
import { RedisRateLimitStore } from "./utils/redisRateLimitStore.js";

const app = express();
app.set("trust proxy", 1);
const isDevelopment = config.app.nodeEnv !== "production";

app.use((req, res, next) => {
  req.requestId = req.headers["x-request-id"] || randomUUID();
  res.setHeader("X-Request-ID", req.requestId);
  next();
});

app.use((req, res, next) => {
  req.startTime = Date.now();
  res.on("finish", () => {
    const duration = Date.now() - req.startTime;
    if (duration > 1000 || res.statusCode >= 400) {
      logger.logRequest(req, res, duration);
    }
  });
  next();
});

app.use(
  compression({
    level: 4,
    threshold: 1024,
    filter: (req, res) => {
      if (req.headers["x-no-compression"]) return false;
      return compression.filter(req, res);
    },
  }),
);

const limiter = rateLimit({
  windowMs: 60 * 1000,
  max: 300,
  store: new RedisRateLimitStore(60 * 1000, "rl:ed-gw:"),
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    error: {
      code: "RATE_LIMIT_EXCEEDED",
      message: "Too many requests from this IP. Please wait a moment and try again.",
    },
  },
  skip: (req) => req.path === "/api/health" || req.path === "/health",
});

app.use(
  helmet({
    crossOriginResourcePolicy: { policy: "cross-origin" },
    contentSecurityPolicy: isDevelopment ? false : undefined,
  }),
);

const { allPatterns } = buildOriginAllowlist();

const corsOptions = {
  origin: (origin, callback) => {
    if (!origin || isOriginAllowed(origin, allPatterns)) {
      return callback(null, true);
    }
    logger.warn("Blocked CORS origin", { origin, allowedOrigins: allPatterns });
    return callback(new Error("Not allowed by CORS"));
  },
  credentials: true,
  methods: ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"],
  allowedHeaders: [
    "Content-Type",
    "Authorization",
    "X-Request-ID",
    "X-Requested-With",
    "X-Tenant-Id",
    "x-tenant-id",
    "x-tenant-slug",
    "X-Tenant-Slug",
    "x-api-key",
    "X-Api-Key",
    "x-device-fingerprint",
    "X-Device-Fingerprint",
  ],
  exposedHeaders: ["X-Request-ID", "x-request-id", "request-id", "X-Gateway-HMAC", "X-Gateway-Timestamp"],
};

app.use(cors(corsOptions));
app.options("*", cors(corsOptions));
app.use(limiter);

// CSRF origin guard for state-changing browser calls without Bearer auth
app.use((req, res, next) => {
  const STATE_CHANGING = ["POST", "PUT", "PATCH", "DELETE"];
  if (!STATE_CHANGING.includes(req.method)) return next();

  const origin = req.headers.origin;
  const referer = req.headers.referer;
  const isProgrammatic = req.headers.authorization || req.headers["x-api-key"];
  const userAgent = req.headers["user-agent"] || "";
  const hasBrowserSecHeaders = req.headers["sec-fetch-mode"] || req.headers["sec-fetch-site"];
  const isBrowser = !isProgrammatic && (userAgent.includes("Mozilla") || hasBrowserSecHeaders);

  if (isBrowser && !origin && !referer) {
    return res.status(403).json({
      success: false,
      message: "Request blocked: browser requests require Origin or Referer header.",
    });
  }
  if (origin === "null") {
    return res.status(403).json({
      success: false,
      message: "Request blocked: opaque origin is not allowed for state-changing operations.",
    });
  }
  next();
});

// Tenant slug/UUID resolution & isolation
app.use(async (req, res, next) => {
  const runtimeTenant = getRuntimeTenantFallback();
  const fallbackTenantId = runtimeTenant.tenantId;
  const fallbackTenantSlug = runtimeTenant.tenantSlug;

  const uuidRegex = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  let incomingTenantId = req.headers["x-tenant-id"];
  const incomingTenantSlug = req.headers["x-tenant-slug"];

  if (incomingTenantId && !uuidRegex.test(incomingTenantId)) {
    try {
      const resolved = await resolveTenantId(incomingTenantId);
      if (resolved) {
        req.headers["x-tenant-id"] = resolved;
        incomingTenantId = resolved;
      }
    } catch (err) {
      logger.warn(`Failed to resolve tenant "${incomingTenantId}"`, { error: err.message });
    }
  }

  if (!incomingTenantId && incomingTenantSlug) {
    try {
      const resolved = await resolveTenantId(incomingTenantSlug);
      if (resolved) {
        req.headers["x-tenant-id"] = resolved;
        incomingTenantId = resolved;
      }
    } catch (err) {
      logger.warn(`Failed to resolve tenant slug "${incomingTenantSlug}"`, { error: err.message });
    }
  }

  if (
    incomingTenantId &&
    fallbackTenantId &&
    String(incomingTenantId).trim() !== String(fallbackTenantId).trim() &&
    (!fallbackTenantSlug || String(incomingTenantId).trim() !== String(fallbackTenantSlug).trim())
  ) {
    return res.status(403).json({
      success: false,
      message: "Invalid tenant context for this gateway instance.",
    });
  }

  if (req.headers["x-tenant-id"] === fallbackTenantSlug && fallbackTenantId) {
    req.headers["x-tenant-id"] = fallbackTenantId;
  } else if (!req.headers["x-tenant-id"] && fallbackTenantId) {
    req.headers["x-tenant-id"] = fallbackTenantId;
  }

  if (!req.headers["x-tenant-slug"] && fallbackTenantSlug) {
    req.headers["x-tenant-slug"] = fallbackTenantSlug;
  }

  next();
});

app.use("/api/platform-health", platformHealthRoutes);
app.use("/api", proxyRoutes);

const healthHandler = (_req, res) => {
  res.status(200).json({
    success: true,
    message: "EasyDev gateway is healthy",
    data: {
      status: "healthy",
      service: "easydev-gateway",
      timestamp: new Date().toISOString(),
      uptime: Math.floor(process.uptime()),
      environment: config.app.nodeEnv,
      version: config.app.version,
    },
  });
};

app.get("/api/health", healthHandler);
app.get("/health", healthHandler);
app.get("/api/ready", healthHandler);
app.get("/ready", healthHandler);

app.use(notFound);
app.use(errorHandler);

export default app;
