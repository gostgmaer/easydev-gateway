import express from "express";
import { createProxyMiddleware } from "http-proxy-middleware";
import rateLimit from "express-rate-limit";
import axios from "axios";
import { config } from "../../config/index.js";
import logger from "../../utils/logger.js";
import { RedisRateLimitStore } from "../../utils/redisRateLimitStore.js";
import { getRuntimeTenantFallback } from "../../utils/tenantFallback.js";
import { addGatewaySignatureHeaders } from "../../utils/gatewayHmac.js";
import { setAuthCookies, clearAuthCookies } from "./auth-cookies.js";
import { buildProxy, extractCookie } from "./http-proxy-builder.js";
import { verifyAccessTokenAsync } from "../../config/jwt.js";
import { markSessionRevoked } from "../../utils/iamIntrospection.js";

const router = express.Router();

const authRateLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 20,
  store: new RedisRateLimitStore(60 * 1000, "rl:ed-auth:"),
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    error: {
      code: "RATE_LIMIT_EXCEEDED",
      message: "Too many authentication attempts. Please try again in a minute.",
    },
  },
  skip: () => config.app.nodeEnv !== "production",
});

const refreshRateLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 120,
  store: new RedisRateLimitStore(60 * 1000, "rl:ed-refresh:"),
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    error: {
      code: "RATE_LIMIT_EXCEEDED",
      message: "Too many session refresh attempts. Please wait a moment.",
    },
  },
  skip: () => config.app.nodeEnv !== "production",
});

const iam = config.auth.serviceUrl;

function injectForwardedBaseUrl(proxyReq, req) {
  const proto = req.headers["x-forwarded-proto"] || (req.secure ? "https" : "http");
  const host = req.headers["x-forwarded-host"] || req.get("host") || "localhost";
  proxyReq.setHeader("x-forwarded-base-url", `${proto}://${host}/api/auth`);
}

router.post("/auth/login", authRateLimiter, express.json({ limit: "1mb" }), async (req, res, next) => {
  try {
    const exchangeTenantId = req.headers["x-tenant-id"] || getRuntimeTenantFallback().tenantId || "";
    const headers = addGatewaySignatureHeaders(
      {
        "Content-Type": "application/json",
        "x-tenant-id": exchangeTenantId,
        "x-request-id": req.requestId || "",
        "x-forwarded-for": req.ip || "",
      },
      {
        method: "POST",
        path: "/api/v1/iam/auth/login",
        tenantId: exchangeTenantId,
        requestId: req.requestId,
        secret: config.gateway?.hmacSecret,
      },
    );

    const response = await axios.post(`${iam}/api/v1/iam/auth/login`, req.body ?? {}, {
      headers,
      timeout: 15000,
      validateStatus: () => true,
    });

    if (response.status === 200 && response.data?.success !== false) {
      const data = response.data?.data ?? response.data;
      if (data.accessToken && data.refreshToken) {
        setAuthCookies(res, {
          accessToken: data.accessToken,
          refreshToken: data.refreshToken,
          accessExpiresIn: data.accessExpiresIn,
          refreshExpiresIn: data.refreshExpiresIn,
        });
      }
    }
    return res.status(response.status).json(response.data);
  } catch (err) {
    next(err);
  }
});

router.post(
  "/auth/password/bootstrap-change",
  authRateLimiter,
  express.json({ limit: "1mb" }),
  async (req, res, next) => {
    try {
      const exchangeTenantId = req.headers["x-tenant-id"] || getRuntimeTenantFallback().tenantId || "";
      const headers = addGatewaySignatureHeaders(
        {
          "Content-Type": "application/json",
          "x-tenant-id": exchangeTenantId,
          "x-request-id": req.requestId || "",
          "x-forwarded-for": req.ip || "",
        },
        {
          method: "POST",
          path: "/api/v1/iam/auth/password/bootstrap-change",
          tenantId: exchangeTenantId,
          requestId: req.requestId,
          secret: config.gateway?.hmacSecret,
        },
      );

      const response = await axios.post(
        `${iam}/api/v1/iam/auth/password/bootstrap-change`,
        req.body ?? {},
        { headers, timeout: 15000, validateStatus: () => true },
      );

      if (response.status === 200 && response.data?.success !== false) {
        const data = response.data?.data ?? response.data;
        if (data.accessToken && data.refreshToken) {
          setAuthCookies(res, {
            accessToken: data.accessToken,
            refreshToken: data.refreshToken,
            accessExpiresIn: data.accessExpiresIn,
            refreshExpiresIn: data.refreshExpiresIn,
          });
        }
      }
      return res.status(response.status).json(response.data);
    } catch (err) {
      next(err);
    }
  },
);

router.post("/auth/refresh", refreshRateLimiter, express.json({ limit: "1mb" }), async (req, res, next) => {
  try {
    const refreshToken = extractCookie(req.headers.cookie ?? "", "ea_refresh_token");
    if (!refreshToken) {
      return res.status(401).json({ success: false, message: "Session expired. Please log in again." });
    }

    const exchangeTenantId = req.headers["x-tenant-id"] || getRuntimeTenantFallback().tenantId || "";
    const headers = addGatewaySignatureHeaders(
      {
        "Content-Type": "application/json",
        "x-tenant-id": exchangeTenantId,
        "x-request-id": req.requestId || "",
        "x-forwarded-for": req.ip || "",
      },
      {
        method: "POST",
        path: "/api/v1/iam/auth/refresh",
        tenantId: exchangeTenantId,
        requestId: req.requestId,
        secret: config.gateway?.hmacSecret,
      },
    );

    const response = await axios.post(
      `${iam}/api/v1/iam/auth/refresh`,
      { refreshToken },
      { headers, timeout: 15000, validateStatus: () => true },
    );

    if (response.status === 200 && response.data?.success !== false) {
      const data = response.data?.data ?? response.data;
      setAuthCookies(res, {
        accessToken: data.accessToken,
        refreshToken: data.refreshToken,
        accessExpiresIn: data.accessExpiresIn,
        refreshExpiresIn: data.refreshExpiresIn,
      });
    } else if (response.status === 401 || response.status === 403) {
      clearAuthCookies(res);
    }
    return res.status(response.status).json(response.data);
  } catch (err) {
    next(err);
  }
});

router.post("/auth/logout", express.json({ limit: "1mb" }), async (req, res, next) => {
  try {
    const refreshToken = extractCookie(req.headers.cookie ?? "", "ea_refresh_token");
    clearAuthCookies(res);
    if (!refreshToken) {
      return res.status(200).json({ success: true, message: "Logged out successfully." });
    }

    const exchangeTenantId = req.headers["x-tenant-id"] || getRuntimeTenantFallback().tenantId || "";
    const headers = addGatewaySignatureHeaders(
      {
        "Content-Type": "application/json",
        "x-tenant-id": exchangeTenantId,
        "x-request-id": req.requestId || "",
        "x-forwarded-for": req.ip || "",
      },
      {
        method: "POST",
        path: "/api/v1/iam/auth/logout",
        tenantId: exchangeTenantId,
        requestId: req.requestId,
        secret: config.gateway?.hmacSecret,
      },
    );
    if (req.headers.authorization) headers.Authorization = req.headers.authorization;

    const response = await axios.post(
      `${iam}/api/v1/iam/auth/logout`,
      { refreshToken },
      { headers, timeout: 10000, validateStatus: () => true },
    );
    if (response.status < 400 && req.headers.authorization?.startsWith("Bearer ")) {
      const decoded = await verifyAccessTokenAsync(req.headers.authorization.split(" ")[1]).catch(() => null);
      markSessionRevoked(decoded?.sessionId);
    }
    return res.status(response.status).json(response.data);
  } catch (err) {
    next(err);
  }
});

router.post("/auth/session", express.json({ limit: "1mb" }), async (req, res) => {
  const { accessToken, refreshToken, accessExpiresIn, refreshExpiresIn } = req.body ?? {};
  if (!accessToken || !refreshToken) {
    return res.status(400).json({ success: false, message: "AccessToken and RefreshToken are required" });
  }
  try {
    await verifyAccessTokenAsync(String(accessToken));
  } catch {
    return res.status(401).json({ success: false, message: "Invalid or expired access token" });
  }
  setAuthCookies(res, { accessToken, refreshToken, accessExpiresIn, refreshExpiresIn });
  return res.status(200).json({ success: true, message: "Session cookies established." });
});

router.use(
  "/auth",
  authRateLimiter,
  createProxyMiddleware({
    target: iam,
    changeOrigin: true,
    pathRewrite: (path) => `/api/v1/iam/auth${path}`,
    proxyTimeout: 30000,
    timeout: 30000,
    on: {
      proxyReq(proxyReq, req) {
        const { tenantId } = getRuntimeTenantFallback();
        const effectiveTenantId = String(req.headers["x-tenant-id"] || tenantId || "");
        if (!req.headers["x-tenant-id"] && tenantId) proxyReq.setHeader("x-tenant-id", tenantId);
        if (req.requestId) proxyReq.setHeader("x-request-id", req.requestId);

        const signatureHeaders = addGatewaySignatureHeaders(
          {},
          {
            method: req.method,
            path: proxyReq.path || `/api/v1/iam/auth${req.url || ""}`,
            tenantId: effectiveTenantId,
            requestId: req.requestId,
            secret: config.gateway?.hmacSecret,
          },
        );
        if (signatureHeaders["X-Gateway-HMAC"]) {
          proxyReq.setHeader("X-Gateway-HMAC", signatureHeaders["X-Gateway-HMAC"]);
          proxyReq.setHeader("X-Gateway-Timestamp", signatureHeaders["X-Gateway-Timestamp"]);
        }

        injectForwardedBaseUrl(proxyReq, req);
      },
      error(err, _req, res) {
        logger.error("IAM proxy error:", { message: err.message });
        if (!res.headersSent) res.status(502).json({ success: false, message: "IAM is currently unavailable." });
      },
    },
  }),
);

router.use("/iam/health", buildProxy(iam, "/api/v1/iam/health", "IAM"));

export default router;
