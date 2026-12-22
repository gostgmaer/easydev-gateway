import { createProxyMiddleware } from "http-proxy-middleware";
import { config } from "../../config/index.js";
import logger from "../../utils/logger.js";
import { getRuntimeTenantFallback } from "../../utils/tenantFallback.js";
import { addGatewaySignatureHeaders } from "../../utils/gatewayHmac.js";

const DOWNSTREAM_UNHEALTHY_CODES = new Set([
  "ENOTFOUND",
  "ECONNREFUSED",
  "ETIMEDOUT",
  "EAI_AGAIN",
  "ECONNRESET",
  "EHOSTUNREACH",
]);

export function logProxyError(label, err) {
  const level = DOWNSTREAM_UNHEALTHY_CODES.has(err.code) ? "warn" : "error";
  logger[level](`${label}: ${err.message}`, { code: err.code });
}

export function serviceUnavailable(serviceName) {
  return (_req, res) => {
    logger.warn(`Proxy request blocked — ${serviceName} URL not configured`);
    res.status(503).json({
      success: false,
      message: `${serviceName} is not available.`,
    });
  };
}

export function extractCookie(header, name) {
  if (!header) return null;
  const matches = String(header).matchAll(new RegExp(`(?:^|;\\s*)${name}=([^;]+)`, "g"));
  let lastValue = null;
  for (const m of matches) lastValue = m[1];
  return lastValue !== null ? decodeURIComponent(lastValue) : null;
}

export function buildProxy(target, basePath, serviceName, options = {}) {
  return createProxyMiddleware({
    target,
    changeOrigin: true,
    pathRewrite: (path, req) => {
      let resolvedBase = basePath;
      if (resolvedBase.includes(":") && req?.params) {
        for (const [k, v] of Object.entries(req.params)) {
          resolvedBase = resolvedBase.replace(new RegExp(`:${k}\\b`, "g"), encodeURIComponent(String(v)));
        }
        if (path === "/") return resolvedBase;
        if (path.startsWith("/?")) return `${resolvedBase}${path.slice(1)}`;
      }
      return `${resolvedBase}${path}`;
    },
    // Upstream limit only. The client socket is closed by server.timeout, which server.js keeps longer than
    // this, so a slow service gets a 504 answer instead of a dropped connection.
    proxyTimeout: options.proxyTimeout ?? config.performance.requestTimeout,
    on: {
      proxyReq(proxyReq, req) {
        const { tenantId } = getRuntimeTenantFallback();
        const effectiveTenantId = String(req.headers["x-tenant-id"] || tenantId || "");
        if (!req.headers["x-tenant-id"] && tenantId) proxyReq.setHeader("x-tenant-id", tenantId);
        if (req.user) {
          proxyReq.setHeader("x-user-id", req.user.id ?? "");
          proxyReq.setHeader("x-user-role", req.user.role ?? "");
          proxyReq.setHeader("x-user-email", req.user.email ?? "");
          if (req.user.name) proxyReq.setHeader("x-user-name", req.user.name);
          proxyReq.setHeader("x-session-id", req.user.sessionId ?? "");
        }
        if (req.requestId) proxyReq.setHeader("x-request-id", req.requestId);

        const signatureHeaders = addGatewaySignatureHeaders(
          {},
          {
            method: req.method,
            path: proxyReq.path || `${basePath}${req.url || ""}`,
            tenantId: effectiveTenantId,
            requestId: req.requestId,
            secret: config.gateway?.hmacSecret,
          },
        );
        if (signatureHeaders["X-Gateway-HMAC"]) {
          proxyReq.setHeader("X-Gateway-HMAC", signatureHeaders["X-Gateway-HMAC"]);
          proxyReq.setHeader("X-Gateway-Timestamp", signatureHeaders["X-Gateway-Timestamp"]);
        }

        if (typeof options.onProxyReq === "function") {
          options.onProxyReq(proxyReq, req);
        }
      },
      proxyRes(_proxyRes, _req, res) {
        res.setHeader(
          "Access-Control-Expose-Headers",
          [
            "X-Request-ID",
            "x-request-id",
            "request-id",
            "X-Gateway-HMAC",
            "X-Gateway-Timestamp",
          ].join(", "),
        );
      },
      error(err, _req, res) {
        logProxyError(`${serviceName} proxy error`, err);
        if (!res.headersSent) {
          // http-proxy aborts the upstream request on proxyTimeout, which surfaces as ECONNRESET.
          const timedOut = ["ECONNRESET", "ETIMEDOUT", "ESOCKETTIMEDOUT"].includes(err?.code);
          res.status(timedOut ? 504 : 502).json({
            success: false,
            message: timedOut
              ? `${serviceName} took too long to respond. Please try again.`
              : `${serviceName} is currently unavailable. Please try again later.`,
          });
        }
      },
    },
  });
}
