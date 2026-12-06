import express from "express";
import { config } from "../config/index.js";
import { addGatewaySignatureHeaders } from "../utils/gatewayHmac.js";

const router = express.Router();
const PING_TIMEOUT_MS = 6000;

function normalizeStatus(value) {
  if (typeof value === "boolean") return value ? "ok" : "error";
  const raw = String(value ?? "").trim().toLowerCase();
  if (!raw || ["ok", "up", "healthy", "connected", "ready", "alive", "running", "success"].includes(raw)) {
    return "ok";
  }
  if (["degraded", "warning", "warn"].includes(raw)) return "degraded";
  if (["disabled", "inactive", "off", "none", "n/a", "na"].includes(raw)) return "disabled";
  return "error";
}

function getPathFromUrl(rawUrl) {
  try {
    return new URL(rawUrl).pathname;
  } catch {
    return "/";
  }
}

async function pingService(url, name) {
  const start = Date.now();
  try {
    const headers = addGatewaySignatureHeaders({}, {
      method: "GET",
      path: getPathFromUrl(url),
      tenantId: "",
      requestId: "",
      secret: config.gateway?.hmacSecret,
    });
    const res = await fetch(url, { headers, signal: AbortSignal.timeout(PING_TIMEOUT_MS) });
    const latencyMs = Date.now() - start;
    let body = null;
    try {
      body = await res.json();
    } catch {
      // Non-JSON probe still passes by HTTP status
    }
    const payload = body?.data && typeof body.data === "object" && !Array.isArray(body.data) ? body.data : body;
    return {
      name,
      status: res.ok ? normalizeStatus(payload?.status) : "error",
      latencyMs,
      timestamp: payload?.timestamp ?? body?.timestamp ?? new Date().toISOString(),
    };
  } catch {
    return {
      name,
      status: "unreachable",
      latencyMs: Date.now() - start,
      timestamp: new Date().toISOString(),
    };
  }
}

router.get("/", async (_req, res, next) => {
  try {
    const gatewayEntry = {
      name: "EasyDev Gateway",
      status: "ok",
      latencyMs: 0,
      timestamp: new Date().toISOString(),
    };

    const probes = [
      pingService(`${config.auth.serviceUrl}/api/v1/iam/health`, "IAM Platform"),
      pingService(`${config.lead.serviceUrl.replace(/\/+$/, "")}/api/leads/health`, "Lead & Project Service"),
      pingService(`${config.fileUpload.serviceUrl}/health/live`, "File Upload Service"),
    ];

    if (config.notification?.serviceUrl) {
      const notifBase = config.notification.serviceUrl.replace(/\/+$/, "");
      probes.push(pingService(`${notifBase}/health/live`, "Notification Service"));
    }

    const upstream = await Promise.all(probes);
    const services = [gatewayEntry, ...upstream];

    const countable = services.filter((s) => s.status !== "disabled" && s.status !== "unknown");
    const healthStatus = countable.every((s) => s.status === "ok")
      ? "ok"
      : countable.some((s) => s.status === "ok")
        ? "degraded"
        : "error";

    return res.json({
      success: true,
      data: {
        healthStatus,
        services,
        products: [],
        checkedAt: new Date().toISOString(),
      },
    });
  } catch (err) {
    return next(err);
  }
});

export default router;
