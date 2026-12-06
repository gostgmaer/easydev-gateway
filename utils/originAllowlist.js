import { config } from "../config/index.js";

export function normalizeOriginCandidate(origin) {
  const raw = String(origin || "").trim();
  if (!raw) return "";
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw)
    ? raw
    : `${raw.includes("localhost") ? "http" : "https"}://${raw}`;
  try {
    const parsed = new URL(withScheme);
    return `${parsed.protocol}//${parsed.host}`.replace(/\/$/, "");
  } catch {
    return "";
  }
}

export function expandOriginVariants(origin) {
  const normalized = normalizeOriginCandidate(origin);
  if (!normalized) return [];
  const variants = new Set([normalized]);
  try {
    const parsed = new URL(normalized);
    const { protocol, port, hostname } = parsed;
    const isLocalhost = hostname === "localhost";
    const isIPv4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname);
    if (hostname.includes(".") && !isLocalhost && !isIPv4) {
      const alt = hostname.startsWith("www.") ? hostname.slice(4) : `www.${hostname}`;
      variants.add(`${protocol}//${port ? `${alt}:${port}` : alt}`);
    }
  } catch {
    // Keep normalized only
  }
  return [...variants];
}

export function buildOriginAllowlist() {
  const corsOriginsRaw = config.app.corsOrigins ?? [];
  const configuredOrigins = [
    ...(Array.isArray(corsOriginsRaw) ? corsOriginsRaw : String(corsOriginsRaw).split(",")),
    config.app.frontendUrl,
  ];
  const allowedOrigins = [
    ...new Set(configuredOrigins.flatMap(expandOriginVariants).filter(Boolean)),
  ];
  const allPatterns = [...new Set([...configuredOrigins, ...allowedOrigins])];
  return { configuredOrigins, allowedOrigins, allPatterns };
}

export function isOriginAllowed(origin, allowedPatterns) {
  const lowOrigin = String(origin).trim().toLowerCase();
  if (
    lowOrigin === "null" ||
    lowOrigin.startsWith("capacitor://") ||
    lowOrigin.startsWith("ionic://") ||
    lowOrigin.startsWith("file://") ||
    lowOrigin.startsWith("chrome-extension://")
  ) {
    return true;
  }

  return allowedPatterns.some((pattern) => {
    const p = String(pattern).trim().toLowerCase();
    if (!p) return false;
    if (p === "*") return config.app.nodeEnv !== "production";
    if (p === lowOrigin) return true;
    if (p.includes("*")) {
      const regexStr = "^" + p.replace(/\./g, "\\.").replace(/\*/g, ".*") + "$";
      return new RegExp(regexStr).test(lowOrigin);
    }
    return false;
  });
}
