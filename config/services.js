import { config } from "./index.js";
import { createFileServiceHmac } from "../utils/gatewayHmac.js";

function parseHost(raw) {
  if (!raw) return null;
  try {
    const u = new URL(raw.trim().replace(/\/+$/, ""));
    return `${u.protocol}//${u.host}`;
  } catch {
    return raw.trim().replace(/\/api.*$/, "").replace(/\/+$/, "") || null;
  }
}

function parsePath(raw, fallback = "") {
  if (!raw) return fallback;
  try {
    return new URL(raw.trim().replace(/\/+$/, "")).pathname.replace(/\/$/, "") || fallback;
  } catch {
    return fallback;
  }
}

const leadTarget = parseHost(config.lead.serviceUrl);
const leadPath = parsePath(config.lead.serviceUrl, "");
const notifTarget = parseHost(config.notification.serviceUrl);
const notifPath = parsePath(config.notification.serviceUrl, "/v1");

const FILE_ADMIN_ROLES = new Set(["admin", "super_admin", "tenant_admin", "service_account"]);
const FILE_ADMIN_PERMS = new Set(["*", "file:manage", "file:delete", "files:delete", "files:manage"]);

/**
 * Maps IAM roles/permissions onto file-upload-service's three roles:
 * anonymous | user | admin.
 */
export function resolveFileServiceRole(user) {
  if (!user || !user.id) return "anonymous";
  const roles = [
    ...(user.role ? [String(user.role)] : []),
    ...(Array.isArray(user.roles) ? user.roles.map(String) : []),
  ].map((r) => r.toLowerCase().trim());

  if (roles.some((r) => FILE_ADMIN_ROLES.has(r))) return "admin";

  const perms = Array.isArray(user.permissions)
    ? user.permissions.map((p) => String(p).toLowerCase().trim())
    : [];
  if (perms.some((p) => FILE_ADMIN_PERMS.has(p))) return "admin";

  return "user";
}

const fileUploadProxyReq = (proxyReq, req) => {
  const userId = req.user?.id || "anonymous";
  const userEmail = req.user?.email || "";
  const userRole = resolveFileServiceRole(req.user);

  proxyReq.setHeader("x-user-id", userId);
  proxyReq.setHeader("x-user-role", userRole);
  proxyReq.setHeader("x-user-email", userEmail);

  const hmac = createFileServiceHmac({
    userId,
    userEmail,
    userRole,
    secret: config.fileUpload?.gatewayHmacSecret,
  });
  if (hmac) proxyReq.setHeader("X-Gateway-HMAC", hmac);

  proxyReq.removeHeader("x-user-name");
  proxyReq.removeHeader("x-session-id");
  proxyReq.removeHeader("x-request-id");
  proxyReq.removeHeader("authorization");
  proxyReq.removeHeader("x-gateway-timestamp");
};

/**
 * EasyDev Gateway Service Registry:
 * Strictly scoped to IAM, File Upload, Lead & Project Management, and Notifications.
 */
export const services = [
  {
    name: "IAM",
    target: config.auth.serviceUrl,
    routes: [
      { path: "/iam/settings/public", type: "public", rewrite: "/api/v1/iam/settings/public" },
      { path: "/profile", type: "bearer", rewrite: "/api/v1/iam/profile" },
      { path: "/rbac", type: "bearer", rewrite: "/api/v1/iam/rbac" },
      { path: "/users", type: "bearer", rewrite: "/api/v1/iam/users" },
      { path: "/customer/users", type: "bearer", rewrite: "/api/v1/iam/users" },
      { path: "/tenants", type: "bearer", rewrite: "/api/v1/iam/tenants" },
      { path: "/sessions", type: "bearer", rewrite: "/api/v1/iam/sessions" },
      { path: "/iam/logs", type: "bearer", rewrite: "/api/v1/iam/logs" },
      { path: "/iam/stats", type: "bearer", rewrite: "/api/v1/iam/stats" },
      { path: "/iam/security", type: "bearer", rewrite: "/api/v1/iam/security" },
      { path: "/iam/api-keys", type: "bearer", rewrite: "/api/v1/iam/api-keys" },
      { path: "/iam/webhooks", type: "bearer", rewrite: "/api/v1/iam/webhooks" },
      { path: "/iam/flags", type: "bearer", rewrite: "/api/v1/iam/feature-flags" },
      { path: "/iam/apps", type: "bearer", rewrite: "/api/v1/iam/apps" },
      { path: "/iam/settings", type: "bearer", rewrite: "/api/v1/iam/settings" },
      { path: "/iam/2fa", type: "public", rewrite: "/api/v1/iam/2fa" },
      { path: "/iam/sso", type: "bearer", rewrite: "/api/v1/iam/sso" },
      { path: "/iam/ownerships", type: "bearer", rewrite: "/api/v1/iam/ownerships" },
      { path: "/admin", type: "bearer", rewrite: "/api/v1/iam/users" },
    ],
  },
  {
    name: "File Upload",
    target: config.fileUpload.serviceUrl,
    routes: [
      {
        path: "/files/local-download",
        type: "public",
        rewrite: "/api/files/local-download",
      },
      {
        path: "/files/upload",
        type: "optional-bearer",
        rewrite: "/api/files/upload",
        onProxyReq: fileUploadProxyReq,
      },
      {
        path: "/files",
        type: "bearer",
        rewrite: "/api/files",
        onProxyReq: fileUploadProxyReq,
      },
    ],
  },
  {
    name: "Lead Service",
    target: leadTarget,
    baseRewrite: leadPath,
    routes: [
      { path: "/leads/health", type: "public", rewrite: "/api/leads/health" },
      { path: "/leads/submit", type: "public", rewrite: "/api/leads/submit" },
      { path: "/leads/proposal/info/:key", type: "public", rewrite: "/api/leads/proposal/info/:key" },
      { path: "/leads/proposal/view/:key", type: "public", rewrite: "/api/leads/proposal/view/:key" },
      { path: "/leads/proposal/accept/:key", type: "public", rewrite: "/api/leads/proposal/accept/:key" },
      { path: "/leads/proposal/decline/:key", type: "public", rewrite: "/api/leads/proposal/decline/:key" },
      { path: "/leads/:id/proposal/view/:v", type: "public", rewrite: "/api/leads/:id/proposal/view/:v" },
      { path: "/leads", type: "bearer", rewrite: "/api/leads" },
      { path: "/contact/submit", type: "public", rewrite: "/api/contact/submit" },
      { path: "/contact", type: "bearer", rewrite: "/api/contact" },
      { path: "/newsletter/subscribe", type: "public", rewrite: "/api/newsletter/subscribe" },
      { path: "/newsletter/confirm/:token", type: "public", rewrite: "/api/newsletter/confirm/:token" },
      { path: "/newsletter/unsubscribe", type: "public", rewrite: "/api/newsletter/unsubscribe" },
      { path: "/newsletter/track/open", type: "public", rewrite: "/api/newsletter/track/open" },
      { path: "/newsletter/track/click", type: "public", rewrite: "/api/newsletter/track/click" },
      { path: "/newsletter", type: "bearer", rewrite: "/api/newsletter" },
      { path: "/upload", type: "bearer", rewrite: "/api/upload" },
      { path: "/calculator", type: "public", rewrite: "/api/calculator" },
      { path: "/projects", type: "bearer", rewrite: "/api/projects" },
    ],
  },
  {
    name: "Notification Service",
    target: notifTarget,
    baseRewrite: notifPath,
    routes: [
      {
        path: "/notifications",
        type: "bearer",
        rewrite: "/notifications",
        onProxyReq(proxyReq, req) {
          const userId = req.user?.id || "";
          const userEmail = req.user?.email || "";
          const userRole = req.user?.role || "member";
          const perms = Array.isArray(req.user?.permissions) ? req.user.permissions : [];
          const roles = Array.isArray(req.user?.roles) ? req.user.roles : userRole ? [userRole] : [];
          const isStaff =
            perms.includes("lead:read_all") ||
            perms.includes("lead:manage") ||
            perms.includes("stats:read_all") ||
            roles.some((r) =>
              ["super_admin", "tenant_admin", "admin", "staff", "viewer"].includes(String(r).toLowerCase()),
            );

          proxyReq.setHeader("x-user-id", userId);
          proxyReq.setHeader("x-user-email", userEmail);
          proxyReq.setHeader("x-user-role", userRole);
          proxyReq.setHeader("x-user-is-staff", isStaff ? "true" : "false");
          if (config.notification.apiKey) {
            proxyReq.setHeader("x-api-key", config.notification.apiKey);
          }
          proxyReq.removeHeader("authorization");
        },
      },
    ],
  },
];
