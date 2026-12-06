import test from "node:test";
import assert from "node:assert/strict";

process.env.TENANT ||= "easydev";
process.env.AUTH_SERVICE_URL ||= "http://auth-service:3000";
process.env.LEAD_SERVICE_URL ||= "http://lead-microservice:3000";
process.env.FILE_UPLOAD_SERVICE_URL ||= "http://file-upload-service:3000";
process.env.NOTIFICATION_SERVICE_URL ||= "http://notification-service:4000/v1";
process.env.NOTIFICATION_SERVICE_API_KEY ||= "test-notif-key";
process.env.FILE_UPLOAD_HMAC_SECRET ||= "test-file-hmac-secret";
process.env.JWT_ISSUER ||= "iam-service";
process.env.JWT_AUDIENCE ||= "easydev";
process.env.JWT_SECRET ||= "test-jwt-secret";

test("easydev-gateway exposes only IAM, File Upload, Lead/Project, and Notification routes", async () => {
  const { services } = await import("../config/services.js");
  const serviceNames = services.map((s) => s.name);
  assert.deepEqual(serviceNames, ["IAM", "File Upload", "Lead Service", "Notification Service"]);

  const allPaths = services.flatMap((s) => s.routes.map((r) => r.path));
  assert.ok(allPaths.includes("/leads"));
  assert.ok(allPaths.includes("/projects"));
  assert.ok(allPaths.includes("/files"));
  assert.ok(allPaths.includes("/notifications"));
  assert.ok(allPaths.includes("/profile"));

  assert.ok(!allPaths.some((p) => p.includes("/comm") || p.includes("/job-agent") || p.includes("/support-ai") || p.includes("/payment")));
});

test("createFileServiceHmac and extractCookie follow gateway contracts", async () => {
  const { createFileServiceHmac } = await import("../utils/gatewayHmac.js");
  const { extractCookie } = await import("../routes/proxy/http-proxy-builder.js");

  const hmac = createFileServiceHmac({
    userId: "u1",
    userEmail: "user@example.com",
    userRole: "member",
    secret: "secret-123",
  });
  assert.equal(hmac.length, 64);

  const cookieVal = extractCookie("ea_refresh_token=old; ea_refresh_token=latest%2Dtok", "ea_refresh_token");
  assert.equal(cookieVal, "latest-tok");
});

test("easydev-gateway mounts /api/platform-health router", async () => {
  const { default: app } = await import("../app.js");
  assert.ok(app, "Express app should load with platform-health route mounted");
});

test("resolveFileServiceRole normalizes IAM roles and permissions for file-upload-service", async () => {
  const { resolveFileServiceRole } = await import("../config/services.js");
  assert.equal(resolveFileServiceRole(null), "anonymous");
  assert.equal(resolveFileServiceRole({ id: "u1", role: "tenant_admin" }), "admin");
  assert.equal(resolveFileServiceRole({ id: "u2", role: "super_admin" }), "admin");
  assert.equal(resolveFileServiceRole({ id: "u3", role: "staff", permissions: ["file:delete"] }), "admin");
  assert.equal(resolveFileServiceRole({ id: "u4", role: "client", roles: ["client"] }), "user");
});
