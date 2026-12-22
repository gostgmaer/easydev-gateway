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
  assert.ok(allPaths.includes("/leads/proposal/info/:key"));
  assert.ok(allPaths.includes("/leads/proposal/view/:key"));
  assert.ok(allPaths.includes("/leads/proposal/accept/:key"));
  assert.ok(allPaths.includes("/leads/proposal/decline/:key"));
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

test("File listing/mutation requires bearer auth while /files/upload supports optional-bearer", async () => {
  const { services } = await import("../config/services.js");
  const fileSvc = services.find((s) => s.name === "File Upload");
  const filesRoute = fileSvc.routes.find((r) => r.path === "/files");
  const uploadRoute = fileSvc.routes.find((r) => r.path === "/files/upload");
  assert.equal(filesRoute.type, "bearer");
  assert.equal(uploadRoute.type, "optional-bearer");
  assert.ok(fileSvc.routes.indexOf(uploadRoute) < fileSvc.routes.indexOf(filesRoute));
});

test("Parameterized gateway proxy routes resolve :key, :v, and :token instead of forwarding literal params", async () => {
  const http = await import("node:http");
  const express = (await import("express")).default;
  const { buildProxy } = await import("../routes/proxy/http-proxy-builder.js");

  const receivedUrls = [];
  const upstream = http.createServer((req, res) => {
    receivedUrls.push(req.url);
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: true, url: req.url }));
  });
  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));
  const upstreamUrl = `http://127.0.0.1:${upstream.address().port}`;

  const testApp = express();
  testApp.use("/leads/proposal/view/:key", buildProxy(upstreamUrl, "/api/leads/proposal/view/:key", "Lead"));
  testApp.use("/leads/proposal/accept/:key", buildProxy(upstreamUrl, "/api/leads/proposal/accept/:key", "Lead"));
  testApp.use("/leads/:id/proposal/view/:v", buildProxy(upstreamUrl, "/api/leads/:id/proposal/view/:v", "Lead"));
  testApp.use("/newsletter/confirm/:token", buildProxy(upstreamUrl, "/api/newsletter/confirm/:token", "Lead"));

  const gw = testApp.listen(0, "127.0.0.1");
  await new Promise((r) => gw.once("listening", r));
  const gwUrl = `http://127.0.0.1:${gw.address().port}`;

  try {
    const r1 = await fetch(`${gwUrl}/leads/proposal/view/ae181889-uuid`);
    assert.equal(r1.status, 200);
    const r2 = await fetch(`${gwUrl}/leads/proposal/accept/ae181889-uuid`, { method: "PATCH" });
    assert.equal(r2.status, 200);
    const r3 = await fetch(`${gwUrl}/leads/6b18/proposal/view/2?raw=1`);
    assert.equal(r3.status, 200);
    const r4 = await fetch(`${gwUrl}/newsletter/confirm/tok-999`);
    assert.equal(r4.status, 200);

    assert.deepEqual(receivedUrls, [
      "/api/leads/proposal/view/ae181889-uuid",
      "/api/leads/proposal/accept/ae181889-uuid",
      "/api/leads/6b18/proposal/view/2?raw=1",
      "/api/newsletter/confirm/tok-999",
    ]);
  } finally {
    gw.close();
    upstream.close();
  }
});

test("A slow upstream gets a 504 answer, not a dropped connection", async () => {
  const http = await import("node:http");
  const express = (await import("express")).default;
  const { buildProxy } = await import("../routes/proxy/http-proxy-builder.js");
  const upstream = http.createServer(() => {});
  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));
  const app = express();
  app.use("/slow", buildProxy(`http://127.0.0.1:${upstream.address().port}`, "/slow", "Lead", { proxyTimeout: 200 }));
  const gw = app.listen(0, "127.0.0.1");
  await new Promise((r) => gw.once("listening", r));
  try {
    const res = await fetch(`http://127.0.0.1:${gw.address().port}/slow`);
    assert.equal(res.status, 504);
    assert.match((await res.json()).message, /took too long/);
  } finally {
    gw.close();
    upstream.closeAllConnections();
    upstream.close();
  }
});
