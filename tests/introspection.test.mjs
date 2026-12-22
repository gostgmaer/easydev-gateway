import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";

let mode = "active";
const iam = http.createServer((_req, res) => {
  if (mode === "down") return res.destroy();
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify({ data: mode === "active" ? { active: true, roles: ["staff"], permissions: [] } : { active: false } }));
});
await new Promise((r) => iam.listen(0, "127.0.0.1", r));
test.after(() => iam.close());

process.env.IAM_SERVICE_URL = process.env.AUTH_SERVICE_URL = `http://127.0.0.1:${iam.address().port}`;
process.env.TENANT ||= "easydev";
process.env.JWT_SECRET ||= "test-jwt-secret";
process.env.NOTIFICATION_SERVICE_API_KEY ||= "test-notif-key";
process.env.FILE_UPLOAD_HMAC_SECRET ||= "test-file-hmac-secret";
process.env.FILE_UPLOAD_SERVICE_URL ||= "http://localhost:4001";
process.env.LEAD_SERVICE_URL ||= "http://localhost:4002";
process.env.NOTIFICATION_SERVICE_URL ||= "http://localhost:4003";
process.env.IAM_INTROSPECTION_API_KEY = "test-key";
const { getSessionContext, markSessionRevoked } = await import("../utils/iamIntrospection.js");

test("a revoked session is null, an IAM outage is 'unavailable': only an outage may fail open", async () => {
  mode = "revoked";
  assert.equal(await getSessionContext("s-revoked"), null);
  mode = "down";
  assert.deepEqual(await getSessionContext("s-unknown"), { unavailable: true });
});

test("signing out takes effect at once, not when the cache expires", async () => {
  mode = "active";
  assert.equal((await getSessionContext("s-live")).active, true);
  markSessionRevoked("s-live");
  assert.equal(await getSessionContext("s-live"), null);
});
