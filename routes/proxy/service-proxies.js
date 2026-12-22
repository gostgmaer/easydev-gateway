import express from "express";
import { verifyAccessTokenAsync } from "../../config/jwt.js";
import logger from "../../utils/logger.js";
import { authenticate } from "../../middleware/auth.js";
import { getSessionContext, isIntrospectionEnabled } from "../../utils/iamIntrospection.js";
import { services } from "../../config/services.js";
import { buildProxy, serviceUnavailable } from "./http-proxy-builder.js";

const router = express.Router();

const optionalAuthenticate = async (req, _res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    delete req.headers["x-tenant-id"];
    delete req.headers["x-tenant-slug"];
    return next();
  }
  const token = authHeader.split(" ")[1];
  try {
    const decoded = await verifyAccessTokenAsync(token);
    // A signed-out session is treated as no session at all.
    if (decoded.sessionId && isIntrospectionEnabled() && (await getSessionContext(decoded.sessionId)) === null) {
      throw new Error("Session has been revoked or expired");
    }
    const roleFromArray = Array.isArray(decoded.roles) ? decoded.roles[0] : undefined;
    req.user = {
      id: decoded.sub,
      email: decoded.email,
      role: decoded.role ?? roleFromArray,
      tenantId: decoded.tenantId,
      tenantDisplayId: typeof decoded.tenantSlug === "string" ? decoded.tenantSlug.trim() : undefined,
      sessionId: decoded.sessionId,
    };
    if (decoded.tenantId) req.headers["x-tenant-id"] = decoded.tenantId;
    if (decoded.tenantSlug) req.headers["x-tenant-slug"] = decoded.tenantSlug;
  } catch (err) {
    logger.debug(`Optional auth token validation failed: ${err.message}`);
    delete req.headers["x-tenant-id"];
    delete req.headers["x-tenant-slug"];
  }
  next();
};

services.forEach((service) => {
  service.routes.forEach((route) => {
    const targetUrl = service.target;
    if (!targetUrl) {
      router.use(route.path, serviceUnavailable(service.name));
      return;
    }

    const basePath = service.baseRewrite || "";
    const finalRewrite = route.rewrite !== undefined ? `${basePath}${route.rewrite}` : "";

    if (route.type === "public") {
      router.use(route.path, buildProxy(targetUrl, finalRewrite, service.name, { onProxyReq: route.onProxyReq }));
    } else if (route.type === "bearer") {
      router.use(
        route.path,
        authenticate,
        buildProxy(targetUrl, finalRewrite, service.name, { onProxyReq: route.onProxyReq }),
      );
    } else if (route.type === "optional-bearer") {
      router.use(
        route.path,
        optionalAuthenticate,
        buildProxy(targetUrl, finalRewrite, service.name, { onProxyReq: route.onProxyReq }),
      );
    }
  });
});

export default router;
