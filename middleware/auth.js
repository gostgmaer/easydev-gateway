import { verifyAccessTokenAsync } from "../config/jwt.js";
import { getSessionContext, isIntrospectionEnabled } from "../utils/iamIntrospection.js";
import { config } from "../config/index.js";
import logger from "../utils/logger.js";

export const authenticate = async (req, res, next) => {
  try {
    let token;
    if (req.headers.authorization && req.headers.authorization.startsWith("Bearer")) {
      token = req.headers.authorization.split(" ")[1];
    }

    if (!token) {
      return res.status(401).json({
        success: false,
        message: "Access denied. No token provided",
      });
    }

    const decoded = await verifyAccessTokenAsync(token);

    let roles = decoded.roles || [];
    let permissions = decoded.permissions || [];
    let tenantSlug = decoded.tenantSlug || "";

    if (decoded.sessionId && isIntrospectionEnabled()) {
      const sessionContext = await getSessionContext(decoded.sessionId);
      if (sessionContext && !sessionContext.unavailable) {
        roles = sessionContext.roles || [];
        permissions = sessionContext.permissions || [];
        tenantSlug = sessionContext.tenantSlug || "";
      } else if (!sessionContext || !config.iam.introspectionFailOpen) {
        return res.status(401).json({
          success: false,
          message: "Session has been revoked or expired",
        });
      }
    }

    const roleFromArray = Array.isArray(roles) ? roles[0] : undefined;
    const signedTenantSlug = typeof tenantSlug === "string" ? tenantSlug.trim() : "";
    const headerTenantSlug =
      typeof req.headers["x-tenant-slug"] === "string" ? req.headers["x-tenant-slug"].trim() : "";

    req.user = {
      id: decoded.sub,
      email: decoded.email,
      role: decoded.role ?? roleFromArray,
      roles,
      permissions,
      tenantId: decoded.tenantId,
      tenantDisplayId: signedTenantSlug || headerTenantSlug || undefined,
      sessionId: decoded.sessionId,
    };

    if (decoded.tenantId) {
      req.headers["x-tenant-id"] = decoded.tenantId;
    }
    if (signedTenantSlug) {
      req.headers["x-tenant-slug"] = signedTenantSlug;
    }
    if (signedTenantSlug || headerTenantSlug) {
      req.headers["x-tenant-display-id"] = signedTenantSlug || headerTenantSlug;
    }

    next();
  } catch (error) {
    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({ success: false, message: "Invalid token" });
    }
    if (error.name === "TokenExpiredError") {
      return res.status(401).json({ success: false, message: "Token has expired" });
    }
    logger.error("Authentication error:", error);
    return res.status(500).json({ success: false, message: "Server error during authentication" });
  }
};
