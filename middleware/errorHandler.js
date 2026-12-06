import logger from "../utils/logger.js";
import { AppError, ERROR_MESSAGES } from "../utils/errors.js";
import { config } from "../config/index.js";

const isDevelopment = config.app.nodeEnv !== "production";

const generateErrorId = () =>
  `ERR-${Date.now().toString(36).toUpperCase()}-${Math.random().toString(36).substring(2, 7).toUpperCase()}`;

export const errorHandler = (err, req, res, _next) => {
  const errorId = generateErrorId();
  let error = err;

  if (err.name === "JsonWebTokenError" || err.name === "TokenExpiredError") {
    error =
      err.name === "TokenExpiredError"
        ? new AppError(ERROR_MESSAGES.TOKEN_EXPIRED, 401, "TOKEN_EXPIRED")
        : new AppError(ERROR_MESSAGES.TOKEN_INVALID, 401, "INVALID_TOKEN");
  } else if (err instanceof SyntaxError && err.status === 400) {
    error = new AppError("Invalid JSON in request body.", 400, "INVALID_JSON");
  } else if (err.message === "Not allowed by CORS") {
    error = new AppError("CORS: origin not allowed", 403, "CORS_ORIGIN_BLOCKED");
  } else if (!err.isOperational) {
    error = new AppError(
      isDevelopment ? err.message : ERROR_MESSAGES.INTERNAL_ERROR,
      err.statusCode || 500,
      "INTERNAL_ERROR",
    );
    error.originalError = err;
  }

  logger.logError(error, {
    errorId,
    requestId: req.requestId,
    url: req.originalUrl,
    method: req.method,
    ip: req.ip,
    userId: req.user?.id,
  });

  const redactInternalUrls = (str) =>
    typeof str === "string" ? str.replace(/https?:\/\/[^\s/]+/g, "[REDACTED_URL]") : str;

  const statusCode = error.statusCode || 500;
  const humanMessage = isDevelopment ? redactInternalUrls(error.message) : error.message || ERROR_MESSAGES.INTERNAL_ERROR;

  res.status(statusCode).json({
    success: false,
    message: humanMessage,
    error: {
      code: error.code || "INTERNAL_ERROR",
      message: humanMessage,
      errorId,
    },
  });
};

export const notFound = (req, res) => {
  const errorId = generateErrorId();
  const message = isDevelopment
    ? `The route ${req.method} ${req.originalUrl} does not exist on this gateway.`
    : "The page you are looking for does not exist.";
  res.status(404).json({
    success: false,
    message,
    error: { code: "ROUTE_NOT_FOUND", message, errorId },
  });
};
