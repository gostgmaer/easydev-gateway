import winston from "winston";
import { config } from "../config/index.js";

const NODE_ENV = config.app.nodeEnv || "development";
const ENABLE_LOGGING = config.logging.enabled !== false;
const LOG_LEVEL = config.logging.level || (NODE_ENV === "production" ? "info" : "debug");

const consoleFormat = winston.format.combine(
  winston.format.timestamp({ format: "YYYY-MM-DD HH:mm:ss" }),
  winston.format.colorize({ all: true }),
  winston.format.printf(({ timestamp, level, message, ...meta }) => {
    const metaStr = Object.keys(meta).length ? JSON.stringify(meta) : "";
    return `[${timestamp}] ${level}: ${message} ${metaStr}`;
  }),
);

const logger = winston.createLogger({
  level: LOG_LEVEL,
  defaultMeta: { service: "easydev-gateway", environment: NODE_ENV },
  transports: ENABLE_LOGGING
    ? [new winston.transports.Console({ format: consoleFormat, level: LOG_LEVEL })]
    : [new winston.transports.Console({ silent: true })],
  exitOnError: false,
});

logger.logRequest = (req, res, duration) => {
  const logData = {
    method: req.method,
    url: req.originalUrl,
    status: res.statusCode,
    duration: `${duration}ms`,
    ip: req.ip,
    requestId: req.requestId,
  };
  if (res.statusCode >= 400) logger.warn("HTTP Request", logData);
  else logger.info("HTTP Request", logData);
};

logger.logError = (error, context = {}) => {
  logger.error(error.message, {
    ...context,
    errorCode: error.code,
    statusCode: error.statusCode,
    stack: error.stack,
    ...(error.originalError
      ? { originalErrorMessage: error.originalError.message }
      : {}),
  });
};

export default logger;
