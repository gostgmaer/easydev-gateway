export class AppError extends Error {
  constructor(message, statusCode = 500, code = "INTERNAL_ERROR") {
    super(message);
    this.name = this.constructor.name;
    this.statusCode = statusCode;
    this.code = code;
    this.isOperational = true;
    this.timestamp = new Date().toISOString();
    Error.captureStackTrace(this, this.constructor);
  }
}

export const ERROR_MESSAGES = {
  INVALID_CREDENTIALS: "The email or password you entered is incorrect. Please try again.",
  TOKEN_EXPIRED: "Your session has expired. Please log in again.",
  TOKEN_INVALID: "Your session is invalid. Please log in again.",
  ACCESS_DENIED: "You do not have permission to perform this action.",
  VALIDATION_FAILED: "Please check your input and try again.",
  RESOURCE_NOT_FOUND: "The requested resource could not be found.",
  RESOURCE_EXISTS: "This resource already exists.",
  RATE_LIMIT: "You have made too many requests. Please wait a moment and try again.",
  INTERNAL_ERROR: "Something went wrong on our end. Please try again later.",
  SERVICE_UNAVAILABLE: "This service is temporarily unavailable. Please try again later.",
};
