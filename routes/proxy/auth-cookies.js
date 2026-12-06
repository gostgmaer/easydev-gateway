import { config } from "../../config/index.js";

export function setAuthCookies(res, { accessToken, refreshToken, accessExpiresIn, refreshExpiresIn }) {
  const secureCookie = config.app.nodeEnv === "production";
  const domain = config.app.cookieDomain;

  if (refreshToken) {
    res.cookie("ea_refresh_token", refreshToken, {
      httpOnly: true,
      secure: secureCookie,
      sameSite: "strict",
      path: "/api/auth",
      ...(domain ? { domain } : {}),
      maxAge: refreshExpiresIn ? refreshExpiresIn * 1000 : 7 * 24 * 60 * 60 * 1000,
    });
  }

  if (accessToken) {
    res.cookie("easydev_session", accessToken, {
      httpOnly: true,
      secure: secureCookie,
      sameSite: "strict",
      path: "/",
      ...(domain ? { domain } : {}),
      maxAge: accessExpiresIn ? accessExpiresIn * 1000 : 15 * 60 * 1000,
    });
  }
}

export function clearAuthCookies(res) {
  const domain = config.app.cookieDomain;
  res.clearCookie("ea_refresh_token", { path: "/api/auth", ...(domain ? { domain } : {}) });
  res.clearCookie("easydev_session", { path: "/", ...(domain ? { domain } : {}) });
}
