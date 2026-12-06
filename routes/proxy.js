import express from "express";
import authRoutesRouter from "./proxy/auth-routes.js";
import serviceProxiesRouter from "./proxy/service-proxies.js";

const router = express.Router();

router.use(authRoutesRouter);
router.use(serviceProxiesRouter);

export default router;
