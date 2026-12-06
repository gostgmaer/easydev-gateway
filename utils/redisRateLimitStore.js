import Redis from "ioredis";
import { config } from "../config/index.js";
import logger from "./logger.js";

let redis = null;

if (config.redis?.enabled && config.redis?.url) {
  try {
    redis = new Redis(config.redis.url, {
      enableOfflineQueue: false,
      maxRetriesPerRequest: 1,
      lazyConnect: true,
    });
    redis.connect().catch((err) => {
      logger.warn(`[RedisRateLimitStore] Redis connect failed: ${err.message}`);
      redis = null;
    });
  } catch (err) {
    logger.warn(`[RedisRateLimitStore] Redis init failed: ${err.message}`);
    redis = null;
  }
}

export class RedisRateLimitStore {
  constructor(windowMs, prefix = "rl:") {
    this.windowMs = windowMs || 60000;
    this.prefix = prefix;
    this.memStore = new Map();
  }

  async increment(rawKey) {
    const key = this.prefix + rawKey;
    if (redis) {
      try {
        const count = await redis.incr(key);
        if (count === 1) await redis.pexpire(key, this.windowMs);
        const ttlMs = await redis.pttl(key);
        return {
          totalHits: count,
          resetTime: new Date(Date.now() + (ttlMs > 0 ? ttlMs : this.windowMs)),
        };
      } catch (err) {
        logger.warn(`[RedisRateLimitStore] Redis increment error: ${err.message}`);
      }
    }

    const now = Date.now();
    let record = this.memStore.get(key);
    if (!record || now > record.resetTime.getTime()) {
      record = { totalHits: 0, resetTime: new Date(now + this.windowMs) };
    }
    record.totalHits += 1;
    this.memStore.set(key, record);
    return record;
  }

  async decrement(rawKey) {
    const key = this.prefix + rawKey;
    if (redis) {
      try {
        await redis.decr(key);
        return;
      } catch {
        // Fallback to memory store
      }
    }
    const record = this.memStore.get(key);
    if (record && record.totalHits > 0) record.totalHits -= 1;
  }

  async resetKey(rawKey) {
    const key = this.prefix + rawKey;
    if (redis) {
      try {
        await redis.del(key);
        return;
      } catch {
        // Fallback to memory store
      }
    }
    this.memStore.delete(key);
  }
}
