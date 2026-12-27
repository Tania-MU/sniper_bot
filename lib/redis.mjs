/**
 * Lightweight Upstash Redis REST client using native fetch.
 * Keeps all session and cooldown key schemas in one place.
 */

export const SESSION_TTL_SECONDS = 600; // 10 minutes
export const OTP_TTL_SECONDS = 300; // 5 minutes
export const COOLDOWN_TTL_SECONDS = 300; // 5 minutes
export const SIGNUP_QUEUE_KEY = "queue:muse";

function getRedisConfig() {
  const url = process.env.UPSTASH_REDIS_REST_URL?.replace(/\/+$/, "");
  const token = process.env.UPSTASH_REDIS_REST_TOKEN;
  if (!url || !token) {
    throw new Error("Missing UPSTASH_REDIS_REST_URL or UPSTASH_REDIS_REST_TOKEN");
  }
  return { url, token };
}

export async function redisCommand(commandArgs) {
  const { url, token } = getRedisConfig();
  const response = await fetch(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(commandArgs),
  });

  if (!response.ok) {
    throw new Error(`Upstash Redis HTTP error: ${response.status}`);
  }

  const payload = await response.json();
  if (payload.error) {
    throw new Error(`Upstash Redis command error: ${payload.error}`);
  }
  return payload.result;
}

export function sessionKey(chatId) {
  return `session:${chatId}`;
}

export function cooldownKey(userId) {
  return `cooldown:${userId}`;
}

export async function getSession(chatId) {
  const raw = await redisCommand(["GET", sessionKey(chatId)]);
  if (!raw || typeof raw !== "string") {
    return null;
  }
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

export async function setSession(chatId, data, ttlSeconds = SESSION_TTL_SECONDS) {
  const serialized = JSON.stringify(data);
  await redisCommand(["SET", sessionKey(chatId), serialized, "EX", ttlSeconds]);
}

export async function deleteSession(chatId) {
  await redisCommand(["DEL", sessionKey(chatId)]);
}

/**
 * Deletes the session only if its sessionId matches expectedSessionId.
 * Prevents an older workflow run from wiping a newer session created after /cancel.
 */
export async function deleteSessionIfMatches(chatId, expectedSessionId) {
  const current = await getSession(chatId);
  if (current && current.sessionId === expectedSessionId) {
    await deleteSession(chatId);
    return true;
  }
  return false;
}

/**
 * Returns remaining cooldown seconds (> 0) or 0 if not on cooldown.
 */
export async function getCooldownTtl(userId) {
  const ttl = await redisCommand(["TTL", cooldownKey(userId)]);
  return typeof ttl === "number" && ttl > 0 ? ttl : 0;
}

/**
 * Atomically acquires the 5-minute cooldown lock (SET ... EX 300 NX).
 * Returns true if acquired, false if already on cooldown.
 */
export async function acquireCooldown(userId, ttlSeconds = COOLDOWN_TTL_SECONDS) {
  const result = await redisCommand([
    "SET",
    cooldownKey(userId),
    String(Date.now()),
    "EX",
    ttlSeconds,
    "NX",
  ]);
  return result === "OK";
}

/**
 * Releases cooldown (only used for rollback if GitHub dispatch fails before starting).
 */
export async function releaseCooldown(userId) {
  await redisCommand(["DEL", cooldownKey(userId)]);
}

/**
 * Pushes a signup job ({ sessionId, chatId, queuedAt }) onto the Redis queue
 * for persistent workers (Altare Debian container / US VPS).
 */
export async function enqueueSignupJob(job) {
  await redisCommand(["LPUSH", SIGNUP_QUEUE_KEY, JSON.stringify(job)]);
}

/**
 * Pops the oldest signup job from the Redis queue (FIFO via LPUSH + RPOP).
 * Returns parsed job object or null if queue is empty.
 */
export async function dequeueSignupJob() {
  const raw = await redisCommand(["RPOP", SIGNUP_QUEUE_KEY]);
  if (!raw || typeof raw !== "string") {
    return null;
  }
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

export function formatRemainingTime(totalSeconds) {
  const secs = Math.max(1, Math.ceil(totalSeconds));
  const minutes = Math.floor(secs / 60);
  const remSecs = secs % 60;

  if (minutes > 0) {
    const minLabel = minutes === 1 ? "minute" : "minutes";
    const secLabel = remSecs === 1 ? "second" : "seconds";
    return `${minutes} ${minLabel} ${remSecs} ${secLabel}`;
  }
  const secLabel = remSecs === 1 ? "second" : "seconds";
  return `${remSecs} ${secLabel}`;
}
