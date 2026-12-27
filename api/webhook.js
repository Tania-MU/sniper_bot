import crypto from "node:crypto";
import {
  OTP_TTL_SECONDS,
  SESSION_TTL_SECONDS,
  acquireCooldown,
  deleteSession,
  enqueueSignupJob,
  formatRemainingTime,
  getCooldownTtl,
  getSession,
  releaseCooldown,
  setSession,
} from "../lib/redis.mjs";
import { sendTelegramMessage } from "../lib/telegram.mjs";

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const PHONE_REGEX = /^\+?[0-9][0-9\s\-().]{6,18}[0-9]$/;
const OTP_REGEX = /^[A-Za-z0-9]{4,10}$/;
const REFERRAL_CODE_REGEX = /^[A-Za-z0-9]{4,12}$/;

/**
 * Cooldown duration in seconds.
 * Defaults to 0 (disabled for testing). Set COOLDOWN_SECONDS=300 in Vercel to re-enable.
 */
function getCooldownSeconds() {
  const raw = process.env.COOLDOWN_SECONDS;
  if (raw === undefined || raw === "") {
    return 0;
  }
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed > 0 ? Math.floor(parsed) : 0;
}

/**
 * Constant-time secret token verification.
 * Checks byte lengths first so crypto.timingSafeEqual never throws on mismatched lengths.
 */
export function verifySecretToken(received, expected) {
  if (typeof received !== "string" || typeof expected !== "string" || expected.length === 0) {
    return false;
  }
  const a = Buffer.from(received, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) {
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}

/**
 * Validates and normalizes an email address or phone number.
 * Returns { valid, type, value } without logging PII.
 */
export function validateContact(input) {
  const trimmed = String(input || "").trim();
  if (EMAIL_REGEX.test(trimmed)) {
    return { valid: true, type: "email", value: trimmed.toLowerCase() };
  }
  if (PHONE_REGEX.test(trimmed)) {
    const digitsOnly = trimmed.replace(/[^\d+]/g, "");
    const digitCount = digitsOnly.replace(/\+/g, "").length;
    if (digitCount >= 7 && digitCount <= 15) {
      return { valid: true, type: "phone", value: digitsOnly };
    }
  }
  return { valid: false, type: null, value: null };
}

/**
 * Parses contact (email or phone) plus an optional Muse AI referral code from a single message.
 * Supported formats:
 *   - "user@example.com"
 *   - "user@example.com HBG0AB" / "user@example.com, HBG0AB"
 *   - "+1 (555) 123-4567 HBG0AB"
 *   - Pasted Muse share text containing an email/phone and "Code: HBG0AB"
 */
export function parseContactAndReferral(rawInput) {
  const text = String(rawInput || "").trim();
  if (!text) {
    return { valid: false, type: null, value: null, referralCode: null, referralError: false };
  }

  // 1. Direct whole-string contact (no referral code)
  const whole = validateContact(text);
  if (whole.valid) {
    return { ...whole, referralCode: null, referralError: false };
  }

  // 2. Check for explicit "Code: XXXXXX" pattern (e.g. pasted Muse referral share message)
  const codeLabelMatch = text.match(/\bCode:\s*([A-Za-z0-9]{4,12})\b/i);
  if (codeLabelMatch) {
    const extractedCode = codeLabelMatch[1].toUpperCase();
    const withoutShare = text
      .replace(/Check out Muse[\s\S]*$/i, "")
      .replace(/\bCode:\s*[A-Za-z0-9]{4,12}\b/i, "")
      .replace(/https?:\/\/\S+/gi, "")
      .replace(/[,|]+/g, " ")
      .trim();
    const contactRes = validateContact(withoutShare);
    if (contactRes.valid) {
      return { ...contactRes, referralCode: extractedCode, referralError: false };
    }
  }

  // 3. Check trailing token as referral code: "<email or phone> <CODE>"
  const trailingMatch = text.match(/^(.+?)[\s,|]+(\S+)$/);
  if (trailingMatch) {
    const candidateContact = trailingMatch[1].trim();
    const candidateCode = trailingMatch[2].trim();
    const contactRes = validateContact(candidateContact);
    if (contactRes.valid) {
      if (REFERRAL_CODE_REGEX.test(candidateCode)) {
        return {
          ...contactRes,
          referralCode: candidateCode.toUpperCase(),
          referralError: false,
        };
      }
      return {
        valid: false,
        type: null,
        value: null,
        referralCode: null,
        referralError: true,
      };
    }
  }

  return { valid: false, type: null, value: null, referralCode: null, referralError: false };
}

/**
 * Validates and normalizes an OTP/verification code (strips spaces and hyphens).
 */
export function validateOtp(input) {
  const cleaned = String(input || "").replace(/[\s-]+/g, "").trim();
  if (OTP_REGEX.test(cleaned)) {
    return { valid: true, value: cleaned };
  }
  return { valid: false, value: null };
}

/**
 * Triggers the GitHub Actions workflow via repository_dispatch.
 * Sends ONLY session_id and chat_id (never email/phone/OTP).
 */
async function triggerGithubWorkflow({ sessionId, chatId }) {
  const token = process.env.GITHUB_TOKEN;
  const owner = process.env.GITHUB_OWNER;
  const repo = process.env.GITHUB_REPO;

  if (!token || !owner || !repo) {
    throw new Error("Missing GITHUB_TOKEN, GITHUB_OWNER, or GITHUB_REPO");
  }

  const response = await fetch(`https://api.github.com/repos/${owner}/${repo}/dispatches`, {
    method: "POST",
    headers: {
      Accept: "application/vnd.github+json",
      Authorization: `Bearer ${token}`,
      "X-GitHub-Api-Version": "2022-11-28",
      "Content-Type": "application/json",
      "User-Agent": "muse-telegram-bot",
    },
    body: JSON.stringify({
      event_type: "create-muse-account",
      client_payload: {
        session_id: sessionId,
        chat_id: String(chatId),
      },
    }),
  });

  if (!response.ok) {
    throw new Error(`GitHub repository_dispatch failed with HTTP ${response.status}`);
  }
}

function parseCommand(text) {
  if (!text.startsWith("/")) {
    return null;
  }
  const firstToken = text.split(/\s+/)[0];
  return firstToken.split("@")[0].toLowerCase();
}

async function handleStart(chatId) {
  const msg = [
    "Welcome to the Muse AI Account Helper (US Runner).",
    "",
    "How it works:",
    "1. Send /create to start a new signup session.",
    "2. Reply with your email/phone — optionally add a referral code separated by a space (e.g. name@example.com HBG0AB).",
    "3. Our US runner starts signup (~15–60s).",
    "4. If Muse AI asks for a verification code (OTP), reply with the code here.",
    "",
    "Rules & Availability:",
    "• Service status: Online (US runner).",
    "• Privacy: Your email/phone and OTP are stored temporarily in encrypted Redis with short TTLs and deleted immediately after use.",
    "• Use /cancel at any time to clear your active session.",
  ].join("\n");

  await sendTelegramMessage(chatId, msg);
}

async function handleCreate(chatId, userId) {
  const existingSession = await getSession(chatId);
  if (existingSession) {
    await sendTelegramMessage(
      chatId,
      `You already have an active session (status: ${existingSession.status}). Please complete it or send /cancel first.`
    );
    return;
  }

  const cooldownSeconds = getCooldownSeconds();
  if (cooldownSeconds > 0) {
    const remainingSeconds = await getCooldownTtl(userId);
    if (remainingSeconds > 0) {
      await sendTelegramMessage(
        chatId,
        `Please wait ${formatRemainingTime(remainingSeconds)} before trying again.`
      );
      return;
    }
  }

  const now = Date.now();
  const session = {
    sessionId: crypto.randomUUID(),
    chatId: String(chatId),
    userId: String(userId),
    status: "awaiting_email",
    createdAt: now,
    updatedAt: now,
  };

  await setSession(chatId, session, SESSION_TTL_SECONDS);
  await sendTelegramMessage(
    chatId,
    [
      "Please reply with your email address or phone number.",
      "• Without referral: name@example.com",
      "• With referral code: name@example.com HBG0AB",
      "",
      "Send /cancel to abort.",
    ].join("\n")
  );
}

async function handleCancel(chatId) {
  const existingSession = await getSession(chatId);
  if (!existingSession) {
    await sendTelegramMessage(chatId, "You do not have an active session to cancel.");
    return;
  }

  // Intentionally does NOT clear cooldown:{user_id} once a workflow has already been triggered.
  await deleteSession(chatId);
  await sendTelegramMessage(
    chatId,
    "Your active session has been cancelled and your temporary data was cleared. (Note: any active 5-minute cooldown still applies.)"
  );
}

async function handlePlainText(chatId, userId, text) {
  const session = await getSession(chatId);
  if (!session) {
    await sendTelegramMessage(chatId, "No active session found. Send /create to begin or /start for instructions.");
    return;
  }

  if (session.status === "awaiting_email") {
    const parsed = parseContactAndReferral(text);
    if (!parsed.valid) {
      const hint = parsed.referralError
        ? "The referral code format looks invalid (expected 4–12 letters/numbers, e.g. name@example.com HBG0AB). Please try again or send /cancel."
        : "That doesn't look like a valid email or phone number. Send e.g. name@example.com (or name@example.com HBG0AB with a referral code), or /cancel.";
      await sendTelegramMessage(chatId, hint);
      return;
    }

    const cooldownSeconds = getCooldownSeconds();
    if (cooldownSeconds > 0) {
      // Atomically acquire the cooldown lock to prevent double-submit races.
      const acquired = await acquireCooldown(userId, cooldownSeconds);
      if (!acquired) {
        const remainingSeconds = await getCooldownTtl(userId);
        await deleteSession(chatId);
        await sendTelegramMessage(
          chatId,
          `Please wait ${formatRemainingTime(remainingSeconds)} before trying again.`
        );
        return;
      }
    }

    const updatedSession = {
      ...session,
      status: "queued",
      contact: parsed.value,
      contactType: parsed.type,
      ...(parsed.referralCode ? { referralCode: parsed.referralCode } : {}),
      updatedAt: Date.now(),
    };
    await setSession(chatId, updatedSession, SESSION_TTL_SECONDS);

    const runnerMode = (process.env.RUNNER_MODE || "github").trim().toLowerCase();

    try {
      if (runnerMode === "queue") {
        await enqueueSignupJob({
          sessionId: session.sessionId,
          chatId: String(chatId),
          queuedAt: Date.now(),
        });
      } else {
        await triggerGithubWorkflow({
          sessionId: session.sessionId,
          chatId,
        });
      }
    } catch (err) {
      // Roll back session (and cooldown if enabled) if dispatch/enqueue failed before any runner started.
      console.error("Runner dispatch error:", err instanceof Error ? err.message : "unknown");
      const rollbacks = [deleteSession(chatId)];
      if (cooldownSeconds > 0) {
        rollbacks.push(releaseCooldown(userId));
      }
      await Promise.allSettled(rollbacks);
      await sendTelegramMessage(
        chatId,
        "Failed to start the US signup runner right now. Please try /create again in a moment."
      );
      return;
    }

    const runnerLabel = runnerMode === "queue" ? "US VPS worker" : "GitHub Actions runner";
    const refNote = parsed.referralCode
      ? `\n🎁 Referral code (${parsed.referralCode}) saved — will attempt to redeem in Settings after signup.`
      : "";
    await sendTelegramMessage(
      chatId,
      `Signup is starting on ${runnerLabel}. I'll message you here if a verification code (OTP) is required.${refNote}`
    );
    return;
  }

  if (session.status === "awaiting_otp") {
    const validatedOtp = validateOtp(text);
    if (!validatedOtp.valid) {
      await sendTelegramMessage(
        chatId,
        "That doesn't look like a valid verification code. Please send the 4–10 character code you received, or /cancel."
      );
      return;
    }

    const updatedSession = {
      ...session,
      status: "otp_received",
      otp: validatedOtp.value,
      updatedAt: Date.now(),
    };
    await setSession(chatId, updatedSession, OTP_TTL_SECONDS);
    await sendTelegramMessage(chatId, "OTP received, verifying...");
    return;
  }

  await sendTelegramMessage(
    chatId,
    `Your signup is currently in progress (status: ${session.status}). Please wait for the next update, or send /cancel to abort.`
  );
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ ok: false, error: "Method Not Allowed" });
  }

  const receivedSecret = req.headers["x-telegram-bot-api-secret-token"];
  const expectedSecret = process.env.TELEGRAM_WEBHOOK_SECRET;
  if (!verifySecretToken(receivedSecret, expectedSecret)) {
    return res.status(401).json({ ok: false, error: "Unauthorized" });
  }

  try {
    const update = typeof req.body === "string" ? JSON.parse(req.body) : req.body;
    const message = update?.message;
    const chatId = message?.chat?.id;
    const userId = message?.from?.id ?? chatId;
    const text = typeof message?.text === "string" ? message.text.trim() : "";

    if (!chatId || !text) {
      return res.status(200).json({ ok: true });
    }

    const command = parseCommand(text);
    if (command === "/start") {
      await handleStart(chatId);
    } else if (command === "/create") {
      await handleCreate(chatId, userId);
    } else if (command === "/cancel") {
      await handleCancel(chatId);
    } else if (command) {
      await sendTelegramMessage(
        chatId,
        "Unknown command. Available commands: /start, /create, /cancel."
      );
    } else {
      await handlePlainText(chatId, userId, text);
    }
  } catch (err) {
    // Log only high-level error message (never request body, email, or OTP).
    console.error("Webhook handler error:", err instanceof Error ? err.message : "unknown");
  }

  // Always return 200 OK fast so Telegram does not retry-storm.
  return res.status(200).json({ ok: true });
}
