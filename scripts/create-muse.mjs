/**
 * Muse AI Account Creation Runner (Playwright + Upstash Redis + Telegram).
 *
 * Security & Privacy guarantees:
 * - Reads email/phone and OTP exclusively from Upstash Redis using SESSION_ID + CHAT_ID.
 * - Never logs email, phone, OTP, Redis tokens, Telegram tokens, or proxy credentials.
 * - Scrubs OTP from Redis immediately after reading and deletes session:{chat_id} in finally{}.
 * - Detects and reports every outcome to Telegram:
 *   success, waitlist, age_verification, captcha, region_blocked, already_exists,
 *   invalid_otp/error, timeout, and unexpected failures with sanitized reason.
 */

import { chromium } from "playwright";
import {
  OTP_TTL_SECONDS,
  deleteSessionIfMatches,
  getSession,
  setSession,
} from "../lib/redis.mjs";
import { sendTelegramMessage } from "../lib/telegram.mjs";

const TARGET_URL = process.env.MUSE_SIGNUP_URL || "https://muse.ai";
const POLL_INTERVAL_MS = 3_000;
const OTP_TIMEOUT_MS = 180_000; // 3 minutes
const RUNNING_SESSION_TTL_SECONDS = 480; // 8 minutes (matches workflow timeout)

/**
 * Configurable selectors for https://muse.ai.
 * Update these placeholders to match live DOM attributes if Muse AI changes its signup UI.
 */
const SELECTORS = {
  signUpTrigger: [
    'a:has-text("Sign up")',
    'button:has-text("Sign up")',
    'a:has-text("Get started")',
    'button:has-text("Get started")',
  ],
  contactInput: [
    'input[type="email"]',
    'input[type="tel"]',
    'input[name="email"]',
    'input[name="phone"]',
    'input[name="identifier"]',
    'input[placeholder*="email" i]',
    'input[placeholder*="phone" i]',
  ],
  submitContactButton: [
    'button[type="submit"]',
    'button:has-text("Continue")',
    'button:has-text("Next")',
    'button:has-text("Send code")',
    'button:has-text("Sign up")',
  ],
  otpInput: [
    'input[autocomplete="one-time-code"]',
    'input[name="code"]',
    'input[name="otp"]',
    'input[placeholder*="code" i]',
    'input[aria-label*="code" i]',
  ],
  submitOtpButton: [
    'button[type="submit"]',
    'button:has-text("Verify")',
    'button:has-text("Confirm")',
    'button:has-text("Continue")',
  ],
  // CAPTCHA / anti-bot gate (stop & report — never bypass)
  captchaIndicators: [
    'iframe[src*="recaptcha"]',
    'iframe[src*="hcaptcha"]',
    'iframe[src*="challenges.cloudflare.com"]',
    "[data-sitekey]",
    "text=/verify you are human|captcha|security check/i",
  ],
  // Age / DOB verification gate
  ageVerificationIndicators: [
    'input[name*="birth" i]',
    'input[name*="dob" i]',
    'input[placeholder*="birth" i]',
    'input[aria-label*="birth" i]',
    "text=/age verification|verify your age|confirm your age|date of birth|enter your birthday|how old are you|must be at least (13|16|18)/i",
  ],
  // Region / IP restriction
  regionBlockIndicators: [
    "text=/not available in your (country|region)/i",
    "text=/region not supported/i",
    "text=/unavailable in your location/i",
    "text=/access denied/i",
  ],
  // Waitlist gate
  waitlistIndicators: [
    "text=/waitlist/i",
    "text=/you're on the list/i",
    "text=/join the waitlist/i",
  ],
  // Account already exists
  alreadyExistsIndicators: [
    "text=/already (have an account|exists|registered|in use|taken)/i",
  ],
  // Account creation succeeded
  successIndicators: [
    "text=/welcome to muse/i",
    "text=/account created/i",
    "text=/finish setting up/i",
    '[data-testid="dashboard"]',
  ],
  // Generic inline error indicators (e.g. invalid OTP or rate limit)
  errorIndicators: [
    '[role="alert"]',
    "text=/invalid code|incorrect code|code expired/i",
    "text=/too many attempts|try again later|something went wrong/i",
  ],
};

/**
 * Parses an optional PROXY_URL (e.g. http://user:pass@host:port) into Playwright's proxy config.
 */
export function parseProxyUrl(rawProxyUrl) {
  if (!rawProxyUrl || !rawProxyUrl.trim()) {
    return undefined;
  }
  const parsed = new URL(rawProxyUrl.trim());
  const proxy = {
    server: `${parsed.protocol}//${parsed.hostname}${parsed.port ? `:${parsed.port}` : ""}`,
  };
  if (parsed.username) {
    proxy.username = decodeURIComponent(parsed.username);
  }
  if (parsed.password) {
    proxy.password = decodeURIComponent(parsed.password);
  }
  return proxy;
}

/**
 * Strips any accidental contact/OTP/URL-query leakage and trims error text for Telegram.
 */
function sanitizeReason(rawText, secretsToRedact = []) {
  let clean = String(rawText || "Unknown error")
    .replace(/\s+/g, " ")
    .trim();

  for (const secret of secretsToRedact) {
    if (secret && secret.length >= 3) {
      clean = clean.split(secret).join("[redacted]");
    }
  }
  if (clean.length > 220) {
    clean = `${clean.slice(0, 217)}...`;
  }
  return clean;
}

async function safePageLocation(page) {
  try {
    const parsed = new URL(page.url());
    const title = await page.title().catch(() => "");
    return `${parsed.origin}${parsed.pathname}${title ? ` ("${title.slice(0, 60)}")` : ""}`;
  } catch {
    return "unknown page";
  }
}

async function findFirstVisible(page, selectorList, timeoutMs = 1500) {
  for (const selector of selectorList) {
    try {
      const locator = page.locator(selector).first();
      if (await locator.isVisible({ timeout: timeoutMs })) {
        return locator;
      }
    } catch {
      // Try next candidate selector
    }
  }
  return null;
}

async function extractErrorDetail(page, secretsToRedact = []) {
  const errLocator = await findFirstVisible(page, SELECTORS.errorIndicators, 600);
  if (!errLocator) {
    return null;
  }
  try {
    const text = await errLocator.innerText({ timeout: 1000 });
    return sanitizeReason(text, secretsToRedact);
  } catch {
    return null;
  }
}

async function detectPageState(page) {
  if (await findFirstVisible(page, SELECTORS.captchaIndicators, 400)) {
    return "captcha";
  }
  if (await findFirstVisible(page, SELECTORS.regionBlockIndicators, 400)) {
    return "region_blocked";
  }
  if (await findFirstVisible(page, SELECTORS.ageVerificationIndicators, 400)) {
    return "age_verification";
  }
  if (await findFirstVisible(page, SELECTORS.waitlistIndicators, 400)) {
    return "waitlist";
  }
  if (await findFirstVisible(page, SELECTORS.alreadyExistsIndicators, 400)) {
    return "already_exists";
  }
  if (await findFirstVisible(page, SELECTORS.otpInput, 400)) {
    return "otp_required";
  }
  if (await findFirstVisible(page, SELECTORS.successIndicators, 400)) {
    return "success";
  }
  if (await findFirstVisible(page, SELECTORS.errorIndicators, 400)) {
    return "error";
  }
  return "unknown";
}

async function waitForPageState(page, targetStates, timeoutMs = 20_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const state = await detectPageState(page);
    if (targetStates.includes(state)) {
      return state;
    }
    await page.waitForTimeout(1_000);
  }
  return "unknown";
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function pollForOtp(chatId, sessionId) {
  const deadline = Date.now() + OTP_TIMEOUT_MS;
  while (Date.now() < deadline) {
    const session = await getSession(chatId);
    if (!session || session.sessionId !== sessionId) {
      return { status: "cancelled", otp: null };
    }
    if (session.otp) {
      const otp = String(session.otp);
      // Immediately scrub OTP from Redis once read into memory.
      await setSession(
        chatId,
        {
          ...session,
          status: "verifying",
          otp: undefined,
          updatedAt: Date.now(),
        },
        OTP_TTL_SECONDS
      );
      return { status: "received", otp };
    }
    await sleep(POLL_INTERVAL_MS);
  }
  return { status: "timeout", otp: null };
}

function formatOutcomeMessage(state, { detail, location, phase }) {
  switch (state) {
    case "success":
      return "✅ Account Created: Your Muse AI account signup succeeded!";
    case "waitlist":
      return "⏳ Waitlist: Muse AI placed this signup on the waitlist. Check your email/SMS for waitlist confirmation.";
    case "age_verification":
      return `🔞 Age Verification Stuck: Signup stopped at an age / date-of-birth verification step on Muse AI (${phase}).`;
    case "captcha":
      return `🧩 CAPTCHA Blocked: Muse AI displayed a CAPTCHA / anti-bot verification gate (${phase}). Automated signup stopped cleanly.`;
    case "region_blocked":
      return `🌍 Region / IP Blocked: Muse AI blocked signup from this US runner (${phase}). Configure PROXY_URL with a US ISP/residential proxy and try again.`;
    case "already_exists":
      return "ℹ️ Account Already Exists: This email or phone number is already registered on Muse AI.";
    case "error":
      return `❌ Failed (${phase}): Muse AI returned an error${detail ? ` — "${detail}"` : ""}.`;
    default:
      return `❌ Failed (${phase}): Unrecognized page state at ${location}. Selectors in scripts/create-muse.mjs may need updating.`;
  }
}

async function main() {
  const sessionId = process.env.SESSION_ID?.trim();
  const chatId = process.env.CHAT_ID?.trim();

  if (!sessionId || !chatId) {
    throw new Error("SESSION_ID and CHAT_ID environment variables are required.");
  }

  console.log("Starting Muse AI signup runner.");

  const session = await getSession(chatId);
  if (!session || session.sessionId !== sessionId || !session.contact) {
    console.log("Session missing, expired, or cancelled before runner started.");
    await sendTelegramMessage(
      chatId,
      "❌ Failed (startup): Session was missing, expired, or cancelled before the US runner started."
    ).catch(() => {});
    return;
  }

  const contact = String(session.contact);
  const redactList = [contact, process.env.PROXY_URL || ""];
  const proxy = parseProxyUrl(process.env.PROXY_URL);
  console.log(`Proxy configured: ${proxy ? "yes" : "no"}`);

  let browser;
  let finalMessage = null;

  try {
    await setSession(
      chatId,
      { ...session, status: "running", updatedAt: Date.now() },
      RUNNING_SESSION_TTL_SECONDS
    );

    browser = await chromium.launch({
      headless: true,
      ...(proxy ? { proxy } : {}),
    });

    const context = await browser.newContext({
      locale: "en-US",
      timezoneId: "America/New_York",
      viewport: { width: 1280, height: 800 },
    });
    const page = await context.newPage();

    console.log("Navigating to target site...");
    await page.goto(TARGET_URL, { waitUntil: "domcontentloaded", timeout: 45_000 });
    await page.waitForTimeout(2_000);

    // Check immediate gates before interacting
    const initialState = await detectPageState(page);
    if (["captcha", "region_blocked", "age_verification", "waitlist"].includes(initialState)) {
      finalMessage = formatOutcomeMessage(initialState, {
        detail: await extractErrorDetail(page, redactList),
        location: await safePageLocation(page),
        phase: "initial page load",
      });
      return;
    }

    // Open signup form if contact input isn't visible yet
    let contactField = await findFirstVisible(page, SELECTORS.contactInput, 2_000);
    if (!contactField) {
      const signUpBtn = await findFirstVisible(page, SELECTORS.signUpTrigger, 3_000);
      if (signUpBtn) {
        await signUpBtn.click();
        await page.waitForTimeout(1_500);
      }
      contactField = await findFirstVisible(page, SELECTORS.contactInput, 8_000);
    }

    if (!contactField) {
      const postClickState = await detectPageState(page);
      const location = await safePageLocation(page);
      if (postClickState !== "unknown") {
        finalMessage = formatOutcomeMessage(postClickState, {
          detail: await extractErrorDetail(page, redactList),
          location,
          phase: "opening signup form",
        });
      } else {
        finalMessage = `❌ Failed (signup form): Could not locate the email/phone input on ${location}. Selectors in scripts/create-muse.mjs may need updating.`;
      }
      return;
    }

    // Submit email/phone (never logged)
    await contactField.fill(contact);
    const submitBtn = await findFirstVisible(page, SELECTORS.submitContactButton, 3_000);
    if (submitBtn) {
      await submitBtn.click();
    } else {
      await contactField.press("Enter");
    }

    console.log("Submitted contact; awaiting response state...");
    const postSubmitState = await waitForPageState(
      page,
      [
        "otp_required",
        "captcha",
        "region_blocked",
        "age_verification",
        "waitlist",
        "already_exists",
        "success",
        "error",
      ],
      25_000
    );

    if (postSubmitState !== "otp_required") {
      finalMessage = formatOutcomeMessage(postSubmitState, {
        detail: await extractErrorDetail(page, redactList),
        location: await safePageLocation(page),
        phase: "after contact submit",
      });
      return;
    }

    // OTP requested: verify session wasn't cancelled while browser was working
    const currentSession = await getSession(chatId);
    if (!currentSession || currentSession.sessionId !== sessionId) {
      console.log("Session was cancelled before OTP prompt.");
      return;
    }

    await setSession(
      chatId,
      { ...currentSession, status: "awaiting_otp", updatedAt: Date.now() },
      OTP_TTL_SECONDS
    );

    await sendTelegramMessage(
      chatId,
      "🔐 OTP Required: Muse AI sent a verification code. Please reply here with the code within 3 minutes."
    );
    console.log("Waiting for OTP via Redis...");

    const otpResult = await pollForOtp(chatId, sessionId);
    if (otpResult.status === "cancelled") {
      console.log("Session cancelled while waiting for OTP.");
      return;
    }
    if (otpResult.status === "timeout" || !otpResult.otp) {
      finalMessage =
        "⏱️ Timeout: No OTP received within 3 minutes. Your session has been cleared—send /create to try again.";
      return;
    }

    redactList.push(otpResult.otp);

    const otpField = await findFirstVisible(page, SELECTORS.otpInput, 5_000);
    if (!otpField) {
      finalMessage = `❌ Failed (OTP entry): The OTP input field is no longer visible at ${await safePageLocation(page)} (the page may have expired).`;
      return;
    }

    await otpField.fill(otpResult.otp);
    const submitOtpBtn = await findFirstVisible(page, SELECTORS.submitOtpButton, 3_000);
    if (submitOtpBtn) {
      await submitOtpBtn.click();
    } else {
      await otpField.press("Enter");
    }

    console.log("Submitted OTP; checking final signup outcome...");
    const finalState = await waitForPageState(
      page,
      [
        "success",
        "waitlist",
        "age_verification",
        "region_blocked",
        "captcha",
        "already_exists",
        "error",
      ],
      25_000
    );

    finalMessage = formatOutcomeMessage(finalState, {
      detail: await extractErrorDetail(page, redactList),
      location: await safePageLocation(page),
      phase: "after OTP submit",
    });
  } catch (err) {
    const safeErr = sanitizeReason(err instanceof Error ? err.message : String(err), redactList);
    console.error("Runner error:", safeErr);
    finalMessage = `❌ Failed (runner error): ${safeErr}`;
  } finally {
    if (browser) {
      await browser.close().catch(() => {});
    }
    // Always delete session (email + OTP) immediately after use.
    await deleteSessionIfMatches(chatId, sessionId).catch((err) => {
      console.error("Redis cleanup error:", err instanceof Error ? err.message : "unknown");
    });
    if (finalMessage) {
      await sendTelegramMessage(chatId, finalMessage).catch((err) => {
        console.error("Final Telegram notify error:", err instanceof Error ? err.message : "unknown");
      });
    }
  }
}

// Run only when executed directly (allows importing parseProxyUrl in unit tests).
if (import.meta.url === `file://${process.argv[1]?.replace(/\\/g, "/")}`) {
  main().catch((err) => {
    console.error("Fatal error:", err instanceof Error ? err.message : "unknown");
    process.exit(1);
  });
}
