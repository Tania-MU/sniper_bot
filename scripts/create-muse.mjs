/**
 * Muse AI Account Creation Runner (Playwright + Upstash Redis + Telegram).
 *
 * Security & Privacy guarantees:
 * - Reads email/phone and OTP exclusively from Upstash Redis using SESSION_ID + CHAT_ID.
 * - Never logs email, phone, OTP, Redis tokens, Telegram tokens, or proxy credentials.
 * - Scrubs OTP from Redis immediately after reading and deletes session:{chat_id} in finally{}.
 * - Detects CAPTCHA, region blocks, and waitlists and reports them cleanly without bypassing CAPTCHAs.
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
  // Optional initial button/link to open the signup form on the landing page
  signUpTrigger: [
    'a:has-text("Sign up")',
    'button:has-text("Sign up")',
    'a:has-text("Get started")',
    'button:has-text("Get started")',
  ],
  // Email or phone input field
  contactInput: [
    'input[type="email"]',
    'input[type="tel"]',
    'input[name="email"]',
    'input[name="phone"]',
    'input[name="identifier"]',
    'input[placeholder*="email" i]',
    'input[placeholder*="phone" i]',
  ],
  // Submit button for email/phone step
  submitContactButton: [
    'button[type="submit"]',
    'button:has-text("Continue")',
    'button:has-text("Next")',
    'button:has-text("Send code")',
    'button:has-text("Sign up")',
  ],
  // OTP / verification code input
  otpInput: [
    'input[autocomplete="one-time-code"]',
    'input[name="code"]',
    'input[name="otp"]',
    'input[placeholder*="code" i]',
    'input[aria-label*="code" i]',
  ],
  // Submit button for OTP step
  submitOtpButton: [
    'button[type="submit"]',
    'button:has-text("Verify")',
    'button:has-text("Confirm")',
    'button:has-text("Continue")',
  ],
  // Indicators that a CAPTCHA / anti-bot gate appeared (stop & report — never bypass)
  captchaIndicators: [
    'iframe[src*="recaptcha"]',
    'iframe[src*="hcaptcha"]',
    'iframe[src*="challenges.cloudflare.com"]',
    '[data-sitekey]',
    'text=/verify you are human|captcha|security check/i',
  ],
  // Indicators that the region / IP is blocked
  regionBlockIndicators: [
    'text=/not available in your (country|region)/i',
    'text=/region not supported/i',
    'text=/unavailable in your location/i',
    'text=/access denied/i',
  ],
  // Indicators that signup landed on a waitlist
  waitlistIndicators: [
    'text=/waitlist/i',
    'text=/you\'re on the list/i',
    'text=/join the waitlist/i',
  ],
  // Indicators that account creation succeeded
  successIndicators: [
    'text=/welcome to muse/i',
    'text=/account created/i',
    'text=/finish setting up/i',
    '[data-testid="dashboard"]',
  ],
  // Generic inline error indicators (e.g. invalid OTP or rate limit)
  errorIndicators: [
    '[role="alert"]',
    'text=/invalid code|incorrect code|code expired/i',
    'text=/too many attempts|try again later/i',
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

async function detectPageState(page) {
  if (await findFirstVisible(page, SELECTORS.captchaIndicators, 400)) {
    return "captcha";
  }
  if (await findFirstVisible(page, SELECTORS.regionBlockIndicators, 400)) {
    return "region_blocked";
  }
  if (await findFirstVisible(page, SELECTORS.waitlistIndicators, 400)) {
    return "waitlist";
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
    return;
  }

  const contact = String(session.contact);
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
    if (initialState === "captcha") {
      finalMessage =
        "Muse AI displayed a CAPTCHA / anti-bot verification gate. Automated signup cannot proceed—please try again later or sign up manually.";
      return;
    }
    if (initialState === "region_blocked") {
      finalMessage =
        "Muse AI reported a region or IP restriction from this runner. If using datacenter IPs, configure PROXY_URL with a US residential/ISP proxy.";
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
      if (postClickState === "waitlist") {
        finalMessage = "Muse AI is currently showing a waitlist page instead of direct signup.";
      } else if (postClickState === "captcha") {
        finalMessage = "Muse AI displayed a CAPTCHA gate before signup. Automated signup stopped.";
      } else {
        finalMessage =
          "Could not locate the email/phone signup input on Muse AI. Selectors in scripts/create-muse.mjs may need updating.";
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
      ["otp_required", "captcha", "region_blocked", "waitlist", "success", "error"],
      25_000
    );

    if (postSubmitState === "captcha") {
      finalMessage =
        "Muse AI presented a CAPTCHA after submitting your contact details. Automated signup stopped cleanly.";
      return;
    }
    if (postSubmitState === "region_blocked") {
      finalMessage =
        "Muse AI blocked signup due to region/IP restrictions. Consider enabling a US ISP/residential PROXY_URL.";
      return;
    }
    if (postSubmitState === "waitlist") {
      finalMessage =
        "Muse AI placed this signup on a waitlist. Check your inbox/SMS for waitlist confirmation.";
      return;
    }
    if (postSubmitState === "success") {
      finalMessage = "Your Muse AI account signup appears to have succeeded!";
      return;
    }
    if (postSubmitState === "error") {
      finalMessage =
        "Muse AI returned an error after submitting your email/phone. Please verify your details and try again after the cooldown.";
      return;
    }
    if (postSubmitState !== "otp_required") {
      finalMessage =
        "Signup submitted, but the next page state was not recognized (no OTP prompt or confirmation detected). Selectors may need updating.";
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
      "Muse AI sent a verification code (OTP). Please reply here with the code within 3 minutes."
    );
    console.log("Waiting for OTP via Redis...");

    const otpResult = await pollForOtp(chatId, sessionId);
    if (otpResult.status === "cancelled") {
      console.log("Session cancelled while waiting for OTP.");
      return;
    }
    if (otpResult.status === "timeout" || !otpResult.otp) {
      finalMessage =
        "Verification timed out after 3 minutes without receiving an OTP. Your session has been cleared.";
      return;
    }

    const otpField = await findFirstVisible(page, SELECTORS.otpInput, 5_000);
    if (!otpField) {
      finalMessage =
        "The OTP input field is no longer visible on Muse AI (the page may have expired). Please try again later.";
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
      ["success", "waitlist", "region_blocked", "captcha", "error"],
      25_000
    );

    if (finalState === "success") {
      finalMessage = "Success! Your Muse AI account has been verified and created.";
    } else if (finalState === "waitlist") {
      finalMessage =
        "Verification succeeded, and Muse AI placed your account on the waitlist.";
    } else if (finalState === "region_blocked") {
      finalMessage =
        "Muse AI blocked completion due to region/IP restrictions. Try again with a US ISP/residential PROXY_URL.";
    } else if (finalState === "captcha") {
      finalMessage =
        "Muse AI triggered a CAPTCHA after OTP submission. Automated signup stopped.";
    } else if (finalState === "error") {
      finalMessage =
        "Muse AI rejected the verification code or returned an error. Please try /create again after the cooldown.";
    } else {
      finalMessage =
        "OTP was submitted, but Muse AI's final confirmation state could not be verified automatically. Please check your email/account directly.";
    }
  } catch (err) {
    console.error("Runner error:", err instanceof Error ? err.message : "unknown");
    finalMessage =
      "An unexpected error occurred during Muse AI signup. Your temporary session data has been cleared.";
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
