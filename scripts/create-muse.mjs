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

import crypto from "node:crypto";
import { pathToFileURL } from "node:url";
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
  // Optional Name & Birth Date fields (auto-filled with random 22+ profile when shown)
  firstNameInput: [
    'input[name="firstName" i]',
    'input[name="first_name" i]',
    'input[autocomplete="given-name"]',
    'input[placeholder*="first name" i]',
  ],
  lastNameInput: [
    'input[name="lastName" i]',
    'input[name="last_name" i]',
    'input[autocomplete="family-name"]',
    'input[placeholder*="last name" i]',
  ],
  fullNameInput: [
    'input[name="name" i]',
    'input[name="fullName" i]',
    'input[name="full_name" i]',
    'input[autocomplete="name"]',
    'input[placeholder*="full name" i]',
    'input[placeholder*="your name" i]',
  ],
  dobDateInput: [
    'input[type="date"]',
  ],
  dobTextInput: [
    'input[name*="birth" i]',
    'input[name*="dob" i]',
    'input[autocomplete="bday"]',
    'input[placeholder*="MM/DD/YYYY" i]',
    'input[placeholder*="MM / DD / YYYY" i]',
    'input[placeholder*="birth" i]',
    'input[aria-label*="birth" i]',
  ],
  dobMonthSelect: [
    'select[name*="month" i]',
    'select[aria-label*="month" i]',
    'select[autocomplete="bday-month"]',
  ],
  dobDaySelect: [
    'select[name*="day" i]',
    'select[aria-label*="day" i]',
    'select[autocomplete="bday-day"]',
  ],
  dobYearSelect: [
    'select[name*="year" i]',
    'select[aria-label*="year" i]',
    'select[autocomplete="bday-year"]',
  ],
  dobMonthInput: [
    'input[name*="month" i]',
    'input[aria-label*="month" i]',
    'input[autocomplete="bday-month"]',
    'input[placeholder="MM" i]',
    'input[placeholder*="month" i]',
  ],
  dobDayInput: [
    'input[name*="day" i]',
    'input[aria-label*="day" i]',
    'input[autocomplete="bday-day"]',
    'input[placeholder="DD" i]',
    'input[placeholder*="day" i]',
  ],
  dobYearInput: [
    'input[name*="year" i]',
    'input[aria-label*="year" i]',
    'input[autocomplete="bday-year"]',
    'input[placeholder="YYYY" i]',
    'input[placeholder*="year" i]',
  ],
  // CAPTCHA / anti-bot gate (stop & report — never bypass)
  captchaIndicators: [
    'iframe[src*="recaptcha"]',
    'iframe[src*="hcaptcha"]',
    'iframe[src*="challenges.cloudflare.com"]',
    "[data-sitekey]",
    "text=/verify you are human|captcha|security check/i",
  ],
  // Hard age verification gate (e.g., ID upload, selfie check, or age restriction block)
  ageVerificationIndicators: [
    "text=/verify your age|age verification required|upload.*(id|document)|government id|selfie.*age|unable to verify your age|age restricted|must be at least (13|16|18)/i",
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

const FIRST_NAMES = [
  "Alex", "Jordan", "Taylor", "Morgan", "Casey", "Riley", "Cameron", "Avery",
  "Quinn", "Parker", "Logan", "Peyton", "Skyler", "Drew", "Hayden", "Rowan",
  "Liam", "Noah", "Ethan", "Lucas", "Mason", "Maya", "Chloe", "Zoe",
];
const LAST_NAMES = [
  "Carter", "Bennett", "Brooks", "Hayes", "Foster", "Reed", "Morgan", "Cooper",
  "Bailey", "Parker", "Collins", "Stewart", "Morris", "Rogers", "Cook", "Bell",
  "Murphy", "Rivera", "Howard", "Ward", "Torres", "Peterson", "Gray", "James",
];
const MONTH_NAMES = [
  "January", "February", "March", "April", "May", "June",
  "July", "August", "September", "October", "November", "December",
];

function pickRandom(list) {
  return list[crypto.randomInt(0, list.length)];
}

/**
 * Generates a random name and a random birth date guaranteed to be 22+ years old.
 */
export function generateRandomProfile(now = new Date()) {
  const firstName = pickRandom(FIRST_NAMES);
  const lastName = pickRandom(LAST_NAMES);
  const currentYear = now.getUTCFullYear();
  // Between 23 and 36 years prior guarantees >= 22 years old regardless of month/day.
  const year = crypto.randomInt(currentYear - 36, currentYear - 22);
  const month = crypto.randomInt(1, 13);
  const day = crypto.randomInt(1, 29);

  const mm = String(month).padStart(2, "0");
  const dd = String(day).padStart(2, "0");
  const yyyy = String(year);

  return {
    firstName,
    lastName,
    fullName: `${firstName} ${lastName}`,
    year: yyyy,
    month: String(month),
    monthPadded: mm,
    monthName: MONTH_NAMES[month - 1],
    day: String(day),
    dayPadded: dd,
    iso: `${yyyy}-${mm}-${dd}`,
    us: `${mm}/${dd}/${yyyy}`,
  };
}

async function selectBestOption(locator, candidates) {
  for (const candidate of candidates) {
    try {
      await locator.selectOption(candidate, { timeout: 1000 });
      return true;
    } catch {
      // Try next candidate value/label
    }
  }
  return false;
}

async function selectComboboxOption(page, comboboxLocator, candidateTexts) {
  try {
    await comboboxLocator.click({ timeout: 2000 });
    await page.waitForTimeout(300);
    for (const label of candidateTexts) {
      const exactOption = page
        .locator('[role="option"]')
        .filter({ hasText: new RegExp(`^${label}$`, "i") })
        .first();
      if (await exactOption.isVisible({ timeout: 400 }).catch(() => false)) {
        await exactOption.click();
        return true;
      }
    }
    // Close dropdown if nothing matched
    await page.keyboard.press("Escape").catch(() => {});
  } catch {
    // Ignore and continue
  }
  return false;
}

/**
 * Logs only non-PII form control metadata (tag/type/name/placeholder/role) for debugging.
 */
async function describeVisibleFormControls(page) {
  try {
    return await page.evaluate(() => {
      const els = Array.from(
        document.querySelectorAll('input, select, button[role="combobox"], button[type="submit"]')
      );
      return els
        .filter((el) => el.offsetParent !== null)
        .slice(0, 12)
        .map((el) => ({
          tag: el.tagName.toLowerCase(),
          type: el.getAttribute("type"),
          name: el.getAttribute("name"),
          placeholder: el.getAttribute("placeholder"),
          role: el.getAttribute("role"),
          ariaLabel: el.getAttribute("aria-label"),
          disabled: el.hasAttribute("disabled") || el.getAttribute("aria-disabled") === "true",
          dataPelClick: el.getAttribute("data-pel-click"),
        }));
    });
  } catch {
    return [];
  }
}

/**
 * Auto-fills any visible Name and Birth Date (22+) fields on the current page.
 * Supports native inputs, split MM/DD/YYYY inputs, native <select>, and Radix/shadcn comboboxes.
 * Returns true if at least one field was filled.
 */
async function fillProfileDetailsIfPresent(page, profile) {
  let filled = false;

  const firstField = await findFirstVisible(page, SELECTORS.firstNameInput, 500);
  const lastField = await findFirstVisible(page, SELECTORS.lastNameInput, 500);
  if (firstField) {
    await firstField.fill(profile.firstName);
    filled = true;
  }
  if (lastField) {
    await lastField.fill(profile.lastName);
    filled = true;
  }
  if (!firstField && !lastField) {
    const fullField = await findFirstVisible(page, SELECTORS.fullNameInput, 500);
    if (fullField) {
      await fullField.fill(profile.fullName);
      filled = true;
    }
  }

  // Birth date priority:
  // 1. Native <input type="date">
  // 2. Separate Month / Day / Year <select> or <input> fields (checked BEFORE single text DOB!)
  // 3. Radix / shadcn [role="combobox"] dropdowns for Month / Day / Year
  // 4. Single text DOB input (typed with pressSequentially for React masked inputs)
  const dateInput = await findFirstVisible(page, SELECTORS.dobDateInput, 500);
  if (dateInput) {
    await dateInput.fill(profile.iso);
    filled = true;
  } else {
    const monthSelect = await findFirstVisible(page, SELECTORS.dobMonthSelect, 400);
    const daySelect = await findFirstVisible(page, SELECTORS.dobDaySelect, 400);
    const yearSelect = await findFirstVisible(page, SELECTORS.dobYearSelect, 400);
    const monthInput = !monthSelect ? await findFirstVisible(page, SELECTORS.dobMonthInput, 400) : null;
    const dayInput = !daySelect ? await findFirstVisible(page, SELECTORS.dobDayInput, 400) : null;
    const yearInput = !yearSelect ? await findFirstVisible(page, SELECTORS.dobYearInput, 400) : null;

    if (monthSelect || daySelect || yearSelect || monthInput || dayInput || yearInput) {
      if (monthSelect) {
        const ok = await selectBestOption(monthSelect, [
          { value: profile.monthPadded },
          { value: profile.month },
          { label: profile.monthName },
          { label: profile.monthName.slice(0, 3) },
        ]);
        if (ok) filled = true;
      }
      if (daySelect) {
        const ok = await selectBestOption(daySelect, [
          { value: profile.dayPadded },
          { value: profile.day },
          { label: profile.day },
        ]);
        if (ok) filled = true;
      }
      if (yearSelect) {
        const ok = await selectBestOption(yearSelect, [
          { value: profile.year },
          { label: profile.year },
        ]);
        if (ok) filled = true;
      }
      if (monthInput) {
        await monthInput.click();
        await monthInput.fill(profile.monthPadded);
        filled = true;
      }
      if (dayInput) {
        await dayInput.click();
        await dayInput.fill(profile.dayPadded);
        filled = true;
      }
      if (yearInput) {
        await yearInput.click();
        await yearInput.fill(profile.year);
        filled = true;
      }
    } else {
      // Check Radix / shadcn custom comboboxes (e.g. Month / Day / Year buttons)
      const comboboxes = page.locator('button[role="combobox"]');
      const comboCount = await comboboxes.count().catch(() => 0);
      if (comboCount > 0) {
        for (let i = 0; i < Math.min(comboCount, 4); i++) {
          const cb = comboboxes.nth(i);
          if (!(await cb.isVisible().catch(() => false))) continue;
          const label = ((await cb.innerText().catch(() => "")) + " " + (await cb.getAttribute("aria-label").catch(() => ""))).toLowerCase();
          if (label.includes("month")) {
            if (await selectComboboxOption(page, cb, [profile.monthName, profile.monthName.slice(0, 3), profile.monthPadded, profile.month])) {
              filled = true;
            }
          } else if (label.includes("day")) {
            if (await selectComboboxOption(page, cb, [profile.day, profile.dayPadded])) {
              filled = true;
            }
          } else if (label.includes("year")) {
            if (await selectComboboxOption(page, cb, [profile.year])) {
              filled = true;
            }
          }
        }
      }

      if (!filled) {
        const textDob = await findFirstVisible(page, SELECTORS.dobTextInput, 500);
        if (textDob) {
          await textDob.click();
          await textDob.fill("");
          await textDob.pressSequentially(profile.us, { delay: 35 });
          filled = true;
        }
      }
    }
  }

  // Also check any unchecked Terms/Age checkbox on the onboarding step
  const checkbox = page.locator('input[type="checkbox"], button[role="checkbox"]').first();
  if (await checkbox.isVisible({ timeout: 300 }).catch(() => false)) {
    const isChecked =
      (await checkbox.getAttribute("aria-checked").catch(() => null)) === "true" ||
      (await checkbox.isChecked().catch(() => false));
    if (!isChecked) {
      await checkbox.click().catch(() => {});
      filled = true;
    }
  }

  return filled;
}

async function clickSubmitWhenEnabled(page, timeoutMs = 8_000) {
  const submitBtn = await findFirstVisible(page, SELECTORS.submitContactButton, 3_000);
  if (!submitBtn) {
    return { clicked: false, reason: "submit button not found" };
  }
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await submitBtn.isEnabled().catch(() => false)) {
      await submitBtn.click({ timeout: 5_000 });
      return { clicked: true, reason: null };
    }
    await page.waitForTimeout(400);
  }
  return { clicked: false, reason: "submit button remained disabled after filling fields" };
}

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
  const profile = generateRandomProfile();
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

    // Fill any visible Name / Birth Date (22+) fields alongside contact input
    await fillProfileDetailsIfPresent(page, profile);

    // Submit email/phone (never logged)
    await contactField.fill(contact);
    const submitBtn = await findFirstVisible(page, SELECTORS.submitContactButton, 3_000);
    if (submitBtn) {
      await submitBtn.click();
    } else {
      await contactField.press("Enter");
    }

    console.log("Submitted contact; awaiting response state...");
    await page.waitForTimeout(2_000);

    // If a separate Name / DOB step appeared after contact submit, fill and continue
    if (await fillProfileDetailsIfPresent(page, profile)) {
      console.log("Filled random name and 22+ birth date step; continuing...");
      const nextBtn = await findFirstVisible(page, SELECTORS.submitContactButton, 3_000);
      if (nextBtn) {
        await nextBtn.click();
      }
    }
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
    await page.waitForTimeout(2_500);

    // Handle up to 3 post-OTP onboarding steps (e.g. Birthday -> Name -> Finish)
    for (let step = 1; step <= 3; step++) {
      const midState = await detectPageState(page);
      if (["success", "waitlist", "age_verification", "region_blocked", "captcha", "already_exists"].includes(midState)) {
        break;
      }
      const didFill = await fillProfileDetailsIfPresent(page, profile);
      if (!didFill) {
        break;
      }
      console.log(`Filled post-OTP onboarding step ${step} (random name / 22+ DOB); continuing...`);
      const clickRes = await clickSubmitWhenEnabled(page, 8_000);
      if (!clickRes.clicked) {
        const controls = await describeVisibleFormControls(page);
        console.log("Visible form controls (non-PII):", JSON.stringify(controls));
        finalMessage = `❌ Failed (onboarding step ${step}): ${clickRes.reason} at ${await safePageLocation(page)}. Check Actions logs for exact field metadata.`;
        return;
      }
      await page.waitForTimeout(2_500);
    }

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

// Run only when executed directly (allows importing helpers in unit tests).
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error("Fatal error:", err instanceof Error ? err.message : "unknown");
    process.exit(1);
  });
}
