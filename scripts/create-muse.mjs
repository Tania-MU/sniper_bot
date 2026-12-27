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
import { sendTelegramMessage, sendTelegramPhoto } from "../lib/telegram.mjs";

const DEFAULT_SIGNUP_URL = "https://muse.ai";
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
    'input[placeholder="Mobile number or email"]',
    'input[type="email"]',
    'input[type="tel"]',
    'input[name="email"]',
    'input[name="phone"]',
    'input[name="identifier"]',
    'input[placeholder*="email" i]',
    'input[placeholder*="phone" i]',
  ],
  // Submit button for contact / onboarding steps
  submitContactButton: [
    'button[data-pel-click="login_contact_continue_click"]',
    'button[data-pel-click="login_birthday_continue_click"]',
    'button[type="submit"]',
    'button:has-text("Confirm")',
    'button:has-text("Continue")',
    'button:has-text("Next")',
    'button:has-text("Send code")',
    'button:has-text("Sign up")',
  ],
  // OTP / verification code input
  otpInput: [
    'input[autocomplete="one-time-code"]',
    'input[data-input-otp="true"]',
    'input[name="code"]',
    'input[name="otp"]',
    'input[placeholder*="code" i]',
    'input[aria-label*="code" i]',
  ],
  // Submit button for OTP step
  submitOtpButton: [
    'button[data-pel-click="login_otp_confirm_click"]',
    'button[type="submit"]',
    'button:has-text("Confirm")',
    'button:has-text("Verify")',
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
    "text=/isn.?t available in your (country|region)/i",
    "text=/not available in your (country|region)/i",
    "text=/region not supported/i",
    "text=/unavailable in your location/i",
    "text=/access denied/i",
  ],
  // Waitlist gate
  waitlistIndicators: [
    'button[data-pel-click="onboarding_join_waitlist_click"]',
    "text=/join the waitlist/i",
    "text=/you're on the list/i",
    "text=/waitlist/i",
  ],
  // Account already exists
  alreadyExistsIndicators: [
    "text=/already (have an account|exists|registered|in use|taken)/i",
  ],
  // Account creation succeeded (checked AFTER region_blocked & waitlist in detectPageState)
  successIndicators: [
    'button[data-pel-click="settings_menu_open_click"]',
    'a[data-pel-click="chat_tab_click"]',
    'button[data-pel-click="invite_friends_open_click"]',
    'button[data-pel-click="onboarding_settings_click"]',
    "text=/welcome to muse/i",
    "text=/account created/i",
    "text=/meet your muse/i",
    "text=/start chatting/i",
    "textarea",
    '[data-testid="dashboard"]',
  ],
  // Generic inline error indicators (do NOT include bare [role="alert"] since Muse has an empty live region)
  errorIndicators: [
    "text=/invalid code|incorrect code|code expired|wrong code/i",
    "text=/too many attempts|try again later|something went wrong/i",
  ],
  // Post-signup Settings & referral redemption selectors (live-verified on muse.ai)
  settingsMenuOpen: [
    'button[data-pel-click="settings_menu_open_click"]',
    'button[aria-label="Settings"]',
    'button[data-pel-click="onboarding_settings_click"]',
  ],
  settingsNavItem: [
    '[role="menuitem"][data-pel-click="settings_nav_click"]',
    '[role="menuitem"]:has-text("Settings")',
  ],
  redeemInviteRow: [
    '[role="dialog"] [role="button"]:has-text("Redeem invite code")',
    '[data-slot="list-cell"][role="button"]:has-text("Redeem invite code")',
  ],
  referralCodeInputs: [
    'input[aria-label="Invite code"]',
    'input[placeholder*="invite" i]',
    'input[placeholder*="referral" i]',
    'input[placeholder*="code" i]',
  ],
  referralSubmitButtons: [
    'button[data-pel-click="invite_redeem_submit_click"]',
    '[role="dialog"] button:has-text("Confirm")',
    'button:has-text("Redeem")',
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

/**
 * Closes any open Radix/shadcn listbox popover. While a Radix Select is open it sets
 * `pointer-events: none` on <body>, which makes every other click time out.
 */
async function closeOpenPopovers(page) {
  for (let i = 0; i < 3; i++) {
    const open = await page.locator('[role="listbox"]').first().isVisible().catch(() => false);
    if (!open) break;
    await page.keyboard.press("Escape").catch(() => {});
    await page.waitForTimeout(250);
  }
  await page
    .waitForFunction(() => getComputedStyle(document.body).pointerEvents !== "none", null, { timeout: 2_000 })
    .catch(() => {});
}

async function selectComboboxOption(page, comboboxLocator, candidateTexts) {
  const wanted = candidateTexts.map((c) => String(c).trim().toLowerCase());
  const hasWantedValue = async () => {
    const txt = ((await comboboxLocator.innerText().catch(() => "")) || "").trim().toLowerCase();
    return wanted.includes(txt);
  };

  // Already holds target value from an earlier step — do not re-open or count as a new edit
  if (await hasWantedValue()) {
    return false;
  }

  try {
    await closeOpenPopovers(page);
    await comboboxLocator.click({ timeout: 3_000 });
    const listbox = page.locator('[role="listbox"]').first();
    await listbox.waitFor({ state: "visible", timeout: 3_000 });

    for (const label of candidateTexts) {
      const option = listbox.getByRole("option", { name: String(label), exact: true }).first();
      if ((await option.count()) === 0) continue;
      await option.scrollIntoViewIfNeeded({ timeout: 3_000 }).catch(() => {});
      try {
        await option.click({ timeout: 3_000 });
      } catch {
        // Keyboard fallback: focus the option and confirm with Enter
        await option.focus().catch(() => {});
        await page.keyboard.press("Enter").catch(() => {});
      }
      break;
    }
  } catch {
    // Ignore and continue; final value check below decides success
  } finally {
    await closeOpenPopovers(page);
  }

  return hasWantedValue();
}

/**
 * Fills an input only if it is editable and does not already hold the target value.
 */
async function safeFill(locator, value) {
  if (!(await locator.isEditable({ timeout: 500 }).catch(() => false))) {
    return false;
  }
  if ((await locator.inputValue().catch(() => "")) === value) {
    return false;
  }
  await locator.fill(value, { timeout: 3_000 });
  return true;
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
export async function fillProfileDetailsIfPresent(page, profile) {
  let filled = false;

  const firstField = await findFirstVisible(page, SELECTORS.firstNameInput, 500);
  const lastField = await findFirstVisible(page, SELECTORS.lastNameInput, 500);
  if (firstField && (await safeFill(firstField, profile.firstName))) {
    filled = true;
  }
  if (lastField && (await safeFill(lastField, profile.lastName))) {
    filled = true;
  }
  if (!firstField && !lastField) {
    const fullField = await findFirstVisible(page, SELECTORS.fullNameInput, 500);
    if (fullField && (await safeFill(fullField, profile.fullName))) {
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
          if (!(await cb.isEnabled().catch(() => false))) continue;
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

/**
 * Returns non-PII info about whatever element sits on top of the button center (click interceptor).
 */
async function describeClickBlocker(buttonLocator) {
  try {
    return await buttonLocator.evaluate((btn) => {
      const r = btn.getBoundingClientRect();
      const top = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
      const bodyPe = getComputedStyle(document.body).pointerEvents;
      if (!top) return `no element at button center (body pointer-events: ${bodyPe})`;
      if (top === btn || btn.contains(top)) return `button is topmost (body pointer-events: ${bodyPe})`;
      const role = top.getAttribute("role");
      const slot = top.getAttribute("data-slot");
      return `<${top.tagName.toLowerCase()}${role ? ` role=${role}` : ""}${slot ? ` data-slot=${slot}` : ""}> covers button (body pointer-events: ${bodyPe})`;
    });
  } catch {
    return "unknown";
  }
}

/**
 * After a submit click, confirms something actually happened:
 * URL changed, button disappeared, or button became disabled (e.g. "Creating account…").
 */
async function didSubmitTakeEffect(page, buttonLocator, startUrl, timeoutMs = 4_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (page.url() !== startUrl) return true;
    if (!(await buttonLocator.isVisible().catch(() => false))) return true;
    if (!(await buttonLocator.isEnabled().catch(() => true))) return true;
    await page.waitForTimeout(300);
  }
  return false;
}

/**
 * Waits for the button to become enabled, then submits with escalating fallbacks:
 * 1. normal click  2. close popovers + force click  3. form.requestSubmit(button)
 */
export async function clickSubmitWhenEnabled(page, timeoutMs = 10_000) {
  await closeOpenPopovers(page);

  const submitBtn = await findFirstVisible(page, SELECTORS.submitContactButton, 3_000);
  if (!submitBtn) {
    return { clicked: false, reason: "submit button not found" };
  }

  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline && !(await submitBtn.isEnabled().catch(() => false))) {
    await page.waitForTimeout(400);
  }
  if (!(await submitBtn.isEnabled().catch(() => false))) {
    return { clicked: false, reason: "submit button remained disabled after filling fields" };
  }

  const startUrl = page.url();
  const blocker = await describeClickBlocker(submitBtn);
  const attempts = [
    { name: "click", run: () => submitBtn.click({ timeout: 4_000 }) },
    {
      name: "force-click",
      run: async () => {
        await closeOpenPopovers(page);
        await submitBtn.click({ timeout: 4_000, force: true });
      },
    },
    {
      name: "requestSubmit",
      run: () =>
        submitBtn.evaluate((btn) => {
          const form = btn.closest("form");
          if (form && typeof form.requestSubmit === "function") {
            form.requestSubmit(btn);
          } else {
            btn.click();
          }
        }),
    },
  ];

  for (const attempt of attempts) {
    try {
      await attempt.run();
    } catch (err) {
      console.log(`Submit attempt "${attempt.name}" failed: ${sanitizeReason(err instanceof Error ? err.message.split("\n")[0] : String(err))}`);
      continue;
    }
    if (await didSubmitTakeEffect(page, submitBtn, startUrl)) {
      if (attempt.name !== "click") {
        console.log(`Submit succeeded via fallback "${attempt.name}" (blocker: ${blocker}).`);
      }
      return { clicked: true, reason: null };
    }
    console.log(`Submit attempt "${attempt.name}" had no visible effect; trying next fallback.`);
  }

  return { clicked: false, reason: `submit click was blocked (${blocker})` };
}

/**
 * After submitting the Name + Birthday form, waits until it leaves the page.
 * Returns "left", "still_enabled" (form came back editable, likely a validation error), or "timeout".
 */
export async function waitForProfileFormToSettle(page, timeoutMs = 25_000) {
  const btn = page.locator('button[data-pel-click="login_birthday_continue_click"]').first();
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (!(await btn.isVisible().catch(() => false))) return "left";
    if (await btn.isEnabled().catch(() => false)) return "still_enabled";
    await page.waitForTimeout(500);
  }
  return "timeout";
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
  if (errLocator) {
    try {
      const text = (await errLocator.innerText({ timeout: 1000 })).trim();
      if (text) return sanitizeReason(text, secretsToRedact);
    } catch {
      // fall through
    }
  }
  // Check non-empty [role="alert"] text (Muse keeps an empty live-region alert in DOM)
  try {
    const alertText = await page.evaluate(() => {
      const alerts = Array.from(document.querySelectorAll('[role="alert"]'));
      return alerts.map((a) => (a.innerText || "").trim()).filter(Boolean).join(" | ");
    });
    if (alertText) {
      return sanitizeReason(alertText, secretsToRedact);
    }
  } catch {
    // ignore
  }
  return null;
}

async function detectPageState(page) {
  const currentUrl = page.url() || "";
  if (/auth\.meta\.com\/checkpoints/i.test(currentUrl)) {
    if (await findFirstVisible(page, SELECTORS.captchaIndicators, 400)) {
      return "captcha";
    }
    if (await findFirstVisible(page, SELECTORS.ageVerificationIndicators, 400)) {
      return "age_verification";
    }
    return "checkpoint";
  }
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
  // Check for "Finish creating your account" (Name + Birthday form)
  if (await findFirstVisible(page, ['button[data-pel-click="login_birthday_continue_click"]', 'div[data-testid="native-auth-name-fields"]'], 400)) {
    return "profile_required";
  }
  if (await findFirstVisible(page, SELECTORS.successIndicators, 400)) {
    return "success";
  }
  if (await findFirstVisible(page, SELECTORS.errorIndicators, 400)) {
    return "error";
  }
  // Check non-empty alert text
  const alertDetail = await extractErrorDetail(page);
  if (alertDetail) {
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

/**
 * Redeems a Muse referral code using the exact live-verified Settings flow:
 * 1. Click Settings icon (button[data-pel-click="settings_menu_open_click"])
 * 2. Click Settings menuitem ([role="menuitem"][data-pel-click="settings_nav_click"])
 * 3. Wait for "Redeem invite code" row ([role="dialog"] [role="button"]:has-text("Redeem invite code")) & click
 * 4. Type code into input[aria-label="Invite code"] & click button[data-pel-click="invite_redeem_submit_click"]
 * 5. Wait for "Congratulations! Your code redemption was successful."
 * Never throws — returns a status note to append to the success Telegram message.
 */
async function redeemReferralCodeInSettings(page, referralCode) {
  if (!referralCode) {
    return "";
  }
  try {
    await closeOpenPopovers(page);

    // Step 1: Open Settings menu
    const settingsBtn = await findFirstVisible(page, SELECTORS.settingsMenuOpen, 6_000);
    if (!settingsBtn) {
      return `\nℹ️ Referral code ${referralCode}: Settings button not visible yet—redeem manually in Settings within 48h.`;
    }
    await settingsBtn.click({ timeout: 4_000 });
    await page.waitForTimeout(500);

    // Step 2: Click "Settings" menuitem inside the dropdown (if menu opened)
    const settingsMenuItem = await findFirstVisible(page, SELECTORS.settingsNavItem, 3_000);
    if (settingsMenuItem) {
      await settingsMenuItem.click({ timeout: 4_000 });
    }

    // Step 3: Wait for "Loading invite redemption" to resolve into "Redeem invite code" row
    const redeemRow = await findFirstVisible(page, SELECTORS.redeemInviteRow, 10_000);
    if (!redeemRow) {
      return `\nℹ️ Referral code ${referralCode}: "Redeem invite code" option was not shown in Settings (may already be redeemed or outside 48h).`;
    }
    await redeemRow.click({ timeout: 4_000 });

    // Step 4: Fill Invite code inside "Redeem a code" dialog and click Confirm
    const codeInput = await findFirstVisible(page, SELECTORS.referralCodeInputs, 5_000);
    if (!codeInput) {
      return `\nℹ️ Referral code ${referralCode}: Invite code input did not appear—redeem manually in Settings within 48h.`;
    }
    await codeInput.click({ timeout: 3_000 });
    await codeInput.fill("");
    await codeInput.pressSequentially(referralCode, { delay: 60 });
    await page.waitForTimeout(400);

    const confirmBtn = await findFirstVisible(page, SELECTORS.referralSubmitButtons, 3_000);
    if (!confirmBtn) {
      return `\nℹ️ Referral code ${referralCode}: Confirm button not found in Redeem dialog.`;
    }
    const enableDeadline = Date.now() + 5_000;
    while (Date.now() < enableDeadline && !(await confirmBtn.isEnabled().catch(() => false))) {
      await page.waitForTimeout(250);
    }
    if (!(await confirmBtn.isEnabled().catch(() => false))) {
      return `\n⚠️ Referral code ${referralCode}: Confirm button stayed disabled (code format may be invalid).`;
    }
    await confirmBtn.click({ timeout: 4_000 });

    // Step 5: Wait up to 15s for confirmation or error inside the Redeem dialog
    const confirmDeadline = Date.now() + 15_000;
    while (Date.now() < confirmDeadline) {
      const dialogText = await page
        .evaluate(() => {
          const ds = Array.from(document.querySelectorAll('[role="dialog"]'));
          return ds.length ? (ds[ds.length - 1].innerText || "") : "";
        })
        .catch(() => "");

      if (/congratulations|redemption was successful|1 billion muse tokens/i.test(dialogText)) {
        return `\n🎁 Referral code ${referralCode} redeemed! Both accounts got 1 billion Muse tokens.`;
      }
      if (/invalid|expired|already redeemed|not eligible|error|something went wrong/i.test(dialogText)) {
        const cleanErr = sanitizeReason(dialogText, []);
        return `\n⚠️ Referral code ${referralCode} failed: "${cleanErr}"`;
      }
      await page.waitForTimeout(600);
    }

    return `\nℹ️ Referral code ${referralCode} submitted in Settings (confirmation text not detected within 15s—check Settings).`;
  } catch (err) {
    console.log("Referral redeem error:", err instanceof Error ? err.message : "unknown");
    return `\nℹ️ Referral code ${referralCode}: Auto-redeem encountered an error—redeem manually in Settings within 48h.`;
  }
}

function formatOutcomeMessage(state, { detail, location, phase, referralNote = "" }) {
  switch (state) {
    case "success":
      return `✅ Account Created: Your Muse AI account signup succeeded!${referralNote}`;
    case "waitlist":
      return "⏳ Waitlist: Muse AI placed this signup on the waitlist. Check your email/SMS for waitlist confirmation.";
    case "age_verification":
      return `🔞 Age Verification Stuck: Signup stopped at an age / date-of-birth verification step on Muse AI (${phase}).`;
    case "captcha":
      return `🧩 CAPTCHA Blocked: Muse AI / Meta displayed a CAPTCHA / anti-bot verification gate (${phase}). Automated signup stopped cleanly.`;
    case "checkpoint":
      return `🛡️ Meta Security Checkpoint: Meta redirected signup to a security/identity checkpoint at ${location} (${phase}). This usually happens on GitHub Actions datacenter IPs—configure a US ISP/residential PROXY_URL in GitHub Secrets and try again.`;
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
  const referralCode = session.referralCode ? String(session.referralCode).trim().toUpperCase() : null;
  const targetUrl = process.env.MUSE_SIGNUP_URL || DEFAULT_SIGNUP_URL;
  const profile = generateRandomProfile();
  const redactList = [contact, process.env.PROXY_URL || ""];
  const proxy = parseProxyUrl(process.env.PROXY_URL);
  const headless = process.env.HEADLESS !== "false";
  const debugScreenshots = process.env.DEBUG_SCREENSHOT !== "false";
  console.log(
    `Proxy configured: ${proxy ? "yes" : "no"} | Referral code provided: ${referralCode ? "yes" : "no"} | Headless: ${headless}`
  );

  let browser;
  let activePage = null;
  let finalMessage = null;
  let shouldSendScreenshot = false;
  const recentApiErrors = [];

  try {
    await setSession(
      chatId,
      { ...session, status: "running", updatedAt: Date.now() },
      RUNNING_SESSION_TTL_SECONDS
    );

    browser = await chromium.launch({
      headless,
      // Container-safe Chromium flags (required for Docker / Coolify / small VPS)
      args: [
        "--no-sandbox",
        "--disable-setuid-sandbox",
        "--disable-dev-shm-usage",
        "--disable-blink-features=AutomationControlled",
      ],
      ...(proxy ? { proxy } : {}),
    });

    const context = await browser.newContext({
      locale: "en-US",
      timezoneId: "America/New_York",
      viewport: { width: 1280, height: 800 },
      // Only override UA in headless mode; headed Chromium already sends a consistent real Chrome UA + Sec-CH-UA.
      ...(headless
        ? {
            userAgent:
              "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
          }
        : {}),
    });
    const page = await context.newPage();
    activePage = page;

    // Capture non-PII API error statuses (e.g. Meta GraphQL / auth errors behind "Something went wrong")
    page.on("response", async (res) => {
      try {
        const url = res.url();
        if (!/muse\.ai|meta\.com|facebook\.com/i.test(url)) return;
        const status = res.status();
        const ct = res.headers()["content-type"] || "";
        if (status >= 400) {
          const pathOnly = new URL(url).pathname;
          recentApiErrors.push(`HTTP ${status} ${pathOnly}`);
        } else if (ct.includes("json") && /graphql|api|auth|account|register|signup/i.test(url)) {
          const text = await res.text().catch(() => "");
          if (/"errors"\s*:|"error"\s*:|"error_msg"|"error_summary"/i.test(text)) {
            const pathOnly = new URL(url).pathname;
            const snippet = sanitizeReason(text, redactList).slice(0, 140);
            recentApiErrors.push(`${pathOnly}: ${snippet}`);
          }
        }
        if (recentApiErrors.length > 6) recentApiErrors.shift();
      } catch {
        // ignore response inspection errors
      }
    });

    console.log("Navigating to target site...");
    await page.goto(targetUrl, { waitUntil: "load", timeout: 60_000 });
    await page.waitForLoadState("networkidle", { timeout: 12_000 }).catch(() => {});
    await page.waitForTimeout(1_000);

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

    // Submit email/phone (never logged), verifying React hydration doesn't clear the input
    for (let attempt = 0; attempt < 3; attempt++) {
      await contactField.click();
      await contactField.fill(contact);
      await page.waitForTimeout(700);
      if ((await contactField.inputValue().catch(() => "")) === contact) {
        break;
      }
    }
    const submitBtn = await findFirstVisible(page, SELECTORS.submitContactButton, 3_000);
    if (submitBtn) {
      await submitBtn.click();
    } else {
      await contactField.press("Enter");
    }

    console.log("Submitted contact; awaiting response state...");
    await page.waitForTimeout(2_000);

    let postSubmitState = await waitForPageState(
      page,
      [
        "otp_required",
        "profile_required",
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

    // If Muse asks for Name + Birthday BEFORE OTP (e.g. already-verified email), fill it now
    if (postSubmitState === "profile_required") {
      console.log("Profile/birthday step appeared before OTP; filling random name and 22+ DOB...");
      await fillProfileDetailsIfPresent(page, profile);
      const clickRes = await clickSubmitWhenEnabled(page, 10_000);
      if (!clickRes.clicked) {
        const controls = await describeVisibleFormControls(page);
        console.log("Visible form controls (non-PII):", JSON.stringify(controls));
        finalMessage = `❌ Failed (profile step): ${clickRes.reason} at ${await safePageLocation(page)}.`;
        return;
      }
      const settle = await waitForProfileFormToSettle(page, 35_000);
      if (settle === "still_enabled") {
        const detail = await extractErrorDetail(page, redactList);
        if (recentApiErrors.length > 0) {
          console.log("Recent API errors (sanitized):", recentApiErrors.join(" || "));
        }
        shouldSendScreenshot = true;
        finalMessage = `❌ Failed (profile step): Meta rejected the name/birthday form${detail ? ` — "${detail}"` : ""}.`;
        return;
      }
      await page.waitForTimeout(1_500);
      postSubmitState = await waitForPageState(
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
    }

    if (postSubmitState !== "otp_required") {
      const referralNote =
        postSubmitState === "success" && referralCode
          ? await redeemReferralCodeInSettings(page, referralCode)
          : "";
      finalMessage = formatOutcomeMessage(postSubmitState, {
        detail: await extractErrorDetail(page, redactList),
        location: await safePageLocation(page),
        phase: "after contact submit",
        referralNote,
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

    // Type OTP sequentially so React/shadcn input-otp handlers fire cleanly and enable Confirm
    await otpField.click();
    await otpField.fill("");
    await otpField.pressSequentially(otpResult.otp, { delay: 60 });
    await page.waitForTimeout(1_000);

    // Click Confirm only if the OTP form didn't already auto-submit
    const otpStillVisible = await findFirstVisible(page, SELECTORS.otpInput, 800);
    if (otpStillVisible) {
      const submitOtpBtn = await findFirstVisible(page, SELECTORS.submitOtpButton, 3_000);
      if (submitOtpBtn) {
        const deadline = Date.now() + 8_000;
        let clicked = false;
        while (Date.now() < deadline) {
          if (!(await submitOtpBtn.isVisible().catch(() => false))) {
            clicked = true;
            break;
          }
          if (await submitOtpBtn.isEnabled().catch(() => false)) {
            await submitOtpBtn.click({ timeout: 5_000 });
            clicked = true;
            break;
          }
          await page.waitForTimeout(400);
        }
        if (!clicked) {
          const controls = await describeVisibleFormControls(page);
          console.log("OTP form controls (non-PII):", JSON.stringify(controls));
          finalMessage = `❌ Failed (OTP confirm): Confirm button remained disabled after entering OTP at ${await safePageLocation(page)}.`;
          return;
        }
      } else {
        await otpField.press("Enter");
      }
    }

    console.log("Submitted OTP; checking final signup outcome...");
    await page.waitForTimeout(2_500);

    // Handle up to 3 post-OTP onboarding steps (e.g. "Finish creating your account": First name + Last name + Birthday)
    for (let step = 1; step <= 3; step++) {
      const midState = await detectPageState(page);
      if (["success", "waitlist", "age_verification", "region_blocked", "captcha", "checkpoint", "already_exists"].includes(midState)) {
        break;
      }
      const didFill = await fillProfileDetailsIfPresent(page, profile);
      if (!didFill) {
        break;
      }
      console.log(`Filled post-OTP onboarding step ${step} (random name / 22+ DOB); continuing...`);
      const clickRes = await clickSubmitWhenEnabled(page, 10_000);
      if (!clickRes.clicked) {
        const controls = await describeVisibleFormControls(page);
        console.log("Visible form controls (non-PII):", JSON.stringify(controls));
        finalMessage = `❌ Failed (onboarding step ${step}): ${clickRes.reason} at ${await safePageLocation(page)}. Check Actions logs for exact field metadata.`;
        return;
      }
      const settle = await waitForProfileFormToSettle(page, 35_000);
      if (settle === "still_enabled") {
        const detail = await extractErrorDetail(page, redactList);
        if (recentApiErrors.length > 0) {
          console.log("Recent API errors (sanitized):", recentApiErrors.join(" || "));
        }
        shouldSendScreenshot = true;
        finalMessage = `❌ Failed (onboarding step ${step}): Meta rejected the name/birthday form${detail ? ` — "${detail}"` : ""}.`;
        return;
      }
      if (settle === "timeout") {
        break;
      }
      await page.waitForTimeout(1_500);
    }

    const finalState = await waitForPageState(
      page,
      [
        "success",
        "waitlist",
        "age_verification",
        "region_blocked",
        "captcha",
        "checkpoint",
        "already_exists",
        "error",
      ],
      25_000
    );

    if (finalState !== "success") {
      shouldSendScreenshot = true;
      if (recentApiErrors.length > 0) {
        console.log("Recent API errors (sanitized):", recentApiErrors.join(" || "));
      }
    }
    const referralNote =
      finalState === "success" && referralCode
        ? await redeemReferralCodeInSettings(page, referralCode)
        : "";
    finalMessage = formatOutcomeMessage(finalState, {
      detail: await extractErrorDetail(page, redactList),
      location: await safePageLocation(page),
      phase: "after OTP submit",
      referralNote,
    });
  } catch (err) {
    const safeErr = sanitizeReason(err instanceof Error ? err.message : String(err), redactList);
    console.error("Runner error:", safeErr);
    if (recentApiErrors.length > 0) {
      console.log("Recent API errors (sanitized):", recentApiErrors.join(" || "));
    }
    shouldSendScreenshot = true;
    finalMessage = `❌ Failed (runner error): ${safeErr}`;
  } finally {
    if (shouldSendScreenshot && debugScreenshots && activePage) {
      try {
        const png = await activePage.screenshot({ fullPage: false, timeout: 5_000 });
        const apiHint = recentApiErrors.length > 0 ? `\nAPI: ${recentApiErrors.at(-1)}` : "";
        await sendTelegramPhoto(chatId, png, `Debug screenshot${apiHint}`);
      } catch (err) {
        console.error("Debug screenshot error:", err instanceof Error ? err.message : "unknown");
      }
    }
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
