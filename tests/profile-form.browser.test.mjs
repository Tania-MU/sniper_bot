import test from "node:test";
import assert from "node:assert/strict";
import { chromium } from "playwright";
import {
  clickSubmitWhenEnabled,
  fillProfileDetailsIfPresent,
  generateRandomProfile,
  waitForProfileFormToSettle,
} from "../scripts/create-muse.mjs";

/**
 * Local replica of Muse's "Finish creating your account" form:
 * - First/Last name inputs
 * - Radix-style Month/Day/Year comboboxes that set body pointer-events:none while open
 * - Confirm button disabled until valid, then "Creating account…" and the form leaves
 * - Optional invisible overlay covering Confirm (simulates click interception)
 */
function fixtureHtml({ blockConfirm = false } = {}) {
  return `<!doctype html><html><body>
<main>
  <h1>Finish creating your account</h1>
  <form id="f" novalidate>
    <div data-testid="native-auth-name-fields">
      <input aria-label="First name" placeholder="First name" autocomplete="given-name">
      <input aria-label="Last name" placeholder="Last name" autocomplete="family-name">
    </div>
    <fieldset>
      <button type="button" role="combobox" aria-label="Month" data-key="month">December</button>
      <button type="button" role="combobox" aria-label="Day" data-key="day">24</button>
      <button type="button" role="combobox" aria-label="Year" data-key="year">2026</button>
    </fieldset>
    <div style="position:relative;display:inline-block">
      <button type="submit" disabled data-slot="button" data-pel-click="login_birthday_continue_click">Confirm</button>
      ${blockConfirm ? '<div id="overlay" style="position:absolute;inset:-4px;background:transparent;z-index:10"></div>' : ""}
    </div>
  </form>
</main>
<script>
  const months = ["January","February","March","April","May","June","July","August","September","October","November","December"];
  const options = {
    month: months,
    day: Array.from({ length: 31 }, (_, i) => String(i + 1)),
    year: Array.from({ length: 127 }, (_, i) => String(2026 - i)),
  };
  const form = document.getElementById("f");
  const btn = form.querySelector('button[type="submit"]');
  const [first, last] = form.querySelectorAll("input");

  function validate() {
    const year = Number(form.querySelector('[data-key="year"]').textContent);
    btn.disabled = !(first.value && last.value && year <= 2004);
  }
  first.addEventListener("input", validate);
  last.addEventListener("input", validate);

  form.querySelectorAll('[role="combobox"]').forEach((cb) => {
    cb.addEventListener("click", () => {
      const lb = document.createElement("div");
      lb.setAttribute("role", "listbox");
      lb.style.cssText = "position:fixed;top:0;left:300px;height:200px;overflow:auto;background:#fff;pointer-events:auto;z-index:100";
      for (const v of options[cb.dataset.key]) {
        const o = document.createElement("div");
        o.setAttribute("role", "option");
        o.textContent = v;
        o.style.cssText = "padding:4px;cursor:pointer";
        o.addEventListener("click", () => {
          cb.textContent = v;
          lb.remove();
          document.body.style.pointerEvents = "";
          validate();
        });
        lb.appendChild(o);
      }
      document.body.appendChild(lb);
      document.body.style.pointerEvents = "none";
      document.addEventListener("keydown", function esc(e) {
        if (e.key === "Escape") {
          lb.remove();
          document.body.style.pointerEvents = "";
          document.removeEventListener("keydown", esc);
        }
      });
    });
  });

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    btn.disabled = true;
    btn.textContent = "Creating account…";
    first.disabled = true;
    last.disabled = true;
    setTimeout(() => { document.querySelector("main").innerHTML = "<h1>Join the waitlist for Muse</h1>"; }, 1200);
  });
</script>
</body></html>`;
}

async function runScenario(opts) {
  const browser = await chromium.launch({ headless: true });
  try {
    const page = await browser.newPage();
    await page.setContent(fixtureHtml(opts));
    const profile = generateRandomProfile();

    const filled = await fillProfileDetailsIfPresent(page, profile);
    assert.equal(filled, true, "profile fields should be filled");

    // Calling fill again on the exact same already-filled form must be a no-op (prevents step-2 double-submit)
    assert.equal(await fillProfileDetailsIfPresent(page, profile), false);

    const year = await page.locator('[data-key="year"]').innerText();
    assert.equal(year, profile.year, "Radix year combobox should match the 22+ profile year");
    assert.notEqual(
      await page.evaluate(() => getComputedStyle(document.body).pointerEvents),
      "none",
      "no popover should remain open"
    );

    const clickRes = await clickSubmitWhenEnabled(page, 5_000);
    assert.deepEqual(clickRes, { clicked: true, reason: null });

    const settle = await waitForProfileFormToSettle(page, 5_000);
    assert.equal(settle, "left");
    assert.match(await page.locator("h1").innerText(), /waitlist/i);

    // Re-running fill after the form left must be a no-op (no hanging on disabled fields)
    assert.equal(await fillProfileDetailsIfPresent(page, profile), false);
  } finally {
    await browser.close();
  }
}

test("Muse-like birthday form: fills Radix comboboxes and submits normally", async () => {
  await runScenario({ blockConfirm: false });
});

test("Muse-like birthday form: submits via fallback when Confirm click is intercepted", async () => {
  await runScenario({ blockConfirm: true });
});
