import test from "node:test";
import assert from "node:assert/strict";
import handler, {
  parseContactAndReferral,
  validateContact,
  validateOtp,
  verifySecretToken,
} from "../api/webhook.js";
import { formatRemainingTime } from "../lib/redis.mjs";
import { generateRandomProfile, parseProxyUrl } from "../scripts/create-muse.mjs";

function createMockRes() {
  const res = {
    statusCode: 200,
    body: null,
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(payload) {
      this.body = payload;
      return this;
    },
  };
  return res;
}

function createHarness({ githubShouldFail = false, cooldownSeconds = "300", runnerMode = "github" } = {}) {
  const store = new Map(); // key -> { value, ttl }
  const lists = new Map(); // key -> string[]
  const telegramMessages = [];
  const githubDispatches = [];

  process.env.TELEGRAM_BOT_TOKEN = "test-bot-token";
  process.env.TELEGRAM_WEBHOOK_SECRET = "super-secret-token-123";
  process.env.UPSTASH_REDIS_REST_URL = "https://mock-upstash.local";
  process.env.UPSTASH_REDIS_REST_TOKEN = "mock-redis-token";
  process.env.GITHUB_TOKEN = "mock-gh-token";
  process.env.GITHUB_OWNER = "acme";
  process.env.GITHUB_REPO = "muse-bot";
  process.env.RUNNER_MODE = runnerMode;
  if (cooldownSeconds === null) {
    delete process.env.COOLDOWN_SECONDS;
  } else {
    process.env.COOLDOWN_SECONDS = String(cooldownSeconds);
  }

  const originalFetch = globalThis.fetch;

  globalThis.fetch = async (url, options = {}) => {
    const urlStr = String(url);

    // Mock Upstash Redis REST API
    if (urlStr === "https://mock-upstash.local") {
      const args = JSON.parse(options.body);
      const [cmd, key, ...rest] = args;

      if (cmd === "GET") {
        const entry = store.get(key);
        return new Response(JSON.stringify({ result: entry ? entry.value : null }), {
          status: 200,
        });
      }
      if (cmd === "SET") {
        const value = rest[0];
        const hasNx = rest.includes("NX");
        const exIdx = rest.indexOf("EX");
        const ttl = exIdx !== -1 ? Number(rest[exIdx + 1]) : -1;
        if (hasNx && store.has(key)) {
          return new Response(JSON.stringify({ result: null }), { status: 200 });
        }
        store.set(key, { value, ttl });
        return new Response(JSON.stringify({ result: "OK" }), { status: 200 });
      }
      if (cmd === "DEL") {
        const existed = store.delete(key) ? 1 : 0;
        return new Response(JSON.stringify({ result: existed }), { status: 200 });
      }
      if (cmd === "TTL") {
        const entry = store.get(key);
        return new Response(JSON.stringify({ result: entry ? entry.ttl : -2 }), {
          status: 200,
        });
      }
      if (cmd === "LPUSH") {
        const arr = lists.get(key) || [];
        arr.unshift(rest[0]);
        lists.set(key, arr);
        return new Response(JSON.stringify({ result: arr.length }), { status: 200 });
      }
      if (cmd === "RPOP") {
        const arr = lists.get(key) || [];
        const item = arr.length > 0 ? arr.pop() : null;
        lists.set(key, arr);
        return new Response(JSON.stringify({ result: item }), { status: 200 });
      }
      throw new Error(`Unsupported mock Redis command: ${cmd}`);
    }

    // Mock Telegram sendMessage
    if (urlStr.startsWith("https://api.telegram.org/bottest-bot-token/sendMessage")) {
      const body = JSON.parse(options.body);
      telegramMessages.push(body);
      return new Response(JSON.stringify({ ok: true, result: { message_id: 1 } }), {
        status: 200,
      });
    }

    // Mock GitHub repository_dispatch
    if (urlStr === "https://api.github.com/repos/acme/muse-bot/dispatches") {
      const body = JSON.parse(options.body);
      githubDispatches.push(body);
      if (githubShouldFail) {
        return new Response("Internal Server Error", { status: 500 });
      }
      return new Response(null, { status: 204 });
    }

    throw new Error(`Unexpected fetch URL in test: ${urlStr}`);
  };

  return {
    store,
    lists,
    telegramMessages,
    githubDispatches,
    restore() {
      delete process.env.RUNNER_MODE;
      globalThis.fetch = originalFetch;
    },
  };
}

function makeWebhookReq({
  method = "POST",
  secret = "super-secret-token-123",
  chatId = 1001,
  userId = 2002,
  text = "/start",
} = {}) {
  return {
    method,
    headers: secret === null ? {} : { "x-telegram-bot-api-secret-token": secret },
    body: {
      message: {
        chat: { id: chatId },
        from: { id: userId },
        text,
      },
    },
  };
}

test("verifySecretToken handles matching, mismatched, and different-length secrets safely", () => {
  assert.equal(verifySecretToken("abc123", "abc123"), true);
  assert.equal(verifySecretToken("abc124", "abc123"), false);
  assert.equal(verifySecretToken("short", "much-longer-secret"), false);
  assert.equal(verifySecretToken(undefined, "abc123"), false);
  assert.equal(verifySecretToken("abc123", ""), false);
});

test("validateContact & validateOtp & formatRemainingTime & parseProxyUrl", () => {
  assert.deepEqual(validateContact("User@Example.COM "), {
    valid: true,
    type: "email",
    value: "user@example.com",
  });
  assert.deepEqual(validateContact("+1 (555) 123-4567"), {
    valid: true,
    type: "phone",
    value: "+15551234567",
  });
  assert.equal(validateContact("not-an-email").valid, false);

  assert.deepEqual(validateOtp("123-456"), { valid: true, value: "123456" });
  assert.equal(validateOtp("12").valid, false);

  assert.equal(formatRemainingTime(252), "4 minutes 12 seconds");
  assert.equal(formatRemainingTime(61), "1 minute 1 second");
  assert.equal(formatRemainingTime(45), "45 seconds");

  assert.deepEqual(parseProxyUrl("http://alice:s3cr3t@proxy.us.example:8080"), {
    server: "http://proxy.us.example:8080",
    username: "alice",
    password: "s3cr3t",
  });
  assert.equal(parseProxyUrl(""), undefined);
});

test("generateRandomProfile always creates a valid name and 22+ birth date", () => {
  const fixedNow = new Date("2026-12-24T00:00:00Z");
  for (let i = 0; i < 20; i++) {
    const p = generateRandomProfile(fixedNow);
    assert.ok(p.firstName.length > 0);
    assert.ok(p.lastName.length > 0);
    assert.equal(p.fullName, `${p.firstName} ${p.lastName}`);
    assert.match(p.iso, /^\d{4}-\d{2}-\d{2}$/);
    assert.match(p.us, /^\d{2}\/\d{2}\/\d{4}$/);
    const birthDate = new Date(`${p.iso}T00:00:00Z`);
    const ageYears = (fixedNow - birthDate) / (365.25 * 24 * 60 * 60 * 1000);
    assert.ok(ageYears >= 22, `Expected age >= 22, got ${ageYears}`);
  }
});

test("webhook rejects non-POST with 405 and invalid/mismatched-length secret with 401", async () => {
  const h = createHarness();
  try {
    const res405 = createMockRes();
    await handler(makeWebhookReq({ method: "GET" }), res405);
    assert.equal(res405.statusCode, 405);

    const res401 = createMockRes();
    await handler(makeWebhookReq({ secret: "short" }), res401);
    assert.equal(res401.statusCode, 401);
  } finally {
    h.restore();
  }
});

test("end-to-end flow: /start -> /create -> email -> dispatch -> /cancel preserves cooldown -> OTP", async () => {
  const h = createHarness();
  try {
    // 1. /start
    const resStart = createMockRes();
    await handler(makeWebhookReq({ text: "/start" }), resStart);
    assert.equal(resStart.statusCode, 200);
    assert.match(h.telegramMessages.at(-1).text, /Welcome to the Muse AI/);

    // 2. /create
    const resCreate = createMockRes();
    await handler(makeWebhookReq({ text: "/create" }), resCreate);
    assert.equal(resCreate.statusCode, 200);
    const createdSession = JSON.parse(h.store.get("session:1001").value);
    assert.equal(createdSession.status, "awaiting_email");
    assert.equal(h.store.get("session:1001").ttl, 600);

    // 3. Invalid contact should not trigger cooldown or GitHub
    await handler(makeWebhookReq({ text: "bad-input" }), createMockRes());
    assert.equal(h.store.has("cooldown:2002"), false);
    assert.equal(h.githubDispatches.length, 0);

    // 4. Valid email triggers cooldown, updates session, dispatches GitHub without PII
    await handler(makeWebhookReq({ text: "alice@example.com" }), createMockRes());
    assert.equal(h.store.has("cooldown:2002"), true);
    assert.equal(h.store.get("cooldown:2002").ttl, 300);
    const queuedSession = JSON.parse(h.store.get("session:1001").value);
    assert.equal(queuedSession.status, "queued");
    assert.equal(queuedSession.contact, "alice@example.com");

    assert.equal(h.githubDispatches.length, 1);
    assert.equal(h.githubDispatches[0].event_type, "create-muse-account");
    assert.deepEqual(Object.keys(h.githubDispatches[0].client_payload).sort(), [
      "chat_id",
      "session_id",
    ]);
    assert.equal(
      JSON.stringify(h.githubDispatches[0]).includes("alice@example.com"),
      false
    );

    // 5. Simulate Playwright transitioning session to awaiting_otp, then user sends OTP
    h.store.set("session:1001", {
      value: JSON.stringify({ ...queuedSession, status: "awaiting_otp" }),
      ttl: 300,
    });
    await handler(makeWebhookReq({ text: "654 321" }), createMockRes());
    const otpSession = JSON.parse(h.store.get("session:1001").value);
    assert.equal(otpSession.status, "otp_received");
    assert.equal(otpSession.otp, "654321");
    assert.equal(h.telegramMessages.at(-1).text, "OTP received, verifying...");

    // 6. /cancel clears session but preserves 5-minute cooldown
    await handler(makeWebhookReq({ text: "/cancel" }), createMockRes());
    assert.equal(h.store.has("session:1001"), false);
    assert.equal(h.store.has("cooldown:2002"), true);

    // 7. /create during cooldown reports remaining time
    await handler(makeWebhookReq({ text: "/create" }), createMockRes());
    assert.match(
      h.telegramMessages.at(-1).text,
      /Please wait 5 minutes 0 seconds before trying again\./
    );
  } finally {
    h.restore();
  }
});

test("GitHub dispatch failure rolls back session and cooldown and still returns 200 OK", async () => {
  const h = createHarness({ githubShouldFail: true });
  try {
    await handler(makeWebhookReq({ text: "/create" }), createMockRes());
    const res = createMockRes();
    await handler(makeWebhookReq({ text: "bob@example.com" }), res);
    assert.equal(res.statusCode, 200);
    assert.equal(h.store.has("session:1001"), false);
    assert.equal(h.store.has("cooldown:2002"), false);
    assert.match(h.telegramMessages.at(-1).text, /Failed to start the US signup runner/);
  } finally {
    h.restore();
  }
});

test("cooldown is disabled by default when COOLDOWN_SECONDS is unset", async () => {
  const h = createHarness({ cooldownSeconds: null });
  try {
    await handler(makeWebhookReq({ text: "/create" }), createMockRes());
    await handler(makeWebhookReq({ text: "test@example.com" }), createMockRes());
    assert.equal(h.store.has("cooldown:2002"), false);

    await handler(makeWebhookReq({ text: "/cancel" }), createMockRes());
    await handler(makeWebhookReq({ text: "/create" }), createMockRes());
    assert.equal(JSON.parse(h.store.get("session:1001").value).status, "awaiting_email");
  } finally {
    h.restore();
  }
});

test("parseContactAndReferral handles bare contact, inline code, and Muse share message", () => {
  assert.deepEqual(parseContactAndReferral("user@example.com"), {
    valid: true,
    type: "email",
    value: "user@example.com",
    referralCode: null,
    referralError: false,
  });

  assert.deepEqual(parseContactAndReferral("user@example.com hbg0ab"), {
    valid: true,
    type: "email",
    value: "user@example.com",
    referralCode: "HBG0AB",
    referralError: false,
  });

  assert.deepEqual(parseContactAndReferral("+1 (555) 123-4567 HBG0AB"), {
    valid: true,
    type: "phone",
    value: "+15551234567",
    referralCode: "HBG0AB",
    referralError: false,
  });

  const shareText = `user@example.com Check out Muse, your personal AI agent. Redeem my code in Settings within 48 hours of joining and we'll both get 1 billion Muse tokens.\n\nCode: HBG0AB\nhttps://muse.ai/join`;
  assert.deepEqual(parseContactAndReferral(shareText), {
    valid: true,
    type: "email",
    value: "user@example.com",
    referralCode: "HBG0AB",
    referralError: false,
  });

  assert.equal(parseContactAndReferral("user@example.com $$$").valid, false);
  assert.equal(parseContactAndReferral("user@example.com $$$").referralError, true);
});

test("RUNNER_MODE=queue enqueues job to Redis queue:muse with referral code in session", async () => {
  const h = createHarness({ cooldownSeconds: null, runnerMode: "queue" });
  try {
    await handler(makeWebhookReq({ text: "/create" }), createMockRes());
    await handler(makeWebhookReq({ text: "alice@example.com HBG0AB" }), createMockRes());

    assert.equal(h.githubDispatches.length, 0);
    const queuedItems = h.lists.get("queue:muse") || [];
    assert.equal(queuedItems.length, 1);

    const job = JSON.parse(queuedItems[0]);
    assert.equal(job.chatId, "1001");
    assert.equal(JSON.stringify(job).includes("alice@example.com"), false);

    const session = JSON.parse(h.store.get("session:1001").value);
    assert.equal(session.referralCode, "HBG0AB");
    assert.match(h.telegramMessages.at(-1).text, /Referral code \(HBG0AB\) saved/);
  } finally {
    h.restore();
  }
});
