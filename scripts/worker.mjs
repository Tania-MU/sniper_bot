/**
 * Persistent Upstash Redis Queue Worker for Altare Debian Container / US VPS.
 *
 * When Vercel has `RUNNER_MODE=queue`, `/create` pushes `{ sessionId, chatId }` jobs
 * onto `queue:muse`. This worker polls `RPOP queue:muse` and runs `scripts/create-muse.mjs`
 * locally with pre-installed Chromium (~2s startup instead of ~40s GitHub Actions cold-start).
 */

import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { deleteSessionIfMatches, dequeueSignupJob } from "../lib/redis.mjs";
import { sendTelegramMessage } from "../lib/telegram.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const RUNNER_SCRIPT = path.join(__dirname, "create-muse.mjs");
const HEARTBEAT_FILE = path.join(os.tmpdir(), "worker-heartbeat");
const POLL_MS = Number(process.env.WORKER_POLL_MS) || 2_500;
const MAX_CONCURRENCY = Math.max(1, Number(process.env.WORKER_CONCURRENCY) || 1);

function touchHeartbeat() {
  try {
    fs.writeFileSync(HEARTBEAT_FILE, String(Date.now()));
  } catch {
    // non-fatal
  }
}

async function logEgressCountry() {
  try {
    const res = await fetch("https://ipinfo.io/json");
    if (!res.ok) return;
    const info = await res.json();
    console.log(
      `[worker] Egress country: ${info.country || "UNKNOWN"} | region: ${info.region || "UNKNOWN"} | org: ${info.org || "UNKNOWN"}`
    );
  } catch {
    console.log("[worker] Could not verify egress country via ipinfo.io");
  }
}

const CHILD_TIMEOUT_MS = Number(process.env.WORKER_JOB_TIMEOUT_MS) || 420_000; // 7 minutes hard cap

function runSignupChild({ sessionId, chatId }) {
  return new Promise((resolve) => {
    let timedOut = false;
    const child = spawn(process.execPath, [RUNNER_SCRIPT], {
      stdio: "inherit",
      env: {
        ...process.env,
        SESSION_ID: String(sessionId),
        CHAT_ID: String(chatId),
      },
    });

    const killTimer = setTimeout(() => {
      timedOut = true;
      console.error("[worker] Signup child exceeded hard timeout; killing process.");
      child.kill("SIGKILL");
    }, CHILD_TIMEOUT_MS);

    child.on("close", async (code) => {
      clearTimeout(killTimer);
      if (timedOut) {
        await deleteSessionIfMatches(chatId, sessionId).catch(() => {});
        await sendTelegramMessage(
          chatId,
          "⏱️ Timeout (worker): Signup runner exceeded 7 minutes and was terminated. Session cleared."
        ).catch(() => {});
      } else if (code !== 0) {
        console.error(`[worker] Child exited with code ${code}`);
        await deleteSessionIfMatches(chatId, sessionId).catch(() => {});
        await sendTelegramMessage(
          chatId,
          `❌ Failed (worker): Signup runner exited unexpectedly (code ${code}). Session cleared.`
        ).catch(() => {});
      }
      resolve();
    });

    child.on("error", async (err) => {
      clearTimeout(killTimer);
      console.error("[worker] Failed to spawn runner:", err.message);
      await deleteSessionIfMatches(chatId, sessionId).catch(() => {});
      await sendTelegramMessage(
        chatId,
        "❌ Failed (worker): Could not start browser process on worker."
      ).catch(() => {});
      resolve();
    });
  });
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function startWorker() {
  console.log(`[worker] Starting Muse AI queue worker (concurrency=${MAX_CONCURRENCY}, poll=${POLL_MS}ms)...`);
  touchHeartbeat();
  setInterval(touchHeartbeat, 15_000).unref();
  await logEgressCountry();

  const active = new Set();

  while (true) {
    try {
      if (active.size >= MAX_CONCURRENCY) {
        await Promise.race(active);
        continue;
      }

      const job = await dequeueSignupJob();
      if (!job || !job.sessionId || !job.chatId) {
        await sleep(POLL_MS);
        continue;
      }

      console.log(`[worker] Picked up signup job (active=${active.size + 1}/${MAX_CONCURRENCY})`);
      const task = runSignupChild(job).finally(() => active.delete(task));
      active.add(task);
    } catch (err) {
      console.error("[worker] Poll error:", err instanceof Error ? err.message : "unknown");
      await sleep(5_000);
    }
  }
}

startWorker();
