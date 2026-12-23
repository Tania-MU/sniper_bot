# Muse AI Telegram Bot — Setup, Security & Deployment Guide

## 1. Environment Variables & Secrets Checklist

### A. Upstash Redis Setup
1. Create a free Redis database at [https://console.upstash.com](https://console.upstash.com) (choose a **US** region such as `us-east-1` for lowest latency to GitHub Actions `ubuntu-latest`).
2. Copy the **REST URL** (`UPSTASH_REDIS_REST_URL`) and **REST Token** (`UPSTASH_REDIS_REST_TOKEN`).
3. No manual key setup is required; the bot manages two key namespaces automatically:
   - `session:{chat_id}` (JSON state, `EX 600` / `EX 300`, deleted immediately after completion)
   - `cooldown:{user_id}` (timestamp lock, `EX 300` — 5-minute per-user cooldown)

### B. Vercel Environment Variables
Set these in **Vercel Project → Settings → Environment Variables** (Production & Preview):

| Variable | Description |
| :--- | :--- |
| `TELEGRAM_BOT_TOKEN` | Bot token from `@BotFather` |
| `TELEGRAM_WEBHOOK_SECRET` | Random secret string (`openssl rand -hex 32`) passed to Telegram `setWebhook` |
| `UPSTASH_REDIS_REST_URL` | Upstash REST URL (`https://...upstash.io`) |
| `UPSTASH_REDIS_REST_TOKEN` | Upstash REST Bearer token |
| `GITHUB_TOKEN` | Fine-grained GitHub PAT with **Contents: Read and write** (required for `repository_dispatch`) on your repo |
| `GITHUB_OWNER` | GitHub username or organization owning the repo |
| `GITHUB_REPO` | Repository name (e.g. `sniper_bot`) |

### C. GitHub Repository Secrets
Set these in **GitHub Repo → Settings → Secrets and variables → Actions**:

| Secret | Required | Description |
| :--- | :---: | :--- |
| `TELEGRAM_BOT_TOKEN` | Yes | Same Telegram bot token |
| `UPSTASH_REDIS_REST_URL` | Yes | Same Upstash REST URL |
| `UPSTASH_REDIS_REST_TOKEN` | Yes | Same Upstash REST token |
| `PROXY_URL` | Optional | US ISP/residential proxy (`http://user:pass@host:port`) if datacenter IPs are blocked |

---

## 2. Privacy & Security Notes
- **Zero PII in GitHub payloads or logs:** `repository_dispatch` carries only `session_id` and `chat_id`. Email/phone and OTP are fetched directly from Upstash Redis over TLS and are never logged.
- **Immediate PII scrubbing + TTL fallback:**
  - `scripts/create-muse.mjs` scrubs `otp` from Redis the instant it reads it, and deletes `session:{chat_id}` in its `finally` block (matching `sessionId` so a newer session is never overwritten).
  - Redis TTLs (`600s` for active sessions, `300s` for OTP wait) guarantee automatic expiration even on hard crashes.
- **Webhook authentication:** `api/webhook.js` checks `X-Telegram-Bot-Api-Secret-Token` using length check + `crypto.timingSafeEqual` before processing any update.
- **Per-user 5-minute cooldown:** Enforced via `cooldown:{user_id}` (`EX 300`, atomic `SET ... NX`). `/cancel` clears `session:{chat_id}` but intentionally preserves `cooldown:{user_id}` once a workflow has already been dispatched.
- **Egress privacy:** `.github/workflows/create-muse.yml` logs only the ISO country code from `ipinfo.io` (`Runner egress country: US`), never the full IP or session details.
- **CAPTCHA handling:** Playwright detects CAPTCHA gates and stops cleanly, notifying the user on Telegram.

---

## 3. Deploy, Register Webhook & Manual Test Commands

### A. Deploy to Vercel
```bash
# Install Vercel CLI if needed
npm i -g vercel

# Deploy to production
vercel --prod
```

### B. Register Telegram Webhook with `secret_token`
**Bash / macOS / Linux:**
```bash
export TELEGRAM_BOT_TOKEN="123456:ABC..."
export TELEGRAM_WEBHOOK_SECRET="your-random-secret-token"
export VERCEL_URL="https://your-project.vercel.app"

curl -sS -X POST "https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/setWebhook" \
  -H "Content-Type: application/json" \
  -d "{
    \"url\": \"${VERCEL_URL}/api/webhook\",
    \"secret_token\": \"${TELEGRAM_WEBHOOK_SECRET}\",
    \"allowed_updates\": [\"message\"]
  }"

# Verify webhook status
curl -sS "https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/getWebhookInfo"
```

**Windows PowerShell:**
```powershell
$token = "123456:ABC..."
$secret = "your-random-secret-token"
$vercelUrl = "https://your-project.vercel.app"

$body = @{
  url             = "$vercelUrl/api/webhook"
  secret_token    = $secret
  allowed_updates = @("message")
} | ConvertTo-Json

Invoke-RestMethod -Method Post -Uri "https://api.telegram.org/bot$token/setWebhook" -ContentType "application/json" -Body $body
Invoke-RestMethod -Method Get  -Uri "https://api.telegram.org/bot$token/getWebhookInfo"
```

### C. Run a Manual Test (`workflow_dispatch`)
1. Seed a temporary test session in Upstash Redis (replace `<CHAT_ID>`, `<SESSION_ID>`, and your Upstash credentials):
   ```bash
   curl -sS -X POST "${UPSTASH_REDIS_REST_URL}" \
     -H "Authorization: Bearer ${UPSTASH_REDIS_REST_TOKEN}" \
     -H "Content-Type: application/json" \
     -d '["SET","session:<CHAT_ID>","{\"sessionId\":\"test-123\",\"chatId\":\"<CHAT_ID>\",\"userId\":\"<CHAT_ID>\",\"status\":\"queued\",\"contact\":\"test@example.com\"}","EX",600]'
   ```
2. Trigger the workflow manually via GitHub CLI (or GitHub UI → Actions → **Create Muse AI Account** → **Run workflow**):
   ```bash
   gh workflow run create-muse.yml \
     -f session_id=test-123 \
     -f chat_id=<CHAT_ID>
   ```
3. Or test the webhook locally / against production by sending `/start` → `/create` → email in Telegram, then immediately sending `/create` again to verify the 5-minute cooldown message.
