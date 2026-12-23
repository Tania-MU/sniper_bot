# sniper_bot (NextiPress Telegram bot)

Telegram bot backend: long polling + job queue + worker thread.
Commands: /start /help /ping /status (nextipress.shop check as a queued job).

## Run locally
TELEGRAM_BOT_TOKEN=... python3 bot.py

## Deploy (Altare App Hosting)
- Runtime: Python, start command: python3 bot.py (Procfile worker)
- Env var: TELEGRAM_BOT_TOKEN (set in console, never commit .env)
- No port needed: polling bot, not a web server.
- Only ONE instance may poll at a time, otherwise Telegram returns 409 Conflict.
