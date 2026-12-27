#!/usr/bin/env bash
set -euo pipefail

echo "=== Muse AI Worker Bootstrap (Debian / Ubuntu) ==="

# 1. Install Node.js 20 automatically if running in a bare Debian container without node
if ! command -v node >/dev/null 2>&1; then
  echo "[bootstrap] Node.js not found; installing Node.js 20..."
  if [ "$(id -u)" -eq 0 ]; then
    apt-get update -y
    apt-get install -y curl ca-certificates gnupg
    curl -fsSL https://deb.nodesource.com/setup_20.x | bash -
    apt-get install -y nodejs
  else
    echo "[bootstrap] ERROR: Node.js is not installed and container user is not root."
    exit 1
  fi
fi

echo "[bootstrap] Node $(node -v) | npm $(npm -v) | user=$(id -un)"

# 2. Install npm packages (skipping automatic browser download until step 3)
PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm ci

# 3. Install Playwright Chromium + Debian shared libraries
if [ "$(id -u)" -eq 0 ]; then
  npx playwright install --with-deps chromium
elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
  sudo npx playwright install --with-deps chromium
  npx playwright install chromium
else
  echo "[bootstrap] Non-root container detected; installing Chromium binary..."
  npx playwright install chromium
fi

# 4. Launch the persistent Redis queue worker
exec node scripts/worker.mjs
