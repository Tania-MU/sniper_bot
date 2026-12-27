FROM node:20-bookworm-slim

WORKDIR /app

ENV NODE_ENV=production \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    HEADLESS=false \
    DEBUG_SCREENSHOT=true

# Layer 1: Dependencies + Playwright Chromium (cached unless package-lock.json changes)
COPY package.json package-lock.json ./
RUN PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm ci --omit=dev \
    && npx playwright install --with-deps chromium \
    && apt-get install -y --no-install-recommends xvfb xauth \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Layer 2: App source (rebuilds in <2s when only JS files change)
COPY lib ./lib
COPY scripts ./scripts

# Lightweight healthcheck for Coolify (no port or HTTP server required)
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "const fs=require('fs'); const age=Date.now()-fs.statSync('/tmp/worker-heartbeat').mtimeMs; process.exit(age < 120000 ? 0 : 1);"

CMD ["sh", "-c", "Xvfb :99 -screen 0 1280x800x24 -nolisten tcp >/dev/null 2>&1 & export DISPLAY=:99; exec node scripts/worker.mjs"]
