FROM node:20-bookworm-slim

WORKDIR /app

ENV NODE_ENV=production \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    HEADLESS=false \
    DEBUG_SCREENSHOT=true

# Install exact npm lockfile + Chromium + Xvfb (enables real headed Chrome inside Docker)
COPY package.json package-lock.json ./
RUN apt-get update -y \
    && apt-get install -y --no-install-recommends xvfb \
    && PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm ci --omit=dev \
    && npx playwright install --with-deps chromium \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

COPY lib ./lib
COPY scripts ./scripts

# Lightweight healthcheck for Coolify (no port or HTTP server required)
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "const fs=require('fs'); const age=Date.now()-fs.statSync('/tmp/worker-heartbeat').mtimeMs; process.exit(age < 120000 ? 0 : 1);"

CMD ["xvfb-run", "--auto-servernum", "--server-args=-screen 0 1280x800x24", "node", "scripts/worker.mjs"]
