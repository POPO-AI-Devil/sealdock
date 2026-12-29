# Stage 1: Build native addons (better-sqlite3) and compile all workspaces
FROM node:24-bookworm-slim AS builder

WORKDIR /app

RUN apt-get update \
  && apt-get install -y --no-install-recommends python3 make g++ \
  && rm -rf /var/lib/apt/lists/*

COPY package.json package-lock.json tsconfig.base.json ./
COPY packages/core/package.json packages/core/tsconfig.json packages/core/
COPY packages/proxy/package.json packages/proxy/tsconfig.json packages/proxy/
COPY packages/web/package.json packages/web/tsconfig.json packages/web/vite.config.ts packages/web/index.html packages/web/
COPY packages/cli/package.json packages/cli/tsconfig.json packages/cli/

RUN npm ci

COPY packages/core/src packages/core/src
COPY packages/proxy/src packages/proxy/src
COPY packages/web/src packages/web/src
COPY packages/cli/src packages/cli/src

RUN npm run build && npm prune --omit=dev

# Stage 2: Minimal non-root runtime image
FROM node:24-bookworm-slim AS runtime

WORKDIR /app

ENV NODE_ENV=production \
    SEALDOCK_PORT=4318 \
    SEALDOCK_DATA_DIR=/data \
    SEALDOCK_KEYS_DIR=/keys \
    SEALDOCK_WEB_DIST_DIR=/app/packages/web/dist

RUN mkdir -p /data /keys \
  && chown -R node:node /data /keys \
  && chmod 0700 /data /keys

COPY --from=builder --chown=node:node /app/package.json /app/package.json
COPY --from=builder --chown=node:node /app/node_modules /app/node_modules
COPY --from=builder --chown=node:node /app/packages/core/package.json /app/packages/core/package.json
COPY --from=builder --chown=node:node /app/packages/core/dist /app/packages/core/dist
COPY --from=builder --chown=node:node /app/packages/proxy/package.json /app/packages/proxy/package.json
COPY --from=builder --chown=node:node /app/packages/proxy/dist /app/packages/proxy/dist
COPY --from=builder --chown=node:node /app/packages/web/dist /app/packages/web/dist
COPY --from=builder --chown=node:node /app/packages/cli/package.json /app/packages/cli/package.json
COPY --from=builder --chown=node:node /app/packages/cli/dist /app/packages/cli/dist

USER node

EXPOSE 4318

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:' + (process.env.SEALDOCK_PORT || 4318) + '/api/health').then((r) => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"]

ENTRYPOINT ["node", "/app/packages/cli/dist/index.js"]
CMD ["start"]
