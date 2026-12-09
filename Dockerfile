# SPDX-License-Identifier: AGPL-3.0-only
# Aval server + PWA in one image. The build runs typecheck and tests, then bundles the server into
# a single file (dist/server.mjs, no node_modules at runtime) and the PWA into dist/web.
# The output is plain JS, so the build stage runs on the builder's platform even for a
# multi-arch image (no emulation); only the small runtime stage is per platform.
FROM --platform=$BUILDPLATFORM node:22-bookworm-slim AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM node:22-bookworm-slim
ENV NODE_ENV=production PORT=8080
WORKDIR /app
COPY --from=build /src/dist ./dist
# The server reports its version from ../package.json (next to dist/), as in a source checkout.
COPY --from=build /src/package.json ./package.json
USER node
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["node", "-e", "fetch('http://localhost:8080/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]
CMD ["node", "dist/server.mjs"]
