#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Container start: every Docker secret becomes an environment variable
# (/run/secrets/aval_database_url -> AVAL_DATABASE_URL). No install or build here.
set -e
for f in /run/secrets/*; do
  [ -f "$f" ] || continue
  export "$(basename "$f" | tr 'a-z-' 'A-Z_')"="$(cat "$f")"
done
[ -f /app/dist/server.mjs ] || { echo "ERROR: dist/server.mjs is missing: deliver the built dist/ to the host directory mounted at /app"; exit 1; }
exec node /app/dist/server.mjs
