// SPDX-License-Identifier: AGPL-3.0-only
import { defineConfig } from "vitest/config"

export default defineConfig({ test: { root: ".", include: ["test/**/*.test.ts"] } })
