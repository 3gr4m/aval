// SPDX-License-Identifier: AGPL-3.0-only
import { defineConfig } from "vite"
import preact from "@preact/preset-vite"

// The SW becomes /sw.js (no hash: the browser always looks it up at that path); everything else goes to /assets.
export default defineConfig({
  root: "src/web",
  // Relative URLs: the same build serves any path prefix (the server makes index.html absolute under it).
  base: "./",
  publicDir: "public",
  plugins: [preact()],
  define: { __AVAL_PRECACHE__: "self.__AVAL_PRECACHE__", __AVAL_VERSION__: "self.__AVAL_VERSION__" },
  build: {
    outDir: "../../dist/web",
    emptyOutDir: true,
    target: "es2022",
    rollupOptions: {
      input: { main: "src/web/index.html", sw: "src/web/sw.ts" },
      output: { entryFileNames: (c) => (c.name === "sw" ? "sw.js" : "assets/[name]-[hash].js") },
    },
  },
  server: { proxy: { "/api": "http://localhost:8080", "/health": "http://localhost:8080" } },
})
