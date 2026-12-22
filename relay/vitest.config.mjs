import { mkdirSync } from "node:fs";
import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

// wrangler.jsonc names ./dist, which only exists after a build. An empty one will do for tests.
mkdirSync(new URL("./dist", import.meta.url), { recursive: true });

export default defineConfig({
  plugins: [cloudflareTest({ wrangler: { configPath: "./wrangler.jsonc" } })],
  // test/*.mjs runs under `node --test`, not here.
  test: { include: ["test/**/*.test.js"] },
});
