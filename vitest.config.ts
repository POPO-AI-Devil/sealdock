import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    conditions: ["@sealdock/source"],
  },
  test: {
    environment: "node",
    include: ["packages/*/tests/**/*.test.ts"],
    passWithNoTests: false,
    testTimeout: 15_000,
    hookTimeout: 15_000,
  },
});
