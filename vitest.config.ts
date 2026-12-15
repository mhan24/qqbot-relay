import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest({
      config: "./cloudflare.config.ts",
      miniflare: {
        bindings: {
          QQBOT_APP_ID: "test-app-id",
          QQBOT_APP_SECRET: "test-app-secret",
          QQBOT_TOKEN: "123456:test-bot-token",
          QQBOT_WEBHOOK_REPLY: "1",
        },
      },
    }),
  ],
});
