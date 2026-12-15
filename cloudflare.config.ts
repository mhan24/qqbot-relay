import { bindings, defineConfig } from "cf/config";

export default defineConfig({
  worker: {
    name: "qqbot",
    entrypoint: "./src/index.ts",
    compatibilityDate: "2026-12-15",
    compatibilityFlags: ["nodejs_compat"],
    domains: ["push.9527.tr"],
    observability: {
      enabled: true,
      redactQueryString: true,
      logs: {
        enabled: true,
        headSamplingRate: 1,
        invocationLogs: false,
        persist: true,
      },
      traces: {
        enabled: true,
        headSamplingRate: 0.1,
        persist: true,
      },
    },
    env: {
      QQBOT_APP_ID: bindings.secret(),
      QQBOT_APP_SECRET: bindings.secret(),
      QQBOT_TOKEN: bindings.secret(),
      QQBOT_WEBHOOK_REPLY: bindings.text("1" as string),
    },
  },
});
