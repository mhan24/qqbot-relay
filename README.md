# QQ Bot Relay (Cloudflare Workers)

基于 **Cloudflare Workers + TypeScript** 的 QQ 官方机器人 API v2 推送中转服务。对外暴露与 Telegram Bot `sendMessage` 兼容的 HTTP 接口，内置原生 `node:crypto` Ed25519 Webhook 验签与 `chat_id` 自动获取，零服务器运维。

## 特性

- **Telegram 风格推送接口**：`POST /bot<token>/sendMessage`，可直接接入短信转发、监控告警等现有 Telegram 推送模板。
- **QQ Bot API v2 原生对接**：支持单聊 / 群聊、纯文本（`msg_type=0`）与自定义 Markdown（`msg_type=2`）、AccessToken 内存缓存与 `401` 自动刷新重试。
- **内置 Webhook 回调**：`POST /qqbot/webhook` 原生 Ed25519 签名校验、`op=13` 地址验证自动应答，收到私聊或群 @ 消息后通过 `ctx.waitUntil` 异步被动回复 `chat_id`。
- **轻量安全**：常量时间 Token 校验（SHA-256 + `timingSafeEqual`）、结构化脱敏 JSON 日志（不记录 token 与消息正文）、开启 Cloudflare Logs & Traces。

## 接口说明

### 1. 推送消息

```sh
curl -s -X POST "https://<your-domain>/bot<QQBOT_TOKEN>/sendMessage" \
  -H "Content-Type: application/json" \
  -d '{"chat_id":"<user_openid 或 group:group_openid>","text":"hello","parse_mode":"markdown"}'
```

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `chat_id` | 是 | 单聊填 `<user_openid>`（或 `user:<user_openid>`）；群聊填 `group:<group_openid>` |
| `text` | 是 | 消息正文，最多 2000 字符且 UTF-8 不超过 8000 字节 |
| `parse_mode` | 否 | 省略或空字符串发纯文本；`markdown` / `markdownv2` 发自定义 Markdown |
| `msg_id` | 否 | 可选，用于主动指定被动回复的目标消息 ID |

### 2. 获取 `chat_id`（Webhook）

1. 在 QQ 开放平台「开发 → 回调配置」填入 `https://<your-domain>/qqbot/webhook`，勾选 `C2C_MESSAGE_CREATE` 与 `GROUP_AT_MESSAGE_CREATE` 并保存（服务自动完成 `op=13` 签名验证）。
2. 私聊机器人或在群内 `@机器人` 发送任意消息，机器人会自动回复对应的 `chat_id`。
3. 如需关闭自动回复仅写日志，将 `cloudflare.config.ts` 中的 `QQBOT_WEBHOOK_REPLY` 设为 `"0"` 后重新部署。

### 3. 健康检查

`GET /` 或 `GET /healthz` 返回 `{"ok":true,"service":"qqbot","version":"4.0"}`。

## 部署到 Cloudflare

前置条件：Node.js 22+，并已执行 `cf auth login` 登录 Cloudflare 账号。

1. 修改 `cloudflare.config.ts` 中的 `domains` 为你在 Cloudflare 托管的域名（或移除 `domains` 使用 `*.workers.dev`）。
2. 安装依赖并运行检查：

```sh
npm install
npm run types
npm run typecheck
npm test
```

3. 准备一个本地临时密钥文件（例如 `.dev.vars`，不会被提交到 Git）：

```env
QQBOT_APP_ID=your-app-id
QQBOT_APP_SECRET=your-app-secret
QQBOT_TOKEN=replace-with-a-random-token
```

4. 部署上线：

```sh
npx cf deploy --secrets-file .dev.vars
```

> 说明：QQ 开放平台在**不配置 IP 白名单（留空）**时允许任意来源 IP 直接调用 `api.bot.qq.com`，因此可直接通过 Cloudflare Workers 零代理运行。

## License

MIT，见 [LICENSE](LICENSE)。
