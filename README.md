# QQ Bot Relay (Cloudflare Workers)

基于 **Cloudflare Workers + TypeScript** 的 QQ 官方机器人 API v2 推送中转服务。对外兼容 Telegram Bot 常用接口（`getMe`、`sendMessage`、`sendPhoto`、`deleteMessage`），内置原生 `node:crypto` Ed25519 Webhook 回调与 `chat_id` 自动回复，零服务器运维。

## 特性

- **Telegram 生态兼容**：支持 `GET/POST`、`application/json`、`application/x-www-form-urlencoded`、`multipart/form-data` 与 URL Query 参数；支持 `getMe` 验活、`sendMessage`、`sendPhoto`（URL 或直接上传图片文件）、`deleteMessage`、`reply_to_message_id` 与 `parse_mode=HTML` 自动转 Markdown。
- **QQ Bot API v2 深度适配**：
  - 单聊 / 群聊、纯文本（`msg_type=0`）、自定义 Markdown（`msg_type=2` + 可选 `keyboard`）、富媒体图片（两步 `/files` → `msg_type=7`）与消息撤回。
  - **URL 拦截自动降级**：命中 QQ `40054010`（外链拦截）时自动脱敏 URL 并重试一次，避免含链接的验证码短信丢失。
  - **长消息自动分段**：超过 2000 字符 / 8000 字节时按换行安全分片（最多 5 段）并递增 `msg_seq` 顺序发送。
  - **Token 缓存与恢复**：AccessToken 内存缓存、并发单飞合并、`401` / `11241` / `11242` 自动刷新重试；上游频控映射为 HTTP `429` 并透出安全 `err_code`。
- **Webhook 回调加固**：`POST /qqbot/webhook` 缓存 Ed25519 `KeyObject`、±300s 防重放时间戳校验、`op=13` 地址验证、`op=12` 标准 ACK（`{"op":12,"d":{}}`）、重试幂等去重；私聊 / 群 @ / 加好友（`FRIEND_ADD`）/ 入群（`GROUP_ADD_ROBOT`）均通过 `ctx.waitUntil` 异步回复 `chat_id`。
- **安全与可观测性**：SHA-256 + `crypto.subtle.timingSafeEqual` 常量时间 Token 校验、结构化脱敏 JSON 日志（不记录 Token 与消息正文）、开启 Cloudflare Logs & Traces。

## 接口说明

### 1. 发送消息 (`sendMessage`)

支持 `POST`（JSON / Form）或 `GET`（Query）：

```sh
curl -s -X POST "https://<your-domain>/bot<QQBOT_TOKEN>/sendMessage" \
  -H "Content-Type: application/json" \
  -d '{"chat_id":"<user_openid 或 group:group_openid>","text":"hello","parse_mode":"markdown"}'
```

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `chat_id` | 是 | 单聊填 `<user_openid>`（或 `user:<user_openid>`）；群聊填 `group:<group_openid>` |
| `text` | 是 | 消息正文，超出 2000 字符 / 8000 字节时自动分段（最多 5 段） |
| `parse_mode` | 否 | 省略/空串发纯文本；`markdown`/`markdownv2` 发 Markdown；`html` 自动转 Markdown |
| `msg_id` / `reply_to_message_id` | 否 | 可选，被动回复目标消息 ID |
| `event_id` | 否 | 可选，被动回复事件 ID（与 `msg_id` 二选一） |
| `keyboard` | 否 | 可选，Markdown 消息附带的 QQ 内嵌键盘对象 |

### 2. 发送图片 (`sendPhoto`)

支持传公网图片 URL，或通过 `multipart/form-data`（`curl -F`）直接上传图片文件（最大 5 MiB）：

```sh
curl -s -X POST "https://<your-domain>/bot<QQBOT_TOKEN>/sendPhoto" \
  -H "Content-Type: application/json" \
  -d '{"chat_id":"<chat_id>","photo":"https://example.com/image.png","caption":"说明文字"}'

curl -s -X POST "https://<your-domain>/bot<QQBOT_TOKEN>/sendPhoto" \
  -F "chat_id=<chat_id>" -F "photo=@/path/to/image.png" -F "caption=截图"
```

### 3. 撤回消息 (`deleteMessage`) 与连通性测试 (`getMe`)

```sh
curl -s "https://<your-domain>/bot<QQBOT_TOKEN>/getMe"

curl -s -X POST "https://<your-domain>/bot<QQBOT_TOKEN>/deleteMessage" \
  -H "Content-Type: application/json" \
  -d '{"chat_id":"<chat_id>","message_id":"<message_id>"}'
```

### 4. 获取 `chat_id`（Webhook）

1. 在 QQ 开放平台「开发 → 回调配置」填入 `https://<your-domain>/qqbot/webhook`，勾选 `C2C_MESSAGE_CREATE`、`GROUP_AT_MESSAGE_CREATE`、`FRIEND_ADD`、`GROUP_ADD_ROBOT`（可选 `C2C_MSG_REJECT` / `C2C_MSG_RECEIVE`）。
2. 添加机器人好友、拉入群聊，或私聊 / 群内 `@机器人` 发送任意消息，机器人会自动回复对应的 `chat_id`。
3. 如需关闭自动回复仅写日志，将 `cloudflare.config.ts` 中的 `QQBOT_WEBHOOK_REPLY` 设为 `"0"` 后重新部署。

### 5. 健康检查

`GET /` 或 `GET /healthz` 返回 `{"ok":true,"service":"qqbot","version":"4.2"}`。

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

3. 准备本地临时密钥文件（例如 `.dev.vars`，不会被提交到 Git）：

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
