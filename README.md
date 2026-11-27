# QQ Bot Relay (API v2 / Telegram 风格接口)

基于 **Python 3.10+ 标准库**（零第三方依赖）的 QQ 官方机器人推送中转服务。对齐 [QQ 机器人官方文档 API v2](https://bot.q.qq.com/wiki/develop/api-v2/)（统一域名 `api.bot.qq.com`、`Access Token` 凭证、单聊/群聊 OpenID 与自定义 Markdown 消息），对外暴露与 Telegram Bot `sendMessage` 相同形态的接口。

## 快速调用示例

```sh
curl -s -X POST "https://push.9527.tr/bot<你的token>/sendMessage" \
  -H "Content-Type: application/json" \
  -d '{"chat_id":"<你的聊天会话id>","text":"{{sms-body}} {{sms-time}} {{sms-from}}","parse_mode":"markdown"}'
```

### 字段说明

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `chat_id` | 是 | 单聊直接填 `user_openid`（或 `user:<user_openid>`）；群聊填 `group:<group_openid>` |
| `text` | 是 | 消息正文，最长 2000 字符且 UTF-8 不超过 8000 字节 |
| `parse_mode` | 否 | 省略或空字符串发纯文本（`msg_type=0`）；`markdown` / `markdownv2` 发 QQ 自定义 Markdown（`msg_type=2`） |

成功响应（HTTP `200`）：

```json
{
  "ok": true,
  "result": {
    "message_id": "ROBOT1.0_...",
    "id": "ROBOT1.0_...",
    "chat": {"id": "A1B2C3D4...", "type": "private"},
    "timestamp": "2026-11-27T12:00:00+08:00"
  }
}
```

失败响应返回 `{"ok": false, "error_code": <HTTP状态码>, "description": "..."}`。

## 破坏性重构说明（v3.0）

- **移除旧接口与参数**：删除 `GET/POST /qqbot/send`、`Authorization: Bearer` 鉴权、`{"msg": ...}` 请求体及 `QQBOT_USER_ID` / `QQBOT_ACCESS_KEY` 环境变量。
- **Telegram 兼容路由**：统一为 `POST /bot<QQBOT_TOKEN>/sendMessage`，目标会话由请求体 `chat_id` 指定。
- **对齐 QQ Bot API v2**：
  - 统一请求域名切换为 `https://api.bot.qq.com`。
  - `POST /app/getAppAccessToken` 优先按响应体 `code` 判定业务错误（该接口失败时 HTTP 仍返回 200），并在距离过期 60 秒窗口内自动刷新。
  - 支持单聊（`/v2/users/{user_openid}/messages`）与群聊（`/v2/groups/{group_openid}/messages`），支持 `msg_type=0`（纯文本）与 `msg_type=2`（自定义 Markdown，自动置空顶层 `content`）。
  - 校验 `err_code` 与 HTTP 200 状态，日志仅记录脱敏路由（`/bot***/sendMessage`）、错误码与 `trace_id`，绝不输出 `token` 或消息正文。

## 配置

复制 `.env.example` 为 `/etc/qqbot.env` 并替换占位值：

| 环境变量 | 用途 |
| --- | --- |
| `QQBOT_APP_ID` | QQ 开放平台机器人 AppID |
| `QQBOT_APP_SECRET` | QQ 开放平台机器人 AppSecret |
| `QQBOT_TOKEN` | 自定义接口鉴权 `<token>`（用于 `/bot<token>/sendMessage`，请使用高强度随机串） |
| `QQBOT_PORT` | 可选，默认 `8100` |
| `QQBOT_BIND` | 可选，监听地址，默认 `127.0.0.1`（反代在 Docker 中时可设为 Docker 网桥网关地址） |

## 部署（Linux + systemd + Caddy）

```sh
sudo install -d -m 755 /opt/qqbot
sudo install -m 644 qqbot_server.py /opt/qqbot/qqbot_server.py
sudo install -m 600 .env.example /etc/qqbot.env
sudo nano /etc/qqbot.env
sudo install -m 644 deploy/qqbot.service /etc/systemd/system/qqbot.service
sudo systemctl daemon-reload
sudo systemctl enable --now qqbot
curl -fsS http://127.0.0.1:8100/healthz
```

`deploy/Caddyfile.example` 已配置 `push.9527.tr` 反代 `127.0.0.1:8100`。由于 `/bot<token>/sendMessage` 将密钥放在 URL 路径中，反代侧请勿开启记录完整请求 URI 的明文访问日志。

## 测试

```sh
python3 -m unittest discover -s . -p 'test_*.py' -v
```

## License

MIT，见 [LICENSE](LICENSE)。
