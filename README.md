# QQ Bot Relay

一个基于 **Python 标准库**的 QQ 机器人推送中转服务。客户端只需发送 HTTP 请求，服务自动获取并缓存 QQ 官方 API Token，向配置的接收用户推送文本。

适合短信转发、设备状态通知和个人服务告警。支持 JSON POST、旧版 GET 和 CURL。

> 本项目不是 QQ 个人号协议机器人，也不会绕过 QQ 官方平台的权限、消息频率或主动消息限制。需要自行准备 QQ 官方机器人的 App ID、App Secret 和接收用户 OpenID。OpenID 不是普通 QQ 号码。

## 功能

- 自动获取 Token，线程锁保护缓存，并处理上游 401 失效。
- 推荐 POST + Bearer 鉴权，保留 `GET /qqbot/send?t=...&msg=...` 兼容。
- `/healthz` 健康检查。
- 日志不记录鉴权值、原始查询参数和消息正文。
- 最多 16 个并发连接，每分钟最多 60 次有效发送尝试（失败尝试也计入；重启重置）。
- 请求头/正文读取总截止 12 秒；不完整或超时请求不会执行发送。
- 上游网络调用各自超时 15 秒；不自动重试消息，避免重复发送。
- 消息长度、正文大小、JSON 和 UTF-8 编码校验。
- 提供受限权限的 systemd 配置与 GitHub Actions 测试。

## 环境

Python **3.10+**，无需 pip 依赖。只监听 `127.0.0.1`，默认端口 `8100`；公网访问通过 Caddy/Nginx HTTPS 反向代理。

## 配置

复制 `.env.example` 并填入自己的值：

| 环境变量 | 用途 |
| --- | --- |
| `QQBOT_APP_ID` | QQ 机器人 App ID |
| `QQBOT_APP_SECRET` | QQ 机器人 App Secret |
| `QQBOT_USER_ID` | 接收用户的 OpenID |
| `QQBOT_ACCESS_KEY` | 中转接口独立鉴权密钥，推荐随机长字符串 |
| `QQBOT_PORT` | 可选，默认 `8100` |

**应用不会自动读取 `.env` 文件。** systemd 通过 `EnvironmentFile` 注入；直接运行时需自己设置环境变量。不要提交真实配置。

## Linux / systemd 部署

以下命令用于**首次安装**。升级已有部署时先备份，只更新源码和服务文件，**不要覆盖现有 `/etc/qqbot.env`**。从仓库根目录执行：

```sh
sudo install -d -m 755 /opt/qqbot
sudo install -m 644 qqbot_server.py /opt/qqbot/qqbot_server.py
sudo install -m 600 .env.example /etc/qqbot.env
sudo nano /etc/qqbot.env  # 替换所有占位值
sudo install -m 644 deploy/qqbot.service /etc/systemd/system/qqbot.service
sudo systemctl daemon-reload
sudo systemctl enable --now qqbot
curl -fsS http://127.0.0.1:8100/healthz
```

`deploy/Caddyfile.example` 为 HTTPS 反代示例，替换成自己的域名并确保 DNS 指向服务器。若改变端口，请同时修改代理配置。

## API 与 CURL

### 推荐：JSON POST

```sh
curl -sS --connect-timeout 10 --max-time 40   -X POST 'https://push.example.com/qqbot/send'   --oauth2-bearer 'YOUR_ACCESS_KEY'   -H 'Content-Type: application/json'   --data '{"msg":"测试推送"}'
```

等价的请求头：`Authorization: Bearer YOUR_ACCESS_KEY`。`YOUR_ACCESS_KEY` 是自己配置的 `QQBOT_ACCESS_KEY`，不是 QQ 的 App Secret 或上游 Token。

发送成功：

```json
{"ok": true, "id": "QQ-returned-message-id"}
```

返回消息 ID 表示 QQ API 接受请求，不等于客户端已经阅读消息。

### 短信转发工具

支持 CURL 和占位符的软件可以使用：

```sh
curl -sS -X POST 'https://push.example.com/qqbot/send'   --oauth2-bearer 'YOUR_ACCESS_KEY'   -H 'Content-Type: application/json'   --data '{"msg":"【短信】{{sms-body}} {{sms-time}} {{sms-from}}"}'
```

如果软件只是原样替换占位符，短信里的双引号、反斜杠、换行可能破坏 JSON；需要工具提供 JSON 转义，或使用下面的兼容 GET。

### 兼容 GET

```sh
curl -sS -G 'https://push.example.com/qqbot/send'   --data-urlencode 't=YOUR_ACCESS_KEY'   --data-urlencode 'msg=【短信】{{sms-from}} {{sms-time}} {{sms-body}}'
```

GET 的鉴权值和正文位于 URL，可能进入浏览器历史、客户端和代理日志，尽量迁移到 POST。应用日志脱敏不能保护其他系统的日志。

如使用 Cloudflare 等入口，注意区分入口的 WAF 拒绝与应用 JSON 错误；某些规则会拒绝默认脚本 User-Agent。按实际情况检查入口规则，不要为推送请求启用自动重试。

### 健康检查

`GET /healthz` 或 `GET /` 返回服务状态与版本，不会发送 QQ 消息，也不验证 QQ 上游或最终收件状态。

### 限制与错误码

- JSON 正文最大 `8192` 字节。
- 消息最大 `2000` 字符，且 UTF-8 编码不超过 `8000` 字节。
- 400：输入无效；403：鉴权失败；413：内容过大；415：非 JSON。
- 429：发送尝试限流；502：QQ 上游失败；503：并发连接已满。
- 超时或不完整请求可能直接关闭连接，不执行消息发送。

超时不代表 QQ 没有接受消息，不要盲目重试。当前没有持久化队列、幂等去重、群推送或多用户路由。

## 测试

```sh
python3 -m unittest discover -s . -p 'test_*.py' -v
```

测试只使用模拟发送和回环 HTTP 服务，不需要生产凭据，不会发送真实 QQ 消息。覆盖旧 GET、新 POST、鉴权、输入校验、日志脱敏、慢连接、短读与超时后零发送。

## 运维与安全

```sh
systemctl status qqbot
journalctl -u qqbot -n 50 --no-pager
```

- `/etc/qqbot.env` 保持权限 `600`；凭据、日志和备份不要上传。
- 生产单位使用 `DynamicUser`、只读文件系统和权限限制；代码应位于可读取的 `/opt/qqbot`，不要放在被 `ProtectHome` 隔离的用户目录。
- 接口密钥与 QQ App Secret 分开管理，泄露后及时轮换。
- 上游失败只返回通用错误，日志保留异常类型，不记录上游响应正文。
- 此服务仅适合小规模个人通知，不保证消息必达，也不提供商业 SLA。

## License

MIT，见 [LICENSE](LICENSE)。
