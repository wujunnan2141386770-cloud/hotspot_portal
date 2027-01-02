# 短信 Webhook 服务端示例（sms_gateway.py）

热点门户的短信提供方选 **Webhook（自建服务发码）** 时，门户会把验证码 POST 到你的服务端；
这个示例服务负责 **验签 → 校验参数 → 调用短信服务商 API → 返回 2xx**，验证码由你自己的短信商直接发到用户手机上。

```
连热点的人 → 门户生成验证码 → POST https://sms.你的域名/sms-webhook
                                    ↓
                              本服务验签 → 调短信商 API → 短信发到用户手机
                                    ↓
                              网关返回 2xx → 门户提示"验证码已发送"
```

只用 Python 3 标准库，没有第三方依赖。

## 目录

| 文件 | 说明 |
| --- | --- |
| `sms_gateway.py` | 网关主程序 |
| `config.example.json` | 配置示例（按需保留正在用的服务商配置） |
| `gateway.env.example` | 环境变量示例（适合放密钥） |
| `sms-gateway.service` | systemd 服务单元 |
| `Caddyfile.example` | Caddy 反向代理 + 自动 HTTPS |

## 支持的服务商

`provider` 可选：

| provider | 服务商 | 必填字段 | 签名/模板 |
| --- | --- | --- | --- |
| `log` | 仅联调：把验证码打印到日志，不发短信 | 无 | 无 |
| `aliyun` | 阿里云短信 | `aliyun.access_key_id` `access_key_secret` `sign_name` `template_code` | 用阿里云控制台审核通过的签名 + 模板，模板变量名由 `param_key` 指定（默认 `code`） |
| `tencentcloud` | 腾讯云短信 | `tencentcloud.secret_id` `secret_key` `sdk_app_id` `sign_name` `template_id` | 用控制台审核通过的签名 + 模板，`TemplateParamSet` 只传验证码一个参数 |
| `smsbao` | 短信宝 | `smsbao.username` `password` | 正文取 `content_template` 或热点传来的文本（需带【签名】） |
| `luosimao` | 螺丝帽 | `luosimao.api_key` | 同上 |
| `yunpian` | 云片 | `yunpian.apikey` | 同上（正文开头带【签名】） |
| `submail` | 赛邮 Submail | `submail.appid` `appkey` `sign_name` | `sign_name` 填控制台审核通过的签名，`signature = MD5(appid + sign_name + appkey)` |

说明：
- 各服务商的字段名以官方文档为准；本示例只做了最常见的单条验证码发送，不含回执/上行处理。
- `smsbao` / `luosimao` / `yunpian` / `submail` 的 `content_template` 可以留空（默认用热点 WebUI 里填的正文模板，
  其中 `{code}`、`{ttl}` 由门户替换好）；填了就用这里自己的模板，支持 `{code}`、`{ttl}` 占位符。
- `aliyun` / `tencentcloud` 的短信内容由各自控制台的模板决定，不看 `content_template`。
- `aliyun` / `tencentcloud` 的 `endpoint`、`region` 可改；所有服务商都支持 `timeout`（秒）。

## 环境变量覆盖

`gateway.env`（参考 `gateway.env.example`）里的键会覆盖 `config.json` 同名配置，适合放密钥：

- 通用：`SMS_GATEWAY_SECRET`、`SMS_GATEWAY_PORT`、`SMS_GATEWAY_PROVIDER`
- 阿里云：`ALIYUN_ACCESS_KEY_ID` `ALIYUN_ACCESS_KEY_SECRET` `ALIYUN_SIGN_NAME` `ALIYUN_TEMPLATE_CODE`
- 腾讯云：`TENCENT_SECRET_ID` `TENCENT_SECRET_KEY` `TENCENT_SDK_APP_ID` `TENCENT_SIGN_NAME` `TENCENT_TEMPLATE_ID`
- 短信宝：`SMSBAO_USERNAME` `SMSBAO_PASSWORD`；螺丝帽：`LUOSIMAO_API_KEY`；云片：`YUNPIAN_APIKEY`
- 赛邮：`SUBMAIL_APPID` `SUBMAIL_APPKEY` `SUBMAIL_SIGN_NAME`

## 快速开始（先联调）

1. 复制配置：
   ```bash
   cp server/example/config.example.json server/example/config.json
   ```
2. 把 `provider` 改成 `log`，`secret` 改成一段足够长的随机串（例如 `openssl rand -hex 24`）。
3. 启动：
   ```bash
   python3 server/example/sms_gateway.py --config server/example/config.json
   # 另开一个终端可以只检查配置：
   python3 server/example/sms_gateway.py --config server/example/config.json --check
   ```
4. 热点 WebUI → 短信 → 提供方选 `Webhook（自建服务发码）`，地址填 `http://服务器IP:8080/sms-webhook`，
   签名密钥填同一个随机串，保存。点"获取验证码"，网关日志会打印 `【模拟发码】...`，说明链路通了。
5. 联调通过后把 `provider` 改成真实短信商，填好对应字段，重启服务。

手动测试签名请求（把 HOST 和 SECRET 换成你的）：

```bash
python3 - <<'PY'
import hashlib, hmac, json, time, urllib.request
secret = "你的secret"
body = json.dumps({"event": "sms.code", "phone": "13800138000", "code": "123456",
                   "text": "【热点认证】您的验证码是 123456，5 分钟内有效。", "ttl": 5,
                   "time": int(time.time())}).encode("utf-8")
sig = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
req = urllib.request.Request("http://127.0.0.1:8080/sms-webhook", data=body,
    headers={"Content-Type": "application/json", "X-Portal-Event": "sms.code",
             "X-Hub-Signature-256": sig})
print(urllib.request.urlopen(req).read().decode())
PY
```

## 请求格式

门户 POST 的 JSON：

```json
{"event": "sms.code", "phone": "13800138000", "code": "123456",
 "text": "【热点认证】您的验证码是 123456，5 分钟内有效。", "ttl": 5,
 "time": 1767000000, "time_str": "2026-12-29 20:00:00"}
```

- 请求头 `X-Portal-Event: sms.code`；配了签名密钥时带 `X-Hub-Signature-256: sha256=<hex>`，
  算法是对**原始请求体**做 HMAC-SHA256。
- 网关返回 HTTP 2xx 门户视为发送成功；其他状态码（401/400/429/502...）门户提示发送失败。
- 网关会校验：签名、`event == "sms.code"`、手机号格式、验证码非空、`time` 偏差 ≤ `max_skew_seconds`（默认 120 秒）、
  请求体 ≤ `max_body_bytes`、按手机号每小时限流（`rate_limit.max_per_phone_hour`，默认 10 次）、可选 IP 白名单 `allowed_ips`。
- `GET /healthz` 返回 `{"ok": true, "provider": "..."}`，方便探活。

## 部署到 VPS（systemd + Caddy HTTPS）

```bash
sudo useradd -r -s /usr/sbin/nologin smsgateway
sudo mkdir -p /opt/sms-gateway
sudo cp server/example/sms_gateway.py server/example/config.example.json /opt/sms-gateway/
sudo cp server/example/gateway.env.example /opt/sms-gateway/gateway.env
sudo cp server/example/sms-gateway.service /etc/systemd/system/
sudo cp server/example/Caddyfile.example /etc/caddy/Caddyfile   # 按里面注释改域名和端口
sudo chown -R smsgateway:smsgateway /opt/sms-gateway
sudo chmod 600 /opt/sms-gateway/gateway.env
# 编辑 /opt/sms-gateway/config.json 和 gateway.env
sudo systemctl daemon-reload && sudo systemctl enable --now sms-gateway
sudo systemctl status sms-gateway
sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy
```

上线后热点 WebUI 里的地址填 `https://sms.你的域名/sms-webhook`。

## 安全注意

- 密钥要长、要随机；服务端和热点 WebUI 里各存一份，泄露后两边一起换。
- 只暴露 `/sms-webhook` 这一个路径（反代里也只放行它）；务必上 HTTPS。
- AccessKey/Secret 只放 `gateway.env` 或环境变量，**不要提交到仓库**（仓库 `.gitignore` 已忽略 `server/example/config.json` 和 `gateway.env`）。
- 服务端日志不打印验证码（`provider=log` 除外，联调完请改回真实服务商）。
