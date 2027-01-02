# 热点门户认证 Hotspot Portal

Android 手机热点就变成一台认证网关：别人连上你的热点后，打开网页会被自动跳转到认证页，通过认证才放行上网。

做成 **KernelSU / Magisk 模块**，开机自动启动；配置文件、注册记录、日志都放在 `/sdcard/HotspotPortal/`，用文件管理器随时能看、能改。

> ⚠️ **免责声明（请先读）**：本项目**只供在你本人拥有或有权管理的热点上使用**。禁止用于劫持、监听、窃取他人流量与凭据，禁止用于钓鱼、诈骗、伪装公共 WiFi，禁止在公共场所对不特定人群强制认证。使用产生的一切后果由使用者自负。完整条款见 [DISCLAIMER.md](DISCLAIMER.md)。

## 测试范围（先看这里）

这个项目 **只在一台手机上做过实测**，没有在其他机型、ROM、运营商的真实网络里验证过。请把它当成“可以参考的实现”，而不是“开箱即用的产品”。

| 项目 | 实测情况 |
| --- | --- |
| 设备 | OnePlus PHK110，Android 15，内核 5.10，KernelSU root |
| 热点评测 | 真实热点（AP 网卡 `wlan2`，192.168.200.9/24）下，客户端 80 端口被劫持到门户、探测 URL 返回 302、认证后放行 |
| 认证流程 | 短信验证码、手机号+密码注册、共享密码三种模式均在 dummy 网卡 + 真实热点上跑通 |
| 开机自启 | **已真机冷启动验证**（v1.1.2，2026-12-12）：重启 → 解锁后约 3 秒由 `boot.sh` 自动拉起，单实例，`boot.log` 有完整记录 |
| 短信通道 | 阿里云接口只验证到“能连通、签名格式正确”（未用真实 AccessKey 成功发送）；本机发码用 Termux:API 实测发出过短信 |
| 运营商 | 只有一张**中国电信**卡（slot 0），移动/联通卡未实测 |
| 其他机型 | 未测；不同 ROM 的热点网卡名、iptables 行为可能不同 |

已知薄弱点：Termux:API 被系统冻结时，第一次发码可能返回“无响应”（已做保活+重试，仍可能偶发）；个别 ROM 上热点网卡名可能识别不到，需要 `force_iface` 手动指定。

如果你在其他设备上遇到问题，按“故障排查”一节先跑 `status.sh`，再带日志开 issue。

## 能力清单

它具体做了什么：

1. **热点生命周期跟随**：轮询 `ip -o -4 addr`，发现热点网卡（`wlan1+ / softap* / ap* / swlan*`）出现即接管，消失即清理；也支持用 `force_iface` 指定网卡。不碰系统自带的 tethering NAT 规则，只加自己的两条链。
2. **HTTP 门户劫持**：`nat PREROUTING` 把热点侧 80 端口的流量重定向到本机门户（默认 80），任意路径返回 302 到 `/portal`，兼容 Android/iOS/Windows 的强制门户探测（`/generate_204`、`/connecttest.txt` 等）。
3. **DNS 统一接管**：客户端发往任意 DNS（223.5.5.5、8.8.8.8……）的 53 端口查询都被 DNAT 到热点网关，避免客户端自带 DNS 解析失败导致“域名打不开、IP 能开”。
4. **认证前断网**：`FORWARD` 链里对热点侧流量先 REJECT（TCP 回 RST、UDP 回端口不可达）再 DROP，公网 HTTPS/QUIC 直连过不去，浏览器能快速失败并回退到 HTTP 门户，而不是一直转圈。
5. **IPv6 兜底**：Android 的 ip6tables 没有 nat 表，无法劫持，所以默认直接丢弃热点侧 IPv6 转发，防止绕过认证。
6. **按 IP 放行**：认证成功后在该客户端 IP 上插 `RETURN`（80 端口与全量转发各一条），只放行这一台设备；热点关闭后规则整体回收。
7. **三种认证方式**：`sms`（手机号+短信验证码，默认；首次注册时**同时设置密码**，之后可用「手机号+密码」直接登录，忘记密码再用验证码登录并重设）、`register`（手机号+密码，首次设置）、`password`（共享密码）。
8. **验证码风控**：默认 6 位、5 分钟有效、60 秒重发、单个验证码最多试 5 次、**每手机号 12 小时最多 3 条**、每 IP 每小时 20 条。
9. **注册记录**：`register` 模式的密码用 PBKDF2-HMAC-SHA256（6 万轮）哈希存储，`registrations.jsonl` 里只有哈希、手机号和 IP。
10. **短信通道三选一**：阿里云短信、自定义 HTTP 网关、本机 SIM 卡直接发（走 Termux:API，无需 Termux 主程序）。
11. **可观察性**：`portal.log` 记录接管/清理/发码/认证；`status.sh` 显示当前网卡、链路、已认证数；`portal.py --registrations` 脱敏列出注册用户。
12. **开机自启**：KernelSU/Magisk 模块，`service.sh` → `boot.sh` 等设备解锁（FBE 下 Python 才能读）后拉起守护进程，崩溃自动重启。
13. **数据外置**：配置、日志、注册记录都在 `/sdcard/HotspotPortal/`，文件管理器随时可看可改，不用 adb 拉文件。

## 原理

```
客户端 ──(HTTP:80)──> iptables nat PREROUTING ──> 本机 :80 门户
       ──(HTTPS/其他)─> FORWARD ──> REJECT/DROP（认证前）
       ──(DNS:53)──> PREROUTING DNAT ──> 本机 :53
认证通过 ──> nat 链首插 RETURN（80 放行）+ FORWARD 链首插 RETURN（全放行）
```

- 只用 Python 标准库，root 运行（绑定 80 端口、改 iptables）
- 不动系统自带的 tethering/NAT 规则，只加自己的 `HOTSPOT_PORTAL` / `HOTSPOT_FWD` 链

## 环境要求

- 已 root 的 Android（KernelSU 或 Magisk）
- `python3`：优先用 Termux（`pkg install python`）或 DSH 自带的 Python；脚本会自动查找
- Android 10+ 建议，热点网卡名自动识别（`wlan1+ / softap* / ap*`），识别不到可用 `force_iface` 指定

## 安装

### 方式一：刷模块 zip（推荐）

```bash
bash build.sh          # 生成 dist/hotspot_portal-v<版本>.zip
```

把 zip 传到手机，用 **KernelSU Manager / Magisk** 安装，然后重启手机。已经部署过的话也可以用 `su -c sh install.sh` 免重启更新（会顺带重启守护进程）。

每个 Release 的 zip 是完整的模块包，包含：

| 文件 | 作用 |
| --- | --- |
| `portal.py` | 门户守护进程（热点检测、iptables 规则、认证页、短信、用户记录） |
| `webroot/index.html` | KernelSU WebUI 控制台页面 |
| `webctl.sh` | WebUI 调用后台的入口脚本 |
| `boot.sh` / `service.sh` | 开机自启：等待存储与解锁后拉起守护进程 |
| `start.sh` / `stop.sh` / `status.sh` | 手动启停与状态查看 |
| `supervisor.sh` | 守护进程监督器（退出后自动重启） |
| `common.sh` | 公共函数（找 python、确定数据目录） |
| `config.example.json` | 配置模板（首次启动复制到 `/sdcard/HotspotPortal/config.json`） |
| `module.prop` | 模块信息 |
| `uninstall.sh` | 卸载清理脚本 |

各版本改了什么见 [CHANGELOG.md](CHANGELOG.md)。

### 方式二：root 直接部署（开发调试，免重启）

```bash
su -c sh install.sh
```

它会把文件同步到 `/data/adb/modules/hotspot_portal/` 并立即启动。

启动后数据目录 `/sdcard/HotspotPortal/` 会自动生成 `config.json`（来自 `module/config.example.json`）。

## 配置

编辑 `/sdcard/HotspotPortal/config.json`，改完执行：

```bash
su -c /data/adb/modules/hotspot_portal/stop.sh
su -c /data/adb/modules/hotspot_portal/start.sh
```

### 认证方式

| `auth_mode` | 页面字段 | 说明 |
| --- | --- | --- |
| `sms` | 手机号 + 验证码 | 需要先配置短信发送器（默认本机 SIM 卡，见下文） |
| `register` | 手机号 + 密码 | 密码只存 PBKDF2 哈希 |
| `password` | 共享密码 | `password` 非空即生效 |

### 短信平台（阿里云）

1. 在阿里云开通「短信服务」，申请签名和模板（模板变量名默认 `code`）
2. 创建 RAM 用户，只给 `AliyunDysmsFullAccess` 权限，拿到 AccessKey
3. 填入配置：

```json
"sms_provider": "aliyun",
"sms_aliyun_access_key_id": "LTAI...",
"sms_aliyun_access_key_secret": "...",
"sms_aliyun_sign_name": "你的签名",
"sms_aliyun_template_code": "SMS_123456789",
"sms_aliyun_param_key": "code"
```

### 本地手机发短信（用手机自己的 SIM 卡）

不接任何云平台，认证码由这台手机用 SIM 卡发出去。只需要装一个 **Termux:API**：

1. 下载安装 Termux:API（[GitHub Releases](https://github.com/termux/termux-api/releases) 或 [F-Droid](https://f-droid.org/packages/com.termux.api/)）
2. 授权：`su -c pm grant com.termux.api android.permission.SEND_SMS`，再执行一次 `pm grant com.termux.api android.permission.READ_PHONE_STATE`
3. 配置保持默认：

```json
"sms_provider": "local",
"sms_local_text": "【{title}】您的验证码是 {code}，{ttl} 分钟内有效。"
```

自检：`su -c sh /data/adb/modules/hotspot_portal/status.sh` 应显示 `termux_api: 已安装`；
再跑一次真实发码：`python3 portal.py --test-sms 13800138000`。

**不需要安装 Termux 主程序，也不需要 `pkg install termux-api`**——门户直接用 Termux:API 的
socket 协议发短信（这样就不依赖 Termux 的 prefix 是否 bootstrap 过）。

自动安装与配置（有 root 就不用自己动手）：

- 模块 zip **自带 Termux:API 安装包**（模块目录下的 `termux-api.apk`，v0.54.1，约 8.5 MB），
  未安装时直接用自带 APK 安装，不需要联网
- 守护进程启动时、以及发码前发现 `termux_api: 未安装`，会按「数据目录缓存 → 模块自带 APK →
  从 GitHub Release 下载」的顺序取安装包（下载缓存在数据目录 `termux-api.apk`，可用
  `termux_api_apk_url` 换源），`pm install -r` 安装，并自动 `pm grant` 短信、电话状态、通知权限
- 启动时还会设置 active 待机桶、Doze 白名单、后台运行 appops
- 一加/ColorOS 的「应用冻结」会让缓存中的 Termux:API 收不到广播
  （`Skipping delivery ... due to frozen state`），所以每次调用 API 前会先 `am force-stop com.termux.api`
  让它冷启动后再广播，避免短信发不出去

多卡 / 多运营商适配：

- 默认用系统默认短信卡（`sms_local_slot: -1`），电信、移动、联通卡都能发，收件号码不限运营商
- 双卡时想固定用某一张：`"sms_local_slot": 0` 或 `1`（对应卡槽）
- 守护进程启动时会把 Termux:API 设为 active 待机桶、加入 Doze 白名单，避免热点下应用被冻结导致发码超时

也可以换成任何自己的发送命令（`{phone}` `{text}` `{code}` 会被替换）：

```json
"sms_provider": "local",
"sms_local_command": "/data/data/com.termux/files/usr/bin/termux-sms-send -n {phone} {text}"
```

注意：

- 短信按运营商普通短信计费，群发前先确认套餐
- 手机必须插着能发短信的 SIM 卡（`status.sh` 里 `sms_sender` 为空、`termux_api` 也是 `未安装` 说明没有可用通道）
- 部分 ROM 会限制后台发短信，建议把 Termux:API 加入电池优化白名单

### 短信平台（自定义 HTTP）

自己的短信网关收到 `POST` JSON：

```json
{"phone": "13800138000", "code": "123456", "text": "您的验证码是 123456，5 分钟内有效。"}
```

HTTP 2xx 视为成功。可加 `sms_custom_token`，会以 `Authorization: Bearer <token>` 发送。

```json
"sms_provider": "custom",
"sms_custom_url": "https://your-gateway/send",
"sms_custom_token": ""
```

### 短信平台（Webhook 发码：自建服务/机器人发码）

**Webhook 模式下，验证码由你的服务来发**：portal 只生成验证码并 `POST` 到 `sms_webhook_url`，你的服务（QQ/微信机器人、自建脚本、中转服务）收到后把验证码发给用户；返回 HTTP 2xx 即视为发送成功。

请求体 JSON：

```json
{"event":"sms.code","phone":"13800138000","code":"123456","text":"【WiFi 认证】您的验证码是 123456，5 分钟内有效，请勿泄露。","ttl":5,"time":1767000000,"time_str":"2026-12-05 19:00:00"}
```

请求头带 `X-Portal-Event: sms.code`；配置了 `sms_webhook_secret` 时带 `X-Hub-Signature-256: sha256=<HMAC-SHA256(secret, 原始请求体)>`。

```json
"sms_provider": "webhook",
"sms_webhook_url": "https://your-bot.example.com/sms-webhook",
"sms_webhook_secret": "",
"sms_webhook_text": "【{title}】您的验证码是 {code}，{ttl} 分钟内有效，请勿泄露。"
```

### 事件钩子（event webhook）

门户在关键动作发生时，向 `hooks` 里的地址异步 POST 事件（不阻塞认证流程）。每条钩子：

```json
{"event": "auth.success", "url": "https://your-bot.example.com/hook", "secret": "可选HMAC密钥"}
```

- `event` 支持 `*`、`auth.*` 以及逗号/空格分隔的多个事件
- 请求体 JSON：`event`、`time`、`time_str` 加上该事件字段；请求头 `X-Portal-Event`、有密钥时加 `X-Hub-Signature-256: sha256=HMAC-SHA256(secret, 原始请求体)`
- `hooks_full_phone: false` 时手机号脱敏为 `138****8000`
- 超时 `hooks_timeout` 秒，失败只写日志、不影响认证流程
- 事件：`portal.opened`、`sms.sent`、`sms.failed`、`auth.success`、`auth.failed`、`device.registered`、`user.added`、`user.removed`、`hotspot.on`、`hotspot.off`、`payment.required`、`payment.paid`、`payment.failed`、`payment.expired`

### 支付门槛（可选，默认关）

开启 `payment_enabled` 后：手机号/验证码（或密码）校验通过**不会立即放行**，而是生成待支付订单并展示支付页；支付确认后才下发上网权限（并记为已认证设备）。不开启时行为与原来完全一致。

确认支付的三种方式（任选其一）：

1. **轮询订单状态**：配置 `payment_check_url`（占位符 `{order_id}` `{phone}` `{ip}` `{amount}` `{title}`），门户每 3 秒 GET 一次；返回 JSON 里 `status`（或 `trade_status`）为 `paid/success/trade_success/trade_finished/finished/completed/complete` 或 `paid: true` 即确认，`failed/closed/cancelled/expired/refunded` 即失败。
2. **回调**：支付服务 POST `/pay/callback`（JSON 或表单），字段 `order_id`（或 `out_trade_no`）、`key`（= `payment_callback_key`）、`status`（默认 `paid`）。`payment_callback_key` 为空时回调一律拒绝。
3. **手动确认**：WebUI 或 `sh /data/adb/modules/hotspot_portal/webctl.sh pay-confirm <order_id>`。

`payment_url` 是支付页模板，门户会把 `{order_id}` `{phone}` `{ip}` `{amount}` `{title}` 填好放进“去支付”按钮；留空时支付页只显示订单号/金额，由管理员手动确认。订单存于数据目录 `payments.json`，有效期 `payment_ttl` 秒。

### 换成第三方短信平台 / 接码服务

先说清楚方向：**门户需要“发”验证码**，而常见的“接码平台”是给你一个虚拟号去“收”验证码，方向相反，不能直接用。你要换的是**短信发送服务**（阿里云、腾讯云、容联云、螺丝帽、短信宝、各类中转 API 都行）。

按平台能力选一种接法：

**A. 平台是阿里云短信** —— 不用写代码，填 4 个参数即可（见上文“短信平台（阿里云）”）。

**B. 平台给你一个 HTTP 接口** —— 只要它能收 JSON、返回 2xx，就直接用内置的 `custom`：

```json
"sms_provider": "custom",
"sms_custom_url": "https://your-gateway/send",
"sms_custom_token": "你的 token"
```

它发出去的请求体固定是：

```json
{"phone": "13800138000", "code": "123456", "text": "【WiFi 认证】您的验证码是 123456，5 分钟内有效。"}
```

**C. 平台要求签名/特殊报文（腾讯云、螺丝帽等）** —— 写一个适配脚本，让门户去调它。脚本路径随意，能执行就行：

```sh
#!/system/bin/sh
# /sdcard/HotspotPortal/send_sms.sh
# 用法: send_sms.sh <手机号> <验证码>
PHONE="$1"; CODE="$2"
TEXT="【WiFi 认证】您的验证码是 $CODE，5 分钟内有效。"
curl -s -m 10 -X POST "https://your-provider.example/api/sms/send" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer 你的token" \
  -d "{\"phone\":\"$PHONE\",\"content\":\"$TEXT\"}"
# 退出码 0 = 成功，非 0 = 失败（门户会告诉用户发送失败）
```

然后配置：

```json
"sms_provider": "local",
"sms_local_command": "sh /sdcard/HotspotPortal/send_sms.sh {phone} {code}"
```

`{phone}` `{code}` `{text}` 会被替换成实际值；脚本 exit 0 视为发送成功，非 0 视为失败并记日志。
这样接腾讯云、容联云、螺丝帽、自建中转都行，不需要改 portal.py。

几个坑：

- 云厂商的签名通常带时间戳 + HMAC，别写在配置文件里，放脚本里或调它的官方 SDK 更省事
- 短信签名和模板一般要提前报备，没报备的模板会被运营商拦截
- “接码平台”的虚拟号只收不发，而且大多用于注册风控绕过，拿来给访客发码既不合适也不稳定；真要用第三方，优先选正规短信发送服务
- 换完先用 `portal.py --test-sms <你的号码>` 验证，再开热点

### 主要配置项

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `portal_port` | `80` | 门户端口 |
| `sms_code_length` | `6` | 验证码位数 |
| `sms_code_ttl` | `300` | 验证码有效期（秒） |
| `sms_resend_seconds` | `60` | 重发间隔 |
| `sms_max_attempts` | `5` | 单个验证码最多错误次数 |
| `sms_phone_window` | `43200` | 手机号发码统计窗口（秒，默认 12 小时） |
| `sms_phone_limit` | `3` | 窗口内同一手机号最多发码次数 |
| `require_password_on_register` | `true` | 短信模式下首次注册是否必须设置密码 |
| `sms_max_per_ip_hour` | `20` | 每 IP 每小时发码上限 |
| `sms_provider` | `aliyun` | `aliyun` / `custom` / `local`（本机 SIM 卡）/ `webhook`（你的服务发码） |
| `sms_webhook_url` | `""` | Webhook 发码地址（`provider=webhook`，POST JSON 后由你的服务负责发码） |
| `sms_webhook_secret` | `""` | Webhook 发码 HMAC 密钥（请求头 `X-Hub-Signature-256`） |
| `sms_webhook_text` | 见示例 | Webhook 发码正文模板（`{title}` `{code}` `{ttl}` `{phone}`） |
| `hooks` | `[]` | 事件钩子列表：`[{"event":"auth.*","url":"https://...","secret":""}]` |
| `hooks_timeout` | `5` | 钩子请求超时（秒） |
| `hooks_full_phone` | `true` | 钩子里手机号是否传完整号码 |
| `payment_enabled` | `false` | 认证通过后是否需支付确认才放行 |
| `payment_amount` | `"1.00"` | 支付金额（展示/模板用） |
| `payment_title` | `"WiFi 上网"` | 支付商品标题 |
| `payment_url` | `""` | 支付页地址模板（占位符 `{order_id}` 等） |
| `payment_check_url` | `""` | 订单状态查询地址模板（GET 返回 JSON） |
| `payment_callback_key` | `""` | `/pay/callback` 回调密钥；留空则拒绝回调 |
| `payment_ttl` | `600` | 订单有效期（秒） |
| `payment_timeout` | `5` | 订单状态查询超时（秒） |
| `sms_local_sender` | `""` | 本机发送器路径，留空自动找 `termux-sms-send` |
| `sms_local_slot` | `-1` | 用哪张 SIM 发码：`-1` 跟随系统默认，`0`/`1` 指定卡槽（双卡时用） |
| `sms_local_command` | `""` | 自定义发送命令，支持 `{phone}` `{text}` `{code}` |
| `termux_api_auto_install` | `true` | 未安装 Termux:API 时自动安装并授权：优先模块自带 APK，缺失时才联网下载（需要 root） |
| `termux_api_apk_url` | GitHub v0.54.1 | 自动安装用的 Termux:API APK 下载地址 |
| `sms_local_text` | 见示例 | 本机短信正文模板 |
| `title` / `subtitle` / `notice` | — | 认证页文案 |
| `after_auth_url` | `http://www.baidu.com` | 成功页“开始上网”跳转 |
| `block_until_auth` | `true` | 认证前拦截转发（TCP 回 RST、UDP 回端口不可达） |
| `hijack_dns` | `true` | 客户端 DNS 统一劫持到网关 |
| `disable_ipv6_forward` | `true` | 阻断热点侧 IPv6 转发 |
| `force_iface` | `""` | 手动指定 AP 网卡名 |

## 控制台（WebUI）

装好模块后，在 **KernelSU 管理器 → 模块 → 热点门户认证 → 打开** 就能进控制台（Magisk 没有内置 WebUI，需自行打开 `webroot/index.html`，页面会提示不支持）。

四个页签：

- **状态**：守护进程是否在跑、热点网卡与网关地址、当前认证方式、短信通道是否就绪、已认证设备列表；可一键重启守护进程
- **用户**：注册用户列表（手机号/方式/时间/IP），支持复制列表、按手机号添加、删除；**短信模式下手动添加的手机号会进入白名单，认证时免验证码**
- **短信**：切换本机 SIM 卡 / Webhook（自建服务发码）/ 自定义 HTTP / 阿里云四种通道并填写参数；同一页还有“支付门槛（可选）”（开关、金额、支付页/查单地址、回调密钥、有效期）和“事件钩子（可选）”（添加/删除钩子的事件、接收地址、签名密钥，完整手机号开关）；保存后自动重启生效；可对任意手机号发一条测试短信
- **日志**：查看最近 200 行 `portal.log`，可一键复制

实现方式：`webroot/index.html` 是纯静态页面，通过 KernelSU 注入的 `ksu.exec()` 以 root 调 `webctl.sh`，后者再转给 `portal.py --ctl`，全部返回 JSON。没有另起 HTTP 服务，所以不占端口、也不需要额外鉴权。

> 注意：WebUI 里的操作是以 root 身份执行的，能打开它的人就能改配置、加删用户。不要把 `/data/adb/hotspot_portal` 目录权限放开。

## 短信 Webhook 服务端示例

如果短信通道选 **Webhook（自建服务发码）**，仓库里的 `server/example/` 提供了一套可以直接部署的服务端示例：
纯 Python 标准库实现，负责验签、校验时间戳/手机号/限流，再调用短信服务商的 API 把验证码发到用户手机上。

- 支持服务商：阿里云、腾讯云、短信宝、螺丝帽、云片、赛邮 Submail（另有 `log` 仅联调）
- 附带 `systemd` 服务单元、`Caddy` 自动 HTTPS 配置、环境变量示例
- 热点 WebUI 里直接填 `https://sms.你的域名/sms-webhook` 和同一个签名密钥即可

完整部署步骤见 [`server/example/README.md`](server/example/README.md)。

## 常用命令

```bash
su -c /data/adb/modules/hotspot_portal/status.sh      # 状态
su -c /data/adb/modules/hotspot_portal/start.sh       # 启动
su -c /data/adb/modules/hotspot_portal/stop.sh        # 停止并清理规则
su -c /data/adb/modules/hotspot_portal/uninstall.sh   # 清理后卸载
```

查看注册名单（脱敏）：

```bash
su -c 'LD_LIBRARY_PATH=/data/data/com.dsharnessmobile.shell/files/usr/lib \
  python3 /data/adb/modules/hotspot_portal/portal.py --registrations'
```

## 数据目录

```
/sdcard/HotspotPortal/
├── config.json          # 配置
├── registrations.jsonl  # 注册记录（短信模式不含密码；密码模式只存哈希）
├── payments.json        # 支付订单（开启支付门槛后生成）
├── portal.log           # 运行日志
└── console.log          # supervisor 日志
```

## 开机自启

模块的 `service.sh` 由 KernelSU / Magisk 在开机的 `late_start` 阶段以 root 执行。此时：
- 环境变量（尤其 `PATH`）不可靠，所以脚本里一律用绝对路径；
- `/sdcard` 往往还没挂载、`/data/data` 在解锁前不可读（FBE）。

因此链路是：

1. `service.sh` 自己 `export PATH`，用 `/system/bin/setsid` 把 `boot.sh` 丢到后台，不阻塞开机
2. `boot.sh` 先每 2 秒试写 `/sdcard/HotspotPortal`，直到可写（避免日志写丢、避免 `portal.py` 回退到模块目录）
3. 再每 2 秒检查 python3 是否可执行，直到解锁后可读；两步都最多等 60 分钟
4. 就绪后 `boot.sh` 调 `start.sh` → `supervisor.sh` → `portal.py`；supervisor 在 portal.py 崩溃后 3 秒自动重启

开机日志有**两份**：

- `/data/adb/modules/hotspot_portal/boot.log`：早期 `/sdcard` 未挂载时也能写，开机过程一定留痕（推荐先看这个）
- `/storage/emulated/0/HotspotPortal/console.log`

正常一次冷启动大致是（2026-12-12 实测）：

```
[boot] 启动，等待存储可写 (DATA=/storage/emulated/0/HotspotPortal)
[boot] 存储已就绪
[boot] 等待 python3 就绪（解锁前 /data/data 不可读）
[boot] python3 已可用，拉起守护进程
[boot] start.sh 返回 rc=0
```

从开机到守护进程起来一般是 **解锁后 1～5 秒**（时间主要花在等你解锁，这是 FBE 的限制，绕不过去）。

**关掉 DSH / Termux 应用不会影响**：守护进程是 root 独立会话（`PPID=1`），和 App 进程无关；只有卸载 DSH、清它的应用数据（python3 在里面）才会让自启失败。

**验证方法**：重启手机 → 解锁 → 等 5 秒 →

```bash
su -c cat /data/adb/modules/hotspot_portal/boot.log
su -c sh /data/adb/modules/hotspot_portal/status.sh
su -c ps -A -o pid,ppid,args | grep -E "supervisor.sh|portal.py"
```

`boot.log` 最后一行是 `start.sh 返回 rc=0`、`status.sh` 里 `running` 为真、进程只有**一份** supervisor + 一份 portal，就是正常。

注意：

- 需要 KernelSU / Magisk 本身处于启用状态，模块被禁用时 `service.sh` 不会执行
- 从 su / KernelSU 拉起的进程会继承“忽略 SIGTERM”，所以 `stop.sh` 用「先 SIGTERM、4 秒后 SIGKILL」的方式结束进程；不要用裸 `kill <pid>` 判断是否停掉
- 重启后 `/sdcard` 上的 `*.pid` 文件还在，但内容可能被新进程复用，脚本会核对 `/proc/<pid>/cmdline` 再决定是否视为“已在运行”
- 开机后一直没解锁的话，`boot.sh` 会在 60 分钟后放弃；下次解锁再手动 `su -c sh /data/adb/modules/hotspot_portal/start.sh` 即可
- 重启后热点默认是关闭的，守护进程空转；你打开热点后 1～2 秒内接管

## 故障排查

- `status.sh` 里 `hotspot: None`：热点没开，或 AP 网卡名不在识别列表 → 用 `force_iface` 指定
- 客户端打不开认证页：确认 `portal_port` 没被占用；`portal.log` 里找“绑定失败”
- 域名访问不通、IP 能进：确认 `hijack_dns` 为 `true`，客户端 DNS 已被劫持
- 验证码发不出：看 `portal.log` 里的“发送验证码失败”与平台返回码；先确认手机自身能访问 `https://dysmsapi.aliyuncs.com`
- 找不到 python3：安装 Termux 并 `pkg install python`

## 安全说明

- 手机号**不做真实性校验以外**的实名校验（短信可被接码平台接收），适合个人/小范围使用
- 注册记录不存明文密码；共享密码会明文保存在 `config.json`（root 可读）
- 阿里云 AccessKey 以明文存在 `config.json`，建议使用只有短信权限的 RAM 子账号
- 放行基于客户端 IP，热点重启后需要重新认证

## 目录结构

```
module/          # 模块内容（打包进 zip 的根目录）
  module.prop
  service.sh     # 开机入口（后台等待解锁）
  boot.sh        # 等 python3 可用后 start
  portal.py      # 守护进程 + 门户
  start/stop/status/supervisor/common.sh
  config.example.json
build.sh         # 生成 dist/hotspot_portal-<version>.zip
install.sh       # root 直接部署（调试用）
server/example/  # 短信 Webhook 服务端示例（自建发码服务，部署在自己的服务器上）
  sms_gateway.py
  config.example.json
  gateway.env.example
  sms-gateway.service
  Caddyfile.example
  README.md
```

## 捐赠

本项目免费、无广告、无功能限制，也不靠它赚钱。如果它确实帮你省了事，可以请作者喝杯水——**完全自愿，不捐也照样用，不影响任何功能**。

<p align="center">
  <img src="docs/donate/wechat.png" width="240" alt="微信支付">
  &nbsp;&nbsp;&nbsp;
  <img src="docs/donate/alipay.png" width="240" alt="支付宝">
</p>

> 捐赠不附带任何回报：不提供优先支持、定制开发，也不构成对使用后果的免责。

## License

MIT
