# 更新日志

## v1.3.2

- 细节优化

## v1.3.1

- WebUI：短信页新增“事件钩子（可选）”卡片，可在 KernelSU 管理器界面里添加/删除钩子（事件、接收地址、签名密钥）并开关完整手机号；保存后自动重启生效
- 新增短信 Webhook 服务端示例 `server/example/`：`sms_gateway.py`（纯标准库，HMAC 验签、时间窗、手机号限流、IP 白名单、`/healthz`），支持 `log`（联调）/ 阿里云 / 腾讯云 / 短信宝 / 螺丝帽 / 云片 / 赛邮 Submail 六家短信服务商，配置可用 `gateway.env` 环境变量覆盖
- 附 `config.example.json`、`gateway.env.example`、`sms-gateway.service`（systemd）、`Caddyfile.example`（自动 HTTPS）与部署说明 `server/example/README.md`
- 目录结构说明补充 `server/example/`

## v1.3.0

- 新增事件钩子（event webhook）：`hooks` 配置多事件匹配（`*` / `auth.*` / 逗号分隔）、HMAC-SHA256 签名（`X-Hub-Signature-256`）、异步投递、失败只记日志；事件：`portal.opened`、`sms.sent`、`sms.failed`、`auth.success`、`auth.failed`、`device.registered`、`user.added`、`user.removed`、`hotspot.on`、`hotspot.off`、`payment.*`
- 新增短信通道 `sms_provider=webhook`：portal 只生成验证码并 POST 到 `sms_webhook_url`（`phone/code/text/ttl`，可签名），由自建服务/机器人负责把验证码发到用户手里
- 新增可选支付门槛 `payment_enabled`（默认关）：验证通过后先生成待支付订单，支持轮询 `payment_check_url`、`/pay/callback` 回调、WebUI/ctl 手动确认后放行；新增 `pay-list` / `pay-confirm` / `pay-fail` 控制命令，订单存 `payments.json`
- WebUI：短信通道新增 Webhook 选项与字段；新增“支付门槛（可选）”配置卡片；保存配置逻辑抽成 `applyConfig`
- 新增配置项 `hooks`、`hooks_timeout`、`hooks_full_phone`、`sms_webhook_url`、`sms_webhook_secret`、`sms_webhook_text`、`sms_timeout`、`payment_*`

## v1.2.1

- 模块 zip 自带 Termux:API 安装包（`termux-api.apk`，v0.54.1，约 8.5 MB），未安装时直接用模块内 APK 完成安装授权，无需联网下载；数据目录缓存与在线下载仅作兜底


## v1.2.0

- 修复短信发不出去：一加/ColorOS 会把缓存中的 Termux:API 冻结，系统以 `Skipping delivery ... due to frozen state` 跳过广播；每次调用前先 `am force-stop com.termux.api` 冷启动再广播
- 修复 Termux:API socket 收发互相等待导致的超时（结果 socket 与 stdin socket 先后顺序不固定）
- 新增 Termux:API 自动安装与配置：未安装时自动下载 APK（缓存到数据目录 `termux-api.apk`，支持多地址/断点续传/重试）、`pm install -r`、自动授权短信/电话状态/通知权限、设置待机桶与 Doze 白名单
- 新增配置项 `termux_api_auto_install`、`termux_api_apk_url`

## v1.1.4

- 修复重启后守护进程不启动：`supervisor.sh` 的存活检查改为核对进程命令行，过期 `supervisor.pid` 被其他进程复用时不再误判“已在运行”
- 修复 WebUI 状态误报“运行中”：`portal.py --ctl status` 同样核对进程命令行，必须确实是 `portal.py` 才算运行
- 模块 zip 内容：`portal.py`、`webroot/index.html`、`webctl.sh`、`boot.sh`、`start.sh`、`stop.sh`、`status.sh`、`supervisor.sh`、`service.sh`、`uninstall.sh`、`common.sh`、`config.example.json`、`module.prop`

## v1.1.3

- 短信验证码模式支持注册时设置密码，之后可用“手机号 + 密码”直接登录
- 已注册用户可用短信验证码重设密码
- 发码限制改为：每个手机号 12 小时内最多获取 3 次验证码

## v1.1.2

- 修复开机自启：`service.sh` 不依赖 PATH，`boot.sh` 先等存储可写、等解锁后再拉起，并写入 `boot.log`
- 修复 `stop.sh` / `start.sh` 的 pid 复用误判；修复 su / KernelSU 启动的进程忽略 SIGTERM 导致停不掉的问题

## v1.1.1

- 修复 WebUI 无法执行命令（`ksu.exec` 参数格式与回调方式）

## v1.1.0

- 新增 KernelSU WebUI 控制台：状态、已认证设备、用户管理、短信配置、日志
- 数据目录外置到 `/sdcard/HotspotPortal`（配置文件、注册记录、日志）

## v1.0.0

- 首个版本：热点开启后自动接管，80 端口劫持 + DNS 劫持 + 认证前拦截转发
- 三种认证方式：短信验证码、手机号+密码注册、共享密码
- 支持本机 SIM 卡（Termux:API 直连）和阿里云 / 自定义短信接口发码
