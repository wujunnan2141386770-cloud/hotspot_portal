# 免责声明 / Disclaimer

本项目（Hotspot Portal，热点门户认证）是一个**技术示例**：把一台 Android 手机的热点做成需要认证才能上网的网关。

**它的设计用途只有一个**：在**你本人拥有、或你有权管理**的手机热点上，让**知情并同意**的连接者先通过认证页（手机号 + 短信验证码 / 手机号 + 密码 / 共享密码），再访问网络。

## 一、使用限制

使用本项目即表示你同意：

1. **仅用于自己的设备和自己管理的热点**，且使用者明确知道存在认证环节；
2. **不得**用于劫持、监听、窃取他人的网络流量、账号、密码、短信验证码或其他个人信息；
3. **不得**用于钓鱼网站、电信诈骗、传播违法有害信息，或伪装成运营商 / 公共 WiFi 诱骗他人登记；
4. **不得**部署在公共场所、他人经营场所或对不特定人群做未经告知的强制认证；
5. **不得**利用本项目规避短信平台的实名、签名报备、模板审核、频率限制等监管要求。

## 二、法律与合规

- 在中国大陆，搭建无线接入服务、实施网络技术拦截、收集与处理个人信息，分别受《网络安全法》《个人信息保护法》《数据安全法》《无线电管理条例》以及短信实名制等规定约束；其他国家和地区请遵守当地法律。
- **是否合法使用由你自行判断**，本项目作者不提供法律意见，也不对合规性作任何保证。
- 认证页会接触手机号、验证码、客户端 IP、连接时间等信息，属于个人信息。请自行履行告知义务，遵循最小必要原则收集，并妥善存储、限制访问、及时删除。
- 通过第三方短信平台或手机 SIM 卡发送验证码，会产生费用，并可能涉及实名登记、内容审核与发送频率限制，相应义务由使用者承担。

## 三、责任限制

- 本软件按 **“现状”（AS IS）** 提供，不附带任何明示或默示的担保，包括但不限于适销性、特定用途适用性和不侵权担保。
- 因使用或无法使用本软件而产生的**一切后果**——包括但不限于数据泄露、服务中断、财产损失、行政处罚、民事赔偿或刑事责任——**由使用者自行承担**，作者与贡献者不承担任何责任。
- 作者不对第三方（短信平台、运营商、设备厂商、系统更新）的行为或政策变化负责。

## 四、反滥用声明

- 本项目不含任何窃取凭据、绕过平台风控、隐藏流量来源的代码；
- 项目公开的目的是学习与自用，**不是**为违法行为提供工具；
- 如你发现有人将本项目用于上述禁止用途，请立即停止使用，并向相关平台或监管部门举报。

## 五、许可

本项目以 MIT License 发布；本免责声明不改变许可证条款，但**构成使用前应当阅读并理解的说明**。继续使用即视为已知悉并接受以上全部内容。

---

# Disclaimer (English summary)

This project is a technical demo of a captive-portal gateway for **your own** Android hotspot, used only with **informed, consenting** users.

You may **not** use it to intercept, monitor, or steal other people's traffic, credentials, SMS codes, or personal data; for phishing, fraud, or any illegal activity; on public places or networks you do not control; or to bypass SMS-provider or regulatory obligations.

You are solely responsible for complying with the laws of your jurisdiction (e.g., cybersecurity, personal-information-protection, radio, and SMS real-name rules) and for any consequences of use. The software is provided **AS IS**, without warranty of any kind; the authors accept **no liability** for any damages, penalties, or legal consequences arising from its use.
