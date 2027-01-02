#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""热点门户 Webhook 发码服务端示例（零第三方依赖，Python 3.8+）。

流程：热点门户生成验证码 -> POST JSON 到本服务 -> 验签 -> 调短信商（阿里云 / 日志模拟）-> 返回 2xx。

用法：
    python3 sms_gateway.py --config config.json
    python3 sms_gateway.py --config config.json --check   # 只校验配置后退出

环境变量（可选，优先级高于 config.json）：
    SMS_GATEWAY_CONFIG / SMS_GATEWAY_SECRET / SMS_GATEWAY_PORT
    ALIYUN_ACCESS_KEY_ID / ALIYUN_ACCESS_KEY_SECRET
"""
import argparse
import base64
import datetime
import hashlib
import hmac
import json
import os
import re
import sys
import threading
import time
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PHONE_RE = re.compile(r"^1[3-9]\d{9}$")

PROVIDER_NAMES = [
    "log", "aliyun", "tencentcloud", "smsbao", "luosimao", "yunpian", "submail",
]

DEFAULTS = {
    "listen": "0.0.0.0",
    "port": 8080,
    "path": "/sms-webhook",
    "secret": "",
    "require_signature": True,
    "allowed_ips": [],
    "max_skew_seconds": 120,
    "max_body_bytes": 65536,
    "rate_limit": {"max_per_phone_hour": 10},
    # log（打印验证码，仅联调用）| aliyun | tencentcloud | smsbao | luosimao | yunpian | submail
    "provider": "log",
    "aliyun": {
        "access_key_id": "",
        "access_key_secret": "",
        "sign_name": "",
        "template_code": "",
        "param_key": "code",
        "region": "cn-hangzhou",
        "endpoint": "dysmsapi.aliyuncs.com",
        "timeout": 10,
    },
    "tencentcloud": {
        "secret_id": "",
        "secret_key": "",
        "sdk_app_id": "",
        "sign_name": "",
        "template_id": "",
        "region": "ap-guangzhou",
        "endpoint": "sms.tencentcloudapi.com",
        "timeout": 10,
    },
    "smsbao": {
        "username": "",
        "password": "",  # 明文密码或 32 位 MD5 均可
        "endpoint": "http://api.smsbao.com/sms",
        "content_template": "",
        "timeout": 10,
    },
    "luosimao": {
        "api_key": "",
        "endpoint": "https://sms-api.luosimao.com/v1/send.json",
        "content_template": "",
        "timeout": 10,
    },
    "yunpian": {
        "apikey": "",
        "endpoint": "https://sms.yunpian.com/v2/sms/single_send.json",
        "content_template": "",
        "timeout": 10,
    },
    "submail": {
        "appid": "",
        "appkey": "",
        "sign_name": "",
        "endpoint": "https://api-v4.mysubmail.com/sms/send.json",
        "content_template": "",
        "timeout": 10,
    },
}

# 各服务商必填字段
REQUIRED_FIELDS = {
    "log": (),
    "aliyun": ("access_key_id", "access_key_secret", "sign_name", "template_code"),
    "tencentcloud": ("secret_id", "secret_key", "sdk_app_id", "sign_name", "template_id"),
    "smsbao": ("username", "password"),
    "luosimao": ("api_key",),
    "yunpian": ("apikey",),
    "submail": ("appid", "appkey", "sign_name"),
}


def log(msg):
    sys.stderr.write("[%s] %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg))
    sys.stderr.flush()


def _env(name):
    return str(os.environ.get(name) or "").strip()


def load_config(path):
    cfg = json.loads(json.dumps(DEFAULTS))
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            user = json.load(f)
        for k, v in user.items():
            if k in DEFAULTS and isinstance(DEFAULTS[k], dict) and isinstance(v, dict):
                cfg[k].update(v)
            else:
                cfg[k] = v
    # 环境变量覆盖（适合 systemd EnvironmentFile 存密钥）
    if _env("SMS_GATEWAY_PORT"):
        cfg["port"] = int(os.environ["SMS_GATEWAY_PORT"])
    if _env("SMS_GATEWAY_SECRET"):
        cfg["secret"] = os.environ["SMS_GATEWAY_SECRET"]
    if _env("SMS_GATEWAY_PROVIDER"):
        cfg["provider"] = os.environ["SMS_GATEWAY_PROVIDER"]
    env_map = {
        "aliyun": {
            "access_key_id": "ALIYUN_ACCESS_KEY_ID",
            "access_key_secret": "ALIYUN_ACCESS_KEY_SECRET",
            "sign_name": "ALIYUN_SIGN_NAME",
            "template_code": "ALIYUN_TEMPLATE_CODE",
        },
        "tencentcloud": {
            "secret_id": "TENCENT_SECRET_ID",
            "secret_key": "TENCENT_SECRET_KEY",
            "sdk_app_id": "TENCENT_SDK_APP_ID",
            "sign_name": "TENCENT_SIGN_NAME",
            "template_id": "TENCENT_TEMPLATE_ID",
        },
        "smsbao": {"username": "SMSBAO_USERNAME", "password": "SMSBAO_PASSWORD"},
        "luosimao": {"api_key": "LUOSIMAO_API_KEY"},
        "yunpian": {"apikey": "YUNPIAN_APIKEY"},
        "submail": {
            "appid": "SUBMAIL_APPID",
            "appkey": "SUBMAIL_APPKEY",
            "sign_name": "SUBMAIL_SIGN_NAME",
        },
    }
    for prov, fields in env_map.items():
        for field, env_name in fields.items():
            if _env(env_name):
                cfg[prov][field] = os.environ[env_name]
    return cfg


def provider_missing(cfg, prov=None):
    """返回该服务商缺失的必填字段列表。"""
    prov = str(prov or cfg.get("provider") or "log").lower()
    if prov not in REQUIRED_FIELDS:
        return ["provider(未知服务商 %s)" % prov]
    block = cfg.get(prov) if isinstance(cfg.get(prov), dict) else {}
    return [k for k in REQUIRED_FIELDS[prov] if not str(block.get(k) or "").strip()]


def render_content(cfg, prov, code, text, ttl=5):
    """渲染短信正文：优先用服务商自己的 content_template（{code} {ttl}），否则用热点传来的 text。"""
    block = cfg.get(prov) if isinstance(cfg.get(prov), dict) else {}
    tpl = str(block.get("content_template") or "").strip()
    if not tpl:
        return text or ("您的验证码是 %s，%s 分钟内有效。" % (code, ttl))
    try:
        return tpl.format(code=code, ttl=ttl, text=text or "")
    except Exception:  # noqa: BLE001
        return tpl.replace("{code}", code).replace("{ttl}", str(ttl))


def _http(url, data=None, headers=None, timeout=10, method=None):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read().decode("utf-8", "replace")


def _json_or_none(text):
    try:
        data = json.loads(text)
    except Exception:  # noqa: BLE001
        return None
    return data if isinstance(data, dict) else None


def _sha256hex(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def aliyun_send(phone, code, ali):
    """阿里云 SendSms（RPC 风格 HMAC-SHA1 签名）。返回 (ok, msg)。"""
    for key in ("access_key_id", "access_key_secret", "sign_name", "template_code"):
        if not str(ali.get(key) or "").strip():
            return False, "阿里云配置不完整：缺少 aliyun.%s" % key
    params = {
        "AccessKeyId": ali["access_key_id"],
        "Action": "SendSms",
        "Format": "JSON",
        "PhoneNumbers": phone,
        "RegionId": ali.get("region") or "cn-hangzhou",
        "SignName": ali["sign_name"],
        "SignatureMethod": "HMAC-SHA1",
        "SignatureNonce": uuid.uuid4().hex,
        "SignatureVersion": "1.0",
        "TemplateCode": ali["template_code"],
        "TemplateParam": json.dumps(
            {str(ali.get("param_key") or "code"): code}, separators=(",", ":")
        ),
        "Timestamp": datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "Version": "2017-05-25",
    }

    def enc(v):
        return urllib.parse.quote(str(v), safe="")

    canonical = "&".join("%s=%s" % (enc(k), enc(params[k])) for k in sorted(params))
    string_to_sign = "POST&%2F&" + enc(canonical)
    digest = hmac.new(
        (ali["access_key_secret"] + "&").encode("utf-8"),
        string_to_sign.encode("utf-8"),
        hashlib.sha1,
    ).digest()
    body = canonical + "&Signature=" + enc(base64.b64encode(digest).decode("ascii"))
    endpoint = ali.get("endpoint") or "dysmsapi.aliyuncs.com"
    req = urllib.request.Request(
        "https://" + endpoint + "/",
        data=body.encode("utf-8"),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    with urllib.request.urlopen(req, timeout=float(ali.get("timeout") or 10)) as r:
        text = r.read().decode("utf-8", "replace")
    try:
        data = json.loads(text)
    except Exception:  # noqa: BLE001
        return False, "短信接口返回异常"
    if str(data.get("Code")) == "OK":
        return True, "ok"
    return False, "%s %s" % (data.get("Code", ""), data.get("Message", ""))


def tencentcloud_send(phone, code, tc, ttl=5):
    """腾讯云 SMS SendSms（API 2021-01-11，TC3-HMAC-SHA256 签名）。返回 (ok, msg)。"""
    endpoint = str(tc.get("endpoint") or "sms.tencentcloudapi.com")
    region = str(tc.get("region") or "ap-guangzhou")
    ts = int(time.time())
    date = time.strftime("%Y-%m-%d", time.gmtime(ts))
    payload = json.dumps(
        {
            "PhoneNumberSet": ["+86" + phone],
            "SmsSdkAppId": str(tc["sdk_app_id"]),
            "SignName": str(tc["sign_name"]),
            "TemplateId": str(tc["template_id"]),
            "TemplateParamSet": [code],
        },
        separators=(",", ":"),
    )
    content_type = "application/json; charset=utf-8"
    canonical_headers = "content-type:%s\nhost:%s\n" % (content_type, endpoint)
    signed_headers = "content-type;host"
    canonical_request = "POST\n/\n\n%s\n%s\n%s" % (
        canonical_headers,
        signed_headers,
        _sha256hex(payload),
    )
    scope = "%s/sms/tc3_request" % date
    string_to_sign = "TC3-HMAC-SHA256\n%d\n%s\n%s" % (
        ts,
        scope,
        _sha256hex(canonical_request),
    )

    def _hmac(key, msg):
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    secret_date = _hmac(("TC3" + str(tc["secret_key"])).encode("utf-8"), date)
    secret_service = _hmac(secret_date, "sms")
    secret_signing = _hmac(secret_service, "tc3_request")
    signature = hmac.new(
        secret_signing, string_to_sign.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    auth = (
        "TC3-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s"
        % (tc["secret_id"], scope, signed_headers, signature)
    )
    req = urllib.request.Request(
        "https://%s/" % endpoint,
        data=payload.encode("utf-8"),
        headers={
            "Content-Type": content_type,
            "Host": endpoint,
            "X-TC-Action": "SendSms",
            "X-TC-Timestamp": str(ts),
            "X-TC-Version": "2021-01-11",
            "X-TC-Region": region,
            "Authorization": auth,
        },
    )
    with urllib.request.urlopen(req, timeout=float(tc.get("timeout") or 10)) as r:
        text = r.read().decode("utf-8", "replace")
    data = _json_or_none(text)
    if not data:
        return False, "短信接口返回异常"
    resp = data.get("Response") or {}
    err = resp.get("Error")
    if isinstance(err, dict):
        return False, "%s %s" % (err.get("Code", ""), err.get("Message", ""))
    sets = resp.get("SendStatusSet") or []
    if sets and str((sets[0] or {}).get("Code")) == "Ok":
        return True, "ok"
    if sets:
        first = sets[0] or {}
        return False, "%s %s" % (first.get("Code", ""), first.get("Message", ""))
    return False, "短信接口返回异常"


SMSBAO_ERRORS = {
    "-1": "参数错误",
    "-2": "服务器空间不支持,请确认支持curl或者fsocket，联系您的空间商解决或者更换空间",
    "30": "密码错误",
    "40": "账号不存在",
    "41": "余额不足",
    "42": "账户已过期",
    "43": "IP地址限制",
    "50": "内容含有敏感词",
    "51": "手机号码不正确",
}


def smsbao_send(phone, code, sb, text, ttl=5):
    """短信宝：GET http://api.smsbao.com/sms?u=用户&p=MD5(密码)&m=手机号&c=内容。返回 (ok, msg)。"""
    user = str(sb.get("username") or "")
    pw = str(sb.get("password") or "")
    pwd = pw if re.fullmatch(r"[0-9a-fA-F]{32}", pw) else hashlib.md5(pw.encode("utf-8")).hexdigest()
    content = render_content({"smsbao": sb}, "smsbao", code, text, ttl)
    qs = urllib.parse.urlencode({"u": user, "p": pwd, "m": phone, "c": content})
    endpoint = str(sb.get("endpoint") or "http://api.smsbao.com/sms")
    status, body = _http(endpoint + "?" + qs, timeout=float(sb.get("timeout") or 10))
    body = body.strip()
    if body == "0":
        return True, "ok"
    return False, "短信宝错误 %s：%s" % (body, SMSBAO_ERRORS.get(body, "未知错误"))


def luosimao_send(phone, code, ls, text, ttl=5):
    """螺丝帽：POST /v1/send.json，Basic Auth (api:key-xxx)。返回 (ok, msg)。"""
    key = str(ls.get("api_key") or "")
    if not key.startswith("key-"):
        key = "key-" + key
    content = render_content({"luosimao": ls}, "luosimao", code, text, ttl)
    auth = base64.b64encode(("api:" + key).encode("utf-8")).decode("ascii")
    data = urllib.parse.urlencode({"mobile": phone, "message": content}).encode("utf-8")
    endpoint = str(ls.get("endpoint") or "https://sms-api.luosimao.com/v1/send.json")
    status, resp = _http(
        endpoint,
        data=data,
        headers={
            "Authorization": "Basic " + auth,
            "Content-Type": "application/x-www-form-urlencoded",
        },
        timeout=float(ls.get("timeout") or 10),
    )
    obj = _json_or_none(resp)
    if not obj:
        return False, "短信接口返回异常"
    try:
        err = int(obj.get("error", -1))
    except (TypeError, ValueError):
        err = -1
    if err == 0:
        return True, "ok"
    return False, "螺丝帽错误 %s：%s" % (obj.get("error"), obj.get("msg", ""))


def yunpian_send(phone, code, yp, text, ttl=5):
    """云片：POST /v2/sms/single_send.json（apikey + mobile + text）。返回 (ok, msg)。"""
    apikey = str(yp.get("apikey") or "")
    content = render_content({"yunpian": yp}, "yunpian", code, text, ttl)
    data = urllib.parse.urlencode(
        {"apikey": apikey, "mobile": phone, "text": content}
    ).encode("utf-8")
    endpoint = str(yp.get("endpoint") or "https://sms.yunpian.com/v2/sms/single_send.json")
    status, resp = _http(
        endpoint,
        data=data,
        headers={
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
        },
        timeout=float(yp.get("timeout") or 10),
    )
    obj = _json_or_none(resp)
    if not obj:
        return False, "短信接口返回异常"
    try:
        rc = int(obj.get("code", -1))
    except (TypeError, ValueError):
        rc = -1
    if rc == 0:
        return True, "ok"
    return False, "云片错误 %s：%s" % (obj.get("code"), obj.get("msg", ""))


def submail_send(phone, code, sm, text, ttl=5):
    """赛邮 Submail：POST /sms/send.json，signature=MD5(appid+sign+appkey)。返回 (ok, msg)。"""
    appid = str(sm.get("appid") or "")
    appkey = str(sm.get("appkey") or "")
    sign = str(sm.get("sign_name") or "")
    content = render_content({"submail": sm}, "submail", code, text, ttl)
    signature = hashlib.md5((appid + sign + appkey).encode("utf-8")).hexdigest()
    data = urllib.parse.urlencode(
        {"appid": appid, "to": phone, "content": content, "sign": sign, "signature": signature}
    ).encode("utf-8")
    endpoint = str(sm.get("endpoint") or "https://api-v4.mysubmail.com/sms/send.json")
    status, resp = _http(
        endpoint,
        data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        timeout=float(sm.get("timeout") or 10),
    )
    obj = _json_or_none(resp)
    if not obj:
        return False, "短信接口返回异常"
    if str(obj.get("status") or "").lower() == "success":
        return True, "ok"
    return False, "赛邮错误 %s：%s" % (obj.get("code", ""), obj.get("msg", ""))


PROVIDER_SENDERS = {
    "aliyun": lambda cfg, phone, code, text, ttl: aliyun_send(phone, code, cfg["aliyun"]),
    "tencentcloud": lambda cfg, phone, code, text, ttl: tencentcloud_send(phone, code, cfg["tencentcloud"], ttl),
    "smsbao": lambda cfg, phone, code, text, ttl: smsbao_send(phone, code, cfg["smsbao"], text, ttl),
    "luosimao": lambda cfg, phone, code, text, ttl: luosimao_send(phone, code, cfg["luosimao"], text, ttl),
    "yunpian": lambda cfg, phone, code, text, ttl: yunpian_send(phone, code, cfg["yunpian"], text, ttl),
    "submail": lambda cfg, phone, code, text, ttl: submail_send(phone, code, cfg["submail"], text, ttl),
}


def send_with_provider(cfg, phone, code, text="", ttl=5):
    """按 cfg['provider'] 分发。返回 (ok, msg)。"""
    prov = str(cfg.get("provider") or "log").lower()
    if prov == "log":
        log("【模拟发码】%s -> %s" % (phone[:3] + "****" + phone[-4:], text or code))
        return True, "ok"
    fn = PROVIDER_SENDERS.get(prov)
    if not fn:
        return False, "未知 provider：%s（支持：%s）" % (prov, " / ".join(PROVIDER_NAMES))
    missing = provider_missing(cfg, prov)
    if missing:
        return False, "%s 配置不完整：缺少 %s.%s" % (prov, prov, ", ".join(missing))
    try:
        return fn(cfg, phone, code, text, ttl)
    except Exception as e:  # noqa: BLE001
        return False, "发送异常：%s" % e


class RateLimiter:
    """按手机号的内存限流（单进程）。"""

    def __init__(self, max_per_hour):
        self.max = int(max_per_hour or 0)
        self.lock = threading.Lock()
        self.hits = {}

    def allow(self, phone):
        if self.max <= 0:
            return True
        now = time.time()
        with self.lock:
            arr = [t for t in self.hits.get(phone, []) if now - t < 3600]
            if len(arr) >= self.max:
                self.hits[phone] = arr
                return False
            arr.append(now)
            self.hits[phone] = arr
            if len(self.hits) > 5000:  # 简单清理
                for k in [k for k, v in self.hits.items() if not v or now - v[-1] > 3600]:
                    self.hits.pop(k, None)
        return True


def make_handler(cfg, limiter):
    class Handler(BaseHTTPRequestHandler):
        server_version = "sms-gateway/1.0"

        def _json(self, code, obj):
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):  # 统一走 log()
            log("HTTP %s" % (fmt % args))

        def _client_ip(self):
            xff = self.headers.get("X-Forwarded-For", "")
            if xff:
                return xff.split(",")[0].strip()
            return self.client_address[0]

        def do_POST(self):
            path = urllib.parse.urlparse(self.path).path
            if path != cfg["path"]:
                return self._json(404, {"ok": False, "msg": "not found"})
            allowed = cfg.get("allowed_ips") or []
            if allowed and self._client_ip() not in allowed:
                log("拒绝来源 IP %s" % self._client_ip())
                return self._json(403, {"ok": False, "msg": "ip not allowed"})
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = 0
            if n <= 0 or n > int(cfg.get("max_body_bytes") or 65536):
                return self._json(413, {"ok": False, "msg": "body too large or empty"})
            raw = self.rfile.read(n)

            secret = str(cfg.get("secret") or "")
            if secret:
                got = self.headers.get("X-Hub-Signature-256", "")
                want = "sha256=" + hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
                if not hmac.compare_digest(got, want):
                    log("签名校验失败（%s）" % self._client_ip())
                    return self._json(401, {"ok": False, "msg": "bad signature"})
            elif cfg.get("require_signature", True):
                log("服务端未配置 secret，拒绝请求")
                return self._json(500, {"ok": False, "msg": "secret not configured"})

            try:
                d = json.loads(raw.decode("utf-8"))
            except Exception:  # noqa: BLE001
                return self._json(400, {"ok": False, "msg": "bad json"})
            if not isinstance(d, dict) or d.get("event") != "sms.code":
                return self._json(400, {"ok": False, "msg": "bad event"})
            phone = str(d.get("phone") or "").strip()
            code = str(d.get("code") or "").strip()
            if not PHONE_RE.match(phone) or not code:
                return self._json(400, {"ok": False, "msg": "bad phone or code"})

            skew = float(cfg.get("max_skew_seconds") or 0)
            if skew > 0:
                try:
                    ts = float(d.get("time") or 0)
                except (TypeError, ValueError):
                    ts = 0
                if ts <= 0 or abs(time.time() - ts) > skew:
                    return self._json(400, {"ok": False, "msg": "timestamp expired"})

            if not limiter.allow(phone):
                log("限流：%s 超过每小时上限" % phone[:3] + "****" + phone[-4:])
                return self._json(429, {"ok": False, "msg": "rate limited"})

            prov = str(cfg.get("provider") or "log").lower()
            ttl = d.get("ttl") or 5
            ok, msg = send_with_provider(cfg, phone, code, str(d.get("text") or ""), ttl)

            if not ok:
                log("发送失败 %s -> %s" % (phone[:3] + "****" + phone[-4:], msg))
                return self._json(502, {"ok": False, "msg": msg})
            log("发送成功 %s (%s)" % (phone[:3] + "****" + phone[-4:], prov))
            return self._json(200, {"ok": True, "msg": "sent"})

        def do_GET(self):
            if urllib.parse.urlparse(self.path).path == "/healthz":
                return self._json(200, {"ok": True, "provider": cfg.get("provider")})
            return self._json(404, {"ok": False, "msg": "not found"})

    return Handler


def main():
    ap = argparse.ArgumentParser(description="热点门户 Webhook 发码服务端示例")
    ap.add_argument("--config", default=os.environ.get("SMS_GATEWAY_CONFIG", "config.json"))
    ap.add_argument("--check", action="store_true", help="只检查配置")
    args = ap.parse_args()
    cfg = load_config(args.config)
    if cfg.get("require_signature", True) and not str(cfg.get("secret") or ""):
        log("错误：未配置 secret（热点里填的签名密钥），拒绝启动")
        sys.exit(2)
    prov = str(cfg.get("provider") or "log").lower()
    if prov not in PROVIDER_NAMES:
        log("错误：未知 provider=%s（支持：%s）" % (prov, " / ".join(PROVIDER_NAMES)))
        sys.exit(2)
    miss = provider_missing(cfg, prov)
    if miss:
        log("错误：%s 配置缺少：%s" % (prov, ", ".join("%s.%s" % (prov, m) for m in miss)))
        sys.exit(2)
    log("配置 OK：provider=%s listen=%s:%s path=%s" % (cfg.get("provider"), cfg.get("listen"), cfg.get("port"), cfg.get("path")))
    if args.check:
        return
    limiter = RateLimiter((cfg.get("rate_limit") or {}).get("max_per_phone_hour", 10))
    srv = ThreadingHTTPServer((cfg["listen"], int(cfg["port"])), make_handler(cfg, limiter))
    log("启动：http://%s:%s%s（等待热点门户 POST）" % (cfg["listen"], cfg["port"], cfg["path"]))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
