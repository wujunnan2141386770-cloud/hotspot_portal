#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
热点门户认证守护进程 (Android / root / KernelSU-Magisk service.d)

功能：
  * 轮询检测手机 WiFi 热点（AP）是否开启；
  * 热点开启后自动：把连上热点的设备的 TCP:80 劫持到本机门户页面；
  * 客户端在门户页输入密码（可留空=一键通过）后，放行该客户端 IP；
  * 热点关闭后自动清理 iptables 规则并停止 web 服务。

只用标准库。需要 root 运行（绑定 80 端口 / 改 iptables）。
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import random
import select
import re
import shlex
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

BASE = os.path.dirname(os.path.abspath(__file__))


def pick_data_dir():
    """数据目录：优先 /sdcard/HotspotPortal，文件管理器随时可看。"""
    cands = []
    env = (os.environ.get("PORTAL_DATA_DIR") or "").strip()
    if env:
        cands.append(env)
    try:
        with open(os.path.join(BASE, "data_dir"), encoding="utf-8") as f:
            d = f.read().strip()
        if d:
            cands.append(d)
    except Exception:  # noqa: BLE001
        pass
    cands += ["/storage/emulated/0/HotspotPortal", "/sdcard/HotspotPortal", BASE]
    for d in cands:
        try:
            os.makedirs(d, exist_ok=True)
            probe = os.path.join(d, ".write_test")
            with open(probe, "w") as f:
                f.write("1")
            os.unlink(probe)
            return d
        except Exception:  # noqa: BLE001
            continue
    return BASE


DATA_DIR = pick_data_dir()
CONFIG_PATH = os.path.join(DATA_DIR, "config.json")
RUN_DIR = os.path.join(DATA_DIR, "run")
LOG_PATH = os.path.join(DATA_DIR, "portal.log")
PID_PATH = os.path.join(RUN_DIR, "portal.pid")

IPT = "/system/bin/iptables"
IP6T = "/system/bin/ip6tables"
IP = "/system/bin/ip"
CHAIN = "HOTSPOT_PORTAL"
FWD_CHAIN = "HOTSPOT_FWD"

DEFAULTS = {
    "enabled": True,
    "portal_port": 80,
    # 认证方式：sms=手机号+短信验证码；register=手机号+密码；password=共享密码
    "auth_mode": "sms",
    "password": "",
    "require_phone": True,
    "phone_regex": "^1[3-9]\\d{9}$",
    "min_password_len": 6,
    "verify_registered_password": True,
    "registrations_file": "registrations.jsonl",
    # ---- 短信验证码 ----
    "sms_provider": "aliyun",  # aliyun | custom | local | webhook
    "sms_aliyun_access_key_id": "",
    "sms_aliyun_access_key_secret": "",
    "sms_aliyun_sign_name": "",
    "sms_aliyun_template_code": "",
    "sms_aliyun_region": "cn-hangzhou",
    "sms_aliyun_endpoint": "dysmsapi.aliyuncs.com",
    "sms_aliyun_param_key": "code",
    "sms_custom_url": "",
    "sms_custom_token": "",
    # Webhook 发码（provider=webhook）：portal 只生成验证码，POST 给下面的地址，由你的服务负责把码发给用户
    "sms_webhook_url": "",
    "sms_webhook_secret": "",
    "sms_webhook_text": "【{title}】您的验证码是 {code}，{ttl} 分钟内有效，请勿泄露。",
    "sms_timeout": 10,
    # 本机发短信（用手机自己的 SIM 卡发）：provider=local
    "sms_local_sender": "",  # 留空=自动找 termux-sms-send
    "sms_local_command": "",  # 自定义命令，支持 {phone} {text} {code}
    "sms_local_text": "【{title}】您的验证码是 {code}，{ttl} 分钟内有效，请勿泄露。",
    "sms_local_slot": -1,
    # Termux:API 自动安装/配置（需要 root）
    "termux_api_auto_install": True,
    "termux_api_apk_url": "https://github.com/termux/termux-api/releases/download/v0.54.1/termux-api-app_v0.54.1%2Bgithub.debug.apk",
    "sms_code_length": 6,
    "sms_code_ttl": 300,
    "sms_resend_seconds": 60,
    "sms_max_attempts": 5,
    # 同一手机号的发码频率：默认 12 小时内最多 3 次
    "sms_phone_window": 43200,
    "sms_phone_limit": 3,
    "sms_max_per_ip_hour": 20,
    "title": "WiFi 认证",
    "subtitle": "连接网络前请先完成认证",
    "notice": "请输入手机号，获取短信验证码后即可上网。",
    "button_text": "立即连接",
    "success_title": "认证成功",
    "success_text": "现在可以正常上网了",
    "after_auth_url": "http://www.baidu.com",
    "show_after_auth_url": True,
    "poll_interval": 3,
    "disable_ipv6_forward": True,
    "block_until_auth": True,
    "hijack_dns": True,
    "force_iface": "",
    # ---- 事件钩子（event webhook）：把认证过程事件异步 POST 给外部服务 ----
    # 例子: [{"event": "*", "url": "https://example.com/hook", "secret": "xxx"}]
    # event 支持 "*"、"auth.*" 或逗号分隔的多个事件名
    "hooks": [],
    "hooks_timeout": 5,
    "hooks_full_phone": True,  # false 则钩子里的手机号脱敏为 191****8105
    # ---- 支付门槛（可选，默认关闭）：认证信息验证通过后，支付确认才放行 ----
    "payment_enabled": False,
    "payment_amount": "1.00",
    "payment_title": "WiFi 上网",
    # 支付页 URL 模板，可用占位符 {order_id} {phone} {ip} {amount} {title}
    "payment_url": "",
    # 订单状态查询 URL 模板（GET 返回 JSON，如 {"status":"paid"}），手机在热点下无法被外网回调时用轮询
    "payment_check_url": "",
    "payment_callback_key": "",  # /pay/callback 回调密钥（留空=拒绝回调，只能本机 ctl 确认）
    "payment_ttl": 600,  # 待支付订单有效期（秒）
    "payment_timeout": 5,
}

# 这些名字通常是 Android 的 AP（热点）网卡；wlan0 一般是 STA（连路由器的）网卡
AP_NAME_RE = re.compile(
    r"^(?:wlan[1-9]\d*|softap\d+|ap\d+|ap_br_wlan\d+|ap_br_softap\d+|swlan\d+|wifi_ap\d*)$"
)

CFG = {}
STATE = {
    "active": False,
    "iface": None,
    "ip": None,
    "prefix": 24,
    "authed": set(),
}
HTTPD = {"srv": None, "thread": None}
RUNNING = True

_log_lock = threading.Lock()


# --------------------------------------------------------------------------
# 基础工具
# --------------------------------------------------------------------------
def log(msg):
    line = time.strftime("%Y-%m-%d %H:%M:%S ") + str(msg)
    with _log_lock:
        try:
            print(line, flush=True)
        except Exception:
            pass
        try:
            if os.path.exists(LOG_PATH) and os.path.getsize(LOG_PATH) > 2 * 1024 * 1024:
                os.replace(LOG_PATH, LOG_PATH + ".1")
            with open(LOG_PATH, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except Exception:
            pass


def run(cmd, timeout=10):
    try:
        p = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout
        )
        return (
            p.returncode,
            p.stdout.decode("utf-8", "replace"),
            p.stderr.decode("utf-8", "replace"),
        )
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except Exception as e:  # noqa: BLE001
        return 127, "", str(e)


def ipt(args, timeout=10):
    return run([IPT, "-w", "3", "-t", "nat"] + args, timeout)


def ipt_raw(args, timeout=10):
    return run([IPT, "-w", "3"] + args, timeout)


def ipt6(args, timeout=10):
    return run([IP6T, "-w", "3"] + args, timeout)


def load_config():
    cfg = dict(DEFAULTS)
    try:
        with open(CONFIG_PATH, encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            cfg.update(data)
    except FileNotFoundError:
        pass
    except Exception as e:  # noqa: BLE001
        log("读取 config.json 失败: %s" % e)
    return cfg


def ensure_config():
    """首次运行：把模板块复制到数据目录。"""
    if os.path.exists(CONFIG_PATH):
        return
    for name in ("config.example.json", "config.json"):
        src = os.path.join(BASE, name)
        if not os.path.exists(src):
            continue
        try:
            shutil.copyfile(src, CONFIG_PATH)
            log("已生成配置文件 %s" % CONFIG_PATH)
        except Exception as e:  # noqa: BLE001
            log("生成配置文件失败: %s" % e)
        return


def write_pid():
    try:
        os.makedirs(RUN_DIR, exist_ok=True)
        with open(PID_PATH, "w") as f:
            f.write(str(os.getpid()))
    except Exception:
        pass


# --------------------------------------------------------------------------
# 热点检测
# --------------------------------------------------------------------------
def _private_v4(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.version == 4 and (a.is_private or a.is_link_local)
    except ValueError:
        return False


def default_iface():
    rc, out, _ = run([IP, "route", "get", "1.1.1.1"], 5)
    if rc == 0:
        m = re.search(r"\bdev\s+(\S+)", out)
        if m:
            return m.group(1)
    return None


def detect_hotspot(cfg):
    rc, out, _ = run([IP, "-o", "-4", "addr", "show"], 5)
    if rc != 0:
        return None
    found = []
    for line in out.splitlines():
        m = re.match(r"^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", line)
        if not m:
            continue
        found.append((m.group(1), m.group(2), int(m.group(3))))

    forced = str(cfg.get("force_iface") or "").strip()
    if forced:
        for iface, ip, plen in found:
            if iface == forced and _private_v4(ip):
                return {"iface": iface, "ip": ip, "prefix": plen}
        return None

    up = default_iface()
    for iface, ip, plen in found:
        if AP_NAME_RE.match(iface) and _private_v4(ip) and iface != up:
            return {"iface": iface, "ip": ip, "prefix": plen}
    return None


def ip_in_subnet(ip, ap_ip, prefix):
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(
            "%s/%d" % (ap_ip, prefix), strict=False
        )
    except Exception:
        return False


# --------------------------------------------------------------------------
# iptables 管理
# --------------------------------------------------------------------------
def del_all_jumps():
    rc, out, _ = ipt(["-S", "PREROUTING"])
    if rc != 0:
        return
    for line in out.splitlines():
        if line.startswith("-A ") and CHAIN in line:
            spec = line[3:].split()
            ipt(["-D"] + spec)


def ensure_chain(port):
    ipt(["-N", CHAIN])
    ipt(["-F", CHAIN])
    rc, _, err = ipt(["-A", CHAIN, "-p", "tcp", "-j", "REDIRECT", "--to-ports", str(port)])
    if rc != 0:
        log("创建 REDIRECT 规则失败: %s" % err.strip())
        return False
    return True


def add_jump(iface):
    rc, _, err = ipt(
        ["-I", "PREROUTING", "1", "-i", iface, "-p", "tcp", "--dport", "80", "-j", CHAIN]
    )
    if rc != 0:
        log("插入 PREROUTING 跳转失败: %s" % err.strip())
    return rc == 0


def del_jumps_for(iface):
    while True:
        rc, _, _ = ipt(
            ["-D", "PREROUTING", "-i", iface, "-p", "tcp", "--dport", "80", "-j", CHAIN]
        )
        if rc != 0:
            break


def chain_present():
    rc, out, _ = ipt(["-S", CHAIN])
    return rc == 0 and "REDIRECT" in out


def jump_present(iface):
    rc, out, _ = ipt(["-S", "PREROUTING"])
    if rc != 0:
        return False
    for line in out.splitlines():
        if CHAIN in line and ("-i %s" % iface) in line:
            return True
    return False


def auth_add(ip):
    """把客户端 IP 放到链首 RETURN，跳过重定向（即放行上网）。"""
    rc, _, _ = ipt(["-C", CHAIN, "-s", ip, "-j", "RETURN"])
    if rc == 0:
        return True
    rc, _, err = ipt(["-I", CHAIN, "1", "-s", ip, "-j", "RETURN"])
    if rc != 0:
        log("放行 %s 失败: %s" % (ip, err.strip()))
        return False
    return True


# ---- nat 表：把客户端 DNS 统一导到本机解析器 ----
# 有些客户端（尤其 Windows）自带 223.5.5.5 等 DNS，认证前这些查询会被
# 转发拦截丢掉，导致域名解析失败、系统判不出“强制门户”。统一 DNAT 到
# 热点网关自己的 53 端口，保证域名可用，门户探测才能正常触发。
def dns_dnat_add(iface, ip):
    ok = True
    for proto in ("udp", "tcp"):
        rc, _, err = ipt([
            "-I", "PREROUTING", "1", "-i", iface, "-p", proto, "--dport", "53",
            "-j", "DNAT", "--to-destination", "%s:53" % ip,
        ])
        if rc != 0:
            log("DNS 劫持规则插入失败(%s): %s" % (proto, err.strip()))
            ok = False
    return ok


def dns_dnat_off(iface, ip):
    for proto in ("udp", "tcp"):
        for _ in range(3):
            rc, _, _ = ipt([
                "-D", "PREROUTING", "-i", iface, "-p", proto, "--dport", "53",
                "-j", "DNAT", "--to-destination", "%s:53" % ip,
            ])
            if rc != 0:
                break


def dns_dnat_present(iface):
    rc, out, _ = ipt(["-S", "PREROUTING"])
    if rc != 0:
        return False
    n = 0
    for line in out.splitlines():
        if "--dport 53" in line and ("-i %s" % iface) in line and "DNAT" in line:
            n += 1
    return n >= 2


def dns_dnat_del_for(iface):
    rc, out, _ = ipt(["-S", "PREROUTING"])
    if rc != 0:
        return
    for line in out.splitlines():
        if (
            line.startswith("-A ")
            and "--dport 53" in line
            and "DNAT" in line
            and ("-i %s" % iface) in line
        ):
            ipt(["-D"] + line[3:].split())


def dns_dnat_del_all():
    rc, out, _ = ipt(["-S", "PREROUTING"])
    if rc != 0:
        return
    for line in out.splitlines():
        if line.startswith("-A ") and "--dport 53" in line and "DNAT" in line:
            ipt(["-D"] + line[3:].split())


# ---- filter 表：认证前禁止转发（真正的“认证后才能上网”） ----
def fwd_ensure_chain():
    ipt_raw(["-N", FWD_CHAIN])
    ipt_raw(["-F", FWD_CHAIN])
    # 认证前：TCP 直接 RST、UDP 回端口不可达，浏览器/系统能立刻失败并回退
    # 到 HTTP（否则 Chrome 的 HTTPS-First 会一直等到超时，看起来像“打不开”）。
    ipt_raw(["-A", FWD_CHAIN, "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"])
    ipt_raw([
        "-A", FWD_CHAIN, "-p", "udp",
        "-j", "REJECT", "--reject-with", "icmp-port-unreachable",
    ])
    rc, _, err = ipt_raw(["-A", FWD_CHAIN, "-j", "DROP"])
    if rc != 0:
        log("创建转发拦截链失败: %s" % err.strip())
        return False
    return True


def fwd_del_all_jumps():
    rc, out, _ = ipt_raw(["-S", "FORWARD"])
    if rc != 0:
        return
    for line in out.splitlines():
        if line.startswith("-A ") and FWD_CHAIN in line:
            ipt_raw(["-D"] + line[3:].split())


def fwd_add_jump(iface):
    rc, _, err = ipt_raw(["-I", "FORWARD", "1", "-i", iface, "-j", FWD_CHAIN])
    if rc != 0:
        log("插入 FORWARD 跳转失败: %s" % err.strip())
    return rc == 0


def fwd_del_jump(iface):
    while True:
        rc, _, _ = ipt_raw(["-D", "FORWARD", "-i", iface, "-j", FWD_CHAIN])
        if rc != 0:
            break


def fwd_chain_present():
    rc, out, _ = ipt_raw(["-S", FWD_CHAIN])
    return rc == 0 and "DROP" in out


def fwd_jump_present(iface):
    rc, out, _ = ipt_raw(["-S", "FORWARD"])
    if rc != 0:
        return False
    return any(FWD_CHAIN in l and ("-i %s" % iface) in l for l in out.splitlines())


def fwd_jump_at_top(iface):
    rc, out, _ = ipt_raw(["-S", "FORWARD"])
    if rc != 0:
        return False
    for line in out.splitlines():
        if line.startswith("-A "):
            return FWD_CHAIN in line and ("-i %s" % iface) in line
    return False


def auth_fwd_add(ip):
    rc, _, _ = ipt_raw(["-C", FWD_CHAIN, "-s", ip, "-j", "RETURN"])
    if rc == 0:
        return True
    rc, _, err = ipt_raw(["-I", FWD_CHAIN, "1", "-s", ip, "-j", "RETURN"])
    if rc != 0:
        log("转发放行 %s 失败: %s" % (ip, err.strip()))
        return False
    return True


def input_allow_on(iface, port):
    rc, _, err = ipt_raw(
        ["-I", "INPUT", "1", "-i", iface, "-p", "tcp", "--dport", str(port), "-j", "ACCEPT"]
    )
    if rc != 0:
        log("INPUT 放行规则失败(可忽略): %s" % err.strip())


def input_allow_off(iface, port):
    while True:
        rc, _, _ = ipt_raw(
            ["-D", "INPUT", "-i", iface, "-p", "tcp", "--dport", str(port), "-j", "ACCEPT"]
        )
        if rc != 0:
            break


def ipv6_block_on(iface):
    while True:
        rc, _, _ = ipt6(["-D", "FORWARD", "-i", iface, "-j", "DROP"])
        if rc != 0:
            break
    ipt6(["-I", "FORWARD", "1", "-i", iface, "-j", "DROP"])


def ipv6_block_off(iface):
    while True:
        rc, _, _ = ipt6(["-D", "FORWARD", "-i", iface, "-j", "DROP"])
        if rc != 0:
            break


# --------------------------------------------------------------------------
# 门户页面
# --------------------------------------------------------------------------
def esc(s):
    return (
        str(s)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )


# --------------------------------------------------------------------------
# 手机号注册记录（不保存明文密码，只存 PBKDF2 哈希）
# --------------------------------------------------------------------------
REG = {}  # phone -> {"time","phone","pw","ip"}
REG_LOCK = threading.Lock()


def reg_file():
    name = str(CFG.get("registrations_file") or "registrations.jsonl")
    if os.path.isabs(name):
        return name
    return os.path.join(DATA_DIR, name)


def reg_load():
    REG.clear()
    try:
        with open(reg_file(), encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except Exception:
                    continue
                if isinstance(rec, dict) and rec.get("phone"):
                    REG[str(rec["phone"])] = rec
    except FileNotFoundError:
        pass
    except Exception as e:  # noqa: BLE001
        log("读取注册记录失败: %s" % e)


def _pw_hash(pw):
    salt = os.urandom(16)
    iters = 60000
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, iters)
    return "pbkdf2_sha256$%d$%s$%s" % (iters, salt.hex(), dk.hex())


def _pw_match(pw, stored):
    try:
        algo, iters, salt_hex, want = str(stored).split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac(
            "sha256", pw.encode("utf-8"), bytes.fromhex(salt_hex), int(iters)
        )
        return dk.hex() == want
    except Exception:  # noqa: BLE001
        return False


def reg_save(phone, pw, ip, verified=None):
    rec = {
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "phone": phone,
        "ip": ip,
    }
    if pw:
        rec["pw"] = _pw_hash(pw)
    if verified:
        rec["verified"] = verified
    with REG_LOCK:
        try:
            path = reg_file()
            d = os.path.dirname(path)
            if d:
                os.makedirs(d, exist_ok=True)
            with open(path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except Exception as e:  # noqa: BLE001
            log("写入注册记录失败: %s" % e)
        REG[phone] = rec
    return rec


def reg_save_sms(phone, ip):
    rec = {
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "phone": phone,
        "verified": "sms",
        "ip": ip,
    }
    with REG_LOCK:
        try:
            path = reg_file()
            d = os.path.dirname(path)
            if d:
                os.makedirs(d, exist_ok=True)
            with open(path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except Exception as e:  # noqa: BLE001
            log("写入注册记录失败: %s" % e)
        REG[phone] = rec
    return rec


def mask_phone(p):
    p = str(p or "")
    return (p[:3] + "****" + p[-4:]) if len(p) >= 7 else p


def normalize_phone(p):
    p = re.sub(r"[\s\-]", "", str(p or ""))
    if p.startswith("+86"):
        p = p[3:]
    elif len(p) == 13 and p.startswith("86"):
        p = p[2:]
    return p


def phone_valid(p):
    rx = str(CFG.get("phone_regex") or DEFAULTS["phone_regex"])
    try:
        return re.fullmatch(rx, p) is not None
    except re.error:
        return re.fullmatch(DEFAULTS["phone_regex"], p) is not None


def min_pw_len():
    try:
        return max(1, int(CFG.get("min_password_len", 6)))
    except (TypeError, ValueError):
        return 6


# --------------------------------------------------------------------------
# 短信验证码
# --------------------------------------------------------------------------
CODES = {}  # phone -> {"code","exp","attempts","sent_at"}
CODES_LOCK = threading.Lock()
SMS_HISTORY = {}  # (kind, key) -> [timestamps]
SMS_HIST_LOCK = threading.Lock()


def _cfg_int(key, default):
    try:
        return int(CFG.get(key, default))
    except (TypeError, ValueError):
        return default


# --------------------------------------------------------------------------
# 事件钩子（event webhook）
# --------------------------------------------------------------------------
def hook_match(patterns, event):
    if not patterns:
        return True
    for p in re.split(r"[,\s]+", str(patterns).strip()):
        if not p:
            continue
        if p == "*" or p == event:
            return True
        if p.endswith(".*") and event.startswith(p[:-1]):
            return True
    return False


def hook_phone(phone):
    phone = str(phone or "")
    if not phone:
        return ""
    if CFG.get("hooks_full_phone", True):
        return phone
    return mask_phone(phone)


def _hook_deliver(url, body, sig, event, timeout):
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "User-Agent": "hotspot-portal-hook/1.0",
        "X-Portal-Event": event,
    }
    if sig:
        headers["X-Hub-Signature-256"] = sig
    try:
        st, _ = _http_post(url, body, headers=headers, timeout=timeout)
        if st >= 400:
            log("事件钩子返回 HTTP %d：%s (%s)" % (st, event, url))
    except Exception as e:  # noqa: BLE001
        log("事件钩子发送失败 %s -> %s: %s" % (event, url, e))


def hooks_emit(event, **data):
    """异步发送事件钩子；任何异常都不影响认证主流程。"""
    try:
        hooks = CFG.get("hooks") or []
        if not isinstance(hooks, list) or not hooks:
            return
        payload = {
            "event": event,
            "time": int(time.time()),
            "time_str": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        payload.update(data)
        body = json.dumps(
            payload, ensure_ascii=False, separators=(",", ":")
        ).encode("utf-8")
        timeout = _cfg_int("hooks_timeout", 5)
        for h in hooks:
            if not isinstance(h, dict):
                continue
            url = str(h.get("url") or "").strip()
            if not url or not hook_match(h.get("event", "*"), event):
                continue
            secret = str(h.get("secret") or "")
            sig = ""
            if secret:
                sig = "sha256=" + hmac.new(
                    secret.encode("utf-8"), body, hashlib.sha256
                ).hexdigest()
            threading.Thread(
                target=_hook_deliver,
                args=(url, body, sig, event, timeout),
                daemon=True,
            ).start()
    except Exception as e:  # noqa: BLE001
        log("事件钩子异常 %s: %s" % (event, e))


# --------------------------------------------------------------------------
# 支付门槛（可选）：认证信息校验通过后需支付确认才放行
# 订单持久化在 DATA_DIR/payments.json（多进程共享，重启不丢）
# --------------------------------------------------------------------------
def _pay_file():
    return os.path.join(DATA_DIR, "payments.json")


def _pay_load():
    try:
        with open(_pay_file(), encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return data
    except Exception:  # noqa: BLE001
        pass
    return {}


def _pay_save(data):
    try:
        tmp = _pay_file() + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=1)
        os.replace(tmp, _pay_file())
    except Exception as e:  # noqa: BLE001
        log("保存支付订单失败: %s" % e)


def _pay_tx(fn):
    """进程间文件锁保护下读-改-写 payments.json。"""
    import fcntl

    lf = None
    try:
        lf = open(_pay_file() + ".lock", "a+")
        fcntl.flock(lf, fcntl.LOCK_EX)
    except Exception:  # noqa: BLE001
        pass
    try:
        data = _pay_load()
        res = fn(data)
        _pay_save(data)
        return res
    finally:
        if lf:
            try:
                fcntl.flock(lf, fcntl.LOCK_UN)
                lf.close()
            except Exception:  # noqa: BLE001
                pass


def _pay_fill(tpl, sess):
    out = str(tpl or "")
    for k in ("order_id", "phone", "ip", "amount", "title", "mode"):
        val = urllib.parse.quote(str(sess.get(k, "")), safe="")
        out = out.replace("{%s}" % k, val)
        out = out.replace("__%s__" % k.upper(), val)
    return out


def pay_create(phone, ip, mode, is_new=False):
    now = time.time()
    ttl = max(60, _cfg_int("payment_ttl", 600))
    order_id = "HP%s%04x" % (time.strftime("%m%d%H%M%S"), random.getrandbits(16))
    sess = {
        "order_id": order_id,
        "phone": phone or "",
        "ip": ip,
        "mode": mode,
        "new_user": bool(is_new),
        "amount": str(CFG.get("payment_amount") or "1.00"),
        "title": str(CFG.get("payment_title") or "WiFi 上网"),
        "created": now,
        "expires": now + ttl,
        "status": "pending",
        "pay_url": "",
        "last_check": 0.0,
        "updated": now,
    }
    sess["pay_url"] = _pay_fill(CFG.get("payment_url") or "", sess)

    def upd(data):
        for k in [
            k
            for k, v in data.items()
            if v.get("status") != "pending"
            and now - float(v.get("updated", v.get("created", 0))) > 3600
        ]:
            data.pop(k, None)
        for v in data.values():
            if v.get("status") == "pending" and v.get("ip") == ip:
                v["status"] = "replaced"
                v["updated"] = now
        data[order_id] = sess

    _pay_tx(upd)
    log(
        "待支付订单 %s：%s (%s) 金额 %s 元"
        % (order_id, mask_phone(phone) if phone else "-", ip, sess["amount"])
    )
    hooks_emit(
        "payment.required",
        order_id=order_id,
        phone=hook_phone(phone),
        ip=ip,
        mode=mode,
        amount=sess["amount"],
        title=sess["title"],
        pay_url=sess["pay_url"],
        expires_in=int(ttl),
    )
    return sess


def pay_confirm(order_id, status="paid", by="callback"):
    order_id = str(order_id or "").strip()
    status = "paid" if str(status).strip().lower() == "paid" else "failed"
    now = time.time()

    def upd(data):
        s = data.get(order_id)
        if not s:
            return {"ok": False, "msg": "订单不存在"}
        if s.get("status") != "pending":
            return {"ok": False, "msg": "订单已处理（%s）" % s.get("status")}
        s["status"] = status
        s["updated"] = now
        if status == "paid":
            s["paid_at"] = now
        return {"ok": True, "sess": dict(s)}

    res = _pay_tx(upd)
    if not res.get("ok"):
        return res
    s = res["sess"]
    if status != "paid":
        log("支付未完成：订单 %s (%s) 来源 %s" % (order_id, s.get("ip", ""), by))
        hooks_emit(
            "payment.failed",
            order_id=order_id,
            phone=hook_phone(s.get("phone", "")),
            ip=s.get("ip", ""),
            mode=s.get("mode", ""),
            by=by,
        )
        return {"ok": True, "msg": "已标记为未支付"}
    ip = s.get("ip", "")
    if auth_add(ip):
        STATE["authed"].add(ip)
        if CFG.get("block_until_auth", True):
            auth_fwd_add(ip)
        log("支付成功，客户端已放行：订单 %s %s" % (order_id, ip))
        hooks_emit(
            "payment.paid",
            order_id=order_id,
            phone=hook_phone(s.get("phone", "")),
            ip=ip,
            mode=s.get("mode", ""),
            amount=s.get("amount", ""),
            by=by,
        )
        hooks_emit(
            "auth.success",
            phone=hook_phone(s.get("phone", "")) if s.get("phone") else "",
            ip=ip,
            mode=s.get("mode", ""),
            new_user=bool(s.get("new_user")),
            order_id=order_id,
        )
    else:
        log("支付成功但放行失败：订单 %s %s" % (order_id, ip))
    return {"ok": True, "msg": "已确认支付"}


def pay_status(order_id):
    order_id = str(order_id or "").strip()
    s = _pay_load().get(order_id)
    if not isinstance(s, dict):
        return {"ok": False, "status": "unknown", "msg": "订单不存在或已过期"}
    return {
        "ok": True,
        "order_id": s.get("order_id", order_id),
        "status": s.get("status", "unknown"),
        "amount": s.get("amount", ""),
        "title": s.get("title", ""),
        "pay_url": s.get("pay_url", ""),
        "ip": s.get("ip", ""),
        "expires_in": max(0, int(float(s.get("expires", 0)) - time.time())),
    }


def _pay_poll_order(s):
    tpl = str(CFG.get("payment_check_url") or "").strip()
    if not tpl:
        return
    try:
        req = urllib.request.Request(
            _pay_fill(tpl, s), headers={"User-Agent": "hotspot-portal-pay/1.0"}
        )
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(
            req, timeout=_cfg_int("payment_timeout", 5), context=ctx
        ) as r:
            body = r.read(4096).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return
    try:
        data = json.loads(body)
    except Exception:  # noqa: BLE001
        return
    if not isinstance(data, dict):
        return
    raw = str(data.get("status") or data.get("trade_status") or "").strip().lower()
    paid = bool(data.get("paid")) or raw in (
        "paid", "success", "trade_success", "trade_finished",
        "finished", "completed", "complete",
    )
    failed = raw in ("failed", "closed", "cancelled", "canceled", "expired", "refunded")
    if paid:
        pay_confirm(s.get("order_id", ""), "paid", by="poll")
    elif failed:
        pay_confirm(s.get("order_id", ""), "failed", by="poll")


def pay_tick():
    """主循环调用：过期处理 + 按 payment_check_url 轮询待支付订单。"""
    now = time.time()
    data = _pay_load()
    polls = []
    expired = []
    for s in data.values():
        if not isinstance(s, dict) or s.get("status") != "pending":
            continue
        if now >= float(s.get("expires", 0)):
            expired.append(
                {
                    "order_id": s.get("order_id", ""),
                    "phone": s.get("phone", ""),
                    "ip": s.get("ip", ""),
                    "mode": s.get("mode", ""),
                }
            )
            continue
        tpl = str(CFG.get("payment_check_url") or "").strip()
        if tpl and now - float(s.get("last_check", 0)) >= 3:
            s2 = dict(s)
            s2["last_check"] = now
            polls.append(s2)
    if not expired and not polls:
        return

    def upd(d):
        for u in expired:
            cur = d.get(u["order_id"])
            if cur and cur.get("status") == "pending":
                cur["status"] = "expired"
                cur["updated"] = now
        for p in polls:
            cur = d.get(p["order_id"])
            if cur and cur.get("status") == "pending":
                cur["last_check"] = p["last_check"]
        return d

    _pay_tx(upd)
    for u in expired:
        log("支付订单过期：%s (%s)" % (u["order_id"], u["ip"]))
        hooks_emit(
            "payment.expired",
            order_id=u["order_id"],
            phone=hook_phone(u["phone"]),
            ip=u["ip"],
            mode=u["mode"],
        )
    for p in polls:
        threading.Thread(target=_pay_poll_order, args=(p,), daemon=True).start()


def code_length():
    return max(4, min(8, _cfg_int("sms_code_length", 6)))


def gen_code():
    return "".join(random.choice("0123456789") for _ in range(code_length()))


def _rate_hit(kind, key, limit, window=3600):
    now = time.time()
    with SMS_HIST_LOCK:
        arr = [t for t in SMS_HISTORY.get((kind, key), []) if now - t < window]
        SMS_HISTORY[(kind, key)] = arr
        return len(arr) >= limit


def _rate_record(kind, key):
    with SMS_HIST_LOCK:
        SMS_HISTORY.setdefault((kind, key), []).append(time.time())


def sms_provider(cfg=None):
    c = cfg if isinstance(cfg, dict) else CFG
    return str(c.get("sms_provider") or "aliyun").strip().lower()


def find_local_sender(cfg=None):
    """找本机短信发送器：自定义路径 > termux-sms-send（Termux:API）。"""
    c = cfg if isinstance(cfg, dict) else CFG
    explicit = str(c.get("sms_local_sender") or "").strip()
    if explicit and os.access(explicit, os.X_OK):
        return explicit
    for p in (
        "/data/data/com.termux/files/usr/bin/termux-sms-send",
        "/data/user/0/com.termux/files/usr/bin/termux-sms-send",
    ):
        if os.access(p, os.X_OK):
            return p
    import shutil as _sh
    return _sh.which("termux-sms-send") or ""


TERMUX_API_PKG_DIR = "/data/data/com.termux.api"
TERMUX_API_COMPONENT = "com.termux.api/.TermuxApiReceiver"


def termux_api_available():
    """Termux:API 应用是否已安装（与 Termux 主程序是否 bootstrap 无关）。"""
    for d in (TERMUX_API_PKG_DIR, "/data/user/0/com.termux.api"):
        if os.path.isdir(d):
            return True
    try:
        r = subprocess.run(
            ["/system/bin/pm", "path", "com.termux.api"],
            capture_output=True, timeout=8,
        )
        return r.returncode == 0 and b"package:" in (r.stdout or b"")
    except Exception:  # noqa: BLE001
        return False


def ensure_termux_api_keepalive():
    """让 Termux:API 不被冻结/待机，保证热点下随时能发码。"""
    if not termux_api_available():
        return
    pkg = "com.termux.api"
    for cmd in (
        ["am", "set-standby-bucket", pkg, "active"],
        ["cmd", "deviceidle", "whitelist", "+" + pkg],
        ["cmd", "appops", "set", pkg, "RUN_IN_BACKGROUND", "allow"],
        ["cmd", "appops", "set", pkg, "RUN_ANY_IN_BACKGROUND", "allow"],
    ):
        try:
            subprocess.run(cmd, capture_output=True, timeout=10)
        except Exception:  # noqa: BLE001
            pass


TERMUX_API_URL = (
    "https://github.com/termux/termux-api/releases/download/v0.54.1/"
    "termux-api-app_v0.54.1%2Bgithub.debug.apk"
)
TERMUX_API_PERMS = (
    "android.permission.SEND_SMS",
    "android.permission.READ_PHONE_STATE",
    "android.permission.POST_NOTIFICATIONS",
)


def _termux_api_apk_path():
    return os.path.join(DATA_DIR, "termux-api.apk")


def _download_termux_api_apk(url=""):
    """下载 Termux:API APK 到数据目录（失败返回空串）。

    支持多地址（配置里用逗号/换行分隔，可填镜像）、断点续传与重试。
    """
    urls = []
    if url:
        urls.append(url)
    else:
        cfg_url = str(CFG.get("termux_api_apk_url") or "").strip()
        if cfg_url:
            for u in cfg_url.replace(",", "\n").split("\n"):
                u = u.strip()
                if u and u not in urls:
                    urls.append(u)
        if TERMUX_API_URL not in urls:
            urls.append(TERMUX_API_URL)
    dst = _termux_api_apk_path()
    tmp = dst + ".part"
    for u in urls:
        for attempt in range(3):
            try:
                have = os.path.getsize(tmp) if os.path.isfile(tmp) else 0
                headers = {"User-Agent": "hotspot-portal"}
                if have:
                    headers["Range"] = "bytes=%d-" % have
                req = urllib.request.Request(u, headers=headers)
                with urllib.request.urlopen(req, timeout=45) as r:
                    if have and getattr(r, "status", 200) != 206:
                        have = 0
                    mode = "ab" if have else "wb"
                    with open(tmp, mode) as f:
                        while True:
                            chunk = r.read(65536)
                            if not chunk:
                                break
                            f.write(chunk)
                size = os.path.getsize(tmp)
                if size < 5 * 1024 * 1024:
                    raise RuntimeError("APK 文件过小（%d 字节）" % size)
                os.replace(tmp, dst)
                log("已下载 Termux:API APK：%d 字节 -> %s" % (size, dst))
                return dst
            except Exception as e:  # noqa: BLE001
                log("下载 Termux:API APK 失败（第 %d 次，%s）：%s" % (attempt + 1, u, e))
                time.sleep(2)
    try:
        os.remove(tmp)
    except OSError:
        pass
    log("下载 Termux:API APK 失败：所有地址都不可用")
    return ""


def _find_termux_api_apk():
    """找本地 Termux:API APK（数据目录缓存 / 模块自带 / /data/local/tmp）。"""
    cands = [
        _termux_api_apk_path(),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "termux-api.apk"),
        "/data/local/tmp/termux-api.apk",
    ]
    for p in cands:
        try:
            if os.path.isfile(p) and os.path.getsize(p) >= 5 * 1024 * 1024:
                return p
        except OSError:
            pass
    return ""


def ensure_termux_api(install=True, cfg=None):
    """确保 Termux:API 已安装并完成授权/保活（需要 root）。返回是否可用。"""
    c = cfg if isinstance(cfg, dict) else (CFG or {})
    pkg = "com.termux.api"
    if not termux_api_available():
        if not install or not c.get("termux_api_auto_install", True):
            return False
        log("未检测到 Termux:API，开始自动安装")
        apk = _find_termux_api_apk()
        if not apk:
            apk = _download_termux_api_apk()
        if not apk:
            return False
        if apk != _termux_api_apk_path():
            try:
                shutil.copyfile(apk, _termux_api_apk_path())
            except Exception:  # noqa: BLE001
                pass
        # pm install 读不到 /storage（FUSE 权限），复制到 /data/local/tmp
        src = apk
        tmp_apk = "/data/local/tmp/termux-api.apk"
        try:
            shutil.copyfile(apk, tmp_apk)
            os.chmod(tmp_apk, 0o644)
            src = tmp_apk
        except Exception:  # noqa: BLE001
            pass
        try:
            r = subprocess.run(
                ["/system/bin/pm", "install", "-r", "-d", src],
                capture_output=True, timeout=180,
            )
            out = ((r.stdout or b"") + (r.stderr or b"")).decode(
                "utf-8", "replace"
            ).strip().replace("\n", " ")
            log("Termux:API 安装结果：%s" % out)
        except Exception as e:  # noqa: BLE001
            log("安装 Termux:API 异常：%s" % e)
        for _ in range(8):
            if termux_api_available():
                break
            time.sleep(1)
        if not termux_api_available():
            log("Termux:API 自动安装失败")
            return False
        log("Termux:API 自动安装成功")
    for perm in TERMUX_API_PERMS:
        try:
            subprocess.run(
                ["/system/bin/pm", "grant", pkg, perm],
                capture_output=True, timeout=15,
            )
        except Exception:  # noqa: BLE001
            pass
    ensure_termux_api_keepalive()
    return True


def _proc_starttime(pid):
    """读 /proc/<pid>/stat 第 22 字段 starttime。"""
    try:
        with open("/proc/%d/stat" % pid, "rb") as f:
            raw = f.read().decode("latin-1")
        idx = raw.rfind(")")
        fields = raw[idx + 2:].split()
        return int(fields[19])
    except Exception:  # noqa: BLE001
        return 0


def _termux_api_call(method, extras=None, stdin_data=b"", timeout=30):
    """直连 Termux:API（abstract unix socket 协议），不依赖 Termux 前缀。

    协议：本进程建两个 abstract socket；用 am 广播把地址交给
    com.termux.api；对方先连 socket_output 读我们的输入（stdin），
    再连 socket_input 回写结果。注意 am 要等广播结束才退出，所以必须
    先收发 socket、后等 am，不能用 subprocess.run 阻塞。
    """
    if not termux_api_available():
        return False, "未安装 Termux:API"
    # ColorOS/Oplus 会把缓存中的 Termux:API 冻结，广播被系统以
    # “Skipping delivery ... due to frozen state” 跳过；先 force-stop
    # 清掉缓存进程，广播才能把应用冷启动并送达。
    try:
        subprocess.run(
            ["/system/bin/am", "force-stop", "com.termux.api"],
            capture_output=True, timeout=10,
        )
    except Exception:  # noqa: BLE001
        pass
    pid = os.getpid()
    uid = os.getuid()
    starttime = _proc_starttime(pid)
    name_in = "%016x%016x" % (random.getrandbits(64), random.getrandbits(64))
    name_out = "%016x%016x" % (random.getrandbits(64), random.getrandbits(64))
    s_in = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s_out = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    proc = None
    try:
        s_in.bind("\0" + name_in)
        s_out.bind("\0" + name_out)
        s_in.listen(2)
        s_out.listen(2)

        argv = [
            "/system/bin/am", "broadcast", "--user", "0",
            "-f", "32",  # FLAG_INCLUDE_STOPPED_PACKAGES
            "-n", TERMUX_API_COMPONENT,
            "--es", "socket_input", name_out,
            "--es", "socket_output", name_in,
            "--ei", "api_server_pid", str(pid),
            "--ei", "api_server_uid", str(uid),
            "--el", "api_server_starttime", str(starttime),
            "--es", "api_method", method,
        ]
        for k, v in (extras or {}).items():
            argv += ["--es", k, str(v)]
        env = dict(os.environ)
        env.pop("LD_LIBRARY_PATH", None)  # am 用系统库即可
        proc = subprocess.Popen(
            argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env
        )

        # pending: 还没连上的监听 socket；conn_in: 已连上的结果 socket。
        # 结果和 stdin 两个连接的先后顺序不固定，所以在同一个 select 里
        # 同时处理 accept 和读结果，避免互相等待。
        pending = {s_in: "in", s_out: "out"}
        conn_in = None
        chunks = []
        deadline = time.time() + timeout
        try:
            while time.time() < deadline:
                rlist = list(pending)
                if conn_in is not None:
                    rlist.append(conn_in)
                if not rlist:
                    break
                ready, _, _ = select.select(
                    rlist, [], [], max(0.05, deadline - time.time())
                )
                if not ready:
                    break
                eof = False
                for sk in ready:
                    if sk is conn_in:
                        try:
                            data = sk.recv(4096)
                        except OSError:
                            data = b""
                        if not data:
                            eof = True
                        else:
                            chunks.append(data)
                        continue
                    try:
                        conn, _ = sk.accept()
                    except OSError:
                        pending.pop(sk, None)
                        continue
                    kind = pending.pop(sk)
                    if kind == "out":
                        try:
                            if stdin_data:
                                conn.sendall(stdin_data)
                        except OSError:
                            pass
                        try:
                            conn.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        conn.close()
                    else:
                        conn_in = conn
                if eof:
                    break
        finally:
            if conn_in is not None:
                try:
                    conn_in.close()
                except OSError:
                    pass
        if conn_in is None:
            return False, "Termux:API 无响应（未授权或应用未运行）"
        out = b"".join(chunks).decode("utf-8", "replace").strip()
        if out.startswith("{"):
            try:
                obj = json.loads(out)
            except Exception:  # noqa: BLE001
                obj = None
            if isinstance(obj, dict) and obj.get("error"):
                return False, str(obj.get("error"))
        return True, out
    except Exception as e:  # noqa: BLE001
        return False, "Termux:API 调用失败：%s" % e
    finally:
        s_in.close()
        s_out.close()
        if proc is not None:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=5)
                except Exception:  # noqa: BLE001
                    pass


def sms_configured(cfg=None):
    if sms_provider(cfg) == "local":
        return bool(find_local_sender(cfg)) or termux_api_available()
    if str(CFG.get("sms_provider") or "") in ("custom", "webhook"):
        key = "sms_custom_url" if str(CFG.get("sms_provider") or "") == "custom" else "sms_webhook_url"
        return bool(str(CFG.get(key) or "").strip())
    return all(
        [
            str(CFG.get("sms_aliyun_access_key_id") or "").strip(),
            str(CFG.get("sms_aliyun_access_key_secret") or "").strip(),
            str(CFG.get("sms_aliyun_sign_name") or "").strip(),
            str(CFG.get("sms_aliyun_template_code") or "").strip(),
        ]
    )


def _http_post(url, body, headers=None, timeout=15):
    data = body if isinstance(body, bytes) else str(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers or {})
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
        return r.status, r.read().decode("utf-8", "replace")


def _aliyun_send(phone, code):
    import datetime
    import uuid

    params = {
        "AccessKeyId": str(CFG.get("sms_aliyun_access_key_id") or "").strip(),
        "Action": "SendSms",
        "Format": "JSON",
        "PhoneNumbers": phone,
        "RegionId": str(CFG.get("sms_aliyun_region") or "cn-hangzhou").strip(),
        "SignName": str(CFG.get("sms_aliyun_sign_name") or "").strip(),
        "SignatureMethod": "HMAC-SHA1",
        "SignatureNonce": uuid.uuid4().hex,
        "SignatureVersion": "1.0",
        "TemplateCode": str(CFG.get("sms_aliyun_template_code") or "").strip(),
        "TemplateParam": json.dumps(
            {str(CFG.get("sms_aliyun_param_key") or "code"): code},
            ensure_ascii=False,
            separators=(",", ":"),
        ),
        "Timestamp": datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "Version": "2017-05-25",
    }
    secret = str(CFG.get("sms_aliyun_access_key_secret") or "").strip()

    def enc(v):
        return urllib.parse.quote(str(v), safe="")

    canonical = "&".join("%s=%s" % (enc(k), enc(params[k])) for k in sorted(params))
    string_to_sign = "POST&%2F&" + enc(canonical)
    digest = hmac.new(
        (secret + "&").encode("utf-8"), string_to_sign.encode("utf-8"), hashlib.sha1
    ).digest()
    signature = base64.b64encode(digest).decode("ascii")
    body = canonical + "&Signature=" + enc(signature)
    endpoint = str(CFG.get("sms_aliyun_endpoint") or "dysmsapi.aliyuncs.com").strip()
    status, text = _http_post(
        "https://" + endpoint + "/",
        body,
        {"Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        data = json.loads(text)
    except Exception:  # noqa: BLE001
        return False, "短信接口返回异常（HTTP %s）" % status
    if str(data.get("Code")) == "OK":
        return True, "验证码已发送"
    return False, "短信发送失败：%s %s" % (
        data.get("Code", ""),
        data.get("Message", ""),
    )


def _custom_send(phone, code):
    url = str(CFG.get("sms_custom_url") or "").strip()
    payload = {
        "phone": phone,
        "code": code,
        "text": "您的验证码是 %s，%d 分钟内有效。" % (
            code,
            max(1, _cfg_int("sms_code_ttl", 300) // 60),
        ),
    }
    headers = {"Content-Type": "application/json"}
    token = str(CFG.get("sms_custom_token") or "").strip()
    if token:
        headers["Authorization"] = "Bearer " + token
    status, text = _http_post(url, json.dumps(payload).encode("utf-8"), headers)
    if 200 <= status < 300:
        return True, "验证码已发送"
    return False, "短信服务返回 HTTP %s" % status


def _webhook_send(phone, code):
    """provider=webhook：把验证码 POST 给外部服务，由外部服务（机器人/脚本）发码。"""
    url = str(CFG.get("sms_webhook_url") or "").strip()
    ttl = max(1, _cfg_int("sms_code_ttl", 300) // 60)
    tpl = str(
        CFG.get("sms_webhook_text")
        or "【{title}】您的验证码是 {code}，{ttl} 分钟内有效，请勿泄露。"
    )
    try:
        text = tpl.format(
            title=str(CFG.get("title") or "WiFi 认证"),
            code=code,
            ttl=ttl,
            phone=phone,
        )
    except Exception:  # noqa: BLE001
        text = "您的验证码是 %s，%d 分钟内有效。" % (code, ttl)
    payload = {
        "event": "sms.code",
        "phone": phone,
        "code": code,
        "text": text,
        "ttl": ttl,
        "time": int(time.time()),
        "time_str": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "User-Agent": "hotspot-portal-sms/1.0",
        "X-Portal-Event": "sms.code",
    }
    secret = str(CFG.get("sms_webhook_secret") or "").strip()
    if secret:
        sig = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
        headers["X-Hub-Signature-256"] = "sha256=" + sig
    try:
        status, _resp = _http_post(
            url, body, headers, timeout=_cfg_int("sms_timeout", 10)
        )
    except Exception as e:  # noqa: BLE001
        return False, "Webhook 发码失败：%s" % e
    if 200 <= status < 300:
        return True, "验证码已发送"
    return False, "Webhook 发码失败：HTTP %s" % status


def _local_send(phone, code):
    ttl = max(1, _cfg_int("sms_code_ttl", 300) // 60)
    tpl = str(CFG.get("sms_local_text") or "【{title}】您的验证码是 {code}，{ttl} 分钟内有效。")
    try:
        text = tpl.format(
            title=str(CFG.get("title") or "WiFi 认证"),
            code=code,
            ttl=ttl,
            phone=phone,
        )
    except Exception:  # noqa: BLE001
        text = "您的验证码是 %s，%d 分钟内有效。" % (code, ttl)

    custom = str(CFG.get("sms_local_command") or "").strip()
    env = dict(os.environ)
    if custom:
        try:
            argv = shlex.split(
                custom.format(phone=phone, text=text, code=code)
            )
        except Exception as e:  # noqa: BLE001
            return False, "本机短信命令格式错误：%s" % e
    else:
        sender = find_local_sender()
        if not sender:
            if not termux_api_available():
                ensure_termux_api()
            if termux_api_available():
                last = ""
                slot = _cfg_int("sms_local_slot", -1)
                extras = {"recipient": phone}
                if slot >= 0:
                    extras["slot"] = slot
                for attempt in (0, 1):
                    ok, out = _termux_api_call(
                        "SmsSend", extras,
                        stdin_data=text.encode("utf-8"),
                    )
                    if ok:
                        return True, "验证码已发送"
                    last = out or "Termux:API 未返回结果"
                    if attempt == 0:
                        log("Termux:API 发送失败，2 秒后重试：%s" % last)
                        time.sleep(2)
                return False, "本机发送失败：%s" % last
            return False, "本机无法发送短信：请安装 Termux:API"
        argv = [sender, "-n", phone, text]
        prefix = os.path.dirname(os.path.dirname(sender))
        if os.path.isdir(os.path.join(prefix, "bin")):
            env["PATH"] = os.path.join(prefix, "bin") + ":" + env.get(
                "PATH", "/system/bin:/system/xbin"
            )
        if os.path.isdir(os.path.join(prefix, "lib")):
            env["LD_LIBRARY_PATH"] = os.path.join(prefix, "lib")

    try:
        p = subprocess.run(
            argv, capture_output=True, timeout=40, env=env
        )
    except subprocess.TimeoutExpired:
        return False, "本机发送短信超时"
    except FileNotFoundError:
        return False, "找不到短信发送程序"
    out = (p.stdout or b"").decode("utf-8", "replace").strip()
    err = (p.stderr or b"").decode("utf-8", "replace").strip()
    if p.returncode == 0:
        return True, "验证码已发送"
    return False, "本机发送失败：%s" % (err or out or ("rc=%d" % p.returncode))


def send_code(phone, ip):
    """发验证码；返回 (ok, msg)。"""
    if not sms_configured():
        log("短信服务未配置，拒绝发码")
        return False, "短信服务尚未配置，请联系热点管理员"
    now = time.time()
    with CODES_LOCK:
        rec = CODES.get(phone)
        if rec and now - rec["sent_at"] < _cfg_int("sms_resend_seconds", 60):
            wait = int(_cfg_int("sms_resend_seconds", 60) - (now - rec["sent_at"]))
            return False, "请 %d 秒后再获取" % max(1, wait)
        if _rate_hit(
            "phone",
            phone,
            _cfg_int("sms_phone_limit", 3),
            _cfg_int("sms_phone_window", 43200),
        ):
            hrs = max(1, _cfg_int("sms_phone_window", 43200) // 3600)
            return False, "该手机号 %d 小时内最多获取 %d 次验证码，请稍后再试" % (
                hrs,
                _cfg_int("sms_phone_limit", 3),
            )
        if _rate_hit("ip", ip, _cfg_int("sms_max_per_ip_hour", 20)):
            return False, "请求过于频繁，请稍后再试"
    code = gen_code()
    prov = sms_provider()
    try:
        if prov == "local":
            ok, msg = _local_send(phone, code)
        elif prov == "custom":
            ok, msg = _custom_send(phone, code)
        elif prov == "webhook":
            ok, msg = _webhook_send(phone, code)
        else:
            ok, msg = _aliyun_send(phone, code)
    except Exception as e:  # noqa: BLE001
        ok, msg = False, "短信发送异常：%s" % e
    if not ok:
        log("发送验证码失败 %s: %s" % (mask_phone(phone), msg))
        hooks_emit(
            "sms.failed", phone=hook_phone(phone), ip=ip, provider=prov, reason=msg
        )
        return False, msg
    with CODES_LOCK:
        CODES[phone] = {
            "code": code,
            "exp": now + _cfg_int("sms_code_ttl", 300),
            "attempts": 0,
            "sent_at": now,
        }
    _rate_record("phone", phone)
    _rate_record("ip", ip)
    log("已发送验证码：%s (%s)" % (mask_phone(phone), ip))
    hooks_emit("sms.sent", phone=hook_phone(phone), ip=ip, provider=prov)
    return True, "验证码已发送"


def check_code(phone, code):
    """校验验证码；返回 (ok, msg)。"""
    with CODES_LOCK:
        rec = CODES.get(phone)
        if not rec:
            return False, "请先获取验证码"
        if time.time() > rec["exp"]:
            CODES.pop(phone, None)
            return False, "验证码已过期，请重新获取"
        if rec["attempts"] >= _cfg_int("sms_max_attempts", 5):
            CODES.pop(phone, None)
            return False, "尝试次数过多，请重新获取验证码"
        if str(code).strip() != rec["code"]:
            rec["attempts"] += 1
            left = _cfg_int("sms_max_attempts", 5) - rec["attempts"]
            return False, "验证码不正确，还可尝试 %d 次" % max(0, left)
        CODES.pop(phone, None)
        return True, ""


WIFI_SVG = (
    '<svg viewBox="0 0 24 24"><path d="M12 18.5a1.6 1.6 0 1 0 0 3.2 1.6 1.6 0 0 0 '
    '0-3.2zm0-4.7c-1.6 0-3.1.6-4.2 1.7l1.5 1.5a3.9 3.9 0 0 1 5.4 0l1.5-1.5a5.9 '
    '5.9 0 0 0-4.2-1.7zm0-4.7c-2.9 0-5.5 1.1-7.5 3l1.5 1.5a8.6 8.6 0 0 1 12 0l1.5'
    '-1.5a10.6 10.6 0 0 0-7.5-3zM12 1.8C7.9 1.8 4.1 3.4 1.2 6.1l1.5 1.5a14.9 '
    '14.9 0 0 1 18.6 0l1.5-1.5A16.9 16.9 0 0 0 12 1.8z"/></svg>'
)
CHECK_SVG = (
    '<svg viewBox="0 0 24 24"><path d="M9 16.2 4.8 12l-1.4 1.4L9 19 21 7l-1.4-1.4z"/></svg>'
)

PAGE_CSS = """
:root{--pri:#2f6bff;--pri2:#1e4fd8;--bg:#eef3ff;--card:#fff;--txt:#0f172a;--muted:#6b7a90;--line:#e3e9f3;--err-bg:#fef2f2;--err-tx:#b42318}
@media (prefers-color-scheme:dark){:root{--bg:#0b1020;--card:#151b2e;--txt:#e8eefc;--muted:#93a1bd;--line:#26304a;--err-bg:#3a1414;--err-tx:#fca5a5}}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
html,body{min-height:100%}
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif;background:radial-gradient(1100px 560px at 8% -12%,rgba(122,162,255,.35),transparent 60%),radial-gradient(900px 520px at 108% 112%,rgba(34,211,238,.30),transparent 60%),var(--bg);display:flex;align-items:center;justify-content:center;padding:22px;color:var(--txt)}
.card{width:100%;max-width:400px;background:var(--card);border-radius:26px;padding:30px 24px 22px;box-shadow:0 26px 60px rgba(15,23,42,.16);animation:in .45s cubic-bezier(.2,.8,.2,1) both}
@keyframes in{from{opacity:0;transform:translateY(14px) scale(.985)}to{opacity:1;transform:none}}
.badge{width:64px;height:64px;margin:0 auto 16px;border-radius:20px;background:linear-gradient(135deg,#3b82f6,#22d3ee);display:flex;align-items:center;justify-content:center;box-shadow:0 12px 26px rgba(47,107,255,.32)}
.badge.ok{background:linear-gradient(135deg,#10b981,#0ea5e9);box-shadow:0 12px 26px rgba(16,185,129,.3)}
.badge svg{width:34px;height:34px;fill:#fff}
h1{font-size:21px;margin:0 0 6px;text-align:center;letter-spacing:.3px}
.sub{text-align:center;color:var(--muted);font-size:13.5px;margin:0 0 20px;line-height:1.55}
.hint{background:linear-gradient(180deg,rgba(47,107,255,.08),rgba(47,107,255,.03));border:1px solid rgba(47,107,255,.14);border-radius:14px;padding:12px 14px;font-size:12.5px;color:var(--muted);line-height:1.6;margin-bottom:18px}
.err{display:none;background:var(--err-bg);color:var(--err-tx);border-radius:12px;padding:10px 13px;font-size:13px;margin-bottom:14px;line-height:1.5}
label{display:block;font-size:12.5px;color:var(--muted);margin:0 0 7px;font-weight:500}
.field{margin-bottom:15px}
.box{display:flex;align-items:center;border:1.5px solid var(--line);border-radius:14px;background:transparent;transition:.18s}
.box:focus-within{border-color:var(--pri);box-shadow:0 0 0 4px rgba(47,107,255,.13)}
.box .pre{padding:0 10px 0 14px;color:var(--muted);font-size:15px;border-right:1px solid var(--line);line-height:22px}
input{width:100%;padding:14px;border:1.5px solid var(--line);border-radius:14px;font-size:16px;background:transparent;color:var(--txt);outline:none;transition:.18s;font-family:inherit}
input:focus{border-color:var(--pri);box-shadow:0 0 0 4px rgba(47,107,255,.13)}
.box input{border:0;box-shadow:none!important;padding-left:12px}
.code-row{display:flex;gap:10px}
.code-row input{flex:1;letter-spacing:3px;font-weight:600}
.btn-code{flex:0 0 auto;padding:0 14px;border-radius:13px;border:1.5px solid var(--line);background:transparent;color:var(--pri);font-size:13.5px;font-weight:600;cursor:pointer;transition:.18s;white-space:nowrap;font-family:inherit}
.btn-code:disabled{color:var(--muted);cursor:default}
button.main{width:100%;margin-top:8px;padding:15px;border:0;border-radius:14px;background:linear-gradient(135deg,var(--pri),var(--pri2));color:#fff;font-size:16px;font-weight:600;letter-spacing:.5px;cursor:pointer;box-shadow:0 12px 24px rgba(47,107,255,.28);transition:.18s;font-family:inherit}
button.main:active{transform:scale(.985)}
button.main:disabled{opacity:.75}
a.main{display:block;text-align:center;text-decoration:none;margin-top:8px;padding:15px;border-radius:14px;background:linear-gradient(135deg,var(--pri),var(--pri2));color:#fff;font-size:16px;font-weight:600;box-shadow:0 12px 24px rgba(47,107,255,.28)}
.foot{text-align:center;color:var(--muted);font-size:11.5px;margin-top:18px;opacity:.85}
"""

PAGE_JS = """
(function(){
  var send=document.getElementById('sendBtn');
  var phone=document.getElementById('phone');
  var err=document.getElementById('err');
  var form=document.getElementById('f');
  var submit=document.getElementById('submitBtn');
  function showErr(m){if(!err)return;err.textContent=m;err.style.display='block';}
  function clearErr(){if(err)err.style.display='none';}
  if(send){
    var cd=0,timer=null,resend=__RESEND__;
    function tick(){
      if(cd<=0){send.disabled=false;send.textContent='获取验证码';if(timer)clearInterval(timer);return;}
      send.textContent=cd+' 秒后重试';cd-=1;
    }
    send.addEventListener('click',function(){
      var p=(phone.value||'').replace(/[\\s-]/g,'').replace(/^\\+?86(?=\\d{11}$)/,'');
      if(!/^1[3-9]\\d{9}$/.test(p)){showErr('请输入正确的 11 位手机号');return;}
      clearErr();send.disabled=true;send.textContent='发送中…';
      fetch('/sms/send',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:'phone='+encodeURIComponent(p)})
      .then(function(r){return r.json();})
      .then(function(j){
        if(j.ok){cd=resend;send.disabled=true;tick();timer=setInterval(tick,1000);}
        else{send.disabled=false;send.textContent='获取验证码';showErr(j.msg||'发送失败');}
      })
      .catch(function(){send.disabled=false;send.textContent='获取验证码';showErr('网络异常，请重试');});
    });
  }
  if(form){form.addEventListener('submit',function(){if(submit){submit.disabled=true;submit.textContent='认证中…';}});}
})();
"""


def auth_mode(cfg=None):
    c = cfg if isinstance(cfg, dict) else CFG
    mode = str(c.get("auth_mode") or "").strip().lower()
    if mode in ("sms", "register", "password"):
        return mode
    if str(c.get("password") or ""):
        return "password"
    return "register"


def portal_html(error=""):
    mode = auth_mode()
    shared = str(CFG.get("password") or "")
    require_phone = bool(CFG.get("require_phone", True)) or mode == "sms"
    minlen = min_pw_len()
    fields = []
    hint = ""
    if mode == "sms":
        hint = (
            '<div class="hint">已注册：手机号 + 密码直接登录；'
            "首次使用：获取验证码并设置密码（%d 小时内最多 %d 次验证码）。</div>"
            % (
                max(1, _cfg_int("sms_phone_window", 43200) // 3600),
                _cfg_int("sms_phone_limit", 3),
            )
        )
        fields.append(
            '<div class="field"><label for="phone">手机号</label>'
            '<div class="box"><span class="pre">+86</span>'
            '<input id="phone" name="phone" type="tel" inputmode="numeric" '
            'maxlength="11" placeholder="请输入 11 位手机号" autocomplete="tel" required></div></div>'
        )
        fields.append(
            '<div class="field"><label for="pw">密码</label>'
            '<input id="pw" name="password" type="password" maxlength="64" '
            'placeholder="老用户输入密码；新用户在这里设置（至少 %d 位）" '
            'autocomplete="current-password"></div>' % minlen
        )
        fields.append(
            '<div class="field"><label for="code">验证码</label>'
            '<div class="code-row">'
            '<input id="code" name="code" type="text" inputmode="numeric" '
            'maxlength="%d" placeholder="首次使用/忘记密码时填写" autocomplete="one-time-code">'
            '<button class="btn-code" type="button" id="sendBtn">获取验证码</button>'
            "</div></div>" % code_length()
        )
    else:
        if require_phone:
            fields.append(
                '<div class="field"><label for="phone">手机号</label>'
                '<div class="box"><span class="pre">+86</span>'
                '<input id="phone" name="phone" type="tel" inputmode="numeric" '
                'maxlength="11" placeholder="请输入 11 位手机号" autocomplete="tel" required></div></div>'
            )
        if shared:
            fields.append(
                '<div class="field"><label for="pw">认证密码</label>'
                '<input id="pw" name="password" type="password" '
                'placeholder="请输入认证密码" autocomplete="current-password" required></div>'
            )
        else:
            fields.append(
                '<div class="field"><label for="pw">密码</label>'
                '<input id="pw" name="password" type="password" minlength="%d" maxlength="64" '
                'placeholder="至少 %d 位，老用户请输入原密码" '
                'autocomplete="new-password" required></div>' % (minlen, minlen)
            )
    if error:
        err_html = '<div class="err" id="err" style="display:block">%s</div>' % esc(error)
    else:
        err_html = '<div class="err" id="err"></div>'
    html = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex">
<meta name="theme-color" content="#2f6bff">
<title>__TITLE__</title>
<style>__CSS__</style>
</head>
<body>
<div class="card">
  <div class="badge">__WIFI__</div>
  <h1>__TITLE__</h1>
  <p class="sub">__SUBTITLE__</p>
  __HINT__
  __ERROR__
  <form id="f" method="POST" action="/auth">
    __FIELDS__
    <button class="main" type="submit" id="submitBtn">__BUTTON__</button>
  </form>
  <div class="foot">__NOTICE__</div>
</div>
<script>__JS__</script>
</body>
</html>"""
    return (
        html.replace("__CSS__", PAGE_CSS)
        .replace(
            "__JS__",
            PAGE_JS.replace("__RESEND__", str(_cfg_int("sms_resend_seconds", 60))),
        )
        .replace("__WIFI__", WIFI_SVG)
        .replace("__TITLE__", esc(CFG.get("title", "")))
        .replace("__SUBTITLE__", esc(CFG.get("subtitle", "")))
        .replace("__HINT__", hint)
        .replace("__NOTICE__", esc(CFG.get("notice", "")))
        .replace("__ERROR__", err_html)
        .replace("__FIELDS__", "".join(fields))
        .replace("__BUTTON__", esc(CFG.get("button_text", "立即连接")))
    )


def success_html(phone=""):
    after = str(CFG.get("after_auth_url") or "").strip()
    show = bool(CFG.get("show_after_auth_url", True)) and after
    btn = ('<a class="main" href="%s">开始上网</a>' % esc(after)) if show else ""
    phone_line = (
        '<div class="hint" style="text-align:center">手机号 %s 已登记</div>'
        % esc(mask_phone(phone))
        if phone
        else ""
    )
    html = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex">
<meta name="theme-color" content="#10b981">
<title>__TITLE__</title>
<style>__CSS__</style>
</head>
<body>
<div class="card">
  <div class="badge ok">__CHECK__</div>
  <h1>__TITLE__</h1>
  <p class="sub">__TEXT__</p>
  __PHONE_LINE__
  __BTN__
  <div class="foot">本设备已获得上网权限</div>
</div>
</body>
</html>"""
    return (
        html.replace("__CSS__", PAGE_CSS)
        .replace("__CHECK__", CHECK_SVG)
        .replace("__TITLE__", esc(CFG.get("success_title", "认证成功")))
        .replace("__TEXT__", esc(CFG.get("success_text", "")))
        .replace("__PHONE_LINE__", phone_line)
        .replace("__BTN__", btn)
    )


def pay_html(sess):
    order_id = esc(sess.get("order_id", ""))
    amount = esc(sess.get("amount", ""))
    title = esc(sess.get("title", "WiFi 上网"))
    phone_line = (
        '<div class="hint" style="text-align:center">手机号 %s</div>'
        % esc(mask_phone(sess.get("phone", "")))
        if sess.get("phone")
        else ""
    )
    pay_btn = (
        '<a class="main" href="%s" target="_blank" rel="noopener">去支付 ¥%s</a>'
        % (esc(sess.get("pay_url") or ""), amount)
        if sess.get("pay_url")
        else ""
    )
    after = str(CFG.get("after_auth_url") or "").strip()
    show = bool(CFG.get("show_after_auth_url", True)) and after
    after_btn = ('<a class="main" href="%s">开始上网</a>' % esc(after)) if show else ""
    html = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex">
<meta name="theme-color" content="#2f6bff">
<title>等待支付</title>
<style>__CSS__
#payAction.hide,#payAfter.hide{display:none}
.badge{font-size:28px;color:#fff;font-weight:700}
</style>
</head>
<body>
<div class="card">
  <div class="badge" id="payBadge">…</div>
  <h1 id="payTitle">等待支付</h1>
  <p class="sub" id="paySub">__TITLE__</p>
  <div class="hint" style="text-align:center">订单号 __ORDER__ · 应付 ¥__AMOUNT__</div>
  __PHONE_LINE__
  <div id="payAction">__PAY_BTN__</div>
  <div id="payAfter" class="hide">__AFTER_BTN__</div>
  <div class="foot" id="payFoot">支付完成后本页会自动放行，请勿关闭</div>
</div>
<script>
(function(){
  var order = "__ORDER_JS__";
  function $(id){ return document.getElementById(id); }
  function setDone(){
    $("payBadge").className = "badge ok";
    $("payBadge").textContent = "✓";
    $("payTitle").textContent = "支付成功，已放行";
    $("paySub").textContent = "现在可以正常上网了";
    $("payAction").className = "hide";
    $("payAfter").className = "";
    $("payFoot").textContent = "已获得上网权限";
  }
  function setFail(txt){
    $("payBadge").textContent = "!";
    $("payTitle").textContent = txt;
    $("paySub").textContent = "请返回重新认证";
    $("payAction").innerHTML = '<a class="main" href="/portal">返回重新认证</a>';
    $("payFoot").textContent = "";
  }
  var timer = setInterval(poll, 2000);
  function poll(){
    fetch("/pay/status?order=" + encodeURIComponent(order), {cache:"no-store"})
      .then(function(r){ return r.json(); })
      .then(function(d){
        if (d.status === "paid"){ clearInterval(timer); setDone(); return; }
        if (d.status === "failed"){ clearInterval(timer); setFail("支付未完成"); return; }
        if (d.status === "expired"){ clearInterval(timer); setFail("订单已过期"); return; }
        if (d.status === "replaced"){ clearInterval(timer); setFail("订单已被新订单替换"); return; }
      })
      .catch(function(){});
  }
  setTimeout(poll, 300);
})();
</script>
</body>
</html>"""
    return (
        html.replace("__CSS__", PAGE_CSS)
        .replace("__TITLE__", title)
        .replace("__ORDER__", order_id)
        .replace("__AMOUNT__", amount)
        .replace("__PHONE_LINE__", phone_line)
        .replace("__PAY_BTN__", pay_btn)
        .replace("__AFTER_BTN__", after_btn)
        .replace("__ORDER_JS__", order_id)
    )


def portal_url():
    port = int(CFG.get("portal_port", 80))
    host = STATE["ip"] or "192.168.43.1"
    if port == 80:
        return "http://%s/portal" % host
    return "http://%s:%d/portal" % (host, port)


class PortalHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "HotspotPortal/1.0"

    def log_message(self, fmt, *args):  # 静音默认日志
        pass

    def _send(self, code, body=b"", ctype="text/html; charset=utf-8", extra=None):
        try:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
            self.send_header("Pragma", "no-cache")
            self.send_header("Connection", "close")
            if extra:
                for k, v in extra.items():
                    self.send_header(k, v)
            self.end_headers()
            if body and self.command != "HEAD":
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            self.close_connection = True

    def _redirect(self):
        self._send(302, b"", extra={"Location": portal_url()})

    def _json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self._send(code, body, ctype="application/json; charset=utf-8")

    def do_GET(self):
        path = urlparse(self.path).path
        if path not in ("/favicon.ico", "/pay/status"):
            log_client_request(
                self.client_address[0], path, self.headers.get("Host", "")
            )
        if path == "/pay/status":
            q = parse_qs(urlparse(self.path).query)
            order = (q.get("order") or q.get("order_id") or [""])[0]
            self._json(pay_status(order))
            return
        if path in ("/portal", "/portal/", "/index.html"):
            hooks_emit(
                "portal.opened",
                ip=self.client_address[0],
                host=self.headers.get("Host", ""),
                mode=auth_mode(),
            )
            self._send(200, portal_html().encode("utf-8"))
        elif path == "/favicon.ico":
            self._send(204)
        else:
            self._redirect()

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        raw = self.rfile.read(min(n, 8192)) if n > 0 else b""
        params = parse_qs(raw.decode("utf-8", "replace"))
        ip = self.client_address[0]

        if path == "/pay/callback":
            # 支付回调（局域网可达的支付服务/中转脚本调用）：POST form 或 JSON
            # 字段: order_id, key, status=paid|failed
            cb = {}
            try:
                j = json.loads(raw.decode("utf-8", "replace"))
                if isinstance(j, dict):
                    cb = j
            except Exception:  # noqa: BLE001
                cb = {}
            if not cb:
                cb = {k: (v or [""])[0] for k, v in params.items()}
            order = str(cb.get("order_id") or cb.get("out_trade_no") or "").strip()
            key = str(cb.get("key") or cb.get("token") or "").strip()
            want = str(CFG.get("payment_callback_key") or "")
            if not want:
                self._json({"ok": False, "msg": "未配置 payment_callback_key，拒绝回调"}, 403)
                return
            if not hmac.compare_digest(key, want):
                log("支付回调密钥错误：%s" % ip)
                self._json({"ok": False, "msg": "密钥错误"}, 403)
                return
            st = str(cb.get("status") or "paid").strip().lower()
            st = "paid" if st in (
                "paid", "success", "trade_success", "trade_finished",
                "finished", "completed", "complete", "1", "true",
            ) else "failed"
            res = pay_confirm(order, st, by="callback")
            self._json(res, 200 if res.get("ok") else 400)
            return

        if not ip_in_subnet(ip, STATE["ip"], STATE["prefix"]):
            log("拒绝请求：%s 不在热点网段" % ip)
            self._send(403, b"forbidden")
            return

        if path == "/sms/send":
            phone = normalize_phone((params.get("phone") or [""])[0])
            if not phone_valid(phone):
                self._json({"ok": False, "msg": "请输入正确的 11 位手机号"})
                return
            ok, msg = send_code(phone, ip)
            self._json({"ok": ok, "msg": msg})
            return

        if path != "/auth":
            self._redirect()
            return

        mode = auth_mode()
        phone = normalize_phone((params.get("phone") or [""])[0])
        pw = (params.get("password") or [""])[0]
        code = (params.get("code") or [""])[0].strip()
        shared = str(CFG.get("password") or "")
        require_phone = bool(CFG.get("require_phone", True)) or mode == "sms"
        minlen = min_pw_len()

        def deny(msg):
            hooks_emit(
                "auth.failed",
                phone=hook_phone(phone),
                ip=ip,
                mode=mode,
                reason=msg,
            )
            self._send(200, portal_html(error=msg).encode("utf-8"))

        if require_phone and not phone_valid(phone):
            log("认证失败：手机号格式不正确 %s" % ip)
            deny("请输入正确的 11 位手机号")
            return

        if mode == "sms":
            rec = REG.get(phone) or {}
            pw_ok = bool(rec.get("pw")) and bool(pw) and _pw_match(pw, rec.get("pw", ""))
            if rec.get("verified") == "manual":
                log("白名单手机号免验证码通过：%s %s" % (mask_phone(phone), ip))
            elif pw_ok:
                log("已注册手机号密码登录：%s %s" % (mask_phone(phone), ip))
            else:
                if not code:
                    if rec.get("pw"):
                        log("密码不正确（未提供验证码）：%s %s" % (mask_phone(phone), ip))
                        deny("密码不正确，请重试；忘记密码可获取验证码登录")
                    else:
                        deny("首次使用请设置密码，并获取验证码")
                    return
                ok, msg = check_code(phone, code)
                if not ok:
                    log("验证码校验失败 %s %s" % (mask_phone(phone), ip))
                    deny(msg)
                    return
                if pw:
                    if len(pw) < minlen:
                        deny("密码至少 %d 位" % minlen)
                        return
                    if len(pw) > 64:
                        deny("密码过长")
                        return
                elif not rec.get("pw") and CFG.get("require_password_on_register", True):
                    deny("首次使用请设置密码（至少 %d 位）" % minlen)
                    return
        else:
            if require_phone and not pw:
                deny("请输入密码")
                return
            if shared:
                if pw != shared:
                    log("认证密码错误：%s" % ip)
                    deny("密码不正确，请重试")
                    return
            elif require_phone:
                if len(pw) < minlen:
                    deny("密码至少 %d 位" % minlen)
                    return
                if len(pw) > 64:
                    deny("密码过长")
                    return
                rec = REG.get(phone)
                if (
                    rec
                    and CFG.get("verify_registered_password", True)
                    and not _pw_match(pw, rec.get("pw", ""))
                ):
                    log("注册密码不匹配：%s %s" % (mask_phone(phone), ip))
                    deny("该手机号已注册，密码不正确")
                    return

        is_new = False
        if require_phone:
            if mode == "sms":
                rec0 = REG.get(phone)
                if not rec0:
                    reg_save(phone, pw, ip, verified="sms")
                    is_new = True
                    log(
                        "新手机号注册（短信+密码）：%s (%s)"
                        % (mask_phone(phone), ip)
                    )
                elif pw and not _pw_match(pw, rec0.get("pw", "")):
                    reg_save(phone, pw, ip, verified="sms")
                    log("已通过验证码重设密码：%s (%s)" % (mask_phone(phone), ip))
            elif phone not in REG:
                reg_save(phone, pw, ip)
                is_new = True
                log("新手机号注册：%s (%s)" % (mask_phone(phone), ip))
        if is_new:
            hooks_emit(
                "device.registered",
                phone=hook_phone(phone),
                ip=ip,
                mode=mode,
            )
        if CFG.get("payment_enabled", False):
            sess = pay_create(phone if require_phone else "", ip, mode, is_new)
            self._send(200, pay_html(sess).encode("utf-8"))
            return
        if auth_add(ip):
            STATE["authed"].add(ip)
            if CFG.get("block_until_auth", True):
                auth_fwd_add(ip)
            log("客户端已放行：%s" % ip)
            hooks_emit(
                "auth.success",
                phone=hook_phone(phone) if require_phone else "",
                ip=ip,
                mode=mode,
                new_user=is_new,
            )
            self._send(
                200, success_html(phone if require_phone else "").encode("utf-8")
            )
        else:
            self._send(500, portal_html(error="认证失败，请稍后重试").encode("utf-8"))

class V4Server(ThreadingHTTPServer):
    address_family = socket.AF_INET
    allow_reuse_address = True
    daemon_threads = True


def start_server(ip):
    stop_server()
    port = int(CFG.get("portal_port", 80))
    try:
        srv = V4Server((ip, port), PortalHandler)
    except OSError as e:
        log("门户端口 %s:%d 绑定失败: %s" % (ip, port, e))
        return False
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    HTTPD["srv"] = srv
    HTTPD["thread"] = t
    log("门户已启动 http://%s:%d/portal" % (ip, port))
    return True


def stop_server():
    srv = HTTPD.get("srv")
    if srv:
        try:
            srv.shutdown()
        except Exception:
            pass
        try:
            srv.server_close()
        except Exception:
            pass
    HTTPD["srv"] = None
    HTTPD["thread"] = None


def server_alive():
    t = HTTPD.get("thread")
    return bool(t and t.is_alive())


def server_listening(port):
    """确认本进程 netns 里确实存在监听该端口的 socket。

    某些 ROM 在热点刚开时地址会重建，旧监听 socket 可能失效；
    这里用 /proc/net/tcp 兜底检测，失效则重建。
    """
    tail = ":%04X" % int(port)
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(path) as f:
                next(f, None)
                for line in f:
                    parts = line.split()
                    if len(parts) < 4:
                        continue
                    if parts[3] == "0A" and parts[1].endswith(tail):
                        return True
        except Exception:
            continue
    return False


_REQ_LOG = {}
_REQ_LOCK = threading.Lock()


def log_client_request(ip, path, host=""):
    now = time.time()
    with _REQ_LOCK:
        last = _REQ_LOG.get(ip)
        if last and now - last < 15:
            return
        _REQ_LOG[ip] = now
    log("客户端请求 %s %s%s" % (ip, path, (" host=" + host) if host else ""))


# --------------------------------------------------------------------------
# 启停
# --------------------------------------------------------------------------
def setup(hs):
    iface, ip, prefix = hs["iface"], hs["ip"], hs["prefix"]
    port = int(CFG.get("portal_port", 80))
    if not start_server(ip):
        return False
    if not ensure_chain(port):
        stop_server()
        return False
    add_jump(iface)
    input_allow_on(iface, port)
    if CFG.get("hijack_dns", True):
        dns_dnat_add(iface, ip)
    if CFG.get("block_until_auth", True):
        if fwd_ensure_chain():
            fwd_add_jump(iface)
        else:
            log("警告：转发拦截链建立失败，认证前可能可直连 HTTPS")
    # 重新放行之前已认证的客户端（例如规则被系统刷掉后重建）
    for aip in list(STATE["authed"]):
        if ip_in_subnet(aip, ip, prefix):
            auth_add(aip)
            if CFG.get("block_until_auth", True):
                auth_fwd_add(aip)
        else:
            STATE["authed"].discard(aip)
    if CFG.get("disable_ipv6_forward", True):
        ipv6_block_on(iface)
    log("门户已接管热点接口 %s (%s/%d)" % (iface, ip, prefix))
    hooks_emit(
        "hotspot.on", iface=iface, gateway=ip, prefix=prefix, mode=auth_mode()
    )
    return True


def teardown():
    iface = STATE.get("iface")
    port = int(CFG.get("portal_port", 80))
    if iface:
        del_jumps_for(iface)
        input_allow_off(iface, port)
        if CFG.get("hijack_dns", True):
            dns_dnat_del_for(iface)
        if CFG.get("block_until_auth", True):
            fwd_del_jump(iface)
        if CFG.get("disable_ipv6_forward", True):
            ipv6_block_off(iface)
    stop_server()
    ipt(["-F", CHAIN])
    ipt(["-X", CHAIN])
    ipt_raw(["-F", FWD_CHAIN])
    ipt_raw(["-X", FWD_CHAIN])
    was_active = bool(STATE.get("active"))
    if iface:
        log("热点已关闭，门户规则已清理 (%s)" % iface)
    if was_active and iface:
        hooks_emit("hotspot.off", iface=iface)
    STATE["active"] = False
    STATE["iface"] = None
    STATE["ip"] = None
    STATE["authed"].clear()


def cleanup_all():
    del_all_jumps()
    dns_dnat_del_all()
    ipt(["-F", CHAIN])
    ipt(["-X", CHAIN])
    fwd_del_all_jumps()
    ipt_raw(["-F", FWD_CHAIN])
    ipt_raw(["-X", FWD_CHAIN])


def _sig_handler(signum, frame):  # noqa: ARG001
    global RUNNING
    RUNNING = False


# --------------------------------------------------------------------------
# 管理接口（KernelSU WebUI 用）：portal.py --ctl <action> [args]
# --------------------------------------------------------------------------
def _read_jsonl(path):
    rows = []
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except Exception:  # noqa: BLE001
                    continue
                if isinstance(obj, dict) and obj.get("phone"):
                    rows.append(obj)
    except FileNotFoundError:
        pass
    return rows


def ctl_authed():
    rc, out, _ = run([IPT, "-t", "nat", "-S", CHAIN], 5)
    ips = set()
    if rc == 0:
        for line in out.splitlines():
            m = re.match(
                r"^-A %s -s (\d+\.\d+\.\d+\.\d+)(?:/\d+)? -j RETURN" % CHAIN,
                line,
            )
            if m:
                ips.add(m.group(1))
    return sorted(ips)


def ctl_users():
    latest = {}
    for r in _read_jsonl(reg_file()):
        latest[r["phone"]] = r
    out = []
    for phone, r in latest.items():
        out.append({
            "phone": phone,
            "time": r.get("time", ""),
            "verified": r.get("verified", ""),
            "ip": r.get("ip", ""),
            "has_password": bool(r.get("pw")),
        })
    out.sort(key=lambda x: str(x.get("time", "")), reverse=True)
    return out


def ctl_user_add(phone, password=""):
    phone = normalize_phone(phone)
    if not phone_valid(phone):
        return {"ok": False, "msg": "手机号格式不正确"}
    rec = {
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "phone": phone,
        "verified": "manual",
        "ip": "manual",
    }
    if password:
        if len(password) < min_pw_len():
            return {"ok": False, "msg": "密码至少 %d 位" % min_pw_len()}
        rec["pw"] = _pw_hash(password)
    try:
        with open(reg_file(), "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "msg": "写入失败：%s" % e}
    with REG_LOCK:
        REG[phone] = rec
    log("手动添加用户：%s" % mask_phone(phone))
    hooks_emit("user.added", phone=hook_phone(phone), source="manual")
    return {"ok": True, "msg": "已添加"}


def ctl_user_del(phone):
    phone = normalize_phone(phone)
    path = reg_file()
    rows = _read_jsonl(path)
    kept = [r for r in rows if r.get("phone") != phone]
    if len(kept) == len(rows):
        return {"ok": False, "msg": "没有这个手机号"}
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        for r in kept:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    os.replace(tmp, path)
    with REG_LOCK:
        REG.pop(phone, None)
    log("手动删除用户：%s" % mask_phone(phone))
    hooks_emit("user.removed", phone=hook_phone(phone), source="manual")
    return {"ok": True, "msg": "已删除"}


def _pid_is_portal(pid):
    """确认 pid 确实是门户守护进程（防止 pid 被系统复用后误判）。"""
    if not pid or pid <= 0:
        return False
    try:
        with open("/proc/%d/cmdline" % int(pid), "rb") as f:
            parts = f.read().split(b"\0")
    except Exception:  # noqa: BLE001
        return False
    args = [x.decode("utf-8", "replace") for x in parts if x]
    return (
        len(args) >= 2
        and args[1].endswith("portal.py")
        and "--ctl" not in args
    )


def _find_portal_pid():
    pids = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        if _pid_is_portal(int(name)):
            pids.append(int(name))
    return sorted(pids)


def ctl_status():
    hs = detect_hotspot(CFG)
    pid = 0
    try:
        with open(PID_PATH, encoding="utf-8") as f:
            pid = int((f.read() or "0").strip())
    except Exception:  # noqa: BLE001
        pid = 0
    alive = _pid_is_portal(pid)
    if not alive:
        found = _find_portal_pid()
        if found:
            pid, alive = found[0], True
    return {
        "running": alive,
        "pid": pid,
        "data_dir": DATA_DIR,
        "hotspot": hs,
        "auth_mode": auth_mode(CFG),
        "sms_provider": sms_provider(CFG),
        "sms_configured": bool(sms_configured(CFG)),
        "termux_api": bool(termux_api_available()),
        "users": len(ctl_users()),
        "authed": ctl_authed(),
        "payment_enabled": bool(CFG.get("payment_enabled", False)),
        "pending_payments": len(
            [
                s
                for s in _pay_load().values()
                if isinstance(s, dict) and s.get("status") == "pending"
            ]
        ),
    }


def ctl_logs(n=120):
    try:
        with open(LOG_PATH, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except FileNotFoundError:
        return {"ok": True, "text": ""}
    return {"ok": True, "text": "".join(lines[-int(n):])}


def ctl_config_set(raw):
    try:
        patch = json.loads(raw)
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "msg": "JSON 格式错误：%s" % e}
    if not isinstance(patch, dict):
        return {"ok": False, "msg": "配置必须是 JSON 对象"}
    cfg = dict(DEFAULTS)
    cfg.update(CFG)
    cfg.update(patch)
    try:
        tmp = CONFIG_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
            f.write("\n")
        os.replace(tmp, CONFIG_PATH)
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "msg": "写入失败：%s" % e}
    log("配置已更新（WebUI）")
    return {"ok": True, "msg": "已保存，重启守护进程后生效"}


def ctl_restart():
    cmd = (
        "sleep 0.5; %s/stop.sh >/dev/null 2>&1; sleep 1; "
        "%s/start.sh >> %s 2>&1"
    ) % (BASE, BASE, LOG_PATH)
    subprocess.Popen(
        ["sh", "-c", cmd],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    return {"ok": True, "msg": "正在重启"}


def ctl_main(argv):
    ensure_config()
    global CFG
    CFG = load_config()
    reg_load()
    action = argv[0] if argv else "status"
    if action == "status":
        return ctl_status()
    if action == "users":
        return {"ok": True, "users": ctl_users()}
    if action == "user-add":
        if len(argv) < 2:
            return {"ok": False, "msg": "缺少手机号"}
        return ctl_user_add(argv[1], argv[2] if len(argv) > 2 else "")
    if action == "user-del":
        if len(argv) < 2:
            return {"ok": False, "msg": "缺少手机号"}
        return ctl_user_del(argv[1])
    if action == "authed":
        return {"ok": True, "authed": ctl_authed()}
    if action == "logs":
        return ctl_logs(argv[1] if len(argv) > 1 else 120)
    if action == "config-get":
        cfg = dict(DEFAULTS)
        cfg.update(CFG)
        return {"ok": True, "config": cfg}
    if action == "config-set":
        return ctl_config_set(sys.stdin.read() if len(argv) < 2 else argv[1])
    if action == "sms-test":
        if len(argv) < 2:
            return {"ok": False, "msg": "缺少手机号"}
        ok, msg = send_code(normalize_phone(argv[1]), "127.0.0.1")
        return {"ok": ok, "msg": msg}
    if action == "pay-list":
        rows = [
            s for s in _pay_load().values() if isinstance(s, dict)
        ]
        rows.sort(key=lambda x: float(x.get("created", 0)), reverse=True)
        out = [
            {
                "order_id": r.get("order_id", ""),
                "phone": mask_phone(r.get("phone", "")) if r.get("phone") else "",
                "ip": r.get("ip", ""),
                "mode": r.get("mode", ""),
                "amount": r.get("amount", ""),
                "status": r.get("status", ""),
                "time": time.strftime(
                    "%Y-%m-%d %H:%M:%S",
                    time.localtime(float(r.get("created", 0))),
                ),
            }
            for r in rows[:100]
        ]
        return {"ok": True, "orders": out}
    if action == "pay-confirm":
        if len(argv) < 2:
            return {"ok": False, "msg": "缺少订单号"}
        return pay_confirm(argv[1], "paid", by="ctl")
    if action == "pay-fail":
        if len(argv) < 2:
            return {"ok": False, "msg": "缺少订单号"}
        return pay_confirm(argv[1], "failed", by="ctl")
    if action == "restart":
        return ctl_restart()
    return {"ok": False, "msg": "未知操作：%s" % action}


def main():
    global CFG, RUNNING
    os.makedirs(RUN_DIR, exist_ok=True)
    write_pid()
    if os.geteuid() != 0:
        log("错误：需要 root 运行")
        return 1
    ensure_config()
    CFG = load_config()
    if not CFG.get("enabled", True):
        log("config enabled=false，退出")
        return 0
    reg_load()
    if (
        sms_provider(CFG) == "local"
        and not str(CFG.get("sms_local_command") or "").strip()
        and not find_local_sender(CFG)
    ):
        # 后台线程：未安装时自动下载安装 Termux:API 并授权，不阻塞门户启动
        threading.Thread(target=ensure_termux_api, daemon=True).start()
    else:
        ensure_termux_api_keepalive()
    log("portal.py 启动，pid=%d，数据目录=%s" % (os.getpid(), DATA_DIR))

    signal.signal(signal.SIGTERM, _sig_handler)
    signal.signal(signal.SIGINT, _sig_handler)

    cleanup_all()
    poll = max(1, int(CFG.get("poll_interval", 3)))

    while RUNNING:
        try:
            hs = detect_hotspot(CFG)
            if hs:
                changed = (
                    not STATE["active"]
                    or STATE["iface"] != hs["iface"]
                    or STATE["ip"] != hs["ip"]
                )
                if changed:
                    teardown()
                    if setup(hs):
                        STATE.update(
                            active=True,
                            iface=hs["iface"],
                            ip=hs["ip"],
                            prefix=hs["prefix"],
                        )
                else:
                    if not server_alive():
                        log("门户服务线程已退出，重启")
                        stop_server()
                        start_server(hs["ip"])
                    if (
                        not chain_present()
                        or not jump_present(hs["iface"])
                        or (
                            CFG.get("hijack_dns", True)
                            and not dns_dnat_present(hs["iface"])
                        )
                        or (
                            CFG.get("block_until_auth", True)
                            and (
                                not fwd_chain_present()
                                or not fwd_jump_present(hs["iface"])
                            )
                        )
                    ):
                        log("检测到 iptables 规则被清理，重建")
                        port = int(CFG.get("portal_port", 80))
                        if ensure_chain(port):
                            add_jump(hs["iface"])
                            input_allow_on(hs["iface"], port)
                            if CFG.get("hijack_dns", True):
                                dns_dnat_add(hs["iface"], hs["ip"])
                            if CFG.get("block_until_auth", True):
                                if fwd_ensure_chain():
                                    fwd_add_jump(hs["iface"])
                            for aip in list(STATE["authed"]):
                                if ip_in_subnet(aip, hs["ip"], hs["prefix"]):
                                    auth_add(aip)
                                    if CFG.get("block_until_auth", True):
                                        auth_fwd_add(aip)
            else:
                if STATE["active"]:
                    teardown()
            if CFG.get("payment_enabled", False) or _pay_file() and os.path.exists(_pay_file()):
                pay_tick()
        except Exception:  # noqa: BLE001
            log("主循环异常:\n" + traceback.format_exc())

        for _ in range(poll):
            if not RUNNING:
                break
            time.sleep(1)

    teardown()
    cleanup_all()
    try:
        with open(PID_PATH, encoding="utf-8") as f:
            if int((f.read() or "0").strip()) == os.getpid():
                os.unlink(PID_PATH)
    except Exception:  # noqa: BLE001
        pass
    log("portal.py 退出")
    return 0


def status():
    ensure_config()
    cfg = load_config()
    hs = detect_hotspot(cfg)
    print("data_dir:", DATA_DIR)
    print("hotspot:", hs)
    print("auth_mode:", auth_mode(cfg))
    print("require_phone:", bool(cfg.get("require_phone", True)))
    print("sms_provider:", sms_provider(cfg))
    print("sms_configured:", sms_configured(cfg))
    if sms_provider(cfg) == "local":
        print("sms_sender:", find_local_sender(cfg) or "(未找到)")
        print("termux_api:", "已安装" if termux_api_available() else "未安装")
        print("termux_api_auto_install:", bool(cfg.get("termux_api_auto_install", True)))
    rc, out, _ = ipt(["-S", CHAIN])
    print("chain:", out.strip() or "(none)")
    rc, out, _ = ipt(["-S", "PREROUTING"])
    print("jumps:", [l for l in out.splitlines() if CHAIN in l] or "(none)")
    rc, out, _ = ipt_raw(["-S", FWD_CHAIN])
    print("fwd_chain:", out.strip() or "(none)")
    reg_load()
    print("registrations:", len(REG))
    return 0


def show_registrations():
    reg_load()
    if not REG:
        print("暂无注册记录")
        return 0
    for r in sorted(REG.values(), key=lambda x: str(x.get("time", ""))):
        print(
            "%s  %s  %s"
            % (
                r.get("time", "-"),
                mask_phone(r.get("phone", "")),
                r.get("ip", "-"),
            )
        )
    print("共 %d 条（%s）" % (len(REG), reg_file()))
    return 0


def test_sms(phone):
    global CFG
    ensure_config()
    CFG = load_config()
    phone = normalize_phone(phone)
    if not phone_valid(phone):
        print("手机号格式不正确：%s" % phone)
        return 1
    print("provider:", sms_provider(CFG))
    print("configured:", sms_configured(CFG))
    ok, msg = send_code(phone, "127.0.0.1")
    print(("发送成功：" if ok else "发送失败：") + msg)
    return 0 if ok else 1


if __name__ == "__main__":
    if "--ctl" in sys.argv:
        i = sys.argv.index("--ctl")
        try:
            print(json.dumps(ctl_main(sys.argv[i + 1:]), ensure_ascii=False))
        except Exception as e:  # noqa: BLE001
            print(json.dumps({"ok": False, "msg": str(e)}, ensure_ascii=False))
        sys.exit(0)
    if "--status" in sys.argv:
        sys.exit(status())
    if "--registrations" in sys.argv:
        CFG = load_config()
        sys.exit(show_registrations())
    if "--test-sms" in sys.argv:
        i = sys.argv.index("--test-sms")
        if i + 1 >= len(sys.argv):
            print("用法：portal.py --test-sms 13800138000")
            sys.exit(2)
        sys.exit(test_sms(sys.argv[i + 1]))
    if "--cleanup" in sys.argv:
        cleanup_all()
        sys.exit(0)
    sys.exit(main())
