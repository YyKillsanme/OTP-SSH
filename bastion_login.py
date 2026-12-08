# -*- coding: utf-8 -*-
"""
RIS 堡垒机一键登录工具
------------------------------------------------------------
流程：算 TOTP -> 复制会话文件并注入登录脚本 -> 拉起 Xshell -> 脚本等待
     "2nd Password:" 提示符 -> 回填验证码 -> 进入齐治交互终端

设计要点：
1. 原始会话文件只读，不修改；每次运行生成临时副本。
2. 验证码不预先固定，由后台线程按 1 秒粒度刷新写入临时文件，
   脚本在检测到提示符的瞬间读取，规避 30 秒时间窗过期。
3. TOTP 种子用 Windows DPAPI 加密存储，绑定当前用户，拷贝到其它
   账户或机器无法解密。
"""

import base64
import ctypes
import hashlib
import hmac
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from ctypes import wintypes

APP_NAME = "BastionLogin"
# PyInstaller 打包后 __file__ 在临时解包目录，必须用 exe 所在目录定位配置与脚本
if getattr(sys, "frozen", False):
    BASE_DIR = os.path.dirname(os.path.abspath(sys.executable))
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CFG_PATH = os.path.join(BASE_DIR, "config.json")
SCRIPT_PATH = os.path.join(BASE_DIR, "xshell_otp.py")
SCRIPT_VERSION = "v3.1"
# 主程序版本号，构建时同步更新；显示在界面标题栏便于确认实际运行的版本
APP_VERSION = "v3.16"
TMP_DIR = os.path.join(os.environ.get("TEMP", BASE_DIR), APP_NAME)
CODE_FILE = os.path.join(TMP_DIR, "code.txt")
PWD_FILE = os.path.join(TMP_DIR, "pwd.txt")
USED_FILE = os.path.join(TMP_DIR, "used_code.txt")
LOG_PATH = os.path.join(TMP_DIR, "app.log")

DEFAULT_SESSION = os.path.join(
    os.path.expanduser("~"),
    "Documents", "NetSarang Computer", "8", "Xshell", "Sessions", "堡垒机.xsh",
)
DEFAULT_XSHELL = r"E:\Xshell\Xshell.exe"

# 设置界面可选的算法；后三项非 TOTP 标准，仅供诊断反推结果还原
ALGO_CHOICES = ["SHA1", "SHA256", "SHA512", "SHA224", "SHA384", "MD5"]

# 齐治交互终端的二次认证提示符（取自《RIS 堡垒机使用说明》第 4 页终端截图）
PROMPT_2ND = "2nd Password:"

DEFAULT_CFG = {
    "secret_enc": "",
    "secret_portable": "",
    "digits": 6,
    "period": 30,
    "algo": "SHA1",
    "time_offset": 0,
    "auto_ntp": True,
    "session": DEFAULT_SESSION,
    "xshell": DEFAULT_XSHELL,
    "username": "",
    "password_enc": "",
    "web_password_enc": "",
    "web_browser": "auto",
    "ssh_fill_password": False,
    "session_count": 1,
    "log_dir": "",
    "host": "",
    "port": "",
    "expected_ip": "",
    "host_watch": True,
    "web_login": True,
    "auto_account": "",
    "auto_asset": "",
    "auto_asset_pick": "",
    "asset_prompt": "",
    "asset_delay": 0,
    "tcp_keepalive": False,
    "winscp_auto_reconnect": True,
}


# --------------------------------------------------------------------------
# 日志
# --------------------------------------------------------------------------
def ensure_tmp():
    if not os.path.isdir(TMP_DIR):
        os.makedirs(TMP_DIR, exist_ok=True)


def log(msg):
    try:
        directory = effective_log_dir()
        os.makedirs(directory, exist_ok=True)
        with open(os.path.join(directory, "app.log"), "a", encoding="utf-8") as f:
            f.write("[%s] %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg))
    except Exception:
        pass


LOG_DIR_FILE = os.path.join(TMP_DIR, "log_dir.txt")


def effective_log_dir() -> str:
    """日志目录：优先用配置的自定义目录，否则用 %TEMP%\\BastionLogin。"""
    try:
        with open(LOG_DIR_FILE, "r", encoding="utf-8") as f:
            path = f.read().strip()
        if path:
            return path
    except Exception:
        pass
    return TMP_DIR


def set_log_dir(cfg: dict) -> None:
    path = (cfg.get("log_dir") or "").strip()
    try:
        ensure_tmp()
        if path:
            os.makedirs(path, exist_ok=True)
            with open(LOG_DIR_FILE, "w", encoding="utf-8") as f:
                f.write(path)
        elif os.path.isfile(LOG_DIR_FILE):
            os.remove(LOG_DIR_FILE)
    except Exception as exc:
        log("设置日志目录失败: %r" % (exc,))


def log_path() -> str:
    return os.path.join(effective_log_dir(), "app.log")


def ensure_script_file() -> bool:
    """确保登录脚本存在；打包版会从 exe 内置资源释放/升级到 exe 同目录。"""
    need_copy = not os.path.isfile(SCRIPT_PATH)
    if not need_copy:
        try:
            with open(SCRIPT_PATH, "r", encoding="utf-8") as f:
                head = f.read(600)
            if SCRIPT_VERSION not in head:
                if getattr(sys, "frozen", False):
                    try:
                        shutil.copyfile(SCRIPT_PATH, SCRIPT_PATH + ".bak")
                    except Exception:
                        pass
                    need_copy = True
                    log("登录脚本版本过旧，已备份并准备用内置版本覆盖")
                else:
                    log("警告：xshell_otp.py 版本与主程序不一致，建议删除该文件后重新启动自动生成")
        except Exception:
            need_copy = True
    if not need_copy:
        return True

    bundle = getattr(sys, "_MEIPASS", "")
    candidates = []
    if bundle:
        candidates.append(os.path.join(bundle, "xshell_otp.py"))
    candidates.append(os.path.join(BASE_DIR, "xshell_otp.py"))
    for src in candidates:
        if not os.path.isfile(src):
            continue
        if os.path.abspath(src) == os.path.abspath(SCRIPT_PATH):
            continue
        try:
            shutil.copyfile(src, SCRIPT_PATH)
            log("已从内置资源生成登录脚本: %s" % SCRIPT_PATH)
            return True
        except Exception as exc:
            log("生成登录脚本失败: %r" % (exc,))
    return os.path.isfile(SCRIPT_PATH)


# --------------------------------------------------------------------------
# DPAPI 加解密（绑定当前 Windows 用户）
# --------------------------------------------------------------------------
class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


_crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

_crypt32.CryptProtectData.argtypes = [
    ctypes.POINTER(_DATA_BLOB), ctypes.c_wchar_p, ctypes.POINTER(_DATA_BLOB),
    ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DATA_BLOB),
]
_crypt32.CryptProtectData.restype = wintypes.BOOL
_crypt32.CryptUnprotectData.argtypes = [
    ctypes.POINTER(_DATA_BLOB), ctypes.POINTER(ctypes.c_wchar_p),
    ctypes.POINTER(_DATA_BLOB), ctypes.c_void_p, ctypes.c_void_p,
    wintypes.DWORD, ctypes.POINTER(_DATA_BLOB),
]
_crypt32.CryptUnprotectData.restype = wintypes.BOOL
_kernel32.LocalFree.argtypes = [ctypes.c_void_p]
_kernel32.LocalFree.restype = ctypes.c_void_p


def _blob_in(data: bytes):
    buf = ctypes.create_string_buffer(data, len(data))
    blob = _DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    return blob, buf


def dpapi_encrypt(text: str) -> str:
    blob_in, _buf = _blob_in(text.encode("utf-8"))
    blob_out = _DATA_BLOB()
    ok = _crypt32.CryptProtectData(
        ctypes.byref(blob_in), APP_NAME, None, None, None, 0, ctypes.byref(blob_out)
    )
    if not ok:
        raise OSError("CryptProtectData failed: %d" % ctypes.get_last_error())
    try:
        raw = ctypes.string_at(blob_out.pbData, blob_out.cbData)
        return base64.b64encode(raw).decode("ascii")
    finally:
        _kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))


def dpapi_decrypt(b64: str) -> str:
    raw = base64.b64decode(b64)
    blob_in, _buf = _blob_in(raw)
    blob_out = _DATA_BLOB()
    ok = _crypt32.CryptUnprotectData(
        ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)
    )
    if not ok:
        raise OSError("CryptUnprotectData failed: %d" % ctypes.get_last_error())
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData).decode("utf-8")
    finally:
        _kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))


# --------------------------------------------------------------------------
# 可移植加密（ChaCha20 + HMAC-SHA256，纯标准库）
# 目的：DPAPI 只能在本机本账号解密，目录拷到别的机器就会退化成手动模式。
# 因此种子同时存一份可移植副本，任何机器都能自动取用。
# 注意：密钥由源码内置材料派生，只能防止配置文件被直接看穿，不能抗逆向。
# --------------------------------------------------------------------------
_PORTABLE_SALT = b"BastionLogin/portable/v1"
_PORTABLE_PASS = b"RIS-bastion-login"


def _portable_keys():
    master = hashlib.pbkdf2_hmac("sha256", _PORTABLE_PASS, _PORTABLE_SALT, 120000, 32)
    enc_key = hmac.new(master, b"stream", hashlib.sha256).digest()
    mac_key = hmac.new(master, b"mac", hashlib.sha256).digest()
    return enc_key, mac_key


def _rotl32(value: int, bits: int) -> int:
    return ((value << bits) & 0xFFFFFFFF) | (value >> (32 - bits))


def _chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    state = (
        list(struct.unpack("<4I", b"expand 32-byte k"))
        + list(struct.unpack("<8I", key))
        + [counter]
        + list(struct.unpack("<3I", nonce))
    )
    work = state[:]

    def quarter(a, b, c, d):
        work[a] = (work[a] + work[b]) & 0xFFFFFFFF
        work[d] = _rotl32(work[d] ^ work[a], 16)
        work[c] = (work[c] + work[d]) & 0xFFFFFFFF
        work[b] = _rotl32(work[b] ^ work[c], 12)
        work[a] = (work[a] + work[b]) & 0xFFFFFFFF
        work[d] = _rotl32(work[d] ^ work[a], 8)
        work[c] = (work[c] + work[d]) & 0xFFFFFFFF
        work[b] = _rotl32(work[b] ^ work[c], 7)

    for _ in range(10):
        quarter(0, 4, 8, 12)
        quarter(1, 5, 9, 13)
        quarter(2, 6, 10, 14)
        quarter(3, 7, 11, 15)
        quarter(0, 5, 10, 15)
        quarter(1, 6, 11, 12)
        quarter(2, 7, 8, 13)
        quarter(3, 4, 9, 14)

    return struct.pack("<16I", *[(work[i] + state[i]) & 0xFFFFFFFF for i in range(16)])


def _chacha20_xor(key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray()
    for index in range(0, len(data), 64):
        block = _chacha20_block(key, index // 64, nonce)
        out.extend(a ^ b for a, b in zip(data[index:index + 64], block))
    return bytes(out)


def portable_encrypt(text: str) -> str:
    enc_key, mac_key = _portable_keys()
    nonce = os.urandom(12)
    body = _chacha20_xor(enc_key, nonce, text.encode("utf-8"))
    tag = hmac.new(mac_key, nonce + body, hashlib.sha256).digest()
    return "P1:" + base64.b64encode(nonce + body + tag).decode("ascii")


def portable_decrypt(blob: str) -> str:
    if not blob.startswith("P1:"):
        raise ValueError("不支持的可移植密钥格式")
    raw = base64.b64decode(blob[3:])
    if len(raw) < 12 + 32:
        raise ValueError("可移植密钥长度异常")
    nonce, body, tag = raw[:12], raw[12:-32], raw[-32:]
    enc_key, mac_key = _portable_keys()
    if not hmac.compare_digest(tag, hmac.new(mac_key, nonce + body, hashlib.sha256).digest()):
        raise ValueError("可移植密钥校验失败（文件被截断或篡改）")
    return _chacha20_xor(enc_key, nonce, body).decode("utf-8")


# --------------------------------------------------------------------------
# TOTP（RFC 6238）
# --------------------------------------------------------------------------
def b32decode(secret: str) -> bytes:
    s = "".join(secret.split()).replace("-", "").upper().rstrip("=")
    pad = (-len(s)) % 8
    return base64.b32decode(s + "=" * pad, casefold=True)


def parse_otpauth_uri(uri: str) -> dict:
    """解析 otpauth:// 链接，取回密钥与全部参数。

    二维码内容形如：
    otpauth://totp/RIS:h_user?secret=BASE32&issuer=RIS&algorithm=SHA1&digits=6&period=30
    """
    from urllib.parse import parse_qs, unquote, urlparse

    text = uri.strip()
    u = urlparse(text)
    if u.scheme.lower() != "otpauth":
        raise ValueError("不是 otpauth:// 链接")
    kind = (u.netloc or "").lower()
    if kind not in ("totp", "hotp"):
        raise ValueError("无法识别的令牌类型：%s" % kind)
    q = parse_qs(u.query)
    secret = (q.get("secret") or [""])[0].strip()
    if not secret:
        raise ValueError("链接中缺少 secret 参数")
    return {
        "type": kind,
        "label": unquote((u.path or "").lstrip("/")),
        "secret": secret,
        "digits": int((q.get("digits") or ["6"])[0]),
        "period": int((q.get("period") or ["30"])[0]),
        "algo": (q.get("algorithm") or ["SHA1"])[0].upper(),
        "counter": int((q.get("counter") or ["0"])[0]),
    }


def totp(secret: str, digits: int = 6, period: int = 30, algo: str = "SHA1", offset: int = 0) -> str:
    key = b32decode(secret)
    counter = int((time.time() + offset) // period)
    digest = hmac.new(key, struct.pack(">Q", counter), getattr(hashlib, algo.lower())).digest()
    # 摘要短于 20 字节时收敛偏移，避免越界（SHA 系列不受影响）
    off = (digest[-1] & 0x0F) % max(1, len(digest) - 3)
    code = (
        (digest[off] & 0x7F) << 24
        | (digest[off + 1] & 0xFF) << 16
        | (digest[off + 2] & 0xFF) << 8
        | (digest[off + 3] & 0xFF)
    )
    return str(code % (10 ** digits)).zfill(digits)


def totp_remaining(period: int = 30, offset: int = 0) -> int:
    return period - int((time.time() + offset) % period)


# --------------------------------------------------------------------------
# 网络校时（让算码不依赖本机时钟：域控时间不准时本机时间会被周期拉回）
# --------------------------------------------------------------------------
NTP_SERVERS = ["ntp.aliyun.com", "cn.pool.ntp.org", "time.windows.com"]
_NTP = {"ts": 0.0, "skew": None, "lock": threading.Lock()}


def _query_ntp(host: str, timeout: float) -> float:
    import socket

    pkt = b"\x1b" + 47 * b"\0"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        t0 = time.time()
        s.sendto(pkt, (host, 123))
        data, _ = s.recvfrom(1024)
        t3 = time.time()
    finally:
        s.close()
    if len(data) < 48:
        raise ValueError("short ntp reply")
    ints, frac = struct.unpack("!II", data[40:48])
    remote = ints - 2208988800 + frac / 2 ** 32
    return remote - (t0 + t3) / 2.0


def refresh_ntp_skew(timeout: float = 1.2):
    vals = []
    for h in NTP_SERVERS:
        try:
            vals.append(_query_ntp(h, timeout))
        except Exception:
            pass
    skew = None
    if vals:
        vals.sort()
        skew = vals[len(vals) // 2]
    with _NTP["lock"]:
        _NTP["skew"] = skew
        _NTP["ts"] = time.time()
    return skew


def start_ntp_refresher(interval: int = 120):
    def loop():
        while True:
            try:
                refresh_ntp_skew()
            except Exception:
                pass
            time.sleep(interval)

    threading.Thread(target=loop, daemon=True).start()


def current_offset(cfg: dict) -> int:
    """优先使用网络校时偏差；NTP 不可达时回退到配置的静态补偿值。

    缓存为空时先同步测一次：网页登录是独立进程，若不测就会用 0 偏移，
    与本机实际偏差不一致，导致两端算出的验证码对不上。
    """
    base = int(cfg.get("time_offset", 0) or 0)
    if cfg.get("auto_ntp", True):
        with _NTP["lock"]:
            skew = _NTP["skew"]
        if skew is None:
            skew = refresh_ntp_skew()
        if skew is not None:
            return int(round(skew))
    return base


# --------------------------------------------------------------------------
# 配置
# --------------------------------------------------------------------------
def load_config() -> dict:
    cfg = dict(DEFAULT_CFG)
    if os.path.isfile(CFG_PATH):
        try:
            with open(CFG_PATH, "r", encoding="utf-8") as f:
                cfg.update(json.load(f))
        except Exception as exc:
            log("配置读取失败: %r" % (exc,))
    return cfg


def save_config(cfg: dict) -> None:
    with open(CFG_PATH, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    _SECRET_CACHE["token"] = None
    _SECRET_CACHE["value"] = ""


_SECRET_CACHE = {"token": None, "value": ""}


def get_secret(cfg: dict) -> str:
    """取种子：先试本机 DPAPI，失败再试可移植副本（换机器/换账号后可自动使用）。"""
    enc = (cfg.get("secret_enc") or "").strip()
    portable = (cfg.get("secret_portable") or "").strip()
    token = enc + "|" + portable
    if _SECRET_CACHE["token"] == token:
        return _SECRET_CACHE["value"]

    value = ""
    if enc:
        try:
            value = dpapi_decrypt(enc)
        except Exception as exc:
            log("DPAPI 解密失败（跨机器/跨账号属正常），改用可移植密钥: %r" % (exc,))
    if not value and portable:
        try:
            value = portable_decrypt(portable)
        except Exception as exc:
            log("可移植密钥解密失败: %r" % (exc,))

    _SECRET_CACHE["token"] = token
    _SECRET_CACHE["value"] = value
    return value


def get_password(cfg: dict) -> str:
    """SSH 登录口令：填了就由登录脚本回填，留空沿用 Xshell 会话里的口令。"""
    enc = (cfg.get("password_enc") or "").strip()
    if not enc:
        return ""
    try:
        return dpapi_decrypt(enc)
    except Exception as exc:
        log("登录口令解密失败: %r" % (exc,))
        return ""


def get_web_password(cfg: dict) -> str:
    """网页端口令；未单独配置时复用 SSH 登录口令。"""
    enc = (cfg.get("web_password_enc") or "").strip()
    if enc:
        try:
            return dpapi_decrypt(enc)
        except Exception as exc:
            log("网页口令解密失败: %r" % (exc,))
            return ""
    return get_password(cfg)


def sync_secret_blobs(cfg: dict) -> bool:
    """把已能取到的种子补齐为「DPAPI + 可移植」双形态，返回配置是否有变化。

    跨机器打开时 DPAPI 段一定解不开，这里会用本机 DPAPI 重新封装一份，
    让该机器下次启动不再走回退分支。
    """
    secret = get_secret(cfg)
    if not secret:
        return False
    changed = False
    enc = (cfg.get("secret_enc") or "").strip()
    enc_ok = False
    if enc:
        try:
            enc_ok = dpapi_decrypt(enc) == secret
        except Exception:
            enc_ok = False
    if not enc_ok:
        try:
            cfg["secret_enc"] = dpapi_encrypt(secret)
            changed = True
        except Exception as exc:
            log("补写 DPAPI 种子失败: %r" % (exc,))
    if not (cfg.get("secret_portable") or "").strip():
        cfg["secret_portable"] = portable_encrypt(secret)
        changed = True
    return changed


# --------------------------------------------------------------------------
# 路径自动探测（跨机器拷贝后无需手改配置）
# --------------------------------------------------------------------------
def _documents_dir() -> str:
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
        ) as key:
            value, _ = winreg.QueryValueEx(key, "Personal")
        return os.path.expandvars(value)
    except Exception:
        return os.path.join(os.path.expanduser("~"), "Documents")


def detect_browsers() -> dict:
    """检测可用的浏览器内核：系统 Edge、Chrome、Playwright 自带 Chromium。"""
    found = {"msedge": False, "chrome": False, "chromium": False}
    edge_paths = [
        os.path.join(os.environ.get("ProgramFiles(x86)", ""), "Microsoft", "Edge", "Application", "msedge.exe"),
        os.path.join(os.environ.get("ProgramFiles", ""), "Microsoft", "Edge", "Application", "msedge.exe"),
        os.path.join(os.environ.get("LOCALAPPDATA", ""), "Microsoft", "Edge", "Application", "msedge.exe"),
    ]
    for path in edge_paths:
        if path and os.path.isfile(path):
            found["msedge"] = True
            break
    chrome_paths = [
        os.path.join(os.environ.get("ProgramFiles", ""), "Google", "Chrome", "Application", "chrome.exe"),
        os.path.join(os.environ.get("ProgramFiles(x86)", ""), "Google", "Chrome", "Application", "chrome.exe"),
        os.path.join(os.environ.get("LOCALAPPDATA", ""), "Google", "Chrome", "Application", "chrome.exe"),
    ]
    for path in chrome_paths:
        if path and os.path.isfile(path):
            found["chrome"] = True
            break
    try:
        base = os.path.join(os.environ.get("LOCALAPPDATA", ""), "ms-playwright")
        if os.path.isdir(base):
            for name in os.listdir(base):
                if name.lower().startswith("chromium-"):
                    found["chromium"] = True
                    break
    except Exception:
        pass
    return found


def install_chromium() -> None:
    """启动独立控制台下载 Playwright 自带 Chromium（无需安装 Edge/Chrome）。"""
    try:
        if getattr(sys, "frozen", False):
            from playwright._impl._driver import compute_driver_executable, get_driver_env

            driver, cli = compute_driver_executable()
            cmd = [str(driver), str(cli), "install", "chromium"]
            env = get_driver_env()
        else:
            cmd = [sys.executable, "-m", "playwright", "install", "chromium"]
            env = None
        subprocess.Popen(
            cmd, env=env,
            creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0),
        )
    except Exception as exc:
        log("启动 Chromium 下载失败: %r" % (exc,))


def _session_rank(path: str):
    low = os.path.basename(path).lower()
    hit = 0 if ("堡垒" in low or "bastion" in low or "ris" in low) else 1
    return (hit, low)


def find_session(preferred: str = "") -> str:
    """定位 Xshell 会话文件：优先配置值，其次在 NetSarang Sessions 目录里搜索。"""
    cands = []
    if preferred:
        cands.append(preferred)
    roots = [
        _documents_dir(),
        os.path.join(os.path.expanduser("~"), "Documents"),
        os.path.join(os.path.expanduser("~"), "OneDrive", "Documents"),
    ]
    seen = set()
    for root in roots:
        if not root or root.lower() in seen:
            continue
        seen.add(root.lower())
        base = os.path.join(root, "NetSarang Computer")
        if not os.path.isdir(base):
            continue
        try:
            versions = sorted(os.listdir(base), reverse=True)
        except Exception:
            continue
        for ver in versions:
            sess_dir = os.path.join(base, ver, "Xshell", "Sessions")
            if not os.path.isdir(sess_dir):
                continue
            try:
                for name in os.listdir(sess_dir):
                    if name.lower().endswith(".xsh"):
                        cands.append(os.path.join(sess_dir, name))
            except Exception:
                pass

    # 部分安装把会话放在 %APPDATA%\NetSarang\Xshell\Sessions
    extra_dir = os.path.join(os.environ.get("APPDATA", ""), "NetSarang", "Xshell", "Sessions")
    if os.path.isdir(extra_dir):
        try:
            for name in os.listdir(extra_dir):
                if name.lower().endswith(".xsh"):
                    cands.append(os.path.join(extra_dir, name))
        except Exception:
            pass

    existing = [cand for cand in cands if cand and os.path.isfile(cand)]
    if not existing:
        return ""
    if preferred and os.path.isfile(preferred):
        return preferred
    return sorted(existing, key=_session_rank)[0]


def find_xshell(preferred: str = "") -> str:
    """定位 Xshell.exe：配置值 -> 注册表 -> Program Files -> PATH。"""
    cands = []
    if preferred:
        cands.append(preferred)

    try:
        import winreg
    except Exception:
        winreg = None
    if winreg is not None:
        for hive, base in (
            (winreg.HKEY_CURRENT_USER, r"Software\NetSarang\Xshell"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\NetSarang\Xshell"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\NetSarang\Xshell"),
        ):
            try:
                with winreg.OpenKey(hive, base) as key:
                    count = winreg.QueryInfoKey(key)[0]
                    for i in range(count):
                        try:
                            ver = winreg.EnumKey(key, i)
                            with winreg.OpenKey(key, ver) as sub:
                                for name in ("InstallPath", "Install Dir", "Path"):
                                    try:
                                        value, _ = winreg.QueryValueEx(sub, name)
                                    except OSError:
                                        continue
                                    if isinstance(value, str) and value.strip():
                                        cands.append(os.path.join(value, "Xshell.exe"))
                        except OSError:
                            continue
            except OSError:
                pass

    for env in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        root = os.environ.get(env)
        if not root:
            continue
        base = os.path.join(root, "NetSarang")
        if not os.path.isdir(base):
            continue
        try:
            names = sorted(os.listdir(base), reverse=True)
        except Exception:
            continue
        for name in names:
            cands.append(os.path.join(base, name, "Xshell.exe"))

    try:
        probe = subprocess.run(
            ["where", "Xshell.exe"], capture_output=True, encoding="gbk",
            errors="replace", timeout=5,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        cands.extend(line.strip() for line in (probe.stdout or "").splitlines() if line.strip())
    except Exception:
        pass

    for cand in cands:
        if cand and os.path.isfile(cand):
            return cand
    return ""


# --------------------------------------------------------------------------
# 会话文件注入
# --------------------------------------------------------------------------
AUTH_SECTION = "[CONNECTION:AUTHENTICATION]"
KEEPALIVE_SECTION = "[CONNECTION:KEEPALIVE]"


def _decode_session(raw: bytes):
    """返回 (文本, 编码, BOM)。写回时必须保持原编码，否则 Xshell 会读坏会话。"""
    if raw[:2] == b"\xff\xfe":
        return raw[2:].decode("utf-16-le", "replace"), "utf-16-le", b"\xff\xfe"
    if raw[:3] == b"\xef\xbb\xbf":
        return raw[3:].decode("utf-8", "replace"), "utf-8", b"\xef\xbb\xbf"
    try:
        return raw.decode("utf-8"), "utf-8", b""
    except UnicodeDecodeError:
        return raw.decode("utf-16-le", "replace"), "utf-16-le", b""


def read_session_fields(path: str) -> dict:
    """读取会话文件里的主机/端口/账号，供界面回显与注入校验。"""
    fields = {"Host": "", "Port": "", "UserName": "", "Protocol": ""}
    if not path or not os.path.isfile(path):
        return fields
    try:
        with open(path, "rb") as f:
            text, _codec, _bom = _decode_session(f.read())
    except Exception as exc:
        log("读取会话字段失败: %r" % (exc,))
        return fields
    section = ""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped.upper()
            continue
        if "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        key, value = key.strip(), value.strip()
        if section == "[CONNECTION]" and key in ("Host", "Port", "Protocol"):
            fields[key] = value
        elif section == AUTH_SECTION and key == "UserName":
            fields["UserName"] = value
    return fields


def read_session_account(path: str) -> str:
    """从会话文件 [CONNECTION:AUTHENTICATION] 段读取 UserName，读不到返回空串。"""
    return read_session_fields(path).get("UserName", "")


def patch_session(src: str, dst: str, script: str, cfg: dict) -> None:
    """复制会话文件并注入登录脚本字段，原文件不做任何改动。

    - 已有键就地覆盖，缺失键补写，小节缺失整段追加，避免哑失败；
    - 配置了主机/端口/账号时一并覆盖；
    - 配置了自定义口令时清空会话里的 Password，改由登录脚本回填。
    """
    with open(src, "rb") as f:
        text, codec, bom = _decode_session(f.read())

    user = (cfg.get("username") or "").strip()
    host = (cfg.get("host") or "").strip()
    port = str(cfg.get("port") or "").strip()
    use_custom_pwd = bool(get_password(cfg)) and bool(cfg.get("ssh_fill_password"))
    keepalive_needed = bool(cfg.get("tcp_keepalive"))

    auth_values = {
        "useinitscript": "UseInitScript=1",
        "scriptpath": "ScriptPath=" + script,
        "scriptparam": "ScriptParam=",
        "useexpectsend": "UseExpectSend=0",
    }

    lines = text.splitlines()
    existing = {}
    section = ""
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped.upper()
            existing.setdefault(section, set())
            continue
        if "=" in stripped and section:
            existing.setdefault(section, set()).add(stripped.split("=", 1)[0].strip())

    def missing(section_name):
        keys = []
        lower = {k.lower() for k in existing.get(section_name, set())}
        if section_name == "[CONNECTION]":
            if host and "host" not in lower:
                keys.append("Host=" + host)
            if port and "port" not in lower:
                keys.append("Port=" + port)
        elif section_name == AUTH_SECTION:
            for key, value in auth_values.items():
                if key not in lower:
                    keys.append(value)
            if user and "username" not in lower:
                keys.append("UserName=" + user)
            if use_custom_pwd and "password" not in lower:
                keys.append("Password=")
        elif section_name == KEEPALIVE_SECTION and keepalive_needed:
            if "tcpkeepalive" not in lower:
                keys.append("TCPKeepAlive=1")
        return keys

    out = []
    section = ""
    seen_sections = set()
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped.upper()
            seen_sections.add(section)
            out.append(line)
            out.extend(missing(section))
            continue

        key = stripped.split("=", 1)[0].strip() if "=" in stripped else ""
        key_low = key.lower()

        if section == "[CONNECTION]":
            if key_low == "host" and host:
                out.append("Host=" + host)
                continue
            if key_low == "port" and port:
                out.append("Port=" + port)
                continue

        if section == AUTH_SECTION:
            if key_low in auth_values:
                out.append(auth_values[key_low])
                continue
            if key_low == "username" and user:
                out.append("UserName=" + user)
                continue
            if key_low == "password":
                out.append("Password=" if use_custom_pwd else line)
                continue

        if section == KEEPALIVE_SECTION and key_low == "tcpkeepalive" and keepalive_needed:
            out.append("TCPKeepAlive=1")
            continue

        out.append(line)

    for section_name in ("[CONNECTION]", AUTH_SECTION):
        if section_name in seen_sections:
            continue
        keys = missing(section_name)
        if keys:
            out.append(section_name)
            out.extend(keys)
    if keepalive_needed and KEEPALIVE_SECTION not in seen_sections:
        out.append(KEEPALIVE_SECTION)
        out.append("TCPKeepAlive=1")

    body = "\r\n".join(out)
    with open(dst, "wb") as f:
        f.write(bom + body.encode(codec))


# --------------------------------------------------------------------------
# 验证码刷新线程
# --------------------------------------------------------------------------
class CodeFeeder(threading.Thread):
    """按秒刷新有效验证码，供 Xshell 脚本在提示符出现瞬间读取。"""

    def __init__(self, cfg: dict, duration: int = 300):
        super().__init__(daemon=True)
        self.cfg = cfg
        self.duration = duration
        self._stop = threading.Event()

    def stop(self):
        self._stop.set()

    def run(self):
        ensure_tmp()
        deadline = time.time() + self.duration
        last_offset = None
        while time.time() < deadline and not self._stop.is_set():
            try:
                secret = get_secret(self.cfg)
                if not secret:
                    return
                # 每轮重算：NTP 偏差在登录过程中被刷新时能立即生效
                offset = current_offset(self.cfg)
                if offset != last_offset:
                    log("验证码时钟补偿 %+d 秒" % offset)
                    last_offset = offset
                digits = int(self.cfg.get("digits", 6))
                period = int(self.cfg.get("period", 30))
                algo = self.cfg.get("algo", "SHA1")
                code = totp(secret, digits, period, algo, offset)
                expires = (int((time.time() + offset) // period) + 1) * period - offset
                with open(CODE_FILE, "w", encoding="utf-8") as f:
                    f.write("%s|%d" % (code, expires))
            except Exception as exc:
                log("验证码刷新异常: %r" % (exc,))
            time.sleep(1.0)


# --------------------------------------------------------------------------
# 启动流程
# --------------------------------------------------------------------------
def clean_code_file():
    try:
        if os.path.isfile(CODE_FILE):
            os.remove(CODE_FILE)
    except Exception:
        pass


def write_code_file(code: str, ttl: int = 240) -> None:
    """写入一次性验证码，有效期 ttl 秒（手动模式使用）。"""
    ensure_tmp()
    with open(CODE_FILE, "w", encoding="utf-8") as f:
        f.write("%s|%d" % (code, int(time.time()) + ttl))


ACCOUNT_FILE = os.path.join(TMP_DIR, "account.txt")
ASSET_FILE = os.path.join(TMP_DIR, "asset.txt")
ASSET_PICK_FILE = os.path.join(TMP_DIR, "asset_pick.txt")
ASSET_PROMPT_FILE = os.path.join(TMP_DIR, "asset_prompt.txt")
ASSET_DELAY_FILE = os.path.join(TMP_DIR, "asset_delay.txt")
SESSION_HINT_FILE = os.path.join(TMP_DIR, "session_hint.txt")
STATUS_FILE = os.path.join(TMP_DIR, "status.txt")
_FEEDERS = []


def _write_or_remove(path: str, value: str) -> None:
    try:
        if value:
            with open(path, "w", encoding="utf-8") as f:
                f.write(value)
        elif os.path.isfile(path):
            os.remove(path)
    except Exception as exc:
        log("写入 %s 失败: %r" % (os.path.basename(path), exc))


def write_auto_inputs(cfg: dict, src: str = "") -> None:
    """把资产自动化配置落成脚本可读的文件；留空则清除，避免上次残留。"""
    # 帐号选择步骤当前流程用不到，清掉历史残留，避免脚本误发
    _write_or_remove(ACCOUNT_FILE, "")
    _write_or_remove(ASSET_FILE, str(cfg.get("auto_asset", "") or "").strip())
    _write_or_remove(ASSET_PICK_FILE, str(cfg.get("auto_asset_pick", "") or "").strip())
    _write_or_remove(ASSET_PROMPT_FILE, str(cfg.get("asset_prompt", "") or "").strip())
    delay = cfg.get("asset_delay", 0) or 0
    try:
        delay = int(delay)
    except Exception:
        delay = 0
    _write_or_remove(ASSET_DELAY_FILE, str(delay) if delay > 0 else "")
    hint = os.path.splitext(os.path.basename(src))[0] if src else ""
    _write_or_remove(SESSION_HINT_FILE, hint)


def clean_status_file() -> None:
    for name in ["status.txt"] + ["status_%d.txt" % i for i in range(1, 5)]:
        try:
            path = os.path.join(TMP_DIR, name)
            if os.path.isfile(path):
                os.remove(path)
        except Exception:
            pass


def read_status():
    """读取单会话状态文件（兼容旧调用）。"""
    try:
        with open(STATUS_FILE, "r", encoding="utf-8") as f:
            ts, state, detail = f.read().strip().split("|", 2)
        return int(ts), state, detail
    except Exception:
        return 0, "", ""


def read_statuses(count: int = 4):
    """读取每个会话各自的状态文件，避免多会话互相覆盖。"""
    result = []
    for index in range(1, count + 1):
        path = os.path.join(TMP_DIR, "status_%d.txt" % index)
        try:
            with open(path, "r", encoding="utf-8") as f:
                ts, state, detail = f.read().strip().split("|", 2)
            result.append((int(ts), state, detail))
        except Exception:
            result.append((0, "", ""))
    return result


def stop_feeders() -> None:
    for feeder in list(_FEEDERS):
        feeder.stop()
    _FEEDERS[:] = []


def _iter_processes():
    """逐个产出 (pid, 进程名, 命令行)。

    wmic 在 Windows 11 24H2 起默认不安装，拿不到数据时回退到 PowerShell。
    解析交给 csv 模块，避免命令行里的逗号打乱字段。
    """
    import csv
    import io

    no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    text = ""
    try:
        out = subprocess.run(
            ["wmic", "process", "get", "Node,ProcessId,Name,CommandLine", "/format:csv"],
            capture_output=True, encoding="gbk", errors="replace", timeout=15,
            creationflags=no_window,
        )
        text = (out.stdout or "").strip()
    except Exception:
        text = ""

    rows = []
    source = ""
    if text and "CommandLine" in text:
        rows = list(csv.reader(io.StringIO(text)))
        source = "wmic"
    else:
        try:
            script = ("Get-CimInstance Win32_Process | "
                      "Select-Object ProcessId,Name,CommandLine | ConvertTo-Csv -NoTypeInformation")
            out = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                capture_output=True, encoding="gbk", errors="replace", timeout=25,
                creationflags=no_window,
            )
            rows = list(csv.reader(io.StringIO(out.stdout or "")))
            source = "powershell"
        except Exception as exc:
            log("枚举进程失败: %r" % (exc,))
            return

    header = None
    for row in rows:
        if not row:
            continue
        cells = [c.strip() for c in row]
        if header is None:
            header = [c.lower() for c in cells]
            if "processid" not in header:
                header = None
            continue
        record = dict(zip(header, cells))
        pid = (record.get("processid") or "").strip()
        if pid.isdigit():
            yield pid, (record.get("name") or ""), (record.get("commandline") or "")
    log("进程枚举来源: %s（%d 行）" % (source, len(rows)))


# 只清理本工具自己拉起的进程：按进程名判定，避免把"命令行里提到 web_login.py"
# 的其它进程（编辑器、终端、grep 等）误认为网页登录而杀掉。
WEB_PROFILE_MARK = "bastionlogin"


def _is_our_web_login(name: str, cmdline: str) -> bool:
    name = (name or "").lower()
    low = (cmdline or "").lower()
    if name in ("python.exe", "pythonw.exe", "py.exe", "pyw.exe"):
        return "web_login.py" in low
    if name in ("bastionlogin.exe", "bastionlogin"):
        return "--web-login" in low
    if name in ("msedge.exe", "chrome.exe", "chromium.exe"):
        return "browser_profile" in low and WEB_PROFILE_MARK in low
    return False


# 自己启动的子进程 PID，主程序退出时统一收拾
_SPAWNED_CHILDREN = []


def spawn_child(cmd, **kwargs):
    """启动子进程并登记 PID。

    PyInstaller onefile 的子进程会复用主进程解压出的 _MEI 目录，子进程若在主程序
    退出后仍存活，该目录就删不掉，退出时会弹「Failed to remove temporary directory」，
    同时留下上百 MB 的临时文件。
    """
    proc = subprocess.Popen(cmd, **kwargs)
    _SPAWNED_CHILDREN.append(proc.pid)
    return proc


def kill_spawned_children() -> int:
    """终止自己启动的全部子进程，返回处理数量。"""
    killed = 0
    for pid in list(_SPAWNED_CHILDREN):
        try:
            subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"],
                           capture_output=True,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            killed += 1
        except Exception as exc:
            log("结束子进程 %s 失败: %r" % (pid, exc))
    _SPAWNED_CHILDREN.clear()
    return killed


def stop_web_login() -> int:
    """结束旧的网页登录进程及其浏览器子进程，避免旧窗口残留。"""
    stopped = 0
    try:
        for pid, name, cmdline in _iter_processes():
            if not _is_our_web_login(name, cmdline):
                continue
            result = subprocess.run(
                ["taskkill", "/PID", pid, "/T", "/F"],
                capture_output=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if result.returncode == 0:
                stopped += 1
    except Exception as exc:
        log("停止旧网页登录进程失败: %r" % (exc,))
    return stopped


def start_web_login(cfg: dict) -> str:
    """单独拉起网页门户登录，不依赖 Xshell。"""
    if not (cfg.get("host") or "").strip():
        return "未配置堡垒机主机地址，请先在「设置 → 登录」里填写（如 ris.example.com）"
    ok, _ips, detail = check_host_resolution(cfg)
    if not ok:
        log("网页登录前地址检查未通过：%s" % detail.replace("\n", " "))
        return detail
    frozen = getattr(sys, "frozen", False)
    web_script = os.path.join(BASE_DIR, "web_login.py")
    if not frozen:
        if not os.path.isfile(web_script):
            return "网页登录脚本缺失：%s" % web_script
        try:
            import importlib.util

            if importlib.util.find_spec("playwright") is None:
                return "未安装 playwright，请执行：python -m pip install playwright"
        except Exception:
            pass
    if not get_web_password(cfg):
        log("网页口令未配置，将只预填账号")

    ensure_tmp()
    stopped = stop_web_login()
    if stopped:
        log("已停止 %d 个旧网页登录进程" % stopped)
    try:
        if frozen:
            cmd = [sys.executable, "--web-login"]
        else:
            cmd = [sys.executable, web_script]
        spawn_child(cmd, close_fds=True)
        log("已拉起网页登录进程")
        extra = "（已重启旧窗口）" if stopped else ""
        return "已拉起网页登录%s，浏览器窗口稍后出现；日志：%s" % (
            extra, os.path.join(effective_log_dir(), "web.log"))
    except Exception as exc:
        log("拉起网页登录失败: %r" % (exc,))
        return "拉起网页登录失败：%s" % exc


# --------------------------------------------------------------------------
# 堡垒机地址解析预检
#
# 开 VPN 或切换网络时系统 DNS 会被临时接管，域名可能间歇解析到错误地址
# （实测 ris.testplus.cn 三次里有一次变成 28.0.0.56，TTL 只有 1 秒）。
# 已建立的 TCP 连接不受影响，所以浏览、下载都正常；但 WinSCP 上传/保存会
# 另起连接并重新解析，一踩到坏地址就报「服务器异常关闭网络连接」。
# 这里在拉会话前先解析校对，异常时清 DNS 缓存重试，仍不对就提示用户。
# --------------------------------------------------------------------------
_IPV4_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")


def _ip_is_private(ip: str) -> bool:
    """判断是否为内网或回环地址（堡垒机基本都部署在内网）。"""
    m = _IPV4_RE.match((ip or "").strip())
    if not m:
        return False
    a, b = int(m.group(1)), int(m.group(2))
    if a in (10, 127):
        return True
    if a == 192 and b == 168:
        return True
    if a == 172 and 16 <= b <= 31:
        return True
    # 169.254.x.x 是链路本地地址，同样属于内网范畴
    if a == 169 and b == 254:
        return True
    return False


def split_ip_list(text) -> list:
    """把「10.1.1.1, 10.1.1.2」这类文本拆成列表。"""
    if isinstance(text, (list, tuple)):
        return [str(x).strip() for x in text if str(x).strip()]
    return [x for x in re.split(r"[,;\s]+", str(text or "").strip()) if x]


def _ip_to_int(ip: str):
    m = _IPV4_RE.match((ip or "").strip())
    if not m:
        return None
    a, b, c, d = (int(m.group(i)) for i in range(1, 5))
    if max(a, b, c, d) > 255:
        return None
    return (a << 24) | (b << 16) | (c << 8) | d


def same_subnet(ip1: str, ip2: str, prefix: int) -> bool:
    """判断两个 IPv4 地址是否在同一网段。"""
    n1, n2 = _ip_to_int(ip1), _ip_to_int(ip2)
    if n1 is None or n2 is None or not (0 <= prefix <= 32):
        return False
    mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF if prefix else 0
    return (n1 & mask) == (n2 & mask)


def local_networks() -> list:
    """枚举本机 IPv4 网卡，返回 [(ip, prefix_len, 网卡名)]。

    用于判断堡垒机解析结果是否落在本机可达的网段里——比只看「是不是
    RFC1918 地址」准得多：VPN 常常会下发 10.8.x.x 这类内网段，
    此时域名被解析到 VPN 侧地址同样属于异常，光看地址类型分辨不出来。
    """
    script = (
        "Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
        "Where-Object { $_.IPAddress -ne '127.0.0.1' } | "
        "Select-Object IPAddress,PrefixLength,InterfaceAlias | ConvertTo-Csv -NoTypeInformation"
    )
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, encoding="gbk", errors="replace", timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        text = (out.stdout or "").strip()
    except Exception as exc:
        log("枚举本机网卡失败: %r" % (exc,))
        return []

    import csv
    import io

    rows = list(csv.reader(io.StringIO(text)))
    networks = []
    header = None
    for row in rows:
        if not row:
            continue
        cells = [c.strip().strip('"') for c in row]
        if header is None:
            header = [c.lower() for c in cells]
            if "ipaddress" not in header:
                header = None
            continue
        rec = dict(zip(header, cells))
        ip = rec.get("ipaddress") or ""
        if not _IPV4_RE.match(ip):
            continue
        try:
            prefix = int(rec.get("prefixlength") or 0)
        except Exception:
            prefix = 0
        networks.append((ip, prefix, rec.get("interfacealias") or ""))
    return networks


def describe_local_networks() -> str:
    """把本机网卡整理成一行可读文本。"""
    nets = local_networks()
    if not nets:
        return "本机网络：未取到"
    parts = []
    for ip, prefix, alias in nets[:4]:
        tag = (" / " + alias) if alias else ""
        parts.append("%s/%d%s" % (ip, prefix, tag))
    return "本机网络：" + "；".join(parts)


def local_dns_servers() -> list:
    """取本机 IPv4 DNS 服务器地址，用于判断解析结果的可信度。"""
    script = (
        "Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
        "Where-Object { $_.ServerAddresses.Count -gt 0 } | "
        "ForEach-Object { $_.ServerAddresses -join ',' } | Select-Object -Unique"
    )
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, encoding="gbk", errors="replace", timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        text = (out.stdout or "").strip()
    except Exception as exc:
        log("读取 DNS 服务器失败: %r" % (exc,))
        return []
    servers = []
    for line in text.splitlines():
        for item in split_ip_list(line):
            if _IPV4_RE.match(item) and item not in servers:
                servers.append(item)
    return servers


def check_host_report(cfg: dict) -> tuple:
    """生成堡垒机地址检查报告，返回 (是否正常, 报告文本)。

    判定顺序：配置的「期望 IP」优先；未配置时结合本机网段与 DNS 服务器判断，
    比单纯看「是不是 RFC1918 地址」可靠——VPN 也会下发内网段地址，
    只按地址类型判断会漏报。
    """
    host = (cfg.get("host") or "").strip()
    expected = split_ip_list(cfg.get("expected_ip") or [])
    nets = local_networks()
    dns = local_dns_servers()

    lines = []
    if not host:
        lines.append("尚未配置堡垒机主机地址。")
        lines.append("")
        lines.append("请在「设置 → 登录 → 主机」中填写后再试。")
        return False, "\n".join(lines)

    lines.append("主机：%s" % host)
    if expected:
        lines.append("期望 IP：%s" % "、".join(expected))
    if nets:
        lines.append(describe_local_networks())
    if dns:
        lines.append("DNS 服务器：%s" % "、".join(dns))
    lines.append("")

    if _IPV4_RE.match(host):
        lines.append("解析：主机本身就是 IP 地址，无需解析。")
        return True, "\n".join(lines)

    ok, ips, detail = check_host_resolution(cfg)
    if not ips:
        lines.append("解析：失败")
        lines.append("")
        lines.append(detail or "无法解析该域名。")
        return False, "\n".join(lines)

    lines.append("解析：%s" % "、".join(ips))
    lines.append("")

    # 1. 与期望 IP 比对
    if expected:
        hit = [x for x in ips if x in expected]
        if hit:
            lines.append("判定：正常（与期望 IP 一致）")
            return True, "\n".join(lines)
        lines.append("判定：异常（与期望 IP 不一致）")
        lines.append("")
        lines.append("已清空 DNS 缓存重试，结果仍不符。常见原因是 VPN 或其它网络")
        lines.append("接管了本机 DNS。可断开 VPN 后重试；若期望 IP 本身填写有误，")
        lines.append("请在「设置 → 登录 → 期望 IP」中修正。")
        return False, "\n".join(lines)

    # 2. 未配置期望 IP 时，按本机网段与地址类型判断
    private_ips = [x for x in ips if _ip_is_private(x)]
    if not private_ips:
        lines.append("判定：异常（解析到公网地址）")
        lines.append("")
        lines.append("堡垒机通常部署在内网，解析到公网地址多半是本机 DNS 被 VPN")
        lines.append("或其它网络接管。建议断开 VPN 后重试。")
        public_dns = [d for d in dns if not _ip_is_private(d)]
        if public_dns:
            lines.append("")
            lines.append("提示：DNS 服务器 %s 为公网地址，符合 DNS 被接管的特征。"
                         % "、".join(public_dns))
        elif dns:
            lines.append("")
            lines.append("注：DNS 服务器 %s 本身是内网地址，解析结果却是公网地址。"
                         % "、".join(dns))
            lines.append("可联系网络管理员核查该域名的解析记录是否正确。")
        lines.append("")
        lines.append("若本机堡垒机确实使用公网地址，请在「设置 → 登录 → 期望 IP」")
        lines.append("中填写该地址，之后按该值严格比对。")
        return False, "\n".join(lines)

    # 解析到内网地址：结合本机网段与 DNS 服务器给出结论
    same = []
    for ip in private_ips:
        for nip, prefix, alias in nets:
            if same_subnet(ip, nip, prefix):
                same.append((ip, alias))
                break
    dns_all_private = bool(dns) and all(_ip_is_private(d) for d in dns)

    if same:
        ip, alias = same[0]
        lines.append("判定：正常（%s 与本机网段%s一致）"
                     % (ip, (" " + alias) if alias else ""))
        return True, "\n".join(lines)

    if dns_all_private:
        lines.append("判定：正常（解析到内网地址 %s，DNS 服务器也在内网）"
                     % "、".join(private_ips))
        return True, "\n".join(lines)

    lines.append("判定：疑似正常（解析到内网地址，但不在本机网段内）")
    lines.append("")
    lines.append("解析结果是内网地址，但与本机网卡不在同一网段，且 DNS 服务器")
    lines.append("也不在内网。跨网段访问内网服务属常见情况，若实际连接正常可")
    lines.append("忽略此提示；若连接异常，建议在「设置 → 登录 → 期望 IP」中")
    lines.append("固定正确地址，以便之后按该值严格比对。")
    return True, "\n".join(lines)


def flush_dns_cache() -> bool:
    """清空 Windows DNS 客户端缓存，不需要管理员权限。"""
    try:
        ctypes.windll.dnsapi.DnsFlushResolverCache()
        return True
    except Exception:
        pass
    try:
        subprocess.run(
            ["ipconfig", "/flushdns"], capture_output=True, timeout=8,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return True
    except Exception as exc:
        log("清 DNS 缓存失败: %r" % (exc,))
        return False


def resolve_host_ips(host: str, timeout: float = 3.0) -> list:
    """解析主机名，返回去重后的 IPv4 列表。

    getaddrinfo 没有超时参数，DNS 失灵时可能长时间阻塞，所以放进线程里等。
    """
    host = (host or "").strip()
    if not host:
        return []
    found = []

    def work():
        try:
            for info in socket.getaddrinfo(host, None, socket.AF_INET):
                ip = info[4][0]
                if ip not in found:
                    found.append(ip)
        except Exception:
            pass

    th = threading.Thread(target=work, daemon=True)
    th.start()
    th.join(timeout)
    return found


def check_host_resolution(cfg: dict, host: str = "", retries: int = 4,
                          wait: float = 0.8):
    """解析并校对堡垒机地址，返回 (ok, ips, detail)。

    配置了「期望 IP」就严格比对；未配置时退化为「能解析到内网地址即可」。
    每次重试前清 DNS 缓存，用来甩掉 VPN 留下的短 TTL 脏记录。
    """
    host = (host or cfg.get("host") or "").strip()
    if not host:
        return True, [], ""
    # 主机本身就写成 IP 时不涉及解析
    if _IPV4_RE.match(host):
        return True, [host], ""

    expected = split_ip_list(cfg.get("expected_ip") or "")
    seen = []
    for attempt in range(max(1, retries)):
        if attempt:
            flush_dns_cache()
            time.sleep(wait)
        ips = resolve_host_ips(host)
        if not ips:
            continue
        seen = ips
        if expected:
            if set(expected) & set(ips):
                return True, ips, ""
        elif any(_ip_is_private(x) for x in ips):
            return True, ips, ""

    if not seen:
        return False, [], (
            "无法解析堡垒机地址：%s\n\n"
            "网络可能已断开，或本机 DNS 不可用。\n\n"
            "排查：在 CMD 里执行  ping %s  看是否通。" % (host, host))

    if expected:
        detail = (
            "堡垒机地址解析异常：\n\n"
            "  %s\n"
            "  期望：%s\n"
            "  实际：%s\n\n"
            "已清空 DNS 缓存重试 %d 次仍不一致，通常是 VPN 或其它网络\n"
            "接管了 DNS。建议断开 VPN 后重试。\n\n"
            "若期望地址本身填错了，可在「设置 → 登录 → 期望 IP」里改。"
            % (host, "、".join(expected), "、".join(seen), retries))
    else:
        detail = (
            "堡垒机地址解析到公网地址：\n\n"
            "  %s -> %s\n\n"
            "已清空 DNS 缓存重试 %d 次。堡垒机通常部署在内网，解析到公网\n"
            "地址多半是 VPN 或其它网络接管了 DNS，建议断开 VPN 后重试。\n\n"
            "若本机堡垒机确实用公网地址，可在「设置 → 登录 → 期望 IP」里\n"
            "填上该地址，之后就不会再提示。"
            % (host, "、".join(seen), retries))
    return False, seen, detail


# --------------------------------------------------------------------------
# WinSCP 保活（堡垒机网页拉起的临时会话只继承「默认设置」）
#
# 堡垒机用命令行临时会话启动 WinSCP，不加载任何已保存会话，只继承默认设置。
# 保活必须写进默认设置，且 WinSCP 退出时会把内存配置整体回写注册表，
# 因此必须在 WinSCP 未运行时写入。
# --------------------------------------------------------------------------
WINSCP_SESSIONS_KEY = r"Software\Martin Prikryl\WinSCP 2\Sessions"
# 实测 WinSCP 6.1.2 的存储格式（写错会导致它静默回退成 Off）：
#   PingType        REG_DWORD  0=关闭 1=发送空 SSH 数据包 2=发送哑命令
#   PingInterval    REG_DWORD  分钟部分
#   PingIntervalSecs REG_DWORD 秒部分，实际间隔 = 分钟*60 + 秒
# 只写 PingInterval=30 会被当成 30 分钟；字符串 "Null" 直接无效。
#
# 必须用 2（哑命令）而不是 1（空包）。官方文档原话：
#   "Some servers may be configured not to count these packets as data and thus
#    they will still disconnect clients sending them."
# 齐治堡垒机就是这种——空包它不认，挂一小时不操作照样把会话掐掉，
# 表现为回来一操作就弹「无通信」。而 PingType=2 在 SFTP 下执行的是
# realpath("/")，是真实的协议请求，服务器会认定为活跃。
WINSCP_PING_TYPE = 2
WINSCP_PING_MINUTES = 0
WINSCP_PING_SECS = 30

# 兜底：万一保活还是没拦住，也别让弹窗打断操作。
# 【关键约束】WinSCP 官方文档明确要求：
#   "this value should be higher than Server response timeout"
# 即 SessionReopenAutoStall 必须 > Timeout，否则自动重连根本不触发。
# 我第一版把 Stall 设成 30 秒、Timeout 设成 60 秒，顺序反了，所以从来没生效过。
# 现在：Timeout=15（默认）→ 15 秒弹窗；Stall=30 秒 → 再过 15 秒自动重连。
# 弹窗出现后不用管它，到点会自己消失、操作接着做。
WINSCP_STABILITY = (
    ("Timeout", 15),
)

# 「操作停滞自动重连」：停滞超过这个毫秒数就自己重建连接，不用等人点。
# 【必须大于 Timeout】官方文档：Reconnect after 应高于 Server response timeout，
# 否则不会触发。原来的 60000 与 Timeout=60 撞车，30000 又小于 Timeout=60，
# 两种组合都失效过；现在 Timeout=15 秒、Stall=30 秒，顺序正确。
# 这项在 Configuration\Interface 下，属全局设置，对网页拉起的临时会话同样生效。
WINSCP_IFACE_KEY = r"Software\Martin Prikryl\WinSCP 2\Configuration\Interface"
WINSCP_REOPEN_STALL_MS = 30000

# 早期版本试过这三项想避免卡顿，实测无效且 SendBuf=0 会拖慢传输，
# 设置时一并清掉，回到 WinSCP 默认。
WINSCP_UNUSED_KEYS = ("SendBuf", "SshSimple", "SFTPMaxVersion")

# 传输队列恢复默认值。
# 早期版本曾把这两项改成 0/1 想避免 WinSCP 另起后台连接，但实测副作用更糟：
# EnableQueueByDefault=0 会让复制任务停在队列里等手动点「运行」，不再直接保存。
# 因此这里只做「恢复默认」，不再改动用户原有的队列行为。
WINSCP_QUEUE_DEFAULTS = (
    ("EnableQueueByDefault", 1),
    ("QueueTransfersLimit", 2),
)


def winscp_pids():
    """返回正在运行的 WinSCP 进程号列表。"""
    try:
        out = subprocess.run(
            ["tasklist", "/FI", "IMAGENAME eq WinSCP.exe", "/NH", "/FO", "CSV"],
            capture_output=True, encoding="gbk", errors="replace", timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        pids = []
        for line in (out.stdout or "").splitlines():
            parts = [p.strip('"') for p in line.replace('","', "\x00").split("\x00")]
            if len(parts) >= 2 and parts[0].strip('"').lower() == "winscp.exe":
                pid = parts[1].strip('"')
                if pid.isdigit():
                    pids.append(pid)
        return pids
    except Exception:
        return []


def _winscp_targets():
    """列出需要写保活的项：默认设置 + 所有已保存会话。"""
    import winreg

    targets = []
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, WINSCP_SESSIONS_KEY) as root:
        for i in range(winreg.QueryInfoKey(root)[0]):
            name = winreg.EnumKey(root, i)
            try:
                with winreg.OpenKey(root, name) as sub:
                    names = {winreg.EnumValue(sub, j)[0]
                             for j in range(winreg.QueryInfoKey(sub)[1])}
            except Exception:
                continue
            if name.lower().startswith("default") or "HostName" in names:
                targets.append(name)
    return targets


def winscp_keepalive_state() -> str:
    """读取默认设置的保活与传输稳定状态，用于界面展示。"""
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, WINSCP_SESSIONS_KEY) as root:
            name = None
            for i in range(winreg.QueryInfoKey(root)[0]):
                candidate = winreg.EnumKey(root, i)
                if candidate.lower().startswith("default"):
                    name = candidate
                    break
            if name is None:
                return "未找到默认设置"
            with winreg.OpenKey(root, name) as sub:
                vals = {winreg.EnumValue(sub, j)[0]: winreg.EnumValue(sub, j)[1]
                        for j in range(winreg.QueryInfoKey(sub)[1])}
    except Exception:
        return "未检测到 WinSCP"
    ping_ok = (vals.get("PingType") == WINSCP_PING_TYPE
               and vals.get("PingInterval") == WINSCP_PING_MINUTES
               and vals.get("PingIntervalSecs") == WINSCP_PING_SECS)
    stable_ok = all(vals.get(k) == v for k, v in WINSCP_STABILITY)
    if ping_ok and stable_ok:
        return "已启用（每 %d 秒发保活命令，超时 %d 秒，停滞 %d 秒自动重连）" % (
            WINSCP_PING_SECS, dict(WINSCP_STABILITY)["Timeout"],
            WINSCP_REOPEN_STALL_MS // 1000)
    if ping_ok:
        return "保活已启用（每 %d 秒），传输稳定参数未生效" % WINSCP_PING_SECS
    if vals.get("PingType") in (0, None):
        return "未启用"
    return "配置异常（需重新设置）"


def apply_winscp_keepalive(cfg: dict = None):
    """写入保活、超时与操作停滞自动重连，并回读校验，返回 (成功, 说明)。"""
    import winreg

    stability = list(WINSCP_STABILITY)
    timeout_sec = dict(WINSCP_STABILITY)["Timeout"]
    # 官方约束：Reconnect after 必须大于 Server response timeout，否则不触发。
    # 这里硬校验，避免以后再配出「Stall < Timeout」这种静默失效的组合。
    if timeout_sec <= 0:
        return False, "Timeout 必须大于 0（填 0 会变成 0 秒超时，连接会无限重试）。"
    if WINSCP_REOPEN_STALL_MS <= timeout_sec * 1000:
        return False, (
            "配置不正确：停滞重连阈值（%d 毫秒）必须大于超时（%d 秒）。\n\n"
            "这是 WinSCP 官方要求，否则自动重连不会触发。"
            % (WINSCP_REOPEN_STALL_MS, timeout_sec))

    try:
        targets = _winscp_targets()
    except FileNotFoundError:
        return False, "本机未检测到 WinSCP 配置，请确认已安装 WinSCP 并保存过会话。"
    except Exception as exc:
        return False, "读取 WinSCP 配置失败：%r" % (exc,)
    if not targets:
        return False, "WinSCP 没有可处理的配置项。"

    written = []
    failed = []
    for name in targets:
        path = WINSCP_SESSIONS_KEY + "\\" + name
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_SET_VALUE) as key:
                winreg.SetValueEx(key, "PingType", 0, winreg.REG_DWORD, WINSCP_PING_TYPE)
                winreg.SetValueEx(key, "PingInterval", 0, winreg.REG_DWORD, WINSCP_PING_MINUTES)
                winreg.SetValueEx(key, "PingIntervalSecs", 0, winreg.REG_DWORD, WINSCP_PING_SECS)
                # 早期版本误写过一个单数形式的键，留着会让 WinSCP 混淆
                try:
                    winreg.DeleteValue(key, "PingIntervalSec")
                except FileNotFoundError:
                    pass
                except OSError:
                    pass
                for opt, value in stability:
                    winreg.SetValueEx(key, opt, 0, winreg.REG_DWORD, value)
                for opt in WINSCP_UNUSED_KEYS:
                    try:
                        winreg.DeleteValue(key, opt)
                    except FileNotFoundError:
                        pass
                    except OSError:
                        pass
            written.append(name)
        except Exception as exc:
            failed.append("%s(%r)" % (name, exc))

    bad = []
    for name in written:
        path = WINSCP_SESSIONS_KEY + "\\" + name
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
                ping_type = winreg.QueryValueEx(key, "PingType")[0]
                ping_minutes = winreg.QueryValueEx(key, "PingInterval")[0]
                ping_secs = winreg.QueryValueEx(key, "PingIntervalSecs")[0]
                stable = {opt: winreg.QueryValueEx(key, opt)[0] for opt, _ in stability}
            if (ping_type != WINSCP_PING_TYPE or ping_minutes != WINSCP_PING_MINUTES
                    or ping_secs != WINSCP_PING_SECS
                    or any(stable[opt] != value for opt, value in stability)):
                bad.append(name)
        except Exception:
            bad.append(name)

    if bad or failed:
        detail = []
        if failed:
            detail.append("写入失败：%s" % ", ".join(failed))
        if bad:
            detail.append("回读不一致：%s" % ", ".join(bad))
        return False, "；".join(detail)

    # 把队列设置恢复成默认值（旧版本曾改成 0/1，会导致复制不自动开始）
    queue_note = ""
    try:
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, WINSCP_IFACE_KEY,
                                0, winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE) as key:
            changed = []
            for name, value in WINSCP_QUEUE_DEFAULTS:
                try:
                    current = winreg.QueryValueEx(key, name)[0]
                except FileNotFoundError:
                    current = None
                if current != value:
                    winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, value)
                    changed.append("%s(%s->%d)" % (name, current, value))
            # 停滞自动重连：调小到 30 秒，让它抢在 Timeout 弹窗之前把连接换掉
            try:
                cur_stall = winreg.QueryValueEx(key, "SessionReopenAutoStall")[0]
            except FileNotFoundError:
                cur_stall = None
            if cur_stall != WINSCP_REOPEN_STALL_MS:
                winreg.SetValueEx(key, "SessionReopenAutoStall", 0, winreg.REG_DWORD,
                                  WINSCP_REOPEN_STALL_MS)
                changed.append("SessionReopenAutoStall(%s->%d)" % (cur_stall, WINSCP_REOPEN_STALL_MS))
        if changed:
            queue_note = "\n\n已写入全局设置：%s" % "、".join(changed)
    except Exception as exc:
        log("写入 WinSCP 全局设置失败: %r" % (exc,))

    log("WinSCP 保活已设置：%d 项，PingType=%d PingInterval=%d分%d秒，%s，停滞重连=%d毫秒%s"
        % (len(written), WINSCP_PING_TYPE, WINSCP_PING_MINUTES, WINSCP_PING_SECS,
           "、".join("%s=%d" % (k, v) for k, v in stability),
           WINSCP_REOPEN_STALL_MS, queue_note))
    return True, (
        "已写入 %d 项（默认设置 + 已保存会话）\n\n"
        "· 每 %d 秒执行一次保活命令（path 规范化，防堡垒机把空闲会话掐掉）\n"
        "· 超时 %d 秒：卡住这么久会弹出等待提示\n"
        "· 停滞 %d 秒自动重连：弹窗出现后不用管，再过 %d 秒会自己恢复\n\n"
        "自动重连阈值必须大于超时，这是 WinSCP 官方要求（%d 秒 > %d 秒 ✓）。%s"
        % (len(written), WINSCP_PING_SECS, timeout_sec,
           WINSCP_REOPEN_STALL_MS // 1000,
           WINSCP_REOPEN_STALL_MS // 1000 - timeout_sec,
           WINSCP_REOPEN_STALL_MS // 1000, timeout_sec, queue_note))


# --------------------------------------------------------------------------
# WinSCP 会话接力
#
# 堡垒机网页点「WinSCP」时，实际是让本地执行：
#   winscp.exe sftp://账号:<票据>@堡垒机:22 /sessionname=<资产名>
# 票据是 Base64 的 "OTP:<token> ID:<资产id> NAME:<账号>"，绑定了目标和账号。
# 实测同一张票据可以重复登录（隔 71 分钟再连仍是 Access granted），
# 所以断开后不必回网页重点，用记住的票据直接重开即可。
# 票据等同密码，落盘前用 DPAPI 加密（换机时回退到可移植加密）。
# --------------------------------------------------------------------------
WINSCP_URL_RE = re.compile(r"sftp://[^\s\"]+", re.I)
WINSCP_REOPEN_FILE = os.path.join(BASE_DIR, "winscp_session.dat")


def find_winscp_exe(preferred: str = "") -> str:
    """定位 WinSCP.exe：优先用调用方给的路径，其次查卸载项里的安装目录。"""
    if preferred and os.path.isfile(preferred):
        return preferred
    try:
        import winreg

        subs = (
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\winscp3_is1",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\winscp3_is1",
        )
        for root in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
            for sub in subs:
                try:
                    with winreg.OpenKey(root, sub) as key:
                        loc = winreg.QueryValueEx(key, "InstallLocation")[0]
                except Exception:
                    continue
                exe = os.path.join(loc, "WinSCP.exe")
                if os.path.isfile(exe):
                    return exe
    except Exception:
        pass
    return ""


def winscp_live_sessions():
    """从运行中的 WinSCP 进程命令行里提取票据会话。"""
    found = []
    for _pid, name, cmdline in _iter_processes():
        if (name or "").lower() != "winscp.exe":
            continue
        m = WINSCP_URL_RE.search(cmdline or "")
        if not m:
            continue
        sm = re.search(r"/sessionname=(?:\"([^\"]*)\"|(\S+))", cmdline or "", re.I)
        em = re.search(r"\"([^\"]*winscp\.exe)\"|(\S*winscp\.exe)", cmdline or "", re.I)
        found.append({
            "url": m.group(0),
            "name": (sm.group(1) or sm.group(2) or "") if sm else "",
            "exe": (em.group(1) or em.group(2) or "") if em else "",
        })
    return found


def save_winscp_sessions(sessions) -> None:
    # 同一张票反复点按钮时不刷新时间戳，这样界面上显示的是「这张票记住多久了」
    old = {s.get("url"): s.get("saved_at") for s in load_winscp_sessions()}
    now = int(time.time())
    data = []
    for s in sessions:
        item = dict(s)
        item["saved_at"] = old.get(item.get("url")) or now
        data.append(item)
    payload = json.dumps(data, ensure_ascii=False)
    try:
        blob = dpapi_encrypt(payload)
    except Exception:
        blob = portable_encrypt(payload)
    with open(WINSCP_REOPEN_FILE, "w", encoding="utf-8") as f:
        f.write(blob)


def load_winscp_sessions():
    if not os.path.isfile(WINSCP_REOPEN_FILE):
        return []
    try:
        with open(WINSCP_REOPEN_FILE, "r", encoding="utf-8") as f:
            blob = f.read().strip()
        if not blob:
            return []
        try:
            payload = dpapi_decrypt(blob)
        except Exception:
            payload = portable_decrypt(blob)
        data = json.loads(payload)
        return data if isinstance(data, list) else []
    except Exception as exc:
        log("读取 WinSCP 会话缓存失败: %r" % (exc,))
        return []


def winscp_reopen() -> str:
    """WinSCP 在跑就记住票据，不在跑就用记住的票据重开。"""
    live = winscp_live_sessions()
    if live:
        try:
            save_winscp_sessions(live)
        except Exception as exc:
            log("保存 WinSCP 票据失败: %r" % (exc,))
            return "保存票据失败：%s" % exc
        names = "、".join(s["name"] for s in live if s["name"]) or "未命名会话"
        log("已记住 %d 个 WinSCP 会话票据" % len(live))
        return ("已记住当前 %d 个会话的票据：\n  %s\n\n"
                "WinSCP 断开或关掉后，再点这个按钮即可直接重开，不用回网页重点。"
                % (len(live), names))

    saved = load_winscp_sessions()
    if not saved:
        return ("没有可用的票据。\n\n"
                "请先从堡垒机网页打开一次 WinSCP，再点这个按钮——\n"
                "它会从正在运行的 WinSCP 里把票据记下来。")

    opened = 0
    failed = []
    for item in saved:
        exe = find_winscp_exe(item.get("exe") or "")
        if not exe:
            failed.append("%s(找不到 WinSCP.exe)" % (item.get("name") or "会话"))
            continue
        args = [exe, item.get("url") or ""]
        if item.get("name"):
            args.append("/sessionname=" + item["name"])
        try:
            subprocess.Popen(args, close_fds=True)
            opened += 1
        except Exception as exc:
            failed.append("%s(%r)" % (item.get("name") or "会话", exc))

    stamps = [s.get("saved_at") or 0 for s in saved]
    age = ""
    if any(stamps):
        mins = int((time.time() - min(x for x in stamps if x)) / 60) if any(stamps) else 0
        age = ("这张票是 %d 小时 %d 分钟前记住的。" % (mins // 60, mins % 60)
               if mins >= 60 else "这张票是 %d 分钟前记住的。" % mins)

    if opened:
        log("已用缓存的票据重开 %d 个 WinSCP 会话" % opened)
        note = ""
        if failed:
            note = "\n\n未成功：%s" % "、".join(failed)
        return ("已重开 %d 个 WinSCP 会话。\n\n%s\n"
                "堡垒机票据有独立有效期（实测一张票隔 100 分钟仍可用，上限未公开）。\n"
                "若窗口提示认证失败或一直连不上，就是票过期了——回网页重新打开一次\n"
                "WinSCP，再点这个按钮把它重新记住即可。%s" % (opened, age, note))
    log("重开 WinSCP 全部失败: %s" % "、".join(failed))
    return "重开 WinSCP 失败：%s" % "、".join(failed)


# --------------------------------------------------------------------------
# WinSCP 卡死弹窗自动处理
#
# 堡垒机的 SFTP 通道会偶发僵死：某次 READ 发出后服务器不再应答，但 TCP 连接
# 本身仍是通的。WinSCP 的「停滞自动重连」看的是连接层状态，因此不会触发；
# 只有应用层 Timeout 能发现，表现为弹出「主机超过 N 秒无通信」对话框。
#
# 该对话框静止 60 秒后会自行选择「否」→ 关闭连接 → 5 秒后自动重连，
# 全程虽无需人工，但要等 80 秒左右。这里直接替用户点掉「中止」，
# 把恢复时间压缩到「Timeout + 5 秒」。
# --------------------------------------------------------------------------
WINSCP_DIALOG_HINTS = ("没有连通主机", "无通信", "not communicating")
WINSCP_ABORT_TEXTS = ("中止", "abort")
WINSCP_HELP_TEXTS = ("帮助", "help")
# 倒计时是这类「等待超时」提示独有的结构特征，与语言无关：
# 中止按钮上会显示 (29 s) 这类秒数，到点自动执行。
WINSCP_COUNTDOWN_RE = re.compile(r"\(\s*\d+\s*s\s*\)", re.I)
# WinSCP 的提示框是 Delphi 自绘的 TMessageForm，不是系统 MessageBox：
#   窗口类 TMessageForm、按钮类 TMessageButton、文字类 TStaticText
# 按 #32770 + Button 判定的写法在真实环境一个都匹配不到，这里两种都兼容。
WINSCP_DIALOG_CLASSES = ("tmessageform", "#32770")
WINSCP_BUTTON_CLASSES = ("tmessagebutton", "button")
# 实测 WinSCP 提示文字可能放在 TStaticText，也可能放在 TMemo（如确认框里显示路径）
WINSCP_STATIC_CLASSES = ("tstatictext", "static", "tmemo")
BM_CLICK = 0x00F5
# 没被识别的 WinSCP 对话框只记一次，避免每 2 秒刷日志
_WINSCP_DIALOG_SEEN = set()
# WinSCP 自身的窗口类名（实测）：TScpCommanderForm 是主界面，
# TApplication 是 Delphi 框架的隐藏窗口，都不参与「其它窗口」诊断
WINSCP_MAIN_CLASSES = ("tscpcommanderform", "tscpexplorerform", "tapplication")
# 记录过的其它窗口句柄，避免重复记录
_WINSCP_OTHER_SEEN = set()
# 界面定时扫描与「测试重连」可能同时枚举窗口，串行化避免重复点击
_WINSCP_DISMISS_LOCK = threading.Lock()


def _win_window_pid(hwnd) -> int:
    """取窗口所属进程 PID，取不到返回 0。"""
    import ctypes
    from ctypes import wintypes

    pid = wintypes.DWORD()
    try:
        ctypes.windll.user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    except Exception:
        return 0
    return int(pid.value or 0)


def _win_process_name(hwnd) -> str:
    """取窗口所属进程的可执行文件名（小写）。取不到返回空串。

    WinSCP 的提示框标题是本地化的「信息」，不是「WinSCP」，
    因此必须按进程名判定窗口归属，不能靠标题。
    """
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    pid = wintypes.DWORD()
    try:
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    except Exception:
        return ""
    if not pid.value:
        return ""
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid.value)
    if not handle:
        return ""
    try:
        buf = ctypes.create_unicode_buffer(1024)
        size = wintypes.DWORD(1024)
        if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            return buf.value.rsplit("\\", 1)[-1].lower()
        return ""
    except Exception:
        return ""
    finally:
        kernel32.CloseHandle(handle)


def _win_enum_top_windows():
    """枚举可见的顶层窗口，返回 [(hwnd, 标题, 类名)]。"""
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.windll.user32
    items = []
    proc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def _cb(hwnd, _lparam):
        try:
            if not user32.IsWindowVisible(hwnd):
                return True
            length = user32.GetWindowTextLengthW(hwnd)
            buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buf, length + 1)
            cls = ctypes.create_unicode_buffer(256)
            user32.GetClassNameW(hwnd, cls, 256)
            items.append((hwnd, buf.value, cls.value))
        except Exception:
            pass
        return True

    try:
        user32.EnumWindows(proc(_cb), 0)
    except Exception:
        return []
    return items


def _win_child_text(child) -> str:
    """读取控件文字。

    GetWindowTextW 对**其它进程**的窗口有特殊行为：不发送 WM_GETTEXT，
    只返回窗口 caption，很多自定义控件因此读不到文字（或只读到首字符）。
    这里先用 SendMessageTimeoutW 主动查询 WM_GETTEXT，失败再退回 GetWindowTextW。
    """
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.windll.user32
    # 显式声明：未声明时 ctypes 把 HWND 当 32 位 int 传，64 位下高位不可靠
    user32.SendMessageTimeoutW.argtypes = [
        wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM,
        wintypes.UINT, wintypes.UINT, ctypes.POINTER(ctypes.c_size_t),
    ]
    user32.SendMessageTimeoutW.restype = ctypes.c_ssize_t
    BUF = 512
    text = ""
    try:
        buf = ctypes.create_unicode_buffer(BUF)
        result = ctypes.c_size_t(0)
        SMTO_ABORTIFHUNG = 0x0002
        # 直接传 buffer 对象；用 addressof 得到的 int 在 64 位下会溢出
        ok = user32.SendMessageTimeoutW(
            child, 0x000D, BUF, buf,
            SMTO_ABORTIFHUNG, 200, ctypes.byref(result))
        if ok:
            text = buf.value
    except Exception:
        text = ""
    if text:
        return text
    try:
        buf2 = ctypes.create_unicode_buffer(BUF)
        user32.GetWindowTextW(child, buf2, BUF)
        return buf2.value
    except Exception:
        return ""


def _win_enum_child_texts(hwnd, max_items: int = 20):
    """枚举子控件，返回 [(hwnd, 类名, 文字)]。

    max_items 限制上限：控件无响应时每次读取要等满 200ms 超时，
    对上百个控件的窗口会累积成几十秒，把界面扫描拖垮。
    """
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.windll.user32
    items = []
    proc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def _cb(child, _lparam):
        if len(items) >= max_items:
            return False
        try:
            cls = ctypes.create_unicode_buffer(256)
            user32.GetClassNameW(child, cls, 256)
            items.append((child, cls.value, _win_child_text(child)))
        except Exception:
            pass
        return True

    try:
        user32.EnumChildWindows(hwnd, proc(_cb), 0)
    except Exception:
        return []
    return items


def _log_unknown_winscp_dialog(hwnd, title, statics, buttons):
    """把没能识别的 WinSCP 对话框记一次，方便后续补充规则。"""
    if hwnd in _WINSCP_DIALOG_SEEN:
        return
    _WINSCP_DIALOG_SEEN.add(hwnd)
    text = " / ".join(s.strip() for s in statics if s and s.strip())[:80]
    btns = " / ".join(t for _h, t in buttons)[:60]
    if not (text or btns or (title or "").strip()):
        # 全空窗口多半是刚建好还没填内容，或已销毁只剩句柄，不具参考价值
        return
    log("WinSCP 对话框未处理（可反馈以补充规则）：标题=%r 文字=%r 按钮=%r"
        % (title, text, btns))


def _log_other_winscp_window(hwnd, title, cls):
    """记录 WinSCP 中除主窗口以外的其它窗口，用于排查未识别的提示框。

    只记类名与标题，不枚举子控件：WinSCP 的窗口动辄上百个控件，逐个发
    WM_GETTEXT 等超时会把一次扫描拖到几十秒，反而让界面卡住。
    类名足以判断那一闪而过的窗口是什么。
    """
    if hwnd in _WINSCP_OTHER_SEEN:
        return
    if len(_WINSCP_OTHER_SEEN) > 200:
        _WINSCP_OTHER_SEEN.clear()
    _WINSCP_OTHER_SEEN.add(hwnd)
    log("WinSCP 出现其它窗口：类名=%r 标题=%r" % (cls, title))


def winscp_dismiss_stalled(allow_pids=None) -> int:
    """检测并关闭 WinSCP 的「无通信」对话框，返回处理的对话框数量。

    识别分两级，任一命中即认为需要处理：

    1. 文字关键字（「没有连通主机」等）—— 直观，但依赖界面语言与措辞；
    2. 结构特征：按钮带倒计时「(29 s)」—— 这是「等待超时」类提示独有的，
       与语言无关，换个语言包或 WinSCP 改文案也照样能识别。

    未命中时不动作，只记一次日志，避免每 2 秒刷屏。
    点击「中止」后 WinSCP 会按 SessionReopenAuto 的间隔自动重连。
    allow_pids 非空时额外放行这些进程号，仅供 --test-reconnect 自测使用。
    """
    import ctypes

    user32 = ctypes.windll.user32
    handled = 0
    allow = set(allow_pids or ())
    started_at = time.time()
    if not _WINSCP_DISMISS_LOCK.acquire(timeout=5):
        return 0
    try:
        for hwnd, title, cls in _win_enum_top_windows():
            low_cls = (cls or "").lower()
            # 按进程名判定归属：WinSCP 的对话框标题是本地化的「信息」，不含 winscp
            proc = _win_process_name(hwnd)
            if proc:
                if proc != "winscp.exe" and _win_window_pid(hwnd) not in allow:
                    continue
            elif "winscp" not in (title or "").lower():
                # 取不到进程名时退回标题判断
                continue
            # WinSCP 用 Delphi 的 TMessageForm；兼容系统 MessageBox 的 #32770
            if low_cls not in WINSCP_DIALOG_CLASSES:
                # 主窗口之外的自绘窗口记一次，用户报「闪一下就没」时靠它定位
                if low_cls not in WINSCP_MAIN_CLASSES:
                    _log_other_winscp_window(hwnd, title, cls)
                continue

            children = _win_enum_child_texts(hwnd)
            statics, buttons = [], []
            for chwnd, ccls, text in children:
                low = (ccls or "").lower()
                if low in WINSCP_BUTTON_CLASSES and text:
                    buttons.append((chwnd, text.strip()))
                elif low in WINSCP_STATIC_CLASSES and text:
                    statics.append(text)

            blob = " ".join(s.lower() for s in statics)
            keyword_hit = any(h.lower() in blob for h in WINSCP_DIALOG_HINTS)
            countdown = [(h, t) for h, t in buttons if WINSCP_COUNTDOWN_RE.search(t)]
            if not keyword_hit and not countdown:
                _log_unknown_winscp_dialog(hwnd, title, statics, buttons)
                continue

            # 选按钮：优先带「中止」字样的，其次带倒计时的，最后取「帮助」之外的
            target = None
            for chwnd, text in buttons:
                if any(a.lower() in text.lower() for a in WINSCP_ABORT_TEXTS):
                    target = chwnd
                    break
            if target is None and countdown:
                target = countdown[0][0]
            if target is None and len(buttons) == 2:
                helps = [i for i, (_h, t) in enumerate(buttons)
                         if any(x in t.lower() for x in WINSCP_HELP_TEXTS)]
                if helps:
                    target = buttons[1 - helps[0]][0]
            if target is None:
                _log_unknown_winscp_dialog(hwnd, title, statics, buttons)
                continue

            try:
                # BM_CLICK 只对标准 BUTTON 类生效；WinSCP 的 TMessageButton 是
                # Delphi 自绘类，因此再向父窗口补发一条 WM_COMMAND(BN_CLICKED)。
                user32.PostMessageW(target, BM_CLICK, 0, 0)
                try:
                    ctrl_id = user32.GetDlgCtrlID(target)
                except Exception:
                    ctrl_id = 0
                if ctrl_id:
                    # WM_COMMAND: LOWORD=控件ID, HIWORD=BN_CLICKED(0)
                    user32.PostMessageW(hwnd, 0x0111, ctrl_id & 0xFFFF, target)
                handled += 1
                how = "关键字" if keyword_hit else "倒计时"
                log("已自动点击 WinSCP「中止」并触发重连（识别依据：%s）" % how)
            except Exception as exc:
                log("自动关闭 WinSCP 提示失败: %r" % (exc,))
    finally:
        _WINSCP_DISMISS_LOCK.release()
        # 扫描每 2 秒一次，单次过久会拖住界面，记一笔便于发现性能退化
        cost = time.time() - started_at
        if cost > 1.0:
            log("WinSCP 对话框扫描耗时 %.1f 秒" % cost)
    return handled


def show_fake_stall_dialog(seconds: int = 29) -> int:
    """弹出与 WinSCP 同构的「无通信」提示框，用于提前验证自动点击链路。

    窗口类 TMessageForm、按钮类 TMessageButton、按钮文字带「(29 s)」倒计时，
    与真实 WinSCP 完全一致，因此走的是生产环境的同一套识别代码，不是特例放行。
    返回 0 表示「中止」被点到，其它值表示被人工关闭。
    """
    user32 = ctypes.windll.user32
    gdi32 = ctypes.windll.gdi32
    kernel32 = ctypes.windll.kernel32

    # 必须显式声明参数类型。ctypes 对未声明 argtypes 的函数会把 Python str
    # 按 ANSI 传递，而 *W 系列要的是宽字符指针，结果窗口文字变成乱码甚至空，
    # 识别逻辑自然一条都命不中。
    kernel32.GetModuleHandleW.restype = wintypes.HMODULE
    user32.CreateWindowExW.argtypes = [
        wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
    ]
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT,
                                      wintypes.WPARAM, wintypes.LPARAM]
    user32.DefWindowProcW.restype = ctypes.c_ssize_t
    user32.RegisterClassExW.argtypes = [ctypes.c_void_p]
    user32.RegisterClassExW.restype = wintypes.WORD
    user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
    user32.UpdateWindow.argtypes = [wintypes.HWND]
    user32.SetTimer.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.UINT, wintypes.LPVOID]
    user32.PostQuitMessage.argtypes = [ctypes.c_int]
    user32.InvalidateRect.argtypes = [wintypes.HWND, ctypes.c_void_p, wintypes.BOOL]
    user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND,
                                   wintypes.UINT, wintypes.UINT]
    user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.BeginPaint.argtypes = [wintypes.HWND, ctypes.c_void_p]
    user32.BeginPaint.restype = wintypes.HDC
    user32.EndPaint.argtypes = [wintypes.HWND, ctypes.c_void_p]
    user32.GetClientRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
    user32.SetWindowPos.argtypes = [wintypes.HWND, wintypes.HWND, ctypes.c_int,
                                    ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                    wintypes.UINT]
    user32.SetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPCWSTR]
    user32.DrawTextW.argtypes = [wintypes.HDC, wintypes.LPCWSTR, ctypes.c_int,
                                 ctypes.POINTER(wintypes.RECT), wintypes.UINT]
    gdi32.CreateSolidBrush.argtypes = [wintypes.COLORREF]
    gdi32.CreateSolidBrush.restype = wintypes.HBRUSH
    gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
    user32.FillRect.argtypes = [wintypes.HDC, ctypes.POINTER(wintypes.RECT), wintypes.HBRUSH]
    user32.FrameRect.argtypes = [wintypes.HDC, ctypes.POINTER(wintypes.RECT), wintypes.HBRUSH]
    # SetBkMode / SetTextColor 属于 gdi32，不在 user32，写错会被静默吞掉导致文字画不出来
    gdi32.SetBkMode.argtypes = [wintypes.HDC, ctypes.c_int]
    gdi32.SetTextColor.argtypes = [wintypes.HDC, wintypes.COLORREF]

    hinst = kernel32.GetModuleHandleW(None)

    WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT,
                                 wintypes.WPARAM, wintypes.LPARAM)

    class WNDCLASSEXW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.UINT),
            ("style", wintypes.UINT),
            ("lpfnWndProc", WNDPROC),
            ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int),
            ("hInstance", wintypes.HINSTANCE),
            ("hIcon", wintypes.HICON),
            ("hCursor", wintypes.HANDLE),
            ("hbrBackground", wintypes.HBRUSH),
            ("lpszMenuName", wintypes.LPCWSTR),
            ("lpszClassName", wintypes.LPCWSTR),
            ("hIconSm", wintypes.HICON),
        ]

    ID_ABORT, ID_HELP = 100, 101
    state = {"code": 3, "left": max(1, seconds)}
    refs = []  # 保持回调引用，避免被 GC 回收后崩溃

    def _btn_rects(width, height):
        bw, bh, gap = 88, 26, 10
        x = width - 16 - bw
        return [(x, height - 16 - bh, bw, bh, "帮助(H)", ID_HELP),
                (x - gap - bw, height - 16 - bh, bw, bh, None, ID_ABORT)]

    def _paint(hwnd):
        ps = ctypes.create_string_buffer(72)
        hdc = user32.BeginPaint(hwnd, ps)
        try:
            rc = wintypes.RECT()
            user32.GetClientRect(hwnd, ctypes.byref(rc))
            bg = gdi32.CreateSolidBrush(0x00F0F0F0)
            user32.FillRect(hdc, ctypes.byref(rc), bg)
            gdi32.DeleteObject(bg)
            gdi32.SetBkMode(hdc, 1)
            gdi32.SetTextColor(hdc, 0x00000000)
            body = "15秒内没有连通主机。\n\n是否仍要等待？"
            box = wintypes.RECT(16, 14, rc.right - 16, rc.bottom - 58)
            user32.DrawTextW(hdc, body, -1, ctypes.byref(box), 0x00000010)
            for bx, by, bw, bh, label, cid in _btn_rects(rc.right, rc.bottom):
                btn = wintypes.RECT(bx, by, bx + bw, by + bh)
                face = gdi32.CreateSolidBrush(0x00FFFFFF)
                user32.FillRect(hdc, ctypes.byref(btn), face)
                gdi32.DeleteObject(face)
                edge = gdi32.CreateSolidBrush(0x00A0A0A0)
                user32.FrameRect(hdc, ctypes.byref(btn), edge)
                gdi32.DeleteObject(edge)
                if label is None:
                    label = "中止(A) (%d s)" % state["left"]
                text_rc = wintypes.RECT(bx, by + 4, bx + bw, by + bh)
                user32.DrawTextW(hdc, label, -1, ctypes.byref(text_rc), 0x00000001)
        finally:
            user32.EndPaint(hwnd, ps)

    def _wndproc(hwnd, msg, wparam, lparam):
        try:
            if msg == 0x0111:  # WM_COMMAND
                cid = int(wparam) & 0xFFFF
                if cid == ID_ABORT:
                    # 42 专门表示「被程序点中」，与倒计时到期（0）区分开，
                    # 否则倒计时自然结束也会被误判成测试通过
                    state["code"] = 42
                    user32.PostQuitMessage(0)
                    return 0
                if cid == ID_HELP:
                    return 0
            elif msg == 0x000F:  # WM_PAINT
                _paint(hwnd)
                return 0
            elif msg == 0x0113:  # WM_TIMER
                state["left"] = max(0, state["left"] - 1)
                user32.InvalidateRect(hwnd, None, True)
                # 倒计时归零等同自动「中止」，与真实 WinSCP 行为一致
                if state["left"] <= 0:
                    state["code"] = 0
                    user32.PostQuitMessage(0)
                return 0
            elif msg == 0x0010:  # WM_CLOSE
                user32.PostQuitMessage(0)
                return 0
            elif msg == 0x0014:  # WM_ERASEBKGND
                return 1
        except Exception:
            pass
        return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    proc = WNDPROC(_wndproc)
    refs.append(proc)

    def _register(name):
        wc = WNDCLASSEXW()
        wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
        wc.lpfnWndProc = proc
        wc.hInstance = hinst
        wc.hCursor = user32.LoadCursorW(None, 32512)  # IDC_ARROW
        wc.lpszClassName = name
        user32.RegisterClassExW(ctypes.byref(wc))

    for name in ("TMessageForm", "TStaticText", "TMessageButton"):
        _register(name)

    width, height = 380, 150
    user32.CreateWindowExW.restype = wintypes.HWND
    hwnd = user32.CreateWindowExW(
        0x00000008, "TMessageForm", "信息", 0x10CF0000,
        0x80000000, 0x80000000, width, height, None, None, hinst, None)
    if not hwnd:
        log("模拟对话框创建失败：%r" % (ctypes.WinError(),))
        return 9

    # 真实 WinSCP 的提示文字在 TStaticText 里，这里同样建一个，
    # 好让识别逻辑能走「文字关键字」这条分支。
    for cls_name, text in (("TStaticText", "15秒内没有连通主机。是否仍要等待？"),):
        user32.CreateWindowExW(0, cls_name, text, 0x50000005, 16, 14, width - 32, 40,
                               hwnd, None, hinst, None)
    for bx, by, bw, bh, label, cid in _btn_rects(width, height):
        if label is None:
            label = "中止(A) (%d s)" % seconds
        user32.CreateWindowExW(0, "TMessageButton", label, 0x50010000,
                               bx, by, bw, bh, hwnd, cid, hinst, None)

    # 不抢焦点：测试全程自动，抢焦点会打断用户正在输入的内容。
    # 仍放在屏幕中央并置顶，确保能看见弹窗确实出现过。
    user32.ShowWindow(hwnd, 4)  # SW_SHOWNOACTIVATE
    try:
        HWND_TOPMOST = ctypes.c_void_p(-1 & (2 ** (8 * ctypes.sizeof(ctypes.c_void_p)) - 1))
        user32.SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, 0x0001 | 0x0002)
    except Exception:
        pass
    user32.UpdateWindow(hwnd)
    user32.SetTimer(hwnd, 1, 1000, None)

    msg = wintypes.MSG()
    while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
        user32.TranslateMessage(ctypes.byref(msg))
        user32.DispatchMessageW(ctypes.byref(msg))
    return int(state["code"])


def cli_fake_stall() -> int:
    """--fake-stall：单独弹出模拟对话框，供人工观察或手工验证。"""
    seconds = 29
    for i, arg in enumerate(sys.argv):
        if arg == "--seconds" and i + 1 < len(sys.argv):
            try:
                seconds = max(1, int(sys.argv[i + 1]))
            except ValueError:
                pass
    try:
        return show_fake_stall_dialog(seconds)
    except Exception as exc:
        # 打包成 exe 后没有控制台，异常必须落日志，否则只会看到进程静默退出
        log("模拟对话框出错: %r" % (exc,))
        return 1


def cli_test_reconnect() -> int:
    """提前触发一次「无通信」弹窗，验证自动点击链路，不必等真实卡死。

    本程序另起一个进程弹出与 WinSCP 同构的对话框，主进程按生产逻辑
    每 2 秒扫描并点击「中止」，最后按子进程退出码判定是否点中。
    """
    extra = ["--fake-stall"]
    for i, arg in enumerate(sys.argv):
        if arg == "--seconds" and i + 1 < len(sys.argv):
            extra.extend(["--seconds", sys.argv[i + 1]])
    if getattr(sys, "frozen", False):
        cmd = [sys.executable] + extra
    else:
        cmd = [sys.executable, os.path.abspath(__file__)] + extra

    print("启动模拟 WinSCP 无通信对话框 ...")
    try:
        child = subprocess.Popen(cmd, creationflags=0x08000000)  # CREATE_NO_WINDOW
    except Exception as exc:
        print("启动失败：%r" % (exc,))
        return 1

    # 等对话框真正建出来再开始扫描
    time.sleep(2.5)
    print("子进程 PID=%d，开始按生产逻辑扫描 ..." % child.pid)
    started = time.time()
    hit_at = None
    while time.time() - started < 45:
        if winscp_dismiss_stalled(allow_pids={child.pid}):
            hit_at = time.time() - started
            break
        if child.poll() is not None:
            break
        time.sleep(0.5)
    try:
        code = child.wait(timeout=5)
    except Exception:
        child.kill()
        code = -1

    # 42 = 被程序点中；0 = 倒计时走完自行关闭（说明没点中）；3 = 人工关闭
    if code == 42:
        print("结果：通过 —— 第 %.1f 秒点中「中止」，对话框自行关闭" % (hit_at or 0.0))
        log("测试重连：通过，第 %.1f 秒点中「中止」" % (hit_at or 0.0))
        return 0
    if code == 0:
        print("结果：未通过 —— 对话框倒计时走完自行关闭，说明没有被点到")
        log("测试重连：未通过，倒计时到期退出")
        return 1
    print("结果：未通过 —— 子进程退出码 %r，说明对话框没被点到" % code)
    log("测试重连：未通过，退出码 %r" % code)
    return 1


def _make_slot_script(index: int, delay: int) -> str:
    """为每个会话生成独立脚本副本，写入会话序号与延迟，避免并发抢同一个验证码。"""
    with open(SCRIPT_PATH, "r", encoding="utf-8") as f:
        content = f.read()
    content = content.replace("__SESSION_SLOT__ = 0", "__SESSION_SLOT__ = %d" % index)
    content = content.replace("__SESSION_DELAY__ = 0", "__SESSION_DELAY__ = %d" % delay)
    ensure_tmp()
    path = os.path.join(TMP_DIR, "xshell_otp_%d.py" % index)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    return path


def do_login(cfg: dict, manual_code: str = "", mode: str = "xshell", count: int = 1) -> str:
    """执行一次登录，返回给界面显示的状态文本。

    manual_code 非空时优先使用手动输入的验证码，无需配置 TOTP 种子。
    count 为要拉起的 Xshell 会话数量（1~4）。
    """
    secret = get_secret(cfg)
    manual = re.sub(r"\D", "", manual_code or "")

    if manual:
        if len(manual) < 6:
            return "手动验证码长度不足 6 位"
        source = "手动"
    elif secret:
        try:
            b32decode(secret)
        except Exception:
            return "TOTP 种子格式非法，应为 base32 字符串"
        source = "TOTP"
    else:
        return "未配置 TOTP 种子。可在「手动验证码」里填入 FreeOTP 的 6 位码后直接登录"

    src = find_session(cfg.get("session") or "")
    if not src:
        return "找不到 Xshell 会话文件（.xsh），请在「设置」里指定"
    exe = find_xshell(cfg.get("xshell") or "")
    if not exe:
        return "找不到 Xshell.exe，请在「设置」里指定安装路径"
    if not ensure_script_file():
        return "登录脚本缺失且无法自动生成：%s" % SCRIPT_PATH
    if not SCRIPT_PATH.isascii():
        log("警告：登录脚本路径含中文等非 ASCII 字符，Xshell 可能无法执行：%s" % SCRIPT_PATH)

    changed = False
    if src != (cfg.get("session") or ""):
        cfg["session"] = src
        changed = True
        log("自动探测到会话文件: %s" % src)
    if exe != (cfg.get("xshell") or ""):
        cfg["xshell"] = exe
        changed = True
        log("自动探测到 Xshell: %s" % exe)
    if changed:
        try:
            save_config(cfg)
        except Exception as exc:
            log("回写自动探测结果失败（不影响登录）: %r" % (exc,))

    ensure_tmp()
    clean_code_file()
    clean_status_file()
    write_auto_inputs(cfg, src)
    sess_user = read_session_account(src)
    cfg_user = (cfg.get("username") or "").strip()
    # 会话文件才代表当前机器的真实账号；配置里的旧值可能来自别人的机器
    who = (sess_user or cfg_user).strip()
    if cfg_user and sess_user and cfg_user != sess_user:
        cfg["username"] = sess_user
        try:
            save_config(cfg)
        except Exception as exc:
            log("回写会话账号失败（不影响登录）: %r" % (exc,))
        log("配置账号与本机会话不一致，改用会话账号: %s" % sess_user)
    if who:
        log("会话账号: %s" % who)

    pwd = get_password(cfg) if cfg.get("ssh_fill_password") else ""
    if pwd:
        try:
            with open(PWD_FILE, "w", encoding="utf-8") as f:
                f.write(pwd)
            log("已投递自定义登录口令，等待脚本回填")
        except Exception as exc:
            log("投递登录口令失败: %r" % (exc,))
    elif os.path.isfile(PWD_FILE):
        try:
            os.remove(PWD_FILE)
        except Exception:
            pass

    if source == "手动":
        write_code_file(manual, ttl=240)
    else:
        if cfg.get("auto_ntp", True):
            refresh_ntp_skew()
        feeder = CodeFeeder(cfg, duration=300)
        feeder.start()
        _FEEDERS.append(feeder)
        _FEEDERS[:] = [f for f in _FEEDERS if f.is_alive()]

    ensure_tmp()
    period = int(cfg.get("period", 30) or 30)
    try:
        count = max(1, min(4, int(count or 1)))
    except Exception:
        count = 1

    opened = 0
    stamp = time.strftime("%H%M%S")
    for index in range(1, count + 1):
        delay = (index - 1) * period + (5 if index > 1 else 0)
        try:
            slot_script = _make_slot_script(index, delay)
        except Exception as exc:
            log("生成第 %d 个会话脚本失败: %r" % (index, exc))
            continue
        dst = os.path.join(TMP_DIR, "session_%s_%d.xsh" % (stamp, index))
        try:
            patch_session(src, dst, slot_script, cfg)
        except Exception as exc:
            log("第 %d 个会话注入失败: %r" % (index, exc))
            continue
        try:
            subprocess.Popen([exe, dst], close_fds=True)
            opened += 1
        except Exception as exc:
            log("拉起第 %d 个 Xshell 会话失败: %r" % (index, exc))

    if opened == 0:
        return "拉起 Xshell 失败，请查看日志：%s" % log_path()

    log("已启动 %d 个登录会话（验证码来源=%s）" % (opened, source))

    if mode in ("web", "both"):
        start_web_login(cfg)

    prefix = "（账号 %s）" % who if who else ""
    note = ""
    if mode in ("web", "both") and not get_web_password(cfg):
        note = "；网页端未配置口令，只预填账号（设置 → 登录凭据 → 口令）"
    return "已拉起 %d 个 Xshell 会话%s（验证码来源：%s），等待二次认证提示…%s" % (
        opened, prefix, source, note)


# --------------------------------------------------------------------------
# 界面
# --------------------------------------------------------------------------
def ui_scale() -> float:
    try:
        dc = ctypes.windll.user32.GetDC(0)
        dpi = ctypes.windll.gdi32.GetDeviceCaps(dc, 88)
        ctypes.windll.user32.ReleaseDC(0, dc)
        return max(1.0, dpi / 96.0)
    except Exception:
        return 1.0


def enable_dpi_awareness() -> None:
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def run_gui():
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    enable_dpi_awareness()
    scale = ui_scale()
    ensure_script_file()
    cfg = load_config()
    # 记一行版本：日后排查时能直接从日志看出当时运行的是哪一版
    log("启动 BastionLogin %s（%s）" % (APP_VERSION, "打包版" if getattr(sys, "frozen", False) else "源码"))
    if not os.path.isfile(CFG_PATH):
        try:
            save_config(cfg)
            log("config.json 不存在，已生成默认配置: %s" % CFG_PATH)
        except Exception as exc:
            log("生成默认配置失败（目录可能只读）: %r" % (exc,))
    if sync_secret_blobs(cfg):
        try:
            save_config(cfg)
            log("已补齐种子双形态存储（DPAPI + 可移植）")
        except Exception as exc:
            log("补齐种子双形态后写配置失败: %r" % (exc,))
    start_ntp_refresher()
    set_log_dir(cfg)

    root = tk.Tk()
    root.title("堡垒机一键登录 %s" % APP_VERSION)
    root.tk.call("tk", "scaling", scale * 1.333)
    root.geometry("%dx%d" % (int(520 * scale), int(500 * scale)))
    root.minsize(int(520 * scale), int(480 * scale))
    root.resizable(True, True)

    style = ttk.Style(root)
    try:
        style.theme_use("vista")
    except Exception:
        pass
    style.configure("Title.TLabel", font=("Microsoft YaHei UI", 14, "bold"))
    style.configure("Sub.TLabel", font=("Microsoft YaHei UI", 9), foreground="#666")
    style.configure("Status.TLabel", font=("Microsoft YaHei UI", 9), foreground="#0b5fff")

    status_var = tk.StringVar(value="就绪")
    code_var = tk.StringVar(value="--")
    head_var = tk.StringVar(value="RIS 堡垒机")
    account_var = tk.StringVar(value="账号读取中… · 二次认证 TOTP")

    ttk.Label(root, textvariable=head_var, style="Title.TLabel").pack(pady=(14, 2))
    ttk.Label(root, textvariable=account_var, style="Sub.TLabel").pack()

    def refresh_account():
        sess = find_session(cfg.get("session") or "")
        fields = read_session_fields(sess) if sess else {}
        host = (cfg.get("host") or fields.get("Host") or "").strip()
        port = str(cfg.get("port") or fields.get("Port") or "").strip()
        title = "RIS 堡垒机"
        if host:
            title += "  %s%s" % (host, (":" + port) if port else "")
        head_var.set(title)
        who = (fields.get("UserName") or cfg.get("username") or "").strip()
        pwd_mode = "自定义口令" if get_password(cfg) else "Xshell 已存口令"
        if who:
            account_var.set("账号 %s · %s · 二次认证 TOTP" % (who, pwd_mode))
        elif sess:
            account_var.set("账号未识别（会话未保存用户名）· 二次认证 TOTP")
        else:
            account_var.set("账号未识别（未找到会话文件）· 二次认证 TOTP")

    refresh_account()

    if cfg.get("web_login", True):
        try:
            import importlib.util

            if importlib.util.find_spec("playwright") is None:
                status_var.set("未安装 playwright，网页登录会被跳过：请执行 python -m pip install playwright")
        except Exception:
            pass

    if not os.access(BASE_DIR, os.W_OK):
        status_var.set("程序目录不可写：请把程序放到 D:\\Tools 等可写目录，否则无法保存配置或释放登录脚本")

    code_frame = ttk.Frame(root)
    code_frame.pack(pady=12)
    ttk.Label(code_frame, text="当前验证码", font=("Microsoft YaHei", 9)).pack(side=tk.LEFT, padx=(0, 8))
    tk.Label(code_frame, textvariable=code_var, font=("Consolas", 20, "bold"), fg="#0a7d32").pack(side=tk.LEFT)

    manual_var = tk.StringVar()
    manual_frame = ttk.Frame(root)
    manual_frame.pack(pady=(0, 4))
    ttk.Label(manual_frame, text="手动验证码", font=("Microsoft YaHei", 9)).pack(side=tk.LEFT, padx=(0, 6))
    manual_entry = ttk.Entry(manual_frame, textvariable=manual_var, width=12, font=("Consolas", 12))
    manual_entry.pack(side=tk.LEFT)
    ttk.Label(manual_frame, text="填 FreeOTP 的 6 位码（未配种子时用）",
              font=("Microsoft YaHei", 8), foreground="#888").pack(side=tk.LEFT, padx=8)

    btn_frame = ttk.Frame(root)
    btn_frame.pack(pady=(4, 0))
    btn_frame2 = ttk.Frame(root)
    btn_frame2.pack(pady=(4, 0))
    session_count_var = tk.StringVar(value=str(cfg.get("session_count", 1) or 1))

    def refresh_code():
        secret = get_secret(cfg)
        if not secret:
            code_var.set("--")
            return
        try:
            off = current_offset(cfg)
            code = totp(secret, int(cfg.get("digits", 6)), int(cfg.get("period", 30)), cfg.get("algo", "SHA1"), off)
            code_var.set("%s  (%ds)" % (code, totp_remaining(int(cfg.get("period", 30)), off)))
        except Exception:
            code_var.set("配置错误")

    def on_login():
        status_var.set("正在准备…")
        root.update_idletasks()
        try:
            count = int(session_count_var.get())
        except Exception:
            count = 1
        count = max(1, min(4, count))
        cfg["session_count"] = count
        try:
            save_config(cfg)
        except Exception:
            pass
        msg = do_login(cfg, manual_var.get(), count=count)
        status_var.set(msg)
        refresh_account()
        if not msg.startswith("已拉起"):
            return
        manual_var.set("")
        base_ts = int(time.time())
        state = {"seen": False}

        def poll_status():
            try:
                if not root.winfo_exists():
                    return
            except Exception:
                return
            states = read_statuses(count)
            parts = []
            finished = 0
            for idx, (_ts, name, detail) in enumerate(states, 1):
                if not name:
                    parts.append("会话%d 等待启动" % idx)
                    continue
                if name == "shell":
                    parts.append("会话%d ✅ 已登录" % idx)
                    finished += 1
                elif name == "fail":
                    parts.append("会话%d ❌ 失败" % idx)
                    finished += 1
                elif name == "timeout":
                    parts.append("会话%d ⚠ 未识别" % idx)
                    finished += 1
                elif name == "otp":
                    parts.append("会话%d 已发送验证码" % idx)
                elif name == "ok":
                    parts.append("会话%d 认证通过" % idx)
                elif name == "asset":
                    parts.append("会话%d 已选资产" % idx)
                else:
                    parts.append("会话%d 准备中" % idx)
            if any(item[1] for item in states):
                state["seen"] = True
            summary = " | ".join(parts)
            if finished >= count:
                status_var.set("全部会话完成：" + summary)
                return
            elapsed = time.time() - base_ts
            if not state["seen"] and elapsed > 25:
                status_var.set(
                    "脚本未被执行：请在 Xshell 的 工具→选项→高级 中确认脚本功能已启用，"
                    "否则二次认证无法自动填写。")
                return
            status_var.set(summary)
            if elapsed < 300:
                root.after(1000, poll_status)
            else:
                status_var.set("等待超时：" + summary)

        root.after(800, poll_status)

    def on_test():
        refresh_code()
        secret = get_secret(cfg)
        if not secret:
            messagebox.showinfo(
                "未配置种子",
                "当前未配置 TOTP 种子，无法自动算码。\n\n"
                "两种用法：\n"
                "1) 直接在「手动验证码」里填 FreeOTP 的 6 位码，再点「一键登录」；\n"
                "2) 在「设置」里填入 base32 种子，之后完全免手输。")
            return
        off = current_offset(cfg)
        code = totp(secret, int(cfg.get("digits", 6)), int(cfg.get("period", 30)), cfg.get("algo", "SHA1"), off)
        messagebox.showinfo(
            "验证码自检",
            "当前验证码：%s\n剩余有效：%d 秒\n时钟补偿：%+d 秒\n\n"
            "请打开 FreeOTP 核对是否一致。\n"
            "若不一致，关闭本窗口后运行 诊断验证码.bat，按提示反推真实参数。"
            % (code, totp_remaining(int(cfg.get("period", 30)), off), off),
        )

    def on_settings():
        win = tk.Toplevel(root)
        win.title("设置")
        win.geometry("%dx%d" % (int(660 * scale), int(540 * scale)))
        win.minsize(int(620 * scale), int(470 * scale))
        win.transient(root)
        win.grab_set()

        sess_now = read_session_fields(find_session(cfg.get("session") or ""))
        secret_var = tk.StringVar(value=get_secret(cfg))
        digits_var = tk.StringVar(value=str(cfg.get("digits", 6)))
        period_var = tk.StringVar(value=str(cfg.get("period", 30)))
        algo_var = tk.StringVar(value=cfg.get("algo", "SHA1"))
        host_var = tk.StringVar(value=cfg.get("host") or sess_now.get("Host") or "")
        port_var = tk.StringVar(value=str(cfg.get("port") or sess_now.get("Port") or ""))
        user_var = tk.StringVar(value=sess_now.get("UserName") or cfg.get("username") or "")
        pwd_var = tk.StringVar(value=get_password(cfg))
        try:
            webpwd_var = tk.StringVar(
                value=dpapi_decrypt(cfg["web_password_enc"]) if cfg.get("web_password_enc") else "")
        except Exception:
            webpwd_var = tk.StringVar(value="")
        session_var = tk.StringVar(value=cfg.get("session", DEFAULT_SESSION))
        xshell_var = tk.StringVar(value=cfg.get("xshell", DEFAULT_XSHELL))
        asset_var = tk.StringVar(value=cfg.get("auto_asset", ""))
        pick_var = tk.StringVar(value=cfg.get("auto_asset_pick", ""))
        prompt_var = tk.StringVar(value=cfg.get("asset_prompt", ""))
        delay_var = tk.StringVar(value=str(cfg.get("asset_delay", 0) or 0))
        logdir_var = tk.StringVar(value=cfg.get("log_dir", ""))
        keep_var = tk.BooleanVar(value=bool(cfg.get("tcp_keepalive", False)))
        fill_pwd_var = tk.BooleanVar(value=bool(cfg.get("ssh_fill_password", False)))
        auto_rc_var = tk.BooleanVar(value=bool(cfg.get("winscp_auto_reconnect", True)))
        expected_var = tk.StringVar(value=cfg.get("expected_ip") or "")
        watch_var = tk.BooleanVar(value=bool(cfg.get("host_watch", True)))

        browser_choices = [
            "自动（Edge → Chrome → 自带 Chromium）",
            "Microsoft Edge",
            "Google Chrome",
            "Playwright 自带 Chromium（无需安装浏览器）",
        ]
        browser_values = {
            "自动（Edge → Chrome → 自带 Chromium）": "auto",
            "Microsoft Edge": "msedge",
            "Google Chrome": "chrome",
            "Playwright 自带 Chromium（无需安装浏览器）": "chromium",
        }
        browser_reverse = {v: k for k, v in browser_values.items()}
        browser_var = tk.StringVar(
            value=browser_reverse.get(cfg.get("web_browser", "auto"), browser_choices[0]))

        pad = {"padx": 8, "pady": 5}

        notebook = ttk.Notebook(win)
        notebook.pack(fill="both", expand=True, padx=10, pady=(10, 0))

        tab_login = ttk.Frame(notebook)
        tab_totp = ttk.Frame(notebook)
        tab_asset = ttk.Frame(notebook)
        notebook.add(tab_login, text="  登录  ")
        notebook.add(tab_totp, text="  二次认证  ")
        notebook.add(tab_asset, text="  资产与高级  ")

        # ---------- 登录 ----------
        g1 = ttk.Frame(tab_login)
        g1.pack(fill="both", expand=True, padx=14, pady=14)
        g1.columnconfigure(1, weight=1)

        ttk.Label(g1, text="主机").grid(row=0, column=0, sticky="e", **pad)
        ttk.Entry(g1, textvariable=host_var).grid(row=0, column=1, sticky="ew", **pad)
        ttk.Label(g1, text="端口").grid(row=0, column=2, sticky="e", **pad)
        ttk.Entry(g1, textvariable=port_var, width=8).grid(row=0, column=3, sticky="w", **pad)

        ttk.Label(g1, text="期望 IP").grid(row=1, column=0, sticky="e", **pad)
        ttk.Entry(g1, textvariable=expected_var).grid(row=1, column=1, columnspan=2, sticky="ew", **pad)
        ttk.Checkbutton(g1, text="地址监控", variable=watch_var).grid(
            row=1, column=3, sticky="w", **pad)
        ttk.Label(g1, text="期望 IP 留空则只校验能否解析到内网地址；填写后严格比对，多个用逗号分隔",
                  font=("Microsoft YaHei UI", 8), foreground="#888").grid(
            row=2, column=1, columnspan=3, sticky="w", padx=8, pady=(0, 4))

        ttk.Label(g1, text="账号").grid(row=3, column=0, sticky="e", **pad)
        ttk.Entry(g1, textvariable=user_var).grid(row=3, column=1, columnspan=3, sticky="ew", **pad)

        ttk.Label(g1, text="口令").grid(row=4, column=0, sticky="e", **pad)
        pwd_entry = ttk.Entry(g1, textvariable=pwd_var, show="\u2022")
        pwd_entry.grid(row=4, column=1, columnspan=2, sticky="ew", **pad)
        pwd_btn = ttk.Button(g1, text="显示", width=6)
        pwd_btn.grid(row=4, column=3, sticky="w", padx=6)

        def toggle_pwd():
            if pwd_btn["text"] == "显示":
                pwd_entry.configure(show="")
                pwd_btn.configure(text="隐藏")
            else:
                pwd_entry.configure(show="\u2022")
                pwd_btn.configure(text="显示")

        pwd_btn.configure(command=toggle_pwd)
        ttk.Label(g1, text="留空 = 沿用会话已存口令；勾选下方开关后才由脚本回填",
                  foreground="#888").grid(row=5, column=1, columnspan=3, sticky="w")

        ttk.Label(g1, text="网页口令").grid(row=6, column=0, sticky="e", **pad)
        webpwd_entry = ttk.Entry(g1, textvariable=webpwd_var, show="\u2022")
        webpwd_entry.grid(row=6, column=1, columnspan=2, sticky="ew", **pad)
        webpwd_btn = ttk.Button(g1, text="显示", width=6)
        webpwd_btn.grid(row=6, column=3, sticky="w", padx=6)

        def toggle_webpwd():
            if webpwd_btn["text"] == "显示":
                webpwd_entry.configure(show="")
                webpwd_btn.configure(text="隐藏")
            else:
                webpwd_entry.configure(show="\u2022")
                webpwd_btn.configure(text="显示")

        webpwd_btn.configure(command=toggle_webpwd)
        ttk.Label(g1, text="留空 = 与上面的登录口令相同",
                  foreground="#888").grid(row=7, column=1, columnspan=3, sticky="w")

        ttk.Label(g1, text="网页内核").grid(row=8, column=0, sticky="e", **pad)
        ttk.Combobox(g1, textvariable=browser_var, values=browser_choices,
                     state="readonly").grid(row=8, column=1, columnspan=2, sticky="ew", **pad)
        ttk.Button(g1, text="下载 Chromium", width=14,
                   command=lambda: install_chromium()).grid(row=8, column=3, sticky="w", padx=6)

        found = detect_browsers()
        found_names = [name for key, name in
                       (("msedge", "Edge"), ("chrome", "Chrome"), ("chromium", "自带 Chromium"))
                       if found.get(key)]
        tip = ("已检测到：" + "、".join(found_names)) if found_names else \
            "未检测到任何浏览器，请选「Playwright 自带 Chromium」并点「下载 Chromium」"
        ttk.Label(g1, text=tip, foreground="#888").grid(row=9, column=1, columnspan=3, sticky="w")

        ttk.Checkbutton(g1, text="由脚本回填 SSH 口令（实验性：Xshell 7/8）",
                        variable=fill_pwd_var).grid(row=10, column=1, columnspan=3, sticky="w", pady=(6, 0))

        # ---------- 二次认证 ----------
        g2 = ttk.Frame(tab_totp)
        g2.pack(fill="both", expand=True, padx=14, pady=14)
        g2.columnconfigure(1, weight=1)

        ttk.Label(g2, text="种子/链接").grid(row=0, column=0, sticky="e", **pad)
        secret_entry = ttk.Entry(g2, textvariable=secret_var, show="\u2022")
        secret_entry.grid(row=0, column=1, sticky="ew", **pad)
        show_btn = ttk.Button(g2, text="显示", width=6)
        show_btn.grid(row=0, column=2, sticky="w", padx=6)

        def toggle_secret():
            if show_btn["text"] == "显示":
                secret_entry.configure(show="")
                show_btn.configure(text="隐藏")
            else:
                secret_entry.configure(show="\u2022")
                show_btn.configure(text="显示")

        show_btn.configure(command=toggle_secret)
        ttk.Label(g2, text="支持直接粘贴 otpauth:// 链接，保存时自动解析密钥与参数",
                  foreground="#888").grid(row=1, column=1, columnspan=2, sticky="w")

        ttk.Label(g2, text="位数").grid(row=2, column=0, sticky="e", **pad)
        ttk.Combobox(g2, textvariable=digits_var, values=["6", "8"], width=6,
                     state="readonly").grid(row=2, column=1, sticky="w", **pad)
        ttk.Label(g2, text="周期(秒)").grid(row=2, column=2, sticky="e", **pad)
        ttk.Combobox(g2, textvariable=period_var, values=["30", "60"], width=6,
                     state="readonly").grid(row=2, column=3, sticky="w", **pad)
        ttk.Label(g2, text="算法").grid(row=3, column=0, sticky="e", **pad)
        ttk.Combobox(g2, textvariable=algo_var, values=ALGO_CHOICES,
                     width=8, state="readonly").grid(row=3, column=1, sticky="w", **pad)
        ttk.Label(g2, text="仅前三项是 TOTP 标准算法",
                  foreground="#888").grid(row=3, column=2, columnspan=2, sticky="w")
        g2.columnconfigure(1, weight=1)

        # ---------- 资产与高级 ----------
        g3 = ttk.Frame(tab_asset)
        g3.pack(fill="both", expand=True, padx=14, pady=14)
        g3.columnconfigure(1, weight=1)

        ttk.Label(g3, text="自动输入资产").grid(row=0, column=0, sticky="e", **pad)
        ttk.Entry(g3, textvariable=asset_var).grid(row=0, column=1, sticky="ew", **pad)
        ttk.Label(g3, text="IP/名称关键字，或纯数字序号", foreground="#888").grid(row=0, column=2, sticky="w")

        ttk.Label(g3, text="资产列表序号").grid(row=1, column=0, sticky="e", **pad)
        ttk.Entry(g3, textvariable=pick_var, width=8).grid(row=1, column=1, sticky="w", **pad)
        ttk.Label(g3, text="检索后出现列表时用，优先于关键字匹配", foreground="#888").grid(row=1, column=2, sticky="w")

        ttk.Label(g3, text="自定义提示词").grid(row=2, column=0, sticky="e", **pad)
        ttk.Entry(g3, textvariable=prompt_var).grid(row=2, column=1, sticky="ew", **pad)
        ttk.Label(g3, text="逗号分隔，如：资产,asset", foreground="#888").grid(row=2, column=2, sticky="w")

        ttk.Label(g3, text="盲发延迟(秒)").grid(row=3, column=0, sticky="e", **pad)
        ttk.Entry(g3, textvariable=delay_var, width=8).grid(row=3, column=1, sticky="w", **pad)
        ttk.Label(g3, text="提示不明显时填 8，0=只按提示", foreground="#888").grid(row=3, column=2, sticky="w")

        ttk.Separator(g3, orient="horizontal").grid(row=4, column=0, columnspan=3, sticky="ew", pady=8)

        ttk.Label(g3, text="会话文件").grid(row=5, column=0, sticky="e", **pad)
        ttk.Entry(g3, textvariable=session_var).grid(row=5, column=1, sticky="ew", **pad)
        ttk.Button(g3, text="浏览", width=6, command=lambda: session_var.set(
            filedialog.askopenfilename(filetypes=[("Xshell 会话", "*.xsh")]) or session_var.get()
        )).grid(row=5, column=2, sticky="w", padx=4)

        ttk.Label(g3, text="Xshell 路径").grid(row=6, column=0, sticky="e", **pad)
        ttk.Entry(g3, textvariable=xshell_var).grid(row=6, column=1, sticky="ew", **pad)
        ttk.Button(g3, text="浏览", width=6, command=lambda: xshell_var.set(
            filedialog.askopenfilename(filetypes=[("可执行文件", "*.exe")]) or xshell_var.get()
        )).grid(row=6, column=2, sticky="w", padx=4)

        ttk.Checkbutton(g3, text="启用 TCP Keepalive（降低空闲断连概率）",
                        variable=keep_var).grid(row=7, column=0, columnspan=3, sticky="w", pady=(6, 0))

        ttk.Checkbutton(g3, text="自动处理 WinSCP 无响应",
                        variable=auto_rc_var).grid(row=10, column=0, columnspan=3, sticky="w", pady=(6, 0))
        ttk.Label(g3, text="检测到「主机超过 N 秒无通信」提示时自动点中止，把 80 秒等待压缩到 20 秒左右",
                  foreground="#888").grid(row=11, column=1, columnspan=2, sticky="w")

        ttk.Label(g3, text="日志目录").grid(row=8, column=0, sticky="e", **pad)
        ttk.Entry(g3, textvariable=logdir_var).grid(row=8, column=1, sticky="ew", **pad)
        ttk.Button(g3, text="浏览", width=6, command=lambda: logdir_var.set(
            filedialog.askdirectory() or logdir_var.get()
        )).grid(row=8, column=2, sticky="w", padx=4)
        ttk.Label(g3, text="留空 = %TEMP%\\BastionLogin", foreground="#888").grid(
            row=9, column=1, columnspan=2, sticky="w")

        bar = ttk.Frame(win)
        bar.pack(fill="x", padx=12, pady=10)
        ttk.Button(bar, text="取消", width=10, command=win.destroy).pack(side="right", padx=6)
        ttk.Button(bar, text="保存", width=12, command=lambda: on_save()).pack(side="right")

        def on_save():
            raw = secret_var.get().strip()
            sec = raw.replace(" ", "")
            if raw.lower().startswith("otpauth://"):
                try:
                    info = parse_otpauth_uri(raw)
                except Exception as exc:
                    messagebox.showerror("链接解析失败", "%s\n\n请确认粘贴的是完整的 otpauth:// 链接。" % exc)
                    return
                if info["type"] != "totp":
                    messagebox.showerror(
                        "不支持的令牌类型",
                        "该链接是 %s（计数器型），本工具只支持 TOTP（时间型）。\n"
                        "计数器型令牌每次使用都会前进一格，无法按时间推算。" % info["type"].upper())
                    return
                sec = info["secret"]
                digits_var.set(str(info["digits"]))
                period_var.set(str(info["period"]))
                algo_var.set(info["algo"])
                secret_var.set(sec)
                messagebox.showinfo(
                    "已解析链接",
                    "标签：%s\n位数：%d\n周期：%ds\n算法：%s\n密钥长度：%d"
                    % (info["label"] or "(无)", info["digits"], info["period"],
                       info["algo"], len(sec)))
            if sec:
                try:
                    b32decode(sec)
                except Exception:
                    messagebox.showerror("格式错误", "TOTP 种子不是合法的 base32 字符串。\n常见形态：JBSWY3DPEHPK3PXP")
                    return

            if sec:
                cfg["secret_enc"] = dpapi_encrypt(sec)
                cfg["secret_portable"] = portable_encrypt(sec)
            else:
                cfg["secret_enc"] = ""
                cfg["secret_portable"] = ""
            cfg["digits"] = int(digits_var.get())
            cfg["period"] = int(period_var.get())
            cfg["algo"] = algo_var.get()
            cfg["host"] = host_var.get().strip()
            cfg["port"] = port_var.get().strip()
            cfg["expected_ip"] = expected_var.get().strip()
            cfg["host_watch"] = bool(watch_var.get())
            cfg["username"] = user_var.get().strip()
            pwd = pwd_var.get()
            cfg["password_enc"] = dpapi_encrypt(pwd) if pwd else ""
            webpwd = webpwd_var.get()
            cfg["web_password_enc"] = dpapi_encrypt(webpwd) if webpwd else ""
            cfg["web_browser"] = browser_values.get(browser_var.get(), "auto")
            cfg["ssh_fill_password"] = bool(fill_pwd_var.get())
            cfg["session"] = session_var.get().strip()
            cfg["xshell"] = xshell_var.get().strip()
            cfg["auto_asset"] = asset_var.get().strip()
            cfg["auto_asset_pick"] = pick_var.get().strip()
            cfg["asset_prompt"] = prompt_var.get().strip()
            try:
                cfg["asset_delay"] = max(0, int(float(delay_var.get().strip() or 0)))
            except Exception:
                cfg["asset_delay"] = 0
            cfg["tcp_keepalive"] = bool(keep_var.get())
            cfg["winscp_auto_reconnect"] = bool(auto_rc_var.get())
            cfg["log_dir"] = logdir_var.get().strip()
            try:
                save_config(cfg)
            except Exception as exc:
                messagebox.showerror("保存失败", "无法写入配置：%r" % (exc,))
                return
            set_log_dir(cfg)
            log_var.set("日志：%s" % log_path())
            watch["last"] = 0.0
            refresh_code()
            refresh_account()
            win.destroy()
            status_var.set("设置已保存")
    def diagnose_target():
        exe = os.path.join(BASE_DIR, "BastionDiagnose.exe")
        if getattr(sys, "frozen", False):
            return exe if os.path.isfile(exe) else ""
        return os.path.join(BASE_DIR, "诊断验证码.bat")

    def on_diagnose():
        target = diagnose_target()
        if not target or not os.path.isfile(target):
            messagebox.showinfo("诊断工具缺失", "请把 BastionDiagnose.exe 放在与主程序相同的目录。")
            return
        try:
            os.startfile(target)
        except Exception as exc:
            messagebox.showerror("无法启动诊断", "%r" % (exc,))

    def on_web_login():
        status_var.set("正在拉起网页登录…")
        root.update_idletasks()
        status_var.set(start_web_login(cfg))

    def on_winscp_keepalive():
        hok, hips, hdetail = check_host_resolution(cfg)
        if not hok:
            if not messagebox.askyesno(
                    "堡垒机地址解析异常",
                    hdetail + "\n\n是否仍然继续设置保活？"):
                status_var.set("已取消：请先解决地址解析问题")
                return
            log("用户忽略地址解析异常继续设置保活：%s" % "、".join(hips))
        pids = winscp_pids()
        if pids:
            if not messagebox.askyesno(
                    "需要先关闭 WinSCP",
                    "检测到 %d 个 WinSCP 正在运行。\n\n"
                    "WinSCP 会把配置读进内存，退出时整体回写注册表，\n"
                    "运行期间写入会被覆盖，等于没设置。\n\n"
                    "是否现在结束这些 WinSCP 进程并继续？" % len(pids)):
                status_var.set("已取消：请先关闭 WinSCP 再点一次")
                return
            for pid in pids:
                subprocess.run(["taskkill", "/PID", pid, "/T", "/F"],
                               capture_output=True,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            time.sleep(2.5)
            if winscp_pids():
                messagebox.showwarning("仍有关闭失败的进程",
                                       "部分 WinSCP 进程未能结束，请手动关闭后重试。")
                return
        ok, detail = apply_winscp_keepalive(cfg)
        if ok:
            status_var.set("WinSCP 保活：%s" % winscp_keepalive_state())
            messagebox.showinfo(
                "WinSCP 保活已设置",
                detail + "\n\n"
                "从网页堡垒机重新拉起 WinSCP 即可生效。\n\n"
                "说明：关闭缓冲优化后大文件传输速度可能略降，这是 WinSCP 官方\n"
                "针对「主机超过 15 秒无通信」给出的建议配置。")
        else:
            status_var.set("WinSCP 保活设置失败")
            messagebox.showerror("WinSCP 保活设置失败", detail)

    def on_check_host():
        host = (cfg.get("host") or "").strip()
        if not host:
            sess = find_session(cfg.get("session") or "")
            host = (read_session_fields(sess).get("Host") or "").strip() if sess else ""
            if host:
                cfg["host"] = host
        if not host:
            messagebox.showinfo(
                "地址检查",
                "还没有堡垒机主机地址。\n\n请先在「设置 → 登录 → 主机」里填写。")
            return
        status_var.set("正在检查 %s …" % host)
        root.update_idletasks()
        ok, text = check_host_report(cfg)
        if ok:
            status_var.set("地址检查通过")
            log("地址检查通过：%s" % host)
            messagebox.showinfo("地址检查", text)
        else:
            status_var.set("地址检查异常")
            log("地址检查异常：%s" % text.replace("\n", " "))
            messagebox.showwarning("地址检查", text)

    def on_winscp_reopen():
        status_var.set("正在读取 WinSCP 会话…")
        root.update_idletasks()
        msg = winscp_reopen()
        first = (msg.splitlines() or [""])[0]
        status_var.set(first)
        messagebox.showinfo("WinSCP 会话接力", msg)

    test_rec = {"busy": False, "result": ""}

    def on_test_reconnect(auto=False):
        """生成一个与 WinSCP 同构的模拟弹窗，立刻验证自动点击链路。

        真实卡死要挂机几十分钟才偶发一次，等不起；这里用同一套识别代码
        处理自造的对话框，几秒就能确认「弹窗 → 点中止 → 重连」是否有效。
        auto=True 时不弹提示框，写日志后自动退出，供 --gui-autotest 冒烟测试用。
        """
        if test_rec["busy"]:
            return
        test_rec["busy"] = True
        test_rec["result"] = ""
        status_var.set("正在触发模拟弹窗，等待自动点击（约 3 秒）…")
        if getattr(sys, "frozen", False):
            cmd = [sys.executable, "--fake-stall"]
        else:
            cmd = [sys.executable, os.path.abspath(__file__), "--fake-stall"]

        def worker():
            # 整体兜底：任何异常都必须复位 busy，否则界面会永久停在「正在触发」
            try:
                try:
                    child = spawn_child(
                        cmd, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                except Exception as exc:
                    test_rec["result"] = "启动模拟对话框失败：%r" % (exc,)
                    return
                started = time.time()
                hit = None
                while time.time() - started < 45:
                    try:
                        if winscp_dismiss_stalled(allow_pids={child.pid}):
                            hit = time.time() - started
                            break
                    except Exception as exc:
                        log("测试重连扫描出错: %r" % (exc,))
                    if child.poll() is not None:
                        break
                    time.sleep(0.5)
                try:
                    code = child.wait(timeout=5)
                except Exception:
                    child.kill()
                    code = -1
                # 42 = 被程序点中；0 = 倒计时走完自行关闭（没点中）
                if code == 42:
                    test_rec["result"] = "通过：第 %.1f 秒点中「中止」，自动重连链路正常" % (hit or 0.0)
                elif code == 0:
                    test_rec["result"] = "未通过：对话框倒计时走完自行关闭，没有被点到"
                else:
                    test_rec["result"] = "未通过：模拟对话框没有被点到（退出码 %r）" % code
            except Exception as exc:
                test_rec["result"] = "测试过程出错：%r" % (exc,)
            finally:
                test_rec["busy"] = False

        threading.Thread(target=worker, daemon=True).start()

        def poll():
            if test_rec["busy"]:
                root.after(300, poll)
                return
            status_var.set(test_rec["result"])
            log("测试重连（界面）：" + test_rec["result"])
            if auto:
                root.after(400, root.destroy)
                return
            if test_rec["result"].startswith("通过"):
                messagebox.showinfo(
                    "测试重连",
                    test_rec["result"] + "\n\n"
                    "模拟弹窗的窗口类、按钮类和文字与 WinSCP 完全一致，\n"
                    "所以真实出现「主机无通信」时也会被同样点掉并重连。")
            else:
                messagebox.showwarning("测试重连", test_rec["result"])

        root.after(300, poll)

    ttk.Button(btn_frame, text="Xshell 登录", width=12, command=on_login).pack(side=tk.LEFT, padx=5)
    ttk.Label(btn_frame, text="会话数").pack(side=tk.LEFT, padx=(8, 2))
    ttk.Combobox(btn_frame, textvariable=session_count_var, values=["1", "2", "3", "4"],
                 width=3, state="readonly").pack(side=tk.LEFT)
    ttk.Button(btn_frame, text="网页登录", width=10, command=on_web_login).pack(side=tk.LEFT, padx=(12, 5))

    ttk.Button(btn_frame2, text="验证码自检", width=11, command=on_test).pack(side=tk.LEFT, padx=4)
    ttk.Button(btn_frame2, text="诊断", width=7, command=on_diagnose).pack(side=tk.LEFT, padx=4)
    ttk.Button(btn_frame2, text="WinSCP保活", width=11, command=on_winscp_keepalive).pack(side=tk.LEFT, padx=4)
    ttk.Button(btn_frame2, text="设置", width=7, command=on_settings).pack(side=tk.LEFT, padx=4)

    status_label = ttk.Label(root, textvariable=status_var, style="Status.TLabel",
                             wraplength=int(460 * scale), justify="center")
    status_label.pack(pady=(10, 2))

    host_note_var = tk.StringVar(value="")
    host_note = ttk.Label(root, textvariable=host_note_var,
                          font=("Microsoft YaHei UI", 8), foreground="#888")
    host_note.pack(pady=(0, 8))

    def on_resize(event):
        if event.widget is root:
            wrap = max(300, event.width - int(60 * scale))
            status_label.configure(wraplength=wrap)
            host_note.configure(wraplength=wrap)

    root.bind("<Configure>", on_resize)

    bottom = ttk.Frame(root)
    bottom.pack(side=tk.BOTTOM, fill="x", padx=8, pady=(0, 4))
    ttk.Button(bottom, text="地址检查", width=9, command=on_check_host).pack(side=tk.RIGHT)
    ttk.Button(bottom, text="测试重连", width=9,
               command=on_test_reconnect).pack(side=tk.RIGHT, padx=(0, 6))
    ttk.Button(bottom, text="重开 WinSCP", width=12,
               command=on_winscp_reopen).pack(side=tk.RIGHT, padx=(0, 6))
    log_var = tk.StringVar(value="日志：%s" % log_path())
    ttk.Label(bottom, textvariable=log_var, font=("Microsoft YaHei UI", 7),
              foreground="#999").pack(side=tk.LEFT)

    # 每 30 秒在后台轻量解析一次，异常就标红。VPN 接管 DNS 是间歇性的，
    # 等用户上传文件失败再查就晚了，这里让它自己冒出来。
    # baseline 记录本次运行首次解析到的内网地址，之后解析结果与它不符就报警，
    # 这样用户不填「期望 IP」也能发现中途被 VPN 换掉的地址。
    watch = {"busy": False, "last": 0.0, "baseline": {}}

    def watch_tick():
        if watch["busy"] or not cfg.get("host_watch", True):
            return
        now = time.monotonic()
        if watch["last"] and now - watch["last"] < 30:
            return
        watch["last"] = now
        sess = find_session(cfg.get("session") or "")
        fields = read_session_fields(sess) if sess else {}
        host = (cfg.get("host") or fields.get("Host") or "").strip()
        if not host or _IPV4_RE.match(host):
            host_note_var.set("")
            return
        expected = split_ip_list(cfg.get("expected_ip") or "")
        watch["busy"] = True

        def finish(ips):
            watch["busy"] = False
            if not root.winfo_exists():
                return
            private = [x for x in ips if _ip_is_private(x)]
            good = False
            if not ips:
                text = "⚠ %s 无法解析，网络可能已断开" % host
            elif expected:
                good = bool(set(expected) & set(ips))
                text = ("✓ %s -> %s" % (host, "、".join(ips))) if good else (
                    "⚠ %s -> %s（期望 %s）" % (host, "、".join(ips), "、".join(expected)))
            elif private:
                base = watch["baseline"].get(host.lower())
                if base is None:
                    watch["baseline"][host.lower()] = list(private)
                    good = True
                    text = "✓ %s -> %s" % (host, "、".join(ips))
                elif set(base) & set(ips):
                    good = True
                    text = "✓ %s -> %s" % (host, "、".join(ips))
                else:
                    text = "⚠ %s 地址变了：%s -> %s" % (
                        host, "、".join(base), "、".join(ips))
            else:
                text = "⚠ %s -> %s 像是公网地址，VPN 可能接管了 DNS" % (host, "、".join(ips))
            host_note.configure(foreground="#888" if good else "#c00")
            host_note_var.set(text)

        def work():
            ips = resolve_host_ips(host)
            try:
                root.after(0, lambda: finish(ips))
            except Exception:
                pass

        threading.Thread(target=work, daemon=True).start()

    def tick():
        if root.winfo_exists():
            refresh_code()
            watch_tick()
            auto_tick()
            root.after(1000, tick)

    # 后台每 2 秒扫一次 WinSCP 的「无通信」对话框，出现就替用户点「中止」，
    # 让 WinSCP 走自己的自动重连（比等它 60 秒后自行放弃快得多）。
    auto_state = {"last": 0.0, "hits": 0}

    def auto_tick():
        if not cfg.get("winscp_auto_reconnect", True):
            return
        now = time.monotonic()
        if now - auto_state["last"] < 2:
            return
        auto_state["last"] = now
        try:
            n = winscp_dismiss_stalled()
        except Exception as exc:
            log("自动重连检查失败: %r" % (exc,))
            return
        if n:
            auto_state["hits"] += n
            status_var.set("已自动中止卡住的 WinSCP 连接，正在重连…")

    tick()

    def on_close():
        stop_feeders()
        # 必须收拾子进程：它们复用主进程的 _MEI 解压目录，残留在退出时会报
        # 「Failed to remove temporary directory」并留下上百 MB 垃圾。
        # 只杀自己登记过的 PID，不做全量进程枚举——那要花三四秒，退出会很卡。
        # 旧版本遗留的孤儿由下次点「网页登录」时的 stop_web_login 兜底清理。
        try:
            n = kill_spawned_children()
            if n:
                log("退出时已结束 %d 个后台子进程" % n)
        except Exception as exc:
            log("退出时结束后台子进程失败: %r" % (exc,))
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)
    if not get_secret(cfg):
        root.after(300, on_settings)
    if "--gui-autotest" in sys.argv:
        # 冒烟测试：自动点一次「测试重连」，结果写日志后关闭窗口
        log("GUI 冒烟测试：自动触发测试重连")
        root.after(1500, lambda: on_test_reconnect(auto=True))
    root.mainloop()


# --------------------------------------------------------------------------
# 自检
# --------------------------------------------------------------------------
def _selftest_fake_dialog():
    """启动 --fake-stall 子进程，验证模拟对话框的文字可读、按钮能被点中。

    这条专门防「测试工具本身失效」：此前的缺陷正是对话框文字全为空，
    识别逻辑一条都命不中，却因退出码为 0 被误报成通过。
    """
    cmd = [sys.executable]
    if not getattr(sys, "frozen", False):
        cmd.append(os.path.abspath(__file__))
    cmd += ["--fake-stall", "--seconds", "20"]
    try:
        child = subprocess.Popen(cmd, creationflags=0x08000000)
    except Exception as exc:
        return False, "启动失败 %r" % (exc,)
    try:
        texts, deadline = [], time.time() + 25
        while time.time() < deadline:
            for hwnd, _title, cls in _win_enum_top_windows():
                if (cls or "").lower() != "tmessageform":
                    continue
                if _win_window_pid(hwnd) != child.pid:
                    continue
                texts = [t.strip() for _h, _c, t in _win_enum_child_texts(hwnd)
                         if t and t.strip()]
                break
            if texts:
                break
            time.sleep(0.3)
        if not texts:
            return False, "控件文字为空（ctypes 参数类型可能没声明）"
        blob = " ".join(texts)
        if not any(h in blob for h in WINSCP_DIALOG_HINTS):
            return False, "提示文字不符：%r" % blob[:40]
        if not any(WINSCP_COUNTDOWN_RE.search(t) for t in texts):
            return False, "按钮缺少倒计时：%r" % blob[:40]
        if not winscp_dismiss_stalled(allow_pids={child.pid}):
            return False, "扫描未命中该窗口"
        try:
            code = child.wait(timeout=8)
        except Exception:
            return False, "点中后窗口未关闭"
        if code != 42:
            return False, "退出码 %r，应为 42（被程序点中）" % code
        return True, "文字/倒计时/点击全部正确"
    finally:
        if child.poll() is None:
            child.kill()


def selftest():
    if sys.stdout is None:
        ensure_tmp()
        sys.stdout = open(os.path.join(TMP_DIR, "selftest.log"), "w", encoding="utf-8")
    print("== 配置项自检 ==")
    algo_ok = "SHA224" in ALGO_CHOICES and "MD5" in ALGO_CHOICES
    print("  算法选项                     %s  %s"
          % (",".join(ALGO_CHOICES), "PASS" if algo_ok else "FAIL"))

    print("== 地址解析自检 ==")
    ok_all = algo_ok
    private_cases = [
        ("10.11.32.244", True), ("28.0.0.56", False), ("192.168.1.1", True),
        ("172.16.0.1", True), ("172.32.0.1", False), ("127.0.0.1", True),
        ("169.254.1.1", True), ("8.8.8.8", False), ("", False),
    ]
    for ip, want in private_cases:
        got = _ip_is_private(ip)
        print("  内网判定 %-14s expect=%-5s got=%-5s %s"
              % (ip or "''", want, got, "PASS" if got == want else "FAIL"))
        ok_all = ok_all and got == want

    skip_ok, skip_ips, _ = check_host_resolution({"host": ""})
    print("  未配置主机时跳过                 %s" % ("PASS" if skip_ok and not skip_ips else "FAIL"))
    ok_all = ok_all and skip_ok and not skip_ips

    ip_ok, ip_ips, _ = check_host_resolution({"host": "10.11.32.244"})
    print("  主机写成 IP 时直接放行           %s (%s)"
          % ("PASS" if ip_ok and ip_ips == ["10.11.32.244"] else "FAIL", ip_ips))
    ok_all = ok_all and ip_ok and ip_ips == ["10.11.32.244"]

    got = split_ip_list("10.1.1.1, 10.1.1.2;10.1.1.3")
    want = ["10.1.1.1", "10.1.1.2", "10.1.1.3"]
    print("  期望 IP 列表拆分                 %s (%s)"
          % ("PASS" if got == want else "FAIL", got))
    ok_all = ok_all and got == want

    print("== 网段判定自检 ==")
    subnet_cases = [
        ("10.11.32.244", "10.11.32.88", 24, True),
        ("10.11.32.244", "10.11.33.88", 24, False),
        ("10.15.128.170", "10.15.135.255", 21, True),
        ("10.15.128.170", "10.15.136.1", 21, False),
        ("28.0.0.56", "10.11.32.88", 24, False),
    ]
    for ip1, ip2, prefix, want_sn in subnet_cases:
        got_sn = same_subnet(ip1, ip2, prefix)
        print("  %-30s expect=%-5s got=%-5s %s"
              % ("%s/%d vs %s" % (ip1, prefix, ip2), want_sn, got_sn,
                 "PASS" if got_sn == want_sn else "FAIL"))
        ok_all = ok_all and got_sn == want_sn

    int_ok = (_ip_to_int("0.0.0.1") == 1 and _ip_to_int("255.255.255.255") == 0xFFFFFFFF
              and _ip_to_int("10.11.32.244") == 0x0A0B20F4 and _ip_to_int("bad") is None)
    print("  IP 转整数                       %s" % ("PASS" if int_ok else "FAIL"))
    ok_all = ok_all and int_ok

    print("== 本机网络探测（取不到不影响结果）==")
    nets = local_networks()
    if nets:
        for ip, prefix, alias in nets[:3]:
            print("  %s/%d  %s" % (ip, prefix, alias))
    else:
        print("  (未取到网卡信息)")
    dns_list = local_dns_servers()
    print("  DNS: %s" % ("、".join(dns_list) if dns_list else "(未取到)"))

    print("== WinSCP 自动重连自检 ==")
    hint_ok = len(WINSCP_DIALOG_HINTS) == 3 and "无通信" in WINSCP_DIALOG_HINTS
    print("  文字关键字 %s  %s"
          % ("/".join(WINSCP_DIALOG_HINTS), "PASS" if hint_ok else "FAIL"))
    ok_all = ok_all and hint_ok
    abort_ok = any("中止" in t for t in WINSCP_ABORT_TEXTS)
    print("  点击按钮   %s  %s"
          % ("/".join(WINSCP_ABORT_TEXTS), "PASS" if abort_ok else "FAIL"))
    ok_all = ok_all and abort_ok
    # WinSCP 用 Delphi 的 TMessageForm / TMessageButton，不是系统 #32770 / Button
    cls_ok = ("tmessageform" in WINSCP_DIALOG_CLASSES
              and "tmessagebutton" in WINSCP_BUTTON_CLASSES)
    print("  对话框类名 TMessageForm/TMessageButton  %s" % ("PASS" if cls_ok else "FAIL"))
    ok_all = ok_all and cls_ok
    # 倒计时结构特征：换语言包后仍能识别
    cd_cases = [
        ("中止(A) (29 s)", True),
        ("Abort (29 s)", True),
        ("Stop (12 s)", True),
        ("中止(A)", False),
        ("帮助(H)", False),
        ("是(&Y)", False),
    ]
    cd_ok = True
    for text, want in cd_cases:
        got_cd = bool(WINSCP_COUNTDOWN_RE.search(text))
        if got_cd != want:
            cd_ok = False
            print("  倒计时识别 %-18r expect=%-5s got=%-5s FAIL" % (text, want, got_cd))
    print("  倒计时识别（6 个用例）            %s" % ("PASS" if cd_ok else "FAIL"))
    ok_all = ok_all and cd_ok
    # 重连阶段的提示不应匹配，否则会打断恢复流程
    safe_text = "等待服务端应答时发生超时"
    no_fp = not any(h.lower() in safe_text.lower() for h in WINSCP_DIALOG_HINTS)
    print("  不误点重连提示                   %s" % ("PASS" if no_fp else "FAIL"))
    ok_all = ok_all and no_fp
    # 端到端验证：模拟对话框能建出正确文字，且能被生产代码点掉
    fake_ok, fake_detail = _selftest_fake_dialog()
    print("  模拟对话框端到端                 %s  %s"
          % ("PASS" if fake_ok else "FAIL", fake_detail))
    ok_all = ok_all and fake_ok

    print("== WinSCP 参数自检 ==")
    want_stable = {"Timeout": 15}
    got_stable = dict(WINSCP_STABILITY)
    print("  传输超时参数 %-34s %s"
          % (got_stable, "PASS" if got_stable == want_stable else "FAIL"))
    ok_all = ok_all and got_stable == want_stable
    timeout_sec = got_stable.get("Timeout", 0)
    print("  Timeout 必须 > 0（0 会变成 0 秒超时） %s"
          % ("PASS" if timeout_sec > 0 else "FAIL"))
    ok_all = ok_all and timeout_sec > 0
    stall_ok = WINSCP_REOPEN_STALL_MS == 30000 and WINSCP_REOPEN_STALL_MS > timeout_sec * 1000
    print("  停滞重连 %d 秒（必须 >%d 秒）      %s"
          % (WINSCP_REOPEN_STALL_MS // 1000, timeout_sec, "PASS" if stall_ok else "FAIL"))
    ok_all = ok_all and stall_ok
    keepalive_ok = (WINSCP_PING_TYPE == 2 and WINSCP_PING_MINUTES * 60
                    + WINSCP_PING_SECS == 30)
    print("  保活 30 秒（类型=哑命令）        %s" % ("PASS" if keepalive_ok else "FAIL"))
    ok_all = ok_all and keepalive_ok

    print("== TOTP 自检（RFC 6238 官方测试向量）==")
    secret_ascii = "12345678901234567890"
    secret_b32 = base64.b32encode(secret_ascii.encode()).decode()
    print("seed(base32) =", secret_b32)
    vectors = [(59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924")]
    for ts, expect in vectors:
        counter = ts // 30
        digest = hmac.new(secret_ascii.encode(), struct.pack(">Q", counter), hashlib.sha1).digest()
        off = digest[-1] & 0x0F
        code = ((digest[off] & 0x7F) << 24 | (digest[off + 1] & 0xFF) << 16
                | (digest[off + 2] & 0xFF) << 8 | (digest[off + 3] & 0xFF)) % (10 ** 8)
        got = str(code).zfill(8)
        flag = "PASS" if got == expect else "FAIL"
        if got != expect:
            ok_all = False
        print("  t=%-12s expect=%s got=%s  %s" % (ts, expect, got, flag))

    print("== DPAPI 往返自检 ==")
    try:
        probe = "SELFTEST-种子-验证-123456"
        enc = dpapi_encrypt(probe)
        dec = dpapi_decrypt(enc)
        print("  encrypt->%d chars, decrypt match=%s" % (len(enc), dec == probe))
        ok_all = ok_all and dec == probe
    except Exception as exc:
        print("  FAIL %r" % (exc,))
        ok_all = False

    print("== 可移植种子自检 ==")
    try:
        probe = "SELFTEST-portable-123456"
        blob = portable_encrypt(probe)
        dec = portable_decrypt(blob)
        print("  ChaCha20+HMAC 往返           %s" % ("PASS" if dec == probe else "FAIL"))
        ok_all = ok_all and dec == probe

        raw = bytearray(base64.b64decode(blob[3:]))
        raw[13] ^= 0x01
        tampered = "P1:" + base64.b64encode(bytes(raw)).decode("ascii")
        try:
            portable_decrypt(tampered)
            print("  篡改检测                     FAIL（未抛异常）")
            ok_all = False
        except Exception:
            print("  篡改检测                     PASS")

        _SECRET_CACHE["token"] = None
        got = get_secret({"secret_enc": "", "secret_portable": blob})
        print("  模拟换机（仅可移植副本）     %s" % ("PASS" if got == probe else "FAIL"))
        ok_all = ok_all and got == probe
    except Exception as exc:
        print("  FAIL %r" % (exc,))
        ok_all = False

    print("== 会话注入自检 ==")
    cfg = load_config()
    # 用固定测试配置，避免用户真实配置（账号/口令）影响断言
    patch_cfg = {
        "username": "", "host": "", "port": "", "password_enc": "",
        "ssh_fill_password": False, "tcp_keepalive": False,
    }

    def check_patch(name, content, with_auth=True):
        nonlocal ok_all
        ensure_tmp()
        src_path = os.path.join(TMP_DIR, "selftest_src.xsh")
        dst_path = os.path.join(TMP_DIR, "selftest_dst.xsh")
        with open(src_path, "wb") as f:
            f.write(b"\xff\xfe" + content.encode("utf-16-le"))
        patch_session(src_path, dst_path, SCRIPT_PATH, patch_cfg)
        with open(dst_path, "rb") as f:
            text = f.read().decode("utf-16-le")
        checks = {
            "UseInitScript=1": "UseInitScript=1" in text,
            "ScriptPath 指向脚本": SCRIPT_PATH in text,
            "UseExpectSend=0": "UseExpectSend=0" in text,
        }
        if with_auth:
            checks["原有用户名保留"] = "UserName=selftest" in text
            checks["原有密码保留"] = "Password=keepme" in text
        for key, value in checks.items():
            print("  [%s] %-22s %s" % (name, key, "PASS" if value else "FAIL"))
            ok_all = ok_all and value
        os.remove(src_path)
        os.remove(dst_path)

    check_patch("缺键会话", (
        "[CONNECTION]\r\nProtocol=SSH\r\n"
        "[CONNECTION:AUTHENTICATION]\r\nUserName=selftest\r\nPassword=keepme\r\n"
        "[CONNECTION:SSH]\r\nPort=22\r\n"))
    check_patch("缺段会话", (
        "[CONNECTION]\r\nProtocol=SSH\r\n"
        "[CONNECTION:SSH]\r\nPort=22\r\n"), with_auth=False)

    print("== 会话账号读取自检 ==")
    ensure_tmp()
    probe_path = os.path.join(TMP_DIR, "selftest_account.xsh")
    with open(probe_path, "wb") as f:
        f.write(b"\xff\xfe" + (
            "[CONNECTION:AUTHENTICATION]\r\nUserName=selftest_user\r\nPassword=x\r\n"
            "[CONNECTION:SSH]\r\nUserName=wrong_section\r\n").encode("utf-16-le"))
    got = read_session_account(probe_path)
    print("  读取 UserName                 %s (%s)" % ("PASS" if got == "selftest_user" else "FAIL", got))
    ok_all = ok_all and got == "selftest_user"
    os.remove(probe_path)

    print("== 帐号/资产提示匹配自检 ==")
    try:
        import xshell_otp

        pending = [
            ("account", "1", xshell_otp.MARK_ACCOUNT),
            ("asset", "141", xshell_otp.MARK_ASSET_SEARCH),
            ("asset_pick", "2", xshell_otp.MARK_ASSET_PICK),
        ]
        cases = [
            ("请选择登录帐号：\n1. default\n2. linuxAdmin", 0),
            ("请输入资产编号或关键字进行检索：", 1),
            ("请选择资产：\n1. 192.0.2.141\n2. 192.0.2.142", 2),
            ("root@bastion-host:~# ", None),
        ]
        for text, expect in cases:
            got = xshell_otp._pick_action(text, pending)
            label = text.splitlines()[0][:22]
            print("  %-24s expect=%-4s got=%-4s %s"
                  % (label, expect, got, "PASS" if got == expect else "FAIL"))
            ok_all = ok_all and got == expect

        shell_cases = [
            ("root@bastion-host:~# ", True),
            ("user@host:/opt$ ", True),
            ("请选择资产序号: ", False),
        ]
        for text, expect in shell_cases:
            got_shell = xshell_otp._at_shell_prompt(text)
            print("  shell 识别 %-16s expect=%-5s got=%-5s %s"
                  % (repr(text[:14]), expect, got_shell, "PASS" if got_shell == expect else "FAIL"))
            ok_all = ok_all and got_shell == expect
    except Exception as exc:
        print("  FAIL %r" % (exc,))
        ok_all = False

    print("== 目标资产列表自检 ==")
    try:
        import xshell_otp

        menu = (
            "已选择：未分类资产\n目标资产列表\n"
            "序号: IP 地址                                  名称(说明) *\n"
            "   1: 192.0.2.141                              centos6.5_x64_test_server\n"
            "   2: 192.0.2.93                               ubuntu_x64_test_server\n"
            "请选择目标资产：")
        list_cases = [
            ("192.0.2.141", "1"),
            ("192.0.2.93", "2"),
            ("141", "1"),
            ("999", ""),
        ]
        for keyword, expect in list_cases:
            got = xshell_otp._pick_from_list(menu, keyword)
            print("  列表匹配 %-12s expect=%-3s got=%-3s %s"
                  % (keyword, repr(expect), repr(got), "PASS" if got == expect else "FAIL"))
            ok_all = ok_all and got == expect

        pending_list = [("asset_list", "", xshell_otp.MARK_TARGET_LIST)]
        got_idx = xshell_otp._pick_action(menu, pending_list)
        print("  目标资产提示识别              %s" % ("PASS" if got_idx == 0 else "FAIL"))
        ok_all = ok_all and got_idx == 0

        ensure_tmp()
        asset_path = os.path.join(TMP_DIR, "asset.txt")
        saved_asset = None
        if os.path.isfile(asset_path):
            with open(asset_path, "r", encoding="utf-8") as f:
                saved_asset = f.read()
            os.remove(asset_path)
        hint_path = os.path.join(TMP_DIR, "session_hint.txt")
        with open(hint_path, "w", encoding="utf-8") as f:
            f.write("堡垒141")
        hint_keyword = xshell_otp._keyword()
        print("  会话名推断关键字 %-8s %s"
              % (hint_keyword, "PASS" if hint_keyword == "141" else "FAIL"))
        ok_all = ok_all and hint_keyword == "141"
        os.remove(hint_path)
        if saved_asset is not None:
            with open(asset_path, "w", encoding="utf-8") as f:
                f.write(saved_asset)

        num_ok = xshell_otp._is_pick_number("1") and not xshell_otp._is_pick_number("192.0.2.141")
        print("  纯数字/关键字区分             %s" % ("PASS" if num_ok else "FAIL"))
        ok_all = ok_all and num_ok
    except Exception as exc:
        print("  FAIL %r" % (exc,))
        ok_all = False

    print("== 路径探测自检（找不到不算失败）==")
    sess = find_session(cfg.get("session") or "")
    xsh = find_xshell(cfg.get("xshell") or "")
    print("  会话文件: %s" % (sess or "(未找到，需在设置里指定)"))
    print("  Xshell  : %s" % (xsh or "(未找到，需在设置里指定)"))

    print("\n结果：", "全部通过" if ok_all else "存在失败项")
    return 0 if ok_all else 1


def cli_check_host() -> int:
    """供脚本调用的地址检查：读取配置并弹窗显示结果。

    检查内容全部来自运行环境（本机网卡、DNS 服务器、实际解析结果），
    不依赖任何写死的地址，换堡垒机或换网络都不用改脚本。
    """
    cfg = load_config()
    if not (cfg.get("host") or "").strip():
        sess = find_session(cfg.get("session") or "")
        host = (read_session_fields(sess).get("Host") or "").strip() if sess else ""
        if host:
            cfg["host"] = host

    ok, text = check_host_report(cfg)
    log("地址检查（脚本调用）：%s" % ("正常" if ok else "异常"))
    try:
        import tkinter as tk
        from tkinter import messagebox

        root = tk.Tk()
        root.withdraw()
        title = "地址检查 — 正常" if ok else "地址检查 — 异常"
        if ok:
            messagebox.showinfo(title, text)
        else:
            messagebox.showwarning(title, text)
        root.destroy()
    except Exception as exc:
        log("显示地址检查结果失败: %r" % (exc,))
        try:
            print(text)
        except Exception:
            pass
    return 0 if ok else 1


if __name__ == "__main__":
    ensure_tmp()
    if "--web-login" in sys.argv:
        import web_login

        sys.exit(web_login.main())
    if "--check-host" in sys.argv:
        sys.exit(cli_check_host())
    if "--fake-stall" in sys.argv:
        sys.exit(cli_fake_stall())
    if "--test-reconnect" in sys.argv:
        sys.exit(cli_test_reconnect())
    if "--selftest" in sys.argv:
        sys.exit(selftest())
    run_gui()
