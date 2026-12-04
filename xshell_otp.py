# -*- coding: utf-8 -*-
"""
Xshell 8 登录脚本 —— 在会话连接后自动回填堡垒机二次认证码。

由 bastion_login.py 通过会话文件的 UseInitScript / ScriptPath 字段挂载执行，
不需要手工配置到 Xshell 会话属性里。

说明：
- 不直接计算 TOTP，只读取主程序按秒刷新写入的临时文件，避免时钟漂移
  与时间窗过期导致的验证码失效。
- 所有中文匹配串使用 \\u 转义，规避脚本文件被按 ANSI 读取时的乱码风险。
"""

__SCRIPT_VERSION__ = "v3.1"
__SESSION_SLOT__ = 0
__SESSION_DELAY__ = 0

import msvcrt
import os
import re
import sys
import time

TMP_DIR = os.path.join(os.environ.get("TEMP", "."), "BastionLogin")
CODE_FILE = os.path.join(TMP_DIR, "code.txt")
PWD_FILE = os.path.join(TMP_DIR, "pwd.txt")
USED_FILE = os.path.join(TMP_DIR, "used_code.txt")
LOG_FILE = os.path.join(TMP_DIR, "xshell_script.log")

# 二次认证提示符：优先精确匹配 "2nd Password"（齐治交互终端标准提示）
MARK_2ND = ["2nd password", "2ndpassword"]
# 兼容其它提示形态
MARK_2ND_ALT = ["\u52a8\u6001\u53e3\u4ee4", "\u4e8c\u6b21\u8ba4\u8bc1", "\u9a8c\u8bc1\u7801", "otp"]

# 帐号选择阶段的提示
MARK_ACCOUNT = [
    "\u8bf7\u9009\u62e9\u767b\u5f55\u5e10\u53f7",
    "\u8bf7\u9009\u62e9\u5e10\u53f7",
    "\u8bf7\u9009\u62e9\u767b\u5f55\u8d26\u53f7",
    "\u8bf7\u9009\u62e9\u8d26\u53f7",
    "please select",
    "select account",
]

# 资产检索阶段的提示
MARK_ASSET_SEARCH = [
    "\u8bf7\u8f93\u5165\u8d44\u4ea7",
    "\u8d44\u4ea7\u7f16\u53f7",
    "\u8d44\u4ea7\u540d\u79f0",
    "\u8d44\u4ea7\u5173\u952e\u5b57",
    "\u68c0\u7d22\u8d44\u4ea7",
    "\u641c\u7d22\u8d44\u4ea7",
    "\u8bf7\u8f93\u5165\u5173\u952e\u5b57",
    "\u68c0\u7d22",
    "\u641c\u7d22",
    "please input asset",
    "asset number",
    "search asset",
]

# 资产列表选择阶段的提示
MARK_ASSET_PICK = [
    "\u8bf7\u9009\u62e9\u8d44\u4ea7",
    "\u8d44\u4ea7\u5e8f\u53f7",
    "\u8bf7\u9009\u62e9\u8981\u767b\u5f55",
    "\u8bf7\u9009\u62e9\u5e8f\u53f7",
    "\u8bf7\u8f93\u5165\u5e8f\u53f7",
    "\u8bf7\u8f93\u5165\u7f16\u53f7",
    "\u8bf7\u9009\u62e9\u7f16\u53f7",
    "\u8f93\u5165\u5e8f\u53f7",
    "\u8f93\u5165\u7f16\u53f7",
    "select asset",
    "asset list",
    "please select asset",
    "please enter the number",
    "input number",
]

# 目标资产列表（齐治 v3.3 实测提示：请选择目标资产）
MARK_TARGET_LIST = [
    "\u8bf7\u9009\u62e9\u76ee\u6807\u8d44\u4ea7",
    "\u76ee\u6807\u8d44\u4ea7\u5217\u8868",
    "select target asset",
    "target asset list",
]

ACTION_NAMES = {
    "account": "\u8d26\u53f7\u5e8f\u53f7",
    "asset": "\u8d44\u4ea7\u68c0\u7d22\u8bcd",
    "asset_list": "\u76ee\u6807\u8d44\u4ea7\u5e8f\u53f7",
    "asset_pick": "\u8d44\u4ea7\u5e8f\u53f7",
}
# 成功标志
MARK_OK = ["\u9f50\u6cbb\u4ea4\u4e92\u7ec8\u7aef", "\u5df2\u9009\u62e9"]
# 失败标志
MARK_FAIL = ["denied", "authentication failed", "\u5bc6\u7801\u9519\u8bef", "\u9a8c\u8bc1\u9519\u8bef", "\u9519\u8bef\u6b21\u6570", "invalid"]

# 自动输入文件（由主程序在每次登录前写入，留空则不存在）
ACCOUNT_FILE = os.path.join(TMP_DIR, "account.txt")
ASSET_FILE = os.path.join(TMP_DIR, "asset.txt")
ASSET_PICK_FILE = os.path.join(TMP_DIR, "asset_pick.txt")
ASSET_PROMPT_FILE = os.path.join(TMP_DIR, "asset_prompt.txt")
ASSET_DELAY_FILE = os.path.join(TMP_DIR, "asset_delay.txt")
SESSION_HINT_FILE = os.path.join(TMP_DIR, "session_hint.txt")
STATUS_FILE = os.path.join(TMP_DIR, "status.txt")


LOG_DIR_FILE = os.path.join(TMP_DIR, "log_dir.txt")


def _log_dir():
    try:
        with open(LOG_DIR_FILE, "r", encoding="utf-8") as f:
            path = f.read().strip()
        if path:
            return path
    except Exception:
        pass
    return TMP_DIR


def _log(msg):
    try:
        directory = _log_dir()
        os.makedirs(directory, exist_ok=True)
        with open(os.path.join(directory, "xshell_script.log"), "a",
                  encoding="utf-8", errors="replace") as f:
            f.write("[%s] %s\n" % (time.strftime("%H:%M:%S"), msg))
    except Exception:
        pass


def _status(state, detail=""):
    """写状态文件供主程序轮询，界面据此同步登录进度。"""
    try:
        if not os.path.isdir(TMP_DIR):
            os.makedirs(TMP_DIR)
        label = ("会话%d " % __SESSION_SLOT__) if __SESSION_SLOT__ else ""
        safe = (label + (detail or "")).replace("\r", " ").replace("\n", " ").replace("|", "/")
        name = "status_%d.txt" % (__SESSION_SLOT__ or 1)
        with open(os.path.join(TMP_DIR, name), "w", encoding="utf-8") as f:
            f.write("%d|%s|%s" % (int(time.time()), state, safe))
    except Exception:
        pass


def _sleep(ms):
    try:
        xsh.Session.Sleep(ms)
    except Exception:
        time.sleep(ms / 1000.0)


def _screen_tail(nrows=10):
    try:
        cur = int(xsh.Screen.CurrentRow)
        cols = int(xsh.Screen.Columns)
        start = max(1, cur - nrows + 1)
        buf = []
        for r in range(start, cur + 1):
            try:
                line = xsh.Screen.Get(r, 1, r, cols)
            except Exception:
                line = ""
            buf.append(line or "")
        return "\n".join(buf)
    except Exception:
        return ""


def _read_code(avoid=""):
    """读取当前有效验证码；避开已被其它端消费过的码，并留足有效期余量。"""
    deadline = time.time() + 40
    while time.time() < deadline:
        try:
            with open(CODE_FILE, "r", encoding="utf-8") as f:
                raw = f.read().strip()
            code, exp = raw.split("|")
            if len(code) >= 6 and float(exp) > time.time() + 8 and code != avoid:
                return code
        except Exception:
            pass
        _sleep(300)
    return ""


def _used_code():
    try:
        with open(USED_FILE, "r", encoding="utf-8") as f:
            return f.read().strip()
    except Exception:
        return ""


def _mark_used(code):
    try:
        with open(USED_FILE, "w", encoding="utf-8") as f:
            f.write(code)
    except Exception:
        pass


def _read_pwd():
    """读取主程序投递的登录口令；读到即删，减少明文在临时目录驻留。"""
    try:
        if os.path.isfile(PWD_FILE):
            with open(PWD_FILE, "r", encoding="utf-8") as f:
                value = f.read()
            try:
                os.remove(PWD_FILE)
            except Exception:
                pass
            return value
    except Exception:
        pass
    return ""


def _read_text(path):
    try:
        if os.path.isfile(path):
            with open(path, "r", encoding="utf-8") as f:
                return f.read().strip()
    except Exception:
        pass
    return ""


def _custom_marks():
    raw = _read_text(ASSET_PROMPT_FILE)
    if not raw:
        return []
    return [part.strip() for part in re.split(r"[,;\uff0c\uff1b\s]+", raw) if part.strip()]


def _read_delay():
    raw = _read_text(ASSET_DELAY_FILE)
    try:
        return max(0.0, float(raw))
    except Exception:
        return 0.0


def _keyword():
    """资产匹配关键字：优先配置值，其次从会话文件名提取（如 堡垒141 -> 141）。"""
    configured = _read_text(ASSET_FILE)
    if configured:
        return configured
    hint = _read_text(SESSION_HINT_FILE)
    if not hint:
        return ""
    numbers = re.findall(r"\d{2,}", hint)
    if numbers:
        return max(numbers, key=len)
    return hint


def _pick_from_list(text, keyword):
    """在「目标资产列表」里找包含关键字的行，返回该行序号。"""
    if not keyword:
        return ""
    kw = keyword.lower()
    for line in text.splitlines():
        low = line.lower()
        if kw not in low:
            continue
        match = re.match(r"^\s*(\d+)\s*[:.]", line)
        if match:
            return match.group(1)
    return ""


def _is_pick_number(value):
    """纯数字（1~3 位）视为直接指定的序号，而不是匹配关键字。"""
    return bool(re.fullmatch(r"\d{1,3}", value or ""))


def _build_pending():
    custom = _custom_marks()
    items = []
    acc = _read_text(ACCOUNT_FILE)
    if acc:
        items.append(("account", acc, MARK_ACCOUNT))
    asset = _read_text(ASSET_FILE)
    pick = _read_text(ASSET_PICK_FILE)
    if asset or pick or _keyword():
        items.append(("asset_list", "", MARK_TARGET_LIST))
    if asset:
        # 自定义提示词只作用于资产检索阶段，避免和列表选择阶段互相抢占
        items.append(("asset", asset, MARK_ASSET_SEARCH + custom))
    if pick:
        items.append(("asset_pick", pick, MARK_ASSET_PICK))
    return items


def _pick_action(text, pending):
    """按提示在屏幕中的最后出现位置选择待填项。

    位置相同时优先更长的匹配串，避免 "please select" 抢走
    "please select asset" 这类包含关系。
    """
    low = text.lower()
    best_idx = None
    best_score = (-1, 0)
    for idx, (_kind, _value, marks) in enumerate(pending):
        for mark in marks:
            pos = low.rfind(mark.lower())
            if pos < 0:
                continue
            score = (pos, len(mark))
            if score > best_score:
                best_score = score
                best_idx = idx
    return best_idx


def _match(text, marks):
    low = text.lower()
    for m in marks:
        if m.lower() in low:
            return True
    return False


OTP_LOCK = os.path.join(TMP_DIR, "otp.lock")


def _acquire_otp_lock():
    """跨会话串行化验证码：同一窗口只允许一个会话取码并提交。"""
    try:
        fd = os.open(OTP_LOCK, os.O_CREAT | os.O_RDWR)
        msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
        return fd
    except Exception:
        return None


def _release_otp_lock(fd):
    if fd is None:
        return
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    except Exception:
        pass
    try:
        os.close(fd)
    except Exception:
        pass


def _at_shell_prompt(text):
    """判断屏幕最后一行是否已是目标主机 shell 提示符，避免在 shell 里误发内容。"""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return False
    return bool(re.search(r"[#$]\s*$", lines[-1]))


def Main():
    _log("=== script start ===")
    _status("start", "script start")
    try:
        xsh.Screen.Synchronous = True
    except Exception:
        pass

    deadline = time.time() + 180
    pwd = _read_pwd()
    pwd_sent = False
    otp_sent = False
    tried = []
    last_send_at = 0.0
    ready_at = time.time() + max(0, __SESSION_DELAY__)
    if __SESSION_SLOT__ > 1:
        _log("会话 %d：延迟 %d 秒后使用后续验证码窗口" % (__SESSION_SLOT__, __SESSION_DELAY__))

    # 阶段一：先应答登录口令（仅当配置了自定义口令），再等二次认证提示
    while time.time() < deadline and not otp_sent:
        text = _screen_tail()
        low = text.lower()

        if tried and _match(text, MARK_OK):
            otp_sent = True
            _log("二次认证通过，已进入齐治交互终端")
            _status("ok", "二次认证通过")
            break

        if _match(text, MARK_2ND) or _match(text, MARK_2ND_ALT):
            if time.time() < ready_at:
                _sleep(300)
                continue
            if time.time() - last_send_at < 2.5:
                _sleep(300)
                continue
            if _match(text, MARK_FAIL):
                _log("检测到失败提示，停止自动填写")
                break
            if len(tried) >= 2:
                _log("已验证 %d 个不同验证码仍被拒，停止重试" % len(tried))
                break
            lock_fd = _acquire_otp_lock()
            try:
                avoid = tried[-1] if tried else _used_code()
                code = _read_code(avoid=avoid)
                if not code:
                    _log("提示符已出现但未取到可用验证码")
                    break
                _sleep(150)
                xsh.Screen.Send(code)
                _sleep(120)
                xsh.Screen.Send("\r")
                tried.append(code)
                _mark_used(code)
                last_send_at = time.time()
                _log("已发送验证码(长度=%d) 第%d次" % (len(code), len(tried)))
                _status("otp", "已发送验证码")
                _sleep(2500)
            finally:
                _release_otp_lock(lock_fd)
            continue

        if pwd and not pwd_sent and "password" in low and "2nd" not in low:
            _sleep(150)
            xsh.Screen.Send(pwd)
            _sleep(120)
            xsh.Screen.Send("\r")
            pwd_sent = True
            _log("已发送登录口令(长度=%d)" % len(pwd))

        _sleep(250)

    if not otp_sent:
        _log("超时或未识别到二次认证提示，屏幕内容如下：")
        _log(repr(_screen_tail(20)))
        _status("fail", "未完成二次认证")
        return

    # 阶段二：确认认证结果
    _sleep(2500)
    text = _screen_tail(20)
    if _match(text, MARK_FAIL):
        _log("二次认证疑似失败，屏幕内容：" + repr(text))
        _status("fail", "二次认证失败")
    elif _match(text, MARK_OK):
        _log("二次认证通过，已进入齐治交互终端")
        _status("ok", "二次认证通过")
    else:
        _log("结果未识别，屏幕内容：" + repr(text))
        _status("ok", "结果未识别")

    # 阶段三：按提示依次自动填写 帐号序号 -> 资产检索词 -> 资产列表序号
    pending = _build_pending()
    if not pending:
        _log("未配置自动帐号/资产，交由人工操作")
        return

    end2 = time.time() + 90
    blind_delay = _read_delay()
    start2 = time.time()
    while pending and time.time() < end2:
        text = _screen_tail(8)
        if _match(text, MARK_FAIL):
            _log("检测到失败提示，停止自动填写：" + repr(text))
            break
        if _at_shell_prompt(text):
            last = [line.strip() for line in text.splitlines() if line.strip()][-1]
            _log("已进入目标主机 shell，停止自动填写；剩余步骤: %s"
                 % "、".join(ACTION_NAMES.get(item[0], item[0]) for item in pending))
            _status("shell", last)
            return
        idx = _pick_action(text, pending)
        if idx is None:
            if (blind_delay > 0 and pending[0][0] == "asset"
                    and time.time() - start2 >= blind_delay):
                kind, value, _marks = pending.pop(0)
                _sleep(200)
                xsh.Screen.Send(value)
                _sleep(120)
                xsh.Screen.Send("\r")
                _log("提示未出现，按盲发延迟直接输入%s: %s" % (ACTION_NAMES.get(kind, kind), value))
                _status("asset", "%s=%s" % (ACTION_NAMES.get(kind, kind), value))
                _sleep(1200)
                continue
            _sleep(300)
            continue
        kind, value, _marks = pending[idx]
        if kind == "asset_list":
            pick_value = _read_text(ASSET_PICK_FILE)
            keyword = _keyword()
            if pick_value:
                value = pick_value
                _log("按配置的资产序号输入 %s" % pick_value)
            elif _is_pick_number(keyword):
                value = keyword
                _log("资产值是纯数字，按序号输入 %s" % keyword)
            else:
                picked = _pick_from_list(_screen_tail(40), keyword)
                if picked:
                    value = picked
                    _log("资产列表匹配关键字 %s -> 序号 %s" % (keyword, picked))
                else:
                    _log("资产列表未匹配到关键字 %s，交由人工" % (keyword or "(空)"))
                    pending.pop(idx)
                    continue
        _sleep(200)
        xsh.Screen.Send(value)
        _sleep(120)
        xsh.Screen.Send("\r")
        _log("已自动输入%s: %s" % (ACTION_NAMES.get(kind, kind), value))
        _status("asset", "%s=%s" % (ACTION_NAMES.get(kind, kind), value))
        pending.pop(idx)
        if kind == "asset_list":
            # 目标资产已选定，检索词/备用序号两步不再需要
            pending = [item for item in pending if item[0] not in ("asset", "asset_pick")]
        _sleep(1200)

    if pending:
        remaining = "、".join(ACTION_NAMES.get(item[0], item[0]) for item in pending)
        _log("未匹配到提示，剩余步骤: %s；屏幕内容：%s" % (remaining, repr(_screen_tail(20))))
        _status("timeout", "剩余: " + remaining)
    else:
        _log("帐号/资产自动填写全部完成")
        _status("ok", "自动填写完成")
