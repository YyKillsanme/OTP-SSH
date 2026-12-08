# -*- coding: utf-8 -*-
"""
堡垒机网页门户自动登录
------------------------------------------------------------
由主程序在「一键登录」时以独立进程拉起，使用系统已装的 Edge 内核
（Playwright channel="msedge"，不下载浏览器），因此页面自身的 CSRF、
AES 口令加密、二次认证表单全部由浏览器原生处理。

流程：打开登录页 -> 判断是否已登录 -> 填账号口令 -> 提交 ->
      等待二次认证框出现 -> 回填 TOTP -> 提交 -> 落到资源访问页。
      遇到图形验证码等无法自动处理的环节，保留浏览器窗口交由人工完成。

浏览器在脚本存活期间保持打开；用户关闭浏览器后脚本自动退出。
"""

import os
import sys
import time

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

import bastion_login as core  # noqa: E402

def web_urls(cfg):
    """网页登录地址由配置的主机地址拼出，不把具体堡垒机域名写死在代码里。

    host 形如 ris.example.com 或 ris.example.com:8443，来自「设置 → 登录」。
    """
    host = (cfg.get("host") or "").strip()
    if not host:
        return "", ""
    base = "https://" + host.rstrip("/")
    return base + "/shterm/login", base + "/shterm/#/business/resourceaccess"
PROFILE_ROOT = os.path.join(
    os.environ.get("LOCALAPPDATA", os.environ.get("TEMP", ".")), "BastionLogin", "browser_profile")
WEB_LOG = os.path.join(core.TMP_DIR, "web.log")

USED_FILE = os.path.join(core.TMP_DIR, "used_code.txt")

STEP_TIMEOUT = 45          # 单步等待上限（秒）
TOTP_REFRESH_AHEAD = 5     # 验证码剩余有效期不足该值时等下一个窗口


def _profile_dir(channel):
    """不同内核使用独立 profile，避免 Edge/Chrome 互相占用同一目录。"""
    return os.path.join(PROFILE_ROOT, channel or "chromium")


def log(msg):
    try:
        directory = core.effective_log_dir()
        os.makedirs(directory, exist_ok=True)
        with open(os.path.join(directory, "web.log"), "a", encoding="utf-8") as f:
            f.write("[%s] %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg))
    except Exception:
        pass


def fresh_code(cfg, avoid=""):
    """取一个剩余有效期足够、且未被其它登录消费过的验证码。

    同一时间窗内 TOTP 只能被验证一次，因此若该码已被 Xshell 侧用掉，
    必须等到下一个窗口再取新码。
    """
    secret = core.get_secret(cfg)
    if not secret:
        return ""
    digits = int(cfg.get("digits", 6))
    period = int(cfg.get("period", 30))
    algo = cfg.get("algo", "SHA1")
    for _ in range(3):
        off = core.current_offset(cfg)
        remain = core.totp_remaining(period, off)
        if remain < TOTP_REFRESH_AHEAD:
            time.sleep(remain + 1)
            continue
        code = core.totp(secret, digits, period, algo, off)
        if code and code != avoid and code != _used_code():
            return code
        log("当前窗口的验证码已被消费，等待下一个时间窗")
        time.sleep(remain + 1)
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


def _acquire_mutex():
    """命名互斥体：已有网页登录进程时直接返回 None，避免争用浏览器 profile。"""
    try:
        import ctypes

        k32 = ctypes.windll.kernel32
        handle = k32.CreateMutexW(None, False, "Local\\BastionLoginWebLogin")
        if k32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
            return None
        return handle
    except Exception:
        return True


def _launch(p, cfg):
    """按配置选择浏览器内核：auto / msedge / chrome / chromium。"""
    choice = (cfg.get("web_browser") or "auto").strip().lower()
    if choice == "msedge":
        channels = ["msedge"]
    elif choice == "chrome":
        channels = ["chrome"]
    elif choice == "chromium":
        channels = []
    else:
        channels = ["msedge", "chrome"]

    for ch in channels:
        try:
            ctx = p.chromium.launch_persistent_context(
                user_data_dir=_profile_dir(ch),
                channel=ch,
                headless=False,
                ignore_https_errors=True,
                locale="zh-CN",
                viewport={"width": 1366, "height": 900},
                args=["--ignore-certificate-errors", "--start-maximized"],
            )
            log("浏览器内核：%s（选择=%s，profile=%s）" % (ch, choice, _profile_dir(ch)))
            return ctx
        except Exception as exc:
            log("启动 %s 内核失败：%r" % (ch, exc))

    try:
        ctx = p.chromium.launch_persistent_context(
            user_data_dir=_profile_dir(None),
            headless=False,
            ignore_https_errors=True,
            locale="zh-CN",
            viewport={"width": 1366, "height": 900},
            args=["--ignore-certificate-errors", "--start-maximized"],
        )
        log("浏览器内核：Playwright 自带 Chromium（选择=%s，profile=%s）"
            % (choice, _profile_dir(None)))
        return ctx
    except Exception as exc:
        log("无可用浏览器内核，网页登录中止：%r" % (exc,))
        log("若本机没有 Edge/Chrome，请执行：python -m playwright install chromium")
        return None


def main():
    cfg = core.load_config()
    core.ensure_tmp()
    login_url, target_url = web_urls(cfg)

    # 单实例：避免重复点击时多个持久化上下文争用同一 profile，互相关闭
    mutex = _acquire_mutex()
    if mutex is None:
        log("已有网页登录进程在运行，跳过本次启动")
        return 0

    sess = core.read_session_fields(core.find_session(cfg.get("session") or ""))
    user = (cfg.get("username") or sess.get("UserName") or "").strip()
    pwd = core.get_web_password(cfg)

    log("=== web login start ===")
    if not login_url:
        log("未配置堡垒机主机地址，无法打开登录页（设置 → 登录 → 主机地址）")
        return 5
    log("账号=%s 口令=%s 时钟补偿=%+d 秒"
        % (user or "(未配置)", "已配置" if pwd else "未配置", core.current_offset(cfg)))

    if not user:
        log("未取得账号，退出")
        return 2
    if not pwd:
        log("提示：未配置口令，将打开登录页并预填账号，口令与验证码需人工输入")

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        log("缺少 playwright，无法自动登录网页。请执行：py -m pip install playwright")
        return 3

    os.makedirs(PROFILE_ROOT, exist_ok=True)

    with sync_playwright() as p:
        ctx = _launch(p, cfg)
        if ctx is None:
            return 4
        page = ctx.pages[0] if ctx.pages else ctx.new_page()
        page.set_default_timeout(STEP_TIMEOUT * 1000)

        try:
            page.goto(login_url, wait_until="domcontentloaded", timeout=30000)
            page.wait_for_timeout(1200)

            # 会话仍有效时会被直接带到主界面
            if "/shterm/#/" in page.url:
                log("会话仍然有效，直接进入资源页")
                page.goto(target_url, wait_until="domcontentloaded")
                return _keep_open(ctx)

            if not pwd:
                page.fill("#inputUserName", user)
                try:
                    page.click("#inputPassword")
                except Exception:
                    pass
                log("已预填账号并把光标定位到口令框：口令未配置，需人工输入口令与验证码")
                return _keep_open(ctx)

            page.fill("#inputUserName", user)
            page.fill("#inputPassword", pwd)
            log("已填账号口令")
            page.click("#loginBtn")
            log("已提交登录")

            deadline = time.time() + STEP_TIMEOUT
            state = "unknown"
            while time.time() < deadline:
                page.wait_for_timeout(500)

                if "/shterm/#/" in page.url:
                    state = "ok"
                    break
                if _visible(page, "#inputCaptcha"):
                    state = "captcha"
                    break
                if _visible(page, "input[name=token]"):
                    state = "token"
                    break

            if state == "captcha":
                log("需要图形验证码，已保留窗口交由人工完成")
                return _keep_open(ctx)

            if state == "token":
                # 同一时间窗内 TOTP 只能用一次；与 Xshell 侧抢码时用下一个窗口的码重试
                for attempt in range(1, 3):
                    code = fresh_code(cfg, avoid=_used_code())
                    if not code:
                        log("取不到未被消费的验证码（可能未配置 TOTP 种子），交由人工")
                        return _keep_open(ctx)
                    log("提交二次认证码(第%d次, 长度=%d)" % (attempt, len(code)))
                    _fill_token_and_submit(page, code)
                    _mark_used(code)
                    ok, captcha = _wait_result(page, STEP_TIMEOUT)
                    if ok:
                        state = "ok"
                        break
                    if captcha:
                        log("二次认证阶段需要图形验证码，交由人工")
                        return _keep_open(ctx)
                    if not _visible(page, "input[name=token]"):
                        log("二次认证后页面状态未知，保留窗口")
                        return _keep_open(ctx)
                    log("该验证码未被接受，等待下一个时间窗重试")

            if state == "ok":
                log("登录成功，URL=%s" % page.url)
                page.goto(target_url, wait_until="domcontentloaded")
                try:
                    page.bring_to_front()
                except Exception:
                    pass
                log("已跳转到资源访问页")
            else:
                log("登录未在 %d 秒内完成，当前 URL=%s。保留窗口供人工处理" % (STEP_TIMEOUT, page.url))
                _log_page_hint(page)

            return _keep_open(ctx)
        except Exception as exc:
            log("异常：%r" % (exc,))
            try:
                _log_page_hint(page)
            except Exception:
                pass
            return _keep_open(ctx)


def _wait_result(page, timeout):
    """等待登录结果：返回 (是否成功, 是否需要图形验证码)。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        page.wait_for_timeout(500)
        try:
            if "/shterm/#/" in page.url:
                return True, False
        except Exception:
            pass
        if _visible(page, "#inputCaptcha"):
            return False, True
    return False, False


def _visible(page, selector):
    try:
        loc = page.locator(selector).first
        return loc.count() > 0 and loc.is_visible()
    except Exception:
        return False


def _fill_token_and_submit(page, code):
    """填入验证码并提交它所在的那个表单。"""
    page.evaluate(
        """(code) => {
            const inputs = [...document.querySelectorAll('input[name=token]')];
            const el = inputs.find(i => i.offsetWidth > 0 && i.offsetHeight > 0) || inputs[0];
            if (!el) return false;
            el.value = code;
            el.dispatchEvent(new Event('input', {bubbles:true}));
            el.dispatchEvent(new Event('change', {bubbles:true}));
            const form = el.closest('form');
            if (form) {
                const btn = form.querySelector('button, input[type=submit]');
                if (btn) { btn.click(); return true; }
                if (form.requestSubmit) { form.requestSubmit(); return true; }
                form.submit();
                return true;
            }
            return false;
        }""",
        code,
    )
    try:
        page.keyboard.press("Enter")
    except Exception:
        pass


def _log_page_hint(page):
    try:
        text = page.evaluate("() => (document.body.innerText || '').slice(0, 400)")
        log("页面文本片段：%s" % text.replace("\n", " | "))
    except Exception:
        pass


# 浏览器最长保持时间；超过即自行退出。原实现是纯 while True，只有页面全部
# 关闭才结束，一旦 Playwright 的连接状态不再更新，进程就会无限期挂住，
# 占着 PyInstaller 的 _MEI 解压目录不放。
KEEP_OPEN_MAX_HOURS = 8


def _keep_open(ctx):
    """保持浏览器存活，直到用户关闭窗口或到达时间上限。"""
    limit = KEEP_OPEN_MAX_HOURS * 3600
    log("浏览器保持打开中（关闭浏览器后本进程自动退出，最长 %d 小时）"
        % KEEP_OPEN_MAX_HOURS)
    started = time.time()
    try:
        if ctx.pages:
            try:
                ctx.pages[0].bring_to_front()
            except Exception:
                pass
        while True:
            time.sleep(2)
            if not ctx.pages:
                break
            if time.time() - started > limit:
                log("已达 %d 小时上限，自动退出" % KEEP_OPEN_MAX_HOURS)
                break
    except Exception:
        pass
    log("=== web login end ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
