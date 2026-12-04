# -*- coding: utf-8 -*-
"""
TOTP 配置诊断
------------------------------------------------------------
输入手机验证器当前显示的 6 位码，反推：
  1. 密钥是否正确
  2. 位数 / 周期 / 算法是否与服务器一致
  3. 本机时钟相对手机是否存在偏移

原理：TOTP = HMAC(secret, floor((now+offset)/period))，把 offset、位数、
周期、算法作为未知量做穷举，能与手机码对上的组合唯一确定真实配置。
"""

import hashlib
import hmac
import os
import re
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bastion_login as core  # noqa: E402

ALGOS = ["SHA1", "SHA256", "SHA512", "SHA224", "SHA384", "MD5"]
STANDARD_ALGOS = ("SHA1", "SHA256", "SHA512")
DIGITS = [6, 8]
PERIODS = [30, 60]
OFFSET_RANGE = 900  # 秒，覆盖 ±15 分钟时钟漂移


def make_code(key: bytes, ts: float, digits: int, period: int, algo: str) -> str:
    counter = int(ts // period)
    digest = hmac.new(key, struct.pack(">Q", counter), getattr(hashlib, algo.lower())).digest()
    # MD5 的摘要只有 16 字节，动态截断偏移需收敛，否则越界（SHA 系列不受影响）
    off = (digest[-1] & 0x0F) % max(1, len(digest) - 3)
    val = (
        (digest[off] & 0x7F) << 24
        | (digest[off + 1] & 0xFF) << 16
        | (digest[off + 2] & 0xFF) << 8
        | (digest[off + 3] & 0xFF)
    )
    return str(val % (10 ** digits)).zfill(digits)


def http_time_skew():
    """用公开 HTTP 服务的 Date 头估算本机时钟偏差（失败则返回 None）。"""
    import urllib.request
    from email.utils import parsedate_to_datetime

    for url in ("https://www.baidu.com", "https://www.qq.com"):
        try:
            req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=4) as resp:
                date_hdr = resp.headers.get("Date")
            if date_hdr:
                remote = parsedate_to_datetime(date_hdr).timestamp()
                return int(remote - time.time())
        except Exception:
            continue
    return None


def main():
    argv = sys.argv[1:]
    secret_in = ""
    code_in = ""
    if "--secret" in argv:
        secret_in = argv[argv.index("--secret") + 1]
    if "--code" in argv:
        code_in = argv[argv.index("--code") + 1]

    cfg = core.load_config()

    print("=" * 62)
    print(" TOTP 配置诊断")
    print("=" * 62)

    if not secret_in:
        secret_in = core.get_secret(cfg)
        if secret_in:
            print("已从配置读取密钥（长度 %d）" % len(secret_in))
        else:
            secret_in = input("请输入 base32 密钥: ")

    raw = secret_in.strip()
    clean = re.sub(r"[\s\-]", "", raw).upper().rstrip("=")
    print("规范化密钥 : %s" % clean)
    print("密钥长度   : %d 位" % len(clean))
    print("本机时间   : %s" % time.strftime("%Y-%m-%d %H:%M:%S"))

    try:
        key = core.b32decode(clean)
    except Exception as exc:
        print("\n[致命] 密钥不是合法的 base32 字符串：%r" % (exc,))
        print("        base32 只允许 A-Z 与 2-7，长度通常为 16/26/32 位。")
        return 2
    print("解码后字节 : %d" % len(key))

    skew = http_time_skew()
    if skew is None:
        print("网络校时   : 不可用（无法访问外网）")
    else:
        print("网络校时   : 本机比标准时间%s %d 秒" % ("慢" if skew > 0 else "快", abs(skew)))

    if not code_in:
        print("\n请打开手机上的验证器，把当前显示的验证码输入（输入后立即回车）：")
        while True:
            code_in = input("手机验证码: ").strip().replace(" ", "")
            if re.fullmatch(r"\d{6,8}", code_in):
                break
            print("  格式不对，应为 6 位或 8 位数字。")

    t_capture = time.time()
    print("采集时刻   : %s" % time.strftime("%H:%M:%S", time.localtime(t_capture)))

    hits = []
    for algo in ALGOS:
        for digits in DIGITS:
            for period in PERIODS:
                matched = [
                    off for off in range(-OFFSET_RANGE, OFFSET_RANGE + 1)
                    if make_code(key, t_capture + off, digits, period, algo) == code_in
                ]
                if not matched:
                    continue
                # 同一验证码在整个时间窗内都成立，取绝对值最小的偏移作为真实偏差
                best_off = min(matched, key=abs)
                span = max(matched) - min(matched) + 1
                hits.append((abs(best_off), best_off, algo, digits, period, span))

    hits.sort(key=lambda x: (x[0], x[2], x[3], x[4]))

    print("\n" + "-" * 62)
    if not hits:
        print("结果：未匹配到任何组合。")
        print("\n判定：密钥本身不正确，或服务器用了非标准参数。")
        print("建议按以下顺序核查：")
        print("  1. 令牌类型是否选成了 HOTP（计数器型）——它跟时间无关，永远对不上")
        print("  2. 密钥是否抄错/漏字符（base32 只有 A-Z 与 2-7，注意 0/O、1/I 混淆）")
        print("  3. 手机上那条记录是否就是本堡垒机的那一条（多账号易混淆）")
        print("  4. 位数是否既非 6 也非 8；周期是否既非 30 也非 60")
        print("  5. 验证码是否抄错")
        print("\n若均排除，需在堡垒机网页面板重新绑定取新密钥。")
        return 3

    best = hits[0]
    print("匹配成功，共 %d 个候选组合：" % len(hits))
    for i, (_, off, algo, digits, period, span) in enumerate(hits[:6], 1):
        mark = " <== 最可能" if i == 1 else ""
        print("  %d) 算法=%s  位数=%d  周期=%ds  本机时钟需偏移 %+d 秒%s"
              % (i, algo, digits, period, off, mark))

    _, off, algo, digits, period, span = best
    # 时间窗内多个偏移等价，若网络校时值落在同一窗内，用它给出精确偏差
    if skew is not None and make_code(key, t_capture + skew, digits, period, algo) == code_in:
        off = skew
    print("\n判定：")
    if off == 0:
        print("  密钥正确，本机时钟与手机一致。参数为 %s/%d位/%ds。" % (algo, digits, period))
        if (digits, period, algo) != (6, 30, "SHA1"):
            print("  注意：默认参数 6位/30s/SHA1 不适用，需按上述结果配置。")
    else:
        print("  密钥正确，但本机时钟与手机相差 %+d 秒（约 %.1f 分钟）。" % (off, off / 60.0))
        print("  这类偏差通常是系统时间未同步，会导致验证码始终对不上。")
        print("  处理：同步 Windows 时间（设置→时间和语言→立即同步），")
        print("        或在工具里写入时钟补偿值 %+d 秒。" % off)
    if len(hits) > 1:
        print("  存在多解：不同参数在偏移范围内都能命中，优先采用第一项。")
    if algo not in STANDARD_ALGOS:
        print("  注意：%s 不是 TOTP 标准算法（RFC 6238 只定义 SHA1/SHA256/SHA512），"
              % algo)
        print("        堡垒机几乎不会使用，可能是密钥与参数凑巧碰撞，建议重新核对密钥。")

    ans = "y" if "--auto" in argv else input("\n是否把该结果写入工具配置? (y/n): ").strip().lower()
    if ans == "y":
        cfg["secret_enc"] = core.dpapi_encrypt(clean)
        cfg["secret_portable"] = core.portable_encrypt(clean)
        cfg["digits"] = digits
        cfg["period"] = period
        cfg["algo"] = algo
        cfg["time_offset"] = off
        core.save_config(cfg)
        print("已写入配置：%s / %d位 / %ds / 偏移 %+d 秒" % (algo, digits, period, off))
        print("种子已同时存为本机 DPAPI 与可移植两种形态，拷到其他机器也能自动使用。")
        print("现在双击桌面入口，点「验证码自检」，应与手机验证器完全一致。")
    else:
        print("未写入配置。")
    return 0


if __name__ == "__main__":
    try:
        rc = main()
    except KeyboardInterrupt:
        print("\n已取消。")
        rc = 130
    except Exception:
        import traceback
        traceback.print_exc()
        rc = 1
    # 窗口由 bat 或 exe 创建，程序一退出就关，这里停住让人看清结果
    try:
        input("\n按任意键结束程序...")
    except Exception:
        pass
    sys.exit(rc)
