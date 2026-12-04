# -*- coding: utf-8 -*-
"""
按 NTP 权威时间校时（北京时间 / UTC+8）
------------------------------------------------------------
策略：
1. 向多个公网 NTP 取时，取偏差中位数，抵消单点异常。
2. 用 Set-Date 校时，考虑进程启动延迟，做二次迭代收敛到 ±1 秒内。
3. 校完复查，并检查 w32time 是否被域策略接管（会导致再次漂回）。
"""

import socket
import struct
import statistics
import subprocess
import sys
import time

NTP_EPOCH = 2208988800
SERVERS = ["ntp.aliyun.com", "cn.pool.ntp.org", "time.windows.com", "ntp.tencent.com"]
TOLERANCE = 1.0  # 秒


def ntp_skew(host, timeout=2.5):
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
        raise ValueError("short")
    ints, frac = struct.unpack("!II", data[40:48])
    remote = ints - NTP_EPOCH + frac / 2 ** 32
    mid = (t0 + t3) / 2.0
    return remote - mid


def measure():
    vals = []
    for h in SERVERS:
        try:
            vals.append((h, ntp_skew(h)))
        except Exception:
            pass
    if not vals:
        return None, []
    return statistics.median([v for _, v in vals]), vals


def set_time(epoch):
    """按显式 UTC+8 时间设置系统时间，本机时区不是东八区也不会校错。"""
    import datetime

    tz8 = datetime.timezone(datetime.timedelta(hours=8))
    dt = datetime.datetime.fromtimestamp(epoch, tz8)
    stamp = dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+08:00"
    script = "$dt=[datetimeoffset]::Parse('%s').LocalDateTime; Set-Date -Date $dt" % stamp
    cmd = ["powershell", "-NoProfile", "-Command", script]
    r = subprocess.run(cmd, capture_output=True, encoding="gbk", errors="replace")
    return r.returncode == 0, stamp, (r.stderr or "").strip()


def w32_info():
    """合并 configuration（同步类型）与 status（当前源、轮询间隔）。"""
    out = {}
    for args, keys in (
        (["w32tm", "/query", "/configuration"], ["类型", "Type"]),
        (["w32tm", "/query", "/status"], ["源", "Source", "轮询间隔", "Poll Interval"]),
    ):
        try:
            r = subprocess.run(args, capture_output=True, encoding="gbk", errors="replace")
            for line in (r.stdout or "").splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    out[k.strip()] = v.strip()
        except Exception:
            continue
    return out


def main():
    print("=" * 62)
    print(" 按 NTP 权威时间校时（目标时区 UTC+8）")
    print("=" * 62)
    print("校时前本机 : %s" % time.strftime("%Y-%m-%d %H:%M:%S"))

    med, vals = measure()
    if med is None:
        print("[失败] 所有 NTP 服务器不可达，无法校时。")
        return 2
    for h, v in vals:
        print("  %-20s 偏差 %+6.2f 秒" % (h, v))
    print("偏差中位数 : %+.2f 秒" % med)

    if abs(med) < TOLERANCE:
        print("\n本机时间已在容差内，无需调整。")
    else:
        for attempt in range(1, 4):
            t0 = time.perf_counter()
            ok, stamp, err = set_time(time.time() + med + 0.25)
            t1 = time.perf_counter()
            if not ok:
                print("\n[失败] Set-Date 未成功：%s" % err)
                print("        需要以管理员身份运行本脚本。")
                return 3
            now_med, _ = measure()
            print("第 %d 次校时 -> %s ，复查残差 %+.2f 秒 (耗时 %.2fs)"
                  % (attempt, stamp, now_med if now_med is not None else float("nan"), t1 - t0))
            if now_med is None:
                break
            med = now_med
            if abs(med) <= TOLERANCE:
                break
            time.sleep(0.5)

    final, _ = measure()
    print("\n校时后本机 : %s" % time.strftime("%Y-%m-%d %H:%M:%S"))
    if final is not None:
        print("最终残差   : %+.2f 秒（NTP 容差 ±1 秒）" % final)

    cfg = w32_info()
    stype = cfg.get("类型", cfg.get("Type", "未知"))
    src = cfg.get("源", cfg.get("Source", "未知"))
    poll = cfg.get("轮询间隔", cfg.get("Poll Interval", "未知"))
    print("\n时间服务配置：")
    print("  同步类型 : %s" % stype)
    print("  当前源   : %s" % src)
    print("  轮询间隔 : %s" % poll)
    if "NT5DS" in stype or "域" in src or "xgs" in src:
        print("\n[注意] 本机为域内时间同步（NT5DS），会周期性对回域控。")
        print("       实测域控时钟慢约 50 秒，因此本机时间仍可能被拉回。")
        print("       要长期保持准确，需二选一：")
        print("       A. 联系 IT 修正域控时间（治本）")
        print("       B. 把本机时间源改为公网 NTP（需管理员，且可能被组策略改回）")
    else:
        print("\n已切换/保持非域同步，时间可长期保持准确。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
