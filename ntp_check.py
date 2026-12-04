# -*- coding: utf-8 -*-
"""SNTP 校时：直接发 NTP 包取权威时间，精度约 ±10ms。"""
import socket
import struct
import sys
import time

NTP_EPOCH = 2208988800


def query(host, timeout=3.0):
    pkt = b"\x1b" + 47 * b"\0"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    t0 = time.time()
    try:
        s.sendto(pkt, (host, 123))
        data, _ = s.recvfrom(1024)
        t3 = time.time()
    finally:
        s.close()
    if len(data) < 48:
        raise ValueError("short packet")
    ints, frac = struct.unpack("!II", data[40:48])
    remote = ints - NTP_EPOCH + frac / 2 ** 32
    mid = (t0 + t3) / 2.0
    return remote, mid, t3 - t0


def main():
    hosts = sys.argv[1:] or [
        "ntp.aliyun.com", "cn.pool.ntp.org", "time.windows.com",
        "ntp1.nict.go.jp",
    ]
    local = time.time()
    print("本机时间 : %s" % time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(local)))
    print("-" * 66)
    ok = 0
    skews = []
    for h in hosts:
        try:
            remote, mid, rtt = query(h)
            skew = int(round(remote - mid))
            skews.append((h, skew, rtt))
            ok += 1
            print("%-20s 服务器=%s  偏差=%+4d 秒  (RTT %dms)"
                  % (h, time.strftime("%H:%M:%S", time.localtime(remote)), skew, rtt * 1000))
        except Exception as exc:
            print("%-20s 不可用 (%s)" % (h, type(exc).__name__))
    print("-" * 66)
    if skews:
        import statistics
        vals = [s for _, s, _ in skews]
        print("偏差中位数 : %+d 秒" % statistics.median(vals))
        print("偏差范围   : %+d ~ %+d 秒" % (min(vals), max(vals)))
        if statistics.median(vals) > 30:
            print("结论：本机时间偏慢，且幅度超过 TOTP 时间窗（30 秒）。")
        elif statistics.median(vals) < -30:
            print("结论：本机时间偏快，且幅度超过 TOTP 时间窗（30 秒）。")
        else:
            print("结论：偏差在 TOTP 时间窗以内，不至于导致验证码完全对不上。")
    else:
        print("所有 NTP 服务器不可达（可能被防火墙拦截 UDP 123）。")


if __name__ == "__main__":
    main()
