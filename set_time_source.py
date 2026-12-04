# -*- coding: utf-8 -*-
"""
Windows 时间源切换：域内同步(NT5DS) <-> 公网 NTP（北京时间）

用法：
  py set_time_source.py --status    查看当前时间源与偏差（只读，无需管理员）
  py set_time_source.py --apply     切换到公网 NTP 并立即校时（需管理员）
  py set_time_source.py --revert    恢复为域内同步（需管理员）
  py set_time_source.py --dry-run   只打印将要执行的命令，不执行

注意：域内机器的同步类型由组策略控制，本地改成公网 NTP 后，
      下一次组策略刷新（默认约 90 分钟）可能被改回。输出会给出提示。
"""

import ctypes
import subprocess
import sys

PEERS = ["ntp.aliyun.com", "ntp.tencent.com", "cn.pool.ntp.org"]
PEER_SPEC = " ".join("%s,0x9" % p for p in PEERS)


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def run(cmd, dry=False):
    printable = " ".join(cmd) if isinstance(cmd, list) else cmd
    if dry:
        print("   [dry-run] " + printable)
        return 0, ""
    r = subprocess.run(cmd, capture_output=True, encoding="gbk", errors="replace")
    out = ((r.stdout or "") + (r.stderr or "")).strip()
    return r.returncode, out


def query(key_hint):
    _, out = run(["w32tm", "/query", key_hint])
    info = {}
    for line in out.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            info[k.strip()] = v.strip()
    return info, out


def show_status():
    cfg, _ = query("/configuration")
    st, _ = query("/status")
    stype = cfg.get("类型", cfg.get("Type", "未知"))
    src = st.get("源", st.get("Source", "未知"))
    poll = st.get("轮询间隔", st.get("Poll Interval", "未知"))
    print("当前同步类型 : %s" % stype)
    print("当前时间源   : %s" % src)
    print("轮询间隔     : %s" % poll)

    from sync_time import measure
    med, vals = measure()
    if med is None:
        print("时间偏差     : 无法获取（NTP 不可达）")
    else:
        print("时间偏差     : %+.2f 秒（相对公网标准时间，正=本机慢）" % med)
        for h, v in vals:
            print("   %-20s %+6.2f 秒" % (h, v))
    return stype


def main():
    args = sys.argv[1:]
    mode = "--status"
    for a in ("--status", "--apply", "--revert", "--dry-run"):
        if a in args:
            mode = a
            break

    if mode == "--dry-run":
        print("将要执行的命令（不实际执行）：")
        run(["w32tm", "/config", "/syncfromflags:manual",
             "/manualpeerlist:" + PEER_SPEC, "/update"], dry=True)
        run(["net", "stop", "w32time"], dry=True)
        run(["net", "start", "w32time"], dry=True)
        run(["w32tm", "/resync", "/force"], dry=True)
        return 0

    if mode == "--status":
        stype = show_status()
        print()
        if "NT5DS" in stype:
            print("判定：本机跟随域控制器时间。若域控本身偏离标准时间，本机也会跟着偏。")
        else:
            print("判定：本机使用手动/公网时间源。")
        return 0

    if not is_admin():
        print("[需要管理员权限] 请用「以管理员身份运行」，或双击配套的 .bat（会自动提权）。")
        return 5

    if mode == "--apply":
        print("=" * 60)
        print(" 切换为公网 NTP（北京时间 UTC+8）")
        print("=" * 60)
        rc, out = run(["w32tm", "/config", "/syncfromflags:manual",
                       "/manualpeerlist:" + PEER_SPEC, "/update"])
        print("设置时间源 : %s" % ("成功" if rc == 0 else "失败 " + out))
        if rc != 0:
            return rc

        run(["net", "stop", "w32time"])
        rc2, out2 = run(["net", "start", "w32time"])
        print("重启时间服务: %s" % ("成功" if rc2 == 0 else "失败 " + out2))

        rc3, out3 = run(["w32tm", "/resync", "/force"])
        print("立即校时   : %s" % ("成功" if rc3 == 0 else "失败 " + out3))

        print()
        show_status()
        print()
        print("说明：域内机器的同步类型由组策略控制，本次修改可能在下次策略刷新")
        print("      （默认约 90 分钟）后被改回 NT5DS。若发现又跟着域控走了，")
        print("      请运行「恢复域时间.bat」复原，并联系 IT 修正域控时间。")
        print("      本工具本身不受影响：算码前会自动对齐公网 NTP。")
        return 0

    if mode == "--revert":
        print("=" * 60)
        print(" 恢复为域内时间同步（NT5DS）")
        print("=" * 60)
        rc, out = run(["w32tm", "/config", "/syncfromflags:domhier", "/update"])
        print("恢复域同步 : %s" % ("成功" if rc == 0 else "失败 " + out))
        if rc == 0:
            run(["net", "stop", "w32time"])
            run(["net", "start", "w32time"])
            run(["w32tm", "/resync", "/force"])
            print()
            show_status()
        return rc

    return 0


if __name__ == "__main__":
    sys.exit(main())
