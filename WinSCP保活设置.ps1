param([switch]$DryRun, [switch]$Force, [switch]$ProtocolLog)

# WinSCP 保活设置：让堡垒机从网页拉起的 WinSCP 不再空闲断连。
#
# 背景：齐治堡垒机启动 WinSCP 用命令行临时会话，形如
#   WinSCP.exe sftp://<账号>:<ticket>@<堡垒机地址>:22 /sessionname=<资产名>
# /sessionname 只是给窗口起名，不是加载已保存会话，所以往具体会话里写 keepalive 无效。
# 临时会话只继承「默认设置 Default Settings」，本脚本主要写它。
#
# 重要：WinSCP 启动时把整份配置读进内存，退出时再把内存里的配置写回注册表。
#       若在 WinSCP 运行期间改注册表，关闭它时改动会被覆盖回原样。
#       因此本脚本会等待 WinSCP 关闭（或 -Force 时强制结束）后再写入。
#
# 取值依据（基于 WinSCP 6.1.2 实测）：
#   PingType         REG_DWORD  0=关闭 1=发送空 SSH 数据包 2=发送哑命令
# 必须用 2（哑命令）而不是 1（空包）。官方文档：
#   "Some servers may be configured not to count these packets as data and thus
#    they will still disconnect clients sending them."
# 齐治堡垒机就是这种——空包不认，挂一小时不操作照样掐会话，
# 回来一操作就弹「无通信」。PingType=2 在 SFTP 下执行 realpath("/")，
# 是真实协议请求，服务器才算你活跃。
#   PingInterval     REG_DWORD  分钟部分
#   PingIntervalSecs REG_DWORD  秒部分，实际间隔 = 分钟*60 + 秒
# 写成字符串 "Null" 会被静默忽略并回退为关闭；只写 PingInterval=30 会被当成 30 分钟。
#
# -ProtocolLog：额外打开 SSH 协议层日志（LogProtocol=1）。keepalive 空包是传输层的
#   SSH_MSG_IGNORE，默认 LogProtocol=0 时日志里看不到它，开启后才能验证保活真的在发。
$ErrorActionPreference = 'Stop'
$base = 'HKCU:\Software\Martin Prikryl\WinSCP 2\Sessions'
$pingType = 2
$pingMinutes = 0
$pingSecs = 30
$interval = $pingMinutes * 60 + $pingSecs

# 传输稳定参数：让卡住的连接自己恢复。
# 日志实测：连接存活二十多分钟后，SFTP 的 READ/WRITE 请求发出后服务器不再应答，
# 而同一时刻空包仍在正常发送、目录列表仍毫秒级返回——SSH 连接没断，
# 是堡垒机的 SFTP 数据通道僵死了。试过 WinSCP 官方建议的 SendBuf=0 + SshSimple=0、
# 也试过把 SFTP 降到 v3，都没能避免（四项全开着照样卡）。
# 唯一有效的是「重新连接」，所以把它交给 WinSCP 自己做：
#   Timeout=15                 默认值，卡住 15 秒弹等待提示
#   SessionReopenAutoStall     停滞多久自动重连
# ！！关键约束：官方文档要求 Reconnect after 必须大于 Server response timeout，
#   即 SessionReopenAutoStall 必须 > Timeout，否则自动重连根本不触发。
#   曾把 Stall 设 30 秒、Timeout 设 60 秒，顺序反了，从来没生效过。
# 早期版本还写过 SendBuf=0 / SshSimple=0，实测无效且拖慢传输，现在改为清理掉。
$timeout = 15
$reopenStallMs = 30000

Write-Host "============================================"
Write-Host " WinSCP 保活设置（针对堡垒机拉起的临时会话）"
if ($DryRun) { Write-Host " 模式：预览，不写入任何内容" -ForegroundColor Yellow }
Write-Host "============================================"
Write-Host ""

if (-not (Test-Path -LiteralPath $base)) {
    Write-Host "[失败] 未找到 WinSCP 配置，请确认已安装 WinSCP 并保存过会话。" -ForegroundColor Red
    exit 1
}

$procs = @(Get-Process -Name WinSCP -ErrorAction SilentlyContinue)
if ($procs.Count -gt 0 -and -not $DryRun) {
    if ($Force) {
        Write-Host "检测到 $($procs.Count) 个 WinSCP 进程，按 -Force 结束它们..." -ForegroundColor Yellow
        Write-Host "（强制结束不会触发 WinSCP 保存配置，因此不会覆盖本次写入）"
        foreach ($p in $procs) { taskkill /PID $p.Id /T /F 2>&1 | Out-Null }
        Start-Sleep -Seconds 3
    }
    else {
        Write-Host "检测到 $($procs.Count) 个 WinSCP 正在运行。" -ForegroundColor Yellow
        Write-Host ""
        Write-Host "WinSCP 会把配置读进内存、退出时整体回写注册表，"
        Write-Host "运行期间写入会被覆盖，所以必须先关掉它。"
        Write-Host ""
        Write-Host "现在请手动关闭所有 WinSCP 窗口，脚本会自动等待，" -ForegroundColor Cyan
        Write-Host "检测到进程退出后继续写入（最多等 3 分钟）。"
        Write-Host ""

        $deadline = (Get-Date).AddSeconds(180)
        while ((Get-Date) -lt $deadline) {
            $left = @(Get-Process -Name WinSCP -ErrorAction SilentlyContinue)
            if ($left.Count -eq 0) { break }
            $sec = [int](($deadline - (Get-Date)).TotalSeconds)
            Write-Host ("`r  等待中… 仍有 {0} 个 WinSCP 进程，剩余 {1,3} 秒 " -f $left.Count, $sec) -NoNewline
            Start-Sleep -Milliseconds 1000
        }
        Write-Host ""

        $left = @(Get-Process -Name WinSCP -ErrorAction SilentlyContinue)
        if ($left.Count -gt 0) {
            Write-Host "[中止] 等待超时，WinSCP 仍在运行。" -ForegroundColor Red
            Write-Host "可改用强制模式，脚本会自己结束进程再写："
            Write-Host "  WinSCP保活设置.bat /force" -ForegroundColor Cyan
            exit 2
        }
        Write-Host "WinSCP 已全部关闭，继续写入配置。" -ForegroundColor Green
        Start-Sleep -Seconds 2
    }
}

$sessions = @(Get-ChildItem -LiteralPath $base | Where-Object {
    $names = (Get-Item -LiteralPath $_.PSPath).GetValueNames()
    ($names -contains 'HostName') -or ($_.PSChildName -like 'Default*')
})

if ($sessions.Count -eq 0) {
    Write-Host "[提示] 没有可处理的会话。" -ForegroundColor Yellow
    exit 0
}

$backup = Join-Path $env:TEMP ('WinSCP_keepalive_backup_' + (Get-Date -Format 'yyyyMMdd_HHmmss') + '.txt')
$lines = @()

foreach ($s in $sessions) {
    $item = Get-Item -LiteralPath $s.PSPath
    $names = $item.GetValueNames()
    $name = $s.PSChildName
    $isDefault = $name -like 'Default*'
    $label = if ($isDefault) { '默认设置（临时会话继承此项）' } else { $name }

    $oldType = if ($names -contains 'PingType') { $item.GetValue('PingType') } else { '未设置(关闭)' }
    $oldMin = if ($names -contains 'PingInterval') { $item.GetValue('PingInterval') } else { '未设置' }
    $oldSecs = if ($names -contains 'PingIntervalSecs') { $item.GetValue('PingIntervalSecs') } else { '未设置' }
    $oldSendBuf = if ($names -contains 'SendBuf') { $item.GetValue('SendBuf') } else { '未设置(默认262144)' }
    $oldSshSimple = if ($names -contains 'SshSimple') { $item.GetValue('SshSimple') } else { '未设置(默认1)' }
    $oldTimeout = if ($names -contains 'Timeout') { $item.GetValue('Timeout') } else { '未设置(默认15)' }
    $lines += ("{0}`tPingType={1}`tPingInterval={2}`tPingIntervalSecs={3}`tSendBuf={4}`tSshSimple={5}`tTimeout={6}" -f $name, $oldType, $oldMin, $oldSecs, $oldSendBuf, $oldSshSimple, $oldTimeout)

    if (-not $DryRun) {
        New-ItemProperty -LiteralPath $s.PSPath -Name 'PingType' -Value $pingType -PropertyType DWord -Force | Out-Null
        New-ItemProperty -LiteralPath $s.PSPath -Name 'PingInterval' -Value $pingMinutes -PropertyType DWord -Force | Out-Null
        New-ItemProperty -LiteralPath $s.PSPath -Name 'PingIntervalSecs' -Value $pingSecs -PropertyType DWord -Force | Out-Null
        Remove-ItemProperty -LiteralPath $s.PSPath -Name 'PingIntervalSec' -ErrorAction SilentlyContinue
        New-ItemProperty -LiteralPath $s.PSPath -Name 'Timeout' -Value $timeout -PropertyType DWord -Force | Out-Null
        # 早期版本试过下面三项，实测对卡顿无效且会拖慢传输，清掉回默认
        foreach ($k in @('SendBuf', 'SshSimple', 'SFTPMaxVersion')) {
            Remove-ItemProperty -LiteralPath $s.PSPath -Name $k -ErrorAction SilentlyContinue
        }
    }

    $tag = if ($DryRun) { '[将设置]' } else { '[已设置]' }
    Write-Host ("  {0} {1}" -f $tag, $label) -ForegroundColor Green
    Write-Host ("           保活: PingType {0} -> 2(哑命令)   间隔 {1}分{2}秒 -> {3}分{4}秒" -f $oldType, $oldMin, $oldSecs, $pingMinutes, $pingSecs)
    Write-Host ("           超时: {0} -> {1} 秒（卡住这么久弹等待提示）" -f $oldTimeout, $timeout)
}

# 传输队列恢复默认值。早期版本曾把这两项改成 0/1 想避开后台连接，
# 但实测副作用更糟：EnableQueueByDefault=0 会让复制任务停在队列里等手动点「运行」。
$iface = 'HKCU:\Software\Martin Prikryl\WinSCP 2\Configuration\Interface'
if (-not (Test-Path -LiteralPath $iface)) { New-Item -Path $iface -Force | Out-Null }
$qi = Get-Item -LiteralPath $iface
$curQ1 = if ($qi.GetValueNames() -contains 'EnableQueueByDefault') { $qi.GetValue('EnableQueueByDefault') } else { '未设置' }
$curQ2 = if ($qi.GetValueNames() -contains 'QueueTransfersLimit') { $qi.GetValue('QueueTransfersLimit') } else { '未设置' }
if (-not $DryRun) {
    New-ItemProperty -LiteralPath $iface -Name 'EnableQueueByDefault' -Value 1 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -LiteralPath $iface -Name 'QueueTransfersLimit' -Value 2 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -LiteralPath $iface -Name 'SessionReopenAutoStall' -Value $reopenStallMs -PropertyType DWord -Force | Out-Null
}
Write-Host ""
$tag2 = if ($DryRun) { '[将恢复]' } else { '[已恢复]' }
Write-Host ("  {0} 传输队列默认值：EnableQueueByDefault {1} -> 1   QueueTransfersLimit {2} -> 2" -f $tag2, $curQ1, $curQ2) -ForegroundColor Green
Write-Host "           确保复制/修改后直接保存，不留在队列里等手动点运行。" -ForegroundColor Gray
$curStall = if ($qi.GetValueNames() -contains 'SessionReopenAutoStall') { $qi.GetValue('SessionReopenAutoStall') } else { '未设置(默认60000)' }
$tag3 = if ($DryRun) { '[将设置]' } else { '[已设置]' }
Write-Host ("  {0} 操作停滞自动重连：{1} -> {2} 毫秒" -f $tag3, $curStall, $reopenStallMs) -ForegroundColor Green
Write-Host "           卡住后由 WinSCP 自己重连，等于替你点那一下「重新连接」。" -ForegroundColor Gray
Write-Host "           注意：该阈值必须大于 Timeout，否则不会触发（官方要求）。" -ForegroundColor Gray
if ($DryRun) {
    if ($ProtocolLog) {
        Write-Host ""
        Write-Host "  [将开启] SSH 协议层日志（LogProtocol=1），用于在日志中看到 keepalive 空包"
    }
    Write-Host ""
    Write-Host "预览结束，未做任何修改。"
    exit 0
}

Set-Content -Path $backup -Value $lines -Encoding UTF8

# 可选：打开 SSH 协议层日志，否则日志里看不到 keepalive 空包（SSH_MSG_IGNORE）
if ($ProtocolLog) {
    $logKey = 'HKCU:\Software\Martin Prikryl\WinSCP 2\Configuration\Logging'
    if (-not (Test-Path -LiteralPath $logKey)) { New-Item -Path $logKey -Force | Out-Null }
    $oldLp = '未设置'
    if ((Get-Item -LiteralPath $logKey).GetValueNames() -contains 'LogProtocol') {
        $oldLp = (Get-Item -LiteralPath $logKey).GetValue('LogProtocol')
    }
    New-ItemProperty -LiteralPath $logKey -Name 'LogProtocol' -Value 1 -PropertyType DWord -Force | Out-Null
    $newLp = (Get-Item -LiteralPath $logKey).GetValue('LogProtocol')
    Write-Host ""
    Write-Host "--- 协议日志 ---"
    if ($newLp -eq 1) {
        Write-Host ("  LogProtocol: {0} -> 1  OK" -f $oldLp) -ForegroundColor Green
        Write-Host "  重新拉起会话后，日志中会出现 SSH_MSG_IGNORE（keepalive 空包）记录。"
        Write-Host "  协议日志体积增长较快，验证完可改回 0。" -ForegroundColor Yellow
    }
    else {
        Write-Host ("  LogProtocol 写入后读回为 {0}，未生效" -f $newLp) -ForegroundColor Red
    }
}

# 写回校验：确认值真的落盘，而不是被别的东西覆盖
Write-Host ""
Write-Host "--- 写回校验 ---"
$verifyOk = $true
foreach ($s in $sessions) {
    $item = Get-Item -LiteralPath $s.PSPath
    $t = if ($item.GetValueNames() -contains 'PingType') { $item.GetValue('PingType') } else { '(缺)' }
    $mn = if ($item.GetValueNames() -contains 'PingInterval') { $item.GetValue('PingInterval') } else { '(缺)' }
    $sc = if ($item.GetValueNames() -contains 'PingIntervalSecs') { $item.GetValue('PingIntervalSecs') } else { '(缺)' }
    $to = if ($item.GetValueNames() -contains 'Timeout') { $item.GetValue('Timeout') } else { '(缺)' }
    $leftover = @($item.GetValueNames() | Where-Object { $_ -in @('SendBuf', 'SshSimple', 'SFTPMaxVersion') })
    $ok = ($t -eq $pingType) -and ($mn -eq $pingMinutes) -and ($sc -eq $pingSecs) -and
          ($to -eq $timeout) -and ($leftover.Count -eq 0)
    if (-not $ok) { $verifyOk = $false }
    Write-Host ("  {0,-38} 保活={1}分{2}秒 Timeout={3}秒 残留={4}  {5}" -f $s.PSChildName, $mn, $sc, $to, $(if ($leftover.Count) { $leftover -join ',' } else { '无' }), $(if ($ok) { 'OK' } else { '不一致' }))
}
Write-Host ""

if (-not $verifyOk) {
    Write-Host "[警告] 部分项校验未通过，可能有其它进程正在写配置。" -ForegroundColor Red
    exit 3
}


Write-Host "共处理 $($sessions.Count) 项，原值已备份到：$backup"
Write-Host ""
Write-Host "写入内容：" -ForegroundColor Cyan
Write-Host "  1) 每 $pingSecs 秒发送一次空 SSH 数据包 —— 防空闲被回收导致断连"
Write-Host "  2) Timeout=$timeout 秒                       —— 卡住这么久弹出等待提示"
Write-Host "  3) 停滞 $([int]($reopenStallMs/1000)) 秒自动重连          —— 弹窗后不用管，到点自己恢复"
Write-Host "     （官方要求：自动重连阈值 $([int]($reopenStallMs/1000)) 秒 > 超时 $timeout 秒）"
Write-Host ""
Write-Host "下一步：从网页堡垒机重新拉起 WinSCP 即生效（此时不应有 WinSCP 在后台运行）。" -ForegroundColor Cyan
Write-Host ""
Write-Host "说明：临时会话的站点高级选项不可编辑，无法在窗口中查看这些设置，" -ForegroundColor Gray
Write-Host "      以实际不再断连为准；也可用 /proto 打开协议日志，看是否出现 SSH_MSG_IGNORE。" -ForegroundColor Gray
