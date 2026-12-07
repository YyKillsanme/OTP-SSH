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
# 取值依据：WinSCP.exe 内建枚举名表为 "Off;Null;Dummy"，配置中以字符串存储，
# 故 PingType 写 String "Null"（= 发送空 SSH 数据包），PingInterval 写 DWord 秒数。
#
# -ProtocolLog：额外打开 SSH 协议层日志（LogProtocol=1）。keepalive 空包是传输层的
#   SSH_MSG_IGNORE，默认 LogProtocol=0 时日志里看不到它，开启后才能验证保活真的在发。
$ErrorActionPreference = 'Stop'
$base = 'HKCU:\Software\Martin Prikryl\WinSCP 2\Sessions'
$pingType = 'Null'
$interval = 30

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
    $oldInt = if ($names -contains 'PingInterval') { $item.GetValue('PingInterval') } else { '未设置' }
    $lines += ("{0}`tPingType={1}`tPingInterval={2}" -f $name, $oldType, $oldInt)

    if (-not $DryRun) {
        New-ItemProperty -LiteralPath $s.PSPath -Name 'PingType' -Value $pingType -PropertyType String -Force | Out-Null
        New-ItemProperty -LiteralPath $s.PSPath -Name 'PingInterval' -Value $interval -PropertyType DWord -Force | Out-Null
    }

    $tag = if ($DryRun) { '[将设置]' } else { '[已设置]' }
    Write-Host ("  {0} {1}" -f $tag, $label) -ForegroundColor Green
    Write-Host ("           PingType: {0} -> {1}   PingInterval: {2} -> {3} 秒" -f $oldType, $pingType, $oldInt, $interval)
}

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
    $i = if ($item.GetValueNames() -contains 'PingInterval') { $item.GetValue('PingInterval') } else { '(缺)' }
    $ok = ($t -eq $pingType) -and ($i -eq $interval)
    if (-not $ok) { $verifyOk = $false }
    Write-Host ("  {0,-42} PingType={1}  PingInterval={2}  {3}" -f $s.PSChildName, $t, $i, $(if ($ok) { 'OK' } else { '不一致' }))
}
Write-Host ""

if (-not $verifyOk) {
    Write-Host "[警告] 部分项校验未通过，可能有其它进程正在写配置。" -ForegroundColor Red
    exit 3
}

Write-Host "共处理 $($sessions.Count) 项，原值已备份到：$backup"
Write-Host ""
Write-Host "下一步：从网页堡垒机重新拉起 WinSCP 即生效（此时不应有 WinSCP 在后台运行）。" -ForegroundColor Cyan
Write-Host ""
Write-Host "说明：临时会话的站点高级选项不可编辑，无法在窗口中查看 Keepalives，" -ForegroundColor Gray
Write-Host "      以实际不再断连为准；也可用 /proto 打开协议日志，看是否出现 SSH_MSG_IGNORE。" -ForegroundColor Gray
