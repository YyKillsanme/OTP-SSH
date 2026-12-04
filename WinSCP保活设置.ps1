param([switch]$DryRun)

# WinSCP 保活设置：让堡垒机从网页拉起的 WinSCP 不再空闲断连。
#
# 背景：齐治堡垒机启动 WinSCP 用命令行临时会话，形如
#   WinSCP.exe sftp://<账号>:<ticket>@<堡垒机地址>:22 /sessionname=<资产名>
# /sessionname 只是给窗口起名，不是加载已保存会话，所以往具体会话里写 keepalive 无效。
# 临时会话只继承「默认设置 Default Settings」，本脚本主要写它。
#
# 取值依据：WinSCP.exe 内建枚举名表为 "Off;Null;Dummy"，配置中以字符串存储，
# 故 PingType 写 String "Null"（= 发送空 SSH 数据包），PingInterval 写 DWord 秒数。
$ErrorActionPreference = 'Stop'
$base = 'HKCU:\Software\Martin Prikryl\WinSCP 2\Sessions'
$pingType = 'Null'
$interval = 60

Write-Host "============================================"
Write-Host " WinSCP 保活设置（针对堡垒机拉起的临时会话）"
if ($DryRun) { Write-Host " 模式：预览，不写入任何内容" -ForegroundColor Yellow }
Write-Host "============================================"
Write-Host ""

if (-not (Test-Path -LiteralPath $base)) {
    Write-Host "[失败] 未找到 WinSCP 配置，请确认已安装 WinSCP 并保存过会话。" -ForegroundColor Red
    exit 1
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
    Write-Host ""
    Write-Host "预览结束，未做任何修改。"
    exit 0
}

Set-Content -Path $backup -Value $lines -Encoding UTF8
Write-Host ""
Write-Host "共处理 $($sessions.Count) 项，原值已备份到：$backup"
Write-Host ""
Write-Host "重新从网页堡垒机拉起 WinSCP 后，可在已连接的会话里打开：" -ForegroundColor Cyan
Write-Host "  选项(O) -> 站点高级选项(A) -> 连接 -> Keepalives"
Write-Host "确认显示为 'Send null SSH packets / 60 秒'。"
Write-Host "若仍显示关闭，请在站点管理器里手动设一次默认设置（WinSCP 会写入正确格式）。"