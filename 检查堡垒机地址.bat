@echo off
chcp 936 >nul
echo ============================================
echo   堡垒机地址检查
echo ============================================
echo.
echo   检查内容：
echo     - 本机网卡与网段
echo     - 本机 DNS 服务器
echo     - 堡垒机域名实际解析结果
echo     - 综合判定是否正常
echo.
echo   主机地址取自 config.json，无需在此修改。
echo.

cd /d "%~dp0"

if exist "BastionLogin.exe" (
    echo   正在启动检查程序（首次运行需解压，约 5-10 秒）…
    start "" "BastionLogin.exe" --check-host
    goto :end
)

if exist "bastion_login.py" (
    where python >nul 2>nul
    if not errorlevel 1 (
        echo   正在检查…
        echo.
        python bastion_login.py --check-host
        goto :end
    )
    echo   [错误] 未找到 python，无法运行源码版。
    echo   请使用打包好的 BastionLogin.exe，或安装 Python 后重试。
    goto :end
)

echo   [错误] 当前目录下未找到 BastionLogin.exe 或 bastion_login.py。
echo   请把本脚本与程序放在同一目录。
echo.
echo   当前目录：%CD%

:end
echo.
pause