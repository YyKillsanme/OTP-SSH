@echo off
chcp 936 >nul
setlocal enabledelayedexpansion
rem 换堡垒机时只改下面两行
set "HOST=ris.testplus.cn"
set "EXPECT=10.11.32.244"

echo ============================================
echo   堡垒机地址解析检查
echo ============================================
echo.

set "IP="
for /f "tokens=2 delims=[]" %%i in ('ping -n 1 "!HOST!" 2^>nul ^| findstr /c:"["') do (
    if not defined IP set "IP=%%i"
)

if not defined IP (
    echo   !HOST! 解析失败
    echo.
    echo   网络可能已断开，或本机 DNS 不可用。
    echo   排查：确认能正常上网后重试，或检查 VPN 是否异常。
    goto :end
)

echo   !HOST! -^> !IP!
echo.

echo !EXPECT! | findstr /c:"!IP!" >nul
if not errorlevel 1 (
    echo   [正常] 解析地址符合预期 !EXPECT!
) else (
    echo   [异常] 预期 !EXPECT!，实际 !IP!
    echo.
    echo   若为 28.x / 47.x 等陌生地址，通常是 VPN 或其它网络
    echo   接管了 DNS。可先断开 VPN 再试，或联系网络管理员。
    echo.
    echo   提示：主界面右下角「地址检查」按钮会自动清 DNS 缓存重试。
)

:end
echo.
pause