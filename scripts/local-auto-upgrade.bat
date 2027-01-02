@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0.."

set "PSEXE=powershell.exe"
where pwsh.exe >nul 2>nul
if %errorlevel%==0 set "PSEXE=pwsh.exe"

"%PSEXE%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0local-auto-upgrade.ps1" %*
set "RC=%ERRORLEVEL%"

echo.
if "%RC%"=="0" (
  echo [Maskit] Upgrade succeeded.
) else (
  echo [Maskit] Upgrade failed or rolled back ^(exit %RC%^). See log above or %%APPDATA%%\Maskit\upgrade-logs.
)
echo.
pause
exit /b %RC%
