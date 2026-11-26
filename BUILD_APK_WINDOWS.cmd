@echo off
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -File "%~dp0tools\build-apk.ps1"
if errorlevel 1 (echo Build failed. Review the error above. & exit /b 1)
exit /b 0
