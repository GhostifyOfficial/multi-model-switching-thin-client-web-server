@echo off
rem Installs runner3 as a scheduled task: starts at logon, re-checks every 5 min, restarts itself if it died.
powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter \"Name='cmd.exe'\" | Where-Object { $_.CommandLine -like '*runner2.bat*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }"
schtasks /create /tn GemmaRunner /sc minute /mo 5 /f /tr "conhost.exe --headless powershell -NoProfile -ExecutionPolicy Bypass -File D:\Gemma\runner3.ps1"
schtasks /run /tn GemmaRunner
echo.
echo Runner installed. Check D:\Gemma\q2\heartbeat.txt - it updates every few seconds.
pause
