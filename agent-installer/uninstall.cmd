@echo off
setlocal enableextensions
rem LogDrift agent remover. Run it from the stick: it asks Windows for administrator rights and needs no password,
rem because the stick carries the removal key (uninstall.key). Without that key the agent refuses to be removed.
rem   uninstall.cmd           removes the agent from this PC
rem   uninstall.cmd /dryrun   only lists what it would remove
title Remove LogDrift agent
set "DRY=0"
if /i "%~1"=="/dryrun" set "DRY=1"
net session >nul 2>&1
if %errorlevel% neq 0 (
  if "%DRY%"=="1" (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '/dryrun' -Verb RunAs"
  ) else (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  )
  exit /b
)
set "LOG=%~dp0uninstall-%COMPUTERNAME%.log"
set "PROBLEMS=0"
set "AGENTDIR=%ProgramFiles%\LogDriftAgent"
if defined ProgramW6432 set "AGENTDIR=%ProgramW6432%\LogDriftAgent"
set "EXE=%~dp0logdriftagent.exe"
if /i not "%PROCESSOR_ARCHITECTURE%"=="AMD64" if not defined PROCESSOR_ARCHITEW6432 set "EXE=%~dp0logdriftagent-x86.exe"

echo LogDrift agent removal on %COMPUTERNAME%, %DATE% %TIME%> "%LOG%"
echo.
echo Found on this PC:
for %%N in (LogDriftAgent LogDriftGuard legacyagent) do (
  schtasks /Query /TN %%N >nul 2>&1 && echo   scheduled task %%N
)
for %%N in (logdriftagent legacyagent) do (
  tasklist /FI "IMAGENAME eq %%N.exe" 2>nul | "%SystemRoot%\System32\find.exe" /i "%%N.exe" >nul && echo   running program %%N.exe
)
for %%N in (LogDriftAgent legacyagent) do (
  if exist "%ProgramFiles%\%%N" echo   folder %ProgramFiles%\%%N
)
if /i not "%AGENTDIR%"=="%ProgramFiles%\LogDriftAgent" if exist "%AGENTDIR%" echo   folder %AGENTDIR%
echo.
if "%DRY%"=="1" (
  echo Dry run: nothing was removed.
  echo Dry run only>> "%LOG%"
  pause
  exit /b 0
)
if not exist "%~dp0uninstall.key" (
  echo uninstall.key is missing from this stick. Nothing was removed.
  echo No key>> "%LOG%"
  pause
  exit /b 3
)

echo Removing...
rem the agent's own remover checks the key, tells the dashboard, switches off its guard and unlocks the folder
if exist "%EXE%" (
  "%EXE%" --remove "%~dp0uninstall.key" "%AGENTDIR%"
  echo agent remover exit code %errorlevel%>> "%LOG%"
)
rem sweep up anything left (old agents, a half-finished earlier removal)
for %%N in (LogDriftGuard LogDriftAgent legacyagent) do (
  schtasks /End /TN %%N >nul 2>&1
  schtasks /Delete /TN %%N /F >nul 2>&1
)
for %%N in (logdriftagent legacyagent) do taskkill /IM %%N.exe /F >nul 2>&1
"%SystemRoot%\System32\timeout.exe" /t 2 /nobreak >nul
for %%N in (LogDriftAgent legacyagent) do (
  if exist "%ProgramFiles%\%%N" (
    takeown /F "%ProgramFiles%\%%N" /R /D Y >nul 2>&1
    icacls "%ProgramFiles%\%%N" /grant *S-1-5-32-544:^(OI^)^(CI^)F /T /C >nul 2>&1
    rmdir /s /q "%ProgramFiles%\%%N" >nul 2>&1
  )
)
for /d %%D in ("%SystemRoot%\Temp\logdrift-*") do rmdir /s /q "%%D" >nul 2>&1

echo.
echo Checking the result:
for %%N in (LogDriftAgent LogDriftGuard legacyagent) do (
  schtasks /Query /TN %%N >nul 2>&1 && (echo   STILL THERE: scheduled task %%N & set "PROBLEMS=1")
)
for %%N in (logdriftagent legacyagent) do (
  tasklist /FI "IMAGENAME eq %%N.exe" 2>nul | "%SystemRoot%\System32\find.exe" /i "%%N.exe" >nul && (echo   STILL RUNNING: %%N.exe & set "PROBLEMS=1")
)
for %%N in (LogDriftAgent legacyagent) do (
  if exist "%ProgramFiles%\%%N" (echo   STILL THERE: folder %ProgramFiles%\%%N & set "PROBLEMS=1")
)
echo.
if "%PROBLEMS%"=="0" (
  echo DONE. The LogDrift agent is removed from %COMPUTERNAME%.
  echo Removed cleanly>> "%LOG%"
) else (
  echo NOT FULLY REMOVED. Restart the PC and run this again, and check what is listed above.
  echo Not fully removed>> "%LOG%"
)
echo.
echo The dashboard was told. If it still shows this PC as gone quiet, close that ticket there.
pause
exit /b %PROBLEMS%
