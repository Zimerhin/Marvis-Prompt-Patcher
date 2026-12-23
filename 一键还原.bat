@echo off
setlocal
cd /d "%~dp0"
chcp 65001 >nul
rem --- Program Files needs admin rights: auto-elevate via UAC ---
net session >nul 2>&1
if errorlevel 1 (
  set "MPP_SELF=%~f0"
  echo [INFO] Requesting administrator privileges...
  powershell -NoProfile -Command "Start-Process -FilePath $env:MPP_SELF -Verb RunAs"
  if errorlevel 1 (
    echo [ERROR] Elevation failed. Right-click this file and choose "Run as administrator".
    pause
  )
  exit /b
)
set "MPP_PY="
py -3 -c "import sys" >nul 2>nul && set "MPP_PY=py -3"
if not defined MPP_PY python -c "import sys" >nul 2>nul && set "MPP_PY=python"
if not defined MPP_PY if exist "%LOCALAPPDATA%\Programs\Python\Python313\python.exe" set "MPP_PY=%LOCALAPPDATA%\Programs\Python\Python313\python.exe"
if not defined MPP_PY if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" set "MPP_PY=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
if not defined MPP_PY if exist "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" set "MPP_PY=%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
if not defined MPP_PY (
  echo [ERROR] No usable Python 3 found. Install Python 3.8+ and retry.
  pause
  exit /b 2
)
%MPP_PY% -X utf8 "%~dp0marvis_patch_prompts.py" --restore --require-closed %*

set "RC=%ERRORLEVEL%"
echo.
if /i not "%MPP_NO_PAUSE%"=="1" pause
exit /b %RC%
