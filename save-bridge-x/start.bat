@echo off
setlocal EnableExtensions
cd /d "%~dp0"

set "PY_CMD="
where py >nul 2>&1 && set "PY_CMD=py -3"
if not defined PY_CMD (
    where python >nul 2>&1 && set "PY_CMD=python"
)

if not defined PY_CMD (
    echo Python 3.10+ was not found on PATH.
    echo Install Python from https://www.python.org/downloads/ and check "Add Python to PATH".
    pause
    exit /b 1
)

rem Ensure local src\ is importable even if offline pip install was skipped
set "PYTHONPATH=%~dp0src"

rem Fast path: reuse existing virtual environment and open without a console window
if exist ".venv\Scripts\pythonw.exe" (
    start "" ".venv\Scripts\pythonw.exe" -m save_bridge_x gui
    exit /b 0
)

echo Setting up save-bridge-x for first run...
%PY_CMD% -m venv .venv >nul 2>&1
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" -m pip install -e . --quiet >nul 2>&1
)

if exist ".venv\Scripts\pythonw.exe" (
    start "" ".venv\Scripts\pythonw.exe" -m save_bridge_x gui
    exit /b 0
)

rem Offline/fallback path: zero mandatory dependencies, run directly from src\
set "PYTHONPATH=%~dp0src"
where pyw >nul 2>&1 && (
    start "" pyw -3 -m save_bridge_x gui
    exit /b 0
)
where pythonw >nul 2>&1 && (
    start "" pythonw -m save_bridge_x gui
    exit /b 0
)

%PY_CMD% -m save_bridge_x gui
if errorlevel 1 pause
