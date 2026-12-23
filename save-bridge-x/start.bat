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

rem Ensure local src\ is always importable even when running offline
set "PYTHONPATH=%~dp0src"

rem Fast path: launch the bundled React workbench in a standalone Edge/Chrome app window
if exist ".venv\Scripts\pythonw.exe" (
    start "" ".venv\Scripts\pythonw.exe" -m save_bridge_x gui
    exit /b 0
)

echo Setting up save-bridge-x for first run (including ECDSA signing support)...
%PY_CMD% -m venv .venv >nul 2>&1
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" -m pip install -e ".[xbox]" --quiet >nul 2>&1
)

if exist ".venv\Scripts\pythonw.exe" (
    start "" ".venv\Scripts\pythonw.exe" -m save_bridge_x gui
    exit /b 0
)

rem Offline/fallback path: zero mandatory dependencies, launch directly from src\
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
