@echo off
setlocal enabledelayedexpansion
echo ============================================================
echo   PolyTrace - Tamper-Proof Plastic Recycling ^& EPR Ledger
echo   Starting Flask + SQLite Local Server...
echo ============================================================

cd /d "%~dp0"

set "PY_CMD="
py -3 --version >nul 2>&1 && set "PY_CMD=py -3"
if not defined PY_CMD (
    python --version >nul 2>&1 && set "PY_CMD=python"
)

if not defined PY_CMD (
    echo.
    echo [ERROR] Python 3 is not installed or not added to PATH.
    echo.
    echo Follow these steps to install Python manually:
    echo   1. Go to https://www.python.org/downloads/
    echo   2. Download the latest Python 3 installer for Windows ^(Python 3.10+^).
    echo   3. Run the installer and CHECK the box: "Add python.exe to PATH".
    echo   4. Click "Install Now" and wait for setup to finish.
    echo   5. Close this window and double-click run.bat again.
    echo.
    pause
    exit /b 1
)

if exist "venv\Scripts\python.exe" (
    venv\Scripts\python.exe --version >nul 2>&1
    if errorlevel 1 (
        echo Broken venv detected. Recreating venv\ ...
        rmdir /s /q "venv"
    )
)

if not exist "venv\Scripts\python.exe" (
    echo [1/3] Creating Python virtual environment in venv\ ...
    %PY_CMD% -m venv venv
    if errorlevel 1 (
        echo ERROR: Failed to create virtual environment.
        pause
        exit /b 1
    )
)

echo [2/3] Installing dependencies from requirements.txt ...
venv\Scripts\python.exe -m pip install --upgrade pip >nul 2>&1
venv\Scripts\pip.exe install -r requirements.txt
if errorlevel 1 (
    echo ERROR: Failed to install Python packages.
    pause
    exit /b 1
)

if not exist ".env" (
    if exist ".env.example" copy /y ".env.example" ".env" >nul
)

if not exist "static\uploads" mkdir "static\uploads"

echo [3/3] Starting PolyTrace on http://127.0.0.1:5000 ...
start "" http://127.0.0.1:5000
venv\Scripts\python.exe app.py
pause