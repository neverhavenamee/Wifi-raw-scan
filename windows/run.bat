@echo off
REM ============================================================
REM  WiFi Raw-Packet Scanner - launcher (double click to open)
REM ============================================================
chcp 65001 >nul
cd /d "%~dp0\.."
title WiFi Raw-Packet Scanner

REM --- Check Python ---
where python >nul 2>nul
if errorlevel 1 (
    echo.
    echo [ERROR] Python not found on this system.
    echo       Please install Python 3.10 or higher from https://www.python.org/downloads/
    echo       When installing, remember to CHECK "Add Python to PATH".
    echo.
    pause
    exit /b 1
)

REM --- Run interactive menu ---
python launcher.py

echo.
pause
