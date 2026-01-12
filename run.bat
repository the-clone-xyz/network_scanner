@echo off
REM Script untuk menjalankan Network Scanner dengan virtual environment

echo.
echo ======================================
echo    Network Scanner Launcher
echo ======================================
echo.

REM Check apakah venv ada
if not exist "venv\" (
    echo [*] Virtual environment tidak ditemukan
    echo [*] Membuat virtual environment...
    python -m venv venv
    echo.
)

REM Activate virtual environment
echo [*] Mengaktifkan virtual environment...
call venv\Scripts\activate.bat

REM Check apakah dependencies sudah diinstall
pip show scapy > nul 2>&1
if %ERRORLEVEL% NEQ 0 (
    echo [*] Menginstall dependencies...
    pip install -q -r requirements.txt
    echo.
)

REM Jalankan program
echo [*] Memulai Network Scanner...
echo.
python scanner.py

REM Deactivate virtual environment
deactivate

pause
