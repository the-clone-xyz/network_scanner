#!/bin/bash
# Script untuk menjalankan Network Scanner dengan virtual environment (Linux/Mac)

echo ""
echo "======================================"
echo "   Network Scanner Launcher"
echo "======================================"
echo ""

# Check apakah venv ada
if [ ! -d "venv" ]; then
    echo "[*] Virtual environment tidak ditemukan"
    echo "[*] Membuat virtual environment..."
    python3 -m venv venv
    echo ""
fi

# Activate virtual environment
echo "[*] Mengaktifkan virtual environment..."
source venv/bin/activate

# Check apakah dependencies sudah diinstall
pip show scapy > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[*] Menginstall dependencies..."
    pip install -q -r requirements.txt
    echo ""
fi

# Jalankan program
echo "[*] Memulai Network Scanner..."
echo ""
python3 scanner.py

# Deactivate virtual environment
deactivate
