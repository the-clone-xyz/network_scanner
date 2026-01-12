# Network Scanner

Program untuk menscan perangkat yang terhubung di jaringan WiFi dengan menampilkan informasi IP, MAC Address, dan Hostname.

## Fitur Utama

✓ Scan otomatis untuk menemukan semua perangkat aktif di jaringan  
✓ Menampilkan IP Address, MAC Address, dan Hostname  
✓ Scan IP tertentu atau range tertentu  
✓ Simpan hasil scan ke file  
✓ Interface yang user-friendly dengan warna output  
✓ Kompatibel dengan Windows, Linux, dan macOS

## Struktur Folder

```
network_scanner/
├── venv/                    # Virtual environment
├── scanner.py              # Program utama
├── requirements.txt        # Dependencies
├── run.bat                # Launcher untuk Windows
├── run.sh                 # Launcher untuk Linux/Mac
└── README.md              # File ini
```

## Instalasi

### 1. Setup Otomatis (Recommended)

**Windows:**

```bash
double-click run.bat
```

**Linux/macOS:**

```bash
chmod +x run.sh
./run.sh
```

### 2. Setup Manual

```bash
# Buat virtual environment
python -m venv venv

# Aktivasi virtual environment
# Windows:
venv\Scripts\activate.bat
# Linux/macOS:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Jalankan program
python scanner.py
```

## Cara Penggunaan

1. Jalankan program dengan `run.bat` (Windows) atau `run.sh` (Linux/macOS)
2. Pilih mode scan:

   - **Mode 1**: Scan network otomatis (disarankan)
   - **Mode 2**: Scan IP atau range tertentu
   - **Mode 3**: Keluar

3. Tunggu proses scan selesai
4. Pilih untuk menyimpan hasil ke file atau tidak

## Contoh Output

```
============================================================
      NETWORK SCANNER - Pemindai Perangkat WiFi
============================================================

IP Lokal Anda: 192.168.1.5
Sistem Operasi: Windows

Network Range: 192.168.1.0/24

Memulai scan 254 IP address...
------------------------------------------------------------

✓ Ditemukan 8 perangkat aktif

No  IP Address      MAC Address        Hostname
------------------------------------------------------------
1   192.168.1.1     00:1A:2B:3C:4D:5E   Router
2   192.168.1.5     AA:BB:CC:DD:EE:FF   LAPTOP-001
3   192.168.1.10    11:22:33:44:55:66   Smartphone
...
```

## Requirements

- Python 3.7+
- Dependencies (akan diinstall otomatis):
  - scapy: Network packet manipulation
  - python-nmap: Interface untuk nmap
  - psutil: System utilities
  - colorama: Colored terminal output

## Troubleshooting

### "Permission denied" pada Linux/macOS

```bash
chmod +x run.sh
```

### Dependencies tidak terinstall

```bash
# Aktivasi venv terlebih dahulu, kemudian:
pip install -r requirements.txt
```

### Tidak ada perangkat yang ditemukan

- Pastikan perangkat lain aktif dan terhubung di jaringan yang sama
- Beberapa perangkat mungkin menutup ping response
- Coba mode scan dengan IP range manual

### Scan sangat lambat

- Ini normal, scan membutuhkan waktu untuk ping semua IP
- Pesan tunggu akan ditampilkan
- Durasi tergantung dari jumlah IP yang di-scan

## Tips Penggunaan

1. **Scan Subnet Tertentu**

   - Gunakan mode 2 dan masukkan range seperti: `192.168.1.0/24`

2. **Simpan Hasil untuk Laporan**

   - Pilih 'y' saat ditanya untuk menyimpan hasil
   - File akan disimpan dengan nama `scan_results.txt`

3. **Jalankan Berkala**
   - Gunakan untuk monitoring perangkat yang terhubung
   - Bandingkan hasil antar waktu untuk deteksi perangkat baru

## Notes

- Program menggunakan ping untuk mendeteksi perangkat aktif
- Beberapa perangkat mungkin tidak terdeteksi jika menutup ICMP ping
- MAC Address resolution bergantung pada ARP cache yang tersedia
- Hostname resolution membutuhkan DNS reverse lookup

## Author

Yogi Syahputra - Network Scanner v1.0 - 2024

## License

Free to use and modify
