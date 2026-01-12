#!/usr/bin/env python3
"""
Advanced Network Scanner - Program untuk scan perangkat yang terhubung di WiFi
Dengan fitur vendor detection, latency measurement, OS detection, history tracking, dan export
"""

import socket
import subprocess
import re
import platform
import time
import json
import csv
import sqlite3
import struct
import textwrap
from colorama import Fore, Style, init
import psutil
import os
from threading import Thread, Lock
from concurrent.futures import ThreadPoolExecutor, as_completed
from tqdm import tqdm
from tabulate import tabulate
from datetime import datetime
from pathlib import Path

# Inisialisasi colorama untuk warna output
init(autoreset=True)

# Lock untuk thread-safe operations
lock = Lock()

# MAC Vendors Database (simplified - top vendors)
MAC_VENDORS = {
    "00:1A:2B": "VMware",
    "00:0C:29": "VMware",
    "08:00:27": "Oracle VirtualBox",
    "52:54:00": "QEMU",
    "5A:31:46": "QEMU",
    "00:50:F2": "Hyper-V",
    "00:13:10": "Linksys",
    "00:1B:63": "D-Link",
    "88:25:2C": "TP-Link",
    "F0:9F:C2": "TP-Link",
    "E0:55:3D": "TP-Link",
    "80:F7:A6": "D-Link",
    "F8:E7:A0": "Vivo",
    "98:DE:D0": "Apple",
    "AC:DE:48": "Apple",
    "54:26:96": "Samsung",
    "10:08:B0": "Samsung",
    "00:19:D2": "Realtek",
    "00:05:1D": "Linksys",
    "00:24:A9": "Belkin",
    "00:0F:B5": "2Wire",
}


class NetworkScanner:
    def __init__(self, max_workers=50):
        self.devices = []
        self.operating_system = platform.system()
        self.max_workers = max_workers
        self.db_file = "device_history.db"
        self._init_database()
        
    def _init_database(self):
        """Initialize SQLite database untuk tracking history"""
        try:
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS devices (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip TEXT NOT NULL,
                    mac TEXT,
                    hostname TEXT,
                    vendor TEXT,
                    os_type TEXT,
                    first_seen TIMESTAMP,
                    last_seen TIMESTAMP,
                    UNIQUE(ip)
                )
            ''')
            conn.commit()
            conn.close()
        except Exception as e:
            pass  # Silent fail untuk database
    
    def get_local_ip(self):
        """Mendapatkan IP address lokal"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except:
            return None

    def get_gateway(self):
        """Mendapatkan gateway IP"""
        try:
            if self.operating_system == 'Windows':
                result = subprocess.run(['ipconfig'], capture_output=True, text=True, timeout=5)
                lines = result.stdout.split('\n')
                for line in lines:
                    if 'Default Gateway' in line and ':' in line:
                        gateway = line.split(':')[1].strip()
                        if gateway:
                            return gateway
            else:
                result = subprocess.run(['route', '-n'], capture_output=True, text=True, timeout=5)
                for line in result.stdout.split('\n'):
                    if '0.0.0.0' in line:
                        return line.split()[2]
        except:
            pass
        return None

    def get_network_range(self, ip):
        """Mendapatkan range network dari IP"""
        try:
            parts = ip.split('.')
            return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
        except:
            return None

    def detect_os_from_ttl(self, ip):
        """Deteksi OS berdasarkan TTL value dari ping response"""
        try:
            if self.operating_system == 'Windows':
                result = subprocess.run(['ping', '-n', '1', ip], 
                                      capture_output=True, text=True, timeout=1)
                # Cari TTL di output
                match = re.search(r'TTL=(\d+)', result.stdout)
                if match:
                    ttl = int(match.group(1))
                    if ttl <= 64:
                        return "Linux/Unix"
                    elif ttl <= 128:
                        return "Windows"
                    else:
                        return "Cisco/Network"
            return "-"
        except:
            return "-"

    def get_latency(self, ip):
        """Mendapatkan response time/latency ke IP"""
        try:
            if self.operating_system == 'Windows':
                result = subprocess.run(['ping', '-n', '1', '-w', '1000', ip], 
                                      capture_output=True, text=True, timeout=2)
                match = re.search(r'time=(\d+)ms', result.stdout)
                if match:
                    return f"{match.group(1)}ms"
            else:
                result = subprocess.run(['ping', '-c', '1', '-W', '1000', ip], 
                                      capture_output=True, text=True, timeout=2)
                match = re.search(r'time=(\d+\.?\d*)ms', result.stdout)
                if match:
                    return f"{match.group(1)}ms"
        except:
            pass
        return "-"

    def ping_host(self, ip):
        """Ping host untuk mengecek apakah aktif"""
        try:
            if self.operating_system == 'Windows':
                result = subprocess.run(['ping', '-n', '1', '-w', '500', ip], 
                                      capture_output=True, text=True, timeout=1)
            else:
                result = subprocess.run(['ping', '-c', '1', '-W', '500', ip], 
                                      capture_output=True, text=True, timeout=1)
            return result.returncode == 0
        except:
            return False

    def get_mac_address(self, ip):
        """Mendapatkan MAC address dari IP"""
        try:
            if self.operating_system == 'Windows':
                result = subprocess.run(['arp', '-a', ip], capture_output=True, text=True, timeout=2)
                match = re.search(r'([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})', result.stdout)
                if match:
                    return match.group(0).upper()
            else:
                result = subprocess.run(['arp', '-n', ip], capture_output=True, text=True, timeout=2)
                match = re.search(r'([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})', result.stdout)
                if match:
                    return match.group(0).upper()
        except:
            pass
        return None

    def get_hostname(self, ip):
        """Mendapatkan hostname dari IP"""
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            return hostname
        except:
            return "-"

    def get_vendor_from_mac(self, mac):
        """Deteksi vendor dari MAC address"""
        if not mac or mac == "-":
            return "-"
        
        # Normalize MAC
        mac_prefix = mac.replace('-', ':').upper()[:8]
        
        # Check di database
        for prefix, vendor in MAC_VENDORS.items():
            if mac_prefix.startswith(prefix):
                return vendor
        
        # Try online API jika offline lookup gagal
        return "Unknown"

    def scan_single_host(self, ip):
        """Scan single host dan kembalikan info jika aktif"""
        if self.ping_host(ip):
            mac = self.get_mac_address(ip)
            hostname = self.get_hostname(ip)
            latency = self.get_latency(ip)
            vendor = self.get_vendor_from_mac(mac)
            os_type = self.detect_os_from_ttl(ip)
            
            return {
                'ip': ip,
                'mac': mac if mac else "-",
                'hostname': hostname if hostname else "-",
                'vendor': vendor,
                'latency': latency,
                'os_type': os_type,
            }
        return None

    def scan_network(self, network_range=None, custom_ip_list=None):
        """Scan seluruh network dengan multi-threading"""
        
        # Header
        self._print_banner()
        
        local_ip = self.get_local_ip()
        if not local_ip:
            print(f"{Fore.RED}✗ Gagal mendapatkan IP lokal!{Style.RESET_ALL}\n")
            return
        
        gateway = self.get_gateway()
        
        print(f"{Fore.CYAN}{'─' * 75}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}╔ IP Lokal        : {local_ip}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}╠ Gateway         : {gateway if gateway else 'N/A'}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}╠ Sistem Operasi  : {self.operating_system}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}╚ Max Workers     : {self.max_workers}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'─' * 75}{Style.RESET_ALL}\n")
        
        # Tentukan range IP yang akan di-scan
        if custom_ip_list:
            ip_list = custom_ip_list
        elif network_range:
            ip_list = self._generate_ip_list(network_range)
        else:
            ip_range = self.get_network_range(local_ip)
            print(f"{Fore.YELLOW}📡 Network Range : {ip_range}{Style.RESET_ALL}\n")
            ip_list = self._generate_ip_list(ip_range)
        
        print(f"{Fore.CYAN}{'─' * 75}{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}🔍 Memulai scan {len(ip_list)} IP address dengan {self.max_workers} threads...{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'─' * 75}{Style.RESET_ALL}\n")
        
        # Multi-threaded scanning
        self.devices = []
        start_time = time.time()
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(self.scan_single_host, ip): ip for ip in ip_list}
            
            for future in tqdm(as_completed(futures), total=len(ip_list), 
                             desc=f"{Fore.CYAN}Scanning{Style.RESET_ALL}", 
                             ncols=75, colour='cyan'):
                result = future.result()
                if result:
                    with lock:
                        self.devices.append(result)
        
        elapsed_time = time.time() - start_time
        
        print(f"\n{Fore.CYAN}{'─' * 75}{Style.RESET_ALL}\n")
        
        # Tampilkan hasil
        if self.devices:
            print(f"{Fore.GREEN}✓ Ditemukan {len(self.devices)} perangkat aktif ({elapsed_time:.2f}s){Style.RESET_ALL}\n")
            self._display_results()
            self._save_to_database()
        else:
            print(f"{Fore.RED}✗ Tidak ada perangkat aktif ditemukan ({elapsed_time:.2f}s){Style.RESET_ALL}\n")

    def _generate_ip_list(self, network_range):
        """Generate list IP dari network range"""
        try:
            if '/' in network_range:
                base_ip, subnet = network_range.split('/')
                parts = base_ip.split('.')
                
                if subnet == '24':
                    return [f"{parts[0]}.{parts[1]}.{parts[2]}.{i}" for i in range(1, 255)]
                elif subnet == '25':
                    return [f"{parts[0]}.{parts[1]}.{parts[2]}.{i}" for i in range(1, 128)]
                elif subnet == '26':
                    return [f"{parts[0]}.{parts[1]}.{parts[2]}.{i}" for i in range(1, 64)]
            else:
                return [network_range]
        except:
            return []

    def _print_banner(self):
        """Print banner yang keren"""
        banner = f"""
{Fore.CYAN}
  ╔════════════════════════════════════════════════════════════════════╗
  ║                                                                    ║
  ║      🔍 ADVANCED NETWORK SCANNER - WiFi Device Detector 🔍        ║
  ║                                                                    ║
  ║    Scan, Monitor & Analyze Connected Devices in Your Network     ║
  ║                                                                    ║
  ╚════════════════════════════════════════════════════════════════════╝
{Style.RESET_ALL}
"""
        print(banner)

    def _display_results(self):
        """Tampilkan hasil dengan detail lengkap"""
        self.devices.sort(key=lambda x: [int(ip) for ip in x['ip'].split('.')])
        
        # Prepare data untuk tabel
        table_data = []
        for idx, device in enumerate(self.devices, 1):
            ip = device['ip']
            mac = device['mac']
            hostname = device['hostname'][:20] if len(device['hostname']) > 20 else device['hostname']
            vendor = device['vendor'][:15] if len(device['vendor']) > 15 else device['vendor']
            latency = device['latency']
            
            table_data.append([
                f"{Fore.CYAN}{idx}{Style.RESET_ALL}",
                f"{Fore.GREEN}{ip}{Style.RESET_ALL}",
                f"{Fore.YELLOW}{mac}{Style.RESET_ALL}",
                f"{Fore.MAGENTA}{vendor}{Style.RESET_ALL}",
                f"{Fore.BLUE}{latency}{Style.RESET_ALL}",
                f"{Fore.WHITE}{hostname}{Style.RESET_ALL}"
            ])
        
        headers = [
            f"{Fore.WHITE}No{Style.RESET_ALL}",
            f"{Fore.WHITE}IP Address{Style.RESET_ALL}",
            f"{Fore.WHITE}MAC Address{Style.RESET_ALL}",
            f"{Fore.WHITE}Vendor{Style.RESET_ALL}",
            f"{Fore.WHITE}Latency{Style.RESET_ALL}",
            f"{Fore.WHITE}Hostname{Style.RESET_ALL}"
        ]
        
        print(f"{Fore.CYAN}{'─' * 75}{Style.RESET_ALL}")
        print(tabulate(table_data, headers=headers, tablefmt="fancy_grid"))
        print(f"{Fore.CYAN}{'─' * 75}{Style.RESET_ALL}\n")

    def _save_to_database(self):
        """Simpan hasil ke database untuk history tracking"""
        try:
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()
            now = datetime.now()
            
            for device in self.devices:
                cursor.execute('''
                    INSERT INTO devices (ip, mac, hostname, vendor, os_type, first_seen, last_seen)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(ip) DO UPDATE SET last_seen=excluded.last_seen
                ''', (device['ip'], device['mac'], device['hostname'], 
                      device['vendor'], device['os_type'], now, now))
            
            conn.commit()
            conn.close()
        except:
            pass

    def show_device_details(self, ip):
        """Tampilkan detail lengkap dari satu device"""
        device = next((d for d in self.devices if d['ip'] == ip), None)
        if not device:
            print(f"{Fore.RED}Device tidak ditemukan{Style.RESET_ALL}\n")
            return
        
        print(f"\n{Fore.CYAN}{'═' * 70}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}Device Details - {device['ip']}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'═' * 70}{Style.RESET_ALL}\n")
        
        details = [
            [f"{Fore.YELLOW}IP Address{Style.RESET_ALL}", f"{Fore.GREEN}{device['ip']}{Style.RESET_ALL}"],
            [f"{Fore.YELLOW}MAC Address{Style.RESET_ALL}", f"{Fore.GREEN}{device['mac']}{Style.RESET_ALL}"],
            [f"{Fore.YELLOW}Hostname{Style.RESET_ALL}", f"{Fore.GREEN}{device['hostname']}{Style.RESET_ALL}"],
            [f"{Fore.YELLOW}Vendor{Style.RESET_ALL}", f"{Fore.GREEN}{device['vendor']}{Style.RESET_ALL}"],
            [f"{Fore.YELLOW}OS Type{Style.RESET_ALL}", f"{Fore.GREEN}{device['os_type']}{Style.RESET_ALL}"],
            [f"{Fore.YELLOW}Latency{Style.RESET_ALL}", f"{Fore.GREEN}{device['latency']}{Style.RESET_ALL}"],
        ]
        
        print(tabulate(details, tablefmt="plain"))
        print(f"\n{Fore.CYAN}{'═' * 70}{Style.RESET_ALL}\n")

    def export_csv(self, filename='network_scan.csv'):
        """Export hasil ke CSV"""
        try:
            with open(filename, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow(['No', 'IP Address', 'MAC Address', 'Hostname', 'Vendor', 'OS Type', 'Latency', 'Scan Time'])
                
                for idx, device in enumerate(self.devices, 1):
                    writer.writerow([
                        idx,
                        device['ip'],
                        device['mac'],
                        device['hostname'],
                        device['vendor'],
                        device['os_type'],
                        device['latency'],
                        datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                    ])
            
            print(f"{Fore.GREEN}✓ Exported ke {Fore.CYAN}{filename}{Style.RESET_ALL}\n")
        except Exception as e:
            print(f"{Fore.RED}✗ Error: {e}{Style.RESET_ALL}\n")

    def export_json(self, filename='network_scan.json'):
        """Export hasil ke JSON"""
        try:
            data = {
                'scan_time': datetime.now().isoformat(),
                'devices_found': len(self.devices),
                'devices': self.devices
            }
            
            with open(filename, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            
            print(f"{Fore.GREEN}✓ Exported ke {Fore.CYAN}{filename}{Style.RESET_ALL}\n")
        except Exception as e:
            print(f"{Fore.RED}✗ Error: {e}{Style.RESET_ALL}\n")

    def export_html(self, filename='network_scan.html'):
        """Export hasil ke HTML dengan styling"""
        try:
            html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Network Scan Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        h1 {{ color: #333; text-align: center; }}
        .info {{ background: #e3f2fd; padding: 15px; border-radius: 4px; margin: 20px 0; }}
        table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
        th {{ background: #1976d2; color: white; padding: 12px; text-align: left; }}
        td {{ padding: 12px; border-bottom: 1px solid #ddd; }}
        tr:hover {{ background: #f5f5f5; }}
        .stat {{ display: inline-block; margin: 10px 20px 10px 0; }}
        .stat-value {{ font-size: 24px; font-weight: bold; color: #1976d2; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🔍 Network Scan Report</h1>
        
        <div class="info">
            <p><strong>Scan Time:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
            <p><strong>Total Devices Found:</strong> {len(self.devices)}</p>
            <div class="stat">
                <div class="stat-value">{len(self.devices)}</div>
                <div>Devices</div>
            </div>
        </div>
        
        <table>
            <thead>
                <tr>
                    <th>No</th>
                    <th>IP Address</th>
                    <th>MAC Address</th>
                    <th>Hostname</th>
                    <th>Vendor</th>
                    <th>OS Type</th>
                    <th>Latency</th>
                </tr>
            </thead>
            <tbody>
"""
            
            for idx, device in enumerate(self.devices, 1):
                html_content += f"""
                <tr>
                    <td>{idx}</td>
                    <td>{device['ip']}</td>
                    <td>{device['mac']}</td>
                    <td>{device['hostname']}</td>
                    <td>{device['vendor']}</td>
                    <td>{device['os_type']}</td>
                    <td>{device['latency']}</td>
                </tr>
"""
            
            html_content += """
            </tbody>
        </table>
    </div>
</body>
</html>
"""
            
            with open(filename, 'w', encoding='utf-8') as f:
                f.write(html_content)
            
            print(f"{Fore.GREEN}✓ Exported ke {Fore.CYAN}{filename}{Style.RESET_ALL}\n")
        except Exception as e:
            print(f"{Fore.RED}✗ Error: {e}{Style.RESET_ALL}\n")

    def show_history(self):
        """Tampilkan history perangkat dari database"""
        try:
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()
            cursor.execute('SELECT ip, mac, hostname, vendor, first_seen, last_seen FROM devices ORDER BY last_seen DESC LIMIT 10')
            rows = cursor.fetchall()
            conn.close()
            
            if not rows:
                print(f"{Fore.YELLOW}Tidak ada history{Style.RESET_ALL}\n")
                return
            
            print(f"\n{Fore.CYAN}{'═' * 75}{Style.RESET_ALL}")
            print(f"{Fore.GREEN}Device History (Last 10){Style.RESET_ALL}")
            print(f"{Fore.CYAN}{'═' * 75}{Style.RESET_ALL}\n")
            
            table_data = []
            for idx, (ip, mac, hostname, vendor, first_seen, last_seen) in enumerate(rows, 1):
                table_data.append([
                    f"{Fore.CYAN}{idx}{Style.RESET_ALL}",
                    f"{Fore.GREEN}{ip}{Style.RESET_ALL}",
                    f"{Fore.YELLOW}{mac}{Style.RESET_ALL}",
                    f"{Fore.MAGENTA}{hostname[:15]}{Style.RESET_ALL}",
                    f"{Fore.BLUE}{vendor[:12]}{Style.RESET_ALL}",
                    f"{Fore.WHITE}{last_seen[:19]}{Style.RESET_ALL}"
                ])
            
            headers = [f"{Fore.WHITE}No{Style.RESET_ALL}", f"{Fore.WHITE}IP{Style.RESET_ALL}", 
                      f"{Fore.WHITE}MAC{Style.RESET_ALL}", f"{Fore.WHITE}Hostname{Style.RESET_ALL}",
                      f"{Fore.WHITE}Vendor{Style.RESET_ALL}", f"{Fore.WHITE}Last Seen{Style.RESET_ALL}"]
            
            print(tabulate(table_data, headers=headers, tablefmt="fancy_grid"))
            print(f"\n{Fore.CYAN}{'═' * 75}{Style.RESET_ALL}\n")
            
        except Exception as e:
            print(f"{Fore.RED}Error: {e}{Style.RESET_ALL}\n")


def display_menu():
    """Tampilkan main menu"""
    print(f"{Fore.CYAN}{'═' * 75}{Style.RESET_ALL}")
    print(f"{Fore.GREEN}Main Menu{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'═' * 75}{Style.RESET_ALL}\n")
    
    print(f"  {Fore.GREEN}1{Style.RESET_ALL} • Scan Network Otomatis")
    print(f"  {Fore.GREEN}2{Style.RESET_ALL} • Scan IP Tertentu")
    print(f"  {Fore.GREEN}3{Style.RESET_ALL} • Lihat Device History")
    print(f"  {Fore.GREEN}4{Style.RESET_ALL} • Export Hasil (CSV/JSON/HTML)")
    print(f"  {Fore.GREEN}5{Style.RESET_ALL} • Lihat Device Details")
    print(f"  {Fore.GREEN}6{Style.RESET_ALL} • Keluar\n")


def export_menu(scanner):
    """Menu untuk export hasil"""
    print(f"{Fore.CYAN}{'═' * 75}{Style.RESET_ALL}")
    print(f"{Fore.GREEN}Export Format{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'═' * 75}{Style.RESET_ALL}\n")
    
    print(f"  {Fore.GREEN}1{Style.RESET_ALL} • Export to CSV")
    print(f"  {Fore.GREEN}2{Style.RESET_ALL} • Export to JSON")
    print(f"  {Fore.GREEN}3{Style.RESET_ALL} • Export to HTML")
    print(f"  {Fore.GREEN}4{Style.RESET_ALL} • Export All Formats")
    print(f"  {Fore.GREEN}5{Style.RESET_ALL} • Back to Menu\n")
    
    choice = input(f"{Fore.YELLOW}➜ Pilihan: {Style.RESET_ALL}").strip()
    print()
    
    if choice == '1':
        scanner.export_csv()
    elif choice == '2':
        scanner.export_json()
    elif choice == '3':
        scanner.export_html()
    elif choice == '4':
        scanner.export_csv()
        scanner.export_json()
        scanner.export_html()
    elif choice == '5':
        return
    else:
        print(f"{Fore.RED}✗ Pilihan tidak valid{Style.RESET_ALL}\n")


def main():
    """Main function dengan interactive menu"""
    scanner = NetworkScanner()
    
    try:
        while True:
            scanner._print_banner()
            display_menu()
            
            choice = input(f"{Fore.YELLOW}➜ Pilihan Anda: {Style.RESET_ALL}").strip()
            print()
            
            if choice == '1':
                scanner.scan_network()
                input(f"{Fore.YELLOW}➜ Tekan Enter untuk lanjut...{Style.RESET_ALL}")
                print()
            
            elif choice == '2':
                ip_input = input(f"{Fore.YELLOW}➜ Masukkan IP atau range (192.168.1.0/24): {Style.RESET_ALL}").strip()
                print()
                scanner.scan_network(network_range=ip_input)
                input(f"{Fore.YELLOW}➜ Tekan Enter untuk lanjut...{Style.RESET_ALL}")
                print()
            
            elif choice == '3':
                scanner.show_history()
                input(f"{Fore.YELLOW}➜ Tekan Enter untuk lanjut...{Style.RESET_ALL}")
                print()
            
            elif choice == '4':
                if scanner.devices:
                    export_menu(scanner)
                else:
                    print(f"{Fore.RED}✗ Lakukan scan terlebih dahulu{Style.RESET_ALL}\n")
                    input(f"{Fore.YELLOW}➜ Tekan Enter untuk lanjut...{Style.RESET_ALL}")
                    print()
            
            elif choice == '5':
                if scanner.devices:
                    ip = input(f"{Fore.YELLOW}➜ Masukkan IP untuk lihat detail: {Style.RESET_ALL}").strip()
                    print()
                    scanner.show_device_details(ip)
                    input(f"{Fore.YELLOW}➜ Tekan Enter untuk lanjut...{Style.RESET_ALL}")
                    print()
                else:
                    print(f"{Fore.RED}✗ Lakukan scan terlebih dahulu{Style.RESET_ALL}\n")
                    input(f"{Fore.YELLOW}➜ Tekan Enter untuk lanjut...{Style.RESET_ALL}")
                    print()
            
            elif choice == '6':
                print(f"{Fore.GREEN}Terima kasih telah menggunakan Network Scanner!{Style.RESET_ALL}\n")
                break
            
            else:
                print(f"{Fore.RED}✗ Pilihan tidak valid{Style.RESET_ALL}\n")
                input(f"{Fore.YELLOW}➜ Tekan Enter untuk lanjut...{Style.RESET_ALL}")
                print()
    
    except EOFError:
        print(f"\n{Fore.YELLOW}Input tidak tersedia. Program dihentikan.{Style.RESET_ALL}\n")
    except Exception as e:
        print(f"\n{Fore.RED}✗ Error: {e}{Style.RESET_ALL}\n")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n\n{Fore.YELLOW}⏹ Program dihentikan oleh user{Style.RESET_ALL}\n")
    except Exception as e:
        print(f"\n{Fore.RED}✗ Error: {e}{Style.RESET_ALL}\n")
