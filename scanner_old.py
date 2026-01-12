#!/usr/bin/env python3
"""
Network Scanner - Program untuk scan perangkat yang terhubung di WiFi
Menampilkan informasi IP, MAC Address, dan nama device dengan tampilan yang lebih keren
"""

import socket
import subprocess
import re
import platform
import time
from colorama import Fore, Style, init
import psutil
import os
from threading import Thread, Lock
from concurrent.futures import ThreadPoolExecutor, as_completed
from tqdm import tqdm
from tabulate import tabulate
from datetime import datetime

# Inisialisasi colorama untuk warna output
init(autoreset=True)

# Lock untuk thread-safe operations
lock = Lock()

class NetworkScanner:
    def __init__(self, max_workers=50):
        self.devices = []
        self.operating_system = platform.system()
        self.max_workers = max_workers  # Untuk concurrent scanning
        
    def get_local_ip(self):
        """Mendapatkan IP address lokal"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except Exception as e:
            return None

    def get_gateway(self):
        """Mendapatkan gateway IP"""
        try:
            if self.operating_system == 'Windows':
                result = subprocess.run(['ipconfig'], capture_output=True, text=True, timeout=5)
                lines = result.stdout.split('\n')
                for line in lines:
                    if 'Default Gateway' in line:
                        return line.split(':')[1].strip()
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
                    return match.group(0)
            else:
                result = subprocess.run(['arp', '-n', ip], capture_output=True, text=True, timeout=2)
                match = re.search(r'([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})', result.stdout)
                if match:
                    return match.group(0)
        except:
            pass
        return None

    def get_hostname(self, ip):
        """Mendapatkan hostname dari IP"""
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            return hostname
        except socket.herror:
            return "-"
        except:
            return "-"

    def scan_single_host(self, ip):
        """Scan single host dan kembalikan info jika aktif"""
        if self.ping_host(ip):
            mac = self.get_mac_address(ip)
            hostname = self.get_hostname(ip)
            
            return {
                'ip': ip,
                'mac': mac if mac else "-",
                'hostname': hostname if hostname else "-",
            }
        return None

    def scan_network(self, network_range=None, custom_ip_list=None):
        """Scan seluruh network untuk mencari perangkat aktif dengan multi-threading"""
        
        # Header
        self._print_banner()
        
        local_ip = self.get_local_ip()
        if not local_ip:
            print(f"{Fore.RED}✗ Gagal mendapatkan IP lokal!{Style.RESET_ALL}\n")
            return
        
        gateway = self.get_gateway()
        
        print(f"{Fore.CYAN}{'─' * 70}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}╔ IP Lokal        : {local_ip}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}╠ Gateway         : {gateway if gateway else 'N/A'}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}╠ Sistem Operasi  : {self.operating_system}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}╚ Max Workers     : {self.max_workers}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'─' * 70}{Style.RESET_ALL}\n")
        
        # Tentukan range IP yang akan di-scan
        if custom_ip_list:
            ip_list = custom_ip_list
        elif network_range:
            ip_list = self._generate_ip_list(network_range)
        else:
            ip_range = self.get_network_range(local_ip)
            print(f"{Fore.YELLOW}📡 Network Range : {ip_range}{Style.RESET_ALL}\n")
            ip_list = self._generate_ip_list(ip_range)
        
        print(f"{Fore.CYAN}{'─' * 70}{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}🔍 Memulai scan {len(ip_list)} IP address dengan {self.max_workers} threads...{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'─' * 70}{Style.RESET_ALL}\n")
        
        # Multi-threaded scanning
        self.devices = []
        start_time = time.time()
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(self.scan_single_host, ip): ip for ip in ip_list}
            
            for future in tqdm(as_completed(futures), total=len(ip_list), 
                             desc=f"{Fore.CYAN}Scanning{Style.RESET_ALL}", 
                             ncols=70, colour='cyan'):
                result = future.result()
                if result:
                    with lock:
                        self.devices.append(result)
        
        elapsed_time = time.time() - start_time
        
        print(f"\n{Fore.CYAN}{'─' * 70}{Style.RESET_ALL}\n")
        
        # Tampilkan hasil
        if self.devices:
            print(f"{Fore.GREEN}✓ Ditemukan {len(self.devices)} perangkat aktif ({elapsed_time:.2f}s){Style.RESET_ALL}\n")
            self._display_results()
        else:
            print(f"{Fore.RED}✗ Tidak ada perangkat aktif ditemukan ({elapsed_time:.2f}s){Style.RESET_ALL}\n")

    def _generate_ip_list(self, network_range):
        """Generate list IP dari network range"""
        try:
            # Parse format "192.168.1.0/24"
            if '/' in network_range:
                base_ip, subnet = network_range.split('/')
                parts = base_ip.split('.')
                base = int(parts[3])
                
                if subnet == '24':
                    return [f"{parts[0]}.{parts[1]}.{parts[2]}.{i}" for i in range(1, 255)]
                elif subnet == '25':
                    return [f"{parts[0]}.{parts[1]}.{parts[2]}.{i}" for i in range(1, 128)]
                elif subnet == '26':
                    return [f"{parts[0]}.{parts[1]}.{parts[2]}.{i}" for i in range(1, 64)]
            else:
                # Jika format berbeda, anggap sebagai IP tunggal
                return [network_range]
        except:
            return []

    def _print_banner(self):
        """Print banner dengan style yang keren"""
        banner = f"""
{Fore.CYAN}
  ╔══════════════════════════════════════════════════════════════╗
  ║                                                              ║
  ║         🔍 NETWORK SCANNER - WiFi Device Detector 🔍         ║
  ║                                                              ║
  ║        Scan & Monitor Connected Devices in Your Network     ║
  ║                                                              ║
  ╚══════════════════════════════════════════════════════════════╝
{Style.RESET_ALL}
"""
        print(banner)

    def _display_results(self):
        """Menampilkan hasil scan dalam format tabel yang keren"""
        # Sort devices by IP
        self.devices.sort(key=lambda x: [int(ip) for ip in x['ip'].split('.')])
        
        # Prepare table data
        table_data = []
        for idx, device in enumerate(self.devices, 1):
            ip = device['ip']
            mac = device['mac']
            hostname = device['hostname'][:25] if len(device['hostname']) > 25 else device['hostname']
            
            table_data.append([
                f"{Fore.CYAN}{idx}{Style.RESET_ALL}",
                f"{Fore.GREEN}{ip}{Style.RESET_ALL}",
                f"{Fore.YELLOW}{mac}{Style.RESET_ALL}",
                f"{Fore.MAGENTA}{hostname}{Style.RESET_ALL}"
            ])
        
        # Display table
        headers = [f"{Fore.WHITE}No{Style.RESET_ALL}", 
                  f"{Fore.WHITE}IP Address{Style.RESET_ALL}", 
                  f"{Fore.WHITE}MAC Address{Style.RESET_ALL}", 
                  f"{Fore.WHITE}Hostname{Style.RESET_ALL}"]
        
        print(f"{Fore.CYAN}{'─' * 70}{Style.RESET_ALL}")
        print(tabulate(table_data, headers=headers, tablefmt="fancy_grid"))
        print(f"{Fore.CYAN}{'─' * 70}{Style.RESET_ALL}\n")

    def save_results(self, filename='scan_results.txt'):
        """Simpan hasil scan ke file"""
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                f.write("╔" + "═" * 68 + "╗\n")
                f.write("║" + " NETWORK SCAN RESULTS ".center(68) + "║\n")
                f.write("╚" + "═" * 68 + "╝\n\n")
                
                f.write(f"Tanggal : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"IP Lokal: {self.get_local_ip()}\n")
                f.write(f"Total   : {len(self.devices)} perangkat\n\n")
                
                # Sort devices by IP
                sorted_devices = sorted(self.devices, key=lambda x: [int(ip) for ip in x['ip'].split('.')])
                
                f.write("┌─────────────────────────────────────────────────────────────────┐\n")
                f.write(f"│ {'No':<3} │ {'IP Address':<15} │ {'MAC Address':<18} │ {'Hostname':<20} │\n")
                f.write("├─────────────────────────────────────────────────────────────────┤\n")
                
                for idx, device in enumerate(sorted_devices, 1):
                    hostname = device['hostname'][:20]
                    f.write(f"│ {idx:<3} │ {device['ip']:<15} │ {device['mac']:<18} │ {hostname:<20} │\n")
                
                f.write("└─────────────────────────────────────────────────────────────────┘\n")
            
            print(f"{Fore.GREEN}✓ Hasil scan disimpan ke {Fore.CYAN}{filename}{Style.RESET_ALL}\n")
        except Exception as e:
            print(f"{Fore.RED}✗ Error menyimpan file: {e}{Style.RESET_ALL}\n")


def main():
    """Main function"""
    scanner = NetworkScanner()
    
    try:
        scanner._print_banner()
        
        print(f"{Fore.CYAN}Pilih mode scan:{Style.RESET_ALL}\n")
        print(f"  {Fore.GREEN}1{Style.RESET_ALL} • Scan network otomatis (recommended)")
        print(f"  {Fore.GREEN}2{Style.RESET_ALL} • Scan IP tertentu")
        print(f"  {Fore.GREEN}3{Style.RESET_ALL} • Keluar\n")
        
        choice = input(f"{Fore.YELLOW}➜ Pilihan Anda (1-3): {Style.RESET_ALL}").strip()
        print()
        
        if choice == '1':
            # Scan network otomatis
            scanner.scan_network()
            
            # Tanyakan apakah ingin menyimpan hasil
            save_choice = input(f"{Fore.YELLOW}➜ Simpan hasil scan? (y/n): {Style.RESET_ALL}").strip().lower()
            if save_choice == 'y':
                scanner.save_results()
        
        elif choice == '2':
            # Scan IP tertentu
            ip_input = input(f"{Fore.YELLOW}➜ Masukkan IP atau range (contoh: 192.168.1.0/24): {Style.RESET_ALL}").strip()
            print()
            scanner.scan_network(network_range=ip_input)
            
            save_choice = input(f"{Fore.YELLOW}➜ Simpan hasil scan? (y/n): {Style.RESET_ALL}").strip().lower()
            if save_choice == 'y':
                scanner.save_results()
        
        elif choice == '3':
            print(f"{Fore.GREEN}Terima kasih telah menggunakan Network Scanner!{Style.RESET_ALL}\n")
            return
        
        else:
            print(f"{Fore.RED}✗ Pilihan tidak valid!{Style.RESET_ALL}\n")
            return
    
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
