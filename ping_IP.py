import sys
import os
import socket
import subprocess
import threading
from queue import Queue

def get_ip_info(ip_address):
    """Determine the legacy IP Class and default CIDR notation based on the first octet"""
    try:
        first_octet = int(ip_address.split('.')[0])
        if 1 <= first_octet <= 126:
            return 'A', '/8'
        elif 128 <= first_octet <= 191:
            return 'B', '/16'
        elif 192 <= first_octet <= 223:
            return 'C', '/24'
        elif 224 <= first_octet <= 239:
            return 'D', 'Multicast (No CIDR)'
        elif 240 <= first_octet <= 255:
            return 'E', 'Experimental (No CIDR)'
        else:
            return 'Invalid/Loopback', 'Unknown'
    except Exception:
        return 'Unknown', 'Unknown'

def get_gateway_ip():
    """Retrieve the Linux system's default gateway IP address"""
    try:
        # Read the kernel routing table natively on Linux
        with open("/proc/net/route", "r") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                # Destination 00000000 indicates the default gateway route
                if len(parts) > 2 and parts[1] == "00000000":
                    hex_gw = parts[2]
                    # Convert little-endian hex string back to standard IP dot notation
                    ip_bytes = [int(hex_gw[i:i+2], 16) for i in range(0, 8, 2)]
                    ip_bytes.reverse()
                    return ".".join(map(str, ip_bytes))
    except Exception:
        pass
    
    # Fallback method parsing 'ip route' if proc file reads fail
    try:
        out = subprocess.check_output(["ip", "route"]).decode()
        for line in out.splitlines():
            if line.startswith("default"):
                return line.split()[2]
    except Exception:
        return "Unknown"

def ping_host(ip, live_hosts):
    """Perform an ICMP ping to check if a target host is active"""
    # -c 1 (1 packet), -W 1 (1 second timeout)
    response = os.system(f"ping -c 1 -W 1 {ip} > /dev/null 2>&1")
    if response == 0:
        live_hosts.append(ip)

def worker(queue, live_hosts):
    """Thread worker to manage the ping target queue"""
    while not queue.empty():
        try:
            ip = queue.get_nowait()
            ping_host(ip, live_hosts)
            queue.task_done()
        except Exception:
            break

if __name__ == "__main__":
    # Prompt the user interactively for input
    target_input = input("Enter the IP address or domain to scan: ").strip()
    
    if not target_input:
        print("Error: Target input cannot be empty.")
        sys.exit(1)

    # Resolve target to an IP address if given as a domain name
    try:
        target_ip = socket.gethostbyname(target_input)
    except socket.gaierror:
        print(f"Error: Unable to resolve host '{target_input}'")
        sys.exit(1)

    # 1. Determine System Gateway and Network Attributes
    gateway_ip = get_gateway_ip()
    ip_class, cidr_notation = get_ip_info(target_ip)

    print("-" * 55)
    print(f"HOST DISCOVERY SCAN REPORT")
    print("-" * 55)
    print(f"Target Input:      {target_input} ({target_ip})")
    print(f"Gateway IP:        {gateway_ip}")
    print(f"Identified Class:  Class {ip_class}")
    print(f"CIDR Notation:     {cidr_notation}")
    print("-" * 55)

    # If the network cannot be automatically calculated, restrict scan to the single target
    if ip_class not in ['A', 'B', 'C']:
        print(f"Scanning target IP address only...")
        ip_queue = Queue()
        ip_queue.put(target_ip)
    else:
        # Build the target IP list for Class C network sweeps (/24 structure)
        # Note: Sweeping an entire Class A or B range over standard ICMP requires broader CIDR parsing
        ip_parts = target_ip.split('.')
        network_prefix = f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}."
        
        ip_queue = Queue()
        for i in range(1, 255):
            ip_queue.put(f"{network_prefix}{i}")

        print(f"Sweeping subnet {network_prefix}0/24 for active hosts...")
    
    # 2. Use multi-threading to speed up the ping sweep
    live_hosts = []
    threads = []
    for _ in range(50):  # 50 parallel threads
        t = threading.Thread(target=worker, args=(ip_queue, live_hosts))
        t.daemon = True
        t.start()
        threads.append(t)

    # Wait for the queue to clear
    ip_queue.join()

    # Sort results for clean displaying
    live_hosts.sort(key=lambda ip: [int(num) for num in ip.split('.')])

    print("\nDiscovered Active Hosts:")
    print("-" * 40)
    for host in live_hosts:
        if host == gateway_ip:
            print(f"{host:<15} [Default Gateway - ACTIVE]")
        else:
            print(f"{host:<15} [ACTIVE]")
    print("-" * 40)
    print(f"Scan complete. Found {len(live_hosts)} live hosts.")

