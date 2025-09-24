#!/usr/bin/env python3
"""
LAN Traffic Monitor using Scapy

Features:
- Captures ARP and IP packets (TCP/UDP/ICMP) in real-time.
- Prints clear summaries of which device is talking to whom.
- Allows manual interface selection or auto-detects the active interface.
- Handles KeyboardInterrupt gracefully.

Usage:
  sudo python3 lan_monitor.py
  sudo python3 lan_monitor.py -i wlo1
"""

import sys
import argparse
from scapy.all import sniff, ARP, IP, TCP, UDP, ICMP, conf, get_if_list, get_if_addr

# Reduce scapy verbosity
conf.verb = 0

def detect_default_interface():
    """Return the first non-loopback interface with an IPv4 address."""
    for iface in get_if_list():
        if iface == "lo":
            continue
        try:
            ip = get_if_addr(iface)
            if ip and not ip.startswith("127."):
                return iface
        except Exception:
            continue
    return None

def packet_callback(pkt):
    """Print summaries for ARP and IP traffic."""
    if ARP in pkt and pkt[ARP].op in (1, 2):  # who-has or is-at
        src_ip = pkt[ARP].psrc
        dst_ip = pkt[ARP].pdst
        print(f"[ARP] {src_ip} -> {dst_ip}")
    elif IP in pkt:
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        proto = ""
        if TCP in pkt:
            proto = f"TCP/{pkt[TCP].sport}->{pkt[TCP].dport}"
        elif UDP in pkt:
            proto = f"UDP/{pkt[UDP].sport}->{pkt[UDP].dport}"
        elif ICMP in pkt:
            proto = "ICMP"
        else:
            proto = pkt[IP].proto
        print(f"[IP] {src_ip} -> {dst_ip} ({proto})")

def main():
    parser = argparse.ArgumentParser(description="LAN Traffic Monitor")
    parser.add_argument("-i", "--iface", help="Interface to capture on (e.g., eth0, wlan0)")
    args = parser.parse_args()

    iface = args.iface or detect_default_interface()
    if not iface:
        print("No active network interface detected. Exiting.")
        sys.exit(1)

    print(f"Capturing on interface: {iface}. Press Ctrl+C to stop.")

    try:
        sniff(iface=iface, prn=packet_callback, store=False)
    except KeyboardInterrupt:
        print("\nCapture stopped by user.")
        sys.exit(0)
    except PermissionError:
        print("Permission denied. Run with sudo or give cap_net_raw capability.")
        sys.exit(1)

if __name__ == "__main__":
    main()
