#!/usr/bin/env python3
"""
Auto-detecting ARP scanner for local networks using Scapy.

Features:
- Automatically detects active interface and subnet if not specified.
- Robust target parsing: CIDR, full-range, short-range, or single IP.
- Sends ARP requests in safe chunked batches with inter-packet delay.
- Handles KeyboardInterrupt gracefully.

Usage:
  sudo python3 discover_devices.py
  sudo python3 discover_devices.py 192.168.1.0/24
  sudo python3 discover_devices.py 192.168.1.1-50
"""

import sys
import argparse
import ipaddress
import re
from time import sleep

try:
    from scapy.all import srp, Ether, ARP, conf
except Exception:
    print("Error: scapy is required but not available in the Python you are running.")
    print("Install it: python3 -m pip install scapy")
    sys.exit(2)

# Optional: pip install netifaces for better interface/subnet detection
try:
    import netifaces
except ImportError:
    netifaces = None

conf.verb = 0  # minimize scapy verbosity


def detect_default_interface_and_subnet():
    """
    Detect first UP interface with an IPv4 address and return interface name and CIDR subnet.
    """
    if not netifaces:
        return None, None

    for iface in netifaces.interfaces():
        if iface == "lo":
            continue
        addrs = netifaces.ifaddresses(iface)
        if netifaces.AF_INET in addrs:
            info = addrs[netifaces.AF_INET][0]
            ip = info.get('addr')
            netmask = info.get('netmask')
            if ip and netmask:
                network = ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False)
                return iface, str(network)
    return None, None


def expand_target(target: str):
    target = target.strip()

    # CIDR
    if '/' in target:
        net = ipaddress.ip_network(target, strict=False)
        return [str(ip) for ip in net.hosts()]

    # Full-range: a.b.c.d - e.f.g.h
    m_full = re.match(r'^(?P<a>\d+\.\d+\.\d+\.\d+)-(?P<b>\d+\.\d+\.\d+\.\d+)$', target)
    if m_full:
        start_ip = ipaddress.ip_address(m_full.group('a'))
        end_ip = ipaddress.ip_address(m_full.group('b'))
        if start_ip > end_ip:
            raise ValueError("Start IP must be <= end IP in full-range.")
        return [str(ipaddress.ip_address(i)) for i in range(int(start_ip), int(end_ip) + 1)]

    # Short-range: prefix.START-END (e.g., 192.168.1.1-50)
    m_short = re.match(r'^(?P<prefix>(?:\d+\.){3})(?P<start>\d+)-(?P<end>\d+)$', target)
    if m_short:
        prefix = m_short.group('prefix')
        start = int(m_short.group('start'))
        end = int(m_short.group('end'))
        if not (0 <= start <= 255 and 0 <= end <= 255):
            raise ValueError("Range octets must be between 0 and 255.")
        if start > end:
            raise ValueError("Start must be <= end in short-range.")
        start_ip = ipaddress.ip_address(prefix + str(start))
        end_ip = ipaddress.ip_address(prefix + str(end))
        return [str(ipaddress.ip_address(i)) for i in range(int(start_ip), int(end_ip) + 1)]

    # Single IP fallback
    try:
        ipaddress.ip_address(target)
        return [target]
    except Exception:
        raise ValueError(f"'{target}' is not a valid IPv4/IPv6 address or supported range/CIDR.")


def chunked(iterable, size):
    it = iter(iterable)
    while True:
        chunk = []
        try:
            for _ in range(size):
                chunk.append(next(it))
        except StopIteration:
            if chunk:
                yield chunk
            break
        yield chunk


def arp_scan(ip_list, iface=None, timeout=2, chunk_size=64, inter=0.02):
    results = []
    for chunk in chunked(ip_list, chunk_size):
        pkt_list = [Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip) for ip in chunk]
        try:
            answered, _ = srp(pkt_list, timeout=timeout, iface=iface, inter=inter)
        except PermissionError:
            raise
        except Exception as e:
            print(f"ERROR sending packets in this batch: {e}")
            continue

        for _, rcv in answered:
            ip = getattr(rcv, "psrc", None)
            mac = getattr(rcv, "hwsrc", None)
            if ip and mac:
                results.append({"ip": ip, "mac": mac})
        sleep(0.1)
    return results


def main():
    parser = argparse.ArgumentParser(description="Auto-detecting ARP network discovery.")
    parser.add_argument("target", nargs="?", help="CIDR, range, or single IP")
    parser.add_argument("--iface", "-i", help="Interface to use")
    parser.add_argument("--timeout", "-t", type=float, default=2.0, help="Timeout per batch (seconds)")
    parser.add_argument("--chunk", "-c", type=int, default=64, help="IPs per batch (lower = gentler)")
    parser.add_argument("--inter", type=float, default=0.02, help="Inter-packet delay (seconds)")

    args, extras = parser.parse_known_args()
    if extras:
        args.target = " ".join([args.target] + extras) if args.target else " ".join(extras)

    iface = args.iface
    target = args.target

    if not iface or not target:
        default_iface, default_cidr = detect_default_interface_and_subnet()
        if not default_iface:
            print("No active network interface detected. Exiting.")
            sys.exit(1)
        iface = iface or default_iface
        target = target or default_cidr

    try:
        ip_list = expand_target(target)
    except Exception as e:
        print(f"Invalid target: {e}")
        sys.exit(1)

    if not ip_list:
        print("No IPs to scan.")
        return

    print(f"Scanning {len(ip_list)} IPs in {target} using interface '{iface}' "
          f"(chunk_size={args.chunk}, inter={args.inter})")

    try:
        devices = arp_scan(ip_list, iface=iface, timeout=args.timeout, chunk_size=args.chunk, inter=args.inter)
    except PermissionError:
        print("Permission error: run with sudo or give python cap_net_raw & cap_net_admin capabilities.")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\nScan cancelled by user.")
        sys.exit(130)

    if devices:
        print("Devices found:")
        for d in sorted(devices, key=lambda x: x['ip']):
            print(f"  IP: {d['ip']}\tMAC: {d['mac']}")
    else:
        print("No devices found (try increasing timeout, chunk size, or scanning a smaller range).")


if __name__ == "__main__":
    main()
