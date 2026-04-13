#!/usr/bin/env python3
from scapy.all import *
from scapy.arch.windows import get_windows_if_list
import random
import argparse
import sys

def random_payload(size: int) -> bytes:
    """Generate random payload of given size."""
    return bytes(random.getrandbits(8) for _ in range(size))

def build_packet(src_mac, dst_mac, src_ip, dst_ip, proto, src_port, dst_port, payload_size):
    ether = Ether(src=src_mac, dst=dst_mac)
    ip = IP(src=src_ip, dst=dst_ip)
    payload = random_payload(payload_size)

    if proto.lower() == "tcp":
        l4 = TCP(sport=src_port, dport=dst_port)
    elif proto.lower() == "udp":
        l4 = UDP(sport=src_port, dport=dst_port)
    else:
        raise ValueError("Protocol must be TCP or UDP")

    return ether / ip / l4 / Raw(payload)

def select_interface():
    """List all Windows interfaces and let user select one."""
    ifaces = get_windows_if_list()
    print("Available interfaces:\n")
    for i, iface in enumerate(ifaces):
        print(f"[{i}] {iface['name']} ({iface['description']}) - MAC: {iface['mac']}, IPs: {iface['ips']}")
    print()

    while True:
        try:
            choice = int(input("Select interface number: "))
            if 0 <= choice < len(ifaces):
                return ifaces[choice]['name']
            else:
                print("Invalid choice, try again.")
        except ValueError:
            print("Please enter a valid number.")

def main():
    parser = argparse.ArgumentParser(description="Custom Packet Generator")
    parser.add_argument("--src-mac", required=True, help="Source MAC address")
    parser.add_argument("--dst-mac", required=True, help="Destination MAC address")
    parser.add_argument("--src-ip", required=True, help="Source IP address")
    parser.add_argument("--dst-ip", required=True, help="Destination IP address")
    parser.add_argument("--proto", required=True, choices=["TCP", "UDP"], help="Transport protocol")
    parser.add_argument("--src-port", type=int, required=True, help="Source port")
    parser.add_argument("--dst-port", type=int, required=True, help="Destination port")
    parser.add_argument("--payload-size", type=int, default=100, help="Payload size in bytes")
    parser.add_argument("--count", type=int, default=1, help="Number of packets to send")
    parser.add_argument("--iface", default=None, help="Interface to send packets on (optional)")
    args = parser.parse_args()

    # If iface not provided, let user select
    iface = args.iface if args.iface else select_interface()

    pkt = build_packet(
        src_mac=args.src_mac,
        dst_mac=args.dst_mac,
        src_ip=args.src_ip,
        dst_ip=args.dst_ip,
        proto=args.proto,
        src_port=args.src_port,
        dst_port=args.dst_port,
        payload_size=args.payload_size,
    )

    print(f"\nSending {args.count} packet(s) via interface: {iface}")
    sendp(pkt, iface=iface, count=args.count, verbose=True)

if __name__ == "__main__":
    # Windows must run with Administrator privileges
    if sys.platform.startswith("win") and not ctypes.windll.shell32.IsUserAnAdmin():
        print("⚠️ Please run this script as Administrator!")
    main()
