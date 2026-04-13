#!/usr/bin/env python3
from scapy.all import *
import random
import argparse

def random_payload(size: int) -> bytes:
    """Generate random payload of given size."""
    return bytes(random.getrandbits(8) for _ in range(size))

def build_packet(src_mac, dst_mac, src_ip, dst_ip, proto, src_port, dst_port, payload_size):
    # Ethernet layer
    ether = Ether(src=src_mac, dst=dst_mac)

    # IP layer
    ip = IP(src=src_ip, dst=dst_ip)

    # Transport layer
    payload = random_payload(payload_size)
    if proto.lower() == "tcp":
        l4 = TCP(sport=src_port, dport=dst_port)
    elif proto.lower() == "udp":
        l4 = UDP(sport=src_port, dport=dst_port)
    else:
        raise ValueError("Protocol must be TCP or UDP")

    pkt = ether / ip / l4 / Raw(payload)
    return pkt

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
    parser.add_argument("--iface", default=None, help="Interface to send packets on")
    args = parser.parse_args()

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

    sendp(pkt, iface=args.iface, count=args.count, verbose=True)

if __name__ == "__main__":
    main()