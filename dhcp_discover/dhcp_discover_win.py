#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# dhcp_discover_win.py (Scapy 2.6.x compatible)
#
# 功能：
#   - 在 Windows 上發送 DHCP Discover 封包
#   - 可指定網卡、重複次數、間隔時間與 hostname
#
# 需求：
#   - Python 3.8+
#   - pip install scapy
#   - 安裝 Npcap 並勾選「WinPcap API-compatible mode」
#   - 以系統管理員身份執行命令列

import argparse
import random
import time
import sys

try:
    from scapy.all import (
        conf, ifaces, get_if_hwaddr,
        Ether, IP, UDP, BOOTP, DHCP, sendp, hexdump
    )
    from scapy.utils import mac2str
except Exception as e:
    print("[-] Failed to import scapy. Make sure scapy is installed: pip install scapy")
    print(str(e))
    sys.exit(1)


def list_interfaces():
    print("[*] Available interfaces (Scapy):")
    for i, iface in enumerate(ifaces.values()):
        try:
            name = iface.description if hasattr(iface, "description") else iface.name
            mac = get_if_hwaddr(iface.name)
        except Exception:
            mac = "unknown"
        print(f"  {i:2d}: name='{iface.name}'  mac={mac}")


def resolve_iface(user_input):
    names = list(ifaces.values())
    if isinstance(user_input, int):
        if user_input < 0 or user_input >= len(names):
            raise ValueError(f"Interface index {user_input} out of range 0..{len(names)-1}")
        return names[user_input].name
    for iface in ifaces.values():
        if iface.name == user_input:
            return iface.name
    candidates = [iface.name for iface in ifaces.values() if user_input.lower() in iface.name.lower()]
    if len(candidates) == 1:
        return candidates[0]
    elif len(candidates) > 1:
        raise ValueError(f"Ambiguous interface '{user_input}'. Candidates: {candidates}")
    else:
        raise ValueError(f"Interface '{user_input}' not found. Use --list to see available interfaces.")


def build_dhcp_discover(iface_name, hostname=None, xid=None, set_broadcast_flag=True, prl=None, dump=False):
    if xid is None:
        xid = random.randint(1, 0xFFFFFFFF)
    if prl is None:
        prl = [1, 3, 6, 12, 15, 26, 28, 51, 58, 59, 43]

    try:
        src_mac = get_if_hwaddr(iface_name)
        raw_mac = mac2str(src_mac)
    except Exception as e:
        raise RuntimeError(f"Failed to get MAC for interface '{iface_name}': {e}")

    flags = 0x8000 if set_broadcast_flag else 0x0000

    options = [("message-type", "discover"), ("param_req_list", prl)]
    if hostname:
        options.append(("hostname", hostname))
    options.append("end")

    pkt = (
        Ether(src=src_mac, dst="ff:ff:ff:ff:ff:ff") /
        IP(src="0.0.0.0", dst="255.255.255.255") /
        UDP(sport=68, dport=67) /
        BOOTP(op=1, chaddr=raw_mac, xid=xid, flags=flags) /
        DHCP(options=options)
    )

    if dump:
        print("[*] DHCP Discover packet (hexdump):")
        hexdump(pkt)

    return pkt


def send_discovers(iface_name, count=1, delay=1.0, hostname=None, verbose=True, dump=False):
    pkt = build_dhcp_discover(iface_name, hostname=hostname, dump=dump)
    if verbose:
        print(f"[*] Sending {count} DHCP Discover packet(s) on iface='{iface_name}' (MAC={get_if_hwaddr(iface_name)})")
    for i in range(count):
        if verbose:
            print(f"  -> Transmit #{i+1}")
        sendp(pkt, iface=iface_name, verbose=0)
        if i + 1 < count:
            time.sleep(delay)


def main():
    parser = argparse.ArgumentParser(
        description="Send DHCP Discover packets on a specified Windows interface (Scapy + Npcap)."
    )
    parser.add_argument("-i", "--iface", help="Interface name or index (use --list to enumerate).")
    parser.add_argument("-n", "--count", type=int, default=1, help="Number of DHCP Discover packets to send (default: 1).")
    parser.add_argument("-d", "--delay", type=float, default=1.0, help="Delay between packets in seconds (default: 1.0).")
    parser.add_argument("--hostname", help="Optional DHCP Host Name option.")
    parser.add_argument("--dump", action="store_true", help="Print hexdump of the crafted packet.")
    parser.add_argument("--list", action="store_true", help="List available interfaces and exit.")
    args = parser.parse_args()

    if args.list:
        list_interfaces()
        return 0

    if args.iface is None:
        print("[-] Please specify an interface with -i/--iface, or use --list to see options.")
        return 2

    try:
        try:
            iface_input = int(args.iface)
        except ValueError:
            iface_input = args.iface
        iface_name = resolve_iface(iface_input)
    except Exception as e:
        print(f"[-] {e}")
        return 2

    conf.iface = iface_name

    try:
        send_discovers(
            iface_name=iface_name,
            count=args.count,
            delay=args.delay,
            hostname=args.hostname,
            verbose=True,
            dump=args.dump
        )
        print("[+] Done.")
        return 0
    except PermissionError:
        print("[-] Permission error. Try running from an Administrator command prompt.")
        return 1
    except Exception as e:
        print(f"[-] Failed to send DHCP Discover: {e}")
        return 1


if __name__ == '__main__':
    sys.exit(main())
