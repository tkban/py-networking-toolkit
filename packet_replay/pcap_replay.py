import sys
import re
from scapy.all import (
    rdpcap,
    sendp,
    get_if_list
)

def list_interfaces():
    print("\nAvailable interfaces:")
    for idx, iface in enumerate(get_if_list()):
        print(f"  [{idx}] {iface}")
    print()

def parse_packet_selection(expr, max_index):
    """
    Parse input like:
      2-30
      2,5,8,30
      2-5,10,20-22
    Return sorted unique packet indices (1-based)
    """
    packets = set()

    for part in expr.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", 1)
            if not start.isdigit() or not end.isdigit():
                raise ValueError(f"Invalid range: {part}")
            s, e = int(start), int(end)
            if s > e:
                raise ValueError(f"Invalid range order: {part}")
            for i in range(s, e + 1):
                if 1 <= i <= max_index:
                    packets.add(i)
        else:
            if not part.isdigit():
                raise ValueError(f"Invalid index: {part}")
            i = int(part)
            if 1 <= i <= max_index:
                packets.add(i)

    return sorted(packets)

def main():
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <pcap_or_pcapng>")
        sys.exit(1)

    pcap_file = sys.argv[1]

    print(f"[*] Loading pcap file: {pcap_file}")
    packets = rdpcap(pcap_file)
    total = len(packets)

    print(f"[+] Loaded {total} packets\n")

    # Step 2: choose interface
    list_interfaces()
    iface = input("Select interface (name or index): ").strip()

    if iface.isdigit():
        iface_list = get_if_list()
        idx = int(iface)
        if idx < 0 or idx >= len(iface_list):
            print("Invalid interface index")
            sys.exit(1)
        iface = iface_list[idx]

    print(f"[+] Using interface: {iface}")

    # Step 3 loop
    while True:
        print("\nPacket selection examples:")
        print("  2-30")
        print("  2,5,8,30")
        print("  2-5,10,20-22")
        print("  q  (quit)\n")

        expr = input(f"Select packets to replay (1-{total}): ").strip()

        if expr.lower() in ("q", "quit", "exit"):
            print("Bye 👋")
            break

        try:
            indices = parse_packet_selection(expr, total)
            if not indices:
                print("No valid packets selected")
                continue
        except ValueError as e:
            print(f"Error: {e}")
            continue

        print(f"\n[>] Replaying packets: {indices}")
        for i in indices:
            pkt = packets[i - 1]
            print(f"  -> Sending packet #{i}")
            sendp(pkt, iface=iface, verbose=False)

        print("[✓] Replay done")

if __name__ == "__main__":
    main()
