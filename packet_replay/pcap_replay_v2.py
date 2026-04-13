import sys
import time
from scapy.all import rdpcap, sendp
from scapy.arch.windows import get_windows_if_list


def list_interfaces():
    """
    Windows-only.
    List Npcap interfaces with correct IPv4 info.
    """
    print("\nAvailable interfaces:")
    ifaces = get_windows_if_list()

    for idx, iface in enumerate(ifaces):
        name = iface.get("name", "N/A")
        desc = iface.get("description", "N/A")
        ips  = iface.get("ips", [])

        ipv4_list = [ip for ip in ips if "." in ip]
        ip_display = ", ".join(ipv4_list) if ipv4_list else "No IPv4"

        print(f"  [{idx:2}] {name}")
        print(f"       ↳ {desc} ({ip_display})")

    print()
    return ifaces


def parse_packet_selection(expr, max_index):
    """
    Support:
      2-30
      2,5,8,30
      2-5,10,20-22
    """
    packets = set()

    for part in expr.split(","):
        part = part.strip()
        if "-" in part:
            s, e = part.split("-", 1)
            if not s.isdigit() or not e.isdigit():
                raise ValueError(f"Invalid range: {part}")
            for i in range(int(s), int(e) + 1):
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
    print(f"[+] Loaded {total} packets")

    # Step 1: list interfaces
    ifaces = list_interfaces()

    # Step 2: select interface
    iface_input = input("Select interface (index or name): ").strip()

    if iface_input.isdigit():
        idx = int(iface_input)
        if idx < 0 or idx >= len(ifaces):
            print("Invalid interface index")
            sys.exit(1)
        iface_name = ifaces[idx]["name"]
    else:
        iface_name = iface_input

    print(f"[+] Using interface: {iface_name}")

    # Step 3: replay loop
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

        # Ask repeat count
        repeat_input = input("Repeat how many times? (default=1): ").strip()
        if repeat_input == "":
            repeat = 1
        else:
            if not repeat_input.isdigit() or int(repeat_input) <= 0:
                print("Invalid repeat count, use 1")
                repeat = 1
            else:
                repeat = int(repeat_input)

        # NEW: ask repeat interval (ms)
        interval_input = input("Repeat interval (ms, default=0): ").strip()
        if interval_input == "":
            interval_ms = 0
        else:
            if not interval_input.isdigit() or int(interval_input) < 0:
                print("Invalid interval, use 0")
                interval_ms = 0
            else:
                interval_ms = int(interval_input)


        print(
            f"\n[>] Replaying packets: {indices} "
            f"(repeat {repeat} times, interval {interval_ms} ms)"
        )

        for r in range(1, repeat + 1):
            print(f"[>] Round {r}/{repeat}")
            for i in indices:
                pkt = packets[i - 1]
                print(f"  -> Sending packet #{i}")
                sendp(pkt, iface=iface_name, verbose=False)

            # delay between rounds (except last round)
            if r < repeat and interval_ms > 0:
                time.sleep(interval_ms / 1000.0)


        print("[✓] Replay done")



if __name__ == "__main__":
    main()
