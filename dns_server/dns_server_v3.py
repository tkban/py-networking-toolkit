import socket
import struct
import threading
import errno
import re

DNS_PORT = 53
DNS_IP = "0.0.0.0"
MAPPING_FILE = "dns_domain_ip_mapping.txt"

TYPE_A = 1
TYPE_AAAA = 28
CLASS_IN = 1

RCODE_NOERROR = 0
RCODE_REFUSED = 5


def load_mapping(path):
    mapping = {}
    with open(path, "r") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue

            domain, value = line.split(None, 1)
            domain = domain.lower().rstrip(".")
            value = value.strip()

            # REFUSE (legacy support)
            if value == "REFUSE":
                mapping[domain] = ("RCODE", RCODE_REFUSED)
                continue

            # RCODE_X
            m = re.match(r"RCODE_(\d+)", value)
            if m:
                rcode = int(m.group(1))
                if 0 <= rcode <= 15:
                    mapping[domain] = ("RCODE", rcode)
                    print(f"{domain} --> {mapping[domain]}")
                continue

            # IP list
            ips = [ip.strip() for ip in value.split(",")]
            mapping[domain] = ("IPS", ips)
            print(f"{domain} --> {mapping[domain]}")

    return mapping


def parse_qname(data, offset):
    labels = []
    while True:
        length = data[offset]
        if length == 0:
            offset += 1
            break
        labels.append(data[offset + 1: offset + 1 + length].decode())
        offset += length + 1
    return ".".join(labels).lower(), offset


def build_qname(name):
    res = b""
    for part in name.split("."):
        res += struct.pack("!B", len(part))
        res += part.encode()
    return res + b"\x00"


def ipv4_to_bytes(ip):
    return socket.inet_pton(socket.AF_INET, ip)


def ipv6_to_bytes(ip):
    return socket.inet_pton(socket.AF_INET6, ip)


def build_response(req, qname, qtype, answers, rcode):
    tid = req[:2]
    flags = 0x8000 | rcode  # QR=1
    qdcount = 1
    ancount = len(answers)

    header = struct.pack(
        "!HHHHHH",
        struct.unpack("!H", tid)[0],
        flags,
        qdcount,
        ancount,
        0,
        0,
    )

    question = build_qname(qname) + struct.pack("!HH", qtype, CLASS_IN)

    body = b""
    for rtype, rdata in answers:
        body += build_qname(qname)
        body += struct.pack("!HHI", rtype, CLASS_IN, 60)
        body += struct.pack("!H", len(rdata))
        body += rdata

    return header + question + body


def handle_packet(sock, data, addr, mapping):
    try:
        qname, offset = parse_qname(data, 12)
        qtype, qclass = struct.unpack("!HH", data[offset:offset + 4])
    except Exception:
        return

    if qclass != CLASS_IN or qtype not in (TYPE_A, TYPE_AAAA):
        return

    if qname not in mapping:
        return

    entry_type, entry_value = mapping[qname]

    # RCODE response
    if entry_type == "RCODE":
        resp = build_response(data, qname, qtype, [], entry_value)
        sock.sendto(resp, addr)
        return

    # IP response
    answers = []
    for ip in entry_value:
        if qtype == TYPE_A and ":" not in ip:
            answers.append((TYPE_A, ipv4_to_bytes(ip)))
        elif qtype == TYPE_AAAA and ":" in ip:
            answers.append((TYPE_AAAA, ipv6_to_bytes(ip)))

    if not answers:
        return

    resp = build_response(data, qname, qtype, answers, RCODE_NOERROR)
    sock.sendto(resp, addr)


def main():
    mapping = load_mapping(MAPPING_FILE)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((DNS_IP, DNS_PORT))

    print(f"[+] DNS server listening on {DNS_IP}:{DNS_PORT}")

    while True:
        try:
            data, addr = sock.recvfrom(512)
        except ConnectionResetError as e:
            if e.winerror == 10054:
                continue
            else:
                raise

        threading.Thread(
            target=handle_packet,
            args=(sock, data, addr, mapping),
            daemon=True
        ).start()


if __name__ == "__main__":
    main()
