import socket
import datetime

SYSLOG_PORT = 514
BUFFER_SIZE = 8192

def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", SYSLOG_PORT))

    print(f"[+] Syslog server listening on UDP {SYSLOG_PORT}")

    while True:
        data, addr = sock.recvfrom(BUFFER_SIZE)
        message = data.decode(errors="replace").strip()

        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        src_ip, src_port = addr

        print(f"[{now}] {src_ip}:{src_port} {message}")

if __name__ == "__main__":
    main()
