import socket
import datetime
import os

SYSLOG_PORT = 514
BUFFER_SIZE = 8192
LOG_DIR = "./logs"

os.makedirs(LOG_DIR, exist_ok=True)

def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", SYSLOG_PORT))

    print(f"[+] Syslog server listening on UDP {SYSLOG_PORT}")

    while True:
        data, addr = sock.recvfrom(BUFFER_SIZE)
        message = data.decode(errors="replace").strip()

        now = datetime.datetime.now()
        date_str = now.strftime("%Y-%m-%d")
        time_str = now.strftime("%H:%M:%S")

        src_ip, src_port = addr

        log_line = f"[{time_str}] {src_ip}:{src_port} {message}\n"

        logfile = os.path.join(LOG_DIR, f"syslog-{date_str}.log")
        with open(logfile, "a", encoding="utf-8") as f:
            f.write(log_line)

        print(log_line, end="")

if __name__ == "__main__":
    main()
