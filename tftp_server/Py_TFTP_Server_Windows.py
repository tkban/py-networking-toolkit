import socket
import threading
import struct
import os

TFTP_PORT = 69
TFTP_ROOT = r"D:\TFTP"  # 修改成你要的目錄
DEFAULT_BLOCK_SIZE = 512
MAX_BLOCK_SIZE = 65464  # RFC 2348

def parse_tftp_request(data):
    if len(data) < 4:
        return None, None, None, {}
    opcode = struct.unpack("!H", data[:2])[0]
    parts = data[2:].split(b'\x00')
    if len(parts) < 2:
        return None, None, None, {}
    filename = parts[0].decode(errors="ignore")
    mode = parts[1].decode(errors="ignore").lower()
    options = {}
    i = 2
    while i + 1 < len(parts):
        opt = parts[i].decode(errors="ignore").lower()
        val = parts[i + 1].decode(errors="ignore")
        options[opt] = val
        i += 2
    return opcode, filename, mode, options

def make_oack(options):
    pkt = struct.pack("!H", 6)
    for k, v in options.items():
        pkt += k.encode() + b'\x00' + v.encode() + b'\x00'
    return pkt

def safe_path(filename):
    # 檔案名稱不能是絕對路徑，只能是單純檔案或子目錄
    path = os.path.normpath(os.path.join(TFTP_ROOT, filename))
    abs_root = os.path.abspath(TFTP_ROOT)
    abs_path = os.path.abspath(path)
    if not abs_path.startswith(abs_root):
        raise Exception("Access violation: out of TFTP root!")
    return abs_path

def send_tftp_error(sock, addr, err_code, err_msg, family):
    pkt = struct.pack("!HH", 5, err_code) + err_msg.encode() + b'\x00'
    sock.sendto(pkt, addr)

def handle_tftp_request(data, client_address, sock, family):
    opcode, filename, mode, options = parse_tftp_request(data)
    if opcode is None:
        print(f"Malformed request from {client_address}")
        return

    if opcode == 1:  # RRQ
        print(f"RRQ: {filename} ({mode}) from {client_address}, options={options}")
        try:
            filepath = safe_path(filename)
            f = open(filepath, 'rb')
        except FileNotFoundError:
            send_tftp_error(sock, client_address, 1, "File not found", family)
            return
        except Exception as e:
            send_tftp_error(sock, client_address, 2, str(e), family)
            print(f"Access violation for RRQ: {e}")
            return

        block_size = DEFAULT_BLOCK_SIZE
        send_oack = False
        if "blksize" in options:
            try:
                req_blk = int(options["blksize"])
                block_size = min(max(8, req_blk), MAX_BLOCK_SIZE)
                negotiated = {"blksize": str(block_size)}
            except Exception:
                block_size = DEFAULT_BLOCK_SIZE
                negotiated = {"blksize": str(block_size)}
            oack = make_oack(negotiated)
            sock.sendto(oack, client_address)
            print(f"[SEND] OACK {negotiated} to {client_address}")
            block_num = 1  # First DATA block
            send_oack = True
        else:
            block_num = 1  # First DATA block

        # For OACK, client will send ACK 0 before DATA 1
        if send_oack:
            try:
                sock.settimeout(30)
                ack_pkt, ack_addr = sock.recvfrom(4)
                op, ack_block = struct.unpack("!HH", ack_pkt)
                if op != 4 or ack_block != 0:
                    print("Expected ACK 0 after OACK, got something else")
                    f.close()
                    return
            except socket.timeout:
                print("Timeout waiting for ACK 0 after OACK")
                f.close()
                return

        while True:
            file_data = f.read(block_size)
            data_pkt = struct.pack("!HH", 3, block_num) + file_data
            sock.sendto(data_pkt, client_address)
            print(f"[SEND] DATA block {block_num} ({len(file_data)} bytes) to {client_address}")
            try:
                sock.settimeout(30)
                ack, addr = sock.recvfrom(4)
                op, ack_block = struct.unpack("!HH", ack)
                if op != 4 or ack_block != block_num:
                    print("Unexpected ACK, aborting.")
                    break
            except socket.timeout:
                print("Timeout, aborting transfer.")
                break

            if len(file_data) < block_size:
                print("Last block sent, RRQ finished.")
                break
            block_num = (block_num + 1) % 65536
        f.close()
        print(f"Download finished: {filename} to {client_address}")

    elif opcode == 2:  # WRQ
        print(f"WRQ: {filename} ({mode}) from {client_address}, options={options}")
        try:
            filepath = safe_path(filename)
            f = open(filepath, 'wb')
        except Exception as e:
            send_tftp_error(sock, client_address, 2, str(e), family)
            print(f"Access violation for WRQ: {e}")
            return

        block_size = DEFAULT_BLOCK_SIZE
        send_oack = False
        if "blksize" in options:
            try:
                req_blk = int(options["blksize"])
                block_size = min(max(8, req_blk), MAX_BLOCK_SIZE)
                negotiated = {"blksize": str(block_size)}
            except Exception:
                block_size = DEFAULT_BLOCK_SIZE
                negotiated = {"blksize": str(block_size)}
            oack = make_oack(negotiated)
            sock.sendto(oack, client_address)
            print(f"[SEND] OACK {negotiated} to {client_address}")
            block_num = 0  # First DATA should be block 1 after OACK
            send_oack = True
        else:
            ack = struct.pack("!HH", 4, 0)
            sock.sendto(ack, client_address)
            print(f"[SEND] ACK 0 to {client_address}")
            block_num = 0

        last_data = b""
        last_block_num = 0
        while True:
            try:
                sock.settimeout(30)
                data_pkt, addr = sock.recvfrom(4 + block_size)
                op, pkt_block = struct.unpack("!HH", data_pkt[:4])
                if op != 3 or pkt_block != block_num + 1:
                    print(f"Unexpected DATA op={op} pkt_block={pkt_block}, expect block {block_num+1}.")
                    break
                file_data = data_pkt[4:]
                f.write(file_data)
                block_num = pkt_block
                last_data = file_data
                last_block_num = block_num
                ack = struct.pack("!HH", 4, block_num)
                sock.sendto(ack, addr)
                print(f"[SEND] ACK block {block_num} to {addr} (size={len(file_data)})")
            except socket.timeout:
                print("Timeout, aborting WRQ transfer.")
                break

            if len(file_data) < block_size:
                print("Last data block received, entering grace period for client retransmits.")
                for _ in range(5):
                    try:
                        sock.settimeout(3)
                        data_pkt, addr = sock.recvfrom(4 + block_size)
                        op, pkt_block = struct.unpack("!HH", data_pkt[:4])
                        if op == 3 and pkt_block == last_block_num:
                            print(f"[RECV] Duplicate last DATA block, re-ACK to {addr}")
                            ack = struct.pack("!HH", 4, last_block_num)
                            sock.sendto(ack, addr)
                    except socket.timeout:
                        break
                break
        f.close()
        print(f"Upload finished: {filename} from {client_address}")

    else:
        print(f"Unsupported opcode {opcode} from {client_address}")
        send_tftp_error(sock, client_address, 4, "Illegal TFTP operation", family)

def tftp_server(family, bind_addr):
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.bind((bind_addr, TFTP_PORT))
    print(f"TFTP server listening on {bind_addr} ({'IPv6' if family==socket.AF_INET6 else 'IPv4'})")

    while True:
        data, client_address = sock.recvfrom(2048)
        threading.Thread(
            target=handle_tftp_session,
            args=(data, client_address, family)
        ).start()

def handle_tftp_session(data, client_address, family):
    temp_sock = socket.socket(family, socket.SOCK_DGRAM)
    temp_sock.bind(('', 0))
    handle_tftp_request(data, client_address, temp_sock, family)
    temp_sock.close()

if __name__ == "__main__":
    # 目錄要先存在
    if not os.path.isdir(TFTP_ROOT):
        print(f"Error: TFTP root directory {TFTP_ROOT} does not exist.")
        exit(1)
    threading.Thread(target=tftp_server, args=(socket.AF_INET, "0.0.0.0"), daemon=True).start()
    threading.Thread(target=tftp_server, args=(socket.AF_INET6, "::"), daemon=True).start()
    print(f"TFTP server started (IPv4 & IPv6), root directory: {TFTP_ROOT}")
    while True:
        try:
            threading.Event().wait(1000)
        except KeyboardInterrupt:
            print("Server stopped by user")
            break