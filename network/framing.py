import struct

MAX_FRAME = 256 * 1024 # 256KB limit for DoS protection

def send_framed(sock, data):
    framed = struct.pack(">I", len(data)) + data
    sock.sendall(framed)

def recv_framed(sock):
    raw_size = _recv_exact(sock, 4)
    if not raw_size: return None
    size = struct.unpack(">I", raw_size)[0]
    
    if size > MAX_FRAME:
        raise Exception(f"Frame too large: {size} (Limit: {MAX_FRAME})")

    return _recv_exact(sock, size)

def _recv_exact(sock, n):
    data = b''
    while len(data) < n:
        packet = sock.recv(n - len(data))
        if not packet: return None
        data += packet
    return data
