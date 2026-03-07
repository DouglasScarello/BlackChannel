import struct

def send_framed(sock, data):
    framed = struct.pack(">I", len(data)) + data
    sock.sendall(framed)

def recv_framed(sock):
    raw_size = _recv_exact(sock, 4)
    if not raw_size: return None
    size = struct.unpack(">I", raw_size)[0]
    return _recv_exact(sock, size)

def _recv_exact(sock, n):
    data = b''
    while len(data) < n:
        packet = sock.recv(n - len(data))
        if not packet: return None
        data += packet
    return data
