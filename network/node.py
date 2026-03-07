import socket
import os
import struct
from crypto import identity, handshake, aead
from network import framing
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives import serialization

# Message Types
TYPE_TEXT = 1
TYPE_FILE = 2

class BlackChannelNode:
    def __init__(self):
        self.priv_identity, self.user_id = identity.load_identity()
        self.session_key = None
        self.msg_counter = 0

    def start_server(self, port):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("0.0.0.0", port))
        server.listen(1)
        print(f"🌕 Node listening as Server on port {port}...")
        conn, addr = server.accept()
        self._handshake(conn, is_server=True)
        self._message_loop(conn)

    def connect_to_peer(self, target_id, ip, port):
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client.connect((ip, port))
        print(f"🔗 Connected to Peer {ip}:{port}")
        self._handshake(client, is_server=False)
        self._message_loop(client)

    def _handshake(self, sock, is_server):
        # 1. Exchange Identities
        my_id_pub = self.priv_identity.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
        if is_server:
            peer_id_pub_bytes = framing.recv_framed(sock)
            framing.send_framed(sock, my_id_pub)
        else:
            framing.send_framed(sock, my_id_pub)
            peer_id_pub_bytes = framing.recv_framed(sock)
        
        peer_id_pub = ed25519.Ed25519PublicKey.from_public_bytes(peer_id_pub_bytes)

        # 2. Exchange Ephemeral Keys + Signs
        eph_priv, eph_pub_bytes = handshake.generate_ephemeral()
        my_sign = self.priv_identity.sign(eph_pub_bytes)
        
        if is_server:
            peer_data = framing.recv_framed(sock)
            framing.send_framed(sock, eph_pub_bytes + my_sign)
        else:
            framing.send_framed(sock, eph_pub_bytes + my_sign)
            peer_data = framing.recv_framed(sock)

        peer_eph_pub_bytes = peer_data[:32]
        peer_sign = peer_data[32:]

        # 3. Verify & Derive
        peer_id_pub.verify(peer_sign, peer_eph_pub_bytes)
        peer_eph_pub = x25519.X25519PublicKey.from_public_bytes(peer_eph_pub_bytes)
        
        shared = eph_priv.exchange(peer_eph_pub)
        self.session_key = handshake.derive_session_key(shared)
        print("✨ Authenticated Handshake Complete. Secure channel established.")

    def _message_loop(self, sock):
        import threading
        def handle_recv():
            while True:
                data = framing.recv_framed(sock)
                if not data: break
                
                payload, count = aead.decrypt_payload(self.session_key, data)
                m_type = payload[0]
                content = payload[1:]
                
                if m_type == TYPE_TEXT:
                    print(f"\n[Peer] {content.decode()}")
                elif m_type == TYPE_FILE:
                    # Logic for file saving (simplified for MVP)
                    with open("received_file", "wb") as f:
                        f.write(content)
                    print(f"\n[System] File received and saved as 'received_file'")

        threading.Thread(target=handle_recv, daemon=True).start()
        
        while True:
            msg = input("> ")
            if msg.startswith("/file "):
                filepath = msg.split(" ", 1)[1]
                self._send_file(sock, filepath)
            else:
                self._send_text(sock, msg)

    def _send_text(self, sock, text):
        payload = struct.pack("B", TYPE_TEXT) + text.encode()
        self.msg_counter += 1
        encrypted = aead.encrypt_payload(self.session_key, self.msg_counter, payload)
        framing.send_framed(sock, encrypted)

    def _send_file(self, sock, path):
        if not os.path.exists(path):
            print("File not found.")
            return
        with open(path, "rb") as f:
            content = f.read()
        payload = struct.pack("B", TYPE_FILE) + content
        self.msg_counter += 1
        encrypted = aead.encrypt_payload(self.session_key, self.msg_counter, payload)
        framing.send_framed(sock, encrypted)
        print(f"File {path} sent.")
