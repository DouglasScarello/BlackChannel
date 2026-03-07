import socket
import argparse
import os
import struct
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

# Configurações do Protocolo
PORT = 9999
INFO_STR = b"alpha-romeo-transport-v1"

class AlphaRomeoProtocol:
    def __init__(self, is_server=False):
        self.is_server = is_server
        self.identity_priv = ed25519.Ed25519PrivateKey.generate()
        self.identity_pub = self.identity_priv.public_key()
        self.session_key = None
        self.msg_counter = 0
        self.known_peers = [] # Lista de public_bytes permitidos

    def derive_session_key(self, shared_secret):
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=INFO_STR,
        ).derive(shared_secret)

    def encrypt_msg(self, message):
        chacha = ChaCha20Poly1305(self.session_key)
        self.msg_counter += 1
        nonce = os.urandom(8) + struct.pack(">I", self.msg_counter)
        ciphertext = chacha.encrypt(nonce, message.encode(), None)
        return nonce + ciphertext

    def decrypt_msg(self, data):
        chacha = ChaCha20Poly1305(self.session_key)
        nonce = data[:12]
        ciphertext = data[12:]
        message = chacha.decrypt(nonce, ciphertext, None)
        counter = struct.unpack(">I", nonce[8:])[0]
        return message.decode(), counter

    def send_framed(self, sock, data):
        # Framing: [4 bytes length][payload]
        framed_data = struct.pack(">I", len(data)) + data
        sock.sendall(framed_data)

    def recv_framed(self, sock):
        # Ler tamanho (4 bytes)
        raw_size = self._recv_exact(sock, 4)
        if not raw_size: return None
        size = struct.unpack(">I", raw_size)[0]
        # Ler payload exato
        return self._recv_exact(sock, size)

    def _recv_exact(self, sock, n):
        data = b''
        while len(data) < n:
            packet = sock.recv(n - len(data))
            if not packet: return None
            data += packet
        return data

def run_server():
    proto = AlphaRomeoProtocol(is_server=True)
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", PORT))
    server.listen(1)
    print(f"🌕 Servidor (Bob) aguardando em {PORT}...")

    conn, addr = server.accept()
    print(f"🔗 Conexão de {addr}")

    # --- HANDSHAKE ---
    # 1. Enviar Identidade Pública
    id_pub_bytes = proto.identity_pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    proto.send_framed(conn, id_pub_bytes)
    
    # 2. Receber Identidade de Alice
    alice_id_pub_bytes = proto.recv_framed(conn)
    alice_id_pub = ed25519.Ed25519PublicKey.from_public_bytes(alice_id_pub_bytes)

    # 3. Gerar e Enviar Chave Efêmera + Assinatura
    eph_priv = x25519.X25519PrivateKey.generate()
    eph_pub = eph_priv.public_key()
    eph_pub_bytes = eph_pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    signature = proto.identity_priv.sign(eph_pub_bytes)
    proto.send_framed(conn, eph_pub_bytes + signature)

    # 4. Receber Chave Efêmera + Assinatura de Alice
    alice_data = proto.recv_framed(conn)
    alice_eph_pub_bytes = alice_data[:32]
    alice_signature = alice_data[32:]

    # 5. Verificar Alice
    alice_id_pub.verify(alice_signature, alice_eph_pub_bytes)
    alice_eph_pub = x25519.X25519PublicKey.from_public_bytes(alice_eph_pub_bytes)
    print("✅ Identidade de Alice verificada.")

    # 6. Estabelecer Segredo
    shared = eph_priv.exchange(alice_eph_pub)
    proto.session_key = proto.derive_session_key(shared)
    print("✨ Canal Seguro estabelecido.\n")

    # --- LOOP DE CHAT ---
    while True:
        data = proto.recv_framed(conn)
        if not data: break
        msg, count = proto.decrypt_msg(data)
        print(f"Alice [{count}]: {msg}")
        
        reply = input("Você: ")
        proto.send_framed(conn, proto.encrypt_msg(reply))

def run_client():
    proto = AlphaRomeoProtocol(is_server=False)
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect(("127.0.0.1", PORT))
    print("🔗 Conectado ao Servidor (Bob)...")

    # --- HANDSHAKE ---
    # 1. Receber Identidade de Bob
    bob_id_pub_bytes = proto.recv_framed(client)
    bob_id_pub = ed25519.Ed25519PublicKey.from_public_bytes(bob_id_pub_bytes)

    # 2. Enviar Identidade Pública
    id_pub_bytes = proto.identity_pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    proto.send_framed(client, id_pub_bytes)

    # 3. Gerar e Enviar Chave Efêmera + Assinatura
    eph_priv = x25519.X25519PrivateKey.generate()
    eph_pub = eph_priv.public_key()
    eph_pub_bytes = eph_pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    signature = proto.identity_priv.sign(eph_pub_bytes)
    proto.send_framed(client, eph_pub_bytes + signature)

    # 4. Receber Chave Efêmera + Assinatura de Bob
    bob_data = proto.recv_framed(client)
    bob_eph_pub_bytes = bob_data[:32]
    bob_signature = bob_data[32:]

    # 5. Verificar Bob
    bob_id_pub.verify(bob_signature, bob_eph_pub_bytes)
    bob_eph_pub = x25519.X25519PublicKey.from_public_bytes(bob_id_pub_bytes) # Bug corrigido na linha abaixo
    bob_eph_pub = x25519.X25519PublicKey.from_public_bytes(bob_eph_pub_bytes)
    print("✅ Identidade de Bob verificada.")

    # 6. Estabelecer Segredo
    shared = eph_priv.exchange(bob_eph_pub)
    proto.session_key = proto.derive_session_key(shared)
    print("✨ Canal Seguro estabelecido.\n")

    # --- LOOP DE CHAT ---
    while True:
        msg = input("Você: ")
        proto.send_framed(client, proto.encrypt_msg(msg))
        
        data = proto.recv_framed(client)
        if not data: break
        reply, count = proto.decrypt_msg(data)
        print(f"Bob [{count}]: {reply}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", action="store_true")
    args = parser.parse_args()
    
    if args.server:
        run_server()
    else:
        run_client()
