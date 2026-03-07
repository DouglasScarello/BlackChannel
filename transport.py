import socket
import argparse
import os
import struct
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from crypto.identity import load_identity

# Configurações do Protocolo
PORT = 9999
INFO_STR = b"alpha-romeo-transport-v1"
MAX_FRAME = 256 * 1024
SOCKET_TIMEOUT = 30.0

class AlphaRomeoProtocol:
    def __init__(self, is_server=False):
        self.is_server = is_server
        self.identity_priv, self.user_id = load_identity()
        if not self.identity_priv:
            raise Exception("Identidade não encontrada. Gere uma primeiro.")
        self.identity_pub = self.identity_priv.public_key()
        self.peer_id_pub = None
        self.session_key = None
        self.session_nonce = None
        self.msg_counter = 0
        self.last_counter = 0
        self.known_peers = [] # Lista de public_bytes permitidos (HEX)

    def derive_session_key(self, shared_secret, transcript):
        import hashlib
        salt = hashlib.sha256(transcript).digest()
        self.session_nonce = hashlib.sha256(salt + b"nonce-prefix").digest()[:8]

        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=INFO_STR,
        ).derive(shared_secret)

    def encrypt_msg(self, message):
        chacha = ChaCha20Poly1305(self.session_key)
        self.msg_counter += 1
        # Nonce: session_nonce prefix (8B) + 4 bytes counter
        nonce = self.session_nonce + struct.pack(">I", self.msg_counter)
        ciphertext = chacha.encrypt(nonce, message.encode(), None)
        return self.session_nonce + ciphertext

    def decrypt_msg(self, data):
        chacha = ChaCha20Poly1305(self.session_key)
        nonce = data[:12]
        ciphertext = data[12:]
        message = chacha.decrypt(nonce, ciphertext, None)
        counter = struct.unpack(">I", nonce[8:])[0]
        
        if counter <= self.last_counter:
            raise Exception(f"Replay detected: counter {counter} <= last {self.last_counter}")
        
        self.last_counter = counter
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
        
        if size > MAX_FRAME:
            raise Exception(f"Frame too large: {size} bytes (Limit: {MAX_FRAME})")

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
    server.settimeout(None) # Accept sem timeout
    server.bind(("0.0.0.0", PORT))
    server.listen(1)
    print(f"🌕 Servidor (Bob) aguardando em {PORT}...")

    conn, addr = server.accept()
    conn.settimeout(SOCKET_TIMEOUT)
    print(f"🔗 Conexão de {addr}")

    # --- HANDSHAKE (Transcript Binding) ---
    # 1. Enviar Identidade Pública
    id_pub_bytes = proto.identity_pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    proto.send_framed(conn, id_pub_bytes)
    
    # 2. Receber Identidade de Alice
    alice_id_pub_bytes = proto.recv_framed(conn)
    if not alice_id_pub_bytes: return
    alice_id_pub = ed25519.Ed25519PublicKey.from_public_bytes(alice_id_pub_bytes)

    # 3. Gerar Chave Efêmera
    eph_priv = x25519.X25519PrivateKey.generate()
    eph_pub = eph_priv.public_key()
    eph_pub_bytes = eph_pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )

    # 4. Receber Chave Efêmera de Alice
    alice_eph_pub_bytes = proto.recv_framed(conn)
    if not alice_eph_pub_bytes: return
    
    # 5. Enviar minha Chave Efêmera + Minha Assinatura do Transcrito
    # Transcrito: (Alice_Eph || Bob_Eph || Alice_ID || Bob_ID)
    transcript = alice_eph_pub_bytes + eph_pub_bytes + alice_id_pub_bytes + id_pub_bytes
    signature = proto.identity_priv.sign(transcript)
    proto.send_framed(conn, eph_pub_bytes + signature)

    # 6. Receber Assinatura da Alice do mesmo Transcrito
    alice_signature = proto.recv_framed(conn)
    if not alice_signature: return

    # 7. Verificar Assinatura da Alice
    alice_id_pub.verify(alice_signature, transcript)
    alice_eph_pub = x25519.X25519PublicKey.from_public_bytes(alice_eph_pub_bytes)
    print("✅ Identidade de Alice verificada via Transcript Binding.")

    # 8. Estabelecer Segredo
    shared = eph_priv.exchange(alice_eph_pub)
    proto.session_key = proto.derive_session_key(shared, transcript)
    # Limpar material sensível efêmero
    del eph_priv
    del shared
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
    client.settimeout(SOCKET_TIMEOUT)
    client.connect(("127.0.0.1", PORT))
    print("🔗 Conectado ao Servidor (Bob)...")

    # --- HANDSHAKE (Transcript Binding) ---
    # 1. Receber Identidade de Bob
    bob_id_pub_bytes = proto.recv_framed(client)
    if not bob_id_pub_bytes: return
    bob_id_pub = ed25519.Ed25519PublicKey.from_public_bytes(bob_id_pub_bytes)

    # 2. Enviar minha Identidade Pública
    id_pub_bytes = proto.identity_pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    proto.send_framed(client, id_pub_bytes)

    # 3. Gerar e Enviar minha Chave Efêmera
    eph_priv = x25519.X25519PrivateKey.generate()
    eph_pub_bytes = eph_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    proto.send_framed(client, eph_pub_bytes)

    # 4. Receber Chave Efêmera de Bob + Assinatura dele do Transcrito
    bob_data = proto.recv_framed(client)
    if not bob_data: return
    bob_eph_pub_bytes = bob_data[:32]
    bob_signature = bob_data[32:]

    # 5. Verificar Assinatura de Bob do Transcrito
    # Transcrito: (Alice_Eph || Bob_Eph || Alice_ID || Bob_ID)
    transcript = eph_pub_bytes + bob_eph_pub_bytes + id_pub_bytes + bob_id_pub_bytes
    bob_id_pub.verify(bob_signature, transcript)
    
    # 6. Enviar minha Assinatura do mesmo Transcrito
    alice_signature = proto.identity_priv.sign(transcript)
    proto.send_framed(client, alice_signature)
    
    bob_eph_pub = x25519.X25519PublicKey.from_public_bytes(bob_eph_pub_bytes)
    print("✅ Identidade de Bob verificada via Transcript Binding.")

    # 7. Estabelecer Segredo
    shared = eph_priv.exchange(bob_eph_pub)
    proto.session_key = proto.derive_session_key(shared, transcript)
    # Limpar material sensível efêmero
    del eph_priv
    del shared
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
