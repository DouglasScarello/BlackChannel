import os
import struct
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

def encrypt_payload(key, counter, payload):
    chacha = ChaCha20Poly1305(key)
    # Nonce: 8 bytes random + 4 bytes counter
    nonce = os.urandom(8) + struct.pack(">I", counter)
    ciphertext = chacha.encrypt(nonce, payload, None)
    return nonce + ciphertext

def decrypt_payload(key, data):
    chacha = ChaCha20Poly1305(key)
    nonce = data[:12]
    ciphertext = data[12:]
    payload = chacha.decrypt(nonce, ciphertext, None)
    counter = struct.unpack(">I", nonce[8:])[0]
    return payload, counter
