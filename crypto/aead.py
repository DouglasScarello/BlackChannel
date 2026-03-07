import os
import struct
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

def encrypt_payload(key, counter, payload, session_nonce=None):
    chacha = ChaCha20Poly1305(key)
    # Nonce format: 8 bytes session_nonce (random) + 4 bytes counter
    # If session_nonce is not provided, we generate a random 8B prefix for this specific message
    # but for a secure session, the prefix should be negotiated or fixed per session.
    prefix = session_nonce if session_nonce else os.urandom(8)
    nonce = prefix + struct.pack(">I", counter)
    ciphertext = chacha.encrypt(nonce, payload, None)
    return prefix + ciphertext

def decrypt_payload(key, data):
    chacha = ChaCha20Poly1305(key)
    nonce = data[:12]
    ciphertext = data[12:]
    payload = chacha.decrypt(nonce, ciphertext, None)
    counter = struct.unpack(">I", nonce[8:])[0]
    # Replay protection must be handled by the caller checking the counter
    return payload, counter
