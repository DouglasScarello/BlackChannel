import os
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

def run_secure_channel_demo():
    print("🚀 Iniciando Demonstração de Canal AEAD (ChaCha20-Poly1305)...\n")

    # 1. Simulação de um segredo compartilhado de 32 bytes (256 bits)
    # Na vida real, viria do handshake.py ou authenticated_handshake.py
    shared_secret_hex = "f325ff65e45c8f4484becd7b4ce26569ded7dce770d4ad3c580bc6d52f808754"
    key = bytes.fromhex(shared_secret_hex)

    # Inicializar cifra
    chacha = ChaCha20Poly1305(key)

    # 2. ALICE envia mensagem
    nonce = os.urandom(12)  # Nonce deve ser ÚNICO por mensagem
    message = b"Ola Bob! Este eh o nosso segredo Alpha Romeo."
    
    # Cifragem (AEAD: Criptografa + Autentica)
    ciphertext = chacha.encrypt(nonce, message, None)

    print(f"Alice envia (Cifrado): {ciphertext.hex()}")
    print(f"Nonce utilizado: {nonce.hex()}\n")

    # 3. BOB recebe e decifra
    try:
        decrypted_message = chacha.decrypt(nonce, ciphertext, None)
        print(f"✅ Bob decifrou: {decrypted_message.decode()}")
    except Exception as e:
        print(f"❌ Erro na decifracao (Mensagem pode ter sido alterada!): {e}")

    # 4. TESTE DE ALTERAÇÃO (Simulando ataque)
    print("\n--- Simulando ataque de manipulação ---")
    tampered_ciphertext = bytearray(ciphertext)
    tampered_ciphertext[0] ^= 0x01  # Altera 1 bit
    
    try:
        chacha.decrypt(nonce, bytes(tampered_ciphertext), None)
    except Exception:
        print("🛡️ SUCESSO! O algoritmo detectou a alteração e recusou a mensagem.")

if __name__ == "__main__":
    run_secure_channel_demo()
