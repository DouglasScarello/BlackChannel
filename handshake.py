import hashlib
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import serialization

def run_handshake_demo():
    print("🤝 Iniciando Demonstração de Secret Handshake (X25519)...\n")

    # 1. Geração de chaves efêmeras para Alice
    alice_private = x25519.X25519PrivateKey.generate()
    alice_public = alice_private.public_key()
    
    # 2. Geração de chaves efêmeras para Bob
    bob_private = x25519.X25519PrivateKey.generate()
    bob_public = bob_private.public_key()

    print("Step 1: Alice e Bob geraram suas chaves X25519 localmente.")
    print("Step 2: Eles trocam suas CHAVES PÚBLICAS.\n")

    # 3. Alice calcula o segredo usando a pública do Bob
    alice_shared_key = alice_private.exchange(bob_public)
    
    # 4. Bob calcula o segredo usando a pública da Alice
    bob_shared_key = bob_private.exchange(alice_public)

    # 5. Verificação: os segredos devem ser idênticos
    # Usamos SHA256 do segredo para gerar a chave final de criptografia (KDF simples)
    alice_final_key = hashlib.sha256(alice_shared_key).hexdigest()
    bob_final_key = hashlib.sha256(bob_shared_key).hexdigest()

    print(f"Alice's Derived Secret (SHA256): {alice_final_key}")
    print(f"Bob's   Derived Secret (SHA256): {bob_final_key}")

    if alice_final_key == bob_final_key:
        print("\n✨ SUCESSO! Alice e Bob agora compartilham o mesmo segredo.")
        print("Toda a comunicação pública foi apenas a troca de chaves públicas.")
        print("Ninguém que interceptou a conversa consegue calcular este segredo.")
    else:
        print("\n❌ ERRO: Os segredos não coincidem.")

if __name__ == "__main__":
    run_handshake_demo()
