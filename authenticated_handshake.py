import hashlib
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

def run_authenticated_handshake():
    print("🛡️ Iniciando Handshake Autenticado (Ed25519 + X25519)...\n")

    # 1. SETUP DE IDENTIDADES (Simulando Alice e Bob)
    # Na vida real, Alice carregaria sua private.key do disco
    alice_identity_priv = ed25519.Ed25519PrivateKey.generate()
    alice_identity_pub = alice_identity_priv.public_key()
    
    bob_identity_priv = ed25519.Ed25519PrivateKey.generate()
    bob_identity_pub = bob_identity_priv.public_key()

    print("Step 1: Alice e Bob possuem suas identidades Ed25519 permanentes.")

    # 2. GERAÇÃO DE CHAVES EFÊMERAS (X25519)
    alice_ephemeral_priv = x25519.X25519PrivateKey.generate()
    alice_ephemeral_pub = alice_ephemeral_priv.public_key()
    
    bob_ephemeral_priv = x25519.X25519PrivateKey.generate()
    bob_ephemeral_pub = bob_ephemeral_priv.public_key()

    # 3. ASSINATURA DAS CHAVES EFÊMERAS (Prevenção de MITM)
    # Alice assina sua chave pública X25519 com sua identidade Ed25519
    alice_pub_bytes = alice_ephemeral_pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    alice_signature = alice_identity_priv.sign(alice_pub_bytes)

    # Bob faz o mesmo
    bob_pub_bytes = bob_ephemeral_pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    bob_signature = bob_identity_priv.sign(bob_pub_bytes)

    print("Step 2: Chaves efêmeras geradas e ASSINADAS com as identidades.")

    # 4. TROCA E VERIFICAÇÃO
    print("Step 3: Trocando chaves e verificando assinaturas...")
    
    # Alice verifica Bob
    try:
        bob_identity_pub.verify(bob_signature, bob_pub_bytes)
        print("✅ Alice: Assinatura de Bob é válida! Identidade confirmada.")
    except Exception:
        print("❌ Alice: Assinatura de Bob FALHOU!")
        return

    # Bob verifica Alice
    try:
        alice_identity_pub.verify(alice_signature, alice_pub_bytes)
        print("✅ Bob: Assinatura de Alice é válida! Identidade confirmada.")
    except Exception:
        print("❌ Bob: Assinatura de Alice FALHOU!")
        return

    # 5. DERIVAÇÃO DO SEGREDO (Usando HKDF para Robustez)
    alice_shared = alice_ephemeral_priv.exchange(bob_ephemeral_pub)
    bob_shared = bob_ephemeral_priv.exchange(alice_ephemeral_pub)

    def derive_key(shared_secret):
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"alpha-romeo-session-v1",
        ).derive(shared_secret)

    alice_key = derive_key(alice_shared)
    bob_key = derive_key(bob_shared)

    print(f"\nAlice's Secure Key (HKDF): {alice_key.hex()}")
    print(f"Bob's   Secure Key (HKDF): {bob_key.hex()}")

    if alice_key == bob_key:
        print("\n✨ Handshake Autenticado e Refinado com HKDF Completo.")

if __name__ == "__main__":
    run_authenticated_handshake()
