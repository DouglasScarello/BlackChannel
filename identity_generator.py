import os
import hashlib
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization

def generate_identity():
    # Caminho das chaves
    identity_dir = "identity"
    private_key_path = os.path.join(identity_dir, "private.key")
    public_key_path = os.path.join(identity_dir, "public.key")

    # Criar diretório se não existir
    if not os.path.exists(identity_dir):
        os.makedirs(identity_dir)

    # Gerar par de chaves
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    # Salvar chave privada (PEM/PKCS8/NoEncryption)
    with open(private_key_path, "wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            )
        )
    
    # Restringir permissões no Linux (somente dono pode ler/escrever)
    os.chmod(private_key_path, 0o600)
    
    # Salvar chave pública (PEM/SubjectPublicKeyInfo)
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    with open(public_key_path, "wb") as f:
        f.write(public_bytes)

    # Gerar user_id via SHA256 da chave pública
    # Usamos os bytes da chave pública (raw) para garantir consistência
    raw_public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    user_id = hashlib.sha256(raw_public_bytes).hexdigest()

    print(f"✅ Identidade Criptográfica gerada com sucesso!")
    print(f"ID do Usuário: {user_id}")
    print(f"Chaves salvas em: {identity_dir}/")

if __name__ == "__main__":
    generate_identity()
