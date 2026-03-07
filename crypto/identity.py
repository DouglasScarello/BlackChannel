import os
import hashlib
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization

IDENTITY_DIR = "identity"
PRIV_FILE = os.path.join(IDENTITY_DIR, "private.key")
PUB_FILE = os.path.join(IDENTITY_DIR, "public.key")

def generate_identity(force=False):
    if not os.path.exists(IDENTITY_DIR):
        os.makedirs(IDENTITY_DIR, mode=0o700)
    os.chmod(IDENTITY_DIR, 0o700)

    if os.path.exists(PRIV_FILE) and not force:
        return False, "Identidade já existe. Use 'rotate' para substituir."

    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    with open(PRIV_FILE, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))
    os.chmod(PRIV_FILE, 0o600)

    with open(PUB_FILE, "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))

    pub_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    user_id = hashlib.sha256(pub_bytes).hexdigest()
    return True, user_id

def load_identity():
    if not os.path.exists(PRIV_FILE):
        return None, None
    with open(PRIV_FILE, "rb") as f:
        priv_bytes = f.read()
    
    private_key = serialization.load_pem_private_key(priv_bytes, password=None)
    public_key = private_key.public_key()
    
    pub_raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    user_id = hashlib.sha256(pub_raw).hexdigest()
    
    return private_key, user_id
