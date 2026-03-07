import hashlib
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

INFO_STR = b"blackchannel-v1"

def derive_session_key(shared_secret, salt=None):
    # Salt is typically the transcript hash or a combination of public keys
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=INFO_STR, # Use INFO_STR as context for cross-protocol protection
    ).derive(shared_secret)

def generate_ephemeral():
    priv = x25519.X25519PrivateKey.generate()
    pub = priv.public_key()
    pub_bytes = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    return priv, pub_bytes
