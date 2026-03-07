# BLACK CHANNEL 🛡️🔐

**BLACK CHANNEL** is a high-performance, professional-grade cryptographic communication protocol built from the ground up using state-of-the- art elliptic curve cryptography. 

It is designed for developers and security enthusiasts who need a mathematically verifiable "Perfect Forward Secrecy" inspired communication layer.

---

## 🚀 Key Architectural Pillars

### 1. Identity & Authenticity (Ed25519)
Every node in the **BLACK CHANNEL** generates its own identity locally. 
- **No Passwords**: Identity is a 256-bit private key.
- **Proof of Origin**: Every message and handshake is digitally signed, making impersonation mathematically impossible without the private key.
- **User ID**: A unique identifier derived from `SHA256(public_key)`.

### 2. Perfect Handshake (X25519 + ECDH)
We implement the **Diffie-Hellman Key Exchange** over Curve25519.
- **Mutual Authentication**: Handshake keys are signed by the permanent identity to prevent Man-in-the-Middle (MITM) attacks.
- **Ephemeral Secrets**: Key exchange is session-based. Even if a session key is compromised, previous conversations remain secure.

### 3. Key Derivation (HKDF-SHA256)
Raw shared secrets are never used directly as encryption keys. We use **HKDF** (HMAC-based Key Derivation Function) to extract and expand the shared secret into a robust, high-entropy 256-bit session key.

### 4. Military-Grade Transport (ChaCha20-Poly1305)
All data transmission uses **AEAD** (Authenticated Encryption with Associated Data).
- **Encryption**: ChaCha20 stream cipher for high speed.
- **Integrity**: Poly1305 MAC to detect any tampering or bit-flipping.
- **Replay Protection**: Built-in 32-bit message counter embedded in the 96-bit Nonce.

---

## 🛠️ Project Structure

- `identity_generator.py`: Generates and secures your cryptographic identity.
- `transport.py`: The core engine. Implements the TCP server/client, authenticated handshake, and encrypted chat.
- `authenticated_handshake.py`: Standalone demo of the math behind the secure handshake.
- `secure_channel.py`: Standalone demo of the AEAD encryption layer.

---

## ⚡ How to Run

### Step 1: Initialize Identity
```bash
python3 identity_generator.py
```
*Creates `identity/` folder with your keys. Only the owner has read permissions (`0o600`).*

### Step 2: Start a Secure Session

**Peer A (Server/Bob)**:
```bash
python3 transport.py --server
```

**Peer B (Client/Alice)**:
```bash
python3 transport.py
```

---

## 🛡️ Security Philosophy

1. **Zero Trust**: No central server, no certificates authorities. 
2. **Local Sovereignty**: Your private key **never** leaves your device (protected by `.gitignore`).
3. **Mathematical Trust**: Trust is established via Elliptic Curve math, not usernames or passwords.

---
*Developed by Douglas Scarello. Part of the Alpha Romeo Cyber-Security Project.*
