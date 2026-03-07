# BLACK CHANNEL 🛡️🔐

**BLACK CHANNEL** is a professional-grade cryptographic communication protocol built from scratch using modern elliptic curve cryptography (ECC).

## 🚀 Overview

The protocol implements a secure, authenticated, and encrypted channel between two peers without relying on central servers, passwords, or traditional databases.

### 🛡️ Security Features

- **Cryptographic Identity**: Powered by **Ed25519** signatures. Every user is identified by a mathematical hash (SHA256) of their public key.
- **Authenticated Handshake**: Uses **X25519** (Diffie-Hellman) signed by the permanent identity to prevent Man-in-the-Middle (MITM) attacks.
- **Key Derivation**: Uses **HKDF-SHA256** to extract and expand shared secrets into high-entropy session keys.
- **Encrypted Transport**: All messages are protected by **ChaCha20-Poly1305** (AEAD), ensuring both confidentiality and integrity.
- **Network Robustness**: Custom TCP Framing layer to handle stream fragmentation.
- **Replay Protection**: Built-in message counters within the AEAD Nonce.

## 🛠️ Performance Architecture

1.  **Identity Layer** (`identity_generator.py`)
2.  **Handshake Layer** (`authenticated_handshake.py`)
3.  **Transport Layer** (`transport.py`)

## ⚡ Quick Start

### 1. Generate your identity
```bash
python3 identity_generator.py
```

### 2. Start the Secure Channel

**Terminal 1 (Server/Bob)**:
```bash
python3 transport.py --server
```

**Terminal 2 (Client/Alice)**:
```bash
python3 transport.py
```

## 📜 Philosophy

In the **BLACK CHANNEL**, identity is math. There are no logins, no sessions, and no central authorities. The private key never leaves your machine. 

---
*Created as part of the Alpha Romeo Project.*
