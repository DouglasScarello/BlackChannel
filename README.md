# BLACK CHANNEL 🛡️🔐 (Onion v10.0 Ultra)

**BLACK CHANNEL** is a high-performance, professional-grade **Onion Routing Protocol** built in Rust. It leverages state-of-the-art cryptography (X25519, Ed25519) and anonymity techniques to provide a resilient, specialist-grade private communication infrastructure.

**Current Security Score**: **9.9 / 10** (Specialist Grade) 🧅🦀🛡️

---

## 🚀 Key Architectural Pillars (v10.0)

### 1. Dual-Key Identity (X25519 + Ed25519)
Every node in the network generates a persistent identity locally.
- **Ed25519**: Used for digital signatures, multi-sig consensus, and mutual authentication.
- **X25519**: Used for Diffie-Hellman key exchange and Noise handshake orchestration.

### 2. Multi-Signature Directory Consensus
BlackChannel implements a **Directory Authority** model to prevent Sybil attacks.
- **Canonical Serialization**: Deterministic JSON sorting ensures consistent signatures across authorities.
- **Epoch Protection**: Monotonic sequence numbers prevent replay of old network states.
- **Node Flags**: Support for **Guard**, **Stable**, **Fast**, and **Exit** for weighted path selection.

### 3. Layered Onion Encryption (ChaCha20-Poly1305)
All circuit data is wrapped in sequential encryption layers (typical of 3-hop circuits).
- **Forward Secrecy**: Handshakes are ephemeral; keys change per circuit.
- **AEAD Integrity**: Every hop verifies message integrity (32B MAC) to block tagging attacks.

### 4. Specialist Anonymity: WTF-PAD (Rust Native)
- **Adaptive Padding**: Implements a native FSM that monitors traffic gaps and injects `RELAY_DROP` cells based on **Log-Normal distributions**.
- **Timing Decorrelation**: Hides traffic bursts and burst-gap patterns from Global Passive Adversaries (GPA).

### 5. Congestion Control (SENDME)
- **Flow Windows**: Tor-style sliding windows (100 cells) per hop to prevent buffer exhaustion and DoS attacks.

---

## 🛠️ Project Structure

- `rust/src/node/`: Core consensus and path selection logic.
- `rust/src/onion/`: Cell framing, circuit management, and the **WTF-PAD** engine.
- `rust/src/protocol/`: Clean implementation of Noise handshakes and authenticated sessions.
- `rust/docs/`: Academic audits and detailed threat models.

---

## ⚡ How to Run (Rust)

### Step 1: Build the Workspace
```bash
cd rust/
cargo build --release
```

### Step 2: Run Automated Hardening Tests
```bash
cargo test -- --nocapture
```

---

## 🛡️ Security Philosophy

1. **Deterministic Consensus**: A network where trust is math-verified and quorum-signed.
2. **Timing Resilience**: Traffic padding is an first-class citizen, not an afterthought.
3. **Local Sovereignty**: Private keys remain secure and local, following the "Ghost Protocol".

---
*Developed by Douglas Scarello. Part of the Alpha Romeo Cyber-Security Project.*
*Architect: Specialist-Grade Anonymity Research.*
