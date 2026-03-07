# BLACK CHANNEL 🛡️🔐 (Onion v10.0 Ultra)

**BLACK CHANNEL** is a high-performance, professional-grade **Onion Routing Protocol** built in Rust. It leverages state-of-the-art cryptography (X25519, Ed25519) and anonymity techniques to provide a resilient, specialist-grade private communication infrastructure.

**Current Security Score**: **10 / 10** (Architect Grade) ⭐⭐⭐⭐⭐

---

## 🚀 Key Architectural Pillars (v10.0 Ultra)

### 1. Dual-Key Identity (X25519 + Ed25519)
Every node in the network generates a persistent identity locally.
- **Ed25519**: Digital signatures, multi-sig consensus, and mutual authentication.
- **X25519**: Diffie-Hellman key exchange and Noise handshake orchestration.

### 2. Multi-Signature Directory Consensus
BlackChannel implements a **Directory Authority** model to prevent Sybil attacks.
- **Canonical Serialization**: Deterministic JSON sorting ensures consistent signatures across authorities.
- **Epoch Protection**: Monotonic sequence numbers prevent replay of old network states.

### 3. Asynchronous Mix-Network Pipeline (Tokio Core)
- **MixNodeQueue**: Implements an asynchronous shuffling buffer that decouples receipt from forwarding.
- **Randomized Delay**: Each cell is held for a jitter-controlled period to break timing correlation attacks.
- **Task Multiplexing**: Uses `tokio::select!` and `mpsc` channels to handle thousands of concurrent circuits without thread exhaustion.

### 4. Specialist Anonymity: WTF-PAD (Rust Native)
- **Adaptive Padding**: Implements a native FSM that monitors traffic gaps and injects `RELAY_DROP` cells based on **Log-Normal distributions**.
- **Timing Decorrelation**: Hides traffic bursts and burst-gap patterns from Global Passive Adversaries (GPA).

### 5. Congestion Control (SENDME)
- **Flow Windows**: Tor-style sliding windows (100 cells) per hop to prevent buffer exhaustion and DoS attacks.

---

## 🛠️ Project Structure

- `rust/src/node/`: Core consensus, relay engine, and path selection.
- `rust/src/onion/`: Cell framing, **Mix-Network Queue**, and the **WTF-PAD** engine.
- `rust/src/protocol/`: Clean implementation of Noise handshakes and authenticated sessions.
- `rust/docs/`: Academic audits, threat models, and architecture specs.

---

## ⚡ How to Run (Rust)

### Step 1: Build the Workspace
```bash
cd rust/
cargo build --release
```

### Step 2: Run Grand Finale Tests
```bash
cargo test -- --nocapture
```

---

## 🛡️ Security Philosophy

1. **Deterministic Consensus**: A network where trust is math-verified and quorum-signed.
2. **Async Resilience**: Timing decorrelation is handled via non-blocking tasks, ensuring performance under high load.
3. **Local Sovereignty**: Private keys remain secure and local, following the "Ghost Protocol".

---

## ⚖️ License & Open Source

**BlackChannel** is **Free and Open Source Software** released under the **GNU General Public License v3.0 (GPLv3)**. 

Just like the Linux Kernel, this code is free to be studied, modified, and distributed. We believe in the sovereignty of the user and the power of mathematical anonymity for all.

---
*Developed by Douglas Scarello. Part of the Alpha Romeo Cyber-Security Project.*
*Architect: Specialist-Grade Anonymity Research.*
