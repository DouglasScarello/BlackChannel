# BLACK CHANNEL 🛡️🔐

**BLACK CHANNEL** is an **experimental** onion routing protocol written in Rust, built to study how anonymity networks work from the inside: dual-key identity, multi-signature directory consensus, an async mix-network pipeline, adaptive padding and Tor-style flow control.

> ⚠️ **Do not use this to protect real communication.**
> This is a learning project by a single author, with **no external security audit**.
> Anonymity protocols earn trust through years of public scrutiny — this one has
> had none. See [`rust/docs/security_self_assessment.md`](rust/docs/security_self_assessment.md)
> for what is mitigated, what is only partially mitigated, and what is not
> solvable in this design.

**Verified state:** builds on stable Rust, **7/7 unit tests passing** (`cargo test`).
That is automated testing — not formal verification, not fuzzing, not side-channel analysis.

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
*Developed by Douglas Scarello as a study of anonymity network design.*
