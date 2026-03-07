# 🛡️ BlackChannel — Threat Model

## 1. Adversary Definition

| Adversary | Capabilities | Objective |
|-----------|--------------|-----------|
| **Local Observer** | Vees WiFi/LAN traffic. | Identify user identity or destination. |
| **ISP / Network Op** | Vees all packets from origin. | Traffic analysis, censorship. |
| **Malicious Node** | Infiltrates the BlackChannel network. | De-anonymize circuits, log traffic. |
| **State Actor** | Global traffic observation, legal pressure. | Total surveillance, de-anonymization. |

## 2. Security Goals

1.  **Origin Anonymity**: A relay node never knows the source beyond the previous hop.
2.  **Destination Anonymity**: An entry node never knows the final destination.
3.  **Relationship Unlinkability**: An adversary cannot conclude that User A is talking to User B.
4.  **Forward Secrecy**: Compromise of long-term identity keys does not reveal past session data.
5.  **Resistance to Replay**: Packets cannot be re-sent to impersonate or disrupt.

## 3. Current Limitations (MVP)

- **Timing correlation**: We do not yet use a mixnet (constant rate shuffling). A global passive adversary can correlate timing.
- **Entry Guards**: Currently, any node can be an entry node, increasing risk of de-anonymization by malicious entry nodes.
- **IP Leakage**: The underlying transport is TCP; without Tor/VPN, the entry node sees the user's real IP.

## 4. Mitigations Implemented

- **Noise XX**: Mutual authentication & identity hiding.
- **Fixed-size Cells (1024B)**: Prevents traffic analysis based on packet size.
- **Sliding Replay Window**: Prevents delay and replay attacks.
- **Argon2id Storage**: Protects local identity against forensic brute-force.
