use crate::onion::cell::{OnionCell, CellType, RelayCommand, RELAY_HEADER_SIZE};
use crate::protocol::session::SecureSession;
use crate::protocol::handshake::NoiseHandshake;
use crate::crypto::identity::Identity;
use anyhow::{Result, anyhow};

pub struct CircuitManager {
    pub circuit_id: u32,
    hops: Vec<SecureSession>,
    rx_counters: Vec<u32>,
    deliver_windows: Vec<i32>,
    package_windows: Vec<i32>,
    my_identity: Identity,
}

impl CircuitManager {
    pub fn new(circuit_id: u32, my_identity: Identity) -> Self {
        Self {
            circuit_id,
            hops: Vec::new(),
            rx_counters: Vec::new(),
            deliver_windows: Vec::new(),
            package_windows: Vec::new(),
            my_identity,
        }
    }

    /// Step 1: Create the first hop (CREATE cell)
    pub fn create_first_hop(&mut self, peer_x_pub: &[u8]) -> Result<OnionCell> {
        let _handshake = NoiseHandshake::new_initiator(&self.my_identity, Some(peer_x_pub))?;
        // In a real implementation, we'd send the first message of the handshake in the CREATE cell
        // For this architecture demo, we'll assume the handshake happens and we get a session.
        
        let session = SecureSession::new([0u8; 32], [0u8; 8]); // Placeholder for negotiated session
        self.hops.push(session);
        self.rx_counters.push(0);
        self.deliver_windows.push(100);
        self.package_windows.push(100);
        
        OnionCell::new(CellType::Create, self.circuit_id, peer_x_pub)
    }

    /// Step 2: Extend the circuit to a new hop (EXTEND relay cell)
    pub fn extend(&mut self, target_addr: &str, target_x_pub: &[u8]) -> Result<OnionCell> {
        if self.hops.is_empty() {
            return Err(anyhow!("Cannot extend an empty circuit. Use create_first_hop first."));
        }

        // Payload of EXTEND: [AddrLength (1B), Addr (Var), PeerXPub (32B)]
        let addr_bytes = target_addr.as_bytes();
        let mut payload = Vec::with_capacity(1 + addr_bytes.len() + 32);
        payload.push(addr_bytes.len() as u8);
        payload.extend_from_slice(addr_bytes);
        payload.extend_from_slice(target_x_pub);

        self.wrap_relay_cell(RelayCommand::Extend, 0, &payload)
    }

    /// Send a padding cell to a random hop or the exit to hide traffic timing
    pub fn generate_padding_cell(&mut self) -> Result<OnionCell> {
        // Drop command is used for end-to-end padding that relays just discard
        self.wrap_relay_cell(RelayCommand::Drop, 0, &[])
    }

    /// Wrap a command and payload into a multi-layered Relay Cell
    pub fn wrap_relay_cell(&mut self, cmd: RelayCommand, stream_id: u16, payload: &[u8]) -> Result<OnionCell> {
        let mut relay_payload = Vec::with_capacity(RELAY_HEADER_SIZE + payload.len());
        relay_payload.push(cmd as u8);
        relay_payload.extend_from_slice(&stream_id.to_be_bytes());
        relay_payload.extend_from_slice(payload);

        // Calculate AEAD overhead: 16B per hop
        let n_hops = self.hops.len();
        let overhead = n_hops * 16;
        let max_inner = crate::onion::cell::CELL_SIZE - crate::onion::cell::HEADER_SIZE - overhead;
        
        if relay_payload.len() > max_inner {
            return Err(anyhow!("Relay payload too large: {} > {}", relay_payload.len(), max_inner));
        }

        // Pad to max_inner
        let mut data = vec![0u8; max_inner];
        data[..relay_payload.len()].copy_from_slice(&relay_payload);

        // Layered encryption (Exit -> Entry)
        for session in self.hops.iter_mut().rev() {
            data = session.encrypt(&data)?;
        }

        OnionCell::new(CellType::Relay, self.circuit_id, &data)
    }

    pub fn unwrap_relay_cell(&mut self, cell: OnionCell) -> Result<(RelayCommand, Vec<u8>)> {
        let mut data = cell.data.to_vec();
        
        // Sequential decryption (Entry -> Exit)
        for (i, session) in self.hops.iter_mut().enumerate() {
            self.rx_counters[i] += 1;
            data = session.decrypt(&data, Some(self.rx_counters[i]))?;
        }

        if data.len() < RELAY_HEADER_SIZE {
            return Err(anyhow!("Decrypted relay cell too short"));
        }

        let cmd = match data[0] {
            1 => RelayCommand::Begin,
            2 => RelayCommand::Data,
            3 => RelayCommand::End,
            4 => RelayCommand::Extend,
            5 => RelayCommand::Extended,
            _ => return Err(anyhow!("Unknown relay command: {}", data[0])),
        };

        Ok((cmd, data[RELAY_HEADER_SIZE..].to_vec()))
    }
}
