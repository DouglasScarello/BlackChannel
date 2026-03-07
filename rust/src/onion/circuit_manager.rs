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

    /// Wrap a command and payload into a multi-layered Relay Cell with Explicit Counters
    pub fn wrap_relay_cell(&mut self, cmd: RelayCommand, stream_id: u16, payload: &[u8]) -> Result<OnionCell> {
        let mut inner_payload = Vec::with_capacity(RELAY_HEADER_SIZE + payload.len());
        inner_payload.push(cmd as u8);
        inner_payload.extend_from_slice(&stream_id.to_be_bytes());
        inner_payload.extend_from_slice(payload);

        // Calculate overhead: 16B (Tag) + 4B (Counter) per hop
        let n_hops = self.hops.len();
        let overhead = n_hops * (16 + crate::onion::cell::COUNTER_SIZE);
        let max_inner = crate::onion::cell::CELL_SIZE - crate::onion::cell::HEADER_SIZE - overhead;
        
        if inner_payload.len() > max_inner {
            return Err(anyhow!("Relay payload too large: {} > {}", inner_payload.len(), max_inner));
        }

        // Pad the inner-most payload
        let mut current_data = vec![0u8; max_inner];
        current_data[..inner_payload.len()].copy_from_slice(&inner_payload);

        // Layered encryption: Exit -> Entry
        for i in (0..n_hops).rev() {
            let session = &mut self.hops[i];
            let counter = &mut self.rx_counters[i]; // No client-side it's TX, but we reuse the field
            *counter += 1;
            
            // 1. Encrypt the data with the current hop's counter
            let encrypted = session.encrypt_with_counter(&current_data, *counter)?;
            
            // 2. Prepare the payload for the PREVIOUS hop (or the final cell)
            // It consists of [NextHopCounter, EncryptedDataForNextHop]
            if i > 0 {
                let mut next_payload = Vec::with_capacity(crate::onion::cell::COUNTER_SIZE + encrypted.len());
                // The PREVIOUS hop needs the counter for the CURRENT hop
                next_payload.extend_from_slice(&counter.to_be_bytes());
                next_payload.extend_from_slice(&encrypted);
                current_data = next_payload;
            } else {
                // For the last hop (H1), we prepend the counter to the final OnionCell data
                let mut final_data = [0u8; crate::onion::cell::CELL_SIZE - crate::onion::cell::HEADER_SIZE];
                final_data[..crate::onion::cell::COUNTER_SIZE].copy_from_slice(&counter.to_be_bytes());
                final_data[crate::onion::cell::COUNTER_SIZE..crate::onion::cell::COUNTER_SIZE + encrypted.len()].copy_from_slice(&encrypted);
                
                return OnionCell::new(CellType::Relay, self.circuit_id, &final_data);
            }
        }

        Err(anyhow!("Circuit logic error"))
    }
 
    pub fn unwrap_relay_cell(&mut self, cell: OnionCell) -> Result<(RelayCommand, Vec<u8>)> {
        let mut data = cell.data.to_vec();
        
        // Sequential decryption (Entry -> Exit)
        for i in 0..self.hops.len() {
            if data.len() < crate::onion::cell::COUNTER_SIZE + 16 {
                return Err(anyhow!("Relay cell too short to contain counter and tag"));
            }

            // 1. Extract explicit counter
            let counter = u32::from_be_bytes(data[..crate::onion::cell::COUNTER_SIZE].try_into()?);
            let encrypted_data = &data[crate::onion::cell::COUNTER_SIZE..];

            // 2. Decrypt using the explicit counter
            let session = &mut self.hops[i];
            data = session.decrypt(encrypted_data, Some(counter))?;
            
            // Update local tracking (useful for logging/monitoring)
            self.rx_counters[i] = counter;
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
