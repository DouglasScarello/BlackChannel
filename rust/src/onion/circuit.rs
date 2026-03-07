use crate::protocol::session::SecureSession;
use crate::onion::cell::{OnionCell, CellType};
use anyhow::{Result, anyhow};

pub struct OnionCircuit {
    /// Ordered list of sessions with relays (from first to last hop)
    hops: Vec<SecureSession>,
}

impl OnionCircuit {
    pub fn new() -> Self {
        Self { hops: Vec::new() }
    }

    pub fn add_hop(&mut self, session: SecureSession) {
        self.hops.push(session);
    }

    /// Wrap a relay payload in multiple layers of encryption (Entry -> Exit)
    pub fn wrap_payload(&mut self, payload: &[u8]) -> Result<OnionCell> {
        let n_hops = self.hops.len();
        let total_overhead = n_hops * 16; // 16 bytes per ChaCha20Poly1305 tag
        let max_inner_payload = crate::onion::cell::CELL_SIZE - crate::onion::cell::HEADER_SIZE - total_overhead;
        
        if payload.len() > max_inner_payload {
            return Err(anyhow!("Payload too large for {}-hop circuit: {} > {}", n_hops, payload.len(), max_inner_payload));
        }

        // 1. Pad innermost payload to fit exactly into the cell after N encryptions
        let mut current_data = vec![0u8; max_inner_payload];
        current_data[..payload.len()].copy_from_slice(payload);
        
        // 2. Encrypt in reverse order (Exit -> Entry)
        // Cada encrypt adiciona 16B de tag. No final teremos exatamente CELL_SIZE - HEADER_SIZE.
        for session in self.hops.iter_mut().rev() {
            current_data = session.encrypt(&current_data)?;
        }
        
        OnionCell::new(CellType::Relay, 0, &current_data)
    }

    /// Unwrap a cell coming back from the circuit (Exit -> User)
    pub fn unwrap_response(&mut self, cell: OnionCell) -> Result<Vec<u8>> {
        let mut current_data = cell.data.to_vec();
        
        // Decrypt in forward order (Entry -> Exit)
        for session in self.hops.iter_mut() {
            current_data = session.decrypt(&current_data, None)?; // Counter logic needs sync
        }
        
        Ok(current_data)
    }
}
