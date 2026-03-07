use crate::onion::cell::{OnionCell, CellType};
use crate::protocol::session::SecureSession;
use anyhow::{Result, anyhow};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use crate::onion::mix_net::MixNodeQueue;

pub struct RelayNode {
    /// Active circuits: CircuitID -> Next/Prev Hop info + Session
    circuits: Arc<Mutex<HashMap<u32, CircuitContext>>>,
    /// Canal para enviar pacotes para o motor de Mix-Net
    mix_tx: mpsc::Sender<OnionCell>,
}

pub struct CircuitContext {
    pub circuit_id: u32,
    pub session: SecureSession,
    pub rx_counter: u32,
    pub deliver_window: i32, // Flow control: Window for receiving cells
    pub package_window: i32, // Flow control: Window for sending cells
}

impl RelayNode {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel(1000); // Limite de 1000 células no buffer
        
        let node = Self {
            circuits: Arc::new(Mutex::new(HashMap::new())),
            mix_tx: tx,
        };

        // Spawn do motor de Mix-Net & Padding
        let mix_queue = MixNodeQueue::new(rx, 0.5, 0.7);
        tokio::spawn(async move {
            mix_queue.run_multiplexer().await;
        });

        node
    }

    pub async fn handle_cell(&self, cell: OnionCell) -> Result<Option<OnionCell>> {
        match cell.cell_type {
            CellType::Create => self.handle_create(cell),
            CellType::Relay => self.handle_relay(cell).await,
            _ => Err(anyhow!("Unsupported cell type for relay: {:?}", cell.cell_type)),
        }
    }

    fn handle_create(&self, cell: OnionCell) -> Result<Option<OnionCell>> {
        println!("🛠️ Processing CREATE cell for Circuit {}", cell.circuit_id);
        // Aqui o nó responderia com um CREATED cell contendo o handshake
        // Por agora, apenas simulamos a criação do contexto.
        
        let dummy_session = SecureSession::new([0u8; 32], [0u8; 8]);
        let mut circuits = self.circuits.lock().unwrap();
        circuits.insert(cell.circuit_id, CircuitContext {
            circuit_id: cell.circuit_id,
            session: dummy_session,
            rx_counter: 0,
            deliver_window: 100, // Initial Tor value
            package_window: 100,
        });
        
        // Retorna CREATED
        let response = OnionCell::new(CellType::Created, cell.circuit_id, &[])?;
        Ok(Some(response))
    }

    // RelayCommand::Extend = 4, RelayCommand::Extended = 5
    async fn handle_relay(&self, cell: OnionCell) -> Result<Option<OnionCell>> {
        let mut circuits = self.circuits.lock().unwrap();
        let context = circuits.get_mut(&cell.circuit_id)
            .ok_or_else(|| anyhow!("Circuit {} not found", cell.circuit_id))?;

        // 1. Extract Explicit Counter (Shield against Mix-Net reordering)
        if cell.data.len() < crate::onion::cell::COUNTER_SIZE + 16 {
            return Err(anyhow!("Relay cell too short for explicit counter"));
        }
        let counter = u32::from_be_bytes(cell.data[..crate::onion::cell::COUNTER_SIZE].try_into()?);
        let encrypted_payload = &cell.data[crate::onion::cell::COUNTER_SIZE..];

        // 2. Unwrap layer
        let decrypted_data = context.session.decrypt(encrypted_payload, Some(counter))?;
        
        if decrypted_data.len() < crate::onion::cell::RELAY_HEADER_SIZE {
            return Err(anyhow!("Invalid relay cell size after decryption"));
        }

        // 3. Determine if we deliver or forward
        // If the first byte is a valid command (1-10) and the rest looks like a padding/header, we are the exit.
        // In a real system, we'd use a Digest or recognized field.
        // For this demo, let's assume command < 20 means it's for us.
        let cmd = decrypted_data[0];
        
        if cmd > 0 && cmd < 20 {
            // Target hop logic
            let _payload = &decrypted_data[crate::onion::cell::RELAY_HEADER_SIZE..];

            match cmd {
                2 => { // DATA
                    println!("📦 DATA cell (Exit): Delivering to target...");
                    context.deliver_window -= 1;
                    
                    if context.deliver_window <= 70 {
                        context.deliver_window += 31;
                        println!("🔄 SENDME generated");
                    }
                    Ok(None)
                },
                4 => { // EXTEND
                    println!("🌐 EXTEND: Connecting to next hop...");
                    // Full size: 1019B (data) - 4B (counter) - 16B (tag) = 999B
                    let max_resp = crate::onion::cell::CELL_SIZE - crate::onion::cell::HEADER_SIZE - crate::onion::cell::COUNTER_SIZE - 16;
                    let mut resp_payload = vec![0u8; max_resp];
                    resp_payload[0] = 5; // RelayCommand::Extended
                    
                    let encrypted_resp = context.session.encrypt(&resp_payload)?;
                    
                    // Respond with explicit counter for the client
                    let mut final_resp_data = [0u8; crate::onion::cell::CELL_SIZE - crate::onion::cell::HEADER_SIZE];
                    final_resp_data[..crate::onion::cell::COUNTER_SIZE].copy_from_slice(&context.session.tx_counter().to_be_bytes());
                    final_resp_data[crate::onion::cell::COUNTER_SIZE..crate::onion::cell::COUNTER_SIZE + encrypted_resp.len()].copy_from_slice(&encrypted_resp);

                    let response = OnionCell::new(CellType::Relay, cell.circuit_id, &final_resp_data)?;
                    Ok(Some(response))
                },
                _ => Ok(None)
            }
        } else {
            // Intermediate hop logic: decrypted_data is the cell for the NEXT hop
            // Prepend it to a new OnionCell and send to Mix-Net
            let mut next_cell = cell.clone();
            // decrypted_data already contains [NextCounter, NextEncrypted...] because of wrap_relay_cell loop
            next_cell.data.fill(0);
            next_cell.data[..decrypted_data.len()].copy_from_slice(&decrypted_data);

            println!("🌀 Intermediate Hop: Forwarding unwrapped cell to Mix-Net Queue...");
            let _ = self.mix_tx.send(next_cell).await;
            Ok(None)
        }
    }
}
