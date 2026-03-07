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

        // 1. Unwrap layer
        context.rx_counter += 1;
        let data = context.session.decrypt(&cell.data, Some(context.rx_counter))?;
        
        if data.len() < crate::onion::cell::RELAY_HEADER_SIZE {
            return Err(anyhow!("Invalid relay cell size"));
        }

        let cmd = data[0];
        let _payload = &data[crate::onion::cell::RELAY_HEADER_SIZE..];

        match cmd {
            2 => { // DATA
                println!("📦 DATA cell received. Windows: D={} P={}", context.deliver_window, context.package_window);
                context.deliver_window -= 1;
                
                // Se o nível de anonimato v10.0 estiver ativo, enviamos para o Mix-Net Queue
                let _ = self.mix_tx.send(cell.clone()).await;
                
                // If window reaches threshold (e.g. 70), send back a SENDME
                if context.deliver_window <= 70 {
                    context.deliver_window += 31; // Tor-style increment
                    println!("🔄 SENDME: Incrementing deliver window to {}", context.deliver_window);
                }
                
                Ok(None)
            },
            4 => { // EXTEND
                println!("🌐 EXTEND: Connecting to next hop specified in payload...");
                
                // Construct EXTENDED payload: [Command, StreamID, ...]
                let mut resp_payload = vec![0u8; crate::onion::cell::CELL_SIZE - crate::onion::cell::HEADER_SIZE - 16];
                resp_payload[0] = 5; // RelayCommand::Extended
                
                // Encrypt response for the client (using self-encryption for the hop)
                let encrypted_resp = context.session.encrypt(&resp_payload)?;
                let response = OnionCell::new(CellType::Relay, cell.circuit_id, &encrypted_resp)?;
                Ok(Some(response))
            },
            6 => { // SENDME
                println!("🔄 SENDME received. Window before: {}", context.package_window);
                context.package_window += 31; // Increment sending window
                Ok(None)
            },
            _ => {
                println!("❓ Unknown relay command: {}", cmd);
                Ok(None)
            }
        }
    }
}
