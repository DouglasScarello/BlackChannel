use anyhow::{Result, anyhow};
use zeroize::Zeroize;

#[derive(Copy, Clone, Debug, Zeroize)]
pub enum CellType {
    Padding = 0,
    Create = 1,
    Created = 2,
    Extend = 3,
    Extended = 4,
    Relay = 5,
    Destroy = 6,
}

#[derive(Copy, Clone, Debug, Zeroize)]
pub enum RelayCommand {
    Begin = 1,
    Data = 2,
    End = 3,
    Extend = 4,
    Extended = 5,
    Truncate = 6,
    Truncated = 7,
    Drop = 8,
    Resolve = 9,
    Resolved = 10,
}

pub const CELL_SIZE: usize = 1024;
pub const HEADER_SIZE: usize = 5; // 1B Type + 4B CircuitID
pub const COUNTER_SIZE: usize = 4; // Explicit 32-bit counter for Mix-Net reordering
pub const RELAY_HEADER_SIZE: usize = 3; // 1B Command + 2B StreamID

#[derive(Zeroize, Clone)]
pub struct OnionCell {
    pub cell_type: CellType,
    pub circuit_id: u32,
    pub data: [u8; CELL_SIZE - HEADER_SIZE],
}

impl Drop for OnionCell {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl OnionCell {
    pub fn new(cell_type: CellType, circuit_id: u32, payload: &[u8]) -> Result<Self> {
        let max_payload = CELL_SIZE - HEADER_SIZE;
        if payload.len() > max_payload {
            return Err(anyhow!("Payload too large for cell: {} > {}", payload.len(), max_payload));
        }
        
        let mut data = [0u8; CELL_SIZE - HEADER_SIZE];
        data[..payload.len()].copy_from_slice(payload);
        
        Ok(Self { cell_type, circuit_id, data })
    }

    pub fn to_bytes(&self) -> [u8; CELL_SIZE] {
        let mut bytes = [0u8; CELL_SIZE];
        bytes[0] = self.cell_type as u8;
        bytes[1..5].copy_from_slice(&self.circuit_id.to_be_bytes());
        bytes[5..].copy_from_slice(&self.data);
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != CELL_SIZE {
            return Err(anyhow!("Invalid cell size: expected {}, got {}", CELL_SIZE, bytes.len()));
        }

        let cell_type = match bytes[0] {
            0 => CellType::Padding,
            1 => CellType::Create,
            2 => CellType::Created,
            3 => CellType::Extend,
            4 => CellType::Extended,
            5 => CellType::Relay,
            6 => CellType::Destroy,
            _ => return Err(anyhow!("Invalid cell type: {}", bytes[0])),
        };

        let circuit_id = u32::from_be_bytes(bytes[1..5].try_into()?);
        let mut data = [0u8; CELL_SIZE - HEADER_SIZE];
        data.copy_from_slice(&bytes[5..]);

        Ok(Self { cell_type, circuit_id, data })
    }
}
