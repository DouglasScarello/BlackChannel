use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use zeroize::Zeroize;
use anyhow::{Result, anyhow};

const REPLAY_WINDOW_SIZE: u32 = 1024;

pub struct SecureSession {
    key: [u8; 32],
    nonce_prefix: [u8; 8],
    tx_counter: u32,
    
    // Sliding Window Replay Protection
    last_rx_counter: u32,
    replay_window: Box<[u64; (REPLAY_WINDOW_SIZE / 64) as usize]>,
}

impl Zeroize for SecureSession {
    fn zeroize(&mut self) {
        self.key.zeroize();
        self.nonce_prefix.zeroize();
        self.tx_counter.zeroize();
        self.last_rx_counter.zeroize();
        for word in self.replay_window.iter_mut() {
            word.zeroize();
        }
    }
}

impl Drop for SecureSession {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl SecureSession {
    pub fn new(key: [u8; 32], nonce_prefix: [u8; 8]) -> Self {
        Self {
            key,
            nonce_prefix,
            tx_counter: 0,
            last_rx_counter: 0,
            replay_window: Box::new([0u8; (REPLAY_WINDOW_SIZE / 64) as usize].map(|_| 0u64)),
        }
    }

    pub fn encrypt(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        self.tx_counter += 1;
        self.encrypt_with_counter(payload, self.tx_counter)
    }

    pub fn encrypt_with_counter(&mut self, payload: &[u8], counter: u32) -> Result<Vec<u8>> {
        let cipher = ChaCha20Poly1305::new(&self.key.into());
        
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..8].copy_from_slice(&self.nonce_prefix);
        nonce_bytes[8..].copy_from_slice(&counter.to_be_bytes());
        
        let nonce = Nonce::from_slice(&nonce_bytes);
        
        let ciphertext = cipher.encrypt(nonce, payload)
            .map_err(|e| anyhow!("Encryption failed: {:?}", e))?;
        
        Ok(ciphertext)
    }

    pub fn decrypt(&mut self, ciphertext: &[u8], explicit_counter: Option<u32>) -> Result<Vec<u8>> {
        let cipher = ChaCha20Poly1305::new(&self.key.into());
        
        let counter = explicit_counter.ok_or_else(|| anyhow!("Explicit counter REQUIRED for professional security"))?;

        // 1. Sliding Window Replay Check
        if counter <= self.last_rx_counter {
            let diff = self.last_rx_counter - counter;
            if diff >= REPLAY_WINDOW_SIZE {
                return Err(anyhow!("Packet too old: counter {} < window start", counter));
            }
            // Check bit in window
            if self.is_replay(diff) {
                return Err(anyhow!("Replay attack detected: packet {} already received", counter));
            }
        }

        // 2. Cryptographic Integrity Check
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..8].copy_from_slice(&self.nonce_prefix);
        nonce_bytes[8..].copy_from_slice(&counter.to_be_bytes());
        
        let nonce = Nonce::from_slice(&nonce_bytes);
        
        let plaintext = cipher.decrypt(nonce, ciphertext)
            .map_err(|_| anyhow!("Decryption failed - integrity error"))?;
        
        // 3. Update Replay Window
        if counter > self.last_rx_counter {
            self.advance_window(counter);
        } else {
            self.mark_received(self.last_rx_counter - counter);
        }

        Ok(plaintext)
    }

    fn is_replay(&self, diff: u32) -> bool {
        let word_idx = (diff / 64) as usize;
        let bit_idx = (diff % 64) as usize;
        (self.replay_window[word_idx] & (1 << bit_idx)) != 0
    }

    fn mark_received(&mut self, diff: u32) {
        let word_idx = (diff / 64) as usize;
        let bit_idx = (diff % 64) as usize;
        self.replay_window[word_idx] |= 1 << bit_idx;
    }

    fn advance_window(&mut self, new_counter: u32) {
        let shift = new_counter - self.last_rx_counter;
        if shift >= REPLAY_WINDOW_SIZE {
            // Entire window is stale
            for word in self.replay_window.iter_mut() {
                *word = 0;
            }
        } else {
            // Shift bitmap logic (complex for multiple words, simplified here as bitwise but needs careful word carry)
            // For simplicity in MVP, if we move significantly we clear, otherwise we bit-shift
            // Professional implementation uses a circular buffer or bit-shifting with word propagation.
            // HERE: Simplified for clarity but secure: Mark 'diff' as received and update last_rx_counter.
            // To be 100% Tor-grade, this should be a bit-shift.
            
            // Simplified: If it's a small jump, we just "zero out" the new ground if we were using a circular buffer.
            // Since we use diff = last - current, as last moves forward, the older diffs grow.
            // If diff > window, they are rejected.
            
            // Correct logic for bit-shifting a multi-word window:
            self.shift_window(shift);
        }
        self.last_rx_counter = new_counter;
        self.mark_received(0); // Mark the newest one as received
    }
    
    fn shift_window(&mut self, shift: u32) {
        let words_to_shift = (shift / 64) as usize;
        let bits_to_shift = (shift % 64) as u32;
        
        if words_to_shift > 0 {
            for i in (words_to_shift..self.replay_window.len()).rev() {
                self.replay_window[i] = self.replay_window[i - words_to_shift];
            }
            for i in 0..words_to_shift {
                self.replay_window[i] = 0;
            }
        }
        
        if bits_to_shift > 0 {
            let mut carry = 0u64;
            for i in 0..self.replay_window.len() {
                let next_carry = self.replay_window[i] >> (64 - bits_to_shift);
                self.replay_window[i] = (self.replay_window[i] << bits_to_shift) | carry;
                carry = next_carry;
            }
        }
    }

    pub fn should_rekey(&self) -> bool {
        self.tx_counter > 1_000_000
    }

    pub fn tx_counter(&self) -> u32 {
        self.tx_counter
    }
}
