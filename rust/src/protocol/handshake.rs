use snow::{Builder, HandshakeState};
use anyhow::{Result, anyhow};
use crate::crypto::identity::Identity;
use ed25519_dalek::{Signer, Verifier, Signature};

pub struct NoiseHandshake {
    state: HandshakeState,
}

impl NoiseHandshake {
    pub fn new_initiator(my_identity: &Identity, peer_x_public_key: Option<&[u8]>) -> Result<Self> {
        let builder = Builder::new("Noise_XX_25519_ChaChaPoly_SHA256".parse().unwrap());
        
        let priv_bytes = my_identity.x_static_secret.to_bytes();
        let mut builder = builder.local_private_key(&priv_bytes);
        
        if let Some(pk) = peer_x_public_key {
            builder = builder.remote_public_key(pk);
        }

        let state = builder.build_initiator()
            .map_err(|e| anyhow!("Failed to build Noise initiator: {:?}", e))?;
        
        Ok(Self { state })
    }

    pub fn new_responder(my_identity: &Identity) -> Result<Self> {
        let builder = Builder::new("Noise_XX_25519_ChaChaPoly_SHA256".parse().unwrap());
        
        let priv_bytes = my_identity.x_static_secret.to_bytes();
        let state = builder.local_private_key(&priv_bytes)
            .build_responder()
            .map_err(|e| anyhow!("Failed to build Noise responder: {:?}", e))?;
        
        Ok(Self { state })
    }

    pub fn write_message(&mut self, payload: &[u8], message: &mut [u8]) -> Result<usize> {
        self.state.write_message(payload, message)
            .map_err(|e| anyhow!("Noise write_message failed: {:?}", e))
    }

    pub fn read_message(&mut self, message: &[u8], payload: &mut [u8]) -> Result<usize> {
        self.state.read_message(message, payload)
            .map_err(|e| anyhow!("Noise read_message failed: {:?}", e))
    }

    pub fn is_finished(&self) -> bool {
        self.state.is_handshake_finished()
    }

    /// Sign the handshake transcript for mutual authentication
    pub fn sign_transcript(&self, my_identity: &Identity) -> Result<[u8; 64]> {
        let handshake_hash = self.state.get_handshake_hash();
        let signature = my_identity.ed_signing_key.sign(handshake_hash);
        Ok(signature.to_bytes())
    }

    /// Verify the peer's signature of the handshake transcript
    pub fn verify_peer_signature(&self, peer_ed_public_key: &[u8; 32], signature_bytes: &[u8; 64]) -> Result<()> {
        let handshake_hash = self.state.get_handshake_hash();
        let signature = Signature::from_bytes(signature_bytes);
        let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(peer_ed_public_key)
            .map_err(|e| anyhow!("Invalid peer public key: {}", e))?;
        
        verifying_key.verify(handshake_hash, &signature)
            .map_err(|_| anyhow!("Peer identity authentication failed (Signature mismatch)"))?;
        
        Ok(())
    }

    pub fn into_stateless_transport(self) -> Result<snow::StatelessTransportState> {
        self.state.into_stateless_transport_mode()
            .map_err(|e| anyhow!("Failed to transition to transport mode: {:?}", e))
    }
}
