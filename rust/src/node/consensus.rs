use serde::{Serialize, Deserialize};
use anyhow::Result;
use ed25519_dalek::{SigningKey, Signer, Verifier, Signature, VerifyingKey};

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ConsensusNode {
    pub addr: String,
    pub x_pub: Vec<u8>,
    pub ed_pub: Vec<u8>,
    pub flags: Vec<NodeFlag>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum NodeFlag {
    Guard,
    Stable,
    Fast,
    Exit,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct NetworkConsensus {
    pub epoch: u64, // Monotonic sequence to prevent old-re-submission
    pub valid_after: u64,
    pub fresh_until: u64,
    pub valid_until: u64,
    pub nodes: Vec<ConsensusNode>,
    pub signatures: Vec<AuthoritySignature>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AuthoritySignature {
    pub authority_id: Vec<u8>, // Public Ed25519 key
    pub signature: Vec<u8>,
}

impl NetworkConsensus {
    /// Create a deterministic representation of the consensus body for signing (Canonicalization)
    fn signing_body(&self) -> Result<Vec<u8>> {
        let mut consensus_copy = self.clone();
        consensus_copy.signatures.clear();
        
        // Canonicalization: Sort nodes by address/identity to ensure deterministic JSON
        consensus_copy.nodes.sort_by(|a, b| a.addr.cmp(&b.addr));
        
        Ok(serde_json::to_vec(&consensus_copy)?)
    }

    pub fn sign(&mut self, my_signing_key: &SigningKey) -> Result<()> {
        let body = self.signing_body()?;
        let signature = my_signing_key.sign(&body);
        
        self.signatures.push(AuthoritySignature {
            authority_id: my_signing_key.verifying_key().to_bytes().to_vec(),
            signature: signature.to_bytes().to_vec(),
        });
        
        // Canonicalization: Sort signatures by authority_id to ensure deterministic verification
        self.signatures.sort_by(|a, b| a.authority_id.cmp(&b.authority_id));
        
        Ok(())
    }

    pub fn verify(&self, trusted_authorities: &[Vec<u8>], quorum: usize, now: u64) -> Result<()> {
        if now < self.valid_after || now > self.valid_until {
            return Err(anyhow::anyhow!("Consensus is expired or not yet valid"));
        }

        let body = self.signing_body()?;
        let mut valid_sigs = 0;
        
        for sig_entry in &self.signatures {
            if trusted_authorities.contains(&sig_entry.authority_id) {
                let pub_key_bytes: [u8; 32] = sig_entry.authority_id.clone().try_into()
                    .map_err(|_| anyhow::anyhow!("Invalid authority ID length"))?;
                let signature_bytes: [u8; 64] = sig_entry.signature.clone().try_into()
                    .map_err(|_| anyhow::anyhow!("Invalid signature length"))?;
                
                let verifying_key = VerifyingKey::from_bytes(&pub_key_bytes)?;
                let signature = Signature::from_bytes(&signature_bytes);
                
                if verifying_key.verify(&body, &signature).is_ok() {
                    valid_sigs += 1;
                }
            }
        }

        if valid_sigs < quorum {
            return Err(anyhow::anyhow!("Quorum not reached: {}/{}", valid_sigs, quorum));
        }

        Ok(())
    }
}
