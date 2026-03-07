use ed25519_dalek::{SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey};
use x25519_dalek::{StaticSecret as XStaticSecret, PublicKey as XPublicKey};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use anyhow::{Result, Context};
use std::os::unix::fs::PermissionsExt;
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce
};
use argon2::{
    Argon2, Params
};

pub const IDENTITY_DIR: &str = "identity";
pub const ENC_PRIVATE_KEY_FILE: &str = "identity.key.enc";
pub const PUBLIC_KEY_FILE: &str = "public.key";

pub struct Identity {
    pub ed_signing_key: EdSigningKey,
    pub ed_verifying_key: EdVerifyingKey,
    pub x_static_secret: XStaticSecret,
    pub x_public_key: XPublicKey,
}

impl Drop for Identity {
    fn drop(&mut self) {
        // Secrets are zeroized by their respective crates on drop
    }
}

/// Gera uma nova identidade (Ed25519 + X25519) e a salva criptografada
pub fn generate_identity(passphrase: &str) -> Result<String> {
    if !Path::new(IDENTITY_DIR).exists() {
        fs::create_dir_all(IDENTITY_DIR).context("Failed to create identity directory")?;
        fs::set_permissions(IDENTITY_DIR, fs::Permissions::from_mode(0o700))?;
    }

    let mut csprng = OsRng;
    
    // Ed25519 for Long-term ID and Signatures
    let ed_signing_key = EdSigningKey::generate(&mut csprng);
    let ed_verifying_key = EdVerifyingKey::from(&ed_signing_key);
    
    // X25519 for Noise Handshake / Key Exchange
    let x_static_secret = XStaticSecret::random_from_rng(&mut csprng);
    let x_public_key = XPublicKey::from(&x_static_secret);

    let identity = Identity {
        ed_signing_key,
        ed_verifying_key,
        x_static_secret,
        x_public_key,
    };

    save_identity_encrypted(&identity, passphrase)?;

    Ok(derive_user_id(&identity.ed_verifying_key))
}

fn derive_storage_key(passphrase: &str, salt: &[u8]) -> Result<[u8; 32]> {
    let params = Params::new(256 * 1024, 3, 4, Some(32))
        .map_err(|e| anyhow::anyhow!("Invalid Argon2 params: {}", e))?;
    
    let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    
    let mut output_key = [0u8; 32];
    argon2.hash_password_into(passphrase.as_bytes(), salt, &mut output_key)
        .map_err(|e| anyhow::anyhow!("Argon2 hashing failed: {}", e))?;
    
    Ok(output_key)
}

pub fn save_identity_encrypted(identity: &Identity, passphrase: &str) -> Result<()> {
    let priv_path = Path::new(IDENTITY_DIR).join(ENC_PRIVATE_KEY_FILE);
    let pub_path = Path::new(IDENTITY_DIR).join(PUBLIC_KEY_FILE);

    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let storage_key = derive_storage_key(passphrase, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&storage_key)?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    // Concatenar Ed25519 (32B) + X25519 (32B) secrets
    let mut secrets = [0u8; 64];
    secrets[0..32].copy_from_slice(identity.ed_signing_key.to_bytes().as_ref());
    secrets[32..64].copy_from_slice(identity.x_static_secret.to_bytes().as_ref());

    let ciphertext = cipher.encrypt(nonce, secrets.as_ref())
        .map_err(|e| anyhow::anyhow!("AES-GCM encryption failed: {:?}", e))?;

    let mut final_data = Vec::with_capacity(16 + 12 + ciphertext.len());
    final_data.extend_from_slice(&salt);
    final_data.extend_from_slice(&nonce_bytes);
    final_data.extend_from_slice(&ciphertext);

    fs::write(&priv_path, final_data)?;
    fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o600))?;

    // Salvar chaves públicas (Ed25519 32B + X25519 32B)
    let mut pub_keys = [0u8; 64];
    pub_keys[0..32].copy_from_slice(identity.ed_verifying_key.as_bytes());
    pub_keys[32..64].copy_from_slice(identity.x_public_key.as_bytes());
    
    fs::write(&pub_path, pub_keys)?;
    fs::set_permissions(&pub_path, fs::Permissions::from_mode(0o644))?;

    Ok(())
}

pub fn load_identity(passphrase: &str) -> Result<Identity> {
    let priv_path = Path::new(IDENTITY_DIR).join(ENC_PRIVATE_KEY_FILE);

    if !priv_path.exists() {
        return Err(anyhow::anyhow!("Encrypted identity file not found."));
    }

    let data = fs::read(priv_path)?;
    if data.len() < 16 + 12 + 64 {
        return Err(anyhow::anyhow!("Invalid encrypted identity file format."));
    }

    let salt = &data[0..16];
    let nonce_bytes = &data[16..28];
    let ciphertext = &data[28..];

    let storage_key = derive_storage_key(passphrase, salt)?;
    let cipher = Aes256Gcm::new_from_slice(&storage_key)?;
    let nonce = Nonce::from_slice(nonce_bytes);

    let decrypted_bytes = cipher.decrypt(nonce, ciphertext)
        .map_err(|_| anyhow::anyhow!("Decryption failed. Incorrect passphrase?"))?;
    
    if decrypted_bytes.len() != 64 {
        return Err(anyhow::anyhow!("Invalid decrypted data size"));
    }

    let ed_signing_key = EdSigningKey::from_bytes(decrypted_bytes[0..32].try_into()?);
    let ed_verifying_key = EdVerifyingKey::from(&ed_signing_key);
    
    let x_static_secret = XStaticSecret::from(*<&[u8; 32]>::try_from(&decrypted_bytes[32..64])?);
    let x_public_key = XPublicKey::from(&x_static_secret);

    Ok(Identity {
        ed_signing_key,
        ed_verifying_key,
        x_static_secret,
        x_public_key,
    })
}

pub fn derive_user_id(public_key: &EdVerifyingKey) -> String {
    let mut hasher = Sha256::new();
    hasher.update(public_key.to_bytes());
    hex::encode(hasher.finalize())
}
