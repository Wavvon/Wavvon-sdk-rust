//! The master key a single-device identity derives, and the secrets hanging
//! off it (the DM DH scalar, the prefs blob key).

use ed25519_dalek::SigningKey;

use crate::error::{Error, Result};

const PREFS_BLOB_KEY_INFO: &[u8] = b"wavvon/prefs-blob-key/v1";

/// The master signing seed of an identity: HKDF-SHA256 over the 32 bytes
/// behind the single-device identity (its subkey 0), info `wavvon/master/v1`.
/// The master is a different key from the one an older hub knows. Pinned by the
/// `master_from_entropy` vector.
pub fn master_seed_from_entropy(entropy: &[u8; 32]) -> Result<[u8; 32]> {
    let master = wavvon_identity::MasterIdentity::derive_from_entropy(entropy)
        .map_err(|e| Error::Crypto(e.to_string()))?;
    Ok(*master.secret_seed())
}

/// The master's Ed25519 public key, lowercase hex.
pub fn master_public_key(entropy: &[u8; 32]) -> Result<String> {
    Ok(public_key_of(&master_seed_from_entropy(entropy)?))
}

/// The Ed25519 public key (hex) of a signing seed.
pub fn public_key_of(seed: &[u8; 32]) -> String {
    hex::encode(SigningKey::from_bytes(seed).verifying_key().to_bytes())
}

/// HKDF-SHA256 with no salt (an all-zero one of the hash length) and a single
/// 32-byte output block.
pub(crate) fn hkdf_sha256_32(ikm: &[u8], info: &[u8]) -> [u8; 32] {
    const HMAC_OK: &str = "HMAC-SHA256 takes a key of any length";
    let prk = wavvon_identity::webhook_hmac_sha256(&[0u8; 32], ikm).expect(HMAC_OK);
    let mut block = info.to_vec();
    block.push(1);
    wavvon_identity::webhook_hmac_sha256(&prk, &block).expect(HMAC_OK)
}

/// The AES-256-GCM key the hub-synced prefs blob is encrypted under, from the
/// master signing seed: HKDF-SHA256 (no salt, info `wavvon/prefs-blob-key/v1`).
/// A home hub only ever holds ciphertext.
pub fn derive_prefs_blob_key(master_seed: &[u8; 32]) -> [u8; 32] {
    hkdf_sha256_32(master_seed, PREFS_BLOB_KEY_INFO)
}
