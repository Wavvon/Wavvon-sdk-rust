//! ECIES wrap of a 32-byte secret for the holder of an Ed25519 key:
//! `eph_x25519_pub[32] || aes_gcm_nonce[12] || ciphertext+tag[48]`, hex. Pinned
//! by the `ecies_wrap` vector; the crypto is `wavvon-identity`'s.

use crate::error::{Error, Result};

fn crypto(e: impl std::fmt::Display) -> Error {
    Error::Crypto(e.to_string())
}

/// Wraps `secret` for the holder of `recipient_ed25519_pubkey` (hex).
pub fn wrap_blob_key(secret: &[u8; 32], recipient_ed25519_pubkey: &str) -> Result<String> {
    wavvon_identity::wrap_blob_key(secret, recipient_ed25519_pubkey).map_err(crypto)
}

/// [`wrap_blob_key`] with the ephemeral X25519 secret and the nonce supplied,
/// so a vector can pin the output. Reusing either value breaks the encryption:
/// everything else calls [`wrap_blob_key`].
pub fn wrap_blob_key_with(
    secret: &[u8; 32],
    recipient_ed25519_pubkey: &str,
    eph_secret: [u8; 32],
    nonce: [u8; 12],
) -> Result<String> {
    wavvon_identity::wrap_blob_key_with(secret, recipient_ed25519_pubkey, eph_secret, nonce)
        .map_err(crypto)
}

/// Unwraps what [`wrap_blob_key`] produced, with the recipient's Ed25519 seed.
/// Errors when it does not open.
pub fn unwrap_blob_key(wrapped_hex: &str, recipient_seed: &[u8; 32]) -> Result<[u8; 32]> {
    wavvon_identity::unwrap_blob_key(wrapped_hex, recipient_seed).map_err(crypto)
}

/// The paired device's side of `wrapped_dh_seed_hex`: the canonical identity's
/// X25519 DH scalar, ready for [`Identity::device`](crate::Identity::device).
pub fn unwrap_dh_scalar(wrapped_hex: &str, device_seed: &[u8; 32]) -> Result<[u8; 32]> {
    unwrap_blob_key(wrapped_hex, device_seed)
}
