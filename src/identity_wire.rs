//! The signed identity envelopes and the checks on them. The signing bytes
//! are `wavvon-identity`'s and each is pinned by a vector in
//! `wire-vectors.json`; everything the controller signs is checked against
//! the identity's control chain, never against a key a hub hands over.

use ed25519_dalek::{Signer, SigningKey};
pub use wavvon_identity::{
    ControlChain, ControlRecord, PairingClaim, PairingComplete, PairingOffer, PairingStatus,
    RevocationEntry, SubkeyCert,
};

fn sign_hex(seed: &[u8; 32], message: &[u8]) -> String {
    hex::encode(SigningKey::from_bytes(seed).sign(message).to_bytes())
}

/// Whether a cert is signed by its era's controller and live at the head of `chain`.
pub fn verify_subkey_cert(cert: &SubkeyCert, chain: &ControlChain) -> bool {
    chain.verify_cert(cert).is_ok()
}

/// Whether a revocation is the head era's controller's.
pub fn verify_revocation(entry: &RevocationEntry, chain: &ControlChain) -> bool {
    chain.verify_revocation(entry).is_ok()
}

/// Whether an offer was signed by the head's controller, against that head.
/// The claiming device checks it before claiming: the offer arrives on the
/// screen the user is looking at, the only part the hub did not choose, and
/// the chain is self-certifying from the identity id in the code.
pub fn verify_pairing_offer(offer: &PairingOffer, chain: &ControlChain) -> bool {
    offer.identity_id == chain.identity_id()
        && offer.control_seq == chain.sequence()
        && chain.head_hash().is_ok_and(|h| h == offer.head_hash)
        && chain
            .verify_controller_signature(
                offer.control_seq,
                &offer.to_signing_bytes(),
                &offer.signature,
            )
            .is_ok()
}

/// A `PairingClaim` signed by the new device's own subkey, proving it holds
/// it (`pairing_claim` vector).
pub fn build_pairing_claim(
    subkey_seed: &[u8; 32],
    pairing_token: &str,
    subkey_pubkey: &str,
    device_label: &str,
) -> PairingClaim {
    let bytes = PairingClaim::signing_bytes(pairing_token, subkey_pubkey, device_label);
    PairingClaim {
        pairing_token: pairing_token.to_string(),
        subkey_pubkey: subkey_pubkey.to_string(),
        device_label: device_label.to_string(),
        proof: sign_hex(subkey_seed, &bytes),
    }
}

pub fn verify_pairing_claim(claim: &PairingClaim) -> bool {
    claim.verify().is_ok()
}
