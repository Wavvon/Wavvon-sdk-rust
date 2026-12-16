//! Builders and checks for the signed identity envelopes: device certs,
//! revocations, pairing offers and claims, recovery proofs. The signing bytes
//! are `wavvon-identity`'s and each is pinned by a vector in
//! `wire-vectors.json`.

use ed25519_dalek::{Signer, SigningKey};
pub use wavvon_identity::{
    PairingClaim, PairingComplete, PairingOffer, PairingStatus, RevocationEntry, SubkeyCert,
};

use crate::master::public_key_of;

fn sign_hex(seed: &[u8; 32], message: &[u8]) -> String {
    hex::encode(SigningKey::from_bytes(seed).sign(message).to_bytes())
}

/// What a master-signed device cert names.
#[derive(Clone, Debug, Default)]
pub struct SubkeyCertSpec {
    pub subkey_pubkey: String,
    /// Empty stays empty: a client words an unnamed device itself, at render time.
    pub device_label: String,
    pub issued_at: u64,
    pub not_after: Option<u64>,
    pub fallback_hubs: Vec<String>,
}

/// A master-signed `SubkeyCert` naming a device's key (`subkey_cert` vector).
/// `master_seed` comes from [`master_seed_from_entropy`](crate::master::master_seed_from_entropy);
/// the master pubkey is derived from it.
pub fn build_subkey_cert(master_seed: &[u8; 32], spec: SubkeyCertSpec) -> SubkeyCert {
    let master_pubkey = public_key_of(master_seed);
    let bytes = SubkeyCert::signing_bytes(
        &master_pubkey,
        &spec.subkey_pubkey,
        &spec.device_label,
        spec.issued_at,
        spec.not_after,
        &spec.fallback_hubs,
    );
    SubkeyCert {
        master_pubkey,
        subkey_pubkey: spec.subkey_pubkey,
        device_label: spec.device_label,
        issued_at: spec.issued_at,
        not_after: spec.not_after,
        fallback_hubs: spec.fallback_hubs,
        signature: sign_hex(master_seed, &bytes),
    }
}

pub fn verify_subkey_cert(cert: &SubkeyCert) -> bool {
    cert.verify().is_ok()
}

/// A master-signed revocation of a device subkey (`revocation` vector).
pub fn build_revocation(
    master_seed: &[u8; 32],
    subkey_pubkey: &str,
    revoked_at: u64,
) -> RevocationEntry {
    let master_pubkey = public_key_of(master_seed);
    let bytes = RevocationEntry::signing_bytes(&master_pubkey, subkey_pubkey, revoked_at);
    RevocationEntry {
        master_pubkey,
        subkey_pubkey: subkey_pubkey.to_string(),
        revoked_at,
        signature: sign_hex(master_seed, &bytes),
    }
}

pub fn verify_revocation(entry: &RevocationEntry) -> bool {
    entry.verify().is_ok()
}

/// A master-signed `PairingOffer`, made by the existing device
/// (`pairing_offer` vector).
pub fn build_pairing_offer(
    master_seed: &[u8; 32],
    home_hubs: Vec<String>,
    pairing_token: &str,
    issued_at: u64,
    expires_at: u64,
) -> PairingOffer {
    let master_pubkey = public_key_of(master_seed);
    let bytes = PairingOffer::signing_bytes(
        &master_pubkey,
        &home_hubs,
        pairing_token,
        issued_at,
        expires_at,
    );
    PairingOffer {
        master_pubkey,
        home_hubs,
        pairing_token: pairing_token.to_string(),
        issued_at,
        expires_at,
        signature: sign_hex(master_seed, &bytes),
    }
}

/// Whether an offer's master signature verifies. The claiming device checks it
/// before claiming: the offer arrives on the screen the user is looking at, the
/// only place the master pubkey comes from that the hub did not choose.
pub fn verify_pairing_offer(offer: &PairingOffer) -> bool {
    offer.verify().is_ok()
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

/// What the requester's new key signs for `POST /recovery/rotate-key`
/// (`recovery_request` vector). Returns hex. `new_key_seed` is the seed of the
/// identity the hub knows this account by, not a derived master.
pub fn sign_recovery_request(
    new_key_seed: &[u8; 32],
    hub_pubkey: &str,
    old_pubkey: &str,
    new_pubkey: &str,
) -> String {
    sign_hex(
        new_key_seed,
        &wavvon_identity::recovery_request_signing_bytes(hub_pubkey, old_pubkey, new_pubkey),
    )
}

/// A contact's attestation (`recovery_attestation` vector). Sign with the
/// roster key the hub knows the contact by, never a derived master. Returns hex.
pub fn sign_recovery_attestation(
    contact_seed: &[u8; 32],
    hub_pubkey: &str,
    old_pubkey: &str,
    new_pubkey: &str,
    request_nonce: &str,
) -> String {
    sign_hex(
        contact_seed,
        &wavvon_identity::recovery_attestation_signing_bytes(
            hub_pubkey,
            old_pubkey,
            new_pubkey,
            request_nonce,
        ),
    )
}
