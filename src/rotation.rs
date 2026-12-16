//! A hub's signed endorsement of its own new identity key, from `/info.rotation`
//! while the transition window is open.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

/// The old key signs the handover to the new one.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct HubKeyRotation {
    pub old_pubkey: String,
    pub new_pubkey: String,
    pub effective_at: u64,
    pub signature: String,
}

/// `"<old>:<new>:<effective_at>"`, UTF-8, no tag and no length prefixes. The
/// hub builds it inline (`rotate_hub_key`); no `wavvon-identity` helper or
/// shared vector exists for it yet.
pub fn rotation_signing_bytes(old_pubkey: &str, new_pubkey: &str, effective_at: u64) -> Vec<u8> {
    format!("{old_pubkey}:{new_pubkey}:{effective_at}").into_bytes()
}

impl HubKeyRotation {
    /// True when the endorsement really was signed by the key it says it is leaving.
    pub fn verify(&self) -> bool {
        if self.old_pubkey.is_empty()
            || self.new_pubkey.is_empty()
            || self.old_pubkey == self.new_pubkey
        {
            return false;
        }
        let key = hex::decode(&self.old_pubkey)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .and_then(|b| VerifyingKey::from_bytes(&b).ok());
        let sig = hex::decode(&self.signature)
            .ok()
            .and_then(|b| <[u8; 64]>::try_from(b).ok())
            .map(|b| Signature::from_bytes(&b));
        let (Some(key), Some(sig)) = (key, sig) else {
            return false;
        };
        key.verify_strict(
            &rotation_signing_bytes(&self.old_pubkey, &self.new_pubkey, self.effective_at),
            &sig,
        )
        .is_ok()
    }

    /// Whether this is the hub held under `known_pubkey` becoming
    /// `new_pubkey`. A valid endorsement between two keys never met proves
    /// nothing, so the old key must be the one already trusted.
    pub fn applies_to(&self, known_pubkey: &str) -> bool {
        self.old_pubkey == known_pubkey && self.verify()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn endorse(old: &SigningKey, new: &SigningKey, at: u64) -> HubKeyRotation {
        let (o, n) = (
            hex::encode(old.verifying_key().to_bytes()),
            hex::encode(new.verifying_key().to_bytes()),
        );
        let sig = old.sign(&rotation_signing_bytes(&o, &n, at));
        HubKeyRotation {
            old_pubkey: o,
            new_pubkey: n,
            effective_at: at,
            signature: hex::encode(sig.to_bytes()),
        }
    }

    #[test]
    fn signing_bytes_are_the_colon_string() {
        assert_eq!(rotation_signing_bytes("aa", "bb", 7), b"aa:bb:7");
    }

    #[test]
    fn a_genuine_endorsement_verifies_and_applies_only_to_the_old_key() {
        let (old, new) = (
            SigningKey::from_bytes(&[1; 32]),
            SigningKey::from_bytes(&[2; 32]),
        );
        let r = endorse(&old, &new, 100);
        assert!(r.verify());
        assert!(r.applies_to(&r.old_pubkey));
        assert!(!r.applies_to(&r.new_pubkey));
    }

    #[test]
    fn a_forged_or_altered_endorsement_is_refused() {
        let (old, new) = (
            SigningKey::from_bytes(&[1; 32]),
            SigningKey::from_bytes(&[2; 32]),
        );
        let mut r = endorse(&old, &new, 100);
        r.effective_at = 101;
        assert!(!r.verify());
        let stranger = SigningKey::from_bytes(&[9; 32]);
        let mut forged = endorse(&stranger, &new, 100);
        forged.old_pubkey = hex::encode(old.verifying_key().to_bytes());
        assert!(!forged.verify());
    }
}
