//! Proof of work for a hub with a minimum security level: the nonce and level
//! `POST /auth/verify` takes as `security_nonce` and `security_level`.

pub use wavvon_identity::verify_security_level;

/// A claimed (nonce, level) pair for `/auth/verify`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecurityProof {
    pub nonce: u64,
    pub level: u32,
}

/// Searches for a nonce whose hash reaches `target_level` leading zero bits,
/// by the hub's own rule (`wavvon_identity`). `public_key_hex` is the key
/// `/auth/verify` presents, which for a paired device is the device key.
/// CPU-bound and unbounded: on an async runtime run it with
/// `tokio::task::spawn_blocking`. Level 0 needs no proof.
pub fn solve_security_level(public_key_hex: &str, target_level: u32) -> SecurityProof {
    if target_level == 0 {
        return SecurityProof { nonce: 0, level: 0 };
    }
    let (nonce, level) = wavvon_identity::compute_security_level(public_key_hex, 0, target_level);
    SecurityProof { nonce, level }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solved_nonce_verifies_for_that_key_only() {
        let proof = solve_security_level(&"ab".repeat(32), 8);
        assert!(proof.level >= 8);
        assert!(verify_security_level(&"ab".repeat(32), proof.nonce, 8));
        assert!(!verify_security_level(&"cd".repeat(32), proof.nonce, 20));
    }

    #[test]
    fn level_zero_is_free() {
        assert_eq!(
            solve_security_level("x", 0),
            SecurityProof { nonce: 0, level: 0 }
        );
    }
}
