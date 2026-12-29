use crate::error::AuthError;

pub use wavvon_identity::{SubkeyCert, AUTH_CHALLENGE_SCHEME};

/// The scheme a current hub or farm names: the answer is bound to its key.
pub const BOUND_AUTH_CHALLENGE_SCHEME: &str = "tagged-v2";

/// The length of a challenge a Wavvon server issues; nothing else is signed.
pub const AUTH_CHALLENGE_LEN: usize = 32;

pub use crate::identity::Identity;

/// The bytes signed for a challenge. `tagged-v2` binds the answer to the
/// server signed in to, so a hostile hub cannot relay another server's
/// challenge and sign in there with the answer (Wavvon-server#294);
/// `tagged-v1` is still answered for older hubs. A missing or unknown scheme
/// is refused, never signed raw, so the SDK cannot be used as a signing oracle
/// for arbitrary bytes.
pub fn challenge_signing_bytes(
    challenge: &[u8],
    scheme: Option<&str>,
    server_pubkey: &str,
) -> Result<Vec<u8>, AuthError> {
    let bound = match scheme {
        Some(BOUND_AUTH_CHALLENGE_SCHEME) => true,
        Some(AUTH_CHALLENGE_SCHEME) => false,
        other => return Err(AuthError::UnknownScheme(other.map(str::to_string))),
    };
    if challenge.len() != AUTH_CHALLENGE_LEN {
        return Err(AuthError::BadChallengeLength(challenge.len()));
    }
    let bytes = if bound {
        wavvon_identity::bound_auth_challenge_signing_bytes(server_pubkey, challenge)
    } else {
        wavvon_identity::auth_challenge_signing_bytes(challenge)
    };
    bytes.map_err(|_| AuthError::BadChallengeLength(challenge.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tagged_scheme_prefixes() {
        let b = challenge_signing_bytes(&[3; 32], Some("tagged-v1"), "ab").unwrap();
        assert_eq!(
            b,
            [b"wavvon/auth-challenge/v1\0".as_slice(), &[3; 32]].concat()
        );
    }

    #[test]
    fn bound_scheme_names_the_server() {
        let b = challenge_signing_bytes(&[3; 32], Some("tagged-v2"), "ab").unwrap();
        assert_eq!(
            b,
            [
                b"wavvon/auth-challenge/v2\0".as_slice(),
                &[2, 0, 0, 0],
                b"ab",
                &[3; 32]
            ]
            .concat()
        );
    }

    #[test]
    fn challenge_must_be_32_bytes() {
        for scheme in ["tagged-v1", "tagged-v2"] {
            assert_eq!(
                challenge_signing_bytes(&[3; 31], Some(scheme), "ab"),
                Err(AuthError::BadChallengeLength(31))
            );
        }
    }

    #[test]
    fn missing_scheme_is_refused_not_raw() {
        assert_eq!(
            challenge_signing_bytes(&[7; 32], None, "ab"),
            Err(AuthError::UnknownScheme(None))
        );
    }

    #[test]
    fn unknown_scheme_is_an_error_not_raw() {
        assert_eq!(
            challenge_signing_bytes(&[7; 32], Some("tagged-v3"), "ab"),
            Err(AuthError::UnknownScheme(Some("tagged-v3".into())))
        );
    }

    #[test]
    fn challenge_must_be_hex() {
        let id = Identity::from_seed([1; 32]);
        assert_eq!(
            id.sign_challenge("zz", Some(AUTH_CHALLENGE_SCHEME), "ab"),
            Err(AuthError::ChallengeNotHex)
        );
    }

    #[test]
    fn seed_validation() {
        assert!(Identity::from_seed_hex("00").is_err());
        assert!(Identity::from_seed_hex(&"ab".repeat(32)).is_ok());
    }
}
