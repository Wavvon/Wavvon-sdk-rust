use ed25519_dalek::{Signer, SigningKey};

use crate::error::AuthError;

pub use wavvon_identity::{SubkeyCert, AUTH_CHALLENGE_SCHEME};

/// The scheme a current hub or farm names: the answer is bound to its key.
pub const BOUND_AUTH_CHALLENGE_SCHEME: &str = "tagged-v2";

/// The length of a challenge a Wavvon server issues; nothing else is signed.
pub const AUTH_CHALLENGE_LEN: usize = 32;

/// The program's keypair. The seed stays in this process: nothing here sends
/// it anywhere.
pub struct Identity {
    key: SigningKey,
    cert: Option<SubkeyCert>,
    dh_scalar: Option<[u8; 32]>,
}

impl Identity {
    /// Another handle on the same keys, for a second session of the same
    /// program (an alliance visitor session). The seed stays in this process.
    #[cfg(feature = "voice")]
    pub(crate) fn duplicate(&self) -> Self {
        Self {
            key: self.key.clone(),
            cert: self.cert.clone(),
            dh_scalar: self.dh_scalar,
        }
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            key: SigningKey::from_bytes(&seed),
            cert: None,
            dh_scalar: None,
        }
    }

    /// An identity for a paired device: signs with the device subkey `seed`
    /// and presents `cert` (signed by the master) at every login, so the hub
    /// resolves the key to the canonical identity. The cert must name this
    /// seed's key and carry a valid master signature; anything else is
    /// refused here rather than left for the hub to turn into a different
    /// user.
    ///
    /// `dh_scalar` is the X25519 secret a paired device holds in place of one
    /// derived from its own seed: the master's, which pairing hands over.
    /// `None` falls back to the scalar derived from `seed`, which is a valid
    /// key for the device but not the canonical identity's. Voice refuses an
    /// override ([`AuthError::VoiceNeedsSeedDhKey`]): its key wrapping takes
    /// the Ed25519 seed.
    pub fn device(
        seed: [u8; 32],
        cert: SubkeyCert,
        dh_scalar: Option<[u8; 32]>,
    ) -> Result<Self, AuthError> {
        let mut id = Self::from_seed(seed);
        if cert.subkey_pubkey != id.public_key_hex() {
            return Err(AuthError::CertNotForThisKey);
        }
        cert.verify().map_err(|_| AuthError::CertSignatureInvalid)?;
        id.cert = Some(cert);
        id.dh_scalar = dh_scalar;
        Ok(id)
    }

    /// The cert a paired device presents; `None` for a plain seed identity.
    pub fn subkey_cert(&self) -> Option<&SubkeyCert> {
        self.cert.as_ref()
    }

    /// The master a paired device belongs to, else this key itself: who a
    /// certification is issued to.
    pub fn master_public_key_hex(&self) -> String {
        self.cert
            .as_ref()
            .map_or_else(|| self.public_key_hex(), |c| c.master_pubkey.clone())
    }

    #[cfg(feature = "voice")]
    pub(crate) fn has_dh_override(&self) -> bool {
        self.dh_scalar.is_some()
    }

    pub fn from_seed_hex(seed_hex: &str) -> Result<Self, AuthError> {
        let bytes = hex::decode(seed_hex.trim()).map_err(|_| AuthError::BadSeed)?;
        let seed: [u8; 32] = bytes.try_into().map_err(|_| AuthError::BadSeed)?;
        Ok(Self::from_seed(seed))
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.key.verifying_key().to_bytes())
    }

    /// The Ed25519 seed, for wavvon-identity calls that take it. Crate-private:
    /// the seed never leaves the process.
    pub(crate) fn seed(&self) -> [u8; 32] {
        self.key.to_bytes()
    }

    /// Raw Ed25519 signature over `message`.
    pub(crate) fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.key.sign(message).to_bytes()
    }

    /// Hex Ed25519 signature over `message`.
    pub(crate) fn sign_hex(&self, message: &[u8]) -> String {
        hex::encode(self.key.sign(message).to_bytes())
    }

    /// The DH override if there is one, else the X25519 scalar derived from the
    /// seed: SHA-512(seed)[0..32], clamped (vector `master_dh_pubkey`).
    pub(crate) fn dh_secret(&self) -> [u8; 32] {
        if let Some(scalar) = self.dh_scalar {
            return scalar;
        }
        crate::master::dh_scalar_from_seed(&self.seed())
    }

    /// The X25519 public key peers wrap voice keys and DMs to.
    pub fn dh_public_key_hex(&self) -> String {
        hex::encode(x25519_dalek::x25519(
            self.dh_secret(),
            x25519_dalek::X25519_BASEPOINT_BYTES,
        ))
    }

    /// Answers `POST /auth/challenge`: returns the hex signature for
    /// `POST /auth/verify`. `server_pubkey` is the key the server's own
    /// `GET /info` presented, never one from the challenge response.
    pub fn sign_challenge(
        &self,
        challenge_hex: &str,
        scheme: Option<&str>,
        server_pubkey: &str,
    ) -> Result<String, AuthError> {
        let challenge = hex::decode(challenge_hex).map_err(|_| AuthError::ChallengeNotHex)?;
        let bytes = challenge_signing_bytes(&challenge, scheme, server_pubkey)?;
        Ok(hex::encode(self.key.sign(&bytes).to_bytes()))
    }
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Identity({})", self.public_key_hex())
    }
}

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
