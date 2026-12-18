//! The 24-word BIP39 recovery phrase of a 32-byte seed, the same wordlist and
//! entropy as the desktop's identity crate.

use bip39::{Language, Mnemonic};

use crate::error::{Error, Result};

/// A 32-byte seed as the 24-word recovery phrase.
pub fn seed_to_phrase(seed: &[u8; 32]) -> String {
    Mnemonic::from_entropy_in(Language::English, seed)
        .expect("32 bytes always make a valid mnemonic")
        .to_string()
}

/// A 24-word recovery phrase back to its 32-byte seed. Errors on a bad word,
/// a bad checksum or a phrase that is not 24 words.
pub fn phrase_to_seed(phrase: &str) -> Result<[u8; 32]> {
    let mnemonic = Mnemonic::parse_in(Language::English, phrase.trim())
        .map_err(|e| Error::Crypto(format!("recovery phrase: {e}")))?;
    mnemonic
        .to_entropy()
        .try_into()
        .map_err(|_| Error::Crypto("the phrase did not decode to a 32-byte seed".into()))
}

pub fn validate_phrase(phrase: &str) -> bool {
    phrase_to_seed(phrase).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_seed_round_trips_through_24_words() {
        let phrase = seed_to_phrase(&[0; 32]);
        assert_eq!(phrase.split_whitespace().count(), 24);
        assert!(phrase.starts_with("abandon abandon") && phrase.ends_with(" art"));
        assert_eq!(phrase_to_seed(&format!("  {phrase}\n")).unwrap(), [0; 32]);
        let seed = [0x5c; 32];
        assert_eq!(phrase_to_seed(&seed_to_phrase(&seed)).unwrap(), seed);
    }

    #[test]
    fn a_bad_checksum_a_bad_word_and_a_short_phrase_are_refused() {
        let phrase = seed_to_phrase(&[0; 32]);
        let bad_checksum = phrase.replace(" art", " abandon");
        assert!(!validate_phrase(&bad_checksum));
        assert!(!validate_phrase("not a valid recovery phrase"));
        let twelve = phrase.split(' ').take(12).collect::<Vec<_>>().join(" ");
        assert!(!validate_phrase(&twelve));
        assert!(validate_phrase(&phrase));
    }

    #[test]
    fn matches_the_identity_crates_phrase() {
        let phrase = seed_to_phrase(&[7; 32]);
        let id = wavvon_identity::Identity::from_recovery_phrase(&phrase).unwrap();
        assert_eq!(*id.secret_key_hex(), hex::encode([7u8; 32]));
    }
}
