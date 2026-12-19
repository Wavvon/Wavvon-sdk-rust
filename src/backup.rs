//! The cross-platform identity backup (`.wavvon-backup`): one account per
//! file, Argon2id then AES-256-GCM. The envelope is the desktop's `backup.rs`
//! byte for byte; `tests/identity_flow.rs` pins the shared vector.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use rand::RngExt;
use serde::{Deserialize, Serialize};

use crate::error::{BackupError, Error, Result};

pub const BACKUP_FILE_EXTENSION: &str = ".wavvon-backup";

pub const BACKUP_KDF_PARAMS: KdfParams = KdfParams {
    m: 65536,
    t: 3,
    p: 1,
};

/// Bounds on what a file may ask the KDF for: a hostile envelope must not be
/// able to make the opener allocate gigabytes.
const MAX_M: u32 = 1 << 20;
const MAX_T: u32 = 16;
const MAX_P: u32 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub m: u32,
    pub t: u32,
    pub p: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupAccount {
    pub label: String,
    /// The identity id.
    pub identity_id: String,
    /// The home hubs the user chose, by URL: where a recovery starts. Under
    /// identity control the file restores no key.
    pub home_hubs: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupEnvelope {
    pub version: u32,
    pub kdf: String,
    pub kdf_params: KdfParams,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

impl BackupEnvelope {
    /// The text of a `.wavvon-backup` file (pretty JSON, as the desktop writes it).
    pub fn to_file_text(&self) -> String {
        serde_json::to_string_pretty(self).expect("an envelope of strings serializes")
    }
}

/// Argon2id with the given cost, a 32-byte key out. Shared with the archive
/// envelope. CPU and memory heavy (64 MiB at the default cost): from async
/// code, call it through `spawn_blocking`.
pub(crate) fn derive_key(
    passphrase: &str,
    salt: &[u8],
    kdf: KdfParams,
) -> std::result::Result<[u8; 32], BackupError> {
    if kdf.m > MAX_M || kdf.t > MAX_T || kdf.p > MAX_P {
        return Err(BackupError::UnsupportedBackupFormat);
    }
    let params = Params::new(kdf.m, kdf.t, kdf.p, Some(32))
        .map_err(|_| BackupError::UnsupportedBackupFormat)?;
    let mut key = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|_| BackupError::DecryptFailed)?;
    Ok(key)
}

pub(crate) fn seal(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Result<Vec<u8>> {
    fn crypto<E>(_: E) -> Error {
        Error::Crypto("AES-GCM encrypt failed".into())
    }
    Aes256Gcm::new_from_slice(key)
        .map_err(crypto)?
        .encrypt(Nonce::from_slice(nonce), plaintext)
        .map_err(crypto)
}

pub(crate) fn open(
    key: &[u8; 32],
    nonce: &[u8],
    ciphertext: &[u8],
) -> std::result::Result<Vec<u8>, BackupError> {
    if nonce.len() != 12 {
        return Err(BackupError::DecryptFailed);
    }
    Aes256Gcm::new_from_slice(key)
        .map_err(|_| BackupError::DecryptFailed)?
        .decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|_| BackupError::DecryptFailed)
}

pub(crate) fn random_salt_nonce() -> ([u8; 16], [u8; 12]) {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    rand::rng().fill(&mut salt);
    rand::rng().fill(&mut nonce);
    (salt, nonce)
}

/// Fixed salt and nonce, for a vector. Production callers use
/// [`encrypt_backup`], which draws random ones: reusing either breaks the
/// encryption.
pub fn encrypt_backup_with(
    account: &BackupAccount,
    passphrase: &str,
    salt: [u8; 16],
    nonce: [u8; 12],
) -> Result<BackupEnvelope> {
    let key = derive_key(passphrase, &salt, BACKUP_KDF_PARAMS)?;
    let plaintext = serde_json::to_vec(account).map_err(|e| Error::Request(e.to_string()))?;
    Ok(BackupEnvelope {
        version: 1,
        kdf: "argon2id".into(),
        kdf_params: BACKUP_KDF_PARAMS,
        salt: B64.encode(salt),
        nonce: B64.encode(nonce),
        ciphertext: B64.encode(seal(&key, &nonce, &plaintext)?),
    })
}

pub fn encrypt_backup(account: &BackupAccount, passphrase: &str) -> Result<BackupEnvelope> {
    let (salt, nonce) = random_salt_nonce();
    encrypt_backup_with(account, passphrase, salt, nonce)
}

/// Opens a `.wavvon-backup` file's text. `BackupError::UnsupportedBackupFormat`
/// for anything that is not this envelope, `BackupError::DecryptFailed` for a
/// wrong passphrase or damaged ciphertext.
pub fn decrypt_backup(
    file_text: &str,
    passphrase: &str,
) -> std::result::Result<BackupAccount, BackupError> {
    fn unsupported<E>(_: E) -> BackupError {
        BackupError::UnsupportedBackupFormat
    }
    let env: BackupEnvelope = serde_json::from_str(file_text).map_err(unsupported)?;
    if env.version != 1 || env.kdf != "argon2id" {
        return Err(BackupError::UnsupportedBackupFormat);
    }
    let salt = B64.decode(&env.salt).map_err(unsupported)?;
    let nonce = B64.decode(&env.nonce).map_err(unsupported)?;
    let ciphertext = B64.decode(&env.ciphertext).map_err(unsupported)?;
    let key = derive_key(passphrase, &salt, env.kdf_params)?;
    let plain = open(&key, &nonce, &ciphertext)?;
    serde_json::from_slice(&plain).map_err(|_| BackupError::UnsupportedBackupFormat)
}

/// `wavvon-<label slug>-<YYYY-MM-DD>.wavvon-backup`. `date` is `YYYY-MM-DD`.
pub fn suggest_backup_filename(label: &str, date: &str) -> String {
    format!("wavvon-{}-{date}{BACKUP_FILE_EXTENSION}", slug(label))
}

pub(crate) fn slug(label: &str) -> String {
    let mut out = String::new();
    let mut pending_dash = false;
    for c in label.trim().to_lowercase().chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            if pending_dash && !out.is_empty() {
                out.push('-');
            }
            pending_dash = false;
            out.push(c);
        } else {
            pending_dash = true;
        }
    }
    if out.is_empty() {
        "account".into()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // Shared with the desktop's backup.rs and the TypeScript SDK: all three
    // assert this exact envelope.
    const SALT: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    const NONCE: [u8; 12] = [16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27];
    const PASSPHRASE: &str = "correct horse battery staple";
    const CIPHERTEXT: &str = "Z09hWEMqmbrPQD9lNMlEFy9pan5hNuegXE2I3hWfDs0D4k/bz0XzgeE9mIGVLQgptIwhWyfLbiRm6YhukeG60hQ2Fu7VyjNJ0sVSbsTX6nLA/Pcpr2zD0TX5C44EXxV37C0O5ah/7LMqOpmtbLusfPBPFiRNHqV6kFbJW/hUjo1K30kslipvTT3VwIBFmh33de6A1ZuSgcy+9mtoOQ==";

    fn account() -> BackupAccount {
        BackupAccount {
            label: "test-account".into(),
            identity_id: "a1".repeat(32),
            home_hubs: vec!["https://hub.example".into()],
        }
    }

    #[test]
    fn matches_the_shared_cross_platform_vector() {
        let env = encrypt_backup_with(&account(), PASSPHRASE, SALT, NONCE).unwrap();
        assert_eq!(env.version, 1);
        assert_eq!(env.kdf, "argon2id");
        assert_eq!(
            env.kdf_params,
            KdfParams {
                m: 65536,
                t: 3,
                p: 1
            }
        );
        assert_eq!(env.salt, "AAECAwQFBgcICQoLDA0ODw==");
        assert_eq!(env.nonce, "EBESExQVFhcYGRob");
        assert_eq!(env.ciphertext, CIPHERTEXT);
    }

    #[test]
    fn round_trips_and_refuses_a_wrong_passphrase() {
        let text = encrypt_backup_with(&account(), PASSPHRASE, SALT, NONCE)
            .unwrap()
            .to_file_text();
        assert_eq!(decrypt_backup(&text, PASSPHRASE).unwrap(), account());
        assert_eq!(
            decrypt_backup(&text, "wrong").unwrap_err(),
            BackupError::DecryptFailed
        );
    }

    #[test]
    fn random_salt_and_nonce_still_open() {
        let env = encrypt_backup(&account(), "pw").unwrap();
        assert_ne!(env.nonce, "EBESExQVFhcYGRob");
        assert_eq!(
            decrypt_backup(&env.to_file_text(), "pw").unwrap(),
            account()
        );
    }

    #[test]
    fn refuses_other_formats_and_hostile_cost() {
        let legacy = json!({
            "format": "wavvon-backup", "version": 2,
            "kdf": { "alg": "pbkdf2-sha256", "salt": "abc", "iterations": 100000 },
        })
        .to_string();
        for text in [legacy.as_str(), "not json", "{}"] {
            assert_eq!(
                decrypt_backup(text, PASSPHRASE).unwrap_err(),
                BackupError::UnsupportedBackupFormat
            );
        }
        let mut env = encrypt_backup_with(&account(), PASSPHRASE, SALT, NONCE).unwrap();
        env.kdf_params.m = u32::MAX;
        assert_eq!(
            decrypt_backup(&env.to_file_text(), PASSPHRASE).unwrap_err(),
            BackupError::UnsupportedBackupFormat
        );
    }

    #[test]
    fn names_the_file() {
        assert_eq!(
            suggest_backup_filename("My Laptop!", "2026-07-20"),
            "wavvon-my-laptop-2026-07-20.wavvon-backup"
        );
        assert_eq!(
            suggest_backup_filename("  ", "2026-07-20"),
            "wavvon-account-2026-07-20.wavvon-backup"
        );
    }

    #[test]
    fn the_debug_form_names_the_account() {
        assert!(format!("{:?}", account()).contains("test-account"));
    }
}
