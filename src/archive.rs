//! The envelope around the personal-data archive: the same KDF and cipher as
//! `.wavvon-backup`, but self-describing, so an import can tell an archive from
//! an identity backup. The desktop's `archive.rs` writes the same bytes.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::backup::{derive_key, open, random_salt_nonce, seal, BACKUP_KDF_PARAMS};
use crate::error::{BackupError, Result};

pub const ARCHIVE_FORMAT: &str = "wavvon-archive";
pub const ARCHIVE_ENVELOPE_VERSION: u32 = 1;
pub const ARCHIVE_FILE_EXTENSION: &str = ".json.enc";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveKdf {
    pub alg: String,
    pub m: u32,
    pub t: u32,
    pub p: u32,
    pub salt: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveCipher {
    pub alg: String,
    pub nonce: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveEnvelope {
    pub format: String,
    pub version: u32,
    pub kdf: ArchiveKdf,
    pub cipher: ArchiveCipher,
    pub ciphertext: String,
}

impl ArchiveEnvelope {
    pub fn to_file_text(&self) -> String {
        serde_json::to_string_pretty(self).expect("an envelope of strings serializes")
    }
}

/// Fixed salt and nonce, for a vector; see [`encrypt_archive`].
pub fn encrypt_archive_with(
    json: &str,
    passphrase: &str,
    salt: [u8; 16],
    nonce: [u8; 12],
) -> Result<ArchiveEnvelope> {
    let key = derive_key(passphrase, &salt, BACKUP_KDF_PARAMS)?;
    Ok(ArchiveEnvelope {
        format: ARCHIVE_FORMAT.into(),
        version: ARCHIVE_ENVELOPE_VERSION,
        kdf: ArchiveKdf {
            alg: "argon2id".into(),
            m: BACKUP_KDF_PARAMS.m,
            t: BACKUP_KDF_PARAMS.t,
            p: BACKUP_KDF_PARAMS.p,
            salt: B64.encode(salt),
        },
        cipher: ArchiveCipher {
            alg: "aes-256-gcm".into(),
            nonce: B64.encode(nonce),
        },
        ciphertext: B64.encode(seal(&key, &nonce, json.as_bytes())?),
    })
}

pub fn encrypt_archive(json: &str, passphrase: &str) -> Result<ArchiveEnvelope> {
    let (salt, nonce) = random_salt_nonce();
    encrypt_archive_with(json, passphrase, salt, nonce)
}

/// `BackupError::UnsupportedArchiveFormat` for anything else,
/// `BackupError::ArchiveTooNew` for a newer envelope version,
/// `BackupError::DecryptFailed` for a wrong passphrase or damaged ciphertext.
pub fn decrypt_archive(
    file_text: &str,
    passphrase: &str,
) -> std::result::Result<String, BackupError> {
    fn unsupported<E>(_: E) -> BackupError {
        BackupError::UnsupportedArchiveFormat
    }
    let value: serde_json::Value = serde_json::from_str(file_text).map_err(unsupported)?;
    if value.get("format").and_then(|f| f.as_str()) != Some(ARCHIVE_FORMAT) {
        return Err(BackupError::UnsupportedArchiveFormat);
    }
    if value.get("version").and_then(|v| v.as_u64()) != Some(u64::from(ARCHIVE_ENVELOPE_VERSION)) {
        return Err(BackupError::ArchiveTooNew);
    }
    let env: ArchiveEnvelope = serde_json::from_value(value).map_err(unsupported)?;
    if env.kdf.alg != "argon2id" || env.cipher.alg != "aes-256-gcm" {
        return Err(BackupError::UnsupportedArchiveFormat);
    }
    let salt = B64.decode(&env.kdf.salt).map_err(unsupported)?;
    let nonce = B64.decode(&env.cipher.nonce).map_err(unsupported)?;
    let ciphertext = B64.decode(&env.ciphertext).map_err(unsupported)?;
    let kdf = crate::backup::KdfParams {
        m: env.kdf.m,
        t: env.kdf.t,
        p: env.kdf.p,
    };
    let key = derive_key(passphrase, &salt, kdf).map_err(|e| match e {
        BackupError::UnsupportedBackupFormat => BackupError::UnsupportedArchiveFormat,
        other => other,
    })?;
    let plain = open(&key, &nonce, &ciphertext)?;
    String::from_utf8(plain).map_err(|_| BackupError::DecryptFailed)
}

/// `wavvon-archive-<YYYY-MM-DD>.json.enc`.
pub fn suggest_archive_filename(date: &str) -> String {
    format!("wavvon-archive-{date}{ARCHIVE_FILE_EXTENSION}")
}

#[cfg(test)]
mod tests {
    use super::*;

    // Shared with the desktop's archive.rs and the TypeScript SDK.
    const SALT: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    const NONCE: [u8; 12] = [16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27];
    const PASSPHRASE: &str = "correct horse battery staple";
    const PLAINTEXT: &str = r#"{"kind":"full-archive","version":1,"drafts":{"hub/chan":"héllo"}}"#;
    const CIPHERTEXT: &str = "Z09mUE8r16LXBD5sK5AIBC9ibH1qYOmuCEGeyBKECZtAjAqdiQ2whqQvi9rfblE958JzUnfEfX914HqmzOzkkVgqoN0g34v3b+vz7Z/m70IWjA==";

    #[test]
    fn matches_the_shared_cross_platform_vector() {
        let env = encrypt_archive_with(PLAINTEXT, PASSPHRASE, SALT, NONCE).unwrap();
        assert_eq!(env.format, "wavvon-archive");
        assert_eq!(env.version, 1);
        assert_eq!(env.kdf.salt, "AAECAwQFBgcICQoLDA0ODw==");
        assert_eq!(env.cipher.nonce, "EBESExQVFhcYGRob");
        assert_eq!(env.ciphertext, CIPHERTEXT);
    }

    #[test]
    fn round_trips_and_names_what_went_wrong() {
        let text = encrypt_archive_with(PLAINTEXT, PASSPHRASE, SALT, NONCE)
            .unwrap()
            .to_file_text();
        assert_eq!(decrypt_archive(&text, PASSPHRASE).unwrap(), PLAINTEXT);
        assert_eq!(
            decrypt_archive(&text, "wrong").unwrap_err(),
            BackupError::DecryptFailed
        );
        assert_eq!(
            decrypt_archive("not json", PASSPHRASE).unwrap_err(),
            BackupError::UnsupportedArchiveFormat
        );
        let mut newer: serde_json::Value = serde_json::from_str(&text).unwrap();
        newer["version"] = 2.into();
        assert_eq!(
            decrypt_archive(&newer.to_string(), PASSPHRASE).unwrap_err(),
            BackupError::ArchiveTooNew
        );
        let mut backup_file: serde_json::Value = serde_json::from_str(&text).unwrap();
        backup_file["format"] = "other".into();
        assert_eq!(
            decrypt_archive(&backup_file.to_string(), PASSPHRASE).unwrap_err(),
            BackupError::UnsupportedArchiveFormat
        );
    }

    #[test]
    fn names_the_file() {
        assert_eq!(
            suggest_archive_filename("2026-07-20"),
            "wavvon-archive-2026-07-20.json.enc"
        );
    }
}
