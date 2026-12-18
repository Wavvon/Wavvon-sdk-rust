//! Message history handed to a newly linked device at pairing
//! (multi-device-dms-plan.md §1). The bundle format is the SDKs' own,
//! identical in every SDK:
//!
//! - plaintext: UTF-8 JSON `{"format":"wavvon-dm-history","v":1,"messages":[HistoryMessage...]}`
//! - packed: gzip (RFC 1952) of the plaintext
//! - bundle: `nonce[12] || AES-256-GCM(H, nonce, packed, aad = "wavvon/dm-history/v1")`
//!
//! H is a fresh 32-byte key, ECIES-wrapped to the new device's subkey in
//! `PairingComplete.wrapped_history_key_hex`; `history_sha256` is the
//! lowercase hex SHA-256 of the whole bundle. The hub holds the bundle, never H.

use std::io::{Read, Write};

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
use rand::RngExt;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client::{encode, ok_or_status};
use crate::error::{Error, Result};
use crate::hub_http::{hub_base, hub_call, HubCallOptions};

pub const HISTORY_FORMAT: &str = "wavvon-dm-history";
pub const HISTORY_VERSION: u32 = 1;
/// The largest bundle a hub takes (100 MB).
pub const MAX_HISTORY_BUNDLE: usize = 100 * 1024 * 1024;
const AAD: &[u8] = b"wavvon/dm-history/v1";

/// One message as the confirming device can show it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HistoryMessage {
    pub conv_id: String,
    pub message_id: String,
    pub sender: String,
    pub created_at: i64,
    pub content: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<Value>,
}

/// Why a history bundle could not be made or read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HistoryError {
    #[error("too large")]
    TooLarge,
    #[error("hash mismatch")]
    HashMismatch,
    #[error("decrypt failed")]
    DecryptFailed,
    #[error("malformed")]
    Malformed,
}

/// A sealed bundle, its key and its hash.
pub struct SealedHistory {
    pub bundle: Vec<u8>,
    pub key: [u8; 32],
    pub sha256: String,
}

#[derive(Serialize, Deserialize)]
struct Doc {
    format: String,
    v: u32,
    messages: Vec<Value>,
}

/// Seals messages into a bundle under a fresh key. `include_attachments`
/// false drops them to keep the bundle small.
pub fn seal_history(
    messages: &[HistoryMessage],
    include_attachments: bool,
) -> std::result::Result<SealedHistory, HistoryError> {
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    rand::rng().fill(&mut key);
    rand::rng().fill(&mut nonce);
    seal_history_with(messages, include_attachments, key, nonce)
}

/// [`seal_history`] with the key and nonce given, for fixed tests.
pub fn seal_history_with(
    messages: &[HistoryMessage],
    include_attachments: bool,
    key: [u8; 32],
    nonce: [u8; 12],
) -> std::result::Result<SealedHistory, HistoryError> {
    let list: Vec<Value> = messages
        .iter()
        .map(|m| {
            let mut m = m.clone();
            if !include_attachments {
                m.attachments.clear();
            }
            serde_json::to_value(m).map_err(|_| HistoryError::Malformed)
        })
        .collect::<std::result::Result<_, _>>()?;
    let plain = serde_json::to_vec(&Doc {
        format: HISTORY_FORMAT.into(),
        v: HISTORY_VERSION,
        messages: list,
    })
    .map_err(|_| HistoryError::Malformed)?;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&plain).map_err(|_| HistoryError::Malformed)?;
    let packed = gz.finish().map_err(|_| HistoryError::Malformed)?;
    let ct = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key))
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &packed,
                aad: AAD,
            },
        )
        .map_err(|_| HistoryError::Malformed)?;
    let mut bundle = nonce.to_vec();
    bundle.extend_from_slice(&ct);
    if bundle.len() > MAX_HISTORY_BUNDLE {
        return Err(HistoryError::TooLarge);
    }
    Ok(SealedHistory {
        sha256: wavvon_identity::history_sha256_hex(&bundle),
        bundle,
        key,
    })
}

/// Checks the bundle against the hash `PairingComplete` carried, then opens it.
pub fn open_history(
    bundle: &[u8],
    key: &[u8; 32],
    expected_sha256: &str,
) -> std::result::Result<Vec<HistoryMessage>, HistoryError> {
    if wavvon_identity::history_sha256_hex(bundle) != expected_sha256.to_ascii_lowercase() {
        return Err(HistoryError::HashMismatch);
    }
    if bundle.len() < 12 + 16 {
        return Err(HistoryError::Malformed);
    }
    let packed = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key))
        .decrypt(
            Nonce::from_slice(&bundle[..12]),
            Payload {
                msg: &bundle[12..],
                aad: AAD,
            },
        )
        .map_err(|_| HistoryError::DecryptFailed)?;
    let mut plain = Vec::new();
    flate2::read::GzDecoder::new(packed.as_slice())
        .take(MAX_HISTORY_BUNDLE as u64 * 8)
        .read_to_end(&mut plain)
        .map_err(|_| HistoryError::Malformed)?;
    let doc: Doc = serde_json::from_slice(&plain).map_err(|_| HistoryError::Malformed)?;
    if doc.format != HISTORY_FORMAT || doc.v != HISTORY_VERSION {
        return Err(HistoryError::Malformed);
    }
    Ok(doc
        .messages
        .into_iter()
        .filter_map(|m| serde_json::from_value(m).ok())
        .collect())
}

fn history_path(token: &str) -> String {
    format!("/identity/pairing/history/{}", encode(token))
}

/// The confirming device uploads the bundle once the new device has claimed
/// the offer. One attempt: a POST is not repeated.
pub async fn upload_history(
    hub: &str,
    token: &str,
    bundle: &[u8],
    opts: &HubCallOptions,
) -> Result<()> {
    let url = format!("{}{}", hub_base(hub)?, history_path(token));
    let resp = opts
        .client()?
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(bundle.to_vec())
        .send()
        .await
        .map_err(|e| Error::Transient {
            attempts: 1,
            last: e.to_string(),
            answer: None,
        })?;
    ok_or_status(resp).await.map(|_| ())
}

/// The new device downloads the bundle; the hub deletes it as it is read.
/// `None` when there is none.
pub async fn download_history(
    hub: &str,
    token: &str,
    opts: &HubCallOptions,
) -> Result<Option<Vec<u8>>> {
    let resp = hub_call(hub, Method::GET, &history_path(token), None, &[404], opts).await?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    resp.bytes()
        .await
        .map(|b| Some(b.to_vec()))
        .map_err(|e| Error::Transient {
            attempts: 1,
            last: e.to_string(),
            answer: None,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(id: &str) -> HistoryMessage {
        HistoryMessage {
            conv_id: "c1".into(),
            message_id: id.into(),
            sender: "aa".into(),
            created_at: 1,
            content: format!("text {id}"),
            attachments: vec![
                serde_json::json!({"name":"f","mime":"text/plain","data_b64":"eA=="}),
            ],
        }
    }

    #[test]
    fn a_bundle_opens_with_its_key_and_hash_only() {
        let sealed = seal_history(&[msg("m1"), msg("m2")], false).unwrap();
        let opened = open_history(&sealed.bundle, &sealed.key, &sealed.sha256).unwrap();
        assert_eq!(opened.len(), 2);
        assert!(opened[0].attachments.is_empty());
        let mut tampered = sealed.bundle.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(
            open_history(&tampered, &sealed.key, &sealed.sha256).err(),
            Some(HistoryError::HashMismatch)
        );
        let sha = wavvon_identity::history_sha256_hex(&tampered);
        assert_eq!(
            open_history(&tampered, &sealed.key, &sha).err(),
            Some(HistoryError::DecryptFailed)
        );
        assert_eq!(
            open_history(&sealed.bundle, &[9; 32], &sealed.sha256).err(),
            Some(HistoryError::DecryptFailed)
        );
    }

    #[test]
    fn attachments_are_kept_when_asked() {
        let sealed = seal_history(&[msg("m1")], true).unwrap();
        let opened = open_history(&sealed.bundle, &sealed.key, &sealed.sha256).unwrap();
        assert_eq!(opened, vec![msg("m1")]);
    }
}
