//! The hub-synced prefs blob: settings encrypted under a key derived from the
//! master seed and stored on the home hubs, which only ever hold ciphertext. The
//! envelope is master-signed; the layout is the desktop's `prefs_blob.rs`.

use ed25519_dalek::{Signer, SigningKey};
use rand::RngExt;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::backup::{open, seal};
use crate::client::encode;
use crate::error::{Error, Result};
use crate::home_hub::get_home_hub_designation;
use crate::hub_http::{hub_base, hub_call, HubCallOptions};
use crate::master::{derive_prefs_blob_key, master_seed_from_entropy, public_key_of};

pub use wavvon_identity::SignedPrefsBlob;

/// One saved sticker (stickers.md section 2): a reference, never bytes. Only
/// the hash and the hub to fetch it from are required; a field this version
/// does not know lands in `extra` and is written back untouched, as on
/// [`PrefsBlobContents`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedSticker {
    pub sha256: String,
    pub origin_hub_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_hub_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_at: Option<u64>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// What the blob holds once decrypted. A field this version does not know
/// lands in `extra` and is written back untouched: a client must carry every
/// field it does not manage forward, or the next write erases it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PrefsBlobContents {
    #[serde(default)]
    pub blocked_users: Vec<String>,
    #[serde(default = "empty_object")]
    pub voice_settings: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hide_birthdays: Option<bool>,
    /// Client-agnostic map: a storage key to its raw string. The key names are the client's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<Map<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stickers: Option<Vec<SavedSticker>>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

fn empty_object() -> Value {
    Value::Object(Map::new())
}

/// Master-signs a blob over its ciphertext (hex). `blob_version` must exceed
/// what the hub holds, or it answers 409 (`prefs_blob` vector).
pub fn build_prefs_blob(
    master_seed: &[u8; 32],
    blob_version: u64,
    ciphertext_hex: &str,
) -> Result<SignedPrefsBlob> {
    let master_pubkey = public_key_of(master_seed);
    let ciphertext = hex::decode(ciphertext_hex)
        .map_err(|_| Error::Crypto("the prefs blob ciphertext is not hex".into()))?;
    let bytes = SignedPrefsBlob::signing_bytes(&master_pubkey, blob_version, &ciphertext);
    Ok(SignedPrefsBlob {
        master_pubkey,
        blob_version,
        ciphertext_hex: ciphertext_hex.to_string(),
        signature: hex::encode(SigningKey::from_bytes(master_seed).sign(&bytes).to_bytes()),
    })
}

pub fn verify_prefs_blob(blob: &SignedPrefsBlob) -> bool {
    blob.verify().is_ok()
}

/// Ciphertext hex: `nonce[12] || AES-256-GCM(ciphertext + tag)`, the layout the
/// desktop's `prefs_blob.rs` reads.
pub fn encrypt_prefs_blob(contents: &PrefsBlobContents, blob_key: &[u8; 32]) -> Result<String> {
    let mut nonce = [0u8; 12];
    rand::rng().fill(&mut nonce);
    let plaintext = serde_json::to_vec(contents).map_err(|e| Error::Request(e.to_string()))?;
    let mut out = nonce.to_vec();
    out.extend(seal(blob_key, &nonce, &plaintext)?);
    Ok(hex::encode(out))
}

/// Opens ciphertext fetched from a home hub. Errors on a wrong key or damage.
pub fn decrypt_prefs_blob(ciphertext_hex: &str, blob_key: &[u8; 32]) -> Result<PrefsBlobContents> {
    let data = hex::decode(ciphertext_hex)
        .map_err(|_| Error::Crypto("the prefs blob ciphertext is not hex".into()))?;
    if data.len() < 12 {
        return Err(Error::Crypto(
            "the prefs blob ciphertext is too short".into(),
        ));
    }
    let plain = open(blob_key, &data[..12], &data[12..])
        .map_err(|_| Error::Crypto("the prefs blob does not open under this key".into()))?;
    serde_json::from_slice(&plain).map_err(|e| Error::Decode(e.to_string()))
}

/// The blob one hub holds for a master, or `None` on a 404. The endpoint takes
/// no session: the envelope carries its own signature.
pub async fn get_prefs_blob(
    hub: &str,
    master_pubkey: &str,
    opts: &HubCallOptions,
) -> Result<Option<SignedPrefsBlob>> {
    let path = format!("/identity/{}/prefs", encode(master_pubkey));
    let resp = hub_call(hub, Method::GET, &path, None, &[404], opts).await?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    resp.json()
        .await
        .map(Some)
        .map_err(|e| Error::Decode(e.to_string()))
}

/// Publishes a blob to one hub. A non-increasing `blob_version` is an
/// `Error::Status` with status 409: re-read and retry.
pub async fn put_prefs_blob(
    hub: &str,
    blob: &SignedPrefsBlob,
    opts: &HubCallOptions,
) -> Result<()> {
    let path = format!("/identity/{}/prefs", encode(&blob.master_pubkey));
    let body = serde_json::to_value(blob).map_err(|e| Error::Request(e.to_string()))?;
    hub_call(hub, Method::PUT, &path, Some(&body), &[], opts)
        .await
        .map(|_| ())
}

#[derive(Clone, Debug, Default)]
pub struct PrefsTargets {
    /// Hubs to use when no designation is published, so the sync works before
    /// anything is set up. Default: just `hub`.
    pub fallback_hubs: Option<Vec<String>>,
    /// The hub to try first.
    pub preferred: Option<String>,
}

fn add(urls: &mut Vec<String>, u: &str) {
    let u = u.trim_end_matches('/').to_string();
    if !urls.contains(&u) {
        urls.push(u);
    }
}

/// Where a master's blob lives: the hubs it designated as home, else the
/// fallback hubs. The designation is read from `hub`; a hub that refuses or is
/// too old to serve one counts as none.
pub async fn resolve_prefs_targets(
    hub: &str,
    master_pubkey: &str,
    spec: &PrefsTargets,
    opts: &HubCallOptions,
) -> Result<Vec<String>> {
    let mut urls: Vec<String> = Vec::new();
    match get_home_hub_designation(hub, master_pubkey, opts).await {
        Ok(Some(list)) => list.hubs.iter().for_each(|u| add(&mut urls, u)),
        Ok(None) | Err(Error::Status { .. } | Error::Transient { .. }) => {}
        Err(e) => return Err(e),
    }
    if urls.is_empty() {
        match &spec.fallback_hubs {
            Some(hubs) => hubs.iter().for_each(|u| add(&mut urls, u)),
            None => add(&mut urls, &hub_base(hub)?),
        }
    }
    if let Some(first) = spec.preferred.as_deref().map(|p| p.trim_end_matches('/')) {
        if let Some(i) = urls.iter().position(|u| u == first) {
            let preferred = urls.remove(i);
            urls.insert(0, preferred);
        }
    }
    Ok(urls)
}

#[derive(Clone, Debug, PartialEq)]
pub struct PrefsSnapshot {
    pub version: u64,
    pub contents: PrefsBlobContents,
}

/// The protocol half of cross-device settings: pull the highest verified
/// version from any home hub, push a new one to all of them, and recover from
/// losing the version race. It holds no app state; the caller decides what goes
/// in the contents and when to push.
pub struct PrefsBlobSync {
    master_pubkey: String,
    key: [u8; 32],
    seed: Option<[u8; 32]>,
    targets: Vec<String>,
    call: HubCallOptions,
    version: u64,
    base: PrefsBlobContents,
}

impl PrefsBlobSync {
    /// For the device that holds the identity's entropy: it reads and writes.
    /// `targets` come from [`resolve_prefs_targets`].
    pub fn from_entropy(
        entropy: &[u8; 32],
        targets: Vec<String>,
        call: HubCallOptions,
    ) -> Result<Self> {
        Ok(Self::from_master_seed(
            master_seed_from_entropy(entropy)?,
            targets,
            call,
        ))
    }

    pub fn from_master_seed(
        master_seed: [u8; 32],
        targets: Vec<String>,
        call: HubCallOptions,
    ) -> Self {
        Self {
            master_pubkey: public_key_of(&master_seed),
            key: derive_prefs_blob_key(&master_seed),
            seed: Some(master_seed),
            targets,
            call,
            version: 0,
            base: PrefsBlobContents::default(),
        }
    }

    /// A paired device handed the key at pairing reads with `blob_key` and the
    /// master pubkey of its cert; it holds no master seed, so it cannot write.
    pub fn read_only(
        blob_key: [u8; 32],
        master_pubkey: String,
        targets: Vec<String>,
        call: HubCallOptions,
    ) -> Self {
        Self {
            master_pubkey,
            key: blob_key,
            seed: None,
            targets,
            call,
            version: 0,
            base: PrefsBlobContents::default(),
        }
    }

    pub fn master_pubkey(&self) -> &str {
        &self.master_pubkey
    }

    /// The newest contents seen or written; what a push carries forward.
    pub fn contents(&self) -> &PrefsBlobContents {
        &self.base
    }

    /// The highest-versioned blob any target holds, decrypted. A blob whose
    /// signature does not verify, or that does not open, is skipped: the hub is
    /// not trusted to hold it faithfully. A hub that cannot be read (unreachable,
    /// or refusing) is skipped, but `Ok(None)` needs at least one target to have
    /// answered: when none did, this is `Error::Transient`, so "no blob
    /// anywhere" is never concluded from an outage.
    pub async fn pull(&mut self) -> Result<Option<PrefsSnapshot>> {
        let mut best: Option<PrefsSnapshot> = None;
        let mut answered = false;
        let mut last: Option<Error> = None;
        for hub in &self.targets {
            let blob = match get_prefs_blob(hub, &self.master_pubkey, &self.call).await {
                Ok(blob) => blob,
                Err(e) => {
                    last = Some(e);
                    continue;
                }
            };
            answered = true;
            let Some(blob) = blob else {
                continue;
            };
            if blob.master_pubkey != self.master_pubkey || !verify_prefs_blob(&blob) {
                continue;
            }
            if best
                .as_ref()
                .is_some_and(|b| blob.blob_version <= b.version)
            {
                continue;
            }
            if let Ok(contents) = decrypt_prefs_blob(&blob.ciphertext_hex, &self.key) {
                best = Some(PrefsSnapshot {
                    version: blob.blob_version,
                    contents,
                });
            }
        }
        if !answered {
            return Err(match last {
                Some(e @ Error::Transient { .. }) => e,
                Some(e) => Error::Transient {
                    attempts: 1,
                    last: e.to_string(),
                    answer: None,
                },
                None => Error::Transient {
                    attempts: 0,
                    last: "no prefs blob target".into(),
                    answer: None,
                },
            });
        }
        if let Some(b) = &best {
            if b.version >= self.version {
                self.version = b.version;
                self.base = b.contents.clone();
            }
        }
        Ok(best)
    }

    /// Writes the current contents, edited by `edit`, as the next version to
    /// every target. `Ok(true)` when at least one took it. When all refuse (most
    /// likely a stale counter, 409) it re-reads so the next attempt lands above,
    /// and returns `Ok(false)`. A read-only device gets an error.
    pub async fn push(&mut self, edit: impl FnOnce(&mut PrefsBlobContents)) -> Result<bool> {
        let Some(seed) = self.seed else {
            return Err(Error::Request(
                "this device cannot write the prefs blob: it does not hold the master seed".into(),
            ));
        };
        let mut contents = self.base.clone();
        edit(&mut contents);
        let version = self.version + 1;
        let blob = build_prefs_blob(&seed, version, &encrypt_prefs_blob(&contents, &self.key)?)?;
        let mut accepted = false;
        for hub in &self.targets {
            // unreachable, or another device won the race: the pull below sorts out which
            if put_prefs_blob(hub, &blob, &self.call).await.is_ok() {
                accepted = true;
            }
        }
        if accepted {
            self.version = version;
            self.base = contents;
            return Ok(true);
        }
        match self.pull().await {
            Ok(_) | Err(Error::Transient { .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_sticker_keeps_fields_it_does_not_know_and_reads_without_the_optional_ones() {
        let key = [7u8; 32];
        let written = json!({
            "blocked_users": [],
            "voice_settings": {},
            "stickers": [
                { "sha256": "aa", "origin_hub_url": "https://a", "name": "wave",
                  "origin_hub_name": "A", "saved_at": 5, "pinned": true, "tags": ["x"] },
                { "sha256": "bb", "origin_hub_url": "https://b" }
            ]
        });
        let contents: PrefsBlobContents = serde_json::from_value(written.clone()).unwrap();
        let stickers = contents.stickers.as_ref().unwrap();
        assert_eq!(stickers[0].name.as_deref(), Some("wave"));
        assert_eq!(stickers[0].saved_at, Some(5));
        assert_eq!(stickers[0].extra["pinned"], json!(true));
        assert_eq!(stickers[1].name, None);

        let hex = encrypt_prefs_blob(&contents, &key).unwrap();
        let back = decrypt_prefs_blob(&hex, &key).unwrap();
        assert_eq!(serde_json::to_value(&back).unwrap(), written);
    }
}
