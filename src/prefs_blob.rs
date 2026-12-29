//! The hub-synced prefs blob: settings encrypted under a random key the
//! master makes and pairing hands to every device, stored on the home hubs,
//! which only ever hold ciphertext. Any linked device writes it: its subkey
//! signs and its cert rides along (SignedPrefsBlob v2).

use rand::RngExt;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::backup::{open, seal};
use crate::client::encode;
use crate::control::{from_every_hub, to_every_hub};
use crate::error::{Error, Result};
use crate::hub_http::{hub_call, HubCallOptions};
use crate::identity::Identity;
use wavvon_identity::ControlChain;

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

/// Signs a blob with this device's subkey and cert. `blob_version` must
/// exceed what the hub holds, or it answers 409 (`prefs_blob` vector).
pub fn build_prefs_blob(
    identity: &Identity,
    blob_version: u64,
    ciphertext_hex: &str,
) -> Result<SignedPrefsBlob> {
    let cert = identity
        .subkey_cert()
        .ok_or_else(|| Error::Request("a bare key has no cert to sign a blob with".into()))?;
    let ciphertext = hex::decode(ciphertext_hex)
        .map_err(|_| Error::Crypto("the prefs blob ciphertext is not hex".into()))?;
    let signer_pubkey = identity.public_key_hex();
    let bytes = SignedPrefsBlob::signing_bytes(
        &cert.identity_id,
        blob_version,
        &ciphertext,
        &signer_pubkey,
    );
    Ok(SignedPrefsBlob {
        identity_id: cert.identity_id.clone(),
        blob_version,
        ciphertext_hex: ciphertext_hex.to_string(),
        signer_pubkey,
        signer_cert: cert,
        signature: identity.sign_hex(&bytes),
    })
}

/// The signer's cert is live under `chain` and its subkey signed the blob.
pub fn verify_prefs_blob(blob: &SignedPrefsBlob, chain: &ControlChain) -> bool {
    blob.identity_id == chain.identity_id()
        && chain.verify_cert(&blob.signer_cert).is_ok()
        && blob.verify_signature().is_ok()
}

/// A blob a device of this identity really signed, whose era has since ended (a
/// recovery, or a transfer that did not carry the device).
/// [`verify_prefs_blob`] refuses it, but the hub still counts its version.
/// False for a live one.
pub fn is_ended_era_prefs_blob(blob: &SignedPrefsBlob, chain: &ControlChain) -> bool {
    let cert = &blob.signer_cert;
    blob.identity_id == chain.identity_id()
        && cert.identity_id == blob.identity_id
        && !chain.is_live_subkey(cert.control_seq, &cert.subkey_pubkey)
        && chain
            .verify_controller_signature(
                cert.control_seq,
                &cert.to_signing_bytes(),
                &cert.signature,
            )
            .is_ok()
        && blob.verify_signature().is_ok()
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

/// The blob one hub holds for an identity, or `None` on a 404. The endpoint
/// takes no session: the envelope carries its own signature.
pub async fn get_prefs_blob(
    hub: &str,
    identity_id: &str,
    opts: &HubCallOptions,
) -> Result<Option<SignedPrefsBlob>> {
    let path = format!("/identity/{}/prefs", encode(identity_id));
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
    let path = format!("/identity/{}/prefs", encode(&blob.identity_id));
    let body = serde_json::to_value(blob).map_err(|e| Error::Request(e.to_string()))?;
    hub_call(hub, Method::PUT, &path, Some(&body), &[], opts)
        .await
        .map(|_| ())
}

#[derive(Clone, Debug, PartialEq)]
pub struct PrefsSnapshot {
    pub version: u64,
    pub contents: PrefsBlobContents,
}

/// The protocol half of cross-device settings: pull the highest verified
/// version from any home hub, push a new one to all of them, and recover from
/// losing the version race. Any linked device reads and writes. It holds no app
/// state; the caller decides what goes in the contents and when to push.
pub struct PrefsBlobSync {
    identity: Identity,
    key: [u8; 32],
    targets: Vec<String>,
    call: HubCallOptions,
    version: u64,
    /// The highest version of an ended era: the hub refuses anything not above it.
    ended_version: u64,
    base: PrefsBlobContents,
}

impl PrefsBlobSync {
    /// `targets` are the identity's home hubs: the blob lives there and
    /// nowhere else. `blob_key` defaults to the one `identity` holds (made by
    /// the master, handed over at pairing).
    pub fn new(
        identity: Identity,
        blob_key: Option<[u8; 32]>,
        targets: Vec<String>,
        call: HubCallOptions,
    ) -> Result<Self> {
        let key = blob_key.or_else(|| identity.blob_key()).ok_or_else(|| {
            Error::Request(
                "PrefsBlobSync needs the blob key: the master makes it and pairing hands it over"
                    .into(),
            )
        })?;
        if targets.is_empty() {
            return Err(Error::NoHomeHub);
        }
        Ok(Self {
            identity,
            key,
            targets,
            call,
            version: 0,
            ended_version: 0,
            base: PrefsBlobContents::default(),
        })
    }

    pub fn identity_id(&self) -> String {
        self.identity.identity_id()
    }

    /// The newest contents seen or written; what a push carries forward.
    pub fn contents(&self) -> &PrefsBlobContents {
        &self.base
    }

    /// The version last read or written, 0 before either.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The highest-versioned blob any target holds, decrypted. A blob whose
    /// signature does not verify, or that does not open, is skipped: the hub is
    /// not trusted to hold it faithfully. One of an ended era counts for its
    /// version, and for its contents when no live one is found and it opens:
    /// after a recovery the key is new and it does not. A hub that cannot be read (unreachable,
    /// or refusing) is skipped, but `Ok(None)` needs at least one target to have
    /// answered: when none did, this is `Error::Transient`, so "no blob
    /// anywhere" is never concluded from an outage.
    pub async fn pull(&mut self) -> Result<Option<PrefsSnapshot>> {
        let id = self.identity.identity_id();
        let chain = self
            .identity
            .chain()
            .ok_or_else(|| Error::Request("a bare key has no identity".into()))?;
        let mut best: Option<PrefsSnapshot> = None;
        let mut ended: Option<PrefsSnapshot> = None;
        let mut answered = false;
        let mut last: Option<Error> = None;
        let call = &self.call;
        let blobs = from_every_hub(&self.targets, |hub| {
            let id = &id;
            async move { get_prefs_blob(&hub, id, call).await }
        })
        .await;
        for (_, blob) in blobs {
            let blob = match blob {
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
            let live = verify_prefs_blob(&blob, &chain);
            if !live {
                if !is_ended_era_prefs_blob(&blob, &chain) {
                    continue;
                }
                self.ended_version = self.ended_version.max(blob.blob_version);
            }
            let known = if live { &mut best } else { &mut ended };
            if known
                .as_ref()
                .is_some_and(|b| blob.blob_version <= b.version)
            {
                continue;
            }
            if let Ok(contents) = decrypt_prefs_blob(&blob.ciphertext_hex, &self.key) {
                *known = Some(PrefsSnapshot {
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
        let best = best.or(ended);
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
    /// and returns `Ok(false)`.
    pub async fn push(&mut self, edit: impl FnOnce(&mut PrefsBlobContents)) -> Result<bool> {
        let mut contents = self.base.clone();
        edit(&mut contents);
        let version = self.version.max(self.ended_version) + 1;
        let blob = build_prefs_blob(
            &self.identity,
            version,
            &encrypt_prefs_blob(&contents, &self.key)?,
        )?;
        // unreachable, or another device won the race: the pull below sorts out which
        let (blob_ref, call) = (&blob, &self.call);
        let accepted = !to_every_hub(&self.targets, |hub| async move {
            put_prefs_blob(&hub, blob_ref, call).await
        })
        .await
        .accepted
        .is_empty();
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
