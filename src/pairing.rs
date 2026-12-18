//! Pairing a new device to an identity (multi-device.md). All calls go to an
//! explicit hub and carry no session: the offer and the claim carry their own
//! signatures and the token gates the rest.

use std::time::{Duration, Instant};

use rand::RngExt;
use reqwest::Method;

use crate::client::encode;
use crate::error::{Error, PairingError, Result};
use crate::history::{
    download_history, open_history, seal_history, upload_history, HistoryMessage,
};
use crate::hub_http::{hub_base, hub_call, hub_json, HubCallOptions};
use crate::identity_wire::{
    build_pairing_claim, build_pairing_offer, build_subkey_cert, verify_pairing_offer,
    PairingClaim, PairingComplete, PairingOffer, PairingStatus, SubkeyCert, SubkeyCertSpec,
};
use crate::master::{master_seed_from_entropy, public_key_of};
use crate::{ecies, Identity};

#[derive(Clone, Debug)]
pub struct PairingPollOptions {
    pub call: HubCallOptions,
    /// Time between polls. Default 2 s.
    pub interval: Duration,
    /// Give up after this long. Default 320 s (the offer lives 300).
    pub timeout: Duration,
}

impl Default for PairingPollOptions {
    fn default() -> Self {
        Self {
            call: HubCallOptions::default(),
            interval: Duration::from_secs(2),
            timeout: Duration::from_secs(320),
        }
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub async fn post_pairing_offer(
    hub: &str,
    offer: &PairingOffer,
    opts: &HubCallOptions,
) -> Result<()> {
    post(hub, "/identity/pairing/offer", offer, opts).await
}

pub async fn post_pairing_claim(
    hub: &str,
    claim: &PairingClaim,
    opts: &HubCallOptions,
) -> Result<()> {
    post(hub, "/identity/pairing/claim", claim, opts).await
}

pub async fn post_pairing_complete(
    hub: &str,
    complete: &PairingComplete,
    opts: &HubCallOptions,
) -> Result<()> {
    post(hub, "/identity/pairing/complete", complete, opts).await
}

async fn post<T: serde::Serialize>(
    hub: &str,
    path: &str,
    body: &T,
    opts: &HubCallOptions,
) -> Result<()> {
    let body = serde_json::to_value(body).map_err(|e| Error::Request(e.to_string()))?;
    hub_call(hub, Method::POST, path, Some(&body), &[], opts)
        .await
        .map(|_| ())
}

pub async fn get_pairing_status(
    hub: &str,
    token: &str,
    opts: &HubCallOptions,
) -> Result<PairingStatus> {
    let path = format!("/identity/pairing/status/{}", encode(token));
    hub_json(hub, Method::GET, &path, None, opts).await
}

async fn poll_status(
    hub: &str,
    token: &str,
    done: impl Fn(&PairingStatus) -> bool,
    opts: &PairingPollOptions,
) -> Result<PairingStatus> {
    let deadline = Instant::now() + opts.timeout;
    loop {
        match get_pairing_status(hub, token, &opts.call).await {
            Ok(PairingStatus::Expired) => return Err(PairingError::Expired.into()),
            Ok(status) if done(&status) => return Ok(status),
            Ok(_) => {}
            // "not now" is not an answer: keep polling until the offer lapses
            Err(Error::Transient { .. }) => {}
            Err(e) => return Err(e),
        }
        if Instant::now() >= deadline {
            return Err(PairingError::Timeout.into());
        }
        tokio::time::sleep(opts.interval).await;
    }
}

/// 16 random bytes as hex.
pub fn generate_pairing_token() -> String {
    let mut b = [0u8; 16];
    rand::rng().fill(&mut b);
    hex::encode(b)
}

/// A fresh 32-byte seed for the new device's own subkey.
pub fn generate_subkey_seed() -> [u8; 32] {
    let mut b = [0u8; 32];
    rand::rng().fill(&mut b);
    b
}

/// What two devices compare while pairing: the first 8 bytes of the new
/// device's key as `ab:cd:...`. The new device shows its own, the existing one
/// shows the claim's, and the user approves only when they match; otherwise a
/// hub relaying the offer could post a claim of its own and be handed a
/// master-signed cert and the wrapped DM key.
pub fn device_fingerprint(pubkey_hex: &str) -> String {
    let lower = pubkey_hex.to_lowercase();
    lower
        .as_bytes()
        .chunks(2)
        .take(8)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(":")
}

// --- Existing device ---

#[derive(Clone, Debug)]
pub struct PairingHost {
    pub offer: PairingOffer,
    /// The pairing code to show: the signed offer, verbatim JSON.
    pub code: String,
    pub hub_url: String,
}

#[derive(Clone, Debug)]
pub struct CreatePairingOffer {
    /// Hubs the new device may claim on. Default: just `hub`.
    pub home_hubs: Option<Vec<String>>,
    /// Seconds the offer lives. Default 300.
    pub ttl_seconds: u64,
    pub now: u64,
    /// Default: a fresh random token.
    pub token: Option<String>,
}

impl Default for CreatePairingOffer {
    fn default() -> Self {
        Self {
            home_hubs: None,
            ttl_seconds: 300,
            now: now_secs(),
            token: None,
        }
    }
}

/// Existing device, step 1: signs an offer as the master and posts it to
/// `hub`. `entropy` is the seed of the identity that holds the master.
pub async fn create_pairing_offer(
    hub: &str,
    entropy: &[u8; 32],
    spec: CreatePairingOffer,
    opts: &HubCallOptions,
) -> Result<PairingHost> {
    let hub_url = hub_base(hub)?;
    let offer = build_pairing_offer(
        &master_seed_from_entropy(entropy)?,
        spec.home_hubs.unwrap_or_else(|| vec![hub_url.clone()]),
        &spec.token.unwrap_or_else(generate_pairing_token),
        spec.now,
        spec.now + spec.ttl_seconds,
    );
    post_pairing_offer(&hub_url, &offer, opts).await?;
    let code = serde_json::to_string(&offer).map_err(|e| Error::Request(e.to_string()))?;
    Ok(PairingHost {
        offer,
        code,
        hub_url,
    })
}

#[derive(Clone, Debug)]
pub struct PairingClaimInfo {
    pub subkey_pubkey: String,
    pub device_label: String,
    /// What the user compares with the one the new device shows.
    pub fingerprint: String,
}

/// Existing device, step 2: waits for the new device's claim. Errors with
/// `PairingError::{Expired, Timeout}`.
pub async fn await_pairing_claim(
    host: &PairingHost,
    opts: &PairingPollOptions,
) -> Result<PairingClaimInfo> {
    let status = poll_status(
        &host.hub_url,
        &host.offer.pairing_token,
        |s| matches!(s, PairingStatus::Claimed { .. }),
        opts,
    )
    .await?;
    let PairingStatus::Claimed {
        subkey_pubkey,
        device_label,
    } = status
    else {
        return Err(PairingError::WrongIdentity.into());
    };
    Ok(PairingClaimInfo {
        fingerprint: device_fingerprint(&subkey_pubkey),
        subkey_pubkey,
        device_label,
    })
}

#[derive(Clone, Debug)]
pub struct ApprovePairing {
    pub now: u64,
    /// A prefs-blob key ([`derive_prefs_blob_key`](crate::master::derive_prefs_blob_key))
    /// to hand over too; otherwise the new device starts fresh.
    pub blob_key: Option<[u8; 32]>,
    /// "Transfer message history?": what this device can show of every
    /// conversation ([`Dms::export_history`](crate::Dms::export_history)),
    /// sealed and uploaded for the new device. `None` sends none.
    pub history: Option<Vec<HistoryMessage>>,
    /// Keep attachments in the history bundle; drop them when it would be too large.
    pub include_attachments: bool,
}

impl Default for ApprovePairing {
    fn default() -> Self {
        Self {
            now: now_secs(),
            blob_key: None,
            history: None,
            include_attachments: true,
        }
    }
}

/// Existing device, step 3, after the user has matched the fingerprints:
/// issues the new device a master-signed cert, wraps the prefs-blob key for
/// it and, when asked, uploads the message history sealed under a fresh key
/// wrapped for it. Returns the cert.
pub async fn approve_pairing(
    host: &PairingHost,
    entropy: &[u8; 32],
    claim: &PairingClaimInfo,
    spec: ApprovePairing,
    opts: &HubCallOptions,
) -> Result<SubkeyCert> {
    let cert = build_subkey_cert(
        &master_seed_from_entropy(entropy)?,
        SubkeyCertSpec {
            subkey_pubkey: claim.subkey_pubkey.clone(),
            device_label: claim.device_label.clone(),
            issued_at: spec.now,
            not_after: None,
            fallback_hubs: vec![host.hub_url.clone()],
        },
    );
    let wrapped_blob_key_hex = match &spec.blob_key {
        Some(key) => ecies::wrap_blob_key(key, &claim.subkey_pubkey)?,
        None => String::new(),
    };
    let mut complete = PairingComplete {
        pairing_token: host.offer.pairing_token.clone(),
        cert: cert.clone(),
        wrapped_blob_key_hex,
        wrapped_history_key_hex: None,
        history_sha256: None,
    };
    if let Some(history) = &spec.history {
        let sealed = seal_history(history, spec.include_attachments)
            .map_err(|e| Error::Request(format!("history: {e}")))?;
        upload_history(
            &host.hub_url,
            &host.offer.pairing_token,
            &sealed.bundle,
            opts,
        )
        .await?;
        complete.wrapped_history_key_hex =
            Some(ecies::wrap_blob_key(&sealed.key, &claim.subkey_pubkey)?);
        complete.history_sha256 = Some(sealed.sha256);
    }
    post_pairing_complete(&host.hub_url, &complete, opts).await?;
    Ok(cert)
}

// --- New device ---

/// Reads and checks a pairing code: JSON, a valid master signature, not
/// expired at `now` (unix seconds). Errors with `PairingError::{InvalidCode, Expired}`.
pub fn parse_pairing_code(code: &str, now: u64) -> Result<PairingOffer> {
    let offer: PairingOffer =
        serde_json::from_str(code.trim()).map_err(|_| PairingError::InvalidCode)?;
    if offer.pairing_token.is_empty()
        || offer.master_pubkey.is_empty()
        || offer.home_hubs.is_empty()
        || !verify_pairing_offer(&offer)
    {
        return Err(PairingError::InvalidCode.into());
    }
    if offer.expires_at <= now {
        return Err(PairingError::Expired.into());
    }
    Ok(offer)
}

pub struct ClaimedPairing {
    pub offer: PairingOffer,
    pub subkey_seed: [u8; 32],
    pub subkey_pubkey: String,
    pub device_label: String,
    /// The hub that took the claim.
    pub hub_url: String,
    /// Show this on the new device; the user matches it against the existing one.
    pub fingerprint: String,
}

impl std::fmt::Debug for ClaimedPairing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClaimedPairing")
            .field("subkey_pubkey", &self.subkey_pubkey)
            .field("hub_url", &self.hub_url)
            .finish_non_exhaustive()
    }
}

/// New device, step 1: claims the offer on its first reachable home hub with a
/// fresh subkey (any of them can take it, so one hostile or down hub does not
/// block pairing). `subkey_seed` supplies the seed instead of drawing one.
/// Errors with `PairingError::Unreachable` when no hub takes it.
pub async fn claim_pairing(
    offer: &PairingOffer,
    device_label: &str,
    subkey_seed: Option<[u8; 32]>,
    opts: &HubCallOptions,
) -> Result<ClaimedPairing> {
    let seed = subkey_seed.unwrap_or_else(generate_subkey_seed);
    let subkey_pubkey = public_key_of(&seed);
    let label = match device_label.trim() {
        "" => "New device",
        l => l,
    }
    .to_string();
    let claim = build_pairing_claim(&seed, &offer.pairing_token, &subkey_pubkey, &label);
    for hub in &offer.home_hubs {
        if post_pairing_claim(hub, &claim, opts).await.is_ok() {
            return Ok(ClaimedPairing {
                offer: offer.clone(),
                subkey_seed: seed,
                fingerprint: device_fingerprint(&subkey_pubkey),
                subkey_pubkey,
                device_label: label,
                hub_url: hub.trim_end_matches('/').to_string(),
            });
        }
    }
    Err(PairingError::Unreachable.into())
}

pub struct PairedDevice {
    pub subkey_seed: [u8; 32],
    pub cert: SubkeyCert,
    /// The prefs-blob key, when the other device handed it over.
    pub blob_key: Option<[u8; 32]>,
    /// The message history the other device sent, checked against its hash:
    /// import it with [`Dms::import_history`](crate::Dms::import_history).
    pub history: Option<Vec<HistoryMessage>>,
    /// Why history that was sent could not be read; the pairing still stands.
    pub history_error: Option<String>,
}

impl std::fmt::Debug for PairedDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairedDevice")
            .field("cert", &self.cert)
            .finish_non_exhaustive()
    }
}

impl PairedDevice {
    /// A login-ready identity: the device key, presenting the cert.
    pub fn identity(&self) -> Result<Identity> {
        Ok(Identity::device(self.subkey_seed, self.cert.clone())?)
    }
}

/// New device, step 2: waits for the existing device to approve, then checks
/// what came back. The cert must name the master the code named and this
/// device's subkey with a valid signature: the hub must not pick which identity
/// this device joins (`PairingError::WrongIdentity` otherwise).
pub async fn await_pairing_complete(
    claimed: &ClaimedPairing,
    opts: &PairingPollOptions,
) -> Result<PairedDevice> {
    let status = poll_status(
        &claimed.hub_url,
        &claimed.offer.pairing_token,
        |s| matches!(s, PairingStatus::Complete { .. }),
        opts,
    )
    .await?;
    let PairingStatus::Complete {
        cert,
        wrapped_blob_key_hex,
        wrapped_history_key_hex,
        history_sha256,
    } = status
    else {
        return Err(PairingError::WrongIdentity.into());
    };
    if cert.master_pubkey != claimed.offer.master_pubkey
        || cert.subkey_pubkey != claimed.subkey_pubkey
        || cert.verify().is_err()
    {
        return Err(PairingError::WrongIdentity.into());
    }
    // A missing or corrupt wrap degrades this device to a fresh prefs blob or
    // no history; the pairing still stands.
    let (mut history, mut history_error) = (None, None);
    if let (Some(wrapped), Some(sha)) = (wrapped_history_key_hex, history_sha256) {
        match ecies::unwrap_blob_key(&wrapped, &claimed.subkey_seed) {
            Err(e) => history_error = Some(format!("the history key did not open: {e}")),
            Ok(key) => {
                match download_history(&claimed.hub_url, &claimed.offer.pairing_token, &opts.call)
                    .await
                {
                    Ok(Some(bundle)) => match open_history(&bundle, &key, &sha) {
                        Ok(h) => history = Some(h),
                        Err(e) => history_error = Some(format!("history {e}")),
                    },
                    Ok(None) => {
                        history_error =
                            Some("the history bundle was already downloaded or has expired".into())
                    }
                    Err(e) => history_error = Some(e.to_string()),
                }
            }
        }
    }
    let blob_key = Some(wrapped_blob_key_hex)
        .filter(|w| !w.is_empty())
        .and_then(|w| ecies::unwrap_blob_key(&w, &claimed.subkey_seed).ok());
    Ok(PairedDevice {
        subkey_seed: claimed.subkey_seed,
        cert,
        blob_key,
        history,
        history_error,
    })
}
