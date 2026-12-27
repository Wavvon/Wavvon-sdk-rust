//! Pairing a new device to an identity (multi-device.md, identity-control.md
//! §8). Only the master links a device. All calls go to an explicit hub and
//! carry no session: the offer and the claim carry their own signatures and the
//! token gates the rest.

use std::time::{Duration, Instant};

use rand::RngExt;
use reqwest::Method;
use wavvon_identity::ControlChain;

use crate::client::encode;
use crate::control::{
    compare_chains, from_every_hub, get_control_chain, to_every_hub, ChainVerdict,
};
use crate::ecies;
use crate::error::{Error, PairingError, Result};
use crate::history::{
    download_history, open_history, seal_history, upload_history, HistoryMessage,
};
use crate::hub_http::{hub_base, hub_call, hub_json, hub_now, HubCallOptions};
use crate::identity::{unix_now, CertOptions, Identity};
use crate::identity_wire::{
    build_pairing_claim, verify_pairing_offer, PairingClaim, PairingComplete, PairingOffer,
    PairingStatus, SubkeyCert,
};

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

async fn poll_status_any(
    hubs: &[String],
    token: &str,
    done: impl Fn(&PairingStatus) -> bool,
    opts: &PairingPollOptions,
) -> Result<(String, PairingStatus)> {
    let deadline = Instant::now() + opts.timeout;
    loop {
        let polls = from_every_hub(hubs, |hub| async move {
            get_pairing_status(&hub, token, &opts.call).await
        })
        .await;
        for (hub, poll) in polls {
            match poll {
                Ok(PairingStatus::Expired) => return Err(PairingError::Expired.into()),
                Ok(PairingStatus::Refused) => return Err(PairingError::Refused.into()),
                Ok(status) if done(&status) => return Ok((hub.clone(), status)),
                Ok(_) => {}
                // "not now" is not an answer: keep polling until the offer lapses
                Err(Error::Transient { .. }) => {}
                Err(e) if hubs.len() == 1 => return Err(e),
                Err(_) => {}
            }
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
/// controller-signed cert and the wrapped DM key.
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

// --- Master ---

#[derive(Clone, Debug)]
pub struct PairingHost {
    pub offer: PairingOffer,
    /// The pairing code to show: the signed offer, verbatim JSON.
    pub code: String,
    /// The first home hub that took the offer (updated to the one that took the claim).
    pub hub_url: String,
    /// Every home hub that took it: the new device claims on one of them.
    pub hubs: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct CreatePairingOffer {
    /// Seconds the offer lives. Default 300.
    pub ttl_seconds: u64,
    /// When it was issued. Default: the clock of the first home hub that answers.
    pub now: Option<u64>,
    /// Default: a fresh random token.
    pub token: Option<String>,
}

impl Default for CreatePairingOffer {
    fn default() -> Self {
        Self {
            ttl_seconds: 300,
            now: None,
            token: None,
        }
    }
}

/// Master, step 1: signs an offer against the head and posts it to every home
/// hub (the new device may claim on any). `home_hubs` is the identity's home
/// hub list: linking needs one ([`Error::NoHomeHub`] when it is empty). Errors
/// when no hub took the offer.
pub async fn create_pairing_offer(
    identity: &Identity,
    home_hubs: &[String],
    spec: CreatePairingOffer,
    opts: &HubCallOptions,
) -> Result<PairingHost> {
    let hubs = home_hubs
        .iter()
        .map(|h| hub_base(h))
        .collect::<Result<Vec<_>>>()?;
    if hubs.is_empty() {
        return Err(Error::NoHomeHub);
    }
    let now = match spec.now {
        Some(now) => now,
        None => first_hub_now(&hubs, opts).await?,
    };
    let offer = identity.sign_pairing_offer(
        hubs.clone(),
        &spec.token.unwrap_or_else(generate_pairing_token),
        now,
        now + spec.ttl_seconds,
    )?;
    let out = to_every_hub(&hubs, |hub| {
        let offer = offer.clone();
        async move { post_pairing_offer(&hub, &offer, opts).await }
    })
    .await;
    if out.accepted.is_empty() {
        return Err(out
            .failed
            .into_iter()
            .next()
            .map_or(PairingError::Unreachable.into(), |(_, e)| e));
    }
    let code = serde_json::to_string(&offer).map_err(|e| Error::Request(e.to_string()))?;
    Ok(PairingHost {
        offer,
        code,
        hub_url: out.accepted[0].clone(),
        hubs: out.accepted,
    })
}

async fn first_hub_now(hubs: &[String], opts: &HubCallOptions) -> Result<u64> {
    let mut refused = None;
    for (_, answer) in from_every_hub(hubs, |hub| async move { hub_now(&hub, opts).await }).await {
        match answer {
            Ok(now) => return Ok(now),
            Err(e) => refused = refused.or(Some(e)),
        }
    }
    Err(refused.unwrap_or_else(|| PairingError::Unreachable.into()))
}

#[derive(Clone, Debug)]
pub struct PairingClaimInfo {
    pub subkey_pubkey: String,
    pub device_label: String,
    /// What the user compares with the one the new device shows.
    pub fingerprint: String,
}

/// Master, step 2: waits for the new device's claim on any home hub that took
/// the offer. Errors with `PairingError::{Expired, Timeout}`.
pub async fn await_pairing_claim(
    host: &mut PairingHost,
    opts: &PairingPollOptions,
) -> Result<PairingClaimInfo> {
    let hubs = if host.hubs.is_empty() {
        vec![host.hub_url.clone()]
    } else {
        host.hubs.clone()
    };
    let (hub, status) = poll_status_any(
        &hubs,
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
    host.hub_url = hub;
    Ok(PairingClaimInfo {
        fingerprint: device_fingerprint(&subkey_pubkey),
        subkey_pubkey,
        device_label,
    })
}

#[derive(Clone)]
pub struct ApprovePairing {
    pub now: u64,
    /// Hand the prefs-blob key this identity holds to the new device (default
    /// true); otherwise the new device starts fresh.
    pub hand_blob_key: bool,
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
            now: unix_now(),
            hand_blob_key: true,
            history: None,
            include_attachments: true,
        }
    }
}

/// Master, instead of step 3, when the fingerprints do not match or the device
/// is not wanted: ends the offer on every home hub that took it, so the new
/// device stops waiting (`PairingError::Refused`). A hub older than this
/// answers 404 and the new device waits until the offer expires.
pub async fn refuse_pairing(host: &PairingHost, opts: &HubCallOptions) -> Result<()> {
    let body = serde_json::json!({ "pairing_token": host.offer.pairing_token });
    let body = &body;
    to_every_hub(&host.hubs, |hub| async move {
        post(&hub, "/identity/pairing/refuse", body, opts).await
    })
    .await;
    Ok(())
}

/// Master, step 3, after the user has matched the fingerprints: issues the new
/// device a cert in the head's era and, when asked, uploads the message
/// history sealed under a fresh key wrapped for the new device. The new device
/// makes its own DM key. Returns the cert.
pub async fn approve_pairing(
    host: &PairingHost,
    identity: &Identity,
    claim: &PairingClaimInfo,
    spec: ApprovePairing,
    opts: &HubCallOptions,
) -> Result<SubkeyCert> {
    let cert = identity.issue_cert(
        &claim.subkey_pubkey,
        &claim.device_label,
        CertOptions {
            issued_at: Some(spec.now),
            not_after: None,
            fallback_hubs: vec![host.hub_url.clone()],
        },
    )?;
    let blob_key = spec.hand_blob_key.then(|| identity.blob_key()).flatten();
    let mut complete = PairingComplete {
        pairing_token: host.offer.pairing_token.clone(),
        cert: cert.clone(),
        wrapped_blob_key_hex: match blob_key {
            Some(key) => ecies::wrap_blob_key(&key, &claim.subkey_pubkey)?,
            None => String::new(),
        },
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

/// Reads a pairing code: JSON of the right shape, not expired at `now` (unix
/// seconds). The signature is checked by [`claim_pairing`] against the
/// identity's chain, which it reads first. Errors with
/// `PairingError::{InvalidCode, Expired}`.
pub fn parse_pairing_code(code: &str) -> Result<PairingOffer> {
    let offer: PairingOffer =
        serde_json::from_str(code.trim()).map_err(|_| PairingError::InvalidCode)?;
    let hex64 = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
    if offer.pairing_token.is_empty() || !hex64(&offer.identity_id) || offer.home_hubs.is_empty() {
        return Err(PairingError::InvalidCode.into());
    }
    Ok(offer)
}

pub struct ClaimedPairing {
    pub offer: PairingOffer,
    /// The chain the offer verified under (read from the claiming hub,
    /// self-certifying from the id in the code).
    pub chain: ControlChain,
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

/// Whether the identity's master signed the offer before its control chain
/// moved on.
fn is_outdated_offer(offer: &PairingOffer, chain: &ControlChain) -> bool {
    let records = chain.records();
    offer.control_seq < chain.sequence()
        && records
            .get(offer.control_seq as usize)
            .and_then(|r| r.hash().ok())
            .is_some_and(|h| h == offer.head_hash)
        && chain
            .verify_controller_signature(
                offer.control_seq,
                &offer.to_signing_bytes(),
                &offer.signature,
            )
            .is_ok()
}

/// New device, step 1: on its first reachable home hub, reads the identity's
/// chain, checks the offer was signed by the head's controller against that
/// head, and claims it with a fresh subkey (any home hub can take it, so one
/// hostile or down hub does not block pairing). `subkey_seed` supplies the
/// seed instead of drawing one. Errors with `PairingError::WrongIdentity` when
/// no hub serves a chain the offer verifies under, `Expired` when any hub
/// shows the chain moved on since the offer (the master makes a new one), `Unreachable` when
/// none answers.
pub async fn claim_pairing(
    offer: &PairingOffer,
    device_label: &str,
    subkey_seed: Option<[u8; 32]>,
    opts: &HubCallOptions,
) -> Result<ClaimedPairing> {
    let seed = subkey_seed.unwrap_or_else(generate_subkey_seed);
    let subkey_pubkey = hex::encode(
        ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes(),
    );
    let label = match device_label.trim() {
        "" => "New device",
        l => l,
    }
    .to_string();
    let claim = build_pairing_claim(&seed, &offer.pairing_token, &subkey_pubkey, &label);
    let mut mismatch = false;
    let mut gone = false;
    let chains = from_every_hub(&offer.home_hubs, |hub| async move {
        get_control_chain(&hub, &offer.identity_id, opts).await
    })
    .await;
    // One hub showing the newer chain settles it: the master no longer takes
    // this code, even where a hub that is behind still would.
    if chains
        .iter()
        .any(|(_, c)| matches!(c, Ok(Some(c)) if is_outdated_offer(offer, c)))
    {
        return Err(PairingError::Expired.into());
    }
    for (hub, chain) in &chains {
        let Ok(Some(chain)) = chain else {
            continue;
        };
        let chain = chain.clone();
        if !verify_pairing_offer(offer, &chain) {
            mismatch = true;
            continue;
        }
        if let Err(e) = post_pairing_claim(hub, &claim, opts).await {
            gone |= matches!(
                e,
                Error::Status {
                    status: 404 | 410,
                    ..
                }
            );
            continue;
        }
        return Ok(ClaimedPairing {
            offer: offer.clone(),
            chain,
            subkey_seed: seed,
            fingerprint: device_fingerprint(&subkey_pubkey),
            subkey_pubkey,
            device_label: label,
            hub_url: hub.trim_end_matches('/').to_string(),
        });
    }
    Err(if gone {
        PairingError::Expired
    } else if mismatch {
        PairingError::WrongIdentity
    } else {
        PairingError::Unreachable
    }
    .into())
}

pub struct PairedDevice {
    /// This device's keys: a linked device of the identity, ready to log in.
    /// Persist `identity.to_json()`.
    pub identity: Identity,
    pub cert: SubkeyCert,
    /// The prefs-blob key, when the master handed it over (also stored in `identity`).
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

/// New device, step 2: waits for the master to approve, then checks what came
/// back. The cert must name the identity the code named and this device's
/// subkey, signed by the head's controller: the hub must not pick which
/// identity this device joins. A chain that moved on since the claim is read
/// again and must extend the one the code verified under
/// (`PairingError::WrongIdentity` otherwise).
pub async fn await_pairing_complete(
    claimed: &ClaimedPairing,
    opts: &PairingPollOptions,
) -> Result<PairedDevice> {
    let (_, status) = poll_status_any(
        std::slice::from_ref(&claimed.hub_url),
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
    if cert.identity_id != claimed.offer.identity_id || cert.subkey_pubkey != claimed.subkey_pubkey
    {
        return Err(PairingError::WrongIdentity.into());
    }
    let mut chain = claimed.chain.clone();
    if chain.verify_cert(&cert).is_err() {
        let id = &claimed.offer.identity_id;
        chain = get_control_chain(&claimed.hub_url, id, &opts.call)
            .await?
            .filter(|c| {
                matches!(
                    compare_chains(&claimed.chain, c, None),
                    Ok(ChainVerdict::Advances)
                ) && c.verify_cert(&cert).is_ok()
            })
            .ok_or(PairingError::WrongIdentity)?;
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
    let identity = Identity::from_pairing(
        claimed.subkey_seed,
        cert.clone(),
        chain.records(),
        &claimed.device_label,
        blob_key,
    )?;
    Ok(PairedDevice {
        identity,
        cert,
        blob_key,
        history,
        history_error,
    })
}
