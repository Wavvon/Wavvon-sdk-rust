//! Recovery by guardians over REST (identity-recovery-guardians.md,
//! identity-recovery-flow.md): the master sets up the guardians and signs the
//! policy; a recovering device opens a request, proves factors, waits, and
//! completes it with a recovery record; the master can cancel; a friend
//! approves; a hub admin decides. The SDK exposes the actions; the program
//! decides when to take them. The envelopes, the evidence checks and the
//! WebAuthn verifier are `wavvon-identity`'s.

use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use wavvon_identity::{
    friend_commitment, preferred_chain, ControlChain, ControlRecord, ControllerKey, DeviceSubkey,
    Factor, FactorKind, FactorProof, GuardianAcceptance, GuardianApproval, PasskeyCredential,
    PolicyHub, RecoveryCancel, RecoveryEvidence, RecoveryPolicy, RecoveryRequest, RecoveryVouch,
};

use crate::client::{encode, Client};
use crate::control::{
    from_every_hub, get_control_chain, post_control_chain, to_every_hub, ChainVerdict, FanOut,
};
use crate::error::{Error, Result};
use crate::home_hub::{get_home_hub_designation, home_hub_list_hash, HomeHubList};
use crate::hub_http::{hub_base, hub_call, hub_json, hub_now, HubCallOptions};
use crate::identity::{unix_now, ChainChange, Identity, RecoveryPolicyBody};
use crate::identity_control::{live_state, refresh_control};

pub use wavvon_identity::RecoveryPhrase;

fn rand_hex(n: usize) -> String {
    use rand::RngExt;
    let mut b = vec![0u8; n];
    rand::rng().fill(&mut b[..]);
    hex::encode(b)
}

fn seed32() -> [u8; 32] {
    use rand::RngExt;
    let mut b = [0u8; 32];
    rand::rng().fill(&mut b);
    b
}

/// One spelling per hub: scheme and host in lower case, no slash at the end.
fn trim(u: &str) -> String {
    let u = u.trim().trim_end_matches('/');
    let Some((scheme, rest)) = u.split_once("://") else {
        return u.to_string();
    };
    let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    format!(
        "{}://{}{path}",
        scheme.to_ascii_lowercase(),
        host.to_ascii_lowercase()
    )
}

fn chain_err(e: impl std::fmt::Display) -> Error {
    Error::ControlChain(e.to_string())
}

fn seed_from_hex(h: &str) -> Result<[u8; 32]> {
    hex::decode(h)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| Error::Crypto("a seed is not 32 bytes of hex".into()))
}

// ---- reading ----

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryLookupHit {
    pub identity_id: String,
    pub policy_sequence: u64,
}

/// The identities whose policy holds this recovery phrase (by its public key,
/// [`RecoveryPhrase::public_key_hex`]). For a device that has only the words.
pub async fn lookup_recovery_phrase(
    hub: &str,
    phrase_pubkey: &str,
    opts: &HubCallOptions,
) -> Result<Vec<RecoveryLookupHit>> {
    let path = format!(
        "/identity/recovery-lookup?phrase_pubkey={}",
        encode(phrase_pubkey)
    );
    hub_json(hub, Method::GET, &path, None, opts).await
}

/// A policy a recovery may still start from after a change, with every
/// guardian proven.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EarlierRecoveryPolicy {
    pub based_on_seq: u64,
    pub policy: RecoveryPolicy,
    pub home_hubs: HomeHubList,
    /// Unix seconds: a request must be opened before this.
    pub until: i64,
}

/// What a hub's way back offers (identity-recovery-flow.md §4), newest first.
/// Empty on a hub without `recovery.anchored`.
pub async fn get_earlier_recovery_policies(
    hub: &str,
    identity_id: &str,
    opts: &HubCallOptions,
) -> Result<Vec<EarlierRecoveryPolicy>> {
    let path = format!("/identity/{}/recovery/earlier", encode(identity_id));
    let resp = hub_call(hub, Method::GET, &path, None, &[404], opts).await?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(Vec::new());
    }
    resp.json().await.map_err(|e| Error::Decode(e.to_string()))
}

/// A policy a recovery can start from now.
#[derive(Clone, Debug)]
pub struct RecoveryStartPoint {
    /// The chain up to the record the recovery will extend.
    pub chain: ControlChain,
    pub policy: RecoveryPolicy,
    pub home_hubs: HomeHubList,
    /// Set on a policy replaced since: when its way back ends. Every guardian
    /// is needed then, not the threshold.
    pub until: Option<i64>,
}

/// The chain as it was at record `seq`, when that record carries the policy.
fn base_with_policy(chain: &ControlChain, seq: u64, policy_hash: &str) -> Option<ControlChain> {
    let at = usize::try_from(seq).ok()?;
    let record = chain.records().get(at)?;
    if !record.carried_records.iter().any(|h| h == policy_hash) {
        return None;
    }
    wavvon_identity::verify_control_chain(chain.identity_id(), &chain.records()[..=at]).ok()
}

/// Every policy a recovery of `identity_id` can start from, as `hubs` serve
/// them and the chain confirms them: the live one first, then the earlier
/// ones, newest first.
pub async fn recovery_policies(
    identity_id: &str,
    hubs: &[String],
    opts: &HubCallOptions,
) -> Result<Vec<RecoveryStartPoint>> {
    let chains: Vec<ControlChain> = from_every_hub(hubs, |hub| async move {
        get_control_chain(&hub, identity_id, opts).await
    })
    .await
    .into_iter()
    .filter_map(|(_, a)| a.ok().flatten())
    .collect();
    let head = chains
        .iter()
        .cloned()
        .reduce(preferred_chain)
        .ok_or_else(|| chain_err("no hub served the identity's control chain"))?;
    let head_ref = &head;
    let held = from_every_hub(hubs, |hub| async move {
        Ok::<_, Error>(tokio::join!(
            get_recovery_policy(&hub, identity_id, opts),
            get_home_hub_designation(&hub, identity_id, Some(head_ref), opts),
            get_earlier_recovery_policies(&hub, identity_id, opts),
        ))
    })
    .await;
    let mut found: Vec<(String, RecoveryStartPoint)> = Vec::new();
    let mut add = |chain: &ControlChain,
                   seq: u64,
                   policy: RecoveryPolicy,
                   list: HomeHubList,
                   until: Option<i64>| {
        let (Ok(hash), Ok(list_hash)) = (policy.record_hash(), home_hub_list_hash(&list)) else {
            return;
        };
        let Some(base) = base_with_policy(chain, seq, &hash) else {
            return;
        };
        let signed = base.verify_signed_record(
            policy.control_seq,
            &policy.to_signing_bytes(),
            &policy.signature,
            &hash,
        );
        if signed.is_err() || base.verify_home_hub_list(&list).is_err() {
            return;
        }
        let key = format!(
            "{}|{hash}|{list_hash}",
            base.head_hash().unwrap_or_default()
        );
        match found.iter_mut().find(|(k, _)| k == &key) {
            Some((_, known)) => {
                known.until = match (known.until, until) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    _ => None,
                }
            }
            None => found.push((
                key,
                RecoveryStartPoint {
                    chain: base,
                    policy,
                    home_hubs: list,
                    until,
                },
            )),
        }
    };
    let held: Vec<_> = held.into_iter().filter_map(|(_, a)| a.ok()).collect();
    let list = held
        .iter()
        .filter_map(|(_, l, _)| l.as_ref().ok().and_then(Option::as_ref))
        .max_by_key(|l| l.sequence)
        .cloned();
    for (policy, _, earlier) in held {
        if let (Ok(Some(policy)), Some(list)) = (policy, &list) {
            add(&head, head.sequence(), policy, list.clone(), None);
        }
        for e in earlier.unwrap_or_default() {
            let Ok(hash) = e.policy.record_hash() else {
                continue;
            };
            if let Some(chain) = chains
                .iter()
                .find(|c| base_with_policy(c, e.based_on_seq, &hash).is_some())
            {
                add(chain, e.based_on_seq, e.policy, e.home_hubs, Some(e.until));
            }
        }
    }
    let mut out: Vec<RecoveryStartPoint> = found.into_iter().map(|(_, s)| s).collect();
    out.sort_by_key(|s| {
        (
            s.until.is_some(),
            std::cmp::Reverse((s.chain.sequence(), s.policy.sequence)),
        )
    });
    Ok(out)
}

/// The policy a hub holds, or `None`. Verify it against the chain:
/// `chain.verify_signed_record(p.control_seq, &p.to_signing_bytes(), &p.signature, &hash)`.
pub async fn get_recovery_policy(
    hub: &str,
    identity_id: &str,
    opts: &HubCallOptions,
) -> Result<Option<RecoveryPolicy>> {
    let path = format!("/identity/{}/recovery-policy", encode(identity_id));
    let resp = hub_call(hub, Method::GET, &path, None, &[404], opts).await?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    resp.json()
        .await
        .map(Some)
        .map_err(|e| Error::Decode(e.to_string()))
}

/// Stores a signed policy on one hub. `publish_recovery_policy` does the whole
/// of it; this is for a caller that chooses the hubs itself, such as one that
/// skips a hub it knows is down and sends it the policy later. A hub refuses a
/// policy its control chain does not carry: [`anchor_recovery_policy`] first.
pub async fn put_recovery_policy(
    hub: &str,
    policy: &RecoveryPolicy,
    opts: &HubCallOptions,
) -> Result<()> {
    let body = serde_json::to_value(policy).map_err(|e| Error::Request(e.to_string()))?;
    let path = format!("/identity/{}/recovery-policy", encode(&policy.identity_id));
    hub_call(hub, Method::PUT, &path, Some(&body), &[], opts)
        .await
        .map(|_| ())
}

/// A hub's key, from `GET /info`: what a policy names for each home hub.
pub async fn hub_pubkey(hub: &str, opts: &HubCallOptions) -> Result<String> {
    let info: Value = hub_json(hub, Method::GET, "/info", None, opts).await?;
    info["public_key"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| Error::Decode(format!("{hub} does not say its key")))
}

/// `{url, hub_pubkey}` for each home hub, read from each hub's `/info`.
pub async fn policy_hubs(urls: &[String], opts: &HubCallOptions) -> Result<Vec<PolicyHub>> {
    from_every_hub(urls, |url| async move { hub_pubkey(&url, opts).await })
        .await
        .into_iter()
        .map(|(url, key)| {
            Ok(PolicyHub {
                url: trim(&url),
                hub_pubkey: key?,
            })
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RequestState {
    Open,
    Cancelled,
    Void,
    Completed,
    Expired,
}

/// A recovery request as a hub sees it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RecoveryRequestView {
    pub request: RecoveryRequest,
    pub request_hash: String,
    pub state: RequestState,
    /// Every guardian proven: no cancel, transfer or new policy until it
    /// completes or expires.
    pub locked: bool,
    /// The policy was replaced since: every guardian is needed.
    #[serde(default)]
    pub earlier: bool,
    /// The master may still cancel it. `None` on a hub without
    /// `recovery.simple`: use [`RecoveryRequestView::can_be_cancelled`].
    #[serde(default)]
    pub cancellable: Option<bool>,
    /// How many guardians this request needs.
    pub threshold: u32,
    pub factor_count: u32,
    pub wait_seconds: u64,
    #[serde(default)]
    pub clock_started_at: Option<u64>,
    #[serde(default)]
    pub wait_ends_at: Option<u64>,
    #[serde(default)]
    pub expires_at: Option<u64>,
    pub proven_factor_ids: Vec<String>,
    pub webauthn_challenge: String,
    #[serde(default)]
    pub vouch: Option<RecoveryVouch>,
    /// Present once the running hub vouched.
    #[serde(default)]
    pub proofs: Option<Vec<FactorProof>>,
}

impl RecoveryRequestView {
    /// Whether the master may still cancel this request, on any hub.
    pub fn can_be_cancelled(&self) -> bool {
        self.cancellable
            .unwrap_or(self.state == RequestState::Open && !self.locked && !self.earlier)
    }
}

fn req_path(identity_id: &str, request_id: &str) -> String {
    format!(
        "/identity/{}/recovery/requests/{}",
        encode(identity_id),
        encode(request_id)
    )
}

/// The open requests a hub holds for an identity (at most three).
pub async fn list_recovery_requests(
    hub: &str,
    identity_id: &str,
    opts: &HubCallOptions,
) -> Result<Vec<RecoveryRequestView>> {
    let path = format!("/identity/{}/recovery/requests", encode(identity_id));
    hub_json(hub, Method::GET, &path, None, opts).await
}

pub async fn get_recovery_request(
    hub: &str,
    identity_id: &str,
    request_id: &str,
    opts: &HubCallOptions,
) -> Result<RecoveryRequestView> {
    hub_json(
        hub,
        Method::GET,
        &req_path(identity_id, request_id),
        None,
        opts,
    )
    .await
}

/// Posts one factor proof to a home hub (the running hub, or any: hubs forward).
pub async fn submit_recovery_proof(
    hub: &str,
    identity_id: &str,
    request_id: &str,
    proof: &FactorProof,
    opts: &HubCallOptions,
) -> Result<RecoveryRequestView> {
    let path = format!("{}/proofs", req_path(identity_id, request_id));
    let body = serde_json::to_value(proof).map_err(|e| Error::Request(e.to_string()))?;
    hub_json(hub, Method::POST, &path, Some(&body), opts).await
}

/// An authenticator code for a TOTP factor, sent to the hub running the
/// request with a signature by the request's new controller key over
/// `totp_code_signing_bytes`. Five wrong codes close it (429).
pub async fn submit_recovery_totp_code(
    hub: &str,
    identity_id: &str,
    request_id: &str,
    factor_id: &str,
    code: &str,
    signature: &str,
    opts: &HubCallOptions,
) -> Result<RecoveryRequestView> {
    let path = format!("{}/totp", req_path(identity_id, request_id));
    let body = json!({ "factor_id": factor_id, "code": code, "signature": signature });
    hub_json(hub, Method::POST, &path, Some(&body), opts).await
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct AllowCredential {
    pub factor_id: String,
    pub credential_id_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct PasskeyProofOptions {
    pub rp_id: String,
    pub hub_pubkey: String,
    /// base64url of the request's WebAuthn challenge.
    pub challenge: String,
    pub allow_credentials: Vec<AllowCredential>,
}

/// What a browser needs to prove a passkey at `hub` for a request.
pub async fn get_passkey_proof_options(
    hub: &str,
    identity_id: &str,
    request_id: &str,
    opts: &HubCallOptions,
) -> Result<PasskeyProofOptions> {
    let path = format!("{}/passkey-options", req_path(identity_id, request_id));
    hub_json(hub, Method::GET, &path, None, opts).await
}

/// The page of `hub` that runs the passkey ceremony for a request: open it in
/// a browser on the device that holds the passkey. The page posts the proof
/// itself; watch the request for the factor to appear among the proven ones.
pub fn passkey_proof_page_url(hub: &str, identity_id: &str, request_id: &str) -> Result<String> {
    Ok(format!(
        "{}/recovery/passkey?identity={}&request={}",
        hub_base(hub)?,
        identity_id,
        encode(request_id)
    ))
}

/// A passkey lookup started at a hub ([`start_passkey_lookup`]).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PasskeyLookupStart {
    pub lookup_id: String,
    /// Open it in a browser on the device that holds the passkey.
    pub page_url: String,
    pub rp_id: String,
    pub expires_at: i64,
}

/// A passkey lookup: `identity_ids` is `None` until the hub's page ran with a
/// passkey that names someone (a wrong one leaves it open for another try).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PasskeyLookup {
    pub rp_id: String,
    pub challenge: String,
    pub expires_at: i64,
    pub identity_ids: Option<Vec<String>>,
}

/// Starts finding an identity by a discoverable passkey at `hub`, for a
/// device that has nothing else (identity-recovery-flow.md §1). No session.
/// Open `page_url` in a browser, then read the result with
/// [`get_passkey_lookup`]. Capability `recovery.passkey.lookup`.
pub async fn start_passkey_lookup(hub: &str, opts: &HubCallOptions) -> Result<PasskeyLookupStart> {
    hub_json(hub, Method::POST, "/recovery/passkey/lookups", None, opts).await
}

/// The state of a passkey lookup (see [`PasskeyLookup`]).
pub async fn get_passkey_lookup(
    hub: &str,
    lookup_id: &str,
    opts: &HubCallOptions,
) -> Result<PasskeyLookup> {
    let path = format!("/recovery/passkey/lookups/{}", encode(lookup_id));
    hub_json(hub, Method::GET, &path, None, opts).await
}

// ---- the recovering device ----

/// What the recovering device keeps while a request runs. It holds secrets:
/// persist it as privately as a key file.
#[derive(Clone, Serialize, Deserialize)]
pub struct RecoveryAttemptState {
    pub format: String,
    pub v: u32,
    pub identity_id: String,
    pub request: RecoveryRequest,
    pub request_hash: String,
    pub running_hub_url: String,
    pub home_hub_urls: Vec<String>,
    pub policy: RecoveryPolicy,
    /// The policy was already replaced when the request was opened.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub earlier: bool,
    /// The hubs the identity was read from, to look for its other policies.
    #[serde(default)]
    pub read_from: Vec<String>,
    pub controller_seed_hex: String,
    pub subkey_seed_hex: String,
    pub device_label: String,
}

impl std::fmt::Debug for RecoveryAttemptState {
    /// The seeds stay out of logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryAttemptState")
            .field("identity_id", &self.identity_id)
            .field("request_hash", &self.request_hash)
            .finish_non_exhaustive()
    }
}

const ATTEMPT_FORMAT: &str = "wavvon.recovery-attempt";

#[derive(Clone, Debug, Default)]
pub struct StartRecovery {
    /// The home hub to run the request at. Default: the first home hub of the
    /// policy that takes it.
    pub running_hub: Option<String>,
    /// The policy to recover under, one of [`recovery_policies`]. Default: the
    /// first of them.
    pub from: Option<RecoveryStartPoint>,
    /// An attempt of this device that the new one takes the place of: the same
    /// keys sign it, and the hubs close the older request.
    pub replaces: Option<RecoveryAttemptState>,
    /// Any hub that knows the identity, to read the chain, home hubs and
    /// policy from. Default: the policy's own.
    pub via: Option<String>,
    pub device_label: String,
    pub request_id: Option<String>,
    pub now: Option<u64>,
}

/// The recovering device, step 1 (identity-recovery-flow.md §1): reads the
/// chain and the policies it can start from ([`recovery_policies`]), makes a
/// new controller key and subkey, and opens a request signed by the new
/// controller at one home hub. A policy replaced less than 30 days ago can
/// still be used, and then needs every guardian
/// ([`RecoveryAttempt::guardians_needed`]).
/// Returns the attempt: persist [`RecoveryAttempt::state`] until it completes.
pub async fn start_recovery(
    identity_id: &str,
    hubs: &[String],
    spec: StartRecovery,
    opts: &HubCallOptions,
) -> Result<RecoveryAttempt> {
    let where_: Vec<String> = spec
        .via
        .iter()
        .chain(hubs.iter())
        .map(|h| trim(h))
        .collect();
    let start = match spec.from {
        Some(start) => start,
        None => recovery_policies(identity_id, &where_, opts)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| Error::Request("this identity has no recovery policy".into()))?,
    };
    let RecoveryStartPoint {
        chain,
        policy,
        home_hubs: list,
        until,
    } = start;
    let (controller_seed, subkey_seed) = match &spec.replaces {
        Some(before) if before.identity_id != identity_id => {
            return Err(Error::Request(
                "the attempt to replace is for another identity".into(),
            ))
        }
        Some(before) => (
            seed_from_hex(&before.controller_seed_hex)?,
            seed_from_hex(&before.subkey_seed_hex)?,
        ),
        None => (seed32(), seed32()),
    };
    let controller = ControllerKey::from_secret_bytes(&controller_seed);
    let subkey = DeviceSubkey::from_secret_bytes(&subkey_seed, spec.device_label.clone());
    let candidates: Vec<PolicyHub> = match &spec.running_hub {
        Some(h) => vec![policy
            .home_hubs
            .iter()
            .find(|p| trim(&p.url) == trim(h))
            .cloned()
            .unwrap_or(PolicyHub {
                url: trim(h),
                hub_pubkey: String::new(),
            })],
        None => {
            // The hub the user went to comes first (identity-recovery-flow.md §1).
            let mut hubs = policy.home_hubs.clone();
            hubs.sort_by_key(|h| {
                let url = trim(&h.url);
                where_
                    .iter()
                    .position(|w| *w == url)
                    .unwrap_or(where_.len())
            });
            hubs
        }
    };
    let policy_hash = policy.record_hash().map_err(chain_err)?;
    let home_hubs_hash = home_hub_list_hash(&list)?;
    // The request opens at one hub: try those that answer first, so a home
    // hub that is down is not the one waited on.
    let urls: Vec<String> = candidates.iter().map(|h| h.url.clone()).collect();
    let up: Vec<bool> = from_every_hub(&urls, |url| async move { hub_pubkey(&url, opts).await })
        .await
        .into_iter()
        .map(|(_, a)| a.is_ok())
        .collect();
    let mut candidates: Vec<(bool, PolicyHub)> = up.into_iter().zip(candidates).collect();
    candidates.sort_by_key(|(up, _)| !*up);
    let mut last: Option<Error> = None;
    for (_, hub) in candidates {
        let running = if hub.hub_pubkey.is_empty() {
            hub_pubkey(&hub.url, opts).await?
        } else {
            hub.hub_pubkey.clone()
        };
        let opened_at = match spec.now {
            Some(now) => now,
            None => match hub_now(&hub.url, opts).await {
                Ok(now) => now,
                Err(e) => {
                    last = Some(e);
                    continue;
                }
            },
        };
        let mut request = RecoveryRequest {
            identity_id: identity_id.to_string(),
            request_id: spec.request_id.clone().unwrap_or_else(|| rand_hex(16)),
            running_hub: running,
            based_on_seq: chain.sequence(),
            policy_hash: policy_hash.clone(),
            home_hubs_hash: home_hubs_hash.clone(),
            new_controller: controller.public_key_hex(),
            new_subkey: subkey.public_key_hex(),
            device_label: spec.device_label.clone(),
            // Later than the one it replaces, so every hub agrees on the newest.
            opened_at: opened_at.max(
                spec.replaces
                    .as_ref()
                    .map_or(0, |b| b.request.opened_at + 1),
            ),
            signature: String::new(),
        };
        request.signature = controller.sign_hex(&request.to_signing_bytes());
        let path = format!("/identity/{}/recovery/requests", encode(identity_id));
        let body = serde_json::to_value(&request).map_err(|e| Error::Request(e.to_string()))?;
        if let Err(e) = hub_call(&hub.url, Method::POST, &path, Some(&body), &[], opts).await {
            last = Some(e);
            continue;
        }
        let request_hash = request.request_hash().map_err(chain_err)?;
        return RecoveryAttempt::new(RecoveryAttemptState {
            format: ATTEMPT_FORMAT.into(),
            v: 1,
            identity_id: identity_id.to_string(),
            request,
            request_hash,
            running_hub_url: trim(&hub.url),
            home_hub_urls: policy.home_hubs.iter().map(|h| trim(&h.url)).collect(),
            policy,
            earlier: until.is_some(),
            read_from: where_.clone(),
            controller_seed_hex: hex::encode(controller_seed),
            subkey_seed_hex: hex::encode(subkey_seed),
            device_label: spec.device_label,
        });
    }
    Err(last.unwrap_or_else(|| Error::Request("no home hub took the request".into())))
}

/// A recovery in progress on the recovering device.
#[derive(Clone)]
pub struct RecoveryAttempt {
    state: RecoveryAttemptState,
}

impl std::fmt::Debug for RecoveryAttempt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryAttempt")
            .field("identity_id", &self.state.identity_id)
            .field("request_id", &self.state.request.request_id)
            .finish_non_exhaustive()
    }
}

impl RecoveryAttempt {
    pub fn new(state: RecoveryAttemptState) -> Result<Self> {
        if state.format != ATTEMPT_FORMAT || state.v != 1 {
            return Err(Error::Request("not a recovery attempt".into()));
        }
        Ok(Self { state })
    }

    pub fn from_json(json: &str) -> Result<Self> {
        Self::new(serde_json::from_str(json).map_err(|e| Error::Decode(e.to_string()))?)
    }

    /// What to persist. It holds secrets.
    pub fn state(&self) -> &RecoveryAttemptState {
        &self.state
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(&self.state).expect("an attempt serializes")
    }

    pub fn identity_id(&self) -> &str {
        &self.state.identity_id
    }

    pub fn request_id(&self) -> &str {
        &self.state.request.request_id
    }

    pub fn request_hash(&self) -> &str {
        &self.state.request_hash
    }

    /// The new controller key's public half: show its fingerprint.
    pub fn new_controller(&self) -> &str {
        &self.state.request.new_controller
    }

    /// The factors of the policy the request runs against.
    pub fn factors(&self) -> &[Factor] {
        &self.state.policy.factors
    }

    /// How many guardians have to be proven, as known at the start: a change
    /// made since raises it to all of them (`status().threshold`).
    pub fn guardians_needed(&self) -> usize {
        if self.state.earlier {
            self.state.policy.factors.len()
        } else {
            self.state.policy.threshold as usize
        }
    }

    /// The request as the running hub sees it now.
    pub async fn status(&self, opts: &HubCallOptions) -> Result<RecoveryRequestView> {
        get_recovery_request(
            &self.state.running_hub_url,
            self.identity_id(),
            self.request_id(),
            opts,
        )
        .await
    }

    /// Any proof made elsewhere (a passkey assertion from a program's own
    /// WebAuthn, a friend's approval handed over).
    pub async fn submit(
        &self,
        proof: &FactorProof,
        opts: &HubCallOptions,
    ) -> Result<RecoveryRequestView> {
        submit_recovery_proof(
            &self.state.running_hub_url,
            self.identity_id(),
            self.request_id(),
            proof,
            opts,
        )
        .await
    }

    /// Proves the recovery phrase factor.
    pub async fn prove_phrase(
        &self,
        phrase: &RecoveryPhrase,
        opts: &HubCallOptions,
    ) -> Result<RecoveryRequestView> {
        let key = phrase.public_key_hex();
        let factor = self
            .factors()
            .iter()
            .find(|f| f.kind == FactorKind::Phrase && f.public_data.first() == Some(&key))
            .ok_or_else(|| Error::Request("this phrase is not a guardian in the policy".into()))?;
        let proof = phrase.prove(self.request_hash(), &factor.factor_id);
        self.submit(&proof, opts).await
    }

    /// Proves an authenticator-app factor with a current code.
    pub async fn prove_totp(
        &self,
        factor_id: &str,
        code: &str,
        opts: &HubCallOptions,
    ) -> Result<RecoveryRequestView> {
        let code = code.trim();
        let controller =
            ControllerKey::from_secret_bytes(&seed_from_hex(&self.state.controller_seed_hex)?);
        let signature = controller.sign_hex(&wavvon_identity::totp_code_signing_bytes(
            self.request_hash(),
            factor_id,
            code,
        ));
        submit_recovery_totp_code(
            &self.state.running_hub_url,
            self.identity_id(),
            self.request_id(),
            factor_id,
            code,
            &signature,
            opts,
        )
        .await
    }

    /// Where to prove a passkey: the ceremony page of each home hub the passkey
    /// is registered at. Open one in a browser that holds the passkey; the page
    /// posts the proof.
    pub fn passkey_pages(&self, factor_id: &str) -> Result<Vec<String>> {
        let factor = self
            .factors()
            .iter()
            .find(|f| f.factor_id == factor_id && f.kind == FactorKind::Passkey)
            .ok_or_else(|| Error::Request("no such passkey guardian".into()))?;
        let mut urls = Vec::new();
        for datum in &factor.public_data {
            let cred = PasskeyCredential::from_datum(datum).map_err(chain_err)?;
            if let Some(hub) = self
                .state
                .policy
                .home_hubs
                .iter()
                .find(|h| h.hub_pubkey == cred.hub_pubkey)
            {
                urls.push(passkey_proof_page_url(
                    &hub.url,
                    self.identity_id(),
                    self.request_id(),
                )?);
            }
        }
        Ok(urls)
    }

    /// The recovering device, last step: once the running hub vouched (K
    /// factors proven, the wait over), builds the recovery record with its
    /// evidence, checks it against the chain, posts it to every home hub, and
    /// returns this device's keys as the new master. Errors while there is no
    /// vouch yet.
    pub async fn complete(&self, now: Option<u64>, opts: &HubCallOptions) -> Result<Recovered> {
        let view = self.status(opts).await?;
        if !matches!(view.state, RequestState::Open | RequestState::Completed) {
            return Err(Error::Request(format!("the request is {:?}", view.state)));
        }
        let (Some(vouch), Some(proofs)) = (view.vouch.clone(), view.proofs.clone()) else {
            return Err(Error::Request(
                "the running hub has not vouched yet: the wait is not over, or too few guardians are proven"
                    .into(),
            ));
        };
        let chain = self.base_chain(opts).await?;
        let evidence = RecoveryEvidence {
            request: self.state.request.clone(),
            policy: self.state.policy.clone(),
            proofs,
            vouch: vouch.clone(),
        };
        let controller_seed = seed_from_hex(&self.state.controller_seed_hex)?;
        let controller = ControllerKey::from_secret_bytes(&controller_seed);
        let record = ControlRecord::recovery(
            chain.head(),
            &controller,
            &self.state.request.new_subkey,
            evidence,
            now.unwrap_or_else(unix_now).max(vouch.vouched_at),
        )
        .map_err(chain_err)?;
        let mut next = chain.clone();
        next.push(record.clone()).map_err(chain_err)?;
        let id = self.identity_id().to_string();
        let head = next.head_hash().map_err(chain_err)?;
        let fan_out = to_every_hub(&self.state.home_hub_urls, |hub| {
            let (id, records, head) = (id.clone(), next.records().to_vec(), head.clone());
            async move {
                let answer = post_control_chain(&hub, &id, &records, opts).await?;
                if answer.head_hash != head {
                    return Err(chain_err(format!(
                        "{hub} did not take the recovery ({})",
                        answer.outcome
                    )));
                }
                Ok(())
            }
        })
        .await;
        if fan_out.accepted.is_empty() {
            return Err(fan_out
                .failed
                .into_iter()
                .next()
                .map_or_else(|| chain_err("no home hub took the recovery"), |(_, e)| e));
        }
        let identity = Identity::from_recovery(
            controller_seed,
            seed_from_hex(&self.state.subkey_seed_hex)?,
            next.records(),
            &self.state.device_label,
            None,
        )?;
        Ok(Recovered {
            identity,
            record,
            fan_out,
        })
    }

    /// The chain up to the record the request extends, wherever the head went
    /// since.
    async fn base_chain(&self, opts: &HubCallOptions) -> Result<ControlChain> {
        let request = &self.state.request;
        let id = self.identity_id();
        let chains = from_every_hub(&self.state.home_hub_urls, |hub| async move {
            get_control_chain(&hub, id, opts).await
        })
        .await;
        let mut served = false;
        for (_, chain) in chains {
            let Ok(Some(chain)) = chain else { continue };
            served = true;
            if let Some(base) = base_with_policy(&chain, request.based_on_seq, &request.policy_hash)
            {
                return Ok(base);
            }
        }
        Err(chain_err(if served {
            "the identity's chain no longer goes through the record the request was made on"
        } else {
            "no home hub served the chain"
        }))
    }
}

/// What a completed recovery hands back.
#[derive(Debug)]
pub struct Recovered {
    /// This device's keys as the new master. Persist `identity.to_json()`.
    pub identity: Identity,
    pub record: ControlRecord,
    pub fan_out: FanOut,
}

// ---- the master ----

/// The master stops a request: signed by the head's controller, sent to every
/// home hub (any one forwards it). A locked request (every guardian proven)
/// cannot be cancelled: the hubs answer 409.
pub async fn cancel_recovery(
    identity: &Identity,
    request_hash: &str,
    home_hubs: &[String],
    now: Option<u64>,
    opts: &HubCallOptions,
) -> Result<(RecoveryCancel, FanOut)> {
    let cancel = identity.sign_recovery_cancel(request_hash, now)?;
    let id = identity.identity_id();
    let body = serde_json::to_value(&cancel).map_err(|e| Error::Request(e.to_string()))?;
    let fan = to_every_hub(home_hubs, |hub| {
        let (path, body) = (
            format!("/identity/{}/recovery/cancel", encode(&id)),
            body.clone(),
        );
        async move {
            hub_call(&hub, Method::POST, &path, Some(&body), &[], opts)
                .await
                .map(|_| ())
        }
    })
    .await;
    Ok((cancel, fan))
}

/// Checks a cancel a hub relayed against the chain: only the head's controller cancels.
pub fn is_master_cancel(cancel: &RecoveryCancel, chain: &ControlChain) -> bool {
    cancel.verify(chain).is_ok()
}

/// What the master chooses for a policy; the sequence defaults to one above
/// what the home hubs hold.
#[derive(Clone, Debug)]
pub struct PolicyDraft {
    pub threshold: u32,
    pub wait_seconds: u64,
    pub home_hubs: Vec<PolicyHub>,
    pub factors: Vec<Factor>,
    pub sequence: Option<u64>,
    pub issued_at: Option<u64>,
}

/// Warnings to show before a policy is signed: what the policy allows that the
/// user may not intend. (Hard refusals are `RecoveryPolicy::validate`.)
pub fn recovery_policy_warnings(draft: &PolicyDraft) -> Vec<String> {
    let mut out = Vec::new();
    if draft.wait_seconds < 7 * 86_400 {
        out.push("the waiting period is under a week".to_string());
    }
    let policy = RecoveryPolicy {
        identity_id: String::new(),
        control_seq: 0,
        sequence: 0,
        threshold: draft.threshold,
        wait_seconds: draft.wait_seconds,
        home_hubs: draft.home_hubs.clone(),
        factors: draft.factors.clone(),
        issued_at: 0,
        signature: String::new(),
    };
    if let Some(hub) = policy.hub_alone() {
        out.push(format!(
            "whoever runs {} could complete a recovery alone",
            hub.url
        ));
    }
    if !policy.locks_when_all_proven() {
        out.push("whoever steals the master device could cancel every recovery".to_string());
    }
    if draft.threshold as usize == draft.factors.len() {
        out.push("every guardian is needed: losing one loses the recovery".to_string());
    }
    out
}

/// Puts a signed policy into the control chain (identity-recovery-guardians.md
/// §3): the master moves to a new controller key on this same device, in a
/// record that carries the policy with every live device and record. The key
/// file changes twice ([`Identity::on_change`]): once with the new key, before
/// anything is sent, and once when `hubs` took the record. An error when none
/// did; the old key is kept then, and `refresh_control` settles it if one took
/// it after all.
pub async fn anchor_recovery_policy(
    identity: &Identity,
    policy: &RecoveryPolicy,
    hubs: &[String],
    now: Option<u64>,
    opts: &HubCallOptions,
) -> Result<(ChainChange, FanOut)> {
    // A hub may hold a record of an earlier try whose answer was lost, and the
    // key it names is only in this key file: take it up before making another.
    let refreshed = refresh_control(identity, hubs, opts).await?;
    if refreshed.change.verdict != ChainVerdict::Same {
        return Err(chain_err(
            "the control chain moved meanwhile: sign the policy again",
        ));
    }
    let state = live_state(identity, hubs, opts).await?;
    let list = state
        .home_hubs
        .ok_or_else(|| Error::Request("choose a home hub first: this identity has none".into()))?;
    let mut carried = vec![
        home_hub_list_hash(&list)?,
        policy.record_hash().map_err(chain_err)?,
    ];
    for p in &state.idle_policies {
        carried.push(p.record_hash().map_err(chain_err)?);
    }
    let record = identity.sign_policy_transfer(&state.subkeys, &carried, now)?;
    // Lost now, the new key would take the identity with it.
    identity.saved()?;
    let head = record.hash().map_err(chain_err)?;
    let mut records = identity.control_chain();
    records.push(record);
    let id = identity.identity_id();
    let (id, sent, head) = (&id, &records, &head);
    let fan = to_every_hub(hubs, |hub| async move {
        let answer = post_control_chain(&hub, id, sent, opts).await?;
        if &answer.head_hash != head {
            return Err(chain_err(format!(
                "{hub} did not take the new record ({})",
                answer.outcome
            )));
        }
        Ok(())
    })
    .await;
    if fan.accepted.is_empty() {
        return Err(fan
            .failed
            .into_iter()
            .next()
            .map_or_else(|| chain_err("no home hub took the new record"), |(_, e)| e));
    }
    Ok((identity.adopt_chain(&records, None)?, fan))
}

/// The master signs a policy, puts it into the control chain
/// ([`anchor_recovery_policy`]) and stores it on every home hub. Every hub
/// refuses one whose home hubs are not the live home hub list, or with no
/// guardian; one without the capability `recovery.simple` also refuses a lone
/// guardian and a policy a single home hub could satisfy. For 30 days a
/// recovery can still start from the policy this one replaces, with all of its
/// guardians. Show [`recovery_policy_warnings`] first. The key file changes:
/// save it on [`Identity::on_change`].
pub async fn publish_recovery_policy(
    identity: &Identity,
    draft: PolicyDraft,
    opts: &HubCallOptions,
) -> Result<(RecoveryPolicy, FanOut)> {
    let id = identity.identity_id();
    let sequence = match draft.sequence {
        Some(s) => s,
        None => {
            let urls: Vec<String> = draft.home_hubs.iter().map(|h| h.url.clone()).collect();
            let id = &id;
            from_every_hub(&urls, |hub| async move {
                get_recovery_policy(&hub, id, opts).await
            })
            .await
            .into_iter()
            .filter_map(|(_, p)| p.ok().flatten())
            .map(|p| p.sequence)
            .max()
            .unwrap_or(0)
                + 1
        }
    };
    let urls: Vec<String> = draft.home_hubs.iter().map(|h| h.url.clone()).collect();
    refresh_control(identity, &urls, opts).await?;
    let policy = identity.sign_recovery_policy(RecoveryPolicyBody {
        sequence,
        threshold: draft.threshold,
        wait_seconds: draft.wait_seconds,
        home_hubs: draft.home_hubs,
        factors: draft.factors,
        issued_at: draft.issued_at.unwrap_or_else(unix_now),
    })?;
    anchor_recovery_policy(identity, &policy, &urls, None, opts).await?;
    let signed = &policy;
    let fan = to_every_hub(&urls, |hub| async move {
        put_recovery_policy(&hub, signed, opts).await
    })
    .await;
    Ok((policy, fan))
}

// ---- guardian setup on the master (each call needs the master device's session at that hub) ----

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct TotpEnrolment {
    pub factor_id: String,
    pub secret_base32: String,
    pub otpauth_uri: String,
    /// Always true: every home hub will hold the secret. Say so to the user.
    pub shared_with_every_home_hub: bool,
    pub home_hubs: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct TotpStatus {
    pub factor_id: String,
    /// `pending` or `active`.
    pub state: String,
    pub shared_with_every_home_hub: bool,
    pub holders: Vec<String>,
    pub every_home_hub_holds_secret: bool,
}

/// Starts an authenticator-app guardian at the hub `client` is on. The factor id is the hub's.
pub async fn enrol_recovery_totp(client: &Client, identity_id: &str) -> Result<TotpEnrolment> {
    client.require("recovery.totp")?;
    let path = format!("/identity/{}/recovery/totp", encode(identity_id));
    client.json(Method::POST, &path, &[], None, true).await
}

/// Confirms the enrolment with a first code; the hub then copies the secret to
/// every other home hub.
pub async fn confirm_recovery_totp(
    client: &Client,
    identity_id: &str,
    factor_id: &str,
    code: &str,
) -> Result<TotpStatus> {
    let path = format!(
        "/identity/{}/recovery/totp/{}/confirm",
        encode(identity_id),
        encode(factor_id)
    );
    client
        .json(
            Method::POST,
            &path,
            &[],
            Some(&json!({ "code": code })),
            true,
        )
        .await
}

/// Copies the secret again to home hubs that lack it (one was down, or was added later).
pub async fn replicate_recovery_totp(
    client: &Client,
    identity_id: &str,
    factor_id: &str,
) -> Result<TotpStatus> {
    let path = format!(
        "/identity/{}/recovery/totp/{}/replicate",
        encode(identity_id),
        encode(factor_id)
    );
    client.json(Method::POST, &path, &[], None, true).await
}

/// Takes back an enrolment, confirmed or not, that no policy names: a setup the user dropped. The hub
/// tells the other home hubs, and refuses while a recovery can still ask for the code.
pub async fn drop_recovery_totp(client: &Client, identity_id: &str, factor_id: &str) -> Result<()> {
    let path = format!(
        "/identity/{}/recovery/totp/{}",
        encode(identity_id),
        encode(factor_id)
    );
    let resp = client
        .execute(Method::DELETE, &path, &[], None, true)
        .await?;
    crate::client::ok_or_status(resp).await.map(|_| ())
}

/// A recovery-phrase factor for the policy: the phrase's signing and DH public keys.
pub fn phrase_factor(factor_id: &str, phrase: &RecoveryPhrase) -> Factor {
    Factor {
        factor_id: factor_id.to_string(),
        kind: FactorKind::Phrase,
        admin_hub: None,
        public_data: vec![phrase.public_key_hex(), phrase.dh_public_key_hex()],
    }
}

/// A TOTP factor for the policy.
pub fn totp_factor(factor_id: &str) -> Factor {
    Factor {
        factor_id: factor_id.to_string(),
        kind: FactorKind::Totp,
        admin_hub: None,
        public_data: vec![],
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct PasskeyRegistration {
    pub registration_id: String,
    /// Open it in a browser (the hand-off: on whatever device holds the
    /// passkey). Valid ten minutes.
    pub page_url: String,
    pub rp_id: String,
    pub expires_at: u64,
}

/// Begins a passkey registration at the hub `client` is on. Run it at every
/// home hub the passkey should prove at.
pub async fn start_passkey_registration(
    client: &Client,
    identity_id: &str,
) -> Result<PasskeyRegistration> {
    client.require("recovery.passkey")?;
    let path = format!(
        "/identity/{}/recovery/passkeys/registrations",
        encode(identity_id)
    );
    client.json(Method::POST, &path, &[], None, true).await
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct RegisteredPasskey {
    pub credential: PasskeyCredential,
    /// What goes in the policy factor's `public_data`.
    pub datum: String,
}

/// The passkeys registered at the hub `client` is on.
pub async fn list_recovery_passkeys(
    client: &Client,
    identity_id: &str,
) -> Result<Vec<RegisteredPasskey>> {
    let path = format!("/identity/{}/recovery/passkeys", encode(identity_id));
    client.json(Method::GET, &path, &[], None, true).await
}

/// A passkey factor for the policy: one datum per home hub it is registered at.
pub fn passkey_factor(factor_id: &str, data: &[RegisteredPasskey]) -> Factor {
    Factor {
        factor_id: factor_id.to_string(),
        kind: FactorKind::Passkey,
        admin_hub: None,
        public_data: data.iter().map(|d| d.datum.clone()).collect(),
    }
}

/// A friend the master can name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FriendGuardian {
    pub friend_id: String,
    pub salt: String,
    #[serde(default)]
    pub friend_hubs: Vec<String>,
    pub acceptance: GuardianAcceptance,
}

/// A friend guardian the master can name: checks the friend's acceptance and
/// picks a fresh salt. Write every friend with [`put_recovery_friends`] on
/// every home hub, then use [`friend_factor`] in the policy.
pub fn friend_guardian(
    identity_id: &str,
    acceptance: GuardianAcceptance,
    friend_hubs: Vec<String>,
) -> Result<FriendGuardian> {
    if acceptance.identity_id != identity_id || acceptance.verify().is_err() {
        return Err(Error::Request(
            "the friend's acceptance does not verify".into(),
        ));
    }
    Ok(FriendGuardian {
        friend_id: acceptance.friend_id.clone(),
        salt: rand_hex(32),
        friend_hubs,
        acceptance,
    })
}

/// The friend factor for the policy: only the commitment is public.
pub fn friend_factor(factor_id: &str, friend: &FriendGuardian) -> Result<Factor> {
    Ok(Factor {
        factor_id: factor_id.to_string(),
        kind: FactorKind::Friend,
        admin_hub: None,
        public_data: vec![friend_commitment(&friend.salt, &friend.friend_id).map_err(chain_err)?],
    })
}

/// Replaces the private friend table at the hub `client` is on (master device only).
pub async fn put_recovery_friends(
    client: &Client,
    identity_id: &str,
    friends: &[FriendGuardian],
) -> Result<()> {
    let path = format!("/identity/{}/recovery/friends", encode(identity_id));
    let body = json!({ "friends": friends });
    let resp = client
        .execute(Method::PUT, &path, &[], Some(&body), true)
        .await?;
    crate::client::ok_or_status(resp).await.map(|_| ())
}

/// An admin guardian: the admin of one home hub (which must offer it:
/// `RecoveryGuardians::offers_admin_guardian`).
pub fn admin_factor(factor_id: &str, hub_pubkey: &str) -> Factor {
    Factor {
        factor_id: factor_id.to_string(),
        kind: FactorKind::Admin,
        admin_hub: Some(hub_pubkey.to_string()),
        public_data: vec![],
    }
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct RecoveryGuardians {
    #[serde(default)]
    pub policy: Option<RecoveryPolicy>,
    #[serde(default)]
    pub totp: Vec<TotpStatus>,
    #[serde(default)]
    pub passkeys: Vec<RegisteredPasskey>,
    #[serde(default)]
    pub friends: Vec<Value>,
    #[serde(default)]
    pub offers_admin_guardian: bool,
    /// The hub admins' own words on how they decide as a guardian: `None`
    /// when unset, or from a hub without `recovery.admin.guardiantext`.
    #[serde(default)]
    pub admin_guardian_text: Option<String>,
    #[serde(default)]
    pub hub_pubkey: String,
}

/// What the hub `client` is on holds for the identity's guardians (own sessions only).
pub async fn get_recovery_guardians(
    client: &Client,
    identity_id: &str,
) -> Result<RecoveryGuardians> {
    let path = format!("/identity/{}/recovery/guardians", encode(identity_id));
    client.json(Method::GET, &path, &[], None, true).await
}

// ---- the friend ----

/// What `recovery_approval_requested` says; a hint: read the request from the
/// running hub before approving.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalRequest {
    pub identity_id: String,
    pub request_id: String,
    pub request_hash: String,
    pub factor_id: String,
    pub salt: String,
    pub running_hub_url: String,
}

/// The friend side, on `recovery_approval_requested`: after the user confirmed
/// with the person (out of band), signs an approval with this device and posts
/// it to the running hub. Reads the request from the running hub first and
/// refuses one that is not the one the frame named (show its device label and
/// opening time before calling this).
pub async fn approve_as_friend(
    identity: &Identity,
    ev: &ApprovalRequest,
    now: Option<u64>,
    opts: &HubCallOptions,
) -> Result<(GuardianApproval, RecoveryRequestView)> {
    let view =
        get_recovery_request(&ev.running_hub_url, &ev.identity_id, &ev.request_id, opts).await?;
    if view.request_hash != ev.request_hash
        || view.request.request_hash().map_err(chain_err)? != ev.request_hash
    {
        return Err(Error::Request(
            "the running hub serves another request".into(),
        ));
    }
    let (cert, chain) = own_cert_and_chain(identity)?;
    let approved_at = now.unwrap_or_else(unix_now);
    let sb = GuardianApproval::signing_bytes(
        &ev.identity_id,
        &ev.request_hash,
        &ev.factor_id,
        &ev.salt,
        approved_at,
    );
    let approval = GuardianApproval {
        identity_id: ev.identity_id.clone(),
        request_hash: ev.request_hash.clone(),
        factor_id: ev.factor_id.clone(),
        salt: ev.salt.clone(),
        approved_at,
        signer_pubkey: identity.public_key_hex(),
        signer_cert: cert,
        signer_chain: chain,
        signature: identity.sign_hex(&sb),
    };
    let proof = FactorProof::Friend {
        factor_id: ev.factor_id.clone(),
        approval: Box::new(approval.clone()),
    };
    let after = submit_recovery_proof(
        &ev.running_hub_url,
        &ev.identity_id,
        &ev.request_id,
        &proof,
        opts,
    )
    .await?;
    Ok((approval, after))
}

fn own_cert_and_chain(
    identity: &Identity,
) -> Result<(wavvon_identity::SubkeyCert, Vec<ControlRecord>)> {
    let cert = identity
        .subkey_cert()
        .ok_or_else(|| Error::Request("a bare key is no one's guardian".into()))?;
    Ok((cert, identity.control_chain()))
}

/// The friend side of setup: consent to be a guardian of `identity_id`. Hand
/// the result to that identity's master.
pub fn accept_guardian_role(
    identity: &Identity,
    identity_id: &str,
    accepted_at: Option<u64>,
) -> Result<GuardianAcceptance> {
    let (cert, chain) = own_cert_and_chain(identity)?;
    let accepted_at = accepted_at.unwrap_or_else(unix_now);
    let friend_id = cert.identity_id.clone();
    let sb = GuardianAcceptance::signing_bytes(identity_id, &friend_id, accepted_at);
    Ok(GuardianAcceptance {
        identity_id: identity_id.to_string(),
        friend_id,
        accepted_at,
        signer_pubkey: identity.public_key_hex(),
        signer_cert: cert,
        signer_chain: chain,
        signature: identity.sign_hex(&sb),
    })
}

// ---- the hub admin ----

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct AdminRecoveryItem {
    pub identity_id: String,
    pub request_id: String,
    pub request_hash: String,
    pub factor_id: String,
    pub device_label: String,
    pub opened_at: u64,
    pub wait_ends_at: Option<u64>,
    pub proven_factor_ids: Vec<String>,
    /// `approve`, `decline` or none yet.
    pub decision: Option<String>,
}

/// The open requests this hub's admin is a guardian for (needs `identity.recovery.approve`).
pub async fn list_admin_recovery_requests(client: &Client) -> Result<Vec<AdminRecoveryItem>> {
    client.require("recovery.admin.guardian")?;
    client
        .json(Method::GET, "/admin/identity-recovery", &[], None, true)
        .await
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminDecision {
    Approve,
    Decline,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct AdminDecided {
    pub decision: String,
    #[serde(default)]
    pub request: Option<RecoveryRequestView>,
}

/// The admin decides. An approval becomes a hub-signed attestation forwarded
/// to the other home hubs.
pub async fn decide_admin_recovery(
    client: &Client,
    request_hash: &str,
    factor_id: &str,
    decision: AdminDecision,
) -> Result<AdminDecided> {
    client.require("recovery.admin.guardian")?;
    let path = format!("/admin/identity-recovery/{}/decision", encode(request_hash));
    let body = json!({
        "factor_id": factor_id,
        "decision": match decision { AdminDecision::Approve => "approve", AdminDecision::Decline => "decline" },
    });
    client
        .json(Method::POST, &path, &[], Some(&body), true)
        .await
}

#[cfg(test)]
mod guardians_tests {
    use super::{trim, RecoveryGuardians};

    #[test]
    fn the_guardian_offer_carries_the_admins_text_when_the_hub_has_one() {
        let with: RecoveryGuardians = serde_json::from_value(serde_json::json!({
            "offers_admin_guardian": true,
            "admin_guardian_text": "We call you on the number in your profile.",
            "hub_pubkey": "ab"
        }))
        .unwrap();
        assert_eq!(
            with.admin_guardian_text.as_deref(),
            Some("We call you on the number in your profile.")
        );
        let unset: RecoveryGuardians =
            serde_json::from_value(serde_json::json!({ "admin_guardian_text": null })).unwrap();
        assert_eq!(unset.admin_guardian_text, None);
        let older: RecoveryGuardians = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!(older.admin_guardian_text, None);
    }

    #[test]
    fn a_hub_address_has_one_spelling() {
        assert_eq!(trim(" HTTPS://Hub.Example/ "), "https://hub.example");
        assert_eq!(
            trim("https://Hub.Example/hub/Slug/"),
            "https://hub.example/hub/Slug"
        );
    }
}
