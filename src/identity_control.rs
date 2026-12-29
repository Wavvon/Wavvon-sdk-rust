//! The master's and the linked devices' actions on the identity itself
//! (identity-control.md §6-§9, identity-control-ux.md §1, §5): keeping the
//! chain fresh on this device and on every home hub, and the transfer of the
//! master role. The SDK exposes the actions; when to take them is the
//! program's decision. Nothing here picks a home hub by itself.

use reqwest::Method;
use serde::Deserialize;
use wavvon_identity::{ControllerCandidate, DeviceIdlePolicy, RecoveryPolicy};

use crate::client::encode;
use crate::control::{
    from_every_hub, list_controller_candidates, post_control_chain, post_controller_candidate,
    read_control_chain, to_every_hub, ControlSource, FanOut,
};
use crate::devices::{list_device_certs, list_device_revocations};
use crate::error::{Error, Result};
use crate::home_hub::{home_hub_list_hash, read_home_hubs, HomeHubList};
use crate::hub_http::{hub_call, hub_json, HubCallOptions};
use crate::identity::{ChainChange, Identity};

/// What a refresh found.
#[derive(Debug)]
pub struct RefreshControl {
    pub change: ChainChange,
    pub sources: Vec<ControlSource>,
    /// Hubs that were behind and were sent the chain again.
    pub republished: Vec<String>,
}

/// Reads the chain from every hub given (the home hubs, plus any hub the
/// program is on), adopts the one the fork rule prefers, and re-publishes it to the
/// hubs that are behind. Call it on `identity_control_changed` and on connect.
/// A chain below this device's pin is refused ([`Error::ControlRollback`] when
/// every hub is behind).
pub async fn refresh_control(
    identity: &Identity,
    hubs: &[String],
    opts: &HubCallOptions,
) -> Result<RefreshControl> {
    let known = identity
        .chain()
        .ok_or_else(|| Error::Request("a bare key has no identity".into()))?;
    let id = identity.identity_id();
    let read = read_control_chain(hubs, &id, Some(&known), opts).await?;
    let change = match (&read.chain, read.verdict) {
        (Some(chain), Some(v)) if v != crate::control::ChainVerdict::Loses => {
            identity.adopt_chain(chain.records(), None)?
        }
        _ => ChainChange {
            verdict: crate::control::ChainVerdict::Same,
            transfer: false,
            recovery: false,
            became_master: false,
            lost_master: false,
            unlinked: false,
        },
    };
    let records = identity.control_chain();
    let behind: Vec<String> = read
        .sources
        .iter()
        // A hub that did not answer the read is not written to: it would only
        // hold the call up.
        .filter(|s| {
            s.behind || (s.sequence.is_none() && !matches!(s.error, Some(Error::Transient { .. })))
        })
        .map(|s| s.hub_url.clone())
        .collect();
    let (id, records) = (&id, &records);
    let republished = to_every_hub(&behind, |hub| async move {
        post_control_chain(&hub, id, records, opts)
            .await
            .map(|_| ())
    })
    .await
    .accepted;
    Ok(RefreshControl {
        change,
        sources: read.sources,
        republished,
    })
}

/// What a transfer carries: every live subkey and the hashes of the live signed records.
#[derive(Debug)]
pub struct LiveState {
    pub subkeys: Vec<String>,
    pub records: Vec<String>,
    pub home_hubs: Option<HomeHubList>,
    pub policy: Option<RecoveryPolicy>,
    pub idle_policies: Vec<DeviceIdlePolicy>,
}

#[derive(Deserialize)]
struct DeviceKeysView {
    #[serde(default)]
    devices: Vec<DeviceKeysItem>,
}

#[derive(Deserialize)]
struct DeviceKeysItem {
    #[serde(default)]
    idle_policy: Option<DeviceIdlePolicy>,
}

/// A hub's recovery policy as it serves it; `None` when it holds none or
/// could not be read.
async fn read_policy(hub: &str, path: &str, opts: &HubCallOptions) -> Option<RecoveryPolicy> {
    let resp = hub_call(hub, Method::GET, path, None, &[404], opts)
        .await
        .ok()?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return None;
    }
    resp.json::<RecoveryPolicy>().await.ok()
}

/// Gathers what is live under the head from the home hubs: device certs that
/// verify and are not revoked, the home hub list, the recovery policy and
/// every device's idle policy. A transfer carries all of it, so nothing has to
/// be re-signed. An error when no hub says which devices are linked: a
/// transfer made without that would unlink them.
pub async fn live_state(
    identity: &Identity,
    hubs: &[String],
    opts: &HubCallOptions,
) -> Result<LiveState> {
    let chain = identity
        .chain()
        .ok_or_else(|| Error::Request("a bare key has no identity".into()))?;
    let id = identity.identity_id();
    let mut subkeys: Vec<String> = Vec::new();
    let mut revoked: Vec<String> = Vec::new();
    let mut idle: Vec<DeviceIdlePolicy> = Vec::new();
    let mut policy: Option<RecoveryPolicy> = None;
    let answers = from_every_hub(hubs, |hub| {
        let id = id.clone();
        async move {
            let keys_path = format!("/identity/{}/device-keys", encode(&id));
            let policy_path = format!("/identity/{}/recovery-policy", encode(&id));
            let (certs, revocations, view, policy) = tokio::join!(
                list_device_certs(&hub, &id, opts),
                list_device_revocations(&hub, &id, opts),
                hub_json::<DeviceKeysView>(&hub, Method::GET, &keys_path, None, opts),
                read_policy(&hub, &policy_path, opts),
            );
            Ok::<_, Error>((certs?, revocations?, view.ok(), policy))
        }
    })
    .await;
    let mut read_any = false;
    let mut failed = None;
    let mut held = Vec::new();
    for (_, answer) in answers {
        match answer {
            Ok(a) => {
                read_any = true;
                held.push(a);
            }
            Err(e) => failed = Some(e),
        }
    }
    if let (false, Some(e)) = (read_any, failed) {
        return Err(e);
    }
    for (certs, revocations, view, read) in held {
        for cert in certs {
            if chain.verify_cert(&cert).is_ok() && !subkeys.contains(&cert.subkey_pubkey) {
                subkeys.push(cert.subkey_pubkey);
            }
        }
        for r in revocations {
            if r.identity_id == id
                && chain
                    .verify_controller_signature(r.control_seq, &r.to_signing_bytes(), &r.signature)
                    .is_ok()
            {
                revoked.push(r.subkey_pubkey);
            }
        }
        if let Some(view) = view {
            for p in view.devices.into_iter().filter_map(|d| d.idle_policy) {
                if p.verify(&chain).is_err() {
                    continue;
                }
                match idle.iter_mut().find(|q| q.device_id == p.device_id) {
                    Some(q) if q.sequence < p.sequence => *q = p,
                    Some(_) => {}
                    None => idle.push(p),
                }
            }
        }
        {
            {
                if let Some(p) = read {
                    let live = p.record_hash().is_ok_and(|h| {
                        chain
                            .verify_signed_record(
                                p.control_seq,
                                &p.to_signing_bytes(),
                                &p.signature,
                                &h,
                            )
                            .is_ok()
                    });
                    if p.identity_id == id
                        && live
                        && policy.as_ref().is_none_or(|q| p.sequence > q.sequence)
                    {
                        policy = Some(p);
                    }
                }
            }
        }
    }
    subkeys.retain(|s| !revoked.contains(s));
    let me = identity.public_key_hex();
    if !subkeys.contains(&me) {
        subkeys.push(me);
    }
    let home_hubs = read_home_hubs(hubs, &chain, opts).await.ok().flatten();
    let mut records = Vec::new();
    if let Some(l) = &home_hubs {
        records.push(home_hub_list_hash(l)?);
    }
    if let Some(p) = &policy {
        records.push(
            p.record_hash()
                .map_err(|e| Error::ControlChain(e.to_string()))?,
        );
    }
    for p in &idle {
        records.push(
            p.record_hash()
                .map_err(|e| Error::ControlChain(e.to_string()))?,
        );
    }
    Ok(LiveState {
        subkeys,
        records,
        home_hubs,
        policy,
        idle_policies: idle,
    })
}

/// On a linked device: offers to become the master. Makes a fresh controller
/// key (kept in `identity` until the transfer names it) and posts the
/// candidate to every home hub. Show `device_fingerprint(candidate_pubkey)`;
/// the master shows the same.
pub async fn offer_to_become_master(
    identity: &Identity,
    hubs: &[String],
    opts: &HubCallOptions,
) -> Result<(ControllerCandidate, FanOut)> {
    let candidate = identity.offer_controller_candidate()?;
    let fan = to_every_hub(hubs, |hub| {
        let c = candidate.clone();
        async move { post_controller_candidate(&hub, &c, opts).await }
    })
    .await;
    Ok((candidate, fan))
}

/// On the master: the candidates waiting at the home hubs, made against the
/// current head by a live device.
pub async fn controller_candidates(
    identity: &Identity,
    hubs: &[String],
    opts: &HubCallOptions,
) -> Result<Vec<ControllerCandidate>> {
    let chain = identity
        .chain()
        .ok_or_else(|| Error::Request("a bare key has no identity".into()))?;
    let head = chain
        .head_hash()
        .map_err(|e| Error::ControlChain(e.to_string()))?;
    let me = identity.public_key_hex();
    let mut seen: Vec<ControllerCandidate> = Vec::new();
    let id = chain.identity_id();
    let answers = from_every_hub(hubs, |hub| async move {
        list_controller_candidates(&hub, id, opts).await
    })
    .await;
    for (_, answer) in answers {
        for c in answer.unwrap_or_default() {
            if c.head_hash == head
                && c.subkey != me
                && !seen
                    .iter()
                    .any(|s| s.candidate_pubkey == c.candidate_pubkey)
            {
                seen.push(c);
            }
        }
    }
    Ok(seen)
}

#[derive(Debug)]
pub struct Transferred {
    pub change: ChainChange,
    pub fan_out: FanOut,
}

/// On the master, after the user confirmed the fingerprint on both screens:
/// signs the transfer to `candidate`, carrying every live subkey and record,
/// posts it to every home hub, and once at least one accepted, drops this
/// device's controller key. The candidate's device must be a live linked
/// device. Errors when no hub accepted (the key is kept then).
pub async fn transfer_control(
    identity: &Identity,
    candidate: &ControllerCandidate,
    hubs: &[String],
    now: Option<u64>,
    opts: &HubCallOptions,
) -> Result<Transferred> {
    if candidate.subkey == identity.public_key_hex() {
        return Err(Error::ControlChain("the candidate is this device".into()));
    }
    let state = live_state(identity, hubs, opts).await?;
    if !state.subkeys.contains(&candidate.subkey) {
        return Err(Error::ControlChain(
            "the candidate's device is not a live linked device".into(),
        ));
    }
    let record = identity.sign_transfer(candidate, &state.subkeys, &state.records, now)?;
    let id = identity.identity_id();
    let fan_out = to_every_hub(hubs, |hub| {
        let (id, record) = (id.clone(), record.clone());
        async move {
            let answer = post_control_chain(&hub, &id, std::slice::from_ref(&record), opts).await?;
            if answer.sequence < record.sequence {
                return Err(Error::ControlChain(format!(
                    "{hub} did not take the transfer ({})",
                    answer.outcome
                )));
            }
            Ok(())
        }
    })
    .await;
    if fan_out.accepted.is_empty() {
        return Err(Error::ControlChain(
            "no home hub accepted the transfer".into(),
        ));
    }
    let mut records = identity.control_chain();
    records.push(record);
    let change = identity.adopt_chain(&records, None)?;
    Ok(Transferred { change, fan_out })
}
