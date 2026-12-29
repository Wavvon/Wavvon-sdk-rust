//! Device certs and revocations on a hub (multi-device.md, identity-control.md
//! §8). Writing a cert needs the session's bearer and the cert's subkey must
//! be the session's own key; the revocation routes take no session.

use reqwest::Method;
use serde_json::Value;

use crate::client::{encode, ok_or_status, Client};
use crate::control::{to_every_hub, FanOut};
use crate::error::{Error, Result};
use crate::hub_http::{hub_call, hub_json, HubCallOptions};
use crate::identity::Identity;
use crate::identity_wire::{RevocationEntry, SubkeyCert};

fn to_value<T: serde::Serialize>(v: &T) -> Result<Value> {
    serde_json::to_value(v).map_err(|e| Error::Request(e.to_string()))
}

/// The device certs an identity has registered on this hub (unverified: check
/// each with `chain.verify_cert`).
pub async fn list_device_certs(
    hub: &str,
    identity_id: &str,
    opts: &HubCallOptions,
) -> Result<Vec<SubkeyCert>> {
    let path = format!("/identity/{}/devices", encode(identity_id));
    hub_json(hub, Method::GET, &path, None, opts).await
}

/// Registers a controller-signed device cert on the hub `client` is signed in
/// to. The hub accepts only a cert from the identity's own session, so
/// `client` must be logged in as a device of `cert.identity_id`. (A device's
/// own cert is recorded at login anyway; this is for a cert issued on another
/// device's behalf.)
pub async fn register_device_cert(client: &Client, cert: &SubkeyCert) -> Result<()> {
    let path = format!("/identity/{}/devices", encode(&cert.identity_id));
    let resp = client
        .execute(Method::POST, &path, &[], Some(&to_value(cert)?), true)
        .await?;
    ok_or_status(resp).await.map(|_| ())
}

pub async fn list_device_revocations(
    hub: &str,
    identity_id: &str,
    opts: &HubCallOptions,
) -> Result<Vec<RevocationEntry>> {
    let path = format!("/identity/{}/revocations", encode(identity_id));
    hub_json(hub, Method::GET, &path, None, opts).await
}

/// Publishes a controller-signed revocation of a device subkey on this hub.
pub async fn post_device_revocation(
    hub: &str,
    entry: &RevocationEntry,
    opts: &HubCallOptions,
) -> Result<()> {
    let path = format!("/identity/{}/revocations", encode(&entry.identity_id));
    hub_call(hub, Method::POST, &path, Some(&to_value(entry)?), &[], opts)
        .await
        .map(|_| ())
}

/// Unlinks one device (master only): signs the revocation in the head's era
/// and posts it to every hub given (the home hubs). Hubs refuse the subkey at
/// once.
pub async fn revoke_device(
    identity: &Identity,
    subkey_pubkey: &str,
    hubs: &[String],
    now: Option<u64>,
    opts: &HubCallOptions,
) -> Result<(RevocationEntry, FanOut)> {
    let entry = identity.sign_revocation(subkey_pubkey, now)?;
    let fan = to_every_hub(hubs, |hub| {
        let entry = entry.clone();
        async move { post_device_revocation(&hub, &entry, opts).await }
    })
    .await;
    Ok((entry, fan))
}
