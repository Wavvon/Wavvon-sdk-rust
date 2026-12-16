//! Device certs and revocations on a hub (multi-device.md). Writing a cert
//! needs the session's bearer and the cert's subkey must be the session's own
//! key; the revocation routes take no session.

use reqwest::Method;
use serde_json::Value;

use crate::client::{encode, ok_or_status, Client};
use crate::error::{Error, Result};
use crate::hub_http::{hub_call, hub_json, HubCallOptions};
use crate::identity_wire::{
    build_revocation, build_subkey_cert, RevocationEntry, SubkeyCert, SubkeyCertSpec,
};
use crate::master::{master_seed_from_entropy, public_key_of};

fn to_value<T: serde::Serialize>(v: &T) -> Result<Value> {
    serde_json::to_value(v).map_err(|e| Error::Request(e.to_string()))
}

/// The device certs a master has registered on this hub.
pub async fn list_device_certs(
    hub: &str,
    master_pubkey: &str,
    opts: &HubCallOptions,
) -> Result<Vec<SubkeyCert>> {
    let path = format!("/identity/{}/devices", encode(master_pubkey));
    hub_json(hub, Method::GET, &path, None, opts).await
}

/// Registers a master-signed device cert on the hub `client` is signed in to.
/// Unlike the other identity writes this one needs a session: the hub accepts
/// only a cert whose subkey is the key of the authenticated caller, so
/// `client` must be logged in as `cert.subkey_pubkey` (a 403 otherwise).
pub async fn register_device_cert(client: &Client, cert: &SubkeyCert) -> Result<()> {
    let path = format!("/identity/{}/devices", encode(&cert.master_pubkey));
    let resp = client
        .execute(Method::POST, &path, &[], Some(&to_value(cert)?), true)
        .await?;
    ok_or_status(resp).await.map(|_| ())
}

pub async fn list_device_revocations(
    hub: &str,
    master_pubkey: &str,
    opts: &HubCallOptions,
) -> Result<Vec<RevocationEntry>> {
    let path = format!("/identity/{}/revocations", encode(master_pubkey));
    hub_json(hub, Method::GET, &path, None, opts).await
}

/// Publishes a master-signed revocation of a device subkey on this hub.
pub async fn post_device_revocation(
    hub: &str,
    entry: &RevocationEntry,
    opts: &HubCallOptions,
) -> Result<()> {
    let path = format!("/identity/{}/revocations", encode(&entry.master_pubkey));
    hub_call(hub, Method::POST, &path, Some(&to_value(entry)?), &[], opts)
        .await
        .map(|_| ())
}

/// Signs and publishes the revocation of one of this master's devices.
/// `entropy` is the seed of the identity that holds the master. Returns the entry.
pub async fn revoke_device(
    hub: &str,
    entropy: &[u8; 32],
    subkey_pubkey: &str,
    now: u64,
    opts: &HubCallOptions,
) -> Result<RevocationEntry> {
    let entry = build_revocation(&master_seed_from_entropy(entropy)?, subkey_pubkey, now);
    post_device_revocation(hub, &entry, opts).await?;
    Ok(entry)
}

pub struct EnsureSelfDeviceCert<'a> {
    /// The cert the device already holds; if set nothing is done and it is
    /// returned. A paired device holds one and no master seed to issue another.
    pub existing: Option<SubkeyCert>,
    /// Empty stays empty; a client words an unnamed device itself.
    pub device_label: String,
    pub now: u64,
    /// Called with the new cert before it is registered, so the program can
    /// persist it first: a hub that rejects the cert must not leave the device
    /// without one, since login presents it from here on.
    pub persist: Option<&'a (dyn Fn(&SubkeyCert) + Send + Sync)>,
}

/// Gives a plain single-device identity its device cert the first time it
/// authenticates on a hub. The cert is the only link between the key a hub
/// knows and the master a home hub list is signed by; without it no hub can
/// find the designation and DM mirroring silently skips the identity.
/// `client` is logged in as that identity (its session registers the cert);
/// `entropy` is the identity's seed. Returns the cert, the existing one or the
/// new.
pub async fn ensure_self_device_cert(
    client: &Client,
    entropy: &[u8; 32],
    opts: EnsureSelfDeviceCert<'_>,
) -> Result<SubkeyCert> {
    if let Some(cert) = opts.existing {
        return Ok(cert);
    }
    let cert = build_subkey_cert(
        &master_seed_from_entropy(entropy)?,
        SubkeyCertSpec {
            subkey_pubkey: public_key_of(entropy),
            device_label: opts.device_label.trim().to_string(),
            issued_at: opts.now,
            not_after: None,
            fallback_hubs: vec![client.base().to_string()],
        },
    );
    if let Some(persist) = opts.persist {
        persist(&cert);
    }
    register_device_cert(client, &cert).await?;
    Ok(cert)
}
