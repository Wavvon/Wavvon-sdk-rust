//! Recovery contacts and key-rotation requests (identity-recovery.md,
//! recovery-attestation.md). Contact management needs a session; opening a
//! request and attesting one do not: the requester and a contact may hold no
//! session on the hub at all.

use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::caps::RECOVERY_ATTEST_REQUESTS;
use crate::client::{encode, ok_or_status, Client};
use crate::error::{Error, Result};
use crate::hub_http::{hub_call, hub_json, HubCallOptions};
use crate::identity_wire::{sign_recovery_attestation, sign_recovery_request};
use crate::master::public_key_of;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryContact {
    pub pubkey: String,
    pub added_at: i64,
    #[serde(default)]
    pub display_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverySettings {
    pub owner_pubkey: String,
    pub threshold: u32,
    pub contacts: Vec<RecoveryContact>,
}

/// The bundle a contact signs, plus progress (`GET /recovery/rotation-request/{id}`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryRequestBundle {
    pub id: String,
    pub hub_pubkey: String,
    pub old_pubkey: String,
    pub new_pubkey: String,
    pub nonce: String,
    pub status: String,
    pub attestation_count: u32,
    pub threshold: i64,
}

/// An open request naming the caller as a contact (`GET /recovery/requests/to-attest`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryRequestToAttest {
    pub id: String,
    pub old_pubkey: String,
    pub new_pubkey: String,
    #[serde(default)]
    pub reason: Option<String>,
    pub created_at: i64,
    pub attestation_count: u32,
    pub threshold: i64,
}

// --- Member side (a session on the hub) ---

pub async fn get_recovery_contacts(client: &Client) -> Result<RecoverySettings> {
    client
        .json(Method::GET, "/recovery/contacts", &[], None, true)
        .await
}

pub async fn set_recovery_contacts(
    client: &Client,
    threshold: u32,
    contact_pubkeys: &[String],
) -> Result<()> {
    let body = json!({ "threshold": threshold, "contacts": contact_pubkeys });
    let resp = client
        .execute(Method::PUT, "/recovery/contacts", &[], Some(&body), true)
        .await?;
    ok_or_status(resp).await.map(|_| ())
}

pub async fn remove_recovery_contact(client: &Client, pubkey: &str) -> Result<()> {
    let path = format!("/recovery/contacts/{}", encode(pubkey));
    let resp = client
        .execute(Method::DELETE, &path, &[], None, true)
        .await?;
    ok_or_status(resp).await.map(|_| ())
}

/// Open requests naming this account as a contact; `None` on a hub without
/// `recovery.attest.requests`, so a caller keeps asking for the request id by
/// hand.
pub async fn list_recovery_requests_to_attest(
    client: &Client,
) -> Result<Option<Vec<RecoveryRequestToAttest>>> {
    if !client.capabilities().has(RECOVERY_ATTEST_REQUESTS) {
        return Ok(None);
    }
    client
        .json(Method::GET, "/recovery/requests/to-attest", &[], None, true)
        .await
        .map(Some)
}

// --- Unauthenticated ---

async fn hub_public_key(hub: &str, opts: &HubCallOptions) -> Result<String> {
    let info: Value = hub_json(hub, Method::GET, "/info", None, opts).await?;
    info["public_key"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| Error::Decode("/info has no public_key".into()))
}

pub async fn get_rotation_request_bundle(
    hub: &str,
    id: &str,
    opts: &HubCallOptions,
) -> Result<RecoveryRequestBundle> {
    let path = format!("/recovery/rotation-request/{}", encode(id));
    hub_json(hub, Method::GET, &path, None, opts).await
}

/// Requester: opens a rotation request as the NEW key, naming the lost
/// `old_pubkey`. `new_key_seed` is the seed of the identity the hub knows this
/// account by (the roster key), not a derived master: contacts are designated
/// and requests approved against hub-known keys.
pub async fn open_rotation_request(
    hub: &str,
    new_key_seed: &[u8; 32],
    old_pubkey: &str,
    reason: Option<&str>,
    opts: &HubCallOptions,
) -> Result<RecoveryRequestBundle> {
    let new_pubkey = public_key_of(new_key_seed);
    let hub_pubkey = hub_public_key(hub, opts).await?;
    let mut body = json!({
        "old_pubkey": old_pubkey,
        "new_pubkey": new_pubkey,
        "new_key_signature":
            sign_recovery_request(new_key_seed, &hub_pubkey, old_pubkey, &new_pubkey),
    });
    if let Some(reason) = reason {
        body["reason"] = json!(reason);
    }
    let resp = hub_call(
        hub,
        Method::POST,
        "/recovery/rotate-key",
        Some(&body),
        &[],
        opts,
    )
    .await?;
    let created: Value = resp
        .json()
        .await
        .map_err(|e| Error::Decode(e.to_string()))?;
    let id = created["id"]
        .as_str()
        .ok_or_else(|| Error::Decode("rotate-key answered without an id".into()))?;
    get_rotation_request_bundle(hub, id, opts).await
}

/// The hub key a vouch signs: the key of the hub this program authenticated to,
/// never the one the request carries. The request is hub-supplied, so trusting
/// its field would let a hostile hub collect a vouch that verifies on another
/// hub. A request naming a different hub is refused.
pub fn vouch_hub_key<'a>(known_hub_key: Option<&'a str>, request_hub_key: &str) -> Result<&'a str> {
    let known = known_hub_key.filter(|k| !k.is_empty()).ok_or_else(|| {
        Error::Request("not connected to this hub: cannot vouch for a request on it".into())
    })?;
    if !known.eq_ignore_ascii_case(request_hub_key) {
        return Err(Error::Request(
            "this recovery request names a different hub than the one it came from".into(),
        ));
    }
    Ok(known)
}

/// Contact: signs the bundle and submits the attestation. `contact_seed` is the
/// roster key the hub knows the contact by; `known_hub_key` is this hub's own
/// `/info` public key (see [`vouch_hub_key`]).
pub async fn attest_rotation_request(
    hub: &str,
    contact_seed: &[u8; 32],
    known_hub_key: Option<&str>,
    bundle: &RecoveryRequestBundle,
    opts: &HubCallOptions,
) -> Result<()> {
    let signature = sign_recovery_attestation(
        contact_seed,
        vouch_hub_key(known_hub_key, &bundle.hub_pubkey)?,
        &bundle.old_pubkey,
        &bundle.new_pubkey,
        &bundle.nonce,
    );
    let body = json!({ "attester": public_key_of(contact_seed), "signature": signature });
    let path = format!("/recovery/rotation-request/{}/attest", encode(&bundle.id));
    hub_call(hub, Method::POST, &path, Some(&body), &[], opts)
        .await
        .map(|_| ())
}
