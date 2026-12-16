//! The home hub designation: the hubs an identity named as home, signed by its
//! master (home-hub.md, "The designation"). The hub takes a designation with
//! no session, but only for a master it has met.

use ed25519_dalek::{Signer, SigningKey};
use reqwest::Method;
use serde_json::Value;

use crate::client::encode;
use crate::error::{Error, Result};
use crate::hub_http::{hub_base, hub_call, HubCallOptions};
use crate::master::{master_seed_from_entropy, public_key_of};

pub use wavvon_identity::HomeHubList;

/// A master-signed `HomeHubList` ready to publish (`home_hub_list` vector).
/// `sequence` is strictly increasing; a consumer rejects a lower one than it
/// has seen.
pub fn build_home_hub_list(
    master_seed: &[u8; 32],
    hubs: Vec<String>,
    issued_at: u64,
    sequence: u64,
) -> HomeHubList {
    let master_pubkey = public_key_of(master_seed);
    let bytes = HomeHubList::signing_bytes(&master_pubkey, &hubs, issued_at, sequence);
    HomeHubList {
        master_pubkey,
        hubs,
        issued_at,
        sequence,
        signature: hex::encode(SigningKey::from_bytes(master_seed).sign(&bytes).to_bytes()),
    }
}

pub fn verify_home_hub_list(list: &HomeHubList) -> bool {
    list.verify().is_ok()
}

/// The designation `hub` holds for a master, or `None` when it holds none
/// (404). A list that is not signed by the master it was asked for is an
/// `Error::Status` carrying the hub's status: the hub is not trusted with it.
pub async fn get_home_hub_designation(
    hub: &str,
    master_pubkey: &str,
    opts: &HubCallOptions,
) -> Result<Option<HomeHubList>> {
    let path = format!("/identity/{}/designation", encode(master_pubkey));
    let resp = hub_call(hub, Method::GET, &path, None, &[404], opts).await?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let status = resp.status().as_u16();
    let list: HomeHubList = resp
        .json()
        .await
        .map_err(|e| Error::Decode(e.to_string()))?;
    if list.master_pubkey != master_pubkey || !verify_home_hub_list(&list) {
        return Err(Error::Status {
            status,
            body: "the designation is not signed by the master it was asked for".into(),
        });
    }
    Ok(Some(list))
}

/// Publishes a master-signed `HomeHubList` to one hub.
pub async fn put_home_hub_designation(
    hub: &str,
    list: &HomeHubList,
    opts: &HubCallOptions,
) -> Result<()> {
    let path = format!("/identity/{}/designation", encode(&list.master_pubkey));
    let body: Value = serde_json::to_value(list).map_err(|e| Error::Request(e.to_string()))?;
    hub_call(hub, Method::POST, &path, Some(&body), &[], opts)
        .await
        .map(|_| ())
}

/// The first hub an account signs in to becomes its home hub: personal state
/// (the prefs blob, the DM inbox) needs a published list to live in. A no-op
/// once a designation exists, including a deliberately emptied one, so it never
/// overrides the user's choice. Needs the entropy the master derives from, so a
/// paired device (which holds a subkey only) cannot call it. Returns the list it
/// published, or `None` when one already existed.
pub async fn ensure_home_hub_designation(
    hub: &str,
    entropy: &[u8; 32],
    now: u64,
    opts: &HubCallOptions,
) -> Result<Option<HomeHubList>> {
    let master_seed = master_seed_from_entropy(entropy)?;
    if get_home_hub_designation(hub, &public_key_of(&master_seed), opts)
        .await?
        .is_some()
    {
        return Ok(None);
    }
    let list = build_home_hub_list(&master_seed, vec![hub_base(hub)?], now, 1);
    put_home_hub_designation(hub, &list, opts).await?;
    Ok(Some(list))
}
