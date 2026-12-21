//! The home hub designation: the hubs the user (or the program's operator)
//! named as home, signed by the controller key (home-hub.md). Nothing here
//! designates a hub by itself: the master calls [`publish_home_hubs`].

use reqwest::Method;
use serde_json::Value;
use wavvon_identity::ControlChain;

use crate::client::encode;
use crate::control::{from_every_hub, get_control_chain, post_control_chain, to_every_hub, FanOut};
use crate::error::{Error, Result};
use crate::hub_http::{hub_base, hub_call, HubCallOptions};
use crate::identity::Identity;

pub use wavvon_identity::HomeHubList;

/// The hash a control record carries to keep this list alive across a transfer.
pub fn home_hub_list_hash(list: &HomeHubList) -> Result<String> {
    list.record_hash()
        .map_err(|e| Error::ControlChain(e.to_string()))
}

/// Signed by the controller of its era, and live at the chain's head (signed
/// in its era, or carried).
pub fn verify_home_hub_list(list: &HomeHubList, chain: &ControlChain) -> bool {
    chain.verify_home_hub_list(list).is_ok()
}

/// The list `hub` holds for an identity, or `None` when it holds none (404).
/// It is checked against `chain` (or the chain the same hub serves): a list
/// that is not live under it is an `Error::Status` carrying the hub's status;
/// the hub is not trusted with it.
pub async fn get_home_hub_designation(
    hub: &str,
    identity_id: &str,
    chain: Option<&ControlChain>,
    opts: &HubCallOptions,
) -> Result<Option<HomeHubList>> {
    let path = format!("/identity/{}/designation", encode(identity_id));
    let resp = hub_call(hub, Method::GET, &path, None, &[404], opts).await?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let status = resp.status().as_u16();
    let list: HomeHubList = resp
        .json()
        .await
        .map_err(|e| Error::Decode(e.to_string()))?;
    let fetched;
    let chain = match chain {
        Some(c) => Some(c),
        None => {
            fetched = get_control_chain(hub, identity_id, opts).await?;
            fetched.as_ref()
        }
    };
    if list.identity_id != identity_id || !chain.is_some_and(|c| verify_home_hub_list(&list, c)) {
        return Err(Error::Status {
            status,
            body: "the home hub list is not live under the identity's control chain".into(),
        });
    }
    Ok(Some(list))
}

/// Publishes a signed `HomeHubList` to one hub. The hub must hold the
/// identity's chain (409 otherwise) and have met it (403).
pub async fn put_home_hub_designation(
    hub: &str,
    list: &HomeHubList,
    opts: &HubCallOptions,
) -> Result<()> {
    let path = format!("/identity/{}/designation", encode(&list.identity_id));
    let body: Value = serde_json::to_value(list).map_err(|e| Error::Request(e.to_string()))?;
    hub_call(hub, Method::POST, &path, Some(&body), &[], opts)
        .await
        .map(|_| ())
}

/// The newest home hub list any of `hubs` holds for the identity, verified
/// against `chain`; `None` when none holds one. A hub that cannot be read is
/// skipped; when none answered at all this is the last error.
pub async fn read_home_hubs(
    hubs: &[String],
    chain: &ControlChain,
    opts: &HubCallOptions,
) -> Result<Option<HomeHubList>> {
    let mut best: Option<HomeHubList> = None;
    let mut answered = false;
    let mut last = None;
    let answers = from_every_hub(hubs, |hub| async move {
        get_home_hub_designation(&hub, chain.identity_id(), Some(chain), opts).await
    })
    .await;
    for (_, answer) in answers {
        match answer {
            Ok(list) => {
                answered = true;
                if let Some(l) = list {
                    if best.as_ref().is_none_or(|b| l.sequence > b.sequence) {
                        best = Some(l);
                    }
                }
            }
            Err(e) => last = Some(e),
        }
    }
    match (answered, last) {
        (false, Some(e)) => Err(e),
        _ => Ok(best),
    }
}

#[derive(Debug)]
pub struct PublishHomeHubs {
    pub list: HomeHubList,
    pub fan_out: FanOut,
}

/// The master signs the home hub list the user (or the program's operator)
/// chose and writes it to every hub in it, after the chain, which a hub needs
/// to check the signature. Each hub must have met the identity (signed in
/// once). An existing recovery policy names the home hubs too: re-sign it
/// after changing the list, or the hubs refuse it. `previous` are hubs that
/// held the old list, read for the sequence.
pub async fn publish_home_hubs(
    identity: &Identity,
    hubs: &[String],
    previous: &[String],
    opts: &HubCallOptions,
) -> Result<PublishHomeHubs> {
    let mut urls: Vec<String> = Vec::new();
    for h in hubs {
        let u = hub_base(h)?;
        if !urls.contains(&u) {
            urls.push(u);
        }
    }
    if urls.is_empty() {
        return Err(Error::Request("name at least one home hub".into()));
    }
    let chain = identity
        .chain()
        .ok_or_else(|| Error::Request("a bare key has no identity".into()))?;
    let mut read_from = urls.clone();
    for p in previous {
        let u = hub_base(p)?;
        if !read_from.contains(&u) {
            read_from.push(u);
        }
    }
    let current = read_home_hubs(&read_from, &chain, opts)
        .await
        .ok()
        .flatten();
    let list =
        identity.sign_home_hub_list(urls.clone(), current.map_or(0, |l| l.sequence) + 1, None)?;
    let records = identity.control_chain();
    let id = identity.identity_id();
    let fan_out = to_every_hub(&urls, |hub| {
        let (records, id, list) = (records.clone(), id.clone(), list.clone());
        async move {
            post_control_chain(&hub, &id, &records, opts).await?;
            put_home_hub_designation(&hub, &list, opts).await
        }
    })
    .await;
    Ok(PublishHomeHubs { list, fan_out })
}
