//! The control chain over REST (identity-control.md §6, §7, §9): read it from
//! every home hub and keep the longest valid one, refuse rollback, publish new
//! records, and the short-lived controller candidates of a transfer. The
//! records, the chain and the fork rule are `wavvon-identity`'s.

use std::future::Future;

use reqwest::Method;
use serde::{Deserialize, Serialize};
use wavvon_identity::{fork_winner, ControlChain, ControlRecord, ControllerCandidate, ForkOutcome};

use crate::client::encode;
use crate::error::{Error, Result};
use crate::hub_http::{hub_base, hub_call, HubCallOptions};

pub use wavvon_identity::{ControlKind, ControlPin, PinVerdict};

fn chain_err(e: impl std::fmt::Display) -> Error {
    Error::ControlChain(e.to_string())
}

/// Verifies `records` as the chain of `identity_id`.
pub fn chain_of(identity_id: &str, records: &[ControlRecord]) -> Result<ControlChain> {
    wavvon_identity::verify_control_chain(identity_id, records).map_err(chain_err)
}

/// How a fetched chain compares with the known one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainVerdict {
    Same,
    Advances,
    /// The fetched chain wins a fork at record `at` (the fork rule: a recovery
    /// beats a competing record, the lower record hash wins between two).
    Replaced {
        at: u64,
    },
    /// The fetched chain is a losing fork: the known one stays.
    Loses,
}

fn hash_of(r: &ControlRecord) -> Result<String> {
    r.hash().map_err(chain_err)
}

/// Compares two verified chains of one identity (identity-control.md §6). A
/// fetched chain that is a strict prefix of the known one is
/// [`Error::ControlRollback`]; two transfers extending the same record are
/// [`Error::IdentityConflict`].
pub fn compare_chains(
    known: &ControlChain,
    fetched: &ControlChain,
    hub_url: Option<&str>,
) -> Result<ChainVerdict> {
    if known.identity_id() != fetched.identity_id() {
        return Err(Error::ControlChain("chain is for another identity".into()));
    }
    let n = known.sequence().min(fetched.sequence()) as usize;
    for i in 0..=n {
        let (a, b) = (&known.records()[i], &fetched.records()[i]);
        let (ha, hb) = (hash_of(a)?, hash_of(b)?);
        if ha == hb {
            continue;
        }
        return match fork_winner(a, b).map_err(chain_err)? {
            ForkOutcome::Conflict => Err(Error::IdentityConflict {
                identity_id: known.identity_id().to_string(),
                pinned_head: ha,
                fetched_head: hb,
            }),
            ForkOutcome::KeepSecond => Ok(ChainVerdict::Replaced { at: i as u64 }),
            ForkOutcome::KeepFirst | ForkOutcome::Same => Ok(ChainVerdict::Loses),
        };
    }
    if fetched.sequence() < known.sequence() {
        return Err(Error::ControlRollback {
            identity_id: known.identity_id().to_string(),
            pinned_sequence: known.sequence(),
            served_sequence: fetched.sequence(),
            hub_url: hub_url.map(str::to_string),
        });
    }
    Ok(if fetched.sequence() > known.sequence() {
        ChainVerdict::Advances
    } else {
        ChainVerdict::Same
    })
}

/// What a hub answers to a published chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlAnswer {
    /// The control sequence this hub now holds.
    pub sequence: u64,
    pub head_hash: String,
    /// `unchanged`, `advanced`, `replaced` or `conflict`.
    pub outcome: String,
}

/// Where a write to every hub landed.
#[derive(Debug, Default)]
pub struct FanOut {
    pub accepted: Vec<String>,
    pub failed: Vec<(String, Error)>,
}

/// Runs `write` against every hub; never stops at the first failure.
pub async fn to_every_hub<F, Fut>(hubs: &[String], write: F) -> FanOut
where
    F: Fn(String) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let mut out = FanOut::default();
    for hub in hubs {
        let url = hub.trim_end_matches('/').to_string();
        match write(url.clone()).await {
            Ok(()) => out.accepted.push(url),
            Err(e) => out.failed.push((url, e)),
        }
    }
    out
}

/// The raw records a hub holds for an identity, genesis first; `None` when it
/// holds none (404).
pub async fn get_control_records(
    hub: &str,
    identity_id: &str,
    opts: &HubCallOptions,
) -> Result<Option<Vec<ControlRecord>>> {
    let path = format!("/identity/{}/control", encode(identity_id));
    let resp = hub_call(hub, Method::GET, &path, None, &[404], opts).await?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    resp.json()
        .await
        .map(Some)
        .map_err(|e| Error::Decode(e.to_string()))
}

/// The chain a hub holds, verified here; `None` when it holds none. A chain
/// that does not verify is [`Error::ControlChain`].
pub async fn get_control_chain(
    hub: &str,
    identity_id: &str,
    opts: &HubCallOptions,
) -> Result<Option<ControlChain>> {
    match get_control_records(hub, identity_id, opts).await? {
        Some(records) => chain_of(identity_id, &records).map(Some),
        None => Ok(None),
    }
}

/// Publishes a chain (from genesis) or the records after what the hub holds.
/// The hub verifies, applies the fork rule and forwards an advance to the
/// other home hubs. 403 when the hub has never met the identity.
pub async fn post_control_chain(
    hub: &str,
    identity_id: &str,
    records: &[ControlRecord],
    opts: &HubCallOptions,
) -> Result<ControlAnswer> {
    let path = format!("/identity/{}/control", encode(identity_id));
    let body = serde_json::to_value(records).map_err(|e| Error::Request(e.to_string()))?;
    hub_call(hub, Method::POST, &path, Some(&body), &[], opts)
        .await?
        .json()
        .await
        .map_err(|e| Error::Decode(e.to_string()))
}

/// What one hub served when the chain was read from several.
#[derive(Debug)]
pub struct ControlSource {
    pub hub_url: String,
    /// The sequence it served; `None` when it served nothing usable.
    pub sequence: Option<u64>,
    /// Its chain is below what is known, or below the chain kept: behind, or
    /// hiding newer records. Show it as such.
    pub behind: bool,
    /// Why nothing usable came from it (unreachable, 404, a chain that does not verify).
    pub error: Option<Error>,
}

#[derive(Debug)]
pub struct ReadControlChain {
    /// The chain to use: the longest valid one, after the fork rule. `None`
    /// when no hub served one.
    pub chain: Option<ControlChain>,
    /// How it compares with `known`; `None` without one.
    pub verdict: Option<ChainVerdict>,
    pub sources: Vec<ControlSource>,
}

fn is_prefix_of(short: &ControlChain, long: &ControlChain) -> bool {
    short.sequence() < long.sequence()
        && long
            .records()
            .get(short.sequence() as usize)
            .and_then(|r| r.hash().ok())
            .is_some_and(|h| short.head_hash().is_ok_and(|s| s == h))
}

/// Reads the chain from every hub given and keeps the longest valid one
/// (identity-control.md §6). A fork between hubs is settled by the fork rule
/// (two transfers are [`Error::IdentityConflict`]). Against `known` (the chain
/// this reader already holds): a hub serving less is marked `behind`, and when
/// every hub that answered is behind this is [`Error::ControlRollback`]. A
/// `Loses` verdict means the hubs serve a losing fork; `known` stays.
pub async fn read_control_chain(
    hubs: &[String],
    identity_id: &str,
    known: Option<&ControlChain>,
    opts: &HubCallOptions,
) -> Result<ReadControlChain> {
    let mut sources = Vec::new();
    let mut valid: Vec<(ControlChain, usize)> = Vec::new();
    for hub in hubs {
        let mut source = ControlSource {
            hub_url: hub_base(hub)?,
            sequence: None,
            behind: false,
            error: None,
        };
        match get_control_chain(hub, identity_id, opts).await {
            Ok(Some(chain)) => {
                source.sequence = Some(chain.sequence());
                valid.push((chain, sources.len()));
            }
            Ok(None) => {
                source.error = Some(Error::Status {
                    status: 404,
                    body: "no chain".into(),
                })
            }
            Err(e) => source.error = Some(e),
        }
        sources.push(source);
    }
    let mut best: Option<(ControlChain, usize)> = None;
    for (chain, at) in &valid {
        match &best {
            None => best = Some((chain.clone(), *at)),
            Some((b, _)) => match compare_chains(b, chain, Some(&sources[*at].hub_url)) {
                Ok(ChainVerdict::Advances | ChainVerdict::Replaced { .. }) => {
                    best = Some((chain.clone(), *at));
                }
                Ok(_) | Err(Error::ControlRollback { .. }) => {}
                Err(e) => return Err(e),
            },
        }
    }
    let Some((best, best_at)) = best else {
        return Ok(ReadControlChain {
            chain: None,
            verdict: None,
            sources,
        });
    };
    for (chain, at) in &valid {
        if chain != &best && is_prefix_of(chain, &best) {
            sources[*at].behind = true;
        }
    }
    let Some(known) = known else {
        return Ok(ReadControlChain {
            chain: Some(best),
            verdict: None,
            sources,
        });
    };
    let verdict = match compare_chains(known, &best, Some(&sources[best_at].hub_url)) {
        Ok(v) => v,
        Err(e @ Error::ControlRollback { .. }) => {
            for (_, at) in &valid {
                sources[*at].behind = true;
            }
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    if verdict == ChainVerdict::Loses {
        for (_, at) in &valid {
            sources[*at].behind = true;
        }
        return Ok(ReadControlChain {
            chain: Some(known.clone()),
            verdict: Some(verdict),
            sources,
        });
    }
    Ok(ReadControlChain {
        chain: Some(best),
        verdict: Some(verdict),
        sources,
    })
}

/// The candidates a hub holds for a transfer, those signed by their device.
pub async fn list_controller_candidates(
    hub: &str,
    identity_id: &str,
    opts: &HubCallOptions,
) -> Result<Vec<ControllerCandidate>> {
    let path = format!("/identity/{}/controller-candidates", encode(identity_id));
    let list: Vec<ControllerCandidate> =
        crate::hub_http::hub_json(hub, Method::GET, &path, None, opts).await?;
    Ok(list
        .into_iter()
        .filter(|c| c.identity_id == identity_id && c.verify_signature().is_ok())
        .collect())
}

/// Posts a candidate. 409 when it was made against another head, 403 when its
/// device is not linked.
pub async fn post_controller_candidate(
    hub: &str,
    candidate: &ControllerCandidate,
    opts: &HubCallOptions,
) -> Result<()> {
    candidate
        .verify_signature()
        .map_err(|_| Error::ControlChain("the candidate is not signed by its device".into()))?;
    let path = format!(
        "/identity/{}/controller-candidates",
        encode(&candidate.identity_id)
    );
    let body = serde_json::to_value(candidate).map_err(|e| Error::Request(e.to_string()))?;
    hub_call(hub, Method::POST, &path, Some(&body), &[], opts)
        .await
        .map(|_| ())
}
