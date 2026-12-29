//! Identity control, home hubs, devices, pairing and settings sync against
//! in-process fake hubs that enforce the real hub's rules: a chain is
//! verified and only extends what the hub holds, a device cert needs the
//! session's bearer and must name the session's own key, and every signed
//! record is checked against the chain before it is kept.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use wavvon_identity::{
    ControlChain, ControlRecord, ControllerCandidate, ControllerKey, HomeHubList, PairingClaim,
    PairingComplete, PairingOffer, PairingStatus, RevocationEntry, SignedPrefsBlob, SubkeyCert,
};
use wavvon_sdk::control::{
    chain_of, get_control_chain, post_control_chain, read_control_chain, ChainVerdict,
};
use wavvon_sdk::devices::{list_device_certs, register_device_cert, revoke_device};
use wavvon_sdk::home_hub::{get_home_hub_designation, publish_home_hubs, read_home_hubs};
use wavvon_sdk::identity_control::{
    controller_candidates, offer_to_become_master, refresh_control, transfer_control,
};
use wavvon_sdk::identity_wire::{verify_pairing_offer, verify_revocation, verify_subkey_cert};
use wavvon_sdk::pairing::{
    approve_pairing, await_pairing_claim, await_pairing_complete, claim_pairing,
    create_pairing_offer, parse_pairing_code, refuse_pairing, ApprovePairing, CreatePairingOffer,
    PairingPollOptions,
};
use wavvon_sdk::prefs_blob::{
    build_prefs_blob, encrypt_prefs_blob, get_prefs_blob, is_ended_era_prefs_blob, put_prefs_blob,
    PrefsBlobContents, PrefsBlobSync,
};
use wavvon_sdk::retry::RetryPolicy;
use wavvon_sdk::{
    CertOptions, Client, ConnectOptions, CreateIdentityOptions, Error, HubCallOptions, Identity,
    PairingError,
};

const HUB_KEY: &str = "abababababababababababababababababababababababababababababababab";

#[derive(Default)]
struct Hub {
    tokens: HashMap<String, String>,
    chains: HashMap<String, Vec<ControlRecord>>,
    certs: Vec<SubkeyCert>,
    revocations: Vec<RevocationEntry>,
    offers: HashMap<String, PairingOffer>,
    claims: HashMap<String, PairingClaim>,
    completes: HashMap<String, PairingComplete>,
    refused: Vec<String>,
    designations: HashMap<String, HomeHubList>,
    prefs: HashMap<String, SignedPrefsBlob>,
    candidates: HashMap<String, Vec<ControllerCandidate>>,
}

type Shared = Arc<Mutex<Hub>>;
type Reply<T> = Result<T, (StatusCode, String)>;

fn bad<T>(msg: &str) -> Reply<T> {
    Err((StatusCode::BAD_REQUEST, msg.into()))
}

fn session(hub: &Hub, h: &HeaderMap) -> Reply<String> {
    h.get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .and_then(|t| hub.tokens.get(t))
        .cloned()
        .ok_or((StatusCode::UNAUTHORIZED, "no session".into()))
}

fn chain_for(hub: &Hub, id: &str) -> Reply<ControlChain> {
    let records = hub
        .chains
        .get(id)
        .ok_or((StatusCode::FORBIDDEN, "unknown identity".into()))?;
    chain_of(id, records).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))
}

/// Far from this machine's clock, as a device with a wrong one sees it.
const HUB_NOW: u64 = 5_000;

async fn info(State(_h): State<Shared>) -> Json<Value> {
    Json(json!({ "public_key": HUB_KEY, "capabilities": [], "now": HUB_NOW }))
}

async fn challenge() -> Json<Value> {
    Json(json!({ "challenge": "07".repeat(32), "scheme": "tagged-v2" }))
}

async fn verify(State(h): State<Shared>, Json(b): Json<Value>) -> Json<Value> {
    let pubkey = b["public_key"].as_str().unwrap_or_default();
    let mut hub = h.lock().unwrap();
    let token = format!("tok-{}", hub.tokens.len() + 1);
    hub.tokens.insert(token.clone(), pubkey.to_string());
    Json(json!({ "token": token }))
}

async fn get_control(State(h): State<Shared>, Path(id): Path<String>) -> Reply<Json<Value>> {
    h.lock()
        .unwrap()
        .chains
        .get(&id)
        .map(|c| Json(json!(c)))
        .ok_or((StatusCode::NOT_FOUND, "unknown".into()))
}

async fn post_control(
    State(h): State<Shared>,
    Path(id): Path<String>,
    Json(body): Json<Vec<ControlRecord>>,
) -> Reply<Json<Value>> {
    let mut hub = h.lock().unwrap();
    let existing = hub.chains.get(&id).cloned();
    let full = match (&existing, body.first()) {
        (_, None) => return bad("empty"),
        (_, Some(r)) if r.sequence == 0 => body,
        (Some(e), Some(_)) => e.iter().cloned().chain(body).collect(),
        (None, Some(_)) => return bad("a new identity starts at genesis"),
    };
    if let Err(e) = chain_of(&id, &full) {
        return bad(&e.to_string());
    }
    let extends = |old: &[ControlRecord]| {
        full.len() > old.len()
            && old
                .iter()
                .zip(&full)
                .all(|(a, b)| a.hash().ok() == b.hash().ok())
    };
    let outcome = match &existing {
        None => {
            hub.chains.insert(id.clone(), full);
            "stored"
        }
        Some(old) if extends(old) => {
            hub.chains.insert(id.clone(), full);
            "advanced"
        }
        Some(_) => "kept",
    };
    let chain = chain_of(&id, &hub.chains[&id]).unwrap();
    Ok(Json(json!({
        "sequence": chain.sequence(),
        "head_hash": chain.head_hash().unwrap(),
        "outcome": outcome,
    })))
}

async fn post_device(
    State(h): State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(cert): Json<SubkeyCert>,
) -> Reply<StatusCode> {
    let mut hub = h.lock().unwrap();
    let me = session(&hub, &headers)?;
    if cert.identity_id != id {
        return bad("identity_id mismatch between URL and body");
    }
    if cert.subkey_pubkey != me {
        return Err((StatusCode::FORBIDDEN, "own key only".into()));
    }
    if chain_for(&hub, &id)?.verify_cert(&cert).is_err() {
        return bad("the cert is not live under the chain");
    }
    hub.certs
        .retain(|c| !(c.identity_id == id && c.subkey_pubkey == me));
    hub.certs.push(cert);
    Ok(StatusCode::OK)
}

async fn list_devices(State(h): State<Shared>, Path(id): Path<String>) -> Json<Vec<SubkeyCert>> {
    Json(
        h.lock()
            .unwrap()
            .certs
            .iter()
            .filter(|c| c.identity_id == id)
            .cloned()
            .collect(),
    )
}

async fn post_revocation(
    State(h): State<Shared>,
    Path(id): Path<String>,
    Json(entry): Json<RevocationEntry>,
) -> Reply<StatusCode> {
    let mut hub = h.lock().unwrap();
    let chain = chain_for(&hub, &id)?;
    if entry.identity_id != id || !verify_revocation(&entry, &chain) {
        return bad("Bad signature");
    }
    hub.revocations.push(entry);
    Ok(StatusCode::OK)
}

async fn list_revocations(
    State(h): State<Shared>,
    Path(id): Path<String>,
) -> Json<Vec<RevocationEntry>> {
    Json(
        h.lock()
            .unwrap()
            .revocations
            .iter()
            .filter(|r| r.identity_id == id)
            .cloned()
            .collect(),
    )
}

async fn get_designation(State(h): State<Shared>, Path(id): Path<String>) -> Reply<Json<Value>> {
    h.lock()
        .unwrap()
        .designations
        .get(&id)
        .map(|l| Json(json!(l)))
        .ok_or((StatusCode::NOT_FOUND, "none".into()))
}

async fn put_designation(
    State(h): State<Shared>,
    Path(id): Path<String>,
    Json(list): Json<HomeHubList>,
) -> Reply<StatusCode> {
    let mut hub = h.lock().unwrap();
    let chain = chain_for(&hub, &id)?;
    if chain.verify_home_hub_list(&list).is_err() {
        return bad("Bad signature");
    }
    if hub
        .designations
        .get(&id)
        .is_some_and(|c| list.sequence <= c.sequence)
    {
        return Err((StatusCode::CONFLICT, "sequence must exceed current".into()));
    }
    hub.designations.insert(id, list);
    Ok(StatusCode::OK)
}

async fn get_prefs(
    State(h): State<Shared>,
    Path(id): Path<String>,
) -> Reply<Json<SignedPrefsBlob>> {
    h.lock()
        .unwrap()
        .prefs
        .get(&id)
        .cloned()
        .map(Json)
        .ok_or((StatusCode::NOT_FOUND, "No prefs blob".into()))
}

async fn put_prefs(
    State(h): State<Shared>,
    Path(id): Path<String>,
    Json(blob): Json<SignedPrefsBlob>,
) -> Reply<StatusCode> {
    let mut hub = h.lock().unwrap();
    let chain = chain_for(&hub, &id)?;
    if blob.identity_id != id
        || chain.verify_cert(&blob.signer_cert).is_err()
        || blob.verify_signature().is_err()
    {
        return bad("Bad signature");
    }
    if hub
        .prefs
        .get(&id)
        .is_some_and(|c| blob.blob_version <= c.blob_version)
    {
        return Err((
            StatusCode::CONFLICT,
            "blob_version must exceed current".into(),
        ));
    }
    hub.prefs.insert(id, blob);
    Ok(StatusCode::OK)
}

async fn pairing_offer(State(h): State<Shared>, Json(o): Json<PairingOffer>) -> Reply<StatusCode> {
    let mut hub = h.lock().unwrap();
    let chain = chain_for(&hub, &o.identity_id)?;
    if !verify_pairing_offer(&o, &chain) {
        return bad("Bad signature");
    }
    hub.offers.insert(o.pairing_token.clone(), o);
    Ok(StatusCode::OK)
}

async fn pairing_claim(State(h): State<Shared>, Json(c): Json<PairingClaim>) -> Reply<StatusCode> {
    let mut hub = h.lock().unwrap();
    if !wavvon_sdk::identity_wire::verify_pairing_claim(&c) {
        return bad("Bad proof");
    }
    if !hub.offers.contains_key(&c.pairing_token) {
        return Err((StatusCode::NOT_FOUND, "Unknown token".into()));
    }
    if hub.claims.contains_key(&c.pairing_token) {
        return Err((StatusCode::CONFLICT, "already claimed".into()));
    }
    hub.claims.insert(c.pairing_token.clone(), c);
    Ok(StatusCode::OK)
}

async fn pairing_complete(
    State(h): State<Shared>,
    Json(c): Json<PairingComplete>,
) -> Reply<StatusCode> {
    let mut hub = h.lock().unwrap();
    if !hub.claims.contains_key(&c.pairing_token) {
        return Err((StatusCode::CONFLICT, "not claimed".into()));
    }
    hub.completes.insert(c.pairing_token.clone(), c);
    Ok(StatusCode::OK)
}

async fn pairing_refuse(
    State(h): State<Shared>,
    Json(b): Json<serde_json::Value>,
) -> Reply<StatusCode> {
    let token = b["pairing_token"].as_str().unwrap_or_default().to_string();
    h.lock().unwrap().refused.push(token);
    Ok(StatusCode::OK)
}

async fn pairing_status(
    State(h): State<Shared>,
    Path(token): Path<String>,
) -> Reply<Json<PairingStatus>> {
    let hub = h.lock().unwrap();
    if !hub.offers.contains_key(&token) {
        return Err((StatusCode::NOT_FOUND, "Unknown token".into()));
    }
    if hub.refused.contains(&token) {
        return Ok(Json(PairingStatus::Refused));
    }
    if let Some(c) = hub.completes.get(&token) {
        return Ok(Json(PairingStatus::Complete {
            cert: c.cert.clone(),
            wrapped_blob_key_hex: c.wrapped_blob_key_hex.clone(),
            wrapped_history_key_hex: c.wrapped_history_key_hex.clone(),
            history_sha256: c.history_sha256.clone(),
        }));
    }
    Ok(Json(match hub.claims.get(&token) {
        Some(c) => PairingStatus::Claimed {
            subkey_pubkey: c.subkey_pubkey.clone(),
            device_label: c.device_label.clone(),
        },
        None => PairingStatus::Pending,
    }))
}

async fn get_candidates(
    State(h): State<Shared>,
    Path(id): Path<String>,
) -> Json<Vec<ControllerCandidate>> {
    Json(
        h.lock()
            .unwrap()
            .candidates
            .get(&id)
            .cloned()
            .unwrap_or_default(),
    )
}

async fn post_candidate(
    State(h): State<Shared>,
    Path(id): Path<String>,
    Json(c): Json<ControllerCandidate>,
) -> Reply<StatusCode> {
    let mut hub = h.lock().unwrap();
    let chain = chain_for(&hub, &id)?;
    if c.identity_id != id
        || c.verify_signature().is_err()
        || !chain.is_live_subkey(chain.sequence(), &c.subkey)
    {
        return bad("Bad candidate");
    }
    hub.candidates.entry(id).or_default().push(c);
    Ok(StatusCode::OK)
}

async fn spawn() -> (String, Shared) {
    let hub: Shared = Arc::new(Mutex::new(Hub::default()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route("/info", get(info))
        .route("/auth/challenge", post(challenge))
        .route("/auth/verify", post(verify))
        .route(
            "/identity/{id}/control",
            get(get_control).post(post_control),
        )
        .route(
            "/identity/{id}/devices",
            get(list_devices).post(post_device),
        )
        .route(
            "/identity/{id}/revocations",
            get(list_revocations).post(post_revocation),
        )
        .route(
            "/identity/{id}/designation",
            get(get_designation).post(put_designation),
        )
        .route("/identity/{id}/prefs", get(get_prefs).put(put_prefs))
        .route(
            "/identity/{id}/controller-candidates",
            get(get_candidates).post(post_candidate),
        )
        .route("/identity/pairing/offer", post(pairing_offer))
        .route("/identity/pairing/claim", post(pairing_claim))
        .route("/identity/pairing/complete", post(pairing_complete))
        .route("/identity/pairing/refuse", post(pairing_refuse))
        .route("/identity/pairing/status/{token}", get(pairing_status))
        .with_state(hub.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, hub)
}

fn fast_retry() -> RetryPolicy {
    RetryPolicy {
        max_attempts: 3,
        base: Duration::from_millis(5),
        cap: Duration::from_millis(20),
    }
}

fn call() -> HubCallOptions {
    HubCallOptions {
        retry: fast_retry(),
        ..Default::default()
    }
}

fn one_try() -> HubCallOptions {
    HubCallOptions {
        retry: RetryPolicy {
            max_attempts: 1,
            ..fast_retry()
        },
        ..Default::default()
    }
}

fn poll() -> PairingPollOptions {
    PairingPollOptions {
        call: call(),
        interval: Duration::from_millis(10),
        timeout: Duration::from_secs(5),
    }
}

async fn login(url: &str, id: &Identity) -> Client {
    Client::connect(
        url,
        id.clone(),
        ConnectOptions {
            retry: fast_retry(),
            ..Default::default()
        },
    )
    .await
    .unwrap()
}

fn status_of(e: Error) -> u16 {
    match e {
        Error::Status { status, .. } => status,
        other => panic!("expected a hub status, got {other:?}"),
    }
}

fn new_master() -> Identity {
    Identity::create(CreateIdentityOptions {
        device_label: "laptop".into(),
        issued_at: Some(1),
        ..Default::default()
    })
    .unwrap()
}

/// Gives every hub the identity's chain, as the hubs it logs in at would hold it.
async fn seed_chain(hubs: &[&str], id: &Identity) {
    for hub in hubs {
        post_control_chain(hub, &id.identity_id(), &id.control_chain(), &call())
            .await
            .unwrap();
    }
}

/// Links a second device the way pairing leaves it: a fresh subkey under a
/// cert the master signed, holding the master's blob key.
fn link(master: &Identity, label: &str) -> Identity {
    let seed = wavvon_sdk::pairing::generate_subkey_seed();
    let sub = hex::encode(
        ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes(),
    );
    let cert = master
        .issue_cert(
            &sub,
            label,
            CertOptions {
                issued_at: Some(5),
                ..Default::default()
            },
        )
        .unwrap();
    Identity::from_pairing(
        seed,
        cert,
        &master.control_chain(),
        label,
        master.blob_key(),
    )
    .unwrap()
}

#[tokio::test]
async fn a_chain_is_published_read_back_and_only_ever_extended() {
    let (url, _hub) = spawn().await;
    let master = new_master();
    let id = master.identity_id();
    let a = post_control_chain(&url, &id, &master.control_chain(), &call())
        .await
        .unwrap();
    assert_eq!((a.sequence, a.outcome.as_str()), (0, "stored"));
    let got = get_control_chain(&url, &id, &call())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.sequence(), 0);
    assert!(get_control_chain(&url, &"00".repeat(32), &call())
        .await
        .unwrap()
        .is_none());

    let device = link(&master, "phone");
    let (candidate, _) = offer_to_become_master(&device, std::slice::from_ref(&url), &call())
        .await
        .unwrap();
    let record = master
        .sign_transfer(&candidate, &[], &[], Some(10))
        .unwrap();
    let b = post_control_chain(&url, &id, std::slice::from_ref(&record), &call())
        .await
        .unwrap();
    assert_eq!((b.sequence, b.outcome.as_str()), (1, "advanced"));
    let stale = post_control_chain(&url, &id, &master.control_chain(), &call())
        .await
        .unwrap();
    assert_eq!((stale.sequence, stale.outcome.as_str()), (1, "kept"));

    let mut forged = record;
    forged.issued_at += 1;
    let e = post_control_chain(&url, &id, std::slice::from_ref(&forged), &call())
        .await
        .unwrap_err();
    assert_eq!(
        status_of(e),
        400,
        "a record that does not verify is refused"
    );
}

#[tokio::test]
async fn reading_from_several_hubs_takes_the_longest_and_republishes_to_the_behind() {
    let (a, hub_a) = spawn().await;
    let (b, hub_b) = spawn().await;
    let master = new_master();
    let id = master.identity_id();
    seed_chain(&[&a, &b], &master).await;
    let device = link(&master, "phone");
    let (candidate, _) = offer_to_become_master(&device, std::slice::from_ref(&a), &call())
        .await
        .unwrap();
    let record = master
        .sign_transfer(&candidate, &[], &[], Some(10))
        .unwrap();
    post_control_chain(&a, &id, std::slice::from_ref(&record), &call())
        .await
        .unwrap();

    let read = read_control_chain(&[a.clone(), b.clone()], &id, None, &call())
        .await
        .unwrap();
    assert_eq!(read.chain.as_ref().unwrap().sequence(), 1);
    let behind: Vec<_> = read.sources.iter().filter(|s| s.behind).collect();
    assert_eq!(behind.len(), 1);
    assert_eq!(behind[0].hub_url, b);

    let device_view = refresh_control(&device, &[a.clone(), b.clone()], &call())
        .await
        .unwrap();
    assert!(device_view.change.became_master || device_view.change.transfer);
    assert_eq!(
        hub_b.lock().unwrap().chains[&id].len(),
        2,
        "b was brought up"
    );
    assert_eq!(hub_a.lock().unwrap().chains[&id].len(), 2);
}

#[tokio::test]
async fn a_chain_below_the_pin_is_a_rollback_and_changes_nothing() {
    let (a, _) = spawn().await;
    let master = new_master();
    let id = master.identity_id();
    seed_chain(&[&a], &master).await;
    let device = link(&master, "phone");
    let tablet = link(&master, "tablet");
    let (candidate, _) = offer_to_become_master(&device, std::slice::from_ref(&a), &call())
        .await
        .unwrap();
    let record = master
        .sign_transfer(&candidate, &[], &[], Some(10))
        .unwrap();
    let mut longer = master.control_chain();
    longer.push(record);
    master.adopt_chain(&longer, None).unwrap();
    assert_eq!(master.chain().unwrap().sequence(), 1);

    // A device the transfer left out still opens its keys, to say it is cut off.
    tablet.adopt_chain(&longer, None).unwrap();
    let reopened = Identity::load(&tablet.to_file().unwrap()).unwrap();
    let cert = reopened.subkey_cert().unwrap();
    assert!(reopened.chain().unwrap().verify_cert(&cert).is_err());

    let e = refresh_control(&master, std::slice::from_ref(&a), &call())
        .await
        .unwrap_err();
    assert!(
        matches!(
            e,
            Error::ControlRollback {
                pinned_sequence: 1,
                served_sequence: 0,
                ..
            }
        ),
        "{e:?}"
    );
    assert_eq!(master.chain().unwrap().sequence(), 1);
    assert_eq!(id, master.identity_id());
}

#[tokio::test]
async fn two_transfers_of_one_head_are_a_conflict_and_a_recovery_would_win() {
    let master = new_master();
    let d1 = link(&master, "one");
    let d2 = link(&master, "two");
    let transfer = |d: &Identity| {
        let candidate = d.offer_controller_candidate().unwrap();
        let record = master
            .sign_transfer(&candidate, &[], &[], Some(10))
            .unwrap();
        let mut chain = master.control_chain();
        chain.push(record);
        chain_of(&master.identity_id(), &chain).unwrap()
    };
    let (a, b) = (transfer(&d1), transfer(&d2));
    let e = wavvon_sdk::control::compare_chains(&a, &b, Some("https://h")).unwrap_err();
    assert!(matches!(e, Error::IdentityConflict { .. }), "{e:?}");
    let same = wavvon_sdk::control::compare_chains(&a, &a, None).unwrap();
    assert_eq!(same, ChainVerdict::Same);
}

#[tokio::test]
async fn home_hubs_are_published_by_the_master_only_and_never_believed_unsigned() {
    let (a, hub_a) = spawn().await;
    let (b, _hub_b) = spawn().await;
    let master = new_master();
    let id = master.identity_id();
    seed_chain(&[&a, &b], &master).await;

    let published = publish_home_hubs(&master, &[a.clone(), b.clone()], &[], &call())
        .await
        .unwrap();
    assert_eq!(published.fan_out.accepted.len(), 2);
    let chain = master.chain().unwrap();
    let read = read_home_hubs(&[a.clone(), b.clone()], &chain, &call())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.hubs, vec![a.clone(), b.clone()]);

    let phone = link(&master, "phone");
    let e = publish_home_hubs(&phone, std::slice::from_ref(&a), &[], &call())
        .await
        .unwrap_err();
    assert!(matches!(e, Error::NotMaster(_)), "{e:?}");

    let stranger = new_master();
    let forged = stranger
        .sign_home_hub_list(vec!["https://evil.example".into()], 9, Some(2))
        .unwrap();
    let mut planted = forged;
    planted.identity_id = id.clone();
    hub_a
        .lock()
        .unwrap()
        .designations
        .insert(id.clone(), planted);
    let e = get_home_hub_designation(&a, &id, Some(&chain), &one_try())
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Status { .. }), "{e:?}");
}

#[tokio::test]
async fn a_device_cert_registers_with_the_sessions_own_key_and_not_for_another() {
    let (url, hub) = spawn().await;
    let master = new_master();
    seed_chain(&[&url], &master).await;
    let phone = link(&master, "phone");
    let client = login(&url, &phone).await;
    register_device_cert(&client, &phone.subkey_cert().unwrap())
        .await
        .unwrap();
    let certs = list_device_certs(&url, &master.identity_id(), &call())
        .await
        .unwrap();
    assert_eq!(certs.len(), 1);
    let chain = master.chain().unwrap();
    assert!(verify_subkey_cert(&certs[0], &chain));

    let tablet = link(&master, "tablet");
    let e = register_device_cert(&client, &tablet.subkey_cert().unwrap())
        .await
        .unwrap_err();
    assert_eq!(status_of(e), 403);
    assert_eq!(hub.lock().unwrap().certs.len(), 1);
}

#[tokio::test]
async fn unlinking_a_device_is_the_masters_revocation_on_every_home_hub() {
    let (a, hub_a) = spawn().await;
    let (b, hub_b) = spawn().await;
    let master = new_master();
    seed_chain(&[&a, &b], &master).await;
    let phone = link(&master, "phone");
    let (entry, fan) = revoke_device(
        &master,
        &phone.public_key_hex(),
        &[a.clone(), b.clone()],
        Some(20),
        &call(),
    )
    .await
    .unwrap();
    assert_eq!(fan.accepted.len(), 2);
    assert_eq!(hub_a.lock().unwrap().revocations.len(), 1);
    assert_eq!(hub_b.lock().unwrap().revocations.len(), 1);
    assert!(verify_revocation(&entry, &master.chain().unwrap()));

    let e = revoke_device(
        &phone,
        &master.public_key_hex(),
        std::slice::from_ref(&a),
        None,
        &call(),
    )
    .await
    .unwrap_err();
    assert!(matches!(e, Error::NotMaster(_)), "{e:?}");
}

#[tokio::test]
async fn pairing_hands_a_new_device_its_cert_chain_and_blob_key() {
    let (url, _hub) = spawn().await;
    let master = new_master();
    seed_chain(&[&url], &master).await;

    let e = create_pairing_offer(&master, &[], CreatePairingOffer::default(), &call())
        .await
        .unwrap_err();
    assert!(
        matches!(e, Error::NoHomeHub),
        "no home hub, no pairing: {e:?}"
    );

    let mut host = create_pairing_offer(
        &master,
        std::slice::from_ref(&url),
        CreatePairingOffer {
            now: Some(100),
            ..Default::default()
        },
        &call(),
    )
    .await
    .unwrap();
    let offer = parse_pairing_code(&host.code).unwrap();
    assert_eq!(offer.identity_id, master.identity_id());
    let claimed = claim_pairing(&offer, "phone", None, &call()).await.unwrap();
    let seen = await_pairing_claim(&mut host, &poll()).await.unwrap();
    assert_eq!(seen.subkey_pubkey, claimed.subkey_pubkey);
    assert_eq!(seen.fingerprint, claimed.fingerprint);
    approve_pairing(
        &host,
        &master,
        &seen,
        ApprovePairing {
            now: 110,
            ..Default::default()
        },
        &call(),
    )
    .await
    .unwrap();
    let paired = await_pairing_complete(&claimed, &poll()).await.unwrap();
    assert_eq!(paired.identity.identity_id(), master.identity_id());
    assert!(!paired.identity.is_master());
    assert_eq!(paired.blob_key, master.blob_key());
    assert!(paired
        .identity
        .chain()
        .unwrap()
        .verify_cert(&paired.cert)
        .is_ok());
}

#[tokio::test]
async fn a_pairing_without_a_blob_key_leaves_the_device_to_start_fresh() {
    let (url, _hub) = spawn().await;
    let master = new_master();
    seed_chain(&[&url], &master).await;
    let mut host = create_pairing_offer(
        &master,
        std::slice::from_ref(&url),
        CreatePairingOffer {
            now: Some(100),
            ..Default::default()
        },
        &call(),
    )
    .await
    .unwrap();
    let claimed = claim_pairing(&host.offer, "phone", None, &call())
        .await
        .unwrap();
    let seen = await_pairing_claim(&mut host, &poll()).await.unwrap();
    approve_pairing(
        &host,
        &master,
        &seen,
        ApprovePairing {
            now: 110,
            hand_blob_key: false,
            ..Default::default()
        },
        &call(),
    )
    .await
    .unwrap();
    let paired = await_pairing_complete(&claimed, &poll()).await.unwrap();
    assert!(paired.blob_key.is_none());
}

#[tokio::test]
async fn a_device_the_master_turned_down_stops_waiting() {
    let (url, _hub) = spawn().await;
    let master = new_master();
    seed_chain(&[&url], &master).await;
    let mut host = create_pairing_offer(
        &master,
        std::slice::from_ref(&url),
        CreatePairingOffer::default(),
        &call(),
    )
    .await
    .unwrap();
    let claimed = claim_pairing(&host.offer, "phone", None, &call())
        .await
        .unwrap();
    await_pairing_claim(&mut host, &poll()).await.unwrap();
    refuse_pairing(&host, &call()).await.unwrap();
    let e = await_pairing_complete(&claimed, &poll()).await.unwrap_err();
    assert!(matches!(e, Error::Pairing(PairingError::Refused)), "{e:?}");
}

#[tokio::test]
async fn a_pairing_code_must_be_well_formed_unexpired_and_signed_by_the_head() {
    let (url, hub) = spawn().await;
    let master = new_master();
    seed_chain(&[&url], &master).await;
    let host = create_pairing_offer(
        &master,
        std::slice::from_ref(&url),
        CreatePairingOffer::default(),
        &call(),
    )
    .await
    .unwrap();
    assert!(parse_pairing_code("not json").is_err());
    // Dated by the hub's clock, and only the hub says it expired.
    assert_eq!(host.offer.issued_at, HUB_NOW);
    assert_eq!(host.offer.expires_at, HUB_NOW + 300);
    let offer = parse_pairing_code(&host.code).unwrap();
    claim_pairing(&offer, "phone", None, &call()).await.unwrap();
    hub.lock().unwrap().offers.clear();
    let late = claim_pairing(&offer, "tablet", None, &call())
        .await
        .unwrap_err();
    assert!(
        matches!(late, Error::Pairing(PairingError::Expired)),
        "{late:?}"
    );

    let mut tampered = host.offer.clone();
    tampered.home_hubs = vec!["https://evil.example".into()];
    let e = claim_pairing(&tampered, "phone", None, &call())
        .await
        .unwrap_err();
    assert!(
        matches!(e, Error::Pairing(PairingError::Unreachable)),
        "{e:?}"
    );
}

#[tokio::test]
async fn a_pairing_code_is_out_of_date_once_the_master_saved_its_guardians() {
    let (url, _hub) = spawn().await;
    let master = new_master();
    seed_chain(&[&url], &master).await;
    let offer = || CreatePairingOffer {
        now: Some(100),
        ..Default::default()
    };
    let hubs = std::slice::from_ref(&url);
    let mut host = create_pairing_offer(&master, hubs, offer(), &call())
        .await
        .unwrap();
    let claimed = claim_pairing(&host.offer, "phone", None, &call())
        .await
        .unwrap();
    let seen = await_pairing_claim(&mut host, &poll()).await.unwrap();
    let mut chain = master.control_chain();
    chain.push(master.sign_policy_transfer(&[], &[], Some(101)).unwrap());
    master.adopt_chain(&chain, None).unwrap();
    seed_chain(&[&url], &master).await;

    let e = claim_pairing(&host.offer, "tablet", None, &call())
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Pairing(PairingError::Expired)), "{e:?}");

    // A device that claimed before the save is still linked, on the new chain.
    approve_pairing(&host, &master, &seen, ApprovePairing::default(), &call())
        .await
        .unwrap();
    let paired = await_pairing_complete(&claimed, &poll()).await.unwrap();
    assert_eq!(paired.identity.chain().unwrap().sequence(), 1);
}

#[tokio::test]
async fn one_home_hub_with_the_newer_chain_is_enough_to_call_a_code_out_of_date() {
    let (ahead, _a) = spawn().await;
    let (behind, _b) = spawn().await;
    for hubs in [
        [ahead.clone(), behind.clone()],
        [behind.clone(), ahead.clone()],
    ] {
        let master = new_master();
        seed_chain(&[&ahead, &behind], &master).await;
        let offer = CreatePairingOffer {
            now: Some(100),
            ..Default::default()
        };
        let host = create_pairing_offer(&master, &hubs, offer, &call())
            .await
            .unwrap();
        let mut chain = master.control_chain();
        chain.push(master.sign_policy_transfer(&[], &[], Some(101)).unwrap());
        master.adopt_chain(&chain, None).unwrap();
        seed_chain(&[&ahead], &master).await;
        let e = claim_pairing(&host.offer, "tablet", None, &call())
            .await
            .unwrap_err();
        assert!(matches!(e, Error::Pairing(PairingError::Expired)), "{e:?}");
    }
}

#[tokio::test]
async fn a_hub_cannot_pick_which_identity_a_device_joins() {
    let (url, hub) = spawn().await;
    let master = new_master();
    seed_chain(&[&url], &master).await;
    let other = new_master();
    seed_chain(&[&url], &other).await;
    let mut host = create_pairing_offer(
        &master,
        std::slice::from_ref(&url),
        CreatePairingOffer {
            now: Some(100),
            ..Default::default()
        },
        &call(),
    )
    .await
    .unwrap();
    let claimed = claim_pairing(&host.offer, "phone", None, &call())
        .await
        .unwrap();
    let seen = await_pairing_claim(&mut host, &poll()).await.unwrap();
    let foreign = other
        .issue_cert(&seen.subkey_pubkey, "phone", CertOptions::default())
        .unwrap();
    hub.lock().unwrap().completes.insert(
        host.offer.pairing_token.clone(),
        PairingComplete {
            pairing_token: host.offer.pairing_token.clone(),
            cert: foreign,
            wrapped_blob_key_hex: String::new(),
            wrapped_history_key_hex: None,
            history_sha256: None,
        },
    );
    let e = await_pairing_complete(&claimed, &poll()).await.unwrap_err();
    assert!(
        matches!(e, Error::Pairing(PairingError::WrongIdentity)),
        "{e:?}"
    );
}

#[tokio::test]
async fn a_claim_no_hub_takes_is_unreachable_and_a_silent_host_times_out() {
    let (url, _hub) = spawn().await;
    let master = new_master();
    seed_chain(&[&url], &master).await;
    let mut host = create_pairing_offer(
        &master,
        std::slice::from_ref(&url),
        CreatePairingOffer {
            now: Some(100),
            ..Default::default()
        },
        &call(),
    )
    .await
    .unwrap();
    let mut gone = host.offer.clone();
    gone.home_hubs = vec!["http://127.0.0.1:1".into()];
    let e = claim_pairing(&gone, "phone", None, &one_try())
        .await
        .unwrap_err();
    assert!(
        matches!(e, Error::Pairing(PairingError::Unreachable)),
        "{e:?}"
    );

    let quick = PairingPollOptions {
        call: one_try(),
        interval: Duration::from_millis(5),
        timeout: Duration::from_millis(60),
    };
    let e = await_pairing_claim(&mut host, &quick).await.unwrap_err();
    assert!(matches!(e, Error::Pairing(PairingError::Timeout)), "{e:?}");
}

fn contents(note: &str) -> PrefsBlobContents {
    PrefsBlobContents {
        blocked_users: vec![note.into()],
        ..Default::default()
    }
}

#[tokio::test]
async fn any_linked_device_reads_and_writes_the_blob_and_the_hub_holds_ciphertext() {
    let (url, hub) = spawn().await;
    let master = new_master();
    seed_chain(&[&url], &master).await;
    let phone = link(&master, "phone");
    let id = master.identity_id();

    let mut writer = PrefsBlobSync::new(master.clone(), None, vec![url.clone()], call()).unwrap();
    assert!(writer.pull().await.unwrap().is_none());
    assert!(writer
        .push(|c| c.blocked_users.push("one".into()))
        .await
        .unwrap());
    assert!(!hub.lock().unwrap().prefs[&id]
        .ciphertext_hex
        .contains("one"));

    let mut reader = PrefsBlobSync::new(phone.clone(), None, vec![url.clone()], call()).unwrap();
    let snap = reader.pull().await.unwrap().unwrap();
    assert_eq!(snap.contents.blocked_users, vec!["one".to_string()]);
    assert!(reader
        .push(|c| c.blocked_users.push("two".into()))
        .await
        .unwrap());
    assert_eq!(hub.lock().unwrap().prefs[&id].blob_version, 2);
    assert_eq!(
        hub.lock().unwrap().prefs[&id].signer_pubkey,
        phone.public_key_hex()
    );
    let seen = writer.pull().await.unwrap().unwrap();
    assert_eq!(seen.contents.blocked_users.len(), 2);
}

#[tokio::test]
async fn a_device_without_the_blob_key_cannot_open_the_blob_and_one_without_hubs_cannot_start() {
    let master = new_master();
    let bare = Identity::from_seed([3; 32]);
    let e = PrefsBlobSync::new(bare, None, vec!["http://h".into()], call()).err();
    assert!(e.is_some());
    let e = PrefsBlobSync::new(master, None, vec![], call())
        .err()
        .unwrap();
    assert!(matches!(e, Error::NoHomeHub), "{e:?}");
}

#[tokio::test]
async fn a_blob_of_an_ended_era_is_written_over_and_read_only_with_its_key() {
    let (url, hub) = spawn().await;
    let master = new_master();
    seed_chain(&[&url], &master).await;
    let id = master.identity_id();
    let mut old =
        PrefsBlobSync::new(link(&master, "phone"), None, vec![url.clone()], call()).unwrap();
    for name in ["a", "b", "c"] {
        assert!(old.push(|c| *c = contents(name)).await.unwrap());
    }
    let stored = hub.lock().unwrap().prefs[&id].clone();

    let outgoing: [u8; 32] = hex::decode(master.to_file().unwrap().controller_seed_hex.unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let subkey = Identity::from_seed([42; 32]).public_key_hex();
    let mut control = master.control_chain();
    control.push(
        ControlRecord::transfer(
            control.last().unwrap(),
            &ControllerKey::from_secret_bytes(&outgoing),
            &ControllerKey::from_secret_bytes(&[41; 32]).public_key_hex(),
            &subkey,
            vec![master.public_key_hex(), subkey.clone()],
            vec![],
            5,
        )
        .unwrap(),
    );
    let next = Identity::from_recovery([41; 32], [42; 32], &control, "new", None).unwrap();
    seed_chain(&[&url], &next).await;
    assert!(is_ended_era_prefs_blob(&stored, &next.chain().unwrap()));

    let mut same_key =
        PrefsBlobSync::new(next.clone(), master.blob_key(), vec![url.clone()], call()).unwrap();
    let snap = same_key.pull().await.unwrap().unwrap();
    assert_eq!(snap.contents.blocked_users, vec!["c".to_string()]);

    let mut fresh = PrefsBlobSync::new(next, None, vec![url.clone()], call()).unwrap();
    assert!(fresh.pull().await.unwrap().is_none());
    assert!(fresh.push(|c| *c = contents("new")).await.unwrap());
    assert_eq!(fresh.version(), 4);
    assert_eq!(hub.lock().unwrap().prefs[&id].blob_version, 4);
}

#[tokio::test]
async fn a_blob_the_hub_forged_or_that_does_not_open_is_skipped() {
    let (url, hub) = spawn().await;
    let master = new_master();
    seed_chain(&[&url], &master).await;
    let key = master.blob_key().unwrap();
    let blob = build_prefs_blob(
        &master,
        1,
        &encrypt_prefs_blob(&contents("real"), &key).unwrap(),
    )
    .unwrap();
    put_prefs_blob(&url, &blob, &call()).await.unwrap();

    let mut forged = blob.clone();
    forged.blob_version = 5;
    hub.lock()
        .unwrap()
        .prefs
        .insert(master.identity_id(), forged);
    let mut sync = PrefsBlobSync::new(master.clone(), None, vec![url.clone()], one_try()).unwrap();
    assert!(
        sync.pull().await.unwrap().is_none(),
        "bad signature is skipped"
    );

    let wrong = build_prefs_blob(
        &master,
        6,
        &encrypt_prefs_blob(&contents("x"), &[9; 32]).unwrap(),
    )
    .unwrap();
    hub.lock()
        .unwrap()
        .prefs
        .insert(master.identity_id(), wrong);
    assert!(
        sync.pull().await.unwrap().is_none(),
        "a foreign key does not open it"
    );

    let e = get_prefs_blob("http://127.0.0.1:1", &master.identity_id(), &one_try())
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Transient { .. }), "{e:?}");
}

#[tokio::test]
async fn the_master_hands_the_role_to_a_linked_device_and_both_adopt_the_chain() {
    let (a, _hub_a) = spawn().await;
    let (b, hub_b) = spawn().await;
    let master = new_master();
    seed_chain(&[&a, &b], &master).await;
    let phone = link(&master, "phone");
    let hubs = vec![a.clone(), b.clone()];
    for hub in &hubs {
        let client = login(hub, &phone).await;
        register_device_cert(&client, &phone.subkey_cert().unwrap())
            .await
            .unwrap();
    }

    let (candidate, fan) = offer_to_become_master(&phone, &hubs, &call())
        .await
        .unwrap();
    assert_eq!(fan.accepted.len(), 2);
    let waiting = controller_candidates(&master, &hubs, &call())
        .await
        .unwrap();
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].candidate_pubkey, candidate.candidate_pubkey);
    assert!(controller_candidates(&phone, &hubs, &call())
        .await
        .unwrap()
        .is_empty());

    let done = transfer_control(&master, &waiting[0], &hubs, Some(30), &call())
        .await
        .unwrap();
    assert_eq!(done.fan_out.accepted.len(), 2);
    assert!(!master.is_master(), "the old controller key is dropped");
    assert_eq!(hub_b.lock().unwrap().chains[&master.identity_id()].len(), 2);

    let seen = refresh_control(&phone, &hubs, &call()).await.unwrap();
    assert!(seen.change.became_master);
    assert!(phone.is_master());
    let e = master
        .sign_home_hub_list(vec![a.clone()], 2, None)
        .unwrap_err();
    assert!(matches!(e, Error::NotMaster(_)), "{e:?}");
    phone
        .sign_home_hub_list(vec![a.clone()], 2, None)
        .expect("the new master signs");
}

#[tokio::test]
async fn a_transfer_to_the_master_itself_or_an_unknown_device_is_refused() {
    let (a, _hub) = spawn().await;
    let master = new_master();
    seed_chain(&[&a], &master).await;
    let hubs = vec![a.clone()];
    assert!(
        master.offer_controller_candidate().is_err(),
        "the master has nothing to offer"
    );
    let phone = link(&master, "phone");
    let (candidate, _) = offer_to_become_master(&phone, &hubs, &call())
        .await
        .unwrap();
    let e = transfer_control(&master, &candidate, &hubs, None, &call())
        .await
        .unwrap_err();
    assert!(
        matches!(e, Error::ControlChain(_)),
        "a device no hub has a cert for is not live: {e:?}"
    );
    assert!(master.is_master());
}
