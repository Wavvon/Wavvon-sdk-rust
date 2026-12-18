//! Devices, pairing, recovery and backup against an in-process fake hub that
//! enforces the real hub's auth rules: a device cert needs the session's
//! bearer and must name the session's own key; revocations, pairing and the
//! rotation request take no session; contact management does.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{json, Value};
use wavvon_identity::{HomeHubList, SignedPrefsBlob};
use wavvon_sdk::auth::challenge_signing_bytes;
use wavvon_sdk::devices::{
    ensure_self_device_cert, list_device_certs, list_device_revocations, post_device_revocation,
    register_device_cert, revoke_device, EnsureSelfDeviceCert,
};
use wavvon_sdk::history::HistoryMessage;
use wavvon_sdk::home_hub::{
    build_home_hub_list, ensure_home_hub_designation, get_home_hub_designation,
    put_home_hub_designation,
};
use wavvon_sdk::identity_wire::{
    build_revocation, build_subkey_cert, PairingClaim, PairingComplete, PairingOffer,
    PairingStatus, RevocationEntry, SubkeyCert, SubkeyCertSpec,
};
use wavvon_sdk::master::{
    derive_prefs_blob_key, master_public_key, master_seed_from_entropy, public_key_of,
};
use wavvon_sdk::pairing::{
    approve_pairing, await_pairing_claim, await_pairing_complete, claim_pairing,
    create_pairing_offer, parse_pairing_code, post_pairing_complete, ApprovePairing,
    CreatePairingOffer, PairingPollOptions,
};
use wavvon_sdk::prefs_blob::{
    build_prefs_blob, decrypt_prefs_blob, encrypt_prefs_blob, get_prefs_blob, put_prefs_blob,
    resolve_prefs_targets, PrefsBlobContents, PrefsBlobSync, PrefsTargets, SavedSticker,
};
use wavvon_sdk::recovery::{
    attest_rotation_request, get_recovery_contacts, get_rotation_request_bundle,
    list_recovery_requests_to_attest, open_rotation_request, remove_recovery_contact,
    set_recovery_contacts,
};
use wavvon_sdk::retry::RetryPolicy;
use wavvon_sdk::{Client, ConnectOptions, Error, HubCallOptions, Identity, PairingError};

const HUB_KEY: &str = "abababababababababababababababababababababababababababababababab";

#[derive(Default)]
struct Hub {
    caps: Vec<String>,
    tokens: HashMap<String, String>,
    certs: Vec<SubkeyCert>,
    revocations: Vec<RevocationEntry>,
    offers: HashMap<String, PairingOffer>,
    claims: HashMap<String, PairingClaim>,
    completes: HashMap<String, PairingComplete>,
    histories: HashMap<String, Vec<u8>>,
    contacts: HashMap<String, (u32, Vec<String>)>,
    requests: Vec<Value>,
    attestations: Vec<(String, String)>,
    designations: HashMap<String, HomeHubList>,
    prefs: HashMap<String, SignedPrefsBlob>,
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

fn verify_sig(pubkey: &str, message: &[u8], sig_hex: &str) -> bool {
    let key: Option<[u8; 32]> = hex::decode(pubkey).ok().and_then(|b| b.try_into().ok());
    let sig: Option<[u8; 64]> = hex::decode(sig_hex).ok().and_then(|b| b.try_into().ok());
    match (key, sig) {
        (Some(k), Some(s)) => VerifyingKey::from_bytes(&k)
            .map(|k| k.verify_strict(message, &Signature::from_bytes(&s)).is_ok())
            .unwrap_or(false),
        _ => false,
    }
}

async fn info(State(h): State<Shared>) -> Json<Value> {
    Json(json!({ "public_key": HUB_KEY, "capabilities": h.lock().unwrap().caps }))
}

async fn challenge() -> Json<Value> {
    Json(json!({ "challenge": "07".repeat(32), "scheme": "tagged-v2" }))
}

async fn verify(State(h): State<Shared>, Json(b): Json<Value>) -> Reply<Json<Value>> {
    let pubkey = b["public_key"].as_str().unwrap_or_default();
    let bytes = challenge_signing_bytes(&[7; 32], Some("tagged-v2"), HUB_KEY).unwrap();
    if !verify_sig(pubkey, &bytes, b["signature"].as_str().unwrap_or_default()) {
        return Err((StatusCode::UNAUTHORIZED, "bad signature".into()));
    }
    let mut hub = h.lock().unwrap();
    let token = format!("tok-{}", hub.tokens.len() + 1);
    hub.tokens.insert(token.clone(), pubkey.to_string());
    Ok(Json(json!({ "token": token })))
}

async fn post_device(
    State(h): State<Shared>,
    headers: HeaderMap,
    Path(master): Path<String>,
    Json(cert): Json<SubkeyCert>,
) -> Reply<StatusCode> {
    let mut hub = h.lock().unwrap();
    let me = session(&hub, &headers)?;
    if cert.master_pubkey != master {
        return bad("master_pubkey mismatch between URL and body");
    }
    if cert.subkey_pubkey != me {
        return Err((StatusCode::FORBIDDEN, "own key only".into()));
    }
    if cert.verify().is_err() {
        return bad("Bad signature");
    }
    hub.certs
        .retain(|c| !(c.master_pubkey == master && c.subkey_pubkey == me));
    hub.certs.push(cert);
    Ok(StatusCode::OK)
}

async fn list_devices(
    State(h): State<Shared>,
    Path(master): Path<String>,
) -> Json<Vec<SubkeyCert>> {
    let hub = h.lock().unwrap();
    Json(
        hub.certs
            .iter()
            .filter(|c| c.master_pubkey == master)
            .cloned()
            .collect(),
    )
}

async fn post_revocation(
    State(h): State<Shared>,
    Path(master): Path<String>,
    Json(entry): Json<RevocationEntry>,
) -> Reply<StatusCode> {
    let mut hub = h.lock().unwrap();
    if entry.master_pubkey != master {
        return bad("master_pubkey mismatch between URL and body");
    }
    if entry.verify().is_err() {
        return bad("Bad signature");
    }
    if !hub.certs.iter().any(|c| c.master_pubkey == master) {
        return Err((
            StatusCode::FORBIDDEN,
            "no member linked to that master".into(),
        ));
    }
    hub.revocations.push(entry);
    Ok(StatusCode::OK)
}

async fn list_revocations(
    State(h): State<Shared>,
    Path(m): Path<String>,
) -> Json<Vec<RevocationEntry>> {
    let hub = h.lock().unwrap();
    Json(
        hub.revocations
            .iter()
            .filter(|r| r.master_pubkey == m)
            .cloned()
            .collect(),
    )
}

async fn get_designation(
    State(h): State<Shared>,
    Path(master): Path<String>,
) -> Reply<Json<HomeHubList>> {
    let hub = h.lock().unwrap();
    hub.designations
        .get(&master)
        .cloned()
        .map(Json)
        .ok_or((StatusCode::NOT_FOUND, "No designation".into()))
}

async fn put_designation(
    State(h): State<Shared>,
    Path(master): Path<String>,
    Json(list): Json<HomeHubList>,
) -> Reply<StatusCode> {
    let mut hub = h.lock().unwrap();
    if list.master_pubkey != master {
        return bad("master_pubkey mismatch between URL and body");
    }
    if list.verify().is_err() {
        return bad("Bad signature");
    }
    if !hub.certs.iter().any(|c| c.master_pubkey == master) {
        return Err((
            StatusCode::FORBIDDEN,
            "no member linked to that master".into(),
        ));
    }
    if hub
        .designations
        .get(&master)
        .is_some_and(|c| list.sequence <= c.sequence)
    {
        return Err((StatusCode::CONFLICT, "sequence must exceed current".into()));
    }
    hub.designations.insert(master, list);
    Ok(StatusCode::OK)
}

async fn get_prefs(
    State(h): State<Shared>,
    Path(master): Path<String>,
) -> Reply<Json<SignedPrefsBlob>> {
    let hub = h.lock().unwrap();
    hub.prefs
        .get(&master)
        .cloned()
        .map(Json)
        .ok_or((StatusCode::NOT_FOUND, "No prefs blob".into()))
}

async fn put_prefs(
    State(h): State<Shared>,
    Path(master): Path<String>,
    Json(blob): Json<SignedPrefsBlob>,
) -> Reply<StatusCode> {
    let mut hub = h.lock().unwrap();
    if blob.master_pubkey != master {
        return bad("master_pubkey mismatch between URL and body");
    }
    if blob.verify().is_err() {
        return bad("Bad signature");
    }
    if !hub.certs.iter().any(|c| c.master_pubkey == master) {
        return Err((
            StatusCode::FORBIDDEN,
            "no member linked to that master".into(),
        ));
    }
    if hub
        .prefs
        .get(&master)
        .is_some_and(|c| blob.blob_version <= c.blob_version)
    {
        return Err((
            StatusCode::CONFLICT,
            "blob_version must exceed current".into(),
        ));
    }
    hub.prefs.insert(master, blob);
    Ok(StatusCode::OK)
}

async fn pairing_offer(State(h): State<Shared>, Json(o): Json<PairingOffer>) -> Reply<StatusCode> {
    if o.verify().is_err() {
        return bad("Bad signature");
    }
    if o.pairing_token.len() < 32 {
        return bad("pairing_token too short");
    }
    h.lock().unwrap().offers.insert(o.pairing_token.clone(), o);
    Ok(StatusCode::OK)
}

async fn pairing_claim(State(h): State<Shared>, Json(c): Json<PairingClaim>) -> Reply<StatusCode> {
    if c.verify().is_err() {
        return bad("Bad proof");
    }
    let mut hub = h.lock().unwrap();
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

async fn pairing_status(
    State(h): State<Shared>,
    Path(token): Path<String>,
) -> Reply<Json<PairingStatus>> {
    let hub = h.lock().unwrap();
    if !hub.offers.contains_key(&token) {
        return Err((StatusCode::NOT_FOUND, "Unknown token".into()));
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

async fn put_history(
    State(h): State<Shared>,
    Path(token): Path<String>,
    body: axum::body::Bytes,
) -> StatusCode {
    h.lock().unwrap().histories.insert(token, body.to_vec());
    StatusCode::OK
}

// Deleted on read, as the hub does.
async fn get_history(
    State(h): State<Shared>,
    Path(token): Path<String>,
) -> Result<Vec<u8>, StatusCode> {
    h.lock()
        .unwrap()
        .histories
        .remove(&token)
        .ok_or(StatusCode::NOT_FOUND)
}

async fn put_contacts(
    State(h): State<Shared>,
    headers: HeaderMap,
    Json(b): Json<Value>,
) -> Reply<StatusCode> {
    let mut hub = h.lock().unwrap();
    let me = session(&hub, &headers)?;
    let contacts = b["contacts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_string())
        .collect();
    hub.contacts
        .insert(me, (b["threshold"].as_u64().unwrap() as u32, contacts));
    Ok(StatusCode::OK)
}

async fn get_contacts(State(h): State<Shared>, headers: HeaderMap) -> Reply<Json<Value>> {
    let hub = h.lock().unwrap();
    let me = session(&hub, &headers)?;
    let (threshold, contacts) = hub.contacts.get(&me).cloned().unwrap_or_default();
    Ok(Json(json!({
        "owner_pubkey": me,
        "threshold": threshold,
        "contacts": contacts.iter().map(|c| json!({ "pubkey": c, "added_at": 1 })).collect::<Vec<_>>(),
    })))
}

async fn delete_contact(
    State(h): State<Shared>,
    headers: HeaderMap,
    Path(pubkey): Path<String>,
) -> Reply<StatusCode> {
    let mut hub = h.lock().unwrap();
    let me = session(&hub, &headers)?;
    if let Some((_, list)) = hub.contacts.get_mut(&me) {
        list.retain(|c| *c != pubkey);
    }
    Ok(StatusCode::OK)
}

async fn rotate_key(
    State(h): State<Shared>,
    Json(b): Json<Value>,
) -> Reply<(StatusCode, Json<Value>)> {
    let (old, new) = (
        b["old_pubkey"].as_str().unwrap(),
        b["new_pubkey"].as_str().unwrap(),
    );
    let proof = wavvon_identity::recovery_request_signing_bytes(HUB_KEY, old, new);
    if !verify_sig(
        new,
        &proof,
        b["new_key_signature"].as_str().unwrap_or_default(),
    ) {
        return bad("Invalid new_key_signature");
    }
    let mut hub = h.lock().unwrap();
    let Some((threshold, _)) = hub.contacts.get(old).cloned() else {
        return bad("no recovery contacts configured");
    };
    let id = format!("req-{}", hub.requests.len() + 1);
    hub.requests.push(json!({
        "id": id, "hub_pubkey": HUB_KEY, "old_pubkey": old, "new_pubkey": new,
        "nonce": "nonce-1", "status": "pending", "attestation_count": 0,
        "threshold": threshold, "reason": b["reason"],
    }));
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

async fn get_rotation(State(h): State<Shared>, Path(id): Path<String>) -> Reply<Json<Value>> {
    let hub = h.lock().unwrap();
    hub.requests
        .iter()
        .find(|r| r["id"] == id)
        .cloned()
        .map(Json)
        .ok_or((StatusCode::NOT_FOUND, "no such request".into()))
}

async fn attest(
    State(h): State<Shared>,
    Path(id): Path<String>,
    Json(b): Json<Value>,
) -> Reply<StatusCode> {
    let mut hub = h.lock().unwrap();
    let req = hub
        .requests
        .iter()
        .find(|r| r["id"] == id)
        .cloned()
        .ok_or((StatusCode::NOT_FOUND, "no such request".into()))?;
    let attester = b["attester"].as_str().unwrap();
    let is_contact = hub
        .contacts
        .get(req["old_pubkey"].as_str().unwrap())
        .is_some_and(|(_, c)| c.iter().any(|x| x == attester));
    if !is_contact {
        return Err((StatusCode::FORBIDDEN, "not a designated contact".into()));
    }
    let bytes = wavvon_identity::recovery_attestation_signing_bytes(
        HUB_KEY,
        req["old_pubkey"].as_str().unwrap(),
        req["new_pubkey"].as_str().unwrap(),
        req["nonce"].as_str().unwrap(),
    );
    if !verify_sig(
        attester,
        &bytes,
        b["signature"].as_str().unwrap_or_default(),
    ) {
        return bad("Invalid attestation signature");
    }
    hub.attestations.push((id.clone(), attester.to_string()));
    let n = hub.attestations.iter().filter(|(i, _)| *i == id).count();
    hub.requests.iter_mut().find(|r| r["id"] == id).unwrap()["attestation_count"] = json!(n);
    Ok(StatusCode::OK)
}

async fn to_attest(State(h): State<Shared>, headers: HeaderMap) -> Reply<Json<Value>> {
    let hub = h.lock().unwrap();
    let me = session(&hub, &headers)?;
    let open: Vec<Value> = hub
        .requests
        .iter()
        .filter(|r| {
            hub.contacts
                .get(r["old_pubkey"].as_str().unwrap())
                .is_some_and(|(_, c)| c.contains(&me))
        })
        .map(|r| {
            json!({
                "id": r["id"], "old_pubkey": r["old_pubkey"], "new_pubkey": r["new_pubkey"],
                "reason": r["reason"], "created_at": 1,
                "attestation_count": r["attestation_count"], "threshold": r["threshold"],
            })
        })
        .collect();
    Ok(Json(Value::Array(open)))
}

async fn spawn(caps: &[&str]) -> (String, Shared) {
    let hub: Shared = Arc::new(Mutex::new(Hub {
        caps: caps.iter().map(|c| c.to_string()).collect(),
        ..Hub::default()
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route("/info", get(info))
        .route("/auth/challenge", post(challenge))
        .route("/auth/verify", post(verify))
        .route(
            "/identity/{master}/devices",
            get(list_devices).post(post_device),
        )
        .route(
            "/identity/{master}/revocations",
            get(list_revocations).post(post_revocation),
        )
        .route(
            "/identity/{master}/designation",
            get(get_designation).post(put_designation),
        )
        .route("/identity/{master}/prefs", get(get_prefs).put(put_prefs))
        .route("/identity/pairing/offer", post(pairing_offer))
        .route("/identity/pairing/claim", post(pairing_claim))
        .route("/identity/pairing/complete", post(pairing_complete))
        .route("/identity/pairing/status/{token}", get(pairing_status))
        .route(
            "/identity/pairing/history/{token}",
            post(put_history).get(get_history),
        )
        .route("/recovery/contacts", put(put_contacts).get(get_contacts))
        .route(
            "/recovery/contacts/{pubkey}",
            axum::routing::delete(delete_contact),
        )
        .route("/recovery/rotate-key", post(rotate_key))
        .route("/recovery/rotation-request/{id}", get(get_rotation))
        .route("/recovery/rotation-request/{id}/attest", post(attest))
        .route("/recovery/requests/to-attest", get(to_attest))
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

async fn login(url: &str, seed: [u8; 32]) -> Client {
    Client::connect(
        url,
        Identity::from_seed(seed),
        ConnectOptions {
            retry: fast_retry(),
            ..Default::default()
        },
    )
    .await
    .unwrap()
}

const ENTROPY: [u8; 32] = [0x11; 32];

fn status_of(e: Error) -> u16 {
    match e {
        Error::Status { status, .. } => status,
        other => panic!("expected a hub status, got {other:?}"),
    }
}

#[tokio::test]
async fn a_device_cert_registers_with_the_sessions_own_key() {
    let (url, hub) = spawn(&[]).await;
    let client = login(&url, ENTROPY).await;
    let master = master_public_key(&ENTROPY).unwrap();

    let persisted = Mutex::new(Vec::new());
    let persist = |c: &SubkeyCert| persisted.lock().unwrap().push(c.subkey_pubkey.clone());
    let cert = ensure_self_device_cert(
        &client,
        &ENTROPY,
        EnsureSelfDeviceCert {
            existing: None,
            device_label: "  laptop ".into(),
            now: 1_700_000_000,
            persist: Some(&persist),
        },
    )
    .await
    .unwrap();
    assert_eq!(cert.master_pubkey, master);
    assert_eq!(cert.subkey_pubkey, public_key_of(&ENTROPY));
    assert_eq!(cert.device_label, "laptop");
    assert_eq!(cert.fallback_hubs, vec![url.clone()]);
    assert_eq!(*persisted.lock().unwrap(), vec![cert.subkey_pubkey.clone()]);
    assert_eq!(hub.lock().unwrap().certs.len(), 1);
    assert_eq!(
        list_device_certs(&url, &master, &call())
            .await
            .unwrap()
            .len(),
        1
    );

    let again = ensure_self_device_cert(
        &client,
        &ENTROPY,
        EnsureSelfDeviceCert {
            existing: Some(cert.clone()),
            device_label: String::new(),
            now: 0,
            persist: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(again.signature, cert.signature);
    assert_eq!(
        hub.lock().unwrap().certs.len(),
        1,
        "an existing cert registers nothing"
    );
}

#[tokio::test]
async fn a_device_cert_for_another_key_is_refused() {
    let (url, hub) = spawn(&[]).await;
    let client = login(&url, ENTROPY).await;
    let master_seed = master_seed_from_entropy(&ENTROPY).unwrap();
    let foreign = build_subkey_cert(
        &master_seed,
        SubkeyCertSpec {
            subkey_pubkey: public_key_of(&[0x22; 32]),
            issued_at: 1,
            ..Default::default()
        },
    );
    let err = register_device_cert(&client, &foreign).await.unwrap_err();
    assert_eq!(status_of(err), 403);
    assert!(hub.lock().unwrap().certs.is_empty());

    let own = build_subkey_cert(
        &master_seed,
        SubkeyCertSpec {
            subkey_pubkey: public_key_of(&ENTROPY),
            issued_at: 1,
            ..Default::default()
        },
    );
    let anonymous = reqwest::Client::new()
        .post(format!("{url}/identity/{}/devices", own.master_pubkey))
        .json(&own)
        .send()
        .await
        .unwrap();
    assert_eq!(
        anonymous.status(),
        401,
        "the hub takes the cert only with a session"
    );
}

#[tokio::test]
async fn revocations_need_no_session_but_a_known_master_and_a_good_signature() {
    let (url, _hub) = spawn(&[]).await;
    let master = master_public_key(&ENTROPY).unwrap();
    let victim = public_key_of(&[0x33; 32]);

    let err = revoke_device(&url, &ENTROPY, &victim, 5, &call())
        .await
        .unwrap_err();
    assert_eq!(status_of(err), 403, "a master this hub has not met");

    let client = login(&url, ENTROPY).await;
    ensure_self_device_cert(
        &client,
        &ENTROPY,
        EnsureSelfDeviceCert {
            existing: None,
            device_label: String::new(),
            now: 1,
            persist: None,
        },
    )
    .await
    .unwrap();

    let entry = revoke_device(&url, &ENTROPY, &victim, 1_700_000_500, &call())
        .await
        .unwrap();
    assert_eq!(entry.revoked_at, 1_700_000_500);
    let listed = list_device_revocations(&url, &master, &call())
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].subkey_pubkey, victim);

    let mut forged = build_revocation(&master_seed_from_entropy(&ENTROPY).unwrap(), &victim, 9);
    forged.revoked_at = 10;
    let err = post_device_revocation(&url, &forged, &call())
        .await
        .unwrap_err();
    assert_eq!(status_of(err), 400);
}

#[tokio::test]
async fn pairing_hands_a_new_device_its_cert_dh_key_and_blob_key() {
    let (url, _hub) = spawn(&[]).await;
    let blob_key = [0x5a; 32];

    let host = create_pairing_offer(
        &url,
        &ENTROPY,
        CreatePairingOffer {
            now: 1_700_000_000,
            ..Default::default()
        },
        &call(),
    )
    .await
    .unwrap();
    assert_eq!(host.offer.home_hubs, vec![url.clone()]);

    let offer = parse_pairing_code(&host.code, 1_700_000_100).unwrap();
    let claimed = claim_pairing(&offer, " phone ", None, &call())
        .await
        .unwrap();
    assert_eq!(claimed.device_label, "phone");
    assert_eq!(claimed.hub_url, url);

    let claim = await_pairing_claim(&host, &poll()).await.unwrap();
    assert_eq!(claim.subkey_pubkey, claimed.subkey_pubkey);
    assert_eq!(claim.fingerprint, claimed.fingerprint);

    let cert = approve_pairing(
        &host,
        &ENTROPY,
        &claim,
        ApprovePairing {
            now: 1_700_000_200,
            blob_key: Some(blob_key),
            history: Some(vec![HistoryMessage {
                conv_id: "c1".into(),
                message_id: "m1".into(),
                sender: "ab".repeat(32),
                created_at: 5,
                content: "before you came".into(),
                attachments: vec![],
            }]),
            include_attachments: true,
        },
        &call(),
    )
    .await
    .unwrap();
    assert_eq!(cert.master_pubkey, master_public_key(&ENTROPY).unwrap());

    let paired = await_pairing_complete(&claimed, &poll()).await.unwrap();
    assert_eq!(paired.cert.signature, cert.signature);
    assert_eq!(paired.blob_key, Some(blob_key));
    let history = paired.history.as_ref().unwrap();
    assert_eq!(history[0].content, "before you came");
    assert_eq!(paired.history_error, None);

    let device = paired.identity().unwrap();
    assert_eq!(device.public_key_hex(), claimed.subkey_pubkey);
    assert_eq!(device.master_public_key_hex(), cert.master_pubkey);
    assert!(!device.holds_master());
}

#[tokio::test]
async fn a_pairing_without_a_blob_key_leaves_the_device_to_start_fresh() {
    let (url, _hub) = spawn(&[]).await;
    let host = create_pairing_offer(&url, &ENTROPY, CreatePairingOffer::default(), &call())
        .await
        .unwrap();
    let offer = parse_pairing_code(&host.code, 0).unwrap();
    let claimed = claim_pairing(&offer, "", Some([0x44; 32]), &call())
        .await
        .unwrap();
    assert_eq!(claimed.device_label, "New device");
    assert_eq!(claimed.subkey_pubkey, public_key_of(&[0x44; 32]));
    let claim = await_pairing_claim(&host, &poll()).await.unwrap();
    approve_pairing(&host, &ENTROPY, &claim, ApprovePairing::default(), &call())
        .await
        .unwrap();
    let paired = await_pairing_complete(&claimed, &poll()).await.unwrap();
    assert_eq!(paired.blob_key, None);
    assert!(paired.history.is_none());
}

#[test]
fn a_pairing_code_must_be_signed_and_unexpired() {
    let host_offer = wavvon_sdk::identity_wire::build_pairing_offer(
        &master_seed_from_entropy(&ENTROPY).unwrap(),
        vec!["https://hub.example".into()],
        &"ab".repeat(16),
        1000,
        1300,
    );
    let code = serde_json::to_string(&host_offer).unwrap();
    assert!(parse_pairing_code(&code, 1299).is_ok());
    assert!(matches!(
        parse_pairing_code(&code, 1300),
        Err(Error::Pairing(PairingError::Expired))
    ));

    let mut forged = host_offer.clone();
    forged.home_hubs = vec!["https://evil.example".into()];
    assert!(matches!(
        parse_pairing_code(&serde_json::to_string(&forged).unwrap(), 0),
        Err(Error::Pairing(PairingError::InvalidCode))
    ));
    assert!(matches!(
        parse_pairing_code("not json", 0),
        Err(Error::Pairing(PairingError::InvalidCode))
    ));
    let mut no_hubs = host_offer;
    no_hubs.home_hubs.clear();
    assert!(matches!(
        parse_pairing_code(&serde_json::to_string(&no_hubs).unwrap(), 0),
        Err(Error::Pairing(PairingError::InvalidCode))
    ));
}

#[tokio::test]
async fn a_hub_cannot_pick_which_identity_a_device_joins() {
    let (url, _hub) = spawn(&[]).await;
    let host = create_pairing_offer(&url, &ENTROPY, CreatePairingOffer::default(), &call())
        .await
        .unwrap();
    let offer = parse_pairing_code(&host.code, 0).unwrap();
    let claimed = claim_pairing(&offer, "phone", None, &call()).await.unwrap();

    let attacker_master = master_seed_from_entropy(&[0x66; 32]).unwrap();
    let cert = build_subkey_cert(
        &attacker_master,
        SubkeyCertSpec {
            subkey_pubkey: claimed.subkey_pubkey.clone(),
            issued_at: 1,
            ..Default::default()
        },
    );
    post_pairing_complete(
        &url,
        &PairingComplete {
            pairing_token: host.offer.pairing_token.clone(),
            cert,
            wrapped_blob_key_hex: String::new(),
            wrapped_history_key_hex: None,
            history_sha256: None,
        },
        &call(),
    )
    .await
    .unwrap();
    let err = await_pairing_complete(&claimed, &poll()).await.unwrap_err();
    assert!(
        matches!(err, Error::Pairing(PairingError::WrongIdentity)),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_claim_no_hub_takes_is_unreachable_and_a_silent_host_times_out() {
    let (url, _hub) = spawn(&[]).await;
    let host = create_pairing_offer(&url, &ENTROPY, CreatePairingOffer::default(), &call())
        .await
        .unwrap();

    let mut elsewhere = host.offer.clone();
    elsewhere.home_hubs = vec!["http://127.0.0.1:1".into()];
    let err = claim_pairing(&elsewhere, "x", None, &one_try())
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Pairing(PairingError::Unreachable)),
        "{err:?}"
    );

    let err = await_pairing_claim(
        &host,
        &PairingPollOptions {
            timeout: Duration::from_millis(60),
            ..poll()
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, Error::Pairing(PairingError::Timeout)),
        "{err:?}"
    );
}

#[tokio::test]
async fn recovery_contacts_and_a_rotation_request_attested_by_a_contact() {
    let (url, hub) = spawn(&["recovery.attest.requests"]).await;
    let old = [0x71; 32];
    let new = [0x72; 32];
    let contact = [0x73; 32];

    let owner = login(&url, old).await;
    set_recovery_contacts(
        &owner,
        1,
        &[public_key_of(&contact), public_key_of(&[0x74; 32])],
    )
    .await
    .unwrap();
    let settings = get_recovery_contacts(&owner).await.unwrap();
    assert_eq!(settings.owner_pubkey, public_key_of(&old));
    assert_eq!(settings.threshold, 1);
    assert_eq!(settings.contacts.len(), 2);
    remove_recovery_contact(&owner, &public_key_of(&[0x74; 32]))
        .await
        .unwrap();
    assert_eq!(
        get_recovery_contacts(&owner).await.unwrap().contacts.len(),
        1
    );

    let bundle = open_rotation_request(&url, &new, &public_key_of(&old), Some("lost it"), &call())
        .await
        .unwrap();
    assert_eq!(bundle.hub_pubkey, HUB_KEY);
    assert_eq!(bundle.new_pubkey, public_key_of(&new));
    assert_eq!(bundle.status, "pending");

    let contact_client = login(&url, contact).await;
    let todo = list_recovery_requests_to_attest(&contact_client)
        .await
        .unwrap()
        .expect("the hub advertises the capability");
    assert_eq!(todo.len(), 1);
    assert_eq!(todo[0].id, bundle.id);
    assert_eq!(todo[0].reason.as_deref(), Some("lost it"));

    attest_rotation_request(&url, &contact, Some(HUB_KEY), &bundle, &call())
        .await
        .unwrap();
    let after = get_rotation_request_bundle(&url, &bundle.id, &call())
        .await
        .unwrap();
    assert_eq!(after.attestation_count, 1);
    assert_eq!(hub.lock().unwrap().attestations.len(), 1);
}

#[tokio::test]
async fn a_vouch_is_refused_for_a_hub_that_is_not_the_one_known() {
    let (url, hub) = spawn(&[]).await;
    let old = [0x71; 32];
    let new = [0x72; 32];
    let contact = [0x73; 32];
    let owner = login(&url, old).await;
    set_recovery_contacts(&owner, 1, &[public_key_of(&contact)])
        .await
        .unwrap();
    let bundle = open_rotation_request(&url, &new, &public_key_of(&old), None, &call())
        .await
        .unwrap();

    let other_hub = "cd".repeat(32);
    let err = attest_rotation_request(&url, &contact, Some(&other_hub), &bundle, &call())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Request(_)), "{err:?}");
    let err = attest_rotation_request(&url, &contact, None, &bundle, &call())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Request(_)), "{err:?}");
    assert!(
        hub.lock().unwrap().attestations.is_empty(),
        "nothing was signed or sent"
    );

    let stranger = [0x99; 32];
    let err = attest_rotation_request(&url, &stranger, Some(HUB_KEY), &bundle, &call())
        .await
        .unwrap_err();
    assert_eq!(status_of(err), 403);

    let no_cap = login(&url, contact).await;
    assert!(list_recovery_requests_to_attest(&no_cap)
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn a_rotation_request_for_an_account_without_contacts_is_refused() {
    let (url, _hub) = spawn(&[]).await;
    let err = open_rotation_request(
        &url,
        &[0x72; 32],
        &public_key_of(&[0x71; 32]),
        None,
        &call(),
    )
    .await
    .unwrap_err();
    assert_eq!(status_of(err), 400);
}

async fn member(url: &str) -> Client {
    let client = login(url, ENTROPY).await;
    ensure_self_device_cert(
        &client,
        &ENTROPY,
        EnsureSelfDeviceCert {
            existing: None,
            device_label: String::new(),
            now: 1,
            persist: None,
        },
    )
    .await
    .unwrap();
    client
}

#[tokio::test]
async fn the_first_hub_becomes_home_and_the_choice_is_never_overridden() {
    let (url, hub) = spawn(&[]).await;
    let master = master_public_key(&ENTROPY).unwrap();

    let err = ensure_home_hub_designation(&url, &ENTROPY, 100, &call())
        .await
        .unwrap_err();
    assert_eq!(status_of(err), 403, "a master this hub has not met");
    assert!(get_home_hub_designation(&url, &master, &call())
        .await
        .unwrap()
        .is_none());

    member(&url).await;
    let list = ensure_home_hub_designation(&url, &ENTROPY, 100, &call())
        .await
        .unwrap()
        .expect("published");
    assert_eq!(list.hubs, vec![url.clone()]);
    assert_eq!(list.sequence, 1);
    assert_eq!(
        get_home_hub_designation(&url, &master, &call())
            .await
            .unwrap()
            .unwrap()
            .signature,
        list.signature
    );

    assert!(ensure_home_hub_designation(&url, &ENTROPY, 200, &call())
        .await
        .unwrap()
        .is_none());

    let emptied = build_home_hub_list(&master_seed_from_entropy(&ENTROPY).unwrap(), vec![], 300, 2);
    put_home_hub_designation(&url, &emptied, &call())
        .await
        .unwrap();
    assert!(ensure_home_hub_designation(&url, &ENTROPY, 400, &call())
        .await
        .unwrap()
        .is_none());
    assert!(hub.lock().unwrap().designations[&master].hubs.is_empty());

    let err = put_home_hub_designation(&url, &emptied, &call())
        .await
        .unwrap_err();
    assert_eq!(status_of(err), 409, "the sequence only moves forward");
}

#[tokio::test]
async fn a_designation_the_master_did_not_sign_is_not_believed() {
    let (url, hub) = spawn(&[]).await;
    let master = master_public_key(&ENTROPY).unwrap();
    let stranger = build_home_hub_list(&[0x77; 32], vec!["https://evil.example".into()], 1, 1);
    hub.lock()
        .unwrap()
        .designations
        .insert(master.clone(), stranger);
    let err = get_home_hub_designation(&url, &master, &call())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Status { .. }), "{err:?}");

    let mut tampered =
        build_home_hub_list(&master_seed_from_entropy(&ENTROPY).unwrap(), vec![], 1, 1);
    tampered.hubs.push("https://evil.example".into());
    member(&url).await;
    let err = put_home_hub_designation(&url, &tampered, &call())
        .await
        .unwrap_err();
    assert_eq!(status_of(err), 400);
}

fn contents(note: &str) -> PrefsBlobContents {
    PrefsBlobContents {
        blocked_users: vec![note.into()],
        ..Default::default()
    }
}

#[tokio::test]
async fn prefs_targets_are_the_designation_else_the_fallback() {
    let (url, _hub) = spawn(&[]).await;
    let master = master_public_key(&ENTROPY).unwrap();
    let spec = PrefsTargets {
        fallback_hubs: Some(vec!["http://fallback.example/".into()]),
        preferred: None,
    };
    assert_eq!(
        resolve_prefs_targets(&url, &master, &spec, &call())
            .await
            .unwrap(),
        vec!["http://fallback.example".to_string()]
    );
    assert_eq!(
        resolve_prefs_targets(&url, &master, &PrefsTargets::default(), &call())
            .await
            .unwrap(),
        vec![url.clone()]
    );

    member(&url).await;
    let list = build_home_hub_list(
        &master_seed_from_entropy(&ENTROPY).unwrap(),
        vec![
            "http://a.example/".into(),
            "http://b.example".into(),
            url.clone(),
        ],
        1,
        1,
    );
    put_home_hub_designation(&url, &list, &call())
        .await
        .unwrap();
    let targets = resolve_prefs_targets(
        &url,
        &master,
        &PrefsTargets {
            preferred: Some("http://b.example/".into()),
            ..spec
        },
        &call(),
    )
    .await
    .unwrap();
    assert_eq!(
        targets,
        vec![
            "http://b.example".to_string(),
            "http://a.example".into(),
            url
        ]
    );
}

#[tokio::test]
async fn pull_with_no_target_answering_is_transient_not_none() {
    let mut sync =
        PrefsBlobSync::from_entropy(&ENTROPY, vec!["http://127.0.0.1:1".into()], one_try())
            .unwrap();
    assert!(matches!(sync.pull().await, Err(Error::Transient { .. })));
    assert!(
        !sync.push(|_| {}).await.unwrap(),
        "push still reports false"
    );
}

#[tokio::test]
async fn pull_is_none_when_one_target_answered_404_and_the_rest_were_unreachable() {
    let (a, _hub) = spawn(&[]).await;
    member(&a).await;
    let targets = vec!["http://127.0.0.1:1".to_string(), a];
    let mut sync = PrefsBlobSync::from_entropy(&ENTROPY, targets, one_try()).unwrap();
    assert!(sync.pull().await.unwrap().is_none());
}

#[tokio::test]
async fn a_blob_is_pushed_to_every_home_hub_and_pulled_at_its_highest_version() {
    let (a, hub_a) = spawn(&[]).await;
    let (b, hub_b) = spawn(&[]).await;
    member(&a).await;
    member(&b).await;
    let targets = vec![a.clone(), "http://127.0.0.1:1".to_string(), b.clone()];

    let mut writer = PrefsBlobSync::from_entropy(&ENTROPY, targets.clone(), one_try()).unwrap();
    assert!(writer.pull().await.unwrap().is_none(), "nothing yet");
    assert!(writer
        .push(|c| c.blocked_users.push("one".into()))
        .await
        .unwrap());
    assert!(writer
        .push(|c| {
            c.hide_birthdays = Some(true);
            c.stickers = Some(vec![SavedSticker {
                sha256: "s".into(),
                origin_hub_url: "u".into(),
                name: Some("n".into()),
                origin_hub_name: Some("h".into()),
                saved_at: Some(5),
                extra: Default::default(),
            }]);
        })
        .await
        .unwrap());
    let master = master_public_key(&ENTROPY).unwrap();
    assert_eq!(hub_a.lock().unwrap().prefs[&master].blob_version, 2);
    assert_eq!(hub_b.lock().unwrap().prefs[&master].blob_version, 2);
    assert!(
        !hub_a.lock().unwrap().prefs[&master]
            .ciphertext_hex
            .contains("one"),
        "the hub holds ciphertext"
    );

    let mut other = PrefsBlobSync::from_entropy(&ENTROPY, targets, one_try()).unwrap();
    let snapshot = other.pull().await.unwrap().unwrap();
    assert_eq!(snapshot.version, 2);
    assert_eq!(snapshot.contents.blocked_users, vec!["one".to_string()]);
    assert_eq!(snapshot.contents.hide_birthdays, Some(true));
    assert_eq!(snapshot.contents.stickers.as_ref().unwrap().len(), 1);
    assert_eq!(other.contents(), &snapshot.contents);
}

#[tokio::test]
async fn losing_the_version_race_rereads_and_the_next_push_lands() {
    let (url, hub) = spawn(&[]).await;
    member(&url).await;
    let master = master_public_key(&ENTROPY).unwrap();
    let mut first = PrefsBlobSync::from_entropy(&ENTROPY, vec![url.clone()], call()).unwrap();
    let mut second = PrefsBlobSync::from_entropy(&ENTROPY, vec![url.clone()], call()).unwrap();
    assert!(first
        .push(|c| c.blocked_users = vec!["from first".into()])
        .await
        .unwrap());

    assert!(
        !second
            .push(|c| c.blocked_users = vec!["from second".into()])
            .await
            .unwrap(),
        "version 1 is taken"
    );
    assert_eq!(
        second.contents().blocked_users,
        vec!["from first".to_string()],
        "re-read"
    );
    assert!(second
        .push(|c| c.blocked_users.push("from second".into()))
        .await
        .unwrap());
    assert_eq!(hub.lock().unwrap().prefs[&master].blob_version, 2);
    assert_eq!(
        second.contents().blocked_users,
        vec!["from first".to_string(), "from second".to_string()]
    );
}

#[tokio::test]
async fn a_blob_the_hub_forged_or_that_does_not_open_is_skipped() {
    let (url, hub) = spawn(&[]).await;
    member(&url).await;
    let master = master_public_key(&ENTROPY).unwrap();
    let master_seed = master_seed_from_entropy(&ENTROPY).unwrap();
    let key = derive_prefs_blob_key(&master_seed);
    let mut reader = PrefsBlobSync::from_entropy(&ENTROPY, vec![url.clone()], call()).unwrap();

    let good = build_prefs_blob(
        &master_seed,
        3,
        &encrypt_prefs_blob(&contents("good"), &key).unwrap(),
    )
    .unwrap();
    let mut forged = good.clone();
    forged.blob_version = 9;
    hub.lock().unwrap().prefs.insert(master.clone(), forged);
    assert!(
        reader.pull().await.unwrap().is_none(),
        "signature does not verify"
    );

    let wrong_key = build_prefs_blob(
        &master_seed,
        4,
        &encrypt_prefs_blob(&contents("x"), &[1; 32]).unwrap(),
    )
    .unwrap();
    hub.lock().unwrap().prefs.insert(master.clone(), wrong_key);
    assert!(
        reader.pull().await.unwrap().is_none(),
        "does not open under the blob key"
    );

    let someone_else = build_prefs_blob(
        &[0x55; 32],
        5,
        &encrypt_prefs_blob(&contents("x"), &key).unwrap(),
    )
    .unwrap();
    hub.lock().unwrap().prefs.insert(master, someone_else);
    assert!(
        reader.pull().await.unwrap().is_none(),
        "signed by another master"
    );

    let stored = put_prefs_blob(&url, &good, &call()).await;
    assert!(
        stored.is_err(),
        "the hub refuses a blob for a master it has not linked to a different signer"
    );
}

#[tokio::test]
async fn a_paired_device_reads_with_the_handed_over_key_but_cannot_write() {
    let (url, _hub) = spawn(&[]).await;
    member(&url).await;
    let mut writer = PrefsBlobSync::from_entropy(&ENTROPY, vec![url.clone()], call()).unwrap();
    assert!(writer
        .push(|c| c.blocked_users = vec!["shared".into()])
        .await
        .unwrap());

    let blob_key = derive_prefs_blob_key(&master_seed_from_entropy(&ENTROPY).unwrap());
    let mut reader = PrefsBlobSync::read_only(
        blob_key,
        master_public_key(&ENTROPY).unwrap(),
        vec![url.clone()],
        call(),
    );
    assert_eq!(
        reader.pull().await.unwrap().unwrap().contents.blocked_users,
        vec!["shared".to_string()]
    );
    let err = reader.push(|_| {}).await.unwrap_err();
    assert!(matches!(err, Error::Request(_)), "{err:?}");

    let blob = get_prefs_blob(&url, reader.master_pubkey(), &call())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        decrypt_prefs_blob(&blob.ciphertext_hex, &blob_key)
            .unwrap()
            .blocked_users,
        vec!["shared".to_string()]
    );
}

#[tokio::test]
async fn an_unmanaged_field_in_the_blob_survives_an_edit() {
    let (url, _hub) = spawn(&[]).await;
    member(&url).await;
    let master_seed = master_seed_from_entropy(&ENTROPY).unwrap();
    let key = derive_prefs_blob_key(&master_seed);
    let mut newer: PrefsBlobContents = serde_json::from_value(json!({
        "blocked_users": [], "voice_settings": {}, "from_a_newer_client": { "x": 1 },
    }))
    .unwrap();
    newer.blocked_users.push("old".into());
    let blob =
        build_prefs_blob(&master_seed, 1, &encrypt_prefs_blob(&newer, &key).unwrap()).unwrap();
    put_prefs_blob(&url, &blob, &call()).await.unwrap();

    let mut sync = PrefsBlobSync::from_entropy(&ENTROPY, vec![url.clone()], call()).unwrap();
    sync.pull().await.unwrap().unwrap();
    assert!(sync
        .push(|c| c.blocked_users.push("new".into()))
        .await
        .unwrap());
    let stored = get_prefs_blob(&url, &master_public_key(&ENTROPY).unwrap(), &call())
        .await
        .unwrap()
        .unwrap();
    let opened = decrypt_prefs_blob(&stored.ciphertext_hex, &key).unwrap();
    assert_eq!(opened.extra["from_a_newer_client"], json!({ "x": 1 }));
    assert_eq!(
        opened.blocked_users,
        vec!["old".to_string(), "new".to_string()]
    );
}
