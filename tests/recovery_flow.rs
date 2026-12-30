//! Guardian recovery end to end against an in-process fake home hub that does
//! what a hub does: keeps the chain (verifying every record, the recovery's
//! evidence included), the policy and the open requests, counts proofs and
//! vouches with its own key once enough are in.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use wavvon_identity::{
    ControlRecord, FactorProof, HomeHubList, RecoveryCancel, RecoveryPolicy, RecoveryRequest,
    RecoveryVouch,
};
use wavvon_sdk::control::{chain_of, post_control_chain};
use wavvon_sdk::home_hub::publish_home_hubs;
use wavvon_sdk::recovery::{
    anchor_recovery_policy, cancel_recovery, phrase_factor, policy_hubs, publish_recovery_policy,
    put_recovery_policy, recovery_policies, start_recovery, PolicyDraft, RecoveryPhrase,
    RequestState, StartRecovery,
};
use wavvon_sdk::retry::RetryPolicy;
use wavvon_sdk::{
    ChainChange, CreateIdentityOptions, Error, HubCallOptions, Identity, RecoveryPolicyBody,
};

struct Open {
    request: RecoveryRequest,
    hash: String,
    state: &'static str,
    proven: Vec<String>,
    proofs: Vec<FactorProof>,
    vouch: Option<RecoveryVouch>,
}

struct Hub {
    key: SigningKey,
    chains: HashMap<String, Vec<ControlRecord>>,
    designations: HashMap<String, HomeHubList>,
    policies: HashMap<String, RecoveryPolicy>,
    earlier: Vec<Value>,
    /// Takes a chain and answers an error, like a connection cut meanwhile.
    lose_answer: bool,
    requests: HashMap<String, Open>,
}

type Shared = Arc<Mutex<Hub>>;
type Reply<T> = Result<T, (StatusCode, String)>;

fn pubkey(h: &Hub) -> String {
    hex::encode(h.key.verifying_key().to_bytes())
}

async fn info(State(h): State<Shared>) -> Json<Value> {
    Json(json!({ "public_key": pubkey(&h.lock().unwrap()), "capabilities": [], "now": 5_000 }))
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
    let full: Vec<ControlRecord> = match (&existing, body.first()) {
        (_, None) => return Err((StatusCode::BAD_REQUEST, "empty".into())),
        (_, Some(r)) if r.sequence == 0 => body,
        (Some(e), Some(_)) => e.iter().cloned().chain(body).collect(),
        (None, Some(_)) => return Err((StatusCode::BAD_REQUEST, "genesis first".into())),
    };
    let chain = chain_of(&id, &full).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let held = existing.as_ref().map(|e| chain_of(&id, e).unwrap());
    let outcome = match held {
        Some(old) if wavvon_identity::preferred_chain(old.clone(), chain.clone()) == old => "kept",
        old => {
            // What a recovery needed before this change stays usable.
            if let (Some(old), Some(p), Some(l)) =
                (old, hub.policies.get(&id), hub.designations.get(&id))
            {
                if old.anchors_policy(&p.record_hash().unwrap()) {
                    let way = json!({ "based_on_seq": old.sequence(), "policy": p,
                        "home_hubs": l, "until": 4_000_000_000i64 });
                    hub.earlier.insert(0, way);
                }
            }
            hub.chains.insert(id.clone(), full);
            "advanced"
        }
    };
    if hub.lose_answer {
        return Err((StatusCode::BAD_GATEWAY, "cut".into()));
    }
    let stored = chain_of(&id, &hub.chains[&id]).unwrap();
    Ok(Json(json!({
        "sequence": stored.sequence(),
        "head_hash": stored.head_hash().unwrap(),
        "outcome": outcome,
    })))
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
    hub.designations.insert(id, list);
    Ok(StatusCode::OK)
}

async fn get_policy(State(h): State<Shared>, Path(id): Path<String>) -> Reply<Json<Value>> {
    h.lock()
        .unwrap()
        .policies
        .get(&id)
        .map(|p| Json(json!(p)))
        .ok_or((StatusCode::NOT_FOUND, "none".into()))
}

async fn put_policy(
    State(h): State<Shared>,
    Path(id): Path<String>,
    Json(p): Json<RecoveryPolicy>,
) -> Reply<StatusCode> {
    let mut hub = h.lock().unwrap();
    let chain = chain_of(&id, &hub.chains[&id]).unwrap();
    let hash = p.record_hash().unwrap();
    if p.validate().is_err()
        || chain
            .verify_signed_record(p.control_seq, &p.to_signing_bytes(), &p.signature, &hash)
            .is_err()
    {
        return Err((StatusCode::BAD_REQUEST, "bad policy".into()));
    }
    if !chain.anchors_policy(&hash) {
        return Err((StatusCode::UNPROCESSABLE_ENTITY, "not carried".into()));
    }
    hub.policies.insert(id, p);
    Ok(StatusCode::OK)
}

async fn get_earlier(State(h): State<Shared>) -> Json<Value> {
    Json(json!(h.lock().unwrap().earlier))
}

async fn none() -> Json<Value> {
    Json(json!([]))
}

/// The policy a request was opened under, and whether it was replaced since.
fn policy_of(hub: &Hub, id: &str, r: &RecoveryRequest) -> (RecoveryPolicy, bool) {
    let held = &hub.policies[id];
    if held.record_hash().unwrap() == r.policy_hash {
        return (held.clone(), false);
    }
    let old = hub
        .earlier
        .iter()
        .map(|e| serde_json::from_value::<RecoveryPolicy>(e["policy"].clone()).unwrap())
        .find(|p| p.record_hash().unwrap() == r.policy_hash)
        .expect("a policy this hub knows");
    (old, true)
}

fn view(hub: &Hub, id: &str, o: &Open) -> Value {
    let (policy, earlier) = policy_of(hub, id, &o.request);
    json!({
        "request": o.request,
        "request_hash": o.hash,
        "state": o.state,
        "locked": o.vouch.is_some(),
        "earlier": earlier,
        "threshold": if earlier { policy.factors.len() as u32 } else { policy.threshold },
        "factor_count": policy.factors.len(),
        "wait_seconds": policy.wait_seconds,
        "proven_factor_ids": o.proven,
        "webauthn_challenge": "00".repeat(32),
        "vouch": o.vouch,
        "proofs": o.vouch.as_ref().map(|_| o.proofs.clone()),
    })
}

async fn open_request(
    State(h): State<Shared>,
    Path(id): Path<String>,
    Json(r): Json<RecoveryRequest>,
) -> Reply<Json<Value>> {
    let mut hub = h.lock().unwrap();
    if !hub.policies.contains_key(&id) {
        return Err((StatusCode::NOT_FOUND, "no policy".into()));
    }
    let controller = r.new_controller.clone();
    let signed = wavvon_identity::verify_signature(
        &controller,
        &r.to_signing_bytes(),
        &hex::decode(&r.signature).unwrap_or_default(),
    );
    if signed.is_err() {
        return Err((StatusCode::BAD_REQUEST, "bad request signature".into()));
    }
    let hash = r.request_hash().unwrap();
    let open = Open {
        request: r.clone(),
        hash,
        state: "open",
        proven: vec![],
        proofs: vec![],
        vouch: None,
    };
    let out = view(&hub, &id, &open);
    hub.requests.insert(r.request_id.clone(), open);
    Ok(Json(out))
}

async fn get_request(
    State(h): State<Shared>,
    Path((id, rid)): Path<(String, String)>,
) -> Reply<Json<Value>> {
    let hub = h.lock().unwrap();
    hub.requests
        .get(&rid)
        .map(|o| Json(view(&hub, &id, o)))
        .ok_or((StatusCode::NOT_FOUND, "unknown request".into()))
}

async fn prove(
    State(h): State<Shared>,
    Path((id, rid)): Path<(String, String)>,
    Json(proof): Json<FactorProof>,
) -> Reply<Json<Value>> {
    let mut hub = h.lock().unwrap();
    let policy = match hub.requests.get(&rid) {
        Some(o) => policy_of(&hub, &id, &o.request).0,
        None => hub.policies[&id].clone(),
    };
    let key = SigningKey::from_bytes(&hub.key.to_bytes());
    let hub_key = pubkey(&hub);
    let o = hub
        .requests
        .get_mut(&rid)
        .ok_or((StatusCode::NOT_FOUND, "unknown request".into()))?;
    if o.state != "open" {
        return Err((StatusCode::CONFLICT, "not open".into()));
    }
    let FactorProof::Phrase {
        factor_id,
        signature,
    } = &proof
    else {
        return Err((StatusCode::BAD_REQUEST, "phrase only".into()));
    };
    let factor = policy
        .factors
        .iter()
        .find(|f| f.factor_id == *factor_id)
        .ok_or((StatusCode::BAD_REQUEST, "no such factor".into()))?;
    let bytes = wavvon_identity::phrase_proof_signing_bytes(&o.hash, factor_id);
    wavvon_identity::verify_signature(
        &factor.public_data[0],
        &bytes,
        &hex::decode(signature).unwrap_or_default(),
    )
    .map_err(|_| (StatusCode::BAD_REQUEST, "bad proof".to_string()))?;
    if !o.proven.contains(factor_id) {
        o.proven.push(factor_id.clone());
        o.proofs.push(proof.clone());
    }
    if o.proven.len() as u32 >= policy.threshold && o.vouch.is_none() {
        let vouched_at = o.request.opened_at + policy.wait_seconds;
        let sb = RecoveryVouch::signing_bytes(
            &hub_key,
            &o.hash,
            &o.proven,
            o.request.opened_at,
            vouched_at,
        );
        o.vouch = Some(RecoveryVouch {
            hub_pubkey: hub_key,
            request_hash: o.hash.clone(),
            factor_ids: o.proven.clone(),
            opened_at: o.request.opened_at,
            vouched_at,
            signature: hex::encode(key.sign(&sb).to_bytes()),
        });
    }
    let o = &hub.requests[&rid];
    Ok(Json(view(&hub, &id, o)))
}

async fn cancel(
    State(h): State<Shared>,
    Path(id): Path<String>,
    Json(c): Json<RecoveryCancel>,
) -> Reply<StatusCode> {
    let mut hub = h.lock().unwrap();
    let chain = chain_of(&id, &hub.chains[&id]).unwrap();
    if c.verify(&chain).is_err() {
        return Err((StatusCode::FORBIDDEN, "not the master".into()));
    }
    let o = hub
        .requests
        .values_mut()
        .find(|o| o.hash == c.request_hash)
        .ok_or((StatusCode::NOT_FOUND, "unknown request".into()))?;
    if o.vouch.is_some() {
        return Err((StatusCode::CONFLICT, "locked".into()));
    }
    o.state = "cancelled";
    Ok(StatusCode::OK)
}

async fn spawn() -> (String, Shared) {
    let hub: Shared = Arc::new(Mutex::new(Hub {
        key: SigningKey::from_bytes(&[0x42; 32]),
        chains: HashMap::new(),
        designations: HashMap::new(),
        policies: HashMap::new(),
        earlier: Vec::new(),
        lose_answer: false,
        requests: HashMap::new(),
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route("/info", get(info))
        .route(
            "/identity/{id}/control",
            get(get_control).post(post_control),
        )
        .route(
            "/identity/{id}/designation",
            get(get_designation).post(put_designation),
        )
        .route("/identity/{id}/devices", get(none))
        .route("/identity/{id}/revocations", get(none))
        .route("/identity/{id}/recovery/earlier", get(get_earlier))
        .route(
            "/identity/{id}/recovery-policy",
            get(get_policy).put(put_policy),
        )
        .route("/identity/{id}/recovery/requests", post(open_request))
        .route("/identity/{id}/recovery/requests/{rid}", get(get_request))
        .route("/identity/{id}/recovery/requests/{rid}/proofs", post(prove))
        .route("/identity/{id}/recovery/cancel", post(cancel))
        .with_state(hub.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, hub)
}

fn call() -> HubCallOptions {
    HubCallOptions {
        retry: RetryPolicy {
            max_attempts: 2,
            base: Duration::from_millis(5),
            cap: Duration::from_millis(10),
        },
        ..Default::default()
    }
}

struct World {
    url: String,
    hub: Shared,
    master: Identity,
    phrases: [RecoveryPhrase; 2],
    policy: RecoveryPolicy,
}

async fn world() -> World {
    let (url, hub) = spawn().await;
    let master = Identity::create(CreateIdentityOptions {
        device_label: "laptop".into(),
        issued_at: Some(1),
        ..Default::default()
    })
    .unwrap();
    let id = master.identity_id();
    post_control_chain(&url, &id, &master.control_chain(), &call())
        .await
        .unwrap();
    let hubs = vec![url.clone()];
    publish_home_hubs(&master, &hubs, &[], &call())
        .await
        .unwrap();
    let phrases = [RecoveryPhrase::generate(), RecoveryPhrase::generate()];
    let factors = phrases
        .iter()
        .enumerate()
        .map(|(i, p)| phrase_factor(&format!("phrase-{i}"), p))
        .collect();
    let (policy, fan) = publish_recovery_policy(
        &master,
        PolicyDraft {
            threshold: 2,
            wait_seconds: 86_400,
            home_hubs: policy_hubs(&hubs, &call()).await.unwrap(),
            factors,
            sequence: None,
            issued_at: Some(5),
        },
        &call(),
    )
    .await
    .unwrap();
    assert_eq!(fan.accepted.len(), 1, "{:?}", fan.failed);
    World {
        url,
        hub,
        master,
        phrases,
        policy,
    }
}

fn start(_w: &World) -> StartRecovery {
    StartRecovery {
        device_label: "new laptop".into(),
        now: Some(1_000),
        ..Default::default()
    }
}

#[tokio::test]
async fn a_policy_is_published_signed_and_read_back() {
    let w = world().await;
    assert_eq!(w.policy.sequence, 1);
    assert_eq!(w.policy.threshold, 2);
    let held = w.hub.lock().unwrap().policies[&w.master.identity_id()].clone();
    assert_eq!(held, w.policy);
    let draft = PolicyDraft {
        threshold: 1,
        wait_seconds: 86_400,
        home_hubs: policy_hubs(std::slice::from_ref(&w.url), &call())
            .await
            .unwrap(),
        factors: vec![],
        sequence: None,
        issued_at: None,
    };
    let e = publish_recovery_policy(&w.master, draft, &call())
        .await
        .unwrap_err();
    assert!(
        matches!(e, Error::Request(_)),
        "a policy without guardians is refused before signing: {e:?}"
    );
}

#[tokio::test]
async fn a_policy_signed_here_is_stored_on_the_hub_chosen() {
    let w = world().await;
    let next = w
        .master
        .sign_recovery_policy(RecoveryPolicyBody {
            sequence: w.policy.sequence + 1,
            threshold: w.policy.threshold,
            wait_seconds: w.policy.wait_seconds,
            home_hubs: w.policy.home_hubs.clone(),
            factors: w.policy.factors.clone(),
            issued_at: 6,
        })
        .unwrap();
    let hubs = std::slice::from_ref(&w.url);
    put_recovery_policy(&w.url, &next, &call())
        .await
        .expect_err("the chain does not carry it yet");
    let (change, _) = anchor_recovery_policy(&w.master, &next, hubs, None, &call())
        .await
        .unwrap();
    assert!(change.transfer && !change.became_master && !change.lost_master);
    assert!(w.master.is_master());
    put_recovery_policy(&w.url, &next, &call()).await.unwrap();
    let held = w.hub.lock().unwrap().policies[&w.master.identity_id()].clone();
    assert_eq!(held, next);
}

#[tokio::test]
async fn a_second_try_after_a_lost_answer_keeps_the_master_role() {
    let w = world().await;
    let hubs = std::slice::from_ref(&w.url);
    let sign = || {
        w.master
            .sign_recovery_policy(RecoveryPolicyBody {
                sequence: w.policy.sequence + 1,
                threshold: w.policy.threshold,
                wait_seconds: w.policy.wait_seconds,
                home_hubs: w.policy.home_hubs.clone(),
                factors: w.policy.factors.clone(),
                issued_at: 6,
            })
            .unwrap()
    };
    let held = || w.hub.lock().unwrap().chains[&w.master.identity_id()].len();
    let before = held();
    w.hub.lock().unwrap().lose_answer = true;
    anchor_recovery_policy(&w.master, &sign(), hubs, None, &call())
        .await
        .unwrap_err();
    assert_eq!(held(), before + 1);
    w.hub.lock().unwrap().lose_answer = false;
    anchor_recovery_policy(&w.master, &sign(), hubs, None, &call())
        .await
        .expect_err("signed before the record the hub holds");
    assert!(w.master.is_master());
    anchor_recovery_policy(&w.master, &sign(), hubs, None, &call())
        .await
        .unwrap();
    assert!(w.master.is_master());
    assert_eq!(held(), before + 2);
}

#[tokio::test]
async fn nothing_is_sent_when_the_new_key_could_not_be_saved() {
    let w = world().await;
    let held = || w.hub.lock().unwrap().chains[&w.master.identity_id()].len();
    let before = held();
    w.master
        .on_save(|_| Err(std::io::Error::other("disk full")));
    anchor_recovery_policy(
        &w.master,
        &w.policy,
        std::slice::from_ref(&w.url),
        None,
        &call(),
    )
    .await
    .unwrap_err();
    assert_eq!(held(), before);
}

#[tokio::test]
async fn a_request_opens_at_the_hubs_time_not_this_devices() {
    let w = world().await;
    let hubs = vec![w.url.clone()];
    let spec = StartRecovery {
        now: None,
        ..start(&w)
    };
    let attempt = start_recovery(&w.master.identity_id(), &hubs, spec, &call())
        .await
        .unwrap();
    assert_eq!(attempt.state().request.opened_at, 5_000);
}

#[tokio::test]
async fn the_guardians_recover_the_identity_and_the_old_master_is_replaced() {
    let w = world().await;
    let hubs = vec![w.url.clone()];
    let id = w.master.identity_id();
    let attempt = start_recovery(&id, &hubs, start(&w), &call())
        .await
        .unwrap();

    let early = attempt.complete(Some(2_000), &call()).await.unwrap_err();
    assert!(
        matches!(early, Error::Request(_)),
        "no vouch yet: {early:?}"
    );

    let outsider = RecoveryPhrase::generate();
    let e = attempt.prove_phrase(&outsider, &call()).await.unwrap_err();
    assert!(
        matches!(e, Error::Request(_)),
        "a phrase not in the policy: {e:?}"
    );

    let one = attempt.prove_phrase(&w.phrases[0], &call()).await.unwrap();
    assert_eq!(one.proven_factor_ids.len(), 1);
    assert!(one.vouch.is_none());
    let two = attempt.prove_phrase(&w.phrases[1], &call()).await.unwrap();
    assert!(two.vouch.is_some());

    let done = attempt.complete(Some(100_000), &call()).await.unwrap();
    assert_eq!(done.identity.identity_id(), id);
    assert!(done.identity.is_master());
    assert_eq!(done.record.sequence, 2);
    assert_eq!(done.fan_out.accepted.len(), 1);
    assert_eq!(w.hub.lock().unwrap().chains[&id].len(), 3);

    let change: ChainChange = w
        .master
        .adopt_chain(&done.identity.control_chain(), None)
        .unwrap();
    assert!(change.recovery && change.lost_master);
    assert!(change.unlinked, "the old device is unlinked by a recovery");
    assert!(!w.master.is_master());

    let again = start_recovery(&id, &hubs, start(&w), &call())
        .await
        .unwrap();
    assert_eq!(
        again.state().request.based_on_seq,
        2,
        "the next request is against the new head"
    );
}

#[tokio::test]
async fn a_policy_replaced_since_still_recovers_with_every_guardian() {
    let w = world().await;
    let hubs = vec![w.url.clone()];
    let id = w.master.identity_id();
    let others = [RecoveryPhrase::generate(), RecoveryPhrase::generate()];
    let factors = others
        .iter()
        .enumerate()
        .map(|(i, p)| phrase_factor(&format!("other-{i}"), p))
        .collect();
    let draft = PolicyDraft {
        threshold: 2,
        wait_seconds: 86_400,
        home_hubs: policy_hubs(&hubs, &call()).await.unwrap(),
        factors,
        sequence: None,
        issued_at: Some(6),
    };
    publish_recovery_policy(&w.master, draft, &call())
        .await
        .unwrap();
    assert_eq!(w.master.chain().unwrap().sequence(), 2);

    let live = start_recovery(&id, &hubs, start(&w), &call())
        .await
        .unwrap();
    assert!(!live.state().earlier, "the live policy comes first");
    let policies = recovery_policies(&id, &hubs, &call()).await.unwrap();
    assert_eq!(policies.len(), 2);
    assert!(policies[0].until.is_none() && policies[1].until.is_some());
    assert_eq!(policies[1].policy, w.policy);
    let spec = StartRecovery {
        from: policies.into_iter().nth(1),
        replaces: Some(live.state().clone()),
        ..start(&w)
    };
    let attempt = start_recovery(&id, &hubs, spec, &call()).await.unwrap();
    assert_eq!(attempt.new_controller(), live.new_controller());
    assert_ne!(attempt.request_id(), live.request_id());
    assert!(attempt.state().request.opened_at > live.state().request.opened_at);
    assert!(attempt.state().earlier);
    assert_eq!(attempt.state().request.based_on_seq, 1);
    assert_eq!(attempt.guardians_needed(), 2);
    for p in &w.phrases {
        attempt.prove_phrase(p, &call()).await.unwrap();
    }
    assert!(attempt.status(&call()).await.unwrap().earlier);
    let done = attempt.complete(Some(100_000), &call()).await.unwrap();
    assert_eq!(done.record.sequence, 2);
    assert!(done.identity.is_master());
    let held = w.hub.lock().unwrap().chains[&id].clone();
    assert_eq!(held, done.identity.control_chain());
}

#[tokio::test]
async fn the_master_cancels_an_open_request_a_linked_device_cannot() {
    let w = world().await;
    let hubs = vec![w.url.clone()];
    let id = w.master.identity_id();
    let attempt = start_recovery(&id, &hubs, start(&w), &call())
        .await
        .unwrap();
    attempt.prove_phrase(&w.phrases[0], &call()).await.unwrap();

    let seed = wavvon_sdk::pairing::generate_subkey_seed();
    let sub = hex::encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes());
    let cert = w
        .master
        .issue_cert(&sub, "phone", Default::default())
        .unwrap();
    let phone =
        Identity::from_pairing(seed, cert, &w.master.control_chain(), "phone", None).unwrap();
    let e = cancel_recovery(&phone, attempt.request_hash(), &hubs, None, &call())
        .await
        .unwrap_err();
    assert!(matches!(e, Error::NotMaster(_)), "{e:?}");

    let (cancel, fan) =
        cancel_recovery(&w.master, attempt.request_hash(), &hubs, Some(50), &call())
            .await
            .unwrap();
    assert_eq!(fan.accepted.len(), 1);
    assert!(wavvon_sdk::recovery::is_master_cancel(
        &cancel,
        &w.master.chain().unwrap()
    ));
    assert_eq!(
        attempt.status(&call()).await.unwrap().state,
        RequestState::Cancelled
    );
    let late = attempt
        .prove_phrase(&w.phrases[1], &call())
        .await
        .unwrap_err();
    assert!(
        matches!(late, Error::Status { status: 409, .. }),
        "{late:?}"
    );
}

#[tokio::test]
async fn once_every_guardian_proved_the_request_is_locked_against_a_cancel() {
    let w = world().await;
    let hubs = vec![w.url.clone()];
    let id = w.master.identity_id();
    let attempt = start_recovery(&id, &hubs, start(&w), &call())
        .await
        .unwrap();
    for p in &w.phrases {
        attempt.prove_phrase(p, &call()).await.unwrap();
    }
    let (_, fan) = cancel_recovery(&w.master, attempt.request_hash(), &hubs, None, &call())
        .await
        .unwrap();
    assert!(fan.accepted.is_empty(), "the hub refuses a locked cancel");
    assert_eq!(fan.failed.len(), 1);
    assert_eq!(
        attempt.status(&call()).await.unwrap().state,
        RequestState::Open
    );
}

#[tokio::test]
async fn a_recovery_without_a_policy_or_a_home_hub_does_not_start() {
    let (url, _hub) = spawn().await;
    let master = Identity::create(CreateIdentityOptions::default()).unwrap();
    let id = master.identity_id();
    post_control_chain(&url, &id, &master.control_chain(), &call())
        .await
        .unwrap();
    let e = start_recovery(
        &id,
        std::slice::from_ref(&url),
        StartRecovery {
            device_label: "x".into(),
            ..Default::default()
        },
        &call(),
    )
    .await
    .unwrap_err();
    assert!(matches!(e, Error::Request(_)), "{e:?}");
}

#[test]
fn a_policy_warns_about_what_it_allows() {
    let hub = wavvon_identity::PolicyHub {
        url: "https://hub.example".into(),
        hub_pubkey: "ab".repeat(32),
    };
    let draft = |factors: Vec<wavvon_identity::Factor>, threshold| PolicyDraft {
        threshold,
        wait_seconds: 7 * 86_400,
        home_hubs: vec![hub.clone()],
        factors,
        sequence: None,
        issued_at: None,
    };
    let phrase = |id: &str| phrase_factor(id, &RecoveryPhrase::generate());
    let admin = wavvon_sdk::recovery::admin_factor("a", &hub.hub_pubkey);
    let of = |d: &PolicyDraft| wavvon_sdk::recovery::recovery_policy_warnings(d).join("; ");

    assert!(of(&draft(vec![admin], 1)).contains("hub.example could complete"));
    let lone = of(&draft(vec![phrase("p")], 1));
    assert!(lone.contains("cancel every recovery") && !lone.contains("alone"));
    assert!(of(&draft(vec![phrase("p"), phrase("q"), phrase("r")], 2)).is_empty());
}
