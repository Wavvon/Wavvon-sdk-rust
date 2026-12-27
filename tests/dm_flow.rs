//! Multi-device DMs against an in-process fake hub that keeps device keys
//! (verifying each record), seats a paired device as its account, checks
//! that a v3 envelope covers every live device and answers 409
//! `devices_changed` with the lists when it does not.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use wavvon_identity::{ControlRecord, DeviceIdlePolicy, DeviceKeyRecord, DeviceKeyRetirement};
use wavvon_sdk::device_keys::DeviceEvent;
use wavvon_sdk::retry::RetryPolicy;
use wavvon_sdk::{
    CertOptions, Client, ConnectOptions, CreateIdentityOptions, DmError, Error, Identity,
    ListOptions,
};

#[derive(Clone)]
struct DevRow {
    record: DeviceKeyRecord,
    idle_policy: Option<DeviceIdlePolicy>,
    detached_at: Option<u64>,
    last_seen_at: u64,
}

#[derive(Default)]
struct Hub {
    caps: Vec<&'static str>,
    tokens: Mutex<HashMap<String, (String, String)>>,
    chains: Mutex<HashMap<String, Vec<ControlRecord>>>,
    designations: Mutex<HashMap<String, Value>>,
    devices: Mutex<HashMap<String, Vec<DevRow>>>,
    retirements: Mutex<HashMap<String, Vec<DeviceKeyRetirement>>>,
    members: Mutex<Vec<String>>,
    rows: Mutex<Vec<Value>>,
    posts: Mutex<Vec<Value>>,
    lists_down: AtomicBool,
    answers_lost: AtomicBool,
}

type S = Arc<Hub>;

impl Hub {
    fn list(&self, master: &str) -> Value {
        let rows = self
            .devices
            .lock()
            .unwrap()
            .get(master)
            .cloned()
            .unwrap_or_default();
        json!({
            "control": self.chains.lock().unwrap().get(master),
            "devices": rows.iter().filter(|r| r.detached_at.is_none())
                .map(|r| json!({"record": r.record, "idle_policy": r.idle_policy, "last_seen_at": r.last_seen_at}))
                .collect::<Vec<_>>(),
            "retirements": self.retirements.lock().unwrap().get(master).cloned().unwrap_or_default(),
            "detached": rows.iter().filter(|r| r.detached_at.is_some())
                .map(|r| json!({"record": r.record, "idle_policy": r.idle_policy, "detached_at": r.detached_at}))
                .collect::<Vec<_>>(),
        })
    }

    fn who(&self, h: &HeaderMap) -> Option<(String, String)> {
        let token = h
            .get("authorization")?
            .to_str()
            .ok()?
            .trim_start_matches("Bearer ");
        self.tokens.lock().unwrap().get(token).cloned()
    }
}

async fn info(State(h): State<S>) -> Json<Value> {
    Json(json!({ "public_key": "ab".repeat(32), "capabilities": h.caps, "now": 5_000 }))
}

async fn challenge() -> Json<Value> {
    Json(json!({ "challenge": "07".repeat(32), "scheme": "tagged-v2" }))
}

async fn verify(State(h): State<S>, Json(b): Json<Value>) -> Json<Value> {
    let key = b["public_key"].as_str().unwrap().to_string();
    let canonical = b["subkey_cert"]["identity_id"]
        .as_str()
        .map_or_else(|| key.clone(), str::to_string);
    if let Ok(chain) = serde_json::from_value::<Vec<ControlRecord>>(b["control_chain"].clone()) {
        h.chains
            .lock()
            .unwrap()
            .entry(canonical.clone())
            .or_insert(chain);
    }
    let mut tokens = h.tokens.lock().unwrap();
    let token = format!("tok{}", tokens.len());
    tokens.insert(token.clone(), (canonical.clone(), key));
    Json(json!({ "token": token, "canonical_pubkey": canonical }))
}

async fn designation(State(h): State<S>, Path(id): Path<String>) -> Response {
    match h.designations.lock().unwrap().get(&id).cloned() {
        Some(v) => Json(v).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn put_designation() -> StatusCode {
    StatusCode::OK
}

async fn get_keys(State(h): State<S>, Path(key): Path<String>) -> Response {
    if h.lists_down.load(Ordering::SeqCst) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    if h.chains.lock().unwrap().contains_key(&key) || h.devices.lock().unwrap().contains_key(&key) {
        Json(h.list(&key)).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn put_keys(State(h): State<S>, Json(b): Json<Value>) -> Response {
    let record: DeviceKeyRecord = serde_json::from_value(b["record"].clone()).unwrap();
    let Some(chain) = h
        .chains
        .lock()
        .unwrap()
        .get(&record.identity_id)
        .and_then(|c| wavvon_sdk::control::chain_of(&record.identity_id, c).ok())
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if record.verify(&chain).is_err() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let policy: Option<DeviceIdlePolicy> = serde_json::from_value(b["idle_policy"].clone()).ok();
    let mut all = h.devices.lock().unwrap();
    let rows = all.entry(record.identity_id.clone()).or_default();
    match rows
        .iter_mut()
        .find(|r| r.record.device_id == record.device_id)
    {
        Some(r) if r.detached_at.is_some() => {
            (StatusCode::CONFLICT, "device_detached").into_response()
        }
        Some(r) if r.record.dh_pubkey_hex != record.dh_pubkey_hex => {
            (StatusCode::CONFLICT, "device_key_changed").into_response()
        }
        Some(r) => {
            r.record = record;
            if policy.is_some() {
                r.idle_policy = policy;
            }
            StatusCode::OK.into_response()
        }
        None => {
            rows.push(DevRow {
                record,
                idle_policy: policy,
                detached_at: None,
                last_seen_at: 1,
            });
            StatusCode::OK.into_response()
        }
    }
}

async fn retire(State(h): State<S>, Json(r): Json<DeviceKeyRetirement>) -> StatusCode {
    if let Some(rows) = h.devices.lock().unwrap().get_mut(&r.identity_id) {
        rows.retain(|d| d.record.device_id != r.device_id);
    }
    h.retirements
        .lock()
        .unwrap()
        .entry(r.identity_id.clone())
        .or_default()
        .push(r);
    StatusCode::OK
}

async fn idle(State(h): State<S>, Json(p): Json<DeviceIdlePolicy>) -> StatusCode {
    let mut all = h.devices.lock().unwrap();
    match all
        .get_mut(&p.identity_id)
        .and_then(|rows| rows.iter_mut().find(|r| r.record.device_id == p.device_id))
    {
        Some(r) => {
            r.idle_policy = Some(p);
            StatusCode::OK
        }
        None => StatusCode::NOT_FOUND,
    }
}

async fn seen(
    State(h): State<S>,
    hd: HeaderMap,
    Path((master, id)): Path<(String, String)>,
) -> Response {
    let Some((_, key)) = h.who(&hd) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let mut all = h.devices.lock().unwrap();
    let Some(r) = all
        .get_mut(&master)
        .and_then(|rows| rows.iter_mut().find(|r| r.record.device_id == id))
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if r.record.signer_pubkey != key {
        return StatusCode::FORBIDDEN.into_response();
    }
    if r.detached_at.is_some() {
        return (StatusCode::CONFLICT, "device_detached").into_response();
    }
    r.last_seen_at = 2;
    StatusCode::OK.into_response()
}

async fn create(State(h): State<S>, hd: HeaderMap, Json(b): Json<Value>) -> Json<Value> {
    let (me, _) = h.who(&hd).unwrap();
    *h.members.lock().unwrap() = vec![me, b["members"][0].as_str().unwrap().to_string()];
    Json(json!({ "id": "conv1", "conv_type": "dm", "members": *h.members.lock().unwrap() }))
}

async fn conversation(State(h): State<S>) -> Json<Value> {
    Json(json!({ "id": "conv1", "conv_type": "dm", "members": *h.members.lock().unwrap() }))
}

async fn conversations(State(h): State<S>) -> Json<Value> {
    Json(json!([{ "id": "conv1", "conv_type": "dm", "members": *h.members.lock().unwrap() }]))
}

async fn list_rows(State(h): State<S>) -> Json<Value> {
    Json(Value::Array(h.rows.lock().unwrap().clone()))
}

async fn post_msg(State(h): State<S>, hd: HeaderMap, body: Bytes) -> Response {
    let b: Value = serde_json::from_slice(&body).unwrap();
    h.posts.lock().unwrap().push(b.clone());
    let (me, _) = h.who(&hd).unwrap();
    let env = &b["encrypted_envelope"];
    if !env.is_null() {
        let id = env["message_id"].as_str().unwrap();
        let stored = h
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
            .cloned();
        if let Some(row) = stored {
            return if row["sender"] == me {
                (StatusCode::CREATED, Json(row)).into_response()
            } else {
                (StatusCode::CONFLICT, "id_taken").into_response()
            };
        }
        let mut masters: Vec<String> = Vec::new();
        if let Some(m) = env["signer_cert"]["identity_id"].as_str() {
            masters.push(m.to_string());
        }
        for m in h.members.lock().unwrap().iter().filter(|m| **m != me) {
            if h.devices.lock().unwrap().contains_key(m) {
                masters.push(m.clone());
            }
        }
        let mut out = serde_json::Map::new();
        let mut missing = false;
        let left_out: Vec<Value> = b["left_out_devices"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let slotted = |id: &Value| {
            env["slots"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["device_id"] == *id)
        };
        let mut live: Vec<Value> = Vec::new();
        for m in masters {
            let l = h.list(&m);
            for d in l["devices"].as_array().unwrap() {
                let id = &d["record"]["device_id"];
                live.push(id.clone());
                if *id != env["sender_device_id"] && !slotted(id) && !left_out.contains(id) {
                    missing = true;
                }
            }
            out.insert(m, l);
        }
        if left_out.iter().any(|id| !live.contains(id) || slotted(id)) {
            return (StatusCode::BAD_REQUEST, "left_out_devices").into_response();
        }
        if missing {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "error": "devices_changed", "masters": out })),
            )
                .into_response();
        }
    }
    let mut rows = h.rows.lock().unwrap();
    let id = env["message_id"]
        .as_str()
        .map_or_else(|| format!("p{}", rows.len() + 1), str::to_string);
    let created_at = 100 + rows.len() as i64;
    let mut row = json!({
        "id": id, "conversation_id": "conv1", "sender": me, "content": b["content"],
        "created_at": created_at, "attachments": [],
    });
    if !env.is_null() {
        row["is_encrypted"] = json!(true);
        row["encrypted_envelope"] = env.clone();
    }
    rows.push(row);
    if h.answers_lost.load(Ordering::SeqCst) {
        return StatusCode::BAD_GATEWAY.into_response();
    }
    (
        StatusCode::CREATED,
        Json(json!({ "id": id, "created_at": created_at })),
    )
        .into_response()
}

const CAPS: [&str; 2] = ["dms.devices", "voice.devicekeys"];

async fn spawn(caps: Vec<&'static str>) -> (String, S) {
    let hub = Arc::new(Hub {
        caps,
        ..Default::default()
    });
    let app = Router::new()
        .route("/info", get(info))
        .route("/auth/challenge", post(challenge))
        .route("/auth/verify", post(verify))
        .route(
            "/identity/{pk}/designation",
            get(designation).post(put_designation),
        )
        .route("/identity/{pk}/device-keys", get(get_keys).put(put_keys))
        .route("/identity/{pk}/device-keys/{id}/retire", post(retire))
        .route("/identity/{pk}/device-keys/{id}/idle-policy", put(idle))
        .route("/identity/{pk}/device-keys/{id}/seen", post(seen))
        .route("/conversations", get(conversations).post(create))
        .route("/conversations/{id}", get(conversation))
        .route(
            "/conversations/{id}/messages",
            get(list_rows).post(post_msg),
        )
        .with_state(hub.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, hub)
}

fn fast() -> ConnectOptions {
    ConnectOptions {
        retry: RetryPolicy {
            max_attempts: 2,
            base: Duration::from_millis(5),
            cap: Duration::from_millis(10),
        },
        ..Default::default()
    }
}

fn pk(seed: u8) -> String {
    hex::encode(
        SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes(),
    )
}

/// A new identity whose home hub is `url`, its designation held by the hub.
fn new_identity(url: &str, hub: &Hub) -> Identity {
    let id = Identity::create(CreateIdentityOptions {
        device_label: "laptop".into(),
        ..Default::default()
    })
    .unwrap();
    let list = id
        .sign_home_hub_list(vec![url.to_string()], 1, Some(2))
        .unwrap();
    hub.designations
        .lock()
        .unwrap()
        .insert(id.identity_id(), serde_json::to_value(list).unwrap());
    id
}

/// A second device of `master`'s identity: its own subkey under a cert the
/// master signed.
fn linked(master: &Identity, subkey_seed: u8) -> Identity {
    let cert = master
        .issue_cert(
            &pk(subkey_seed),
            "phone",
            CertOptions {
                issued_at: Some(3),
                ..Default::default()
            },
        )
        .unwrap();
    Identity::from_pairing(
        [subkey_seed; 32],
        cert,
        &master.control_chain(),
        "phone",
        None,
    )
    .unwrap()
}

async fn started(url: &str, id: Identity) -> Client {
    let c = Client::connect(url, id, fast()).await.unwrap();
    c.devices().start().await.unwrap();
    c
}

struct World {
    url: String,
    hub: S,
    alice: Client,
    bob: Client,
    alice_id: Identity,
    bob_id: Identity,
}

async fn setup() -> World {
    let (url, hub) = spawn(CAPS.to_vec()).await;
    let alice_id = new_identity(&url, &hub);
    let bob_id = new_identity(&url, &hub);
    let alice = started(&url, alice_id.clone()).await;
    let bob = started(&url, bob_id.clone()).await;
    alice
        .dms()
        .create_conversation(&bob_id.identity_id())
        .await
        .unwrap();
    World {
        url,
        hub,
        alice,
        bob,
        alice_id,
        bob_id,
    }
}

async fn texts(c: &Client) -> Vec<Option<String>> {
    c.dms()
        .messages("conv1", &Default::default())
        .await
        .unwrap()
        .into_iter()
        .map(|m| m.content.ok().map(|p| p.content))
        .collect()
}

fn s(v: &[&str]) -> Vec<Option<String>> {
    v.iter().map(|x| Some(x.to_string())).collect()
}

#[tokio::test]
async fn messages_round_trip_out_of_order_and_across_a_ratchet_step() {
    let w = setup().await;
    let (hub, alice, bob) = (&w.hub, &w.alice, &w.bob);
    alice.dms().send_text("conv1", "one").await.unwrap();
    alice.dms().send_text("conv1", "two").await.unwrap();
    hub.rows.lock().unwrap().reverse();
    assert_eq!(texts(bob).await, s(&["two", "one"]));
    bob.dms().send_text("conv1", "reply").await.unwrap();
    alice.dms().send_text("conv1", "again").await.unwrap();
    assert_eq!(texts(alice).await, s(&["two", "one", "reply", "again"]));
    assert_eq!(texts(bob).await, s(&["two", "one", "reply", "again"]));
    let env = &hub.rows.lock().unwrap()[0]["encrypted_envelope"];
    assert_eq!(env["v"], 3);
    assert_eq!(env["slots"].as_array().unwrap().len(), 1);
    assert_eq!(env["signer_cert"]["identity_id"], w.alice_id.identity_id());
}

#[tokio::test]
async fn a_message_sent_again_under_its_id_is_stored_once() {
    let w = setup().await;
    let id = "7f0c6a52-6d0e-4c0f-9d53-1f1f0a3c2b11";
    let one = wavvon_sdk::DmPlaintext::text("one");
    let dms = w.alice.dms();
    let first = dms.send_with_id("conv1", id, &one).await.unwrap();
    let again = dms.send_with_id("conv1", id, &one).await.unwrap();
    assert_eq!((first.id.as_str(), again.id.as_str()), (id, id));
    assert_eq!(w.hub.rows.lock().unwrap().len(), 1);
    assert_eq!(texts(&w.bob).await, s(&["one"]));
    dms.send_text("conv1", "two").await.unwrap();
    assert_eq!(texts(&w.bob).await, s(&["one", "two"]));
    // Somebody else's id is refused, never swapped for a new one.
    let taken = w.bob.dms().send_with_id("conv1", id, &one).await;
    assert!(taken.is_err());
    assert_eq!(w.hub.rows.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn a_message_whose_answer_was_lost_is_still_readable_by_the_one_who_sent_it() {
    let w = setup().await;
    w.hub.answers_lost.store(true, Ordering::SeqCst);
    let sent = w.alice.dms().send_text("conv1", "did it go?").await;
    assert!(sent.is_err());
    w.hub.answers_lost.store(false, Ordering::SeqCst);
    let theirs = w.bob.dms().send_text("conv1", "from bob").await.unwrap();
    // An id that belongs to somebody else's message does not show ours there.
    let mine = wavvon_sdk::DmPlaintext::text("mine");
    let taken = w.alice.dms().send_with_id("conv1", &theirs.id, &mine).await;
    assert!(taken.is_err());
    assert_eq!(texts(&w.alice).await, s(&["did it go?", "from bob"]));
}

/// An app opens a conversation while it counts what is unread: both reads need
/// the same message key, which is good for one.
#[tokio::test]
async fn a_message_read_twice_at_the_same_moment_opens_both_times() {
    let w = setup().await;
    w.alice.dms().send_text("conv1", "one").await.unwrap();
    w.alice.dms().send_text("conv1", "two").await.unwrap();
    let (a, b, c) = tokio::join!(texts(&w.bob), texts(&w.bob), texts(&w.bob));
    for read in [a, b, c] {
        assert_eq!(read, s(&["one", "two"]));
    }
}

#[tokio::test]
async fn every_device_of_both_users_reads_and_writes() {
    let w = setup().await;
    let (hub, alice, bob) = (&w.hub, &w.alice, &w.bob);
    let mut events = alice.devices().subscribe();
    alice.dms().send_text("conv1", "first").await.unwrap();
    let phone = started(&w.url, linked(&w.alice_id, 3)).await;
    let bob_phone = started(&w.url, linked(&w.bob_id, 4)).await;
    alice.devices().invalidate(&w.alice_id.identity_id());
    alice.devices().invalidate(&w.bob_id.identity_id());

    alice.dms().send_text("conv1", "laptop").await.unwrap();
    bob.dms().send_text("conv1", "bob").await.unwrap();
    phone.dms().send_text("conv1", "phone").await.unwrap();
    bob_phone
        .dms()
        .send_text("conv1", "bob phone")
        .await
        .unwrap();
    let all = ["laptop", "bob", "phone", "bob phone"];
    for c in [alice, bob] {
        let mut want = s(&["first"]);
        want.extend(s(&all));
        assert_eq!(texts(c).await, want);
    }
    for c in [&phone, &bob_phone] {
        let mut want = vec![None];
        want.extend(s(&all));
        assert_eq!(texts(c).await, want);
        let first = c
            .dms()
            .messages("conv1", &Default::default())
            .await
            .unwrap()
            .remove(0);
        assert!(matches!(
            first.content,
            Err(Error::Dm(DmError::NotForThisDevice))
        ));
    }
    assert_eq!(
        hub.rows.lock().unwrap()[1]["encrypted_envelope"]["slots"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    let mut added = (false, false);
    while let Ok(e) = events.try_recv() {
        if let DeviceEvent::DeviceAdded { own, .. } = e {
            if own {
                added.0 = true;
            } else {
                added.1 = true;
            }
        }
    }
    assert_eq!(added, (true, true));
}

#[tokio::test]
async fn devices_changed_refreshes_and_seals_again() {
    let w = setup().await;
    w.alice.dms().send_text("conv1", "before").await.unwrap();
    let bob_phone = started(&w.url, linked(&w.bob_id, 4)).await;
    let sent = w.alice.dms().send_text("conv1", "after").await.unwrap();
    assert_eq!(sent.devices, 2);
    let tries = w
        .hub
        .posts
        .lock()
        .unwrap()
        .iter()
        .filter(|p| p["encrypted_envelope"]["message_id"] == sent.id.as_str())
        .count();
    assert_eq!(tries, 2);
    assert_eq!(texts(&bob_phone).await, vec![None, Some("after".into())]);
    assert_eq!(texts(&w.bob).await, s(&["before", "after"]));
}

#[tokio::test]
async fn history_from_pairing_renders_what_was_sealed_before_the_device() {
    let w = setup().await;
    w.bob.dms().send_text("conv1", "old news").await.unwrap();
    let phone = started(&w.url, linked(&w.alice_id, 3)).await;
    assert_eq!(texts(&phone).await, vec![None]);
    let history = w.alice.dms().export_history(None).await.unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].content, "old news");
    assert_eq!(phone.dms().import_history(&history).unwrap(), 1);
    assert_eq!(texts(&phone).await, s(&["old news"]));
}

#[tokio::test]
async fn both_devices_starting_at_once_keep_reading_each_other() {
    let w = setup().await;
    let (alice, bob) = (&w.alice, &w.bob);
    alice.dms().send_text("conv1", "a1").await.unwrap();
    bob.dms().send_text("conv1", "b1").await.unwrap();
    assert_eq!(texts(alice).await, s(&["a1", "b1"]));
    assert_eq!(texts(bob).await, s(&["a1", "b1"]));
    alice.dms().send_text("conv1", "a2").await.unwrap();
    bob.dms().send_text("conv1", "b2").await.unwrap();
    alice.dms().send_text("conv1", "a3").await.unwrap();
    let all = s(&["a1", "b1", "a2", "b2", "a3"]);
    assert_eq!(texts(bob).await, all);
    assert_eq!(texts(alice).await, all);
}

#[tokio::test]
async fn no_device_and_no_answer_both_refuse_and_post_nothing() {
    let (url, hub) = spawn(CAPS.to_vec()).await;
    let alice_id = new_identity(&url, &hub);
    let alice = started(&url, alice_id.clone()).await;
    let stranger = Identity::create(CreateIdentityOptions::default()).unwrap();
    alice
        .dms()
        .create_conversation(&stranger.identity_id())
        .await
        .unwrap();
    let e = alice.dms().send_text("conv1", "secret").await.unwrap_err();
    assert!(matches!(e, Error::RecipientHasNoDevices { .. }), "{e:?}");

    let _bob = started(&url, new_identity(&url, &hub)).await;
    hub.lists_down.store(true, Ordering::SeqCst);
    alice.devices().invalidate(&alice_id.identity_id());
    let e = alice.dms().send_text("conv1", "secret").await.unwrap_err();
    assert!(matches!(e, Error::Transient { .. }), "{e:?}");
    assert!(hub.posts.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_device_cannot_start_without_a_home_hub_and_none_is_chosen_for_it() {
    let (url, hub) = spawn(CAPS.to_vec()).await;
    let id = Identity::create(CreateIdentityOptions::default()).unwrap();
    let c = Client::connect(&url, id, fast()).await.unwrap();
    let e = c.devices().start().await.unwrap_err();
    assert!(matches!(e, Error::NoHomeHub), "{e:?}");
    assert!(hub.devices.lock().unwrap().is_empty());
    assert!(hub.designations.lock().unwrap().is_empty());
}

/// Replaces `who`'s record on the hub with one carrying another DM key.
fn swap_dh_key(hub: &Hub, who: &Identity, device_of: &Identity, only_signer: bool) -> String {
    let mut all = hub.devices.lock().unwrap();
    let rows = all.get_mut(&who.identity_id()).unwrap();
    let row = rows
        .iter_mut()
        .find(|d| !only_signer || d.record.signer_pubkey == device_of.public_key_hex())
        .unwrap();
    let r = row.record.clone();
    row.record = wavvon_sdk::device_keys::build_device_key_record(
        device_of,
        r.signer_cert.clone(),
        &r.device_id,
        &"11".repeat(32),
        &r.label,
        r.issued_at,
    );
    r.device_id
}

#[tokio::test]
async fn a_known_device_with_another_key_is_left_out_until_accepted() {
    let w = setup().await;
    let alice = &w.alice;
    let mut events = alice.devices().subscribe();
    alice.dms().send_text("conv1", "hello").await.unwrap();
    let bob_identity = w.bob_id.identity_id();
    let device_id = swap_dh_key(&w.hub, &w.bob_id, &w.bob_id, false);
    alice.devices().invalidate(&bob_identity);
    let e = alice.dms().send_text("conv1", "x").await.unwrap_err();
    assert!(matches!(e, Error::RecipientHasNoDevices { .. }), "{e:?}");
    let mut changed = false;
    while let Ok(e) = events.try_recv() {
        if let DeviceEvent::DeviceKeyChanged { device_id: d, .. } = e {
            changed = d == device_id;
        }
    }
    assert!(changed);
    alice
        .dms()
        .accept_device_key(&bob_identity, &device_id)
        .unwrap();
    assert_eq!(
        alice.dms().send_text("conv1", "y").await.unwrap().devices,
        1
    );
}

#[tokio::test]
async fn a_blocked_device_of_two_is_named_and_the_other_still_reads() {
    let w = setup().await;
    let bob_phone = started(&w.url, linked(&w.bob_id, 4)).await;
    w.alice.dms().send_text("conv1", "hello").await.unwrap();
    let bob_identity = w.bob_id.identity_id();
    let blocked = swap_dh_key(&w.hub, &w.bob_id, &w.bob_id, true);
    w.alice.devices().invalidate(&bob_identity);
    let sent = w
        .alice
        .dms()
        .send_text("conv1", "to the phone")
        .await
        .unwrap();
    assert_eq!(sent.devices, 1);
    let last = w.hub.posts.lock().unwrap().last().unwrap().clone();
    assert_eq!(last["left_out_devices"], json!([blocked]));
    assert!(!last["encrypted_envelope"]["slots"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["device_id"] == blocked));
    assert_eq!(texts(&bob_phone).await, s(&["hello", "to the phone"]));
}

#[tokio::test]
async fn a_transfer_moves_the_pin_and_two_transfers_block_the_conversation_until_accepted() {
    let w = setup().await;
    let (alice, hub) = (&w.alice, &w.hub);
    let bob_identity = w.bob_id.identity_id();
    alice.dms().send_text("conv1", "hello").await.unwrap();

    let d1 = linked(&w.bob_id, 5);
    let d2 = linked(&w.bob_id, 6);
    let transfer = |d: &Identity| {
        let candidate = d.offer_controller_candidate().unwrap();
        let record = w
            .bob_id
            .sign_transfer(&candidate, &[], &[], Some(10))
            .unwrap();
        let mut chain = w.bob_id.control_chain();
        chain.push(record);
        chain
    };
    let (chain_a, chain_b) = (transfer(&d1), transfer(&d2));

    let mut events = alice.devices().subscribe();
    hub.chains
        .lock()
        .unwrap()
        .insert(bob_identity.clone(), chain_a);
    alice.devices().invalidate(&bob_identity);
    alice
        .dms()
        .send_text("conv1", "after a transfer")
        .await
        .unwrap();
    let mut moved = false;
    while let Ok(e) = events.try_recv() {
        if let DeviceEvent::IdentityChanged {
            own: false,
            sequence: 1,
            ..
        } = e
        {
            moved = true;
        }
    }
    assert!(moved);

    hub.chains
        .lock()
        .unwrap()
        .insert(bob_identity.clone(), chain_b);
    alice.devices().invalidate(&bob_identity);
    let e = alice.dms().send_text("conv1", "x").await.unwrap_err();
    assert!(matches!(e, Error::IdentityConflict { .. }), "{e:?}");
    let c = alice.dms().conversation("conv1").await.unwrap();
    assert!(alice.dms().peer_identity_conflict(&c).await.is_some());
    alice
        .dms()
        .accept_identity_head(&bob_identity)
        .await
        .unwrap();
    alice.dms().send_text("conv1", "y").await.unwrap();
    assert_eq!(hub.rows.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn a_chain_below_the_pin_is_refused_and_flagged_behind() {
    let w = setup().await;
    let (alice, hub) = (&w.alice, &w.hub);
    let bob_identity = w.bob_id.identity_id();
    let genesis = w.bob_id.control_chain();
    let d1 = linked(&w.bob_id, 5);
    let candidate = d1.offer_controller_candidate().unwrap();
    let record = w
        .bob_id
        .sign_transfer(&candidate, &[], &[], Some(10))
        .unwrap();
    let mut advanced = genesis.clone();
    advanced.push(record);
    hub.chains
        .lock()
        .unwrap()
        .insert(bob_identity.clone(), advanced);
    alice.devices().invalidate(&bob_identity);
    alice
        .dms()
        .send_text("conv1", "pins the transfer")
        .await
        .unwrap();

    let mut events = alice.devices().subscribe();
    hub.chains
        .lock()
        .unwrap()
        .insert(bob_identity.clone(), genesis);
    alice.devices().invalidate(&bob_identity);
    let list = alice
        .devices()
        .list(&bob_identity, &ListOptions::fresh())
        .await
        .unwrap();
    assert_eq!(list.chain.sequence(), 1, "the pinned chain is kept");
    let mut behind = false;
    while let Ok(e) = events.try_recv() {
        if matches!(
            e,
            DeviceEvent::ControlBehind {
                served_sequence: 0,
                ..
            }
        ) {
            behind = true;
        }
    }
    assert!(behind);
}

#[tokio::test]
async fn an_envelope_its_sender_did_not_sign_is_that_messages_error() {
    let w = setup().await;
    w.alice.dms().send_text("conv1", "hello").await.unwrap();
    {
        let mut rows = w.hub.rows.lock().unwrap();
        let ct = rows[0]["encrypted_envelope"]["body_ct_hex"]
            .as_str()
            .unwrap()
            .to_string();
        rows[0]["encrypted_envelope"]["body_ct_hex"] = json!(format!("00{}", &ct[2..]));
    }
    let m = w
        .bob
        .dms()
        .messages("conv1", &Default::default())
        .await
        .unwrap();
    assert!(matches!(
        m[0].content,
        Err(Error::Dm(DmError::NotSignedBySender))
    ));
}

#[tokio::test]
async fn a_cert_of_another_identity_is_not_the_senders() {
    let w = setup().await;
    w.alice.dms().send_text("conv1", "hello").await.unwrap();
    {
        let mut rows = w.hub.rows.lock().unwrap();
        rows[0]["encrypted_envelope"]["signer_cert"]["identity_id"] = json!("ee".repeat(32));
    }
    let m = w
        .bob
        .dms()
        .messages("conv1", &Default::default())
        .await
        .unwrap();
    assert!(matches!(
        m[0].content,
        Err(Error::Dm(DmError::NotSignedBySender))
    ));
}

#[tokio::test]
async fn plaintext_is_explicit_and_signed() {
    let (url, hub) = spawn(vec!["dms.plaintext.v2"]).await;
    let alice = Client::connect(&url, Identity::from_seed([1; 32]), fast())
        .await
        .unwrap();
    alice.dms().create_conversation(&pk(2)).await.unwrap();
    alice.dms().send_plaintext("conv1", "hi").await.unwrap();
    let body = hub.posts.lock().unwrap()[0].clone();
    // The hub's clock, not this device's.
    assert_eq!(body["created_at"], 5_000);
    let want = wavvon_identity::federated_plaintext_dm_v2_signing_bytes(
        "conv1",
        "dm",
        "hi",
        body["message_id"].as_str().unwrap(),
        body["created_at"].as_u64().unwrap(),
        &[pk(1), pk(2)],
    );
    let sig = hex::decode(body["plaintext_signature"].as_str().unwrap()).unwrap();
    wavvon_identity::verify_signature(&pk(1), &want, &sig).unwrap();
}

#[tokio::test]
async fn the_master_signs_the_default_idle_limit_of_a_new_device_and_changes_it() {
    let w = setup().await;
    let phone = started(&w.url, linked(&w.alice_id, 3)).await;
    let phone_id = phone.devices().own_key().unwrap().device_id;
    let alice_identity = w.alice_id.identity_id();
    let row = |h: &Hub, id: &str| {
        h.devices.lock().unwrap()[&alice_identity]
            .iter()
            .find(|r| r.record.device_id == id)
            .cloned()
            .unwrap()
    };
    let devices = w.alice.devices();
    devices
        .list(&alice_identity, &ListOptions::fresh())
        .await
        .unwrap();
    assert!(
        row(&w.hub, &phone_id).idle_policy.is_none(),
        "reading the list signs no idle limit"
    );
    assert_eq!(row(&w.hub, &phone_id).last_seen_at, 2);
    assert_eq!(devices.idle_days(Some(&phone_id)).await.unwrap(), 0);
    devices.set_idle_days(&phone_id, 90).await.unwrap();
    assert_eq!(devices.idle_days(Some(&phone_id)).await.unwrap(), 90);
    devices.set_idle_days(&phone_id, 30).await.unwrap();
    let p = row(&w.hub, &phone_id).idle_policy.unwrap();
    assert_eq!((p.max_idle_days, p.sequence), (30, 2));
    assert_eq!(devices.idle_days(Some(&phone_id)).await.unwrap(), 30);
    let laptop = devices.own_key().unwrap().device_id;
    assert!(
        devices.set_idle_days(&laptop, 30).await.is_err(),
        "the master device is exempt"
    );
    let e = phone
        .devices()
        .set_idle_days(&phone_id, 7)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::NotMaster(_)), "{e:?}");
}

#[tokio::test]
async fn a_detached_device_is_told_and_gives_itself_up_only_when_asked() {
    let w = setup().await;
    let alice = &w.alice;
    let identity = w.alice_id.identity_id();
    let before = alice.devices().own_key().unwrap();
    let detach = |id: &str| {
        for r in w.hub.devices.lock().unwrap().get_mut(&identity).unwrap() {
            if r.record.device_id == id {
                r.detached_at = Some(5);
            }
        }
    };
    detach(&before.device_id);
    let e = alice.devices().seen().await.unwrap_err();
    assert!(
        matches!(
            e,
            Error::DeviceDetached {
                must_relink: false,
                ..
            }
        ),
        "{e:?}"
    );
    assert_eq!(
        alice.devices().own_key().unwrap().device_id,
        before.device_id,
        "the key stays until the program retires it"
    );
    alice.devices().retire(None).await.unwrap();
    alice.devices().ensure_published().await.unwrap();
    assert_ne!(
        alice.devices().own_key().unwrap().device_id,
        before.device_id
    );

    let phone = started(&w.url, linked(&w.alice_id, 3)).await;
    let phone_id = phone.devices().own_key().unwrap().device_id;
    detach(&phone_id);
    alice
        .devices()
        .list(&identity, &ListOptions::fresh())
        .await
        .unwrap();
    let e = phone.devices().seen().await.unwrap_err();
    assert!(
        matches!(
            e,
            Error::DeviceDetached {
                must_relink: true,
                ..
            }
        ),
        "{e:?}"
    );
    assert_eq!(phone.devices().own_key().unwrap().device_id, phone_id);
    assert!(
        !w.hub
            .retirements
            .lock()
            .unwrap()
            .get(&identity)
            .is_some_and(|r| r.iter().any(|x| x.device_id == phone_id)),
        "nobody retired the phone on their own"
    );
}

#[tokio::test]
async fn the_master_retires_another_device_and_a_linked_device_cannot() {
    let w = setup().await;
    let phone = started(&w.url, linked(&w.alice_id, 3)).await;
    let phone_id = phone.devices().own_key().unwrap().device_id;
    w.alice.devices().retire(Some(&phone_id)).await.unwrap();
    let list = w
        .alice
        .devices()
        .list(&w.alice_id.identity_id(), &ListOptions::fresh())
        .await
        .unwrap();
    assert!(!list.devices.iter().any(|d| d.record.device_id == phone_id));
    assert!(list.retired.contains(&phone_id));
    let laptop = w.alice.devices().own_key().unwrap().device_id;
    assert!(phone.devices().retire(Some(&laptop)).await.is_err());
}

#[tokio::test]
async fn a_device_that_retired_itself_is_retired_for_the_master_that_had_seen_it() {
    let w = setup().await;
    let phone = started(&w.url, linked(&w.alice_id, 3)).await;
    let phone_id = phone.devices().own_key().unwrap().device_id;
    let id = w.alice_id.identity_id();
    w.alice
        .devices()
        .list(&id, &ListOptions::fresh())
        .await
        .unwrap();
    phone.devices().retire(None).await.unwrap();
    let list = w
        .alice
        .devices()
        .list(&id, &ListOptions::fresh())
        .await
        .unwrap();
    assert!(!list.devices.iter().any(|d| d.record.device_id == phone_id));
    assert!(list.retired.contains(&phone_id));
}

#[tokio::test]
async fn an_empty_list_is_not_kept() {
    let (url, hub) = spawn(CAPS.to_vec()).await;
    let alice = started(&url, new_identity(&url, &hub)).await;
    let bob_id = new_identity(&url, &hub);
    let id = bob_id.identity_id();
    let chain = bob_id.control_chain();
    hub.chains.lock().unwrap().insert(id.clone(), chain);
    let read = || async {
        let list = alice.devices().list(&id, &ListOptions::default()).await;
        list.unwrap().devices.len()
    };
    assert_eq!(read().await, 0);
    let _bob = started(&url, bob_id).await;
    assert_eq!(read().await, 1);
}

#[tokio::test]
async fn dm_devices_changed_reads_the_list_again() {
    let w = setup().await;
    w.alice.dms().send_text("conv1", "hi").await.unwrap();
    let mut events = w.alice.devices().subscribe();
    let _bob_phone = started(&w.url, linked(&w.bob_id, 4)).await;
    w.alice
        .devices()
        .handle_event(&wavvon_sdk::Event::DmDevicesChanged {
            master: w.bob_id.identity_id(),
        })
        .await;
    let mut seen = (false, false);
    while let Ok(e) = events.try_recv() {
        match e {
            DeviceEvent::DevicesChanged { .. } => seen.0 = true,
            DeviceEvent::DeviceAdded { own: false, .. } => seen.1 = true,
            _ => {}
        }
    }
    assert_eq!(seen, (true, true));
}
