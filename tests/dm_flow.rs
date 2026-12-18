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
use wavvon_identity::{DeviceIdlePolicy, DeviceKeyRecord, DeviceKeyRetirement};
use wavvon_sdk::auth::SubkeyCert;
use wavvon_sdk::device_keys::DeviceEvent;
use wavvon_sdk::identity_wire::{build_subkey_cert, SubkeyCertSpec};
use wavvon_sdk::master::master_seed_from_entropy;
use wavvon_sdk::retry::RetryPolicy;
use wavvon_sdk::store::{MemoryStore, StateStore};
use wavvon_sdk::{Client, ConnectOptions, DmError, Error, Identity, ListOptions};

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
    accounts: Mutex<HashMap<String, String>>,
    certs: Mutex<HashMap<String, SubkeyCert>>,
    devices: Mutex<HashMap<String, Vec<DevRow>>>,
    retirements: Mutex<HashMap<String, Vec<DeviceKeyRetirement>>>,
    members: Mutex<Vec<String>>,
    rows: Mutex<Vec<Value>>,
    posts: Mutex<Vec<Value>>,
    lists_down: AtomicBool,
}

type S = Arc<Hub>;

impl Hub {
    fn master_of(&self, key: &str) -> Option<String> {
        if self.devices.lock().unwrap().contains_key(key) {
            return Some(key.to_string());
        }
        self.certs
            .lock()
            .unwrap()
            .get(key)
            .map(|c| c.master_pubkey.clone())
    }

    fn list(&self, master: &str) -> Value {
        let rows = self
            .devices
            .lock()
            .unwrap()
            .get(master)
            .cloned()
            .unwrap_or_default();
        json!({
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
    Json(json!({ "public_key": "ab".repeat(32), "capabilities": h.caps }))
}

async fn challenge() -> Json<Value> {
    Json(json!({ "challenge": "07".repeat(32), "scheme": "tagged-v2" }))
}

async fn verify(State(h): State<S>, Json(b): Json<Value>) -> Json<Value> {
    let key = b["public_key"].as_str().unwrap().to_string();
    let canonical = b["subkey_cert"]["master_pubkey"]
        .as_str()
        .and_then(|m| h.accounts.lock().unwrap().get(m).cloned())
        .unwrap_or_else(|| key.clone());
    let mut tokens = h.tokens.lock().unwrap();
    let token = format!("tok{}", tokens.len());
    tokens.insert(token.clone(), (canonical.clone(), key));
    Json(json!({ "token": token, "canonical_pubkey": canonical }))
}

async fn designation() -> StatusCode {
    StatusCode::NOT_FOUND
}

async fn put_designation() -> StatusCode {
    StatusCode::OK
}

async fn post_cert(State(h): State<S>, hd: HeaderMap, Json(c): Json<SubkeyCert>) -> StatusCode {
    let Some((canonical, _)) = h.who(&hd) else {
        return StatusCode::UNAUTHORIZED;
    };
    h.accounts
        .lock()
        .unwrap()
        .entry(c.master_pubkey.clone())
        .or_insert(canonical);
    h.certs.lock().unwrap().insert(c.subkey_pubkey.clone(), c);
    StatusCode::OK
}

async fn get_keys(State(h): State<S>, Path(key): Path<String>) -> Response {
    if h.lists_down.load(Ordering::SeqCst) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    match h.master_of(&key) {
        Some(m) => Json(h.list(&m)).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn put_keys(State(h): State<S>, Json(b): Json<Value>) -> Response {
    let record: DeviceKeyRecord = serde_json::from_value(b["record"].clone()).unwrap();
    if record.verify().is_err() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let policy: Option<DeviceIdlePolicy> = serde_json::from_value(b["idle_policy"].clone()).ok();
    let mut all = h.devices.lock().unwrap();
    let rows = all.entry(record.master_pubkey.clone()).or_default();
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
    if let Some(rows) = h.devices.lock().unwrap().get_mut(&r.master_pubkey) {
        rows.retain(|d| d.record.device_id != r.device_id);
    }
    h.retirements
        .lock()
        .unwrap()
        .entry(r.master_pubkey.clone())
        .or_default()
        .push(r);
    StatusCode::OK
}

async fn idle(State(h): State<S>, Json(p): Json<DeviceIdlePolicy>) -> StatusCode {
    let mut all = h.devices.lock().unwrap();
    match all
        .get_mut(&p.master_pubkey)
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
        if h.rows.lock().unwrap().iter().any(|r| r["id"] == id) {
            return (StatusCode::CONFLICT, "message_id_taken").into_response();
        }
        let mut masters: Vec<String> = Vec::new();
        if let Some(m) = env["signer_cert"]["master_pubkey"].as_str() {
            masters.push(m.to_string());
        }
        for m in h.members.lock().unwrap().iter().filter(|m| **m != me) {
            if let Some(master) = h.master_of(m) {
                masters.push(master);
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
        .route("/identity/{pk}/devices", post(post_cert))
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

fn master_of(seed: u8) -> String {
    wavvon_sdk::master::public_key_of(&master_seed_from_entropy(&[seed; 32]).unwrap())
}

/// A device paired to the account behind entropy `seed`.
fn paired(seed: u8, subkey_seed: u8) -> Identity {
    let cert = build_subkey_cert(
        &master_seed_from_entropy(&[seed; 32]).unwrap(),
        SubkeyCertSpec {
            subkey_pubkey: pk(subkey_seed),
            device_label: "phone".into(),
            issued_at: 1,
            not_after: None,
            fallback_hubs: vec![],
        },
    );
    Identity::device([subkey_seed; 32], cert).unwrap()
}

async fn started(url: &str, id: Identity) -> Client {
    let c = Client::connect(url, id, fast()).await.unwrap();
    c.devices().start().await.unwrap();
    c
}

async fn setup() -> (String, S, Client, Client) {
    let (url, hub) = spawn(CAPS.to_vec()).await;
    let alice = started(&url, Identity::from_seed([1; 32])).await;
    let bob = started(&url, Identity::from_seed([2; 32])).await;
    alice.dms().create_conversation(&pk(2)).await.unwrap();
    (url, hub, alice, bob)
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
    let (_url, hub, alice, bob) = setup().await;
    alice.dms().send_text("conv1", "one").await.unwrap();
    alice.dms().send_text("conv1", "two").await.unwrap();
    hub.rows.lock().unwrap().reverse();
    assert_eq!(texts(&bob).await, s(&["two", "one"]));
    bob.dms().send_text("conv1", "reply").await.unwrap();
    alice.dms().send_text("conv1", "again").await.unwrap();
    assert_eq!(texts(&alice).await, s(&["two", "one", "reply", "again"]));
    assert_eq!(texts(&bob).await, s(&["two", "one", "reply", "again"]));
    let env = &hub.rows.lock().unwrap()[0]["encrypted_envelope"];
    assert_eq!(env["v"], 3);
    assert_eq!(env["slots"].as_array().unwrap().len(), 1);
    assert_eq!(env["signer_cert"]["master_pubkey"], master_of(1));
}

#[tokio::test]
async fn every_device_of_both_users_reads_and_writes() {
    let (url, hub, alice, bob) = setup().await;
    let mut events = alice.devices().subscribe();
    alice.dms().send_text("conv1", "first").await.unwrap();
    let phone = started(&url, paired(1, 3)).await;
    let bob_phone = started(&url, paired(2, 4)).await;
    alice.devices().invalidate(&master_of(1));
    alice.devices().invalidate(&master_of(2));

    alice.dms().send_text("conv1", "laptop").await.unwrap();
    bob.dms().send_text("conv1", "bob").await.unwrap();
    phone.dms().send_text("conv1", "phone").await.unwrap();
    bob_phone
        .dms()
        .send_text("conv1", "bob phone")
        .await
        .unwrap();
    let all = ["laptop", "bob", "phone", "bob phone"];
    for c in [&alice, &bob] {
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
    // Laptop to its peer's two devices and its own phone.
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
    let (url, hub, alice, bob) = setup().await;
    alice.dms().send_text("conv1", "before").await.unwrap();
    let bob_phone = started(&url, paired(2, 4)).await;
    let sent = alice.dms().send_text("conv1", "after").await.unwrap();
    assert_eq!(sent.devices, 2);
    let tries = hub
        .posts
        .lock()
        .unwrap()
        .iter()
        .filter(|p| p["encrypted_envelope"]["message_id"] == sent.id.as_str())
        .count();
    assert_eq!(tries, 2);
    assert_eq!(texts(&bob_phone).await, vec![None, Some("after".into())]);
    assert_eq!(texts(&bob).await, s(&["before", "after"]));
}

#[tokio::test]
async fn history_from_pairing_renders_what_was_sealed_before_the_device() {
    let (url, _hub, alice, bob) = setup().await;
    bob.dms().send_text("conv1", "old news").await.unwrap();
    let phone = started(&url, paired(1, 3)).await;
    assert_eq!(texts(&phone).await, vec![None]);
    let history = alice.dms().export_history(None).await.unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].content, "old news");
    assert_eq!(phone.dms().import_history(&history).unwrap(), 1);
    assert_eq!(texts(&phone).await, s(&["old news"]));
}

#[tokio::test]
async fn both_devices_starting_at_once_keep_reading_each_other() {
    let (_url, _hub, alice, bob) = setup().await;
    alice.dms().send_text("conv1", "a1").await.unwrap();
    bob.dms().send_text("conv1", "b1").await.unwrap();
    assert_eq!(texts(&alice).await, s(&["a1", "b1"]));
    assert_eq!(texts(&bob).await, s(&["a1", "b1"]));
    alice.dms().send_text("conv1", "a2").await.unwrap();
    bob.dms().send_text("conv1", "b2").await.unwrap();
    alice.dms().send_text("conv1", "a3").await.unwrap();
    let all = s(&["a1", "b1", "a2", "b2", "a3"]);
    assert_eq!(texts(&bob).await, all);
    assert_eq!(texts(&alice).await, all);
}

#[tokio::test]
async fn no_device_and_no_answer_both_refuse_and_post_nothing() {
    let (url, hub) = spawn(CAPS.to_vec()).await;
    let alice = started(&url, Identity::from_seed([1; 32])).await;
    alice.dms().create_conversation(&pk(2)).await.unwrap();
    let e = alice.dms().send_text("conv1", "secret").await.unwrap_err();
    assert!(matches!(e, Error::RecipientHasNoDevices { .. }), "{e:?}");

    let _bob = started(&url, Identity::from_seed([2; 32])).await;
    hub.lists_down.store(true, Ordering::SeqCst);
    alice.devices().invalidate(&master_of(1));
    let e = alice.dms().send_text("conv1", "secret").await.unwrap_err();
    assert!(matches!(e, Error::Transient { .. }), "{e:?}");
    assert!(hub.posts.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_known_device_with_another_key_is_left_out_until_accepted() {
    let (_url, hub, alice, _bob) = setup().await;
    let mut events = alice.devices().subscribe();
    alice.dms().send_text("conv1", "hello").await.unwrap();
    let bob_master = master_of(2);
    let device_id = {
        let mut all = hub.devices.lock().unwrap();
        let row = &mut all.get_mut(&bob_master).unwrap()[0];
        let r = row.record.clone();
        row.record = wavvon_sdk::device_keys::build_device_key_record(
            &SigningKey::from_bytes(&[2; 32]),
            r.signer_cert.clone(),
            &r.device_id,
            &"11".repeat(32),
            &r.label,
            r.issued_at,
        );
        r.device_id
    };
    alice.devices().invalidate(&bob_master);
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
        .accept_device_key(&bob_master, &device_id)
        .unwrap();
    assert_eq!(
        alice.dms().send_text("conv1", "y").await.unwrap().devices,
        1
    );
}

#[tokio::test]
async fn a_blocked_device_of_two_is_named_and_the_other_still_reads() {
    let (url, hub, alice, _bob) = setup().await;
    let bob_phone = started(&url, paired(2, 4)).await;
    alice.dms().send_text("conv1", "hello").await.unwrap();
    let bob_master = master_of(2);
    let blocked = {
        let mut all = hub.devices.lock().unwrap();
        let row = all
            .get_mut(&bob_master)
            .unwrap()
            .iter_mut()
            .find(|d| d.record.signer_pubkey == pk(2))
            .unwrap();
        let r = row.record.clone();
        row.record = wavvon_sdk::device_keys::build_device_key_record(
            &SigningKey::from_bytes(&[2; 32]),
            r.signer_cert.clone(),
            &r.device_id,
            &"11".repeat(32),
            &r.label,
            r.issued_at,
        );
        r.device_id
    };
    alice.devices().invalidate(&bob_master);
    let sent = alice
        .dms()
        .send_text("conv1", "to the phone")
        .await
        .unwrap();
    assert_eq!(sent.devices, 1);
    let last = hub.posts.lock().unwrap().last().unwrap().clone();
    assert_eq!(last["left_out_devices"], json!([blocked]));
    assert!(!last["encrypted_envelope"]["slots"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["device_id"] == blocked));
    assert_eq!(texts(&bob_phone).await, s(&["hello", "to the phone"]));
}

#[tokio::test]
async fn another_master_blocks_the_conversation_until_accepted() {
    let (url, hub) = spawn(CAPS.to_vec()).await;
    let store: Arc<dyn StateStore> = Arc::new(MemoryStore::default());
    let alice = Client::connect(
        &url,
        Identity::from_seed([1; 32]),
        ConnectOptions {
            store: Some(store.clone()),
            ..fast()
        },
    )
    .await
    .unwrap();
    alice.devices().start().await.unwrap();
    let _bob = started(&url, Identity::from_seed([2; 32])).await;
    alice.dms().create_conversation(&pk(2)).await.unwrap();
    alice.dms().send_text("conv1", "hello").await.unwrap();
    // Pin another master for Bob, as if his devices had changed hands.
    store
        .put(&format!("master/{}", pk(2)), "ff".repeat(32).as_bytes())
        .unwrap();
    alice.devices().invalidate(&master_of(2));
    let e = alice.dms().send_text("conv1", "x").await.unwrap_err();
    assert!(matches!(e, Error::MasterChanged { .. }), "{e:?}");
    let c = alice.dms().conversation("conv1").await.unwrap();
    assert!(alice.dms().peer_master_changed(&c).await.is_some());
    alice.dms().accept_master(&pk(2)).await.unwrap();
    alice.dms().send_text("conv1", "y").await.unwrap();
    assert_eq!(hub.rows.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn an_envelope_its_sender_did_not_sign_is_that_messages_error() {
    let (_url, hub, alice, bob) = setup().await;
    alice.dms().send_text("conv1", "hello").await.unwrap();
    {
        let mut rows = hub.rows.lock().unwrap();
        let ct = rows[0]["encrypted_envelope"]["body_ct_hex"]
            .as_str()
            .unwrap()
            .to_string();
        rows[0]["encrypted_envelope"]["body_ct_hex"] = json!(format!("00{}", &ct[2..]));
    }
    let m = bob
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
async fn publishes_with_the_default_idle_setting_and_changes_it() {
    let (_url, hub, alice, _bob) = setup().await;
    let devices = alice.devices();
    let own = devices.own_key().unwrap();
    let row = |h: &Hub| {
        h.devices.lock().unwrap()[&master_of(1)]
            .iter()
            .find(|r| r.record.device_id == own.device_id)
            .cloned()
            .unwrap()
    };
    assert_eq!(row(&hub).idle_policy.unwrap().max_idle_days, 90);
    assert_eq!(row(&hub).last_seen_at, 2);
    assert_eq!(devices.idle_days(None).await.unwrap(), 90);
    devices.set_idle_days(30, None).await.unwrap();
    let p = row(&hub).idle_policy.unwrap();
    assert_eq!((p.max_idle_days, p.sequence), (30, 2));
    assert_eq!(devices.idle_days(None).await.unwrap(), 30);
}

#[tokio::test]
async fn a_detached_device_gives_itself_up_and_a_paired_one_must_relink() {
    let (url, hub, alice, _bob) = setup().await;
    let before = alice.devices().own_key().unwrap();
    let detach = |id: &str| {
        for r in hub.devices.lock().unwrap().get_mut(&master_of(1)).unwrap() {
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
    alice.devices().ensure_published().await.unwrap();
    assert_ne!(
        alice.devices().own_key().unwrap().device_id,
        before.device_id
    );

    let phone = started(&url, paired(1, 3)).await;
    detach(&phone.devices().own_key().unwrap().device_id);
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
}

#[tokio::test]
async fn the_phrase_retires_another_device_and_a_paired_device_cannot() {
    let (url, _hub, alice, _bob) = setup().await;
    let phone = started(&url, paired(1, 3)).await;
    let phone_id = phone.devices().own_key().unwrap().device_id;
    alice.devices().retire(Some(&phone_id)).await.unwrap();
    let list = alice
        .devices()
        .list(&master_of(1), &ListOptions::fresh())
        .await
        .unwrap();
    assert!(!list.devices.iter().any(|d| d.record.device_id == phone_id));
    assert!(list.retired.contains(&phone_id));
    let laptop = alice.devices().own_key().unwrap().device_id;
    assert!(phone.devices().retire(Some(&laptop)).await.is_err());
}

#[tokio::test]
async fn dm_devices_changed_reads_the_list_again() {
    let (url, _hub, alice, _bob) = setup().await;
    alice.dms().send_text("conv1", "hi").await.unwrap();
    let mut events = alice.devices().subscribe();
    let _bob_phone = started(&url, paired(2, 4)).await;
    alice
        .devices()
        .handle_event(&wavvon_sdk::Event::DmDevicesChanged {
            master: master_of(2),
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
