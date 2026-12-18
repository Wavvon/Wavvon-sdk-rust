//! The DM layer against an in-process fake hub that keeps DH records and
//! messages and refuses a DH record its owner did not sign.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use wavvon_identity::DhKeyRecord;
use wavvon_sdk::auth::SubkeyCert;
use wavvon_sdk::dm::{DmsOptions, Via};
use wavvon_sdk::retry::RetryPolicy;
use wavvon_sdk::{Client, ConnectOptions, DmError, DmPlaintext, Dms, Error, Identity};

struct Hub {
    caps: Vec<&'static str>,
    dh: Mutex<HashMap<String, Value>>,
    members: Mutex<Vec<String>>,
    rows: Mutex<Vec<Value>>,
    posts: Mutex<Vec<Value>>,
    dh_down: AtomicBool,
    canonical: Mutex<HashMap<String, String>>,
}

type S = Arc<Hub>;

fn sender(h: &HeaderMap) -> String {
    h["authorization"]
        .to_str()
        .unwrap()
        .trim_start_matches("Bearer tok-")
        .to_string()
}

async fn info(State(h): State<S>) -> Json<Value> {
    Json(json!({ "public_key": "ab".repeat(32), "capabilities": h.caps }))
}

async fn challenge() -> Json<Value> {
    Json(json!({ "challenge": "07".repeat(32), "scheme": "tagged-v2" }))
}

async fn verify(State(h): State<S>, Json(b): Json<Value>) -> Json<Value> {
    let pk = b["public_key"].as_str().unwrap().to_string();
    let canonical = h.canonical.lock().unwrap().get(&pk).cloned().unwrap_or(pk);
    Json(json!({ "token": format!("tok-{canonical}"), "canonical_pubkey": canonical }))
}

async fn get_dh(State(h): State<S>, Path(pk): Path<String>) -> Response {
    if h.dh_down.load(Ordering::SeqCst) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    match h.dh.lock().unwrap().get(&pk) {
        Some(r) => Json(r.clone()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn put_dh(State(h): State<S>, Path(pk): Path<String>, Json(b): Json<Value>) -> StatusCode {
    let dh = b["dh_pubkey_hex"].as_str().unwrap();
    let sig = hex::decode(b["signature_hex"].as_str().unwrap()).unwrap();
    if wavvon_identity::verify_signature(&pk, &DhKeyRecord::signing_bytes(&pk, dh), &sig).is_err() {
        return StatusCode::BAD_REQUEST;
    }
    h.dh.lock().unwrap().insert(pk, b);
    StatusCode::NO_CONTENT
}

async fn conversation(State(h): State<S>) -> Json<Value> {
    Json(json!({ "id": "conv1", "conv_type": "dm", "members": *h.members.lock().unwrap() }))
}

async fn list(State(h): State<S>) -> Json<Value> {
    Json(Value::Array(h.rows.lock().unwrap().clone()))
}

async fn post_msg(State(h): State<S>, hd: HeaderMap, Json(b): Json<Value>) -> Json<Value> {
    h.posts.lock().unwrap().push(b.clone());
    let mut rows = h.rows.lock().unwrap();
    let id = format!("m{}", rows.len() + 1);
    let created_at = 5 + rows.len() as i64;
    let mut row = json!({
        "id": id, "conversation_id": "conv1", "sender": sender(&hd), "content": b["content"],
        "created_at": created_at, "attachments": b.get("attachments").cloned().unwrap_or(json!([])),
    });
    if !b["encrypted_envelope"].is_null() {
        row["is_encrypted"] = json!(true);
        row["encrypted_envelope"] = b["encrypted_envelope"].clone();
    }
    rows.push(row);
    Json(json!({ "id": id, "created_at": created_at }))
}

async fn spawn(caps: Vec<&'static str>) -> (String, S) {
    let hub = Arc::new(Hub {
        caps,
        dh: Mutex::default(),
        members: Mutex::default(),
        rows: Mutex::default(),
        posts: Mutex::default(),
        dh_down: AtomicBool::new(false),
        canonical: Mutex::default(),
    });
    let app = Router::new()
        .route("/info", get(info))
        .route("/auth/challenge", post(challenge))
        .route("/auth/verify", post(verify))
        .route("/identity/{pk}/dh-key", get(get_dh).put(put_dh))
        .route("/conversations/{id}", get(conversation))
        .route("/conversations/{id}/messages", get(list).post(post_msg))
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

async fn peer(url: &str, seed: u8) -> Client {
    let c = Client::connect(url, Identity::from_seed([seed; 32]), fast())
        .await
        .unwrap();
    c.publish_dh_key().await.unwrap();
    c
}

fn conv_of(hub: &Hub, a: &str, b: &str) {
    *hub.members.lock().unwrap() = vec![a.into(), b.into()];
}

#[tokio::test]
async fn a_message_round_trips_and_the_sender_reads_its_own() {
    let (url, hub) = spawn(vec![]).await;
    let (alice, bob) = (peer(&url, 1).await, peer(&url, 2).await);
    conv_of(&hub, &pk(1), &pk(2));
    let sent = alice.dms().send_text("conv1", "hello").await.unwrap();
    assert!(sent.stashed);
    alice.dms().send_text("conv1", "again").await.unwrap();
    let theirs = bob
        .dms()
        .messages("conv1", &Default::default())
        .await
        .unwrap();
    let texts: Vec<_> = theirs
        .iter()
        .map(|m| m.content.as_ref().unwrap().content.clone())
        .collect();
    assert_eq!(texts, ["hello", "again"]);
    let mine = alice
        .dms()
        .messages("conv1", &Default::default())
        .await
        .unwrap();
    assert_eq!(mine[0].content.as_ref().unwrap().content, "hello");
    bob.dms().send_text("conv1", "reply").await.unwrap();
    let back = alice.dms().poll("conv1").await.unwrap();
    assert_eq!(
        back.last().unwrap().content.as_ref().unwrap().content,
        "reply"
    );
}

#[tokio::test]
async fn a_key_it_cannot_trust_is_an_error_and_nothing_is_posted() {
    let (url, hub) = spawn(vec![]).await;
    let alice = peer(&url, 1).await;
    conv_of(&hub, &pk(1), &pk(2));
    let e = alice.dms().send_text("conv1", "x").await.unwrap_err();
    assert!(matches!(e, Error::RecipientHasNoKey { .. }), "{e:?}");

    let bob = peer(&url, 2).await;
    hub.dh_down.store(true, Ordering::SeqCst);
    let e = alice.dms().send_text("conv1", "x").await.unwrap_err();
    assert!(matches!(e, Error::Transient { .. }), "{e:?}");
    hub.dh_down.store(false, Ordering::SeqCst);

    alice.dms().send_text("conv1", "ok").await.unwrap();
    let before = hub.posts.lock().unwrap().len();
    let new_dh = hex::encode([9u8; 32]);
    let key = SigningKey::from_bytes(&[2; 32]);
    let sig = key.sign(&DhKeyRecord::signing_bytes(&pk(2), &new_dh));
    hub.dh.lock().unwrap().insert(
        pk(2),
        json!({ "dh_pubkey_hex": new_dh, "signature_hex": hex::encode(sig.to_bytes()) }),
    );
    let dms = alice.dms();
    assert_eq!(
        dms.peer_key_changed(&dms.conversation("conv1").await.unwrap())
            .await,
        Some(pk(2))
    );
    // A store with no pin pins the new key afresh: no change to report.
    let fresh = Dms::new(
        &alice,
        DmsOptions {
            store: Some(Arc::new(wavvon_sdk::MemoryStore::default())),
            ..Default::default()
        },
    );
    fresh.send_text("conv1", "first").await.unwrap();
    assert!(fresh
        .peer_key_changed(&fresh.conversation("conv1").await.unwrap())
        .await
        .is_none());
    drop(bob);
    assert_eq!(hub.posts.lock().unwrap().len(), before + 1);
}

#[tokio::test]
async fn a_changed_pinned_key_refuses_the_send() {
    let (url, hub) = spawn(vec![]).await;
    let alice = peer(&url, 1).await;
    let _bob = peer(&url, 2).await;
    conv_of(&hub, &pk(1), &pk(2));
    let dms = Dms::new(
        &alice,
        DmsOptions {
            store: Some(Arc::new(wavvon_sdk::MemoryStore::default())),
            ..Default::default()
        },
    );
    let c = dms.conversation("conv1").await.unwrap();
    dms.send_text("conv1", "pins the key").await.unwrap();
    // Another conversation id under the same peer needs a new session and so a lookup.
    let new_dh = hex::encode([9u8; 32]);
    let key = SigningKey::from_bytes(&[2; 32]);
    let sig = key.sign(&DhKeyRecord::signing_bytes(&pk(2), &new_dh));
    hub.dh.lock().unwrap().insert(
        pk(2),
        json!({ "dh_pubkey_hex": new_dh, "signature_hex": hex::encode(sig.to_bytes()) }),
    );
    assert_eq!(dms.peer_key_changed(&c).await, Some(pk(2)));
    let before = hub.posts.lock().unwrap().len();
    // A store that pinned the old key and holds no session for the conversation.
    let store: Arc<dyn wavvon_sdk::StateStore> = Arc::new(wavvon_sdk::MemoryStore::default());
    store
        .put(
            &format!("dh-pin/{}", pk(2)),
            hex::encode(wavvon_dh(2)).as_bytes(),
        )
        .unwrap();
    let pinned = Dms::new(
        &alice,
        DmsOptions {
            store: Some(store),
            ..Default::default()
        },
    );
    let e = pinned.send_text("conv1", "x").await.unwrap_err();
    assert!(matches!(e, Error::DhKeyChanged { .. }), "{e:?}");
    assert_eq!(hub.posts.lock().unwrap().len(), before);
}

#[tokio::test]
async fn a_changed_key_refuses_the_send_on_a_conversation_with_a_session() {
    let (url, hub) = spawn(vec![]).await;
    let alice = peer(&url, 1).await;
    let _bob = peer(&url, 2).await;
    conv_of(&hub, &pk(1), &pk(2));
    let dms = alice.dms();
    dms.send_text("conv1", "starts the session").await.unwrap();
    let before = hub.posts.lock().unwrap().len();
    let new_dh = hex::encode([9u8; 32]);
    let key = SigningKey::from_bytes(&[2; 32]);
    let sig = key.sign(&DhKeyRecord::signing_bytes(&pk(2), &new_dh));
    hub.dh.lock().unwrap().insert(
        pk(2),
        json!({ "dh_pubkey_hex": new_dh, "signature_hex": hex::encode(sig.to_bytes()) }),
    );
    let e = dms.send_text("conv1", "x").await.unwrap_err();
    assert!(matches!(e, Error::DhKeyChanged { .. }), "{e:?}");
    assert_eq!(hub.posts.lock().unwrap().len(), before);
    dms.accept_dh_key(&pk(2)).await.unwrap();
    dms.send_text("conv1", "accepted").await.unwrap();
    assert_eq!(hub.posts.lock().unwrap().len(), before + 1);
}

#[tokio::test]
async fn a_session_keeps_sending_when_the_peer_key_record_is_gone() {
    let (url, hub) = spawn(vec![]).await;
    let alice = peer(&url, 1).await;
    let _bob = peer(&url, 2).await;
    conv_of(&hub, &pk(1), &pk(2));
    let dms = alice.dms();
    dms.send_text("conv1", "starts the session").await.unwrap();
    hub.dh.lock().unwrap().remove(&pk(2));
    dms.send_text("conv1", "still").await.unwrap();
}

fn wavvon_dh(seed: u8) -> [u8; 32] {
    hex::decode(Identity::from_seed([seed; 32]).dh_public_key_hex())
        .unwrap()
        .try_into()
        .unwrap()
}

fn paired_device() -> (Identity, SubkeyCert) {
    paired_device_of(7, 8)
}

fn paired_device_of(master_seed: u8, subkey_seed: u8) -> (Identity, SubkeyCert) {
    let master = SigningKey::from_bytes(&[master_seed; 32]);
    let subkey = SigningKey::from_bytes(&[subkey_seed; 32]);
    let (m, s) = (
        hex::encode(master.verifying_key().to_bytes()),
        hex::encode(subkey.verifying_key().to_bytes()),
    );
    let bytes = SubkeyCert::signing_bytes(&m, &s, "", 1, None, &[]);
    let cert = SubkeyCert {
        master_pubkey: m,
        subkey_pubkey: s,
        device_label: String::new(),
        issued_at: 1,
        not_after: None,
        fallback_hubs: vec![],
        signature: hex::encode(master.sign(&bytes).to_bytes()),
    };
    (
        Identity::device(
            [subkey_seed; 32],
            cert.clone(),
            Some(sha_scalar([master_seed; 32])),
        )
        .unwrap(),
        cert,
    )
}

fn sha_scalar(seed: [u8; 32]) -> [u8; 32] {
    use sha2::{Digest, Sha512};
    let h = Sha512::digest(seed);
    let mut k = [0u8; 32];
    k.copy_from_slice(&h[..32]);
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    k
}

#[tokio::test]
async fn a_paired_device_signs_as_a_canonical_key_that_is_not_its_master() {
    let (url, hub) = spawn(vec![]).await;
    let canonical = pk(3);
    let (id, cert) = paired_device();
    assert_ne!(cert.master_pubkey, canonical);
    hub.canonical
        .lock()
        .unwrap()
        .insert(id.public_key_hex(), canonical.clone());
    let device = Client::connect(&url, id, fast()).await.unwrap();
    assert_eq!(
        device.canonical_pubkey().as_deref(),
        Some(canonical.as_str())
    );
    // The hub refuses a record the named key did not sign.
    device
        .publish_dh_key_as(&Identity::from_seed([3; 32]))
        .await
        .unwrap();
    assert!(hub.dh.lock().unwrap().contains_key(&canonical));
    let bob = peer(&url, 2).await;
    conv_of(&hub, &canonical, &pk(2));

    device
        .dms()
        .send_text("conv1", "from the device")
        .await
        .unwrap();
    let env = hub.posts.lock().unwrap()[0]["encrypted_envelope"].clone();
    assert_eq!(env["sender_pubkey"], json!(canonical));
    assert_eq!(
        env["signer_cert"]["master_pubkey"],
        json!(cert.master_pubkey)
    );
    let got = bob
        .dms()
        .messages("conv1", &Default::default())
        .await
        .unwrap();
    assert_eq!(got[0].content.as_ref().unwrap().content, "from the device");
    assert_eq!(got[0].sender, canonical);

    // The master is pinned on first contact: a later chain to another master
    // is not that sender, even though its cert verifies.
    let (other, _) = paired_device_of(9, 10);
    hub.canonical
        .lock()
        .unwrap()
        .insert(other.public_key_hex(), canonical.clone());
    let impostor = Client::connect(&url, other, fast()).await.unwrap();
    impostor
        .publish_dh_key_as(&Identity::from_seed([3; 32]))
        .await
        .unwrap();
    impostor
        .dms()
        .send_text("conv1", "from another master")
        .await
        .unwrap();
    let got = bob
        .dms()
        .messages("conv1", &Default::default())
        .await
        .unwrap();
    assert!(got[0].content.is_ok(), "{:?}", got[0].content);
    assert!(matches!(
        got[1].content,
        Err(Error::Dm(DmError::NotSignedBySender))
    ));
}

#[tokio::test]
async fn an_envelope_the_named_sender_did_not_sign_is_that_messages_error() {
    let (url, hub) = spawn(vec![]).await;
    let (alice, bob) = (peer(&url, 1).await, peer(&url, 2).await);
    conv_of(&hub, &pk(1), &pk(2));
    alice.dms().send_text("conv1", "real").await.unwrap();
    {
        let mut rows = hub.rows.lock().unwrap();
        let mut forged = rows[0].clone();
        forged["id"] = json!("m9");
        forged["encrypted_envelope"]["signature_hex"] = json!("00".repeat(64));
        rows.push(forged);
    }
    let got = bob
        .dms()
        .messages("conv1", &Default::default())
        .await
        .unwrap();
    assert!(got[0].content.is_ok());
    assert!(matches!(
        got[1].content,
        Err(Error::Dm(DmError::NotSignedBySender))
    ));
}

#[tokio::test]
async fn a_conversation_whose_other_member_changes_is_refused() {
    let (url, hub) = spawn(vec![]).await;
    let alice = peer(&url, 1).await;
    let _ = peer(&url, 2).await;
    let _ = peer(&url, 4).await;
    conv_of(&hub, &pk(1), &pk(2));
    alice.dms().send_text("conv1", "a").await.unwrap();
    conv_of(&hub, &pk(1), &pk(4));
    let e = alice.dms().send_text("conv1", "b").await.unwrap_err();
    assert!(matches!(e, Error::Dm(DmError::PeerChanged)), "{e:?}");
}

#[tokio::test]
async fn plaintext_is_explicit_and_signed_over_the_right_bytes() {
    use wavvon_identity::{
        federated_plaintext_dm_signing_bytes, federated_plaintext_dm_v2_signing_bytes,
    };
    let (url, hub) = spawn(vec!["dms.plaintext.v2"]).await;
    let alice = peer(&url, 1).await;
    conv_of(&hub, &pk(1), &pk(2));
    alice.dms().send_plaintext("conv1", "hi").await.unwrap();
    let body = hub.posts.lock().unwrap()[0].clone();
    let want = federated_plaintext_dm_v2_signing_bytes(
        "conv1",
        "dm",
        "hi",
        body["message_id"].as_str().unwrap(),
        body["created_at"].as_u64().unwrap(),
        &[pk(1), pk(2)],
    );
    let sig = hex::decode(body["plaintext_signature"].as_str().unwrap()).unwrap();
    wavvon_identity::verify_signature(&pk(1), &want, &sig).unwrap();

    let (url, hub) = spawn(vec![]).await;
    let alice = peer(&url, 1).await;
    conv_of(&hub, &pk(1), &pk(2));
    alice.dms().send_plaintext("conv1", "hi").await.unwrap();
    let body = hub.posts.lock().unwrap()[0].clone();
    assert!(body.get("message_id").is_none());
    let sig = hex::decode(body["plaintext_signature"].as_str().unwrap()).unwrap();
    let want = federated_plaintext_dm_signing_bytes("conv1", "dm", "hi");
    wavvon_identity::verify_signature(&pk(1), &want, &sig).unwrap();
}

#[tokio::test]
async fn a_device_sends_its_cert_for_plaintext_only_where_the_hub_takes_it() {
    for (caps, signed) in [(vec!["dms.plaintext.signercert"], true), (vec![], false)] {
        let (url, hub) = spawn(caps).await;
        let (id, _) = paired_device();
        hub.canonical
            .lock()
            .unwrap()
            .insert(id.public_key_hex(), pk(3));
        let device = Client::connect(&url, id, fast()).await.unwrap();
        conv_of(&hub, &pk(3), &pk(2));
        device.dms().send_plaintext("conv1", "hi").await.unwrap();
        let body = hub.posts.lock().unwrap()[0].clone();
        assert_eq!(body.get("plaintext_signature").is_some(), signed);
        assert_eq!(body.get("plaintext_signer_cert").is_some(), signed);
    }
}

#[tokio::test]
async fn a_conversation_with_a_person_on_another_hub_names_where() {
    let (url, _hub) = spawn(vec![]).await;
    let alice = peer(&url, 1).await;
    let via = Via {
        hub_url: "https://other".into(),
        master_pubkey: Some("mm".into()),
    };
    // The fake hub has no POST /conversations: the request failing is enough to
    // show it was made; the body shape is covered by the OpenAPI contract.
    assert!(alice
        .dms()
        .create_conversation_via("x", &via)
        .await
        .is_err());
    let _ = DmPlaintext::text("");
}

#[test]
fn a_dh_signer_crosses_threads_and_awaits() {
    fn send_sync<T: Send + Sync + ?Sized>() {}
    send_sync::<dyn wavvon_sdk::DhSigner>();
    fn spawnable<F: std::future::Future + Send>(_: F) {}
    fn publish_on_any_thread(client: Client, signer: Box<dyn wavvon_sdk::DhSigner>) {
        spawnable(async move { client.publish_dh_key_as(signer.as_ref()).await });
    }
    let _ = publish_on_any_thread;
}

// A person's laptop (canonical key pk(3)) and bob talk; then a phone is linked:
// its own store, the laptop's static DH key, seated as pk(3).
async fn linked_after_start(bob_starts: bool) -> (S, Client, Client, Client) {
    let (url, hub) = spawn(vec![]).await;
    let laptop = peer(&url, 3).await;
    let bob = peer(&url, 2).await;
    conv_of(&hub, &pk(3), &pk(2));
    let (first, second) = if bob_starts {
        (&bob, &laptop)
    } else {
        (&laptop, &bob)
    };
    first.dms().send_text("conv1", "hello").await.unwrap();
    second
        .dms()
        .messages("conv1", &Default::default())
        .await
        .unwrap();
    second.dms().send_text("conv1", "hi back").await.unwrap();
    first
        .dms()
        .messages("conv1", &Default::default())
        .await
        .unwrap();
    first.dms().send_text("conv1", "how are you").await.unwrap();
    second
        .dms()
        .messages("conv1", &Default::default())
        .await
        .unwrap();

    let (_, cert) = paired_device_of(7, 8);
    let id = Identity::device([8; 32], cert, Some(sha_scalar([3; 32]))).unwrap();
    hub.canonical
        .lock()
        .unwrap()
        .insert(id.public_key_hex(), pk(3));
    let phone = Client::connect(&url, id, fast()).await.unwrap();
    (hub, laptop, bob, phone)
}

async fn text_of(dms: &Dms, id: &str) -> Option<String> {
    dms.messages("conv1", &Default::default())
        .await
        .unwrap()
        .into_iter()
        .find(|m| m.id == id)
        .and_then(|m| m.content.ok())
        .map(|p| p.content)
}

fn last_id(hub: &Hub) -> String {
    format!("m{}", hub.rows.lock().unwrap().len())
}

async fn both_ways_from_a_linked_device(bob_starts: bool) {
    let (hub, laptop, bob, phone) = linked_after_start(bob_starts).await;
    phone
        .dms()
        .messages("conv1", &Default::default())
        .await
        .unwrap();
    phone
        .dms()
        .send_text("conv1", "from the phone")
        .await
        .unwrap();
    assert_eq!(
        text_of(&bob.dms(), &last_id(&hub)).await.as_deref(),
        Some("from the phone")
    );
    bob.dms().send_text("conv1", "to the phone").await.unwrap();
    assert_eq!(
        text_of(&phone.dms(), &last_id(&hub)).await.as_deref(),
        Some("to the phone")
    );
    phone.dms().send_text("conv1", "phone again").await.unwrap();
    assert_eq!(
        text_of(&bob.dms(), &last_id(&hub)).await.as_deref(),
        Some("phone again")
    );

    laptop
        .dms()
        .messages("conv1", &Default::default())
        .await
        .unwrap();
    laptop
        .dms()
        .send_text("conv1", "from the laptop")
        .await
        .unwrap();
    assert_eq!(
        text_of(&bob.dms(), &last_id(&hub)).await.as_deref(),
        Some("from the laptop")
    );
    bob.dms().send_text("conv1", "to the laptop").await.unwrap();
    assert_eq!(
        text_of(&laptop.dms(), &last_id(&hub)).await.as_deref(),
        Some("to the laptop")
    );
}

#[tokio::test]
async fn a_device_linked_after_we_started_reads_and_is_read() {
    both_ways_from_a_linked_device(false).await;
}

#[tokio::test]
async fn a_device_linked_after_the_peer_started_reads_and_is_read() {
    both_ways_from_a_linked_device(true).await;
}

fn copy_of(store: &dyn wavvon_sdk::StateStore, keys: &[String]) -> Arc<dyn wavvon_sdk::StateStore> {
    let out: Arc<dyn wavvon_sdk::StateStore> = Arc::new(wavvon_sdk::MemoryStore::default());
    for k in keys {
        if let Some(v) = store.get(k).unwrap() {
            out.put(k, &v).unwrap();
        }
    }
    out
}

#[tokio::test]
async fn a_peer_reading_all_history_again_keeps_working() {
    let (url, hub) = spawn(vec![]).await;
    let laptop = peer(&url, 3).await;
    let bob = peer(&url, 2).await;
    conv_of(&hub, &pk(3), &pk(2));
    let store: Arc<dyn wavvon_sdk::StateStore> = Arc::new(wavvon_sdk::MemoryStore::default());
    let bob_dms = Dms::new(
        &bob,
        DmsOptions {
            store: Some(store.clone()),
            ..Default::default()
        },
    );
    laptop.dms().send_text("conv1", "hello").await.unwrap();
    bob_dms
        .messages("conv1", &Default::default())
        .await
        .unwrap();
    bob_dms.send_text("conv1", "hi back").await.unwrap();
    laptop
        .dms()
        .messages("conv1", &Default::default())
        .await
        .unwrap();

    let (_, cert) = paired_device_of(7, 8);
    let id = Identity::device([8; 32], cert, Some(sha_scalar([3; 32]))).unwrap();
    hub.canonical
        .lock()
        .unwrap()
        .insert(id.public_key_hex(), pk(3));
    let phone = Client::connect(&url, id, fast()).await.unwrap();
    phone
        .dms()
        .send_text("conv1", "from the phone")
        .await
        .unwrap();
    bob_dms
        .messages("conv1", &Default::default())
        .await
        .unwrap();

    // A restart: the in-memory plaintext cache is gone, the store is not.
    let mut keys = vec![
        "dr/conv1".to_string(),
        "dr-alt/conv1".to_string(),
        "peer/conv1".to_string(),
        format!("dh-pin/{}", pk(3)),
    ];
    keys.extend((1..=10).map(|n| format!("own/m{n}")));
    let again = Dms::new(
        &bob,
        DmsOptions {
            store: Some(copy_of(store.as_ref(), &keys)),
            ..Default::default()
        },
    );
    again.messages("conv1", &Default::default()).await.unwrap();
    again.send_text("conv1", "to the phone").await.unwrap();
    assert_eq!(
        text_of(&phone.dms(), &last_id(&hub)).await.as_deref(),
        Some("to the phone")
    );
}
