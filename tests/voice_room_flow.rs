#![cfg(feature = "voice")]
//! Room operations and alliance voice against in-process fake hubs. A fake
//! hub cannot answer a WebRTC offer, so joins end at the hub's refusal of
//! `voice_join`: enough to see which hub was asked, as whom, and on which
//! socket.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use wavvon_identity::DhKeyRecord;
use wavvon_sdk::auth::SubkeyCert;
use wavvon_sdk::error::VoiceError;
use wavvon_sdk::events::{ClientMessage, WhisperTarget};
use wavvon_sdk::retry::RetryPolicy;
use wavvon_sdk::voice::VoiceOptions;
use wavvon_sdk::{Client, ConnectOptions, Error, EventsOptions, Identity};

#[derive(Default)]
struct Hub {
    caps: Vec<&'static str>,
    key: String,
    owner: Mutex<Option<(String, String)>>,
    calls: Mutex<Vec<String>>,
    verifies: Mutex<Vec<Value>>,
    ws_frames: Mutex<Vec<Value>>,
    dh: Mutex<HashMap<String, Value>>,
    deny_kick: bool,
}

type S = Arc<Hub>;

fn note(h: &Hub, what: String) {
    h.calls.lock().unwrap().push(what);
}

async fn info(State(h): State<S>) -> Json<Value> {
    Json(json!({ "public_key": h.key, "capabilities": h.caps }))
}

async fn challenge() -> Json<Value> {
    Json(json!({ "challenge": "07".repeat(32), "scheme": "tagged-v2" }))
}

async fn verify(State(h): State<S>, Json(b): Json<Value>) -> Json<Value> {
    h.verifies.lock().unwrap().push(b);
    Json(json!({ "token": "tok" }))
}

async fn get_dh(State(h): State<S>, Path(pk): Path<String>) -> Response {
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
    note(&h, format!("PUT dh-key {pk}"));
    h.dh.lock().unwrap().insert(pk, b);
    StatusCode::NO_CONTENT
}

async fn raise(State(h): State<S>, Path(c): Path<String>) -> StatusCode {
    note(&h, format!("POST /channels/{c}/raise-hand"));
    StatusCode::NO_CONTENT
}

async fn lower(State(h): State<S>, Path((c, pk)): Path<(String, String)>) -> StatusCode {
    note(&h, format!("DELETE /channels/{c}/raise-hand/{pk}"));
    StatusCode::NO_CONTENT
}

async fn hands() -> Json<Value> {
    Json(json!([{ "pubkey": "aa", "raised_at": 1 }, { "pubkey": "bb", "raised_at": 2 }]))
}

async fn grant(State(h): State<S>, Path((c, pk)): Path<(String, String)>) -> StatusCode {
    note(&h, format!("POST /channels/{c}/talk-grants/{pk}"));
    StatusCode::NO_CONTENT
}

async fn pins() -> Json<Value> {
    Json(json!({ "public_keys": ["cc", "dd"], "can_pin": true }))
}

async fn pin(State(h): State<S>, Path((c, pk)): Path<(String, String)>) -> StatusCode {
    note(&h, format!("POST /channels/{c}/voice-pins/{pk}"));
    StatusCode::NO_CONTENT
}

async fn unpin(State(h): State<S>, Path((c, pk)): Path<(String, String)>) -> StatusCode {
    note(&h, format!("DELETE /channels/{c}/voice-pins/{pk}"));
    StatusCode::NO_CONTENT
}

async fn kick(State(h): State<S>, Path((c, pk)): Path<(String, String)>) -> StatusCode {
    if h.deny_kick {
        return StatusCode::FORBIDDEN;
    }
    note(&h, format!("POST /channels/{c}/voice-kick/{pk}"));
    StatusCode::NO_CONTENT
}

async fn voice_grant(
    State(h): State<S>,
    Path(a): Path<String>,
    hd: HeaderMap,
    Json(b): Json<Value>,
) -> Json<Value> {
    assert_eq!(hd["authorization"], "Bearer tok");
    note(&h, format!("voice-grant {a} {}", b["channel_id"]));
    let (url, key) = h.owner.lock().unwrap().clone().unwrap();
    Json(json!({
        "grant": { "payload": { "alliance_id": a }, "signature": "sig" },
        "owner_hub_url": url,
        "owner_hub_pubkey": key,
    }))
}

async fn ws(
    State(h): State<S>,
    Query(_q): Query<HashMap<String, String>>,
    up: WebSocketUpgrade,
) -> Response {
    up.on_upgrade(move |socket| serve_ws(h, socket))
}

async fn serve_ws(h: S, mut socket: WebSocket) {
    let _ = socket
        .send(Message::text(
            json!({ "type": "hello", "live_seq": 0 }).to_string(),
        ))
        .await;
    while let Some(Ok(msg)) = socket.recv().await {
        // The SDK's keepalive pings arrive here too.
        let Message::Text(t) = msg else { continue };
        let v: Value = serde_json::from_str(t.as_str()).unwrap();
        let join = v["type"] == "voice_join";
        h.ws_frames.lock().unwrap().push(v);
        if join {
            let _ = socket
                .send(Message::text(
                    json!({ "type": "error", "context": "voice_join", "message": "no room" })
                        .to_string(),
                ))
                .await;
        }
    }
}

async fn spawn(hub: Hub) -> (String, S) {
    let hub = Arc::new(hub);
    let app = Router::new()
        .route("/info", get(info))
        .route("/auth/challenge", post(challenge))
        .route("/auth/verify", post(verify))
        .route("/identity/{pk}/dh-key", get(get_dh).put(put_dh))
        .route("/channels/{c}/raise-hand", post(raise))
        .route(
            "/channels/{c}/raise-hand/{pk}",
            axum::routing::delete(lower),
        )
        .route("/channels/{c}/raise-hands", get(hands))
        .route("/channels/{c}/talk-grants/{pk}", post(grant))
        .route("/channels/{c}/voice-pins", get(pins))
        .route("/channels/{c}/voice-pins/{pk}", post(pin).delete(unpin))
        .route("/channels/{c}/voice-kick/{pk}", post(kick))
        .route("/alliances/{a}/voice-grant", post(voice_grant))
        .route("/ws", get(ws))
        .with_state(hub.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, hub)
}

fn hub(caps: &[&'static str], key: &str) -> Hub {
    Hub {
        caps: caps.to_vec(),
        key: key.into(),
        ..Default::default()
    }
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

async fn connect(url: &str) -> Client {
    Client::connect(url, Identity::from_seed([5; 32]), fast())
        .await
        .unwrap()
}

fn calls(h: &Hub) -> Vec<String> {
    h.calls.lock().unwrap().clone()
}

#[tokio::test]
async fn the_floor_the_stage_and_kick_reach_the_hub_by_channel_and_key() {
    let (url, h) = spawn(hub(&["channels.voice"], &"ab".repeat(32))).await;
    let c = connect(&url).await;
    c.raise_hand("ch1").await.unwrap();
    c.lower_hand("ch1", "me").await.unwrap();
    assert_eq!(c.raised_hands("ch1").await.unwrap(), ["aa", "bb"]);
    c.grant_talk("ch1", "aa").await.unwrap();
    let pins = c.list_voice_pins("ch1").await.unwrap();
    assert_eq!(pins.public_keys, ["cc", "dd"]);
    assert!(pins.can_pin);
    c.pin_voice("ch1", "cc").await.unwrap();
    c.unpin_voice("ch1", "cc").await.unwrap();
    c.kick_voice("ch1", "aa").await.unwrap();
    assert_eq!(
        calls(&h),
        [
            "POST /channels/ch1/raise-hand",
            "DELETE /channels/ch1/raise-hand/me",
            "POST /channels/ch1/talk-grants/aa",
            "POST /channels/ch1/voice-pins/cc",
            "DELETE /channels/ch1/voice-pins/cc",
            "POST /channels/ch1/voice-kick/aa",
        ]
    );
}

#[tokio::test]
async fn a_refused_kick_is_a_status_error_not_success() {
    let mut denying = hub(&[], &"ab".repeat(32));
    denying.deny_kick = true;
    let (url, _) = spawn(denying).await;
    let e = connect(&url)
        .await
        .kick_voice("ch1", "aa")
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Status { status: 403, .. }), "{e:?}");
}

#[test]
fn room_frames_have_the_hubs_wire_shape() {
    let target = WhisperTarget {
        kind: "user".into(),
        id: "aa".into(),
    };
    let frames = [
        ClientMessage::VoiceWhisperStart {
            targets: vec![target],
        },
        ClientMessage::VoiceWhisperStop,
        ClientMessage::VoiceWhisperOptout { enabled: true },
        ClientMessage::VoiceSelfState {
            channel_id: "c".into(),
            muted: true,
            deafened: false,
        },
        ClientMessage::VoiceMove {
            target_pubkey: "aa".into(),
            target_channel_id: "c2".into(),
            event_id: None,
        },
    ];
    let got: Vec<Value> = frames
        .iter()
        .map(|f| serde_json::to_value(f).unwrap())
        .collect();
    assert_eq!(
        got,
        [
            json!({ "type": "voice_whisper_start", "targets": [{ "type": "user", "id": "aa" }] }),
            json!({ "type": "voice_whisper_stop" }),
            json!({ "type": "voice_whisper_optout", "enabled": true }),
            json!({ "type": "voice_self_state", "channel_id": "c", "muted": true, "deafened": false }),
            json!({ "type": "voice_move", "target_pubkey": "aa", "target_channel_id": "c2" }),
        ]
    );
}

async fn alliance_pair(home_caps: &[&'static str], owner_caps: &[&'static str]) -> (Client, S, S) {
    let owner_key = "cd".repeat(32);
    let (owner_url, owner) = spawn(hub(owner_caps, &owner_key)).await;
    let (home_url, home) = spawn(hub(home_caps, &"ab".repeat(32))).await;
    *home.owner.lock().unwrap() = Some((owner_url, owner_key));
    (connect(&home_url).await, home, owner)
}

#[tokio::test]
async fn alliance_voice_logs_in_on_the_owner_with_the_grant_and_joins_there() {
    let caps = ["channels.voice", "voice.webrtc", "voice.alliance"];
    let (client, home, owner) = alliance_pair(&caps, &caps).await;
    let e = client
        .join_alliance_voice("al1", "ch9")
        .await
        .err()
        .unwrap();
    assert!(
        matches!(&e, Error::Voice(VoiceError::Refused(m)) if m == "no room"),
        "{e:?}"
    );
    assert_eq!(calls(&home), ["voice-grant al1 \"ch9\""]);
    let v = owner.verifies.lock().unwrap().clone();
    assert_eq!(v.len(), 1);
    assert_eq!(
        v[0]["alliance_voice_grant"]["payload"]["alliance_id"],
        "al1"
    );
    let me = client.public_key();
    assert_eq!(v[0]["public_key"], me);
    assert_eq!(calls(&owner), [format!("PUT dh-key {me}")]);
    assert!(home.ws_frames.lock().unwrap().is_empty());
    let frames = owner.ws_frames.lock().unwrap().clone();
    assert_eq!(
        frames[0],
        json!({ "type": "voice_join", "channel_id": "ch9" })
    );
}

#[tokio::test]
async fn alliance_voice_needs_the_capability_on_both_hubs_before_signing() {
    let on = ["channels.voice", "voice.webrtc", "voice.alliance"];
    let (client, home, owner) = alliance_pair(&["voice.webrtc"], &on).await;
    let e = client
        .join_alliance_voice("al1", "ch9")
        .await
        .err()
        .unwrap();
    assert!(
        matches!(&e, Error::UnsupportedByHub(c) if c == "voice.alliance"),
        "{e:?}"
    );
    assert!(calls(&home).is_empty());

    let (client, home, owner2) = alliance_pair(&on, &["channels.voice", "voice.webrtc"]).await;
    let e = client
        .join_alliance_voice("al1", "ch9")
        .await
        .err()
        .unwrap();
    assert!(
        matches!(&e, Error::UnsupportedByHub(c) if c == "voice.alliance"),
        "{e:?}"
    );
    assert_eq!(calls(&home).len(), 1);
    assert!(owner2.verifies.lock().unwrap().is_empty());
    assert!(owner.verifies.lock().unwrap().is_empty());
}

#[tokio::test]
async fn voice_rides_a_lent_stream_and_the_hub_sees_the_join_on_it() {
    let caps = ["channels.voice", "voice.webrtc"];
    let (url, h) = spawn(hub(&caps, &"ab".repeat(32))).await;
    let c = connect(&url).await;
    let stream = c.events(EventsOptions::default());
    stream.when_open(Duration::from_secs(5)).await.unwrap();
    let e = c
        .join_voice_on("ch1", stream, VoiceOptions::default())
        .await
        .err()
        .unwrap();
    assert!(matches!(&e, Error::Voice(VoiceError::Refused(_))), "{e:?}");
    let frames = h.ws_frames.lock().unwrap().clone();
    assert_eq!(
        frames,
        [json!({ "type": "voice_join", "channel_id": "ch1" })]
    );
}

fn cert_of(master_seed: [u8; 32], sub_seed: [u8; 32]) -> SubkeyCert {
    let master = SigningKey::from_bytes(&master_seed);
    let sub = SigningKey::from_bytes(&sub_seed);
    let (m, s) = (
        hex::encode(master.verifying_key().to_bytes()),
        hex::encode(sub.verifying_key().to_bytes()),
    );
    let bytes = SubkeyCert::signing_bytes(&m, &s, "", 1, None, &[]);
    SubkeyCert {
        master_pubkey: m,
        subkey_pubkey: s,
        device_label: String::new(),
        issued_at: 1,
        not_after: None,
        fallback_hubs: vec![],
        signature: hex::encode(master.sign(&bytes).to_bytes()),
    }
}

#[tokio::test]
async fn join_voice_as_publishes_the_dh_key_under_the_signer_and_reaches_the_room() {
    let caps = ["channels.voice", "voice.webrtc"];
    let (url, h) = spawn(hub(&caps, &"ab".repeat(32))).await;
    let id = Identity::device([2; 32], cert_of([1; 32], [2; 32]), None).unwrap();
    let own_dh = id.dh_public_key_hex();
    let master = Identity::from_seed([1; 32]);
    let client = Client::connect(&url, id, fast()).await.unwrap();
    let e = client
        .join_voice_as("ch1", &master, VoiceOptions::default())
        .await
        .err()
        .unwrap();
    assert!(matches!(&e, Error::Voice(VoiceError::Refused(_))), "{e:?}");
    let seated = master.public_key_hex();
    assert_eq!(calls(&h), [format!("PUT dh-key {seated}")]);
    let record = h.dh.lock().unwrap().get(&seated).cloned().unwrap();
    assert_eq!(record["dh_pubkey_hex"], own_dh);
    assert_eq!(
        h.ws_frames.lock().unwrap().clone(),
        [json!({ "type": "voice_join", "channel_id": "ch1" })]
    );
}

#[tokio::test]
async fn a_paired_device_with_a_dh_scalar_joins_and_publishes_the_scalar_key() {
    let caps = ["channels.voice", "voice.webrtc"];
    let (url, h) = spawn(hub(&caps, &"ab".repeat(32))).await;
    let id = Identity::device([2; 32], cert_of([1; 32], [2; 32]), Some([9; 32])).unwrap();
    let scalar_dh = id.dh_public_key_hex();
    let master = Identity::from_seed([1; 32]);
    let client = Client::connect(&url, id, fast()).await.unwrap();
    let e = client
        .join_voice_as("ch1", &master, VoiceOptions::default())
        .await
        .err()
        .unwrap();
    assert!(matches!(&e, Error::Voice(VoiceError::Refused(_))), "{e:?}");
    let seated = master.public_key_hex();
    assert_eq!(calls(&h), [format!("PUT dh-key {seated}")]);
    let record = h.dh.lock().unwrap().get(&seated).cloned().unwrap();
    assert_eq!(record["dh_pubkey_hex"], scalar_dh);
    assert_ne!(scalar_dh, Identity::from_seed([2; 32]).dh_public_key_hex());
}

fn pub32(id: &Identity) -> [u8; 32] {
    hex::decode(id.dh_public_key_hex())
        .unwrap()
        .try_into()
        .unwrap()
}

#[test]
fn a_paired_device_scalar_wrap_opens_on_a_seed_peer_and_back() {
    let scalar = [9u8; 32];
    let paired = Identity::device([2; 32], cert_of([1; 32], [2; 32]), Some(scalar)).unwrap();
    let peer_seed = [7u8; 32];
    let peer = Identity::from_seed(peer_seed);
    let (key, salt) = ([3u8; 32], [4u8; 4]);

    let (ct, nonce) =
        wavvon_identity::voice_key_wrap_with_scalar(&scalar, &pub32(&peer), "ch1", &key, &salt, 5)
            .unwrap();
    let opened =
        wavvon_identity::voice_key_unwrap(&peer_seed, &pub32(&paired), "ch1", &ct, &nonce).unwrap();
    assert_eq!(opened, (key, salt, 5));

    let (ct, nonce) =
        wavvon_identity::voice_key_wrap(&peer_seed, &pub32(&paired), "ch1", &key, &salt, 6)
            .unwrap();
    let opened =
        wavvon_identity::voice_key_unwrap_with_scalar(&scalar, &pub32(&peer), "ch1", &ct, &nonce)
            .unwrap();
    assert_eq!(opened, (key, salt, 6));
}
