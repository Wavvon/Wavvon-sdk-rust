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
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use wavvon_identity::{ControlChain, DeviceKeyRecord};
use wavvon_sdk::error::VoiceError;
use wavvon_sdk::events::{ClientMessage, WhisperTarget};
use wavvon_sdk::retry::RetryPolicy;
use wavvon_sdk::voice::VoiceOptions;
use wavvon_sdk::{Client, ConnectOptions, CreateIdentityOptions, Error, EventsOptions, Identity};

#[derive(Default)]
struct Hub {
    caps: Vec<&'static str>,
    key: String,
    owner: Mutex<Option<(String, String)>>,
    calls: Mutex<Vec<String>>,
    verifies: Mutex<Vec<Value>>,
    ws_frames: Mutex<Vec<Value>>,
    records: Mutex<HashMap<String, DeviceKeyRecord>>,
    deny_kick: bool,
    designation: Mutex<Option<Value>>,
    chain: Mutex<Option<ControlChain>>,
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

async fn designation(State(h): State<S>) -> Response {
    use axum::response::IntoResponse;
    match h.designation.lock().unwrap().clone() {
        Some(v) => Json(v).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn ok() -> StatusCode {
    StatusCode::OK
}

async fn put_keys(
    State(h): State<S>,
    Path(master): Path<String>,
    Json(b): Json<Value>,
) -> StatusCode {
    let record: DeviceKeyRecord = serde_json::from_value(b["record"].clone()).unwrap();
    let chain = h.chain.lock().unwrap().clone().unwrap();
    if record.verify(&chain).is_err() || record.identity_id != master {
        return StatusCode::BAD_REQUEST;
    }
    note(&h, format!("PUT device-keys {master}"));
    h.records.lock().unwrap().insert(master, record);
    StatusCode::OK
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
        .route("/identity/{pk}/designation", get(designation).post(ok))
        .route("/identity/{pk}/devices", post(ok))
        .route("/identity/{pk}/device-keys", axum::routing::put(put_keys))
        .route("/identity/{pk}/device-keys/{id}/seen", post(ok))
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

/// A controlled identity whose home hub is `url`, published on the fake hub.
fn controlled(url: &str, h: &Hub) -> Identity {
    let id = Identity::create(CreateIdentityOptions {
        device_label: "laptop".into(),
        ..Default::default()
    })
    .unwrap();
    let list = id
        .sign_home_hub_list(vec![url.to_string()], 1, Some(2))
        .unwrap();
    *h.designation.lock().unwrap() = Some(serde_json::to_value(list).unwrap());
    *h.chain.lock().unwrap() = id.chain();
    id
}

async fn connect_as(url: &str, id: Identity) -> Client {
    Client::connect(url, id, fast()).await.unwrap()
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
    let id = controlled(&home_url, &home);
    (connect_as(&home_url, id).await, home, owner)
}

#[tokio::test]
async fn alliance_voice_logs_in_on_the_owner_with_the_grant_and_joins_there() {
    let caps = [
        "channels.voice",
        "voice.webrtc",
        "voice.alliance",
        "dms.devices",
        "voice.devicekeys",
    ];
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
    let master = client.identity().identity_id();
    // The record goes to the home hub; the owning hub only sees it in the join.
    assert_eq!(
        calls(&home),
        [
            "voice-grant al1 \"ch9\"".to_string(),
            format!("PUT device-keys {master}")
        ]
    );
    let v = owner.verifies.lock().unwrap().clone();
    assert_eq!(v.len(), 1);
    assert_eq!(
        v[0]["alliance_voice_grant"]["payload"]["alliance_id"],
        "al1"
    );
    let me = client.public_key();
    assert_eq!(v[0]["public_key"], me);
    assert!(calls(&owner).is_empty());
    assert!(home.ws_frames.lock().unwrap().is_empty());
    let frames = owner.ws_frames.lock().unwrap().clone();
    assert_join(&frames[0], "ch9", &home.records.lock().unwrap()[&master]);
}

#[tokio::test]
async fn alliance_voice_needs_the_capability_on_both_hubs_before_signing() {
    let on = [
        "channels.voice",
        "voice.webrtc",
        "voice.alliance",
        "dms.devices",
        "voice.devicekeys",
    ];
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
    // Only the grant: nothing is published for a room that cannot be joined.
    assert_eq!(calls(&home), [r#"voice-grant al1 "ch9""#]);
    assert!(owner2.verifies.lock().unwrap().is_empty());
    assert!(owner.verifies.lock().unwrap().is_empty());
}

#[tokio::test]
async fn voice_rides_a_lent_stream_and_the_hub_sees_the_join_on_it() {
    let caps = [
        "channels.voice",
        "voice.webrtc",
        "dms.devices",
        "voice.devicekeys",
    ];
    let (url, h) = spawn(hub(&caps, &"ab".repeat(32))).await;
    let id = controlled(&url, &h);
    let iid = id.identity_id();
    let c = connect_as(&url, id).await;
    let stream = c.events(EventsOptions::default());
    stream.when_open(Duration::from_secs(5)).await.unwrap();
    let e = c
        .join_voice_on("ch1", stream, VoiceOptions::default())
        .await
        .err()
        .unwrap();
    assert!(matches!(&e, Error::Voice(VoiceError::Refused(_))), "{e:?}");
    let frames = h.ws_frames.lock().unwrap().clone();
    assert_eq!(frames.len(), 1);
    assert_join(&frames[0], "ch1", &h.records.lock().unwrap()[&iid]);
}

fn assert_join(frame: &Value, channel: &str, published: &DeviceKeyRecord) {
    assert_eq!(frame["type"], "voice_join");
    assert_eq!(frame["channel_id"], channel);
    let sent: DeviceKeyRecord = serde_json::from_value(frame["device_record"].clone()).unwrap();
    assert_eq!(&sent, published, "the join carries the published record");
    let chain: Vec<wavvon_identity::ControlRecord> =
        serde_json::from_value(frame["device_chain"].clone()).unwrap();
    assert_eq!(chain[0].identity_id, published.identity_id);
}

#[tokio::test]
async fn voice_needs_device_keys_on_the_hub() {
    let (url, h) = spawn(hub(&["channels.voice", "voice.webrtc"], &"ab".repeat(32))).await;
    let e = connect(&url).await.join_voice("ch1").await.err().unwrap();
    assert!(
        matches!(&e, Error::UnsupportedByHub(c) if c == "voice.devicekeys"),
        "{e:?}"
    );
    assert!(h.ws_frames.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_controlled_identity_joins_with_its_record_and_chain_under_its_identity_id() {
    let caps = [
        "channels.voice",
        "voice.webrtc",
        "dms.devices",
        "voice.devicekeys",
    ];
    let (url, h) = spawn(hub(&caps, &"ab".repeat(32))).await;
    let id = controlled(&url, &h);
    let iid = id.identity_id();
    let sub = id.public_key_hex();
    let client = connect_as(&url, id).await;
    let e = client.join_voice("ch1").await.err().unwrap();
    assert!(matches!(&e, Error::Voice(VoiceError::Refused(_))), "{e:?}");
    assert_eq!(calls(&h), [format!("PUT device-keys {iid}")]);
    let record = h.records.lock().unwrap()[&iid].clone();
    assert_eq!(record.signer_pubkey, sub);
    assert_join(&h.ws_frames.lock().unwrap()[0], "ch1", &record);
}

#[tokio::test]
async fn voice_without_a_home_hub_joins_with_its_record_and_designates_nothing() {
    let caps = [
        "channels.voice",
        "voice.webrtc",
        "dms.devices",
        "voice.devicekeys",
    ];
    let (url, h) = spawn(hub(&caps, &"ab".repeat(32))).await;
    let id = Identity::create(CreateIdentityOptions::default()).unwrap();
    let client = connect_as(&url, id).await;
    let record = client.devices().own_record().unwrap();
    let e = client.join_voice("ch1").await.err().unwrap();
    assert!(matches!(&e, Error::Voice(VoiceError::Refused(_))), "{e:?}");
    assert!(
        calls(&h).is_empty(),
        "nothing published, no home hub chosen"
    );
    assert_join(&h.ws_frames.lock().unwrap()[0], "ch1", &record);
}
