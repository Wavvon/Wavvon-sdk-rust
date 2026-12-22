//! The non-JSON operations against an in-process fake hub: what reaches the
//! hub, and the same bytes sent again after a 401 and after a 429.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post, put};
use axum::{Json, Router};
use serde_json::{json, Value};
use wavvon_sdk::retry::RetryPolicy;
use wavvon_sdk::{Client, ConnectOptions, Error, FilePart, Identity};

#[derive(Default)]
struct Hub {
    logins: AtomicU32,
    calls: AtomicU32,
    /// Statuses answered before the real answer, in order.
    script: Mutex<Vec<u16>>,
    seen: Mutex<Vec<(String, Vec<u8>)>>,
}

type Shared = Arc<Hub>;

async fn info() -> Json<Value> {
    Json(json!({ "public_key": "ab".repeat(32), "capabilities": [] }))
}

async fn challenge() -> Json<Value> {
    Json(json!({ "challenge": "00".repeat(32), "scheme": "tagged-v2" }))
}

async fn verify(State(h): State<Shared>) -> Json<Value> {
    let n = h.logins.fetch_add(1, Ordering::SeqCst) + 1;
    Json(json!({ "token": format!("tok-{n}") }))
}

async fn ws(up: WebSocketUpgrade) -> Response {
    up.on_upgrade(|_socket| async {})
}

fn take(h: &Hub, headers: &HeaderMap, body: Bytes) -> Option<StatusCode> {
    h.calls.fetch_add(1, Ordering::SeqCst);
    let ct = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    h.seen.lock().unwrap().push((ct, body.to_vec()));
    let mut script = h.script.lock().unwrap();
    (!script.is_empty()).then(|| StatusCode::from_u16(script.remove(0)).unwrap())
}

async fn upload(State(h): State<Shared>, headers: HeaderMap, body: Bytes) -> Response {
    if let Some(s) = take(&h, &headers, body) {
        return s.into_response();
    }
    (
        StatusCode::CREATED,
        Json(json!({
            "id": "att1", "name": "a.png", "mime": "image/webp", "size": 2,
            "kind": "image", "state": "ok", "url": "/attachments/att1"
        })),
    )
        .into_response()
}

async fn theme(State(h): State<Shared>, headers: HeaderMap, body: Bytes) -> Response {
    if let Some(s) = take(&h, &headers, body) {
        return s.into_response();
    }
    (StatusCode::BAD_REQUEST, "bad package").into_response()
}

async fn spawn(script: Vec<u16>) -> (Client, Shared) {
    let hub = Arc::new(Hub {
        script: Mutex::new(script),
        ..Default::default()
    });
    let app = Router::new()
        .route("/info", get(info))
        .route("/auth/challenge", post(challenge))
        .route("/auth/verify", post(verify))
        .route("/ws", any(ws))
        .route("/channels/{id}/upload", post(upload))
        .route("/alliances/{a}/channels/{id}/attachments", post(upload))
        .route("/hub/themes/{id}", put(theme))
        .with_state(hub.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let opts = ConnectOptions {
        retry: RetryPolicy {
            max_attempts: 4,
            base: Duration::from_millis(5),
            cap: Duration::from_millis(20),
        },
        ..Default::default()
    };
    let client = Client::connect(&url, Identity::from_seed([7; 32]), opts)
        .await
        .unwrap();
    (client, hub)
}

#[tokio::test]
async fn a_file_for_an_alliance_channel_goes_to_the_alliance_route() {
    let (client, hub) = spawn(vec![]).await;
    let file = FilePart::new("voice-message-1.webm", vec![0x1a, 0x45]).mime("audio/webm");
    let att = client
        .upload_alliance_channel_file::<wavvon_sdk::generated::types::AttachmentRef>(
            "all 1", "chan 1", &file, false,
        )
        .await
        .unwrap();
    assert_eq!(att.id, "att1");
    let seen = hub.seen.lock().unwrap();
    let text = String::from_utf8_lossy(&seen[0].1);
    assert!(text.contains("filename=\"voice-message-1.webm\""), "{text}");
    assert!(!text.contains("as_file"), "{text}");
}

#[tokio::test]
async fn an_upload_survives_a_401_and_a_429_with_the_same_bytes() {
    let (client, hub) = spawn(vec![401, 429]).await;
    let file = FilePart::new("a.png", vec![0x89, b'P']).mime("image/png");
    let att = client
        .upload_channel_file::<wavvon_sdk::generated::types::AttachmentRef>("chan 1", &file, true)
        .await
        .unwrap();
    assert_eq!(att.id, "att1");
    assert_eq!(hub.calls.load(Ordering::SeqCst), 3);
    assert_eq!(hub.logins.load(Ordering::SeqCst), 2);
    let seen = hub.seen.lock().unwrap();
    assert!(
        seen.iter().all(|s| s == &seen[0]),
        "every attempt sent the same body"
    );
    let (ct, body) = &seen[0];
    assert!(ct.starts_with("multipart/form-data; boundary="), "{ct}");
    let text = String::from_utf8_lossy(body);
    assert!(
        text.contains("name=\"file\"; filename=\"a.png\"\r\nContent-Type: image/png"),
        "{text}"
    );
    assert!(text.contains("name=\"as_file\"\r\n\r\ntrue"), "{text}");
}

#[tokio::test]
async fn a_package_goes_as_a_zip_and_a_refusal_is_the_hubs_answer() {
    let (client, hub) = spawn(vec![]).await;
    let err = client
        .replace_hub_theme::<serde_json::Value>("t/1", b"PK\x03\x04")
        .await
        .unwrap_err();
    assert!(
        matches!(&err, Error::Status { status: 400, body, .. } if body == "bad package"),
        "{err:?}"
    );
    let seen = hub.seen.lock().unwrap();
    assert_eq!(seen[0].0, "application/zip");
    assert_eq!(seen[0].1, b"PK\x03\x04");
}

#[tokio::test]
async fn a_write_answered_503_is_not_sent_again() {
    let (client, hub) = spawn(vec![503, 503]).await;
    let err = client
        .upload_channel_file::<serde_json::Value>("c", &FilePart::new("a", vec![1]), false)
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Transient { attempts: 1, .. }),
        "{err:?}"
    );
    assert_eq!(hub.calls.load(Ordering::SeqCst), 1);
}
