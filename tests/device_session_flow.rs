//! A paired device, an adopted session, farm auth, key rotation and the extra
//! verify fields, against an in-process fake hub that records what it is sent.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use wavvon_sdk::auth::{challenge_signing_bytes, SubkeyCert};
use wavvon_sdk::pow::solve_security_level;
use wavvon_sdk::retry::RetryPolicy;
use wavvon_sdk::rotation::rotation_signing_bytes;
use wavvon_sdk::{
    AuthSession, CertificationProvider, Client, ConnectOptions, Error, Identity, RotationHook,
    SessionHook,
};

struct Mock {
    info: Mutex<Value>,
    verifies: Mutex<Vec<(String, Value)>>,
    logins: AtomicU32,
    me_requires_invite: bool,
    joins: Mutex<Vec<String>>,
    canonical: Option<String>,
    scope: Option<&'static str>,
}

type Shared = Arc<Mock>;

fn hub_key() -> String {
    "ab".repeat(32)
}

async fn info(State(m): State<Shared>) -> Json<Value> {
    Json(m.info.lock().unwrap().clone())
}

async fn farm_info() -> Json<Value> {
    Json(json!({ "public_key": "fa".repeat(32) }))
}

async fn challenge() -> Json<Value> {
    Json(json!({ "challenge": "07".repeat(32), "scheme": "tagged-v2" }))
}

fn do_verify(m: &Mock, prefix: &str, body: Value, server_key: &str) -> Response {
    let pubkey = body["public_key"].as_str().unwrap();
    let key: [u8; 32] = hex::decode(pubkey).unwrap().try_into().unwrap();
    let sig: [u8; 64] = hex::decode(body["signature"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let bytes = challenge_signing_bytes(&[7; 32], Some("tagged-v2"), server_key).unwrap();
    let ok = ed25519_dalek::VerifyingKey::from_bytes(&key)
        .unwrap()
        .verify_strict(&bytes, &ed25519_dalek::Signature::from_bytes(&sig))
        .is_ok();
    if !ok {
        return (StatusCode::UNAUTHORIZED, "bad signature").into_response();
    }
    let n = m.logins.fetch_add(1, Ordering::SeqCst) + 1;
    m.verifies.lock().unwrap().push((prefix.into(), body));
    let mut out = json!({ "token": format!("tok-{n}") });
    if let Some(c) = &m.canonical {
        out["canonical_pubkey"] = json!(c);
    }
    if let Some(s) = m.scope {
        out["scope"] = json!(s);
    }
    Json(out).into_response()
}

async fn verify(State(m): State<Shared>, Json(body): Json<Value>) -> Response {
    do_verify(&m, "", body, &hub_key())
}

async fn farm_verify(State(m): State<Shared>, Json(body): Json<Value>) -> Response {
    do_verify(&m, "/farm", body, &"fa".repeat(32))
}

async fn me(State(m): State<Shared>, h: HeaderMap) -> Response {
    let token = h.get("authorization").and_then(|v| v.to_str().ok());
    if m.me_requires_invite && m.joins.lock().unwrap().is_empty() {
        return (StatusCode::FORBIDDEN, "This hub requires an invite code").into_response();
    }
    match token {
        Some("Bearer tok-1" | "Bearer stored") => Json(json!({})).into_response(),
        _ => StatusCode::UNAUTHORIZED.into_response(),
    }
}

async fn post_message(h: HeaderMap, Json(b): Json<Value>) -> Response {
    match h.get("authorization").and_then(|v| v.to_str().ok()) {
        Some("Bearer tok-1" | "Bearer stored") => Json(json!({
            "id": "m1", "channel_id": "c", "sender": "s", "content": b["content"], "created_at": 1
        }))
        .into_response(),
        _ => StatusCode::UNAUTHORIZED.into_response(),
    }
}

async fn join(State(m): State<Shared>, axum::extract::Path(code): axum::extract::Path<String>) {
    m.joins.lock().unwrap().push(code);
}

async fn spawn(
    mutate: impl FnOnce(&str, &mut Value),
    me_requires_invite: bool,
    canonical: Option<&str>,
    scope: Option<&'static str>,
) -> (String, Shared) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let mut info_body = json!({ "public_key": hub_key(), "capabilities": [] });
    mutate(&url, &mut info_body);
    let mock = Arc::new(Mock {
        info: Mutex::new(info_body),
        verifies: Mutex::new(Vec::new()),
        logins: AtomicU32::new(0),
        me_requires_invite,
        joins: Mutex::new(Vec::new()),
        canonical: canonical.map(str::to_string),
        scope,
    });
    let app = Router::new()
        .route("/info", get(info))
        .route("/farm/info", get(farm_info))
        .route("/auth/challenge", post(challenge))
        .route("/auth/verify", post(verify))
        .route("/farm/auth/challenge", post(challenge))
        .route("/farm/auth/verify", post(farm_verify))
        .route("/me", get(me))
        .route("/join/{code}", post(join))
        .route("/channels/{id}/messages", post(post_message))
        .with_state(mock.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, mock)
}

fn fast() -> ConnectOptions {
    ConnectOptions {
        retry: RetryPolicy {
            max_attempts: 3,
            base: Duration::from_millis(5),
            cap: Duration::from_millis(20),
        },
        ..Default::default()
    }
}

fn device(hub: &str) -> (Identity, SubkeyCert) {
    let master = SigningKey::from_bytes(&[1; 32]);
    let subkey = SigningKey::from_bytes(&[2; 32]);
    let master_pub = hex::encode(master.verifying_key().to_bytes());
    let subkey_pub = hex::encode(subkey.verifying_key().to_bytes());
    let fallback_hubs = vec![hub.to_string()];
    let bytes = SubkeyCert::signing_bytes(&master_pub, &subkey_pub, "", 1, None, &fallback_hubs);
    let cert = SubkeyCert {
        master_pubkey: master_pub,
        subkey_pubkey: subkey_pub,
        device_label: String::new(),
        issued_at: 1,
        not_after: None,
        fallback_hubs,
        signature: hex::encode(master.sign(&bytes).to_bytes()),
    };
    (Identity::device([2; 32], cert.clone(), None).unwrap(), cert)
}

#[tokio::test]
async fn a_paired_device_logs_in_with_its_cert_and_every_extra_field() {
    let (url, mock) = spawn(|_, _| {}, false, Some(&"cc".repeat(32)), Some("lobby")).await;
    let (id, cert) = device(&url);
    let master = id.master_public_key_hex();
    let proof = solve_security_level(&id.public_key_hex(), 6);
    let seen = Arc::new(Mutex::new(Vec::<AuthSession>::new()));
    let ctx_seen = Arc::new(Mutex::new(None));
    let (sink, ctx_sink) = (seen.clone(), ctx_seen.clone());
    let client = Client::connect(
        &url,
        id,
        ConnectOptions {
            security: Some(proof),
            challenge_token: Some("lobby-token".into()),
            alliance_voice_grant: Some(json!({ "grant": 1 })),
            certifications: vec![json!({ "static": true })],
            certification_provider: Some(CertificationProvider::new(move |ctx| {
                *ctx_sink.lock().unwrap() = Some(ctx);
                async { vec![json!({ "fresh": true })] }
            })),
            on_session: Some(SessionHook::new(move |s| {
                sink.lock().unwrap().push(s.clone())
            })),
            ..fast()
        },
    )
    .await
    .unwrap();

    let verifies = mock.verifies.lock().unwrap();
    let (_, body) = &verifies[0];
    assert_eq!(body["public_key"], cert.subkey_pubkey);
    assert_eq!(body["subkey_cert"], serde_json::to_value(&cert).unwrap());
    assert_eq!(body["security_nonce"], proof.nonce);
    assert_eq!(body["security_level"], proof.level);
    assert_eq!(body["challenge_token"], "lobby-token");
    assert_eq!(body["alliance_voice_grant"], json!({ "grant": 1 }));
    assert_eq!(
        body["certifications"],
        json!([{ "static": true }, { "fresh": true }])
    );
    let ctx = ctx_seen.lock().unwrap().clone().unwrap();
    assert_eq!(ctx.master_public_key, master);
    assert_eq!(ctx.public_key, cert.subkey_pubkey);
    assert_ne!(client.public_key(), client.canonical_pubkey().unwrap());
    assert_eq!(client.canonical_pubkey().unwrap(), "cc".repeat(32));
    let got = seen.lock().unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].scope, "lobby");
}

#[tokio::test]
async fn a_hub_without_canonical_pubkey_means_the_login_key() {
    let (url, _) = spawn(|_, _| {}, false, None, None).await;
    let client = Client::connect(&url, Identity::from_seed([3; 32]), fast())
        .await
        .unwrap();
    let s = client.session().unwrap();
    assert_eq!(s.canonical_pubkey, client.public_key());
    assert_eq!(s.scope, "member");
}

#[tokio::test]
async fn an_adopted_session_logs_nobody_in_until_the_hub_says_401() {
    let (url, mock) = spawn(|_, _| {}, false, None, None).await;
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = seen.clone();
    let adopted = AuthSession {
        token: "stored".into(),
        scope: "member".into(),
        canonical_pubkey: "dd".repeat(32),
    };
    let client = Client::connect(
        &url,
        Identity::from_seed([3; 32]),
        ConnectOptions {
            session: Some(adopted.clone()),
            on_session: Some(SessionHook::new(move |s| {
                sink.lock().unwrap().push(s.token.clone())
            })),
            ..fast()
        },
    )
    .await
    .unwrap();
    assert_eq!(mock.logins.load(Ordering::SeqCst), 0);
    assert_eq!(client.session(), Some(adopted));
    assert_eq!(client.canonical_pubkey().unwrap(), "dd".repeat(32));
    client
        .send_message("c", "hi", None)
        .await
        .expect("the adopted token is used");
    assert!(seen.lock().unwrap().is_empty());

    let revoked = Client::connect(
        &url,
        Identity::from_seed([3; 32]),
        ConnectOptions {
            session: Some(AuthSession {
                token: "revoked".into(),
                scope: "member".into(),
                canonical_pubkey: "dd".repeat(32),
            }),
            on_session: Some(SessionHook::new({
                let sink = seen.clone();
                move |s| sink.lock().unwrap().push(s.token.clone())
            })),
            ..fast()
        },
    )
    .await
    .unwrap();
    revoked.send_message("c", "hi", None).await.unwrap();
    assert_eq!(*seen.lock().unwrap(), vec!["tok-1".to_string()]);
}

#[tokio::test]
async fn login_goes_to_the_farm_and_the_token_is_admitted_with_the_invite() {
    let (url, mock) = spawn(
        |url, info| info["farm_url"] = json!(format!("{url}/farm")),
        true,
        None,
        None,
    )
    .await;
    let client = Client::connect(
        &url,
        Identity::from_seed([3; 32]),
        ConnectOptions {
            invite_code: Some("CODE 1".into()),
            ..fast()
        },
    )
    .await
    .unwrap();
    assert_eq!(client.session().unwrap().token, "tok-1");
    let verifies = mock.verifies.lock().unwrap();
    assert_eq!(verifies[0].0, "/farm", "signed against the farm's own key");
    assert_eq!(*mock.joins.lock().unwrap(), vec!["CODE 1".to_string()]);
}

#[tokio::test]
async fn an_invite_only_hub_without_a_code_refuses_the_farm_token() {
    let (url, _) = spawn(
        |url, info| info["farm_url"] = json!(format!("{url}/farm")),
        true,
        None,
        None,
    )
    .await;
    let err = Client::connect(&url, Identity::from_seed([3; 32]), fast())
        .await
        .err()
        .unwrap();
    assert!(matches!(err, Error::Status { status: 403, .. }), "{err:?}");
}

#[tokio::test]
async fn a_paired_device_and_no_farm_auth_log_in_at_the_hub() {
    let farm = |url: &str, info: &mut Value| info["farm_url"] = json!(format!("{url}/farm"));
    let (url, mock) = spawn(farm, false, None, None).await;
    let (id, _) = device(&url);
    Client::connect(&url, id, fast()).await.unwrap();
    let (url2, mock2) = spawn(farm, false, None, None).await;
    Client::connect(
        &url2,
        Identity::from_seed([3; 32]),
        ConnectOptions {
            no_farm_auth: true,
            ..fast()
        },
    )
    .await
    .unwrap();
    assert_eq!(mock.verifies.lock().unwrap()[0].0, "");
    assert_eq!(mock2.verifies.lock().unwrap()[0].0, "");
}

#[tokio::test]
async fn a_farm_url_on_another_origin_is_ignored() {
    let (url, mock) = spawn(
        |_, info| info["farm_url"] = json!("http://evil.example"),
        false,
        None,
        None,
    )
    .await;
    Client::connect(&url, Identity::from_seed([3; 32]), fast())
        .await
        .unwrap();
    assert_eq!(mock.verifies.lock().unwrap()[0].0, "");
}

fn rotation(old: &SigningKey, new_pub: &str, at: u64) -> Value {
    let old_pub = hex::encode(old.verifying_key().to_bytes());
    let sig = old.sign(&rotation_signing_bytes(&old_pub, new_pub, at));
    json!({
        "old_pubkey": old_pub,
        "new_pubkey": new_pub,
        "effective_at": at,
        "signature": hex::encode(sig.to_bytes()),
    })
}

#[tokio::test]
async fn an_endorsed_hub_key_rotation_is_followed_and_reported() {
    let old = SigningKey::from_bytes(&[8; 32]);
    let old_pub = hex::encode(old.verifying_key().to_bytes());
    let seen = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let sink = seen.clone();
    let (url, _) = spawn(
        |_, info| info["rotation"] = rotation(&old, &hub_key(), 5),
        false,
        None,
        None,
    )
    .await;
    Client::connect(
        &url,
        Identity::from_seed([3; 32]),
        ConnectOptions {
            hub_public_key: Some(old_pub.clone()),
            on_hub_key_rotation: Some(RotationHook::new(move |o, n| {
                sink.lock().unwrap().push((o.into(), n.into()))
            })),
            ..fast()
        },
    )
    .await
    .unwrap();
    assert_eq!(*seen.lock().unwrap(), vec![(old_pub, hub_key())]);
}

#[tokio::test]
async fn an_unendorsed_or_forged_key_change_is_a_different_hub() {
    let old = SigningKey::from_bytes(&[8; 32]);
    let old_pub = hex::encode(old.verifying_key().to_bytes());
    let stranger = SigningKey::from_bytes(&[9; 32]);
    let mut forged = rotation(&stranger, &hub_key(), 5);
    forged["old_pubkey"] = json!(old_pub);
    for rot in [Value::Null, forged] {
        let (url, _) = spawn(|_, info| info["rotation"] = rot, false, None, None).await;
        let err = Client::connect(
            &url,
            Identity::from_seed([3; 32]),
            ConnectOptions {
                hub_public_key: Some(old_pub.clone()),
                ..fast()
            },
        )
        .await
        .err()
        .unwrap();
        assert!(matches!(err, Error::HubIdentityChanged { .. }), "{err:?}");
    }
}
