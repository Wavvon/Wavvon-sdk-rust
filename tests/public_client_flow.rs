//! The session-less client against an in-process fake hub: retry, the
//! caller's attempt budget, and a 401 that never turns into a login.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;
use wavvon_sdk::retry::RetryPolicy;
use wavvon_sdk::{hub_info, Error, HubCallOptions, PublicClient};

#[derive(Default)]
struct Mock {
    info_503s: AtomicU32,
    info_calls: AtomicU32,
    logins: AtomicU32,
}

async fn info(State(m): State<Arc<Mock>>) -> Response {
    m.info_calls.fetch_add(1, Ordering::SeqCst);
    if m.info_503s.load(Ordering::SeqCst) > 0 {
        m.info_503s.fetch_sub(1, Ordering::SeqCst);
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    Json(json!({
        "name": "Fake", "public_key": "ab".repeat(32), "version": "0.0.0",
        "description": null, "icon": null, "capabilities": ["list.cursor"],
        "badges": [], "birthdays_enabled": false, "challenge_mode": "off",
        "emoji_count": 0, "invite_only": false, "lan_mode": false,
        "max_attachment_bytes": 1, "message_disclosures": [], "min_security_level": 0,
        "nsfw": false, "rotation": {}, "self_tag_emoji": {}, "self_tags": [],
        "spoken_languages": [], "a_field_from_a_newer_hub": 1
    }))
    .into_response()
}

async fn login(State(m): State<Arc<Mock>>) -> Response {
    m.logins.fetch_add(1, Ordering::SeqCst);
    StatusCode::OK.into_response()
}

async fn spawn(info_503s: u32) -> (String, Arc<Mock>) {
    let mock = Arc::new(Mock {
        info_503s: AtomicU32::new(info_503s),
        ..Default::default()
    });
    let app = Router::new()
        .route("/info", get(info))
        .route("/channels", get(|| async { StatusCode::UNAUTHORIZED }))
        .route("/auth/challenge", post(login))
        .with_state(mock.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, mock)
}

fn opts(max_attempts: u32) -> HubCallOptions {
    HubCallOptions {
        retry: RetryPolicy {
            max_attempts,
            base: Duration::from_millis(5),
            cap: Duration::from_millis(20),
        },
        ..Default::default()
    }
}

#[tokio::test]
async fn hub_info_retries_a_503_and_reads_the_answer() {
    let (url, mock) = spawn(2).await;
    let info = hub_info(&url, &opts(3)).await.unwrap();
    assert_eq!(info.name, "Fake");
    assert_eq!(info.capabilities, vec!["list.cursor".to_string()]);
    assert_eq!(mock.info_calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn one_attempt_means_one_request_and_a_transient_error() {
    let (url, mock) = spawn(5).await;
    let err = hub_info(&url, &opts(1)).await.unwrap_err();
    assert!(
        matches!(err, Error::Transient { attempts: 1, .. }),
        "{err:?}"
    );
    assert_eq!(mock.info_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_401_is_an_answer_and_never_a_login() {
    let (url, mock) = spawn(0).await;
    let client = PublicClient::new(&url, &opts(3)).unwrap();
    let err = client
        .call(|api| async move { api.list_channels().send().await })
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Status { status: 401, .. }), "{err:?}");
    assert_eq!(mock.logins.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_hub_that_is_not_there_is_transient() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let err = hub_info(&url, &opts(2)).await.unwrap_err();
    assert!(
        matches!(err, Error::Transient { attempts: 2, .. }),
        "{err:?}"
    );
}

#[test]
fn a_url_that_is_not_http_is_refused() {
    assert!(matches!(
        PublicClient::new("ftp://hub", &HubCallOptions::default()),
        Err(Error::Url(_))
    ));
}

async fn spawn_old_hub() -> String {
    let app = Router::new().route(
        "/info",
        get(|| async {
            Json(json!({
                "name": "Old", "public_key": "cd".repeat(32), "capabilities": [],
                "challenge_mode": "captcha", "something_new": { "a": 1 }
            }))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

#[tokio::test]
async fn an_answer_outside_the_spec_is_refused_typed_and_kept_whole_as_json() {
    let url = spawn_old_hub().await;
    assert!(matches!(
        hub_info(&url, &opts(1)).await,
        Err(Error::Decode(_))
    ));
    let client = PublicClient::new(&url, &opts(1)).unwrap();
    let info = client
        .call_json(|api| async move { api.get_info().send().await })
        .await
        .unwrap();
    assert_eq!(info["name"], "Old");
    assert_eq!(info["challenge_mode"], "captcha");
    assert_eq!(info["something_new"]["a"], 1);
}

#[tokio::test]
async fn call_json_keeps_the_typed_errors() {
    let (url, mock) = spawn(0).await;
    let client = PublicClient::new(&url, &opts(3)).unwrap();
    let err = client
        .call_json(|api| async move { api.list_channels().send().await })
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Status { status: 401, .. }), "{err:?}");
    assert_eq!(mock.logins.load(Ordering::SeqCst), 0);
    let info = client
        .call_json(|api| async move { api.get_info().send().await })
        .await
        .unwrap();
    assert_eq!(info["a_field_from_a_newer_hub"], 1);
}

#[tokio::test]
async fn a_refusal_the_spec_declares_keeps_the_hubs_words() {
    let app = Router::new().route(
        "/challenge/new",
        get(|| async {
            (
                StatusCode::NOT_FOUND,
                [
                    ("x-wavvon-error-code", "challenges_are_disabled"),
                    ("x-wavvon-error-args", r#"["x"]"#),
                ],
                "Challenges are disabled",
            )
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = PublicClient::new(&url, &opts(1)).unwrap();
    for json in [false, true] {
        let err = if json {
            client
                .call_json(|api| async move { api.get_new_challenge().pubkey("ab").send().await })
                .await
                .unwrap_err()
        } else {
            client
                .call(|api| async move { api.get_new_challenge().pubkey("ab").send().await })
                .await
                .map(|_| ())
                .unwrap_err()
        };
        assert!(
            matches!(&err, Error::Status { status: 404, body, code, args } if body == "Challenges are disabled" && code.as_deref() == Some("challenges_are_disabled") && args == &["x".to_string()]),
            "{err:?}"
        );
    }
}
