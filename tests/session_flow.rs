//! The SDK's session behaviour against an in-process fake hub: retry, re-auth,
//! capability gating, paging and the WebSocket resume. The real-hub check is
//! `examples/smoke.rs`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::StreamExt;
use serde_json::{json, Value};
use wavvon_sdk::apps::{AppNeed, AppNeedStatus, AppProfile};
use wavvon_sdk::retry::RetryPolicy;
use wavvon_sdk::{Client, ConnectOptions, Error, Event, EventsOptions, Identity, SocketState};

struct Mock {
    caps: Vec<&'static str>,
    challenge_429s: AtomicU32,
    logins: AtomicU32,
    valid_token: Mutex<String>,
    me_app_503s: AtomicU32,
    ws_conns: AtomicU32,
    resumes: Mutex<Vec<i64>>,
    /// A kick, ban or leave: the hub refuses every new login.
    refuse_logins: AtomicBool,
    refused_logins: AtomicU32,
    profile: Mutex<Option<Value>>,
    ticket_503s: AtomicU32,
    /// Socket URLs that carried the session token instead of a ticket.
    token_urls: AtomicU32,
}

type Shared = Arc<Mock>;

fn take_one(counter: &AtomicU32) -> bool {
    loop {
        let n = counter.load(Ordering::SeqCst);
        if n == 0 {
            return false;
        }
        if counter
            .compare_exchange(n, n - 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            return true;
        }
    }
}

fn authed(m: &Mock, h: &HeaderMap) -> bool {
    let want = format!("Bearer {}", m.valid_token.lock().unwrap());
    h.get("authorization").and_then(|v| v.to_str().ok()) == Some(want.as_str())
}

async fn info(State(m): State<Shared>) -> Json<Value> {
    Json(json!({ "public_key": "ab".repeat(32), "capabilities": m.caps }))
}

async fn challenge(State(m): State<Shared>) -> Response {
    if take_one(&m.challenge_429s) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    Json(json!({ "challenge": "00".repeat(32), "scheme": "tagged-v2" })).into_response()
}

async fn verify(State(m): State<Shared>, Json(body): Json<Value>) -> Response {
    if body["signature"].as_str().map_or(0, str::len) != 128 {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if m.refuse_logins.load(Ordering::SeqCst) {
        m.refused_logins.fetch_add(1, Ordering::SeqCst);
        return (StatusCode::FORBIDDEN, "banned").into_response();
    }
    let n = m.logins.fetch_add(1, Ordering::SeqCst) + 1;
    let token = format!("tok-{n}");
    *m.valid_token.lock().unwrap() = token.clone();
    Json(json!({ "token": token })).into_response()
}

async fn me_app(State(m): State<Shared>, h: HeaderMap) -> Response {
    if !authed(&m, &h) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if take_one(&m.me_app_503s) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    if m.profile.lock().unwrap().is_none() {
        return (StatusCode::NOT_FOUND, "No app registered for this identity").into_response();
    }
    Json(registration()).into_response()
}

fn registration() -> Value {
    json!({
        "pubkey": "me", "name": "Echo", "commands": [],
        "needs": [
            { "permission": "messages.send", "held": true },
            { "permission": "messages.manage", "channel_id": "c1", "channel_name": "general", "held": false }
        ]
    })
}

async fn put_profile(State(m): State<Shared>, h: HeaderMap, Json(b): Json<Value>) -> Response {
    if !authed(&m, &h) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    *m.profile.lock().unwrap() = Some(b);
    Json(registration()).into_response()
}

async fn me_events(Query(q): Query<HashMap<String, String>>) -> Response {
    if q.get("cursor").map(String::as_str) == Some("1") {
        let gone = json!({"type": "replay_unavailable", "earliest_seq": 40, "earliest_at": 9});
        return (StatusCode::GONE, Json(gone)).into_response();
    }
    StatusCode::SERVICE_UNAVAILABLE.into_response()
}

async fn post_message(State(m): State<Shared>, h: HeaderMap, Json(b): Json<Value>) -> Response {
    if !authed(&m, &h) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(json!({
        "id": "m1", "channel_id": "c", "sender": "s", "content": b["content"], "created_at": 1
    }))
    .into_response()
}

async fn ws_ticket(State(m): State<Shared>, h: HeaderMap) -> Response {
    if !authed(&m, &h) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if take_one(&m.ticket_503s) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    Json(json!({ "ticket": "t1", "expires_in": 30 })).into_response()
}

async fn users(
    State(m): State<Shared>,
    h: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if !authed(&m, &h) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let all: Vec<String> = (0..5).map(|i| format!("u{i}")).collect();
    let limit: usize = q.get("limit").map_or(200, |l| l.parse().unwrap());
    let start = q
        .get("cursor")
        .map_or(0, |c| all.iter().position(|u| u == c).unwrap() + 1);
    let page: Vec<Value> = all
        .iter()
        .skip(start)
        .take(limit)
        .map(|u| json!({ "public_key": u, "online": false, "avatar": null, "birthday": null, "display_name": null, "group_role": null, "name_color": null }))
        .collect();
    Json(page).into_response()
}

async fn ws(
    State(m): State<Shared>,
    Query(q): Query<HashMap<String, String>>,
    up: WebSocketUpgrade,
) -> Response {
    if q.contains_key("token") {
        m.token_urls.fetch_add(1, Ordering::SeqCst);
    }
    let ticketed =
        m.caps.contains(&"ws.ticket") && q.get("ticket").map(String::as_str) == Some("t1");
    if !ticketed && q.get("token") != Some(&*m.valid_token.lock().unwrap()) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    up.on_upgrade(move |socket| serve_ws(m, socket))
}

fn hub_event(seq: i64) -> Message {
    Message::text(
        json!({ "type": "hub_event", "seq": seq, "event": "member.joined",
                "hub_url": "h", "at": 1, "payload": {} })
        .to_string(),
    )
}

async fn serve_ws(m: Shared, mut socket: WebSocket) {
    let conn = m.ws_conns.fetch_add(1, Ordering::SeqCst) + 1;
    let _ = socket
        .send(Message::text(
            json!({ "type": "hello", "live_seq": 0 }).to_string(),
        ))
        .await;
    if conn == 1 {
        let _ = socket.send(hub_event(1)).await;
        let _ = socket.send(hub_event(2)).await;
        let _ = socket
            .send(Message::text(
                json!({ "type": "future_frame", "channel_id": "c" }).to_string(),
            ))
            .await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        return;
    }
    // The client sends a WebSocket ping frame right after connecting; only a close or an
    // error ends the loop, not a frame that is not text.
    while let Some(Ok(frame)) = socket.recv().await {
        let Message::Text(t) = frame else { continue };
        let v: Value = serde_json::from_str(t.as_str()).unwrap();
        if v["type"] == "ping" {
            let _ = socket
                .send(Message::text(
                    json!({ "type": "pong", "nonce": v["nonce"], "outbound_loss_pct": 2.0 })
                        .to_string(),
                ))
                .await;
        }
        if v["type"] == "resume" {
            m.resumes
                .lock()
                .unwrap()
                .push(v["since_seq"].as_i64().unwrap());
            let _ = socket.send(hub_event(3)).await;
            let _ = socket
                .send(Message::text(
                    json!({ "type": "replay_unavailable", "earliest_seq": 9, "earliest_at": 1 })
                        .to_string(),
                ))
                .await;
        }
    }
}

async fn spawn(caps: &[&'static str], challenge_429s: u32, me_app_503s: u32) -> (String, Shared) {
    let mock = Arc::new(Mock {
        caps: caps.to_vec(),
        challenge_429s: AtomicU32::new(challenge_429s),
        logins: AtomicU32::new(0),
        valid_token: Mutex::new(String::new()),
        me_app_503s: AtomicU32::new(me_app_503s),
        ws_conns: AtomicU32::new(0),
        resumes: Mutex::new(Vec::new()),
        refuse_logins: AtomicBool::new(false),
        refused_logins: AtomicU32::new(0),
        profile: Mutex::new(None),
        ticket_503s: AtomicU32::new(0),
        token_urls: AtomicU32::new(0),
    });
    let app = Router::new()
        .route("/info", get(info))
        .route("/auth/challenge", post(challenge))
        .route("/auth/verify", post(verify))
        .route("/me/app", get(me_app))
        .route("/me/app/profile", axum::routing::put(put_profile))
        .route("/me/events", get(me_events))
        .route("/channels/{id}/messages", post(post_message))
        .route("/users", get(users))
        .route("/ws", get(ws))
        .route("/ws/ticket", post(ws_ticket))
        .with_state(mock.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, mock)
}

fn fast() -> ConnectOptions {
    ConnectOptions {
        invite_code: None,
        certifications: Vec::new(),
        retry: RetryPolicy {
            max_attempts: 4,
            base: Duration::from_millis(5),
            cap: Duration::from_millis(20),
        },
        store: None,
        ..Default::default()
    }
}

async fn connect(url: &str) -> Client {
    Client::connect(url, Identity::from_seed([5; 32]), fast())
        .await
        .unwrap()
}

#[tokio::test]
async fn a_429_on_the_challenge_is_retried_not_returned() {
    let (url, mock) = spawn(&["apps.register"], 2, 0).await;
    let client = connect(&url).await;
    assert_eq!(mock.logins.load(Ordering::SeqCst), 1);
    assert!(client.capabilities().has("apps.register"));
}

#[tokio::test]
async fn a_hub_that_never_answers_is_transient_never_an_answer() {
    let (url, _) = spawn(&["apps.register"], 0, 0).await;
    let client = connect(&url).await;
    let err = client.poll_events(None, None).await.unwrap_err();
    assert!(
        matches!(err, Error::Transient { attempts: 4, .. }),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_poll_cursor_outside_the_window_is_replay_unavailable() {
    let (url, _) = spawn(&["apps.register"], 0, 0).await;
    let client = connect(&url).await;
    let err = client.poll_events(Some(1), None).await.unwrap_err();
    assert!(
        matches!(
            err,
            Error::ReplayUnavailable {
                earliest_seq: 40,
                earliest_at: 9
            }
        ),
        "{err:?}"
    );
}

#[tokio::test]
async fn transient_503s_then_a_definitive_404_is_none() {
    let (url, _) = spawn(&["apps.register"], 0, 2).await;
    let client = connect(&url).await;
    assert!(client.app_registration().await.unwrap().is_none());
}

#[tokio::test]
async fn missing_capability_is_a_typed_error_before_any_request() {
    let (url, _) = spawn(&[], 0, 0).await;
    let client = connect(&url).await;
    let err = client
        .put_app_profile(&AppProfile::default())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::UnsupportedByHub(c) if c == "apps.register"));
    assert!(matches!(client.users(2), Err(Error::UnsupportedByHub(_))));
}

#[tokio::test]
async fn needs_are_declared_only_to_a_hub_that_advertises_apps_needs() {
    let needs = vec![
        AppNeed::hub("messages.send"),
        AppNeed::channel("messages.manage", "c1"),
    ];
    let profile = AppProfile {
        name: "Echo".into(),
        needs: Some(needs),
        ..Default::default()
    };

    let (url, mock) = spawn(&["apps.register", "apps.needs"], 0, 0).await;
    let client = connect(&url).await;
    assert!(client.app_registration().await.unwrap().is_none());
    client.put_app_profile(&profile).await.unwrap();
    assert_eq!(
        mock.profile.lock().unwrap().clone().unwrap(),
        json!({
            "name": "Echo",
            "needs": [
                { "permission": "messages.send" },
                { "permission": "messages.manage", "channel_id": "c1" }
            ]
        })
    );
    let read = client.app_registration().await.unwrap().unwrap();
    assert_eq!(
        read.needs.unwrap()[1],
        AppNeedStatus {
            permission: "messages.manage".into(),
            channel_id: Some("c1".into()),
            channel_name: Some("general".into()),
            held: false,
        }
    );

    let (url, old) = spawn(&["apps.register"], 0, 0).await;
    let client = connect(&url).await;
    client.put_app_profile(&profile).await.unwrap();
    assert_eq!(
        old.profile.lock().unwrap().clone().unwrap(),
        json!({ "name": "Echo" })
    );
}

#[tokio::test]
async fn a_dead_session_reauthenticates_by_itself() {
    let (url, mock) = spawn(&["apps.register"], 0, 0).await;
    let client = connect(&url).await;
    *mock.valid_token.lock().unwrap() = "revoked-elsewhere".into();
    let m = client.send_message("chan", "hi", None).await.unwrap();
    assert_eq!(m.content, "hi");
    assert_eq!(mock.logins.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_refused_login_is_not_repeated_by_every_request() {
    let (url, mock) = spawn(&["apps.register"], 0, 0).await;
    let client = connect(&url).await;
    *mock.valid_token.lock().unwrap() = "revoked".into();
    mock.refuse_logins.store(true, Ordering::SeqCst);
    for _ in 0..5 {
        let refused = client.send_message("chan", "hi", None).await;
        assert!(
            matches!(&refused, Err(Error::Status { status: 403, body, .. }) if body == "banned"),
            "{refused:?}"
        );
    }
    assert_eq!(mock.refused_logins.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn users_pager_walks_every_page_through_the_generated_client() {
    let (url, _) = spawn(&["list.cursor"], 0, 0).await;
    let client = connect(&url).await;
    let keys: Vec<String> = client
        .users(2)
        .unwrap()
        .map(|u| u.unwrap().public_key)
        .collect()
        .await;
    assert_eq!(keys, ["u0", "u1", "u2", "u3", "u4"]);
}

#[tokio::test]
async fn websocket_reconnects_and_resumes_from_the_last_seq() {
    let (url, mock) = spawn(&["apps.register"], 0, 0).await;
    let client = connect(&url).await;
    let mut events = client.events(EventsOptions::default());

    let mut seen = Vec::new();
    while seen.len() < 7 {
        let ev = tokio::time::timeout(Duration::from_secs(10), events.next())
            .await
            .expect("event in time")
            .expect("stream open")
            .expect("no fatal error");
        seen.push(ev);
    }
    assert!(matches!(seen[0], Event::Hello { .. }));
    assert!(matches!(&seen[1], Event::Hub(h) if h.seq == 1));
    assert!(matches!(&seen[2], Event::Hub(h) if h.seq == 2));
    assert!(
        matches!(&seen[3], Event::Unknown { kind, raw } if kind == "future_frame" && raw["channel_id"] == "c")
    );
    assert!(matches!(seen[4], Event::Hello { .. }), "second connection");
    assert!(matches!(&seen[5], Event::Hub(h) if h.seq == 3));
    assert!(
        matches!(
            seen[6],
            Event::ReplayUnavailable {
                earliest_seq: 9,
                ..
            }
        ),
        "replay_unavailable must reach the program"
    );
    assert_eq!(*mock.resumes.lock().unwrap(), vec![2]);
    assert_eq!(events.last_seq(), Some(3));
}

#[tokio::test]
async fn websocket_stops_for_good_when_the_hub_refuses_a_fresh_login() {
    let (url, mock) = spawn(&["apps.register"], 0, 0).await;
    let client = connect(&url).await;
    let mut events = client.events(EventsOptions::default());
    let first = tokio::time::timeout(Duration::from_secs(10), events.next()).await;
    assert!(matches!(first, Ok(Some(Ok(Event::Hello { .. })))));
    // The first connection closes on its own; the hub has dropped the session.
    *mock.valid_token.lock().unwrap() = "revoked".into();
    mock.refuse_logins.store(true, Ordering::SeqCst);

    let ended = loop {
        match tokio::time::timeout(Duration::from_secs(10), events.next())
            .await
            .expect("stream ends in time")
        {
            Some(Ok(_)) => continue,
            other => break other,
        }
    };
    assert!(matches!(
        ended,
        Some(Err(Error::Status { status: 403, .. }))
    ));
    assert!(
        events.next().await.is_none(),
        "no reconnect after the refusal"
    );
    assert_eq!(
        *client.state().borrow(),
        wavvon_sdk::ConnectionState::Closed
    );
    assert_eq!(mock.ws_conns.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn pings_feed_connection_stats_and_when_open_resolves() {
    let (url, _mock) = spawn(&["apps.register"], 0, 0).await;
    let client = connect(&url).await;
    let mut events = client.events(EventsOptions {
        ping_interval: Some(Duration::from_millis(20)),
        ..Default::default()
    });
    assert_eq!(events.connection_stats().samples, 0);
    assert_eq!(events.outbound_loss_percent(), None);
    events.when_open(Duration::from_secs(10)).await.unwrap();
    // The first connection drops on its own; the probes run on the second.
    let mut pongs = 0;
    while pongs < 2 {
        let ev = tokio::time::timeout(Duration::from_secs(10), events.next())
            .await
            .expect("event in time")
            .expect("stream open")
            .expect("no fatal error");
        if matches!(ev, Event::Pong { .. }) {
            pongs += 1;
        }
    }
    let stats = events.connection_stats();
    assert!(stats.samples >= 1 && stats.rtt_ms.is_some());
    assert_eq!(events.outbound_loss_percent(), Some(2.0));
    events.reconnect_now();
}

#[tokio::test]
async fn send_raw_reaches_the_hub_untouched() {
    let (url, _mock) = spawn(&["apps.register"], 0, 0).await;
    let client = connect(&url).await;
    let mut events = client.events(EventsOptions::default());
    // The first connection of the mock drops by itself; use the second.
    let mut hellos = 0;
    while hellos < 2 {
        let ev = tokio::time::timeout(Duration::from_secs(10), events.next())
            .await
            .expect("event in time")
            .expect("stream open")
            .expect("no fatal error");
        if matches!(ev, Event::Hello { .. }) {
            hellos += 1;
        }
    }
    events
        .sender()
        .send_raw(json!({ "type": "ping", "nonce": 1 }))
        .await
        .unwrap();
    let mut got = false;
    for _ in 0..8 {
        match tokio::time::timeout(Duration::from_secs(10), events.next()).await {
            Ok(Some(Ok(Event::Pong { nonce: 1, .. }))) => {
                got = true;
                break;
            }
            Ok(Some(Ok(_))) => {}
            other => panic!("{other:?}"),
        }
    }
    assert!(got, "the raw ping was answered");
}

#[tokio::test]
async fn a_rest_relogin_does_not_move_the_socket_state() {
    let (url, mock) = spawn(&["apps.register"], 0, 0).await;
    let client = connect(&url).await;
    let mut events = client.events(EventsOptions::default());
    let mut hellos = 0;
    // The fake hub drops its first socket; the second one stays.
    while hellos < 2 {
        let ev = tokio::time::timeout(Duration::from_secs(10), events.next())
            .await
            .expect("event in time")
            .expect("stream open")
            .expect("no fatal error");
        hellos += u32::from(matches!(ev, Event::Hello { .. }));
    }
    let mut socket = events.socket_states();
    assert_eq!(*socket.borrow_and_update(), SocketState::Open);
    let mut session = client.state();
    session.borrow_and_update();

    *mock.valid_token.lock().unwrap() = "revoked-elsewhere".into();
    client.send_message("chan", "hi", None).await.unwrap();

    assert!(
        session.has_changed().unwrap(),
        "the session logged in again"
    );
    assert!(!socket.has_changed().unwrap(), "the socket never closed");
}

#[tokio::test]
async fn the_socket_url_carries_a_ticket_where_the_hub_offers_one() {
    let (url, _) = spawn(&["ws.ticket"], 0, 0).await;
    let client = connect(&url).await;
    let ws = url.replacen("http", "ws", 1);
    assert_eq!(
        client.socket_url().await.unwrap(),
        format!("{ws}/ws?ticket=t1")
    );

    let (url, _) = spawn(&["apps.register"], 0, 0).await;
    let client = connect(&url).await;
    let ws = url.replacen("http", "ws", 1);
    assert_eq!(
        client.socket_url().await.unwrap(),
        format!("{ws}/ws?token=tok-1")
    );
}

#[tokio::test]
async fn a_failed_ticket_request_never_puts_the_token_in_the_url() {
    let (url, mock) = spawn(&["ws.ticket", "apps.register"], 0, 0).await;
    let client = connect(&url).await;
    mock.ticket_503s.store(1, Ordering::SeqCst);
    let err = client.socket_url().await.unwrap_err();
    assert!(matches!(err, Error::Transient { .. }), "{err:?}");

    mock.ticket_503s.store(2, Ordering::SeqCst);
    let mut events = client.events(EventsOptions::default());
    let first = tokio::time::timeout(Duration::from_secs(10), events.next())
        .await
        .expect("event in time")
        .expect("stream open")
        .expect("no fatal error");
    assert!(matches!(first, Event::Hello { .. }));
    assert_eq!(
        mock.ticket_503s.load(Ordering::SeqCst),
        0,
        "both refusals were met"
    );
    assert_eq!(
        mock.token_urls.load(Ordering::SeqCst),
        0,
        "the token never reached a URL"
    );
}
