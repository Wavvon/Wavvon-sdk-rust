//! Writes are repeated only when the hub refused before acting (429). The fake
//! hub is a raw TCP server so it can also drop a connection without answering.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::Method;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use wavvon_sdk::retry::RetryPolicy;
use wavvon_sdk::{Client, ConnectOptions, Error, Identity};

#[derive(Clone, Copy)]
enum Reply {
    Status(u16),
    Drop,
}

#[derive(Default)]
struct Script {
    replies: VecDeque<Reply>,
    messages_seen: u32,
    verifies: u32,
}

async fn respond(sock: &mut tokio::net::TcpStream, status: u16, body: &str) {
    let head = format!(
        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = sock.write_all(head.as_bytes()).await;
}

async fn serve(script: Arc<Mutex<Script>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            let script = script.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let (head_end, len) = loop {
                    let n = sock.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..i]).to_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        break (i + 4, len);
                    }
                };
                while buf.len() < head_end + len {
                    let n = sock.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let line = String::from_utf8_lossy(&buf)
                    .lines()
                    .next()
                    .unwrap()
                    .to_string();
                if line.starts_with("GET /info ") {
                    respond(&mut sock, 200, r#"{"public_key":"abab","capabilities":[]}"#).await;
                } else if line.starts_with("POST /auth/challenge ") {
                    let c = "00".repeat(32);
                    respond(
                        &mut sock,
                        200,
                        &format!(r#"{{"challenge":"{c}","scheme":"tagged-v2"}}"#),
                    )
                    .await;
                } else if line.starts_with("POST /auth/verify ") {
                    script.lock().unwrap().verifies += 1;
                    respond(&mut sock, 200, r#"{"token":"tok"}"#).await;
                } else {
                    let reply = {
                        let mut s = script.lock().unwrap();
                        s.messages_seen += 1;
                        s.replies.pop_front().unwrap_or(Reply::Status(200))
                    };
                    match reply {
                        Reply::Drop => {}
                        Reply::Status(200) => {
                            respond(
                                &mut sock,
                                200,
                                r#"{"id":"m1","channel_id":"c","sender":"s","sender_name":null,"content":"hi","created_at":1,"edited_at":null,"reply_to":null,"reply_count":0,"attachments":[],"components":[],"embeds":[],"reactions":[]}"#,
                            )
                            .await
                        }
                        Reply::Status(s) => respond(&mut sock, s, "{}").await,
                    }
                }
            });
        }
    });
    url
}

async fn setup(replies: &[Reply]) -> (Client, Arc<Mutex<Script>>) {
    let script = Arc::new(Mutex::new(Script {
        replies: replies.iter().copied().collect(),
        messages_seen: 0,
        verifies: 0,
    }));
    let url = serve(script.clone()).await;
    let opts = ConnectOptions {
        retry: RetryPolicy {
            max_attempts: 4,
            base: Duration::from_millis(5),
            cap: Duration::from_millis(20),
        },
        ..Default::default()
    };
    let client = Client::connect(&url, Identity::from_seed([5; 32]), opts)
        .await
        .unwrap();
    (client, script)
}

fn seen(s: &Arc<Mutex<Script>>) -> u32 {
    s.lock().unwrap().messages_seen
}

async fn generated_write(client: &Client) -> wavvon_sdk::Result<()> {
    client
        .call(|api| async move {
            api.create_channel_message()
                .channel_id("c")
                .body_map(|b| b.content("hi"))
                .send()
                .await
        })
        .await
        .map(|_| ())
}

#[tokio::test]
async fn a_write_answered_502_is_sent_once() {
    let (client, script) = setup(&[Reply::Status(502); 4]).await;
    let err = client.send_message("c", "hi", None).await.unwrap_err();
    assert!(
        matches!(err, Error::Transient { attempts: 1, .. }),
        "{err:?}"
    );
    assert_eq!(seen(&script), 1);
}

#[tokio::test]
async fn a_write_answered_429_then_200_is_sent_again() {
    let (client, script) = setup(&[Reply::Status(429)]).await;
    client.send_message("c", "hi", None).await.unwrap();
    assert_eq!(seen(&script), 2);
}

#[tokio::test]
async fn a_write_whose_connection_drops_is_not_repeated() {
    let (client, script) = setup(&[Reply::Drop; 4]).await;
    let err = client.send_message("c", "hi", None).await.unwrap_err();
    assert!(
        matches!(err, Error::Transient { attempts: 1, .. }),
        "{err:?}"
    );
    assert_eq!(seen(&script), 1);
}

#[tokio::test]
async fn a_generated_write_answered_502_is_sent_once() {
    let (client, script) = setup(&[Reply::Status(502); 4]).await;
    let err = generated_write(&client).await.unwrap_err();
    assert!(
        matches!(err, Error::Transient { attempts: 1, .. }),
        "{err:?}"
    );
    assert_eq!(seen(&script), 1);
}

#[tokio::test]
async fn a_generated_write_answered_429_then_200_is_sent_again() {
    let (client, script) = setup(&[Reply::Status(429)]).await;
    generated_write(&client).await.unwrap();
    assert_eq!(seen(&script), 2);
}

#[tokio::test]
async fn a_generated_write_whose_connection_drops_is_not_repeated() {
    let (client, script) = setup(&[Reply::Drop; 4]).await;
    let err = generated_write(&client).await.unwrap_err();
    assert!(
        matches!(err, Error::Transient { attempts: 1, .. }),
        "{err:?}"
    );
    assert_eq!(seen(&script), 1);
}

#[tokio::test]
async fn request_post_answered_502_is_sent_once() {
    let (client, script) = setup(&[Reply::Status(502); 4]).await;
    let err = client
        .request(Method::POST, "/x", &[], Some(&json!({"a": 1})))
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Transient { attempts: 1, .. }),
        "{err:?}"
    );
    assert_eq!(seen(&script), 1);
}

#[tokio::test]
async fn request_post_answered_429_is_sent_again() {
    let (client, script) = setup(&[Reply::Status(429)]).await;
    let resp = client
        .request(Method::POST, "/x", &[], Some(&json!({"a": 1})))
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(seen(&script), 2);
}

#[tokio::test]
async fn request_get_answered_502_is_repeated() {
    let (client, script) = setup(&[Reply::Status(502)]).await;
    let resp = client
        .request(Method::GET, "/x", &[("q", "1".into())], None)
        .await
        .unwrap();
    assert!(resp.is_success());
    assert_eq!(seen(&script), 2);
}

#[tokio::test]
async fn request_answers_a_4xx_as_a_response() {
    let (client, script) = setup(&[Reply::Status(404)]).await;
    let resp = client.request(Method::GET, "/x", &[], None).await.unwrap();
    assert_eq!(resp.status, 404);
    assert!(matches!(
        resp.json::<Value>(),
        Err(Error::Status { status: 404, .. })
    ));
    assert_eq!(seen(&script), 1);
}

#[tokio::test]
async fn request_401_logs_in_again_then_succeeds() {
    let (client, script) = setup(&[Reply::Status(401)]).await;
    let before = script.lock().unwrap().verifies;
    let resp = client
        .request(Method::POST, "/x", &[], Some(&json!({})))
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(seen(&script), 2);
    assert_eq!(script.lock().unwrap().verifies, before + 1);
}

#[tokio::test]
async fn request_raw_is_sent_once_on_502() {
    let (client, script) = setup(&[Reply::Status(502); 4]).await;
    let err = client
        .request_raw(
            Method::GET,
            "/x",
            &[],
            "multipart/form-data; boundary=b",
            "--b--",
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Transient { attempts: 1, .. }),
        "{err:?}"
    );
    assert_eq!(seen(&script), 1);
}

#[tokio::test]
async fn request_raw_401_logs_in_again_and_returns_the_401() {
    let (client, script) = setup(&[Reply::Status(401)]).await;
    let before = script.lock().unwrap().verifies;
    let resp = client
        .request_raw(
            Method::POST,
            "/x",
            &[],
            "application/octet-stream",
            vec![1u8, 2],
        )
        .await
        .unwrap();
    assert_eq!(resp.status, 401);
    assert_eq!(seen(&script), 1);
    assert_eq!(script.lock().unwrap().verifies, before + 1);
    let again = client
        .request_raw(
            Method::POST,
            "/x",
            &[],
            "application/octet-stream",
            vec![1u8, 2],
        )
        .await
        .unwrap();
    assert_eq!(again.status, 200);
}

#[tokio::test]
async fn a_transient_error_keeps_what_the_hub_said() {
    let (client, _) = setup(&[Reply::Status(502)]).await;
    let err = client
        .request(Method::POST, "/x", &[], Some(&json!({})))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, Error::Transient { last, answer: Some(a), .. }
            if last == "HTTP 502: {}" && a.status == 502 && a.text() == "{}"),
        "{err:?}"
    );
    let (client, _) = setup(&[Reply::Status(502)]).await;
    let err = client
        .request_raw(Method::POST, "/x", &[], "text/plain", "x")
        .await
        .unwrap_err();
    assert!(
        matches!(&err, Error::Transient { last, answer: Some(a), .. }
            if last == "HTTP 502: {}" && a.status == 502 && a.text() == "{}"),
        "{err:?}"
    );
}

async fn raw_write(client: &Client) -> wavvon_sdk::Result<wavvon_sdk::HubResponse> {
    client
        .call_raw(|api| async move {
            api.create_channel_message()
                .channel_id("c")
                .body_map(|b| b.content("hi"))
                .send()
                .await
        })
        .await
}

#[tokio::test]
async fn call_raw_hands_back_any_answer_and_fails_only_without_one() {
    let (client, _) = setup(&[Reply::Status(200)]).await;
    let answer = raw_write(&client).await.unwrap();
    assert_eq!(answer.status, 200);
    assert!(String::from_utf8_lossy(&answer.body).contains("\"content\":\"hi\""));
    for status in [403, 502] {
        let (client, script) = setup(&[Reply::Status(status); 4]).await;
        let answer = raw_write(&client).await.unwrap();
        assert_eq!(
            (answer.status, answer.body.as_slice()),
            (status, &b"{}"[..])
        );
        assert_eq!(seen(&script), 1);
    }
    let (client, script) = setup(&[
        Reply::Status(429),
        Reply::Status(429),
        Reply::Status(429),
        Reply::Status(429),
    ])
    .await;
    assert_eq!(raw_write(&client).await.unwrap().status, 429);
    assert_eq!(seen(&script), 4);
    let (client, _) = setup(&[Reply::Drop; 4]).await;
    assert!(raw_write(&client).await.is_err());
}
