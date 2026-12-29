//! Finding an identity by its passkey (identity-recovery-flow.md §1): two
//! sessionless calls around the hub's page.

use axum::extract::Path;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use wavvon_sdk::recovery::{get_passkey_lookup, start_passkey_lookup};
use wavvon_sdk::HubCallOptions;

#[tokio::test]
async fn a_lookup_starts_without_a_session_and_reads_what_the_page_found() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let page = format!("{url}/recovery/passkey?lookup=tok");
    let app = Router::new()
        .route(
            "/recovery/passkey/lookups",
            post(move |headers: axum::http::HeaderMap| async move {
                assert!(headers.get("authorization").is_none());
                Json(json!({ "lookup_id": "tok", "page_url": page, "rp_id": "localhost", "expires_at": 9 }))
            }),
        )
        .route(
            "/recovery/passkey/lookups/{token}",
            get(|Path(token): Path<String>| async move {
                assert_eq!(token, "tok");
                Json::<Value>(json!({ "rp_id": "localhost", "challenge": "AA", "expires_at": 9, "identity_ids": ["a1"] }))
            }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let opts = HubCallOptions::default();
    let start = start_passkey_lookup(&url, &opts).await.unwrap();
    assert!(start.page_url.ends_with("?lookup=tok"));
    let found = get_passkey_lookup(&url, &start.lookup_id, &opts)
        .await
        .unwrap();
    assert_eq!(found.identity_ids, Some(vec!["a1".to_string()]));
}
