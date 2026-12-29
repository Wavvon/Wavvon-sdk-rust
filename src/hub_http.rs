//! Calls to an explicit hub that carry no session. The identity endpoints are
//! self-authenticating (the envelope carries its own signature, a pairing token
//! gates the rest), so the new device in a pairing, which has no session yet,
//! can use them.

use std::time::Duration;

use reqwest::Method;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::client::ok_or_status;
use crate::error::{Error, Result};
use crate::identity::unix_now;
use crate::retry::{classify, may_repeat, RetryPolicy, Verdict};

/// How the session-less calls reach a hub.
#[derive(Clone, Debug, Default)]
pub struct HubCallOptions {
    /// Defaults to a client with a 30 s timeout.
    pub http: Option<reqwest::Client>,
    pub retry: RetryPolicy,
}

impl HubCallOptions {
    pub(crate) fn client(&self) -> Result<reqwest::Client> {
        match &self.http {
            Some(http) => Ok(http.clone()),
            None => reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .user_agent(concat!("wavvon-sdk-rust/", env!("CARGO_PKG_VERSION")))
                .build()
                .map_err(|e| Error::Request(e.to_string())),
        }
    }
}

pub(crate) fn hub_base(hub: &str) -> Result<String> {
    let base = hub.trim_end_matches('/');
    if base.starts_with("http://") || base.starts_with("https://") {
        Ok(base.to_string())
    } else {
        Err(Error::Url(format!("{hub} is not an http(s) url")))
    }
}

/// One session-less request with the SDK's retry rules: a 429, 5xx or network
/// failure is retried (a POST only after a 429, since the hub may have acted
/// otherwise) and, when that runs out, is `Error::Transient`. Any other non-2xx
/// is `Error::Status`, except the statuses in `allow`, which come back as they
/// are.
pub(crate) async fn hub_call(
    hub: &str,
    method: Method,
    path: &str,
    body: Option<&Value>,
    allow: &[u16],
    opts: &HubCallOptions,
) -> Result<reqwest::Response> {
    let url = format!("{}{path}", hub_base(hub)?);
    let http = opts.client()?;
    let policy = &opts.retry;
    let mut last = String::new();
    let mut answer = None;
    for attempt in 0..policy.max_attempts {
        let mut req = http.request(method.clone(), &url);
        if let Some(b) = body {
            req = req.json(b);
        }
        match req.send().await {
            Err(e) if e.is_builder() => return Err(Error::Request(e.to_string())),
            Err(e) => {
                last = e.to_string();
                answer = None;
                if !may_repeat(&method, path, None) {
                    return Err(Error::Transient {
                        attempts: attempt + 1,
                        last,
                        answer,
                    });
                }
            }
            Ok(resp) => {
                let status = resp.status().as_u16();
                if classify(status) != Verdict::Retry {
                    return if allow.contains(&status) {
                        Ok(resp)
                    } else {
                        ok_or_status(resp).await
                    };
                }
                (last, answer) = crate::client::refusal(resp).await;
                if !may_repeat(&method, path, Some(status)) {
                    return Err(Error::Transient {
                        attempts: attempt + 1,
                        last,
                        answer,
                    });
                }
            }
        }
        tokio::time::sleep(policy.delay(attempt)).await;
    }
    Err(Error::Transient {
        attempts: policy.max_attempts,
        last,
        answer,
    })
}

pub(crate) async fn hub_json<T: DeserializeOwned>(
    hub: &str,
    method: Method,
    path: &str,
    body: Option<&Value>,
    opts: &HubCallOptions,
) -> Result<T> {
    hub_call(hub, method, path, body, &[], opts)
        .await?
        .json()
        .await
        .map_err(|e| Error::Decode(e.to_string()))
}

/// The hub's clock, unix seconds, from `GET /info`: what to sign with wherever
/// the hub compares the signed time with its own, as this device's clock may be
/// off. A hub too old to say it leaves only the device's clock.
pub(crate) async fn hub_now(hub: &str, opts: &HubCallOptions) -> Result<u64> {
    let info: Value = hub_json(hub, Method::GET, "/info", None, opts).await?;
    Ok(info["now"].as_u64().unwrap_or_else(unix_now))
}

/// A hub's REST routes with no session: what anyone may read (`/info`,
/// `/join/{code}`, `/certs/types`, `/hub/languages`) and the admission
/// challenge of a hub not joined yet. It never logs in, so a route that needs
/// a member answers 401, as `Error::Status`.
#[derive(Clone)]
pub struct PublicClient {
    api: crate::generated::Client,
    retry: RetryPolicy,
}

impl PublicClient {
    pub fn new(hub: &str, opts: &HubCallOptions) -> Result<Self> {
        let api = crate::generated::Client::new_with_client(
            &hub_base(hub)?,
            opts.client()?,
            crate::session::Session::default(),
        );
        Ok(Self {
            api,
            retry: opts.retry.clone(),
        })
    }

    /// The generated client. Calls made directly have no retry; wrap them in
    /// [`PublicClient::call`].
    pub fn rest(&self) -> crate::generated::Client {
        self.api.clone()
    }

    /// Runs a generated call with the SDK's retry rules, as
    /// [`Client::call`](crate::Client::call) does, without the re-login.
    pub async fn call<T, E, F, Fut>(&self, f: F) -> Result<crate::generated::ResponseValue<T>>
    where
        F: Fn(crate::generated::Client) -> Fut,
        Fut: std::future::Future<
            Output = std::result::Result<
                crate::generated::ResponseValue<T>,
                crate::generated::Error<E>,
            >,
        >,
        E: std::fmt::Debug,
    {
        crate::client::call_generated(&self.retry, &self.api, None, f).await
    }
}

impl PublicClient {
    /// [`PublicClient::call`], with the 2xx answer as the hub sent it; see
    /// [`Client::call_json`](crate::Client::call_json).
    pub async fn call_json<T, E, F, Fut>(&self, f: F) -> Result<serde_json::Value>
    where
        F: Fn(crate::generated::Client) -> Fut,
        Fut: std::future::Future<
            Output = std::result::Result<
                crate::generated::ResponseValue<T>,
                crate::generated::Error<E>,
            >,
        >,
        E: std::fmt::Debug,
    {
        crate::client::call_json_generated(&self.retry, &self.api, None, f).await
    }
}

/// `GET /info`, read afresh: a hub's name, key and capabilities before joining it.
pub async fn hub_info(
    hub: &str,
    opts: &HubCallOptions,
) -> Result<crate::generated::types::HubInfo> {
    let client = PublicClient::new(hub, opts)?;
    Ok(client
        .call(|api| async move { api.get_info().send().await })
        .await?
        .into_inner())
}
