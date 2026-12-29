use std::future::Future;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use futures::future::BoxFuture;
use futures::stream::BoxStream;
use reqwest::Method;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{mpsc, watch, Mutex};

use crate::apps::{AppCommand, AppProfile, AppRegistration, Subscription};
use crate::auth::Identity;
use crate::caps::{self, Capabilities};
use crate::connection_stats::RttStats;
use crate::error::{AuthError, Error, Result};
use crate::events::{ChatMessage, ClientMessage, Event, HubEvent};
use crate::generated;
use crate::identity::unix_now;
use crate::pager::pager;
use crate::pow::SecurityProof;
use crate::retry::{classify, may_repeat, RetryPolicy, Verdict};
use crate::rotation::HubKeyRotation;
use crate::session::{AuthSession, Session, SENT_METHOD};
use crate::store::{MemoryStore, StateStore};

#[derive(Clone, Debug, Default)]
pub struct ConnectOptions {
    /// Spent only when the hub is `invite_only` and this identity is new.
    pub invite_code: Option<String>,
    /// Certificates presented at every login, from issuers the hub trusts, for
    /// its fast lane past the lobby and approval. The hub confirms each one
    /// with its issuer.
    pub certifications: Vec<serde_json::Value>,
    /// Called once per login, before the challenge is requested (its clock is
    /// short), for fresh certifications; added to `certifications`.
    pub certification_provider: Option<CertificationProvider>,
    /// Proof of work for a hub with a minimum security level; see
    /// [`solve_security_level`](crate::pow::solve_security_level).
    pub security: Option<SecurityProof>,
    /// The anti-spam token from the hub's admission challenge, presented at login.
    pub challenge_token: Option<String>,
    /// A grant signed by the identity's own hub, redeemed on another hub for an
    /// alliance voice-only session. Ignored by a hub that has the identity as a member.
    pub alliance_voice_grant: Option<serde_json::Value>,
    /// Never log in at the origin `/info.farm_url` names. By default it is
    /// used when it shares the hub's origin (a paired device always logs in at
    /// the hub: the farm cannot resolve a subkey).
    pub no_farm_auth: bool,
    /// A session the program already holds. The client adopts it without
    /// logging in and re-authenticates only if the hub answers 401.
    pub session: Option<AuthSession>,
    /// Called with every session obtained by logging in (not an adopted one),
    /// so the program can persist the new token.
    pub on_session: Option<SessionHook>,
    /// The key this hub is stored under. When `/info` presents another key it
    /// is followed only if the old key endorsed it, else
    /// [`Error::HubIdentityChanged`].
    pub hub_public_key: Option<String>,
    /// Called with (old, new) when the hub rotated its key and the endorsement checked out.
    pub on_hub_key_rotation: Option<RotationHook>,
    /// The HTTP client to use, so a program keeps its own proxy, roots or timeouts.
    pub http: Option<reqwest::Client>,
    pub retry: RetryPolicy,
    /// Where this install's device DM key, the identity and device pins, the
    /// DM ratchet sessions and read plaintext live. In memory when unset, so
    /// the program is a new device on every start (see [`StateStore`]).
    pub store: Option<Arc<dyn StateStore>>,
    /// This device's name ([`crate::Devices`]).
    pub device: crate::device_keys::DeviceOptions,
}

/// What a certification provider is told about the login it gathers for.
#[derive(Clone, Debug)]
pub struct CertificationContext {
    /// The key `/auth/verify` presents: the device key for a paired device.
    pub public_key: String,
    /// The identity a device belongs to, else the key itself. Certificates are issued to it.
    pub identity_id: String,
    /// The origin the login goes to (the hub, or its farm).
    pub auth_url: String,
}

/// Gathers certifications at each login; see [`ConnectOptions::certification_provider`].
#[derive(Clone)]
pub struct CertificationProvider(
    Arc<dyn Fn(CertificationContext) -> BoxFuture<'static, Vec<serde_json::Value>> + Send + Sync>,
);

impl CertificationProvider {
    pub fn new<F, Fut>(f: F) -> Self
    where
        F: Fn(CertificationContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Vec<serde_json::Value>> + Send + 'static,
    {
        Self(Arc::new(move |ctx| Box::pin(f(ctx))))
    }
}

/// See [`ConnectOptions::on_session`].
#[derive(Clone)]
pub struct SessionHook(Arc<dyn Fn(&AuthSession) + Send + Sync>);

impl SessionHook {
    pub fn new(f: impl Fn(&AuthSession) + Send + Sync + 'static) -> Self {
        Self(Arc::new(f))
    }
}

/// See [`ConnectOptions::on_hub_key_rotation`].
#[derive(Clone)]
pub struct RotationHook(Arc<RotationFn>);

type RotationFn = dyn Fn(&str, &str) + Send + Sync;

impl RotationHook {
    pub fn new(f: impl Fn(&str, &str) + Send + Sync + 'static) -> Self {
        Self(Arc::new(f))
    }
}

macro_rules! opaque_debug {
    ($($t:ty),*) => {$(
        impl std::fmt::Debug for $t {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($t), "(..)"))
            }
        }
    )*};
}
opaque_debug!(CertificationProvider, SessionHook, RotationHook);

/// What `Error::Transient` says about a 408, 429 or 5xx: the status and, when
/// the hub gave one, its reason. Cut short, since a proxy may answer with a page.
fn not_now(status: u16, body: &str) -> String {
    let reason: String = body.trim().chars().take(300).collect();
    if reason.is_empty() {
        format!("HTTP {status}")
    } else {
        format!("HTTP {status}: {reason}")
    }
}

/// A 408, 429 or 5xx as `Error::Transient` reports it.
pub(crate) async fn refusal(resp: reqwest::Response) -> (String, Option<HubResponse>) {
    let status = resp.status().as_u16();
    let body = resp.bytes().await.map(|b| b.to_vec()).unwrap_or_default();
    let last = not_now(status, &String::from_utf8_lossy(&body));
    (last, Some(HubResponse { status, body }))
}

/// Which token a request carries.
#[derive(Clone, Copy)]
enum Auth<'a> {
    None,
    Session,
    Bearer(&'a str),
}

/// What a program can observe about its session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionState {
    Connected,
    /// The session or socket died and is being re-established.
    Reconnecting {
        attempt: u32,
    },
    /// The hub refused this identity outright; nothing will be retried.
    Closed,
}

#[derive(Deserialize)]
struct HubInfo {
    public_key: String,
    #[serde(default)]
    capabilities: Vec<String>,
    #[serde(default)]
    farm_url: Option<String>,
    #[serde(default)]
    rotation: Option<Value>,
}

#[derive(Deserialize)]
struct Verified {
    token: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    canonical_pubkey: Option<String>,
}

#[derive(Deserialize)]
struct ChallengeResponse {
    challenge: String,
    #[serde(default)]
    scheme: Option<String>,
}

struct Inner {
    base: String,
    http: reqwest::Client,
    identity: Identity,
    invite_code: Option<String>,
    certifications: Vec<serde_json::Value>,
    certification_provider: Option<CertificationProvider>,
    security: Option<SecurityProof>,
    challenge_token: Option<String>,
    alliance_voice_grant: Option<serde_json::Value>,
    no_farm_auth: bool,
    on_session: Option<SessionHook>,
    on_hub_key_rotation: Option<RotationHook>,
    known_hub_key: RwLock<Option<String>>,
    farm_url: RwLock<Option<String>>,
    auth_session: RwLock<Option<AuthSession>>,
    retry: RetryPolicy,
    session: Session,
    api: generated::Client,
    info: RwLock<(String, Capabilities)>,
    reauth: Mutex<Option<Refusal>>,
    state: watch::Sender<ConnectionState>,
    pub(crate) store: Arc<dyn StateStore>,
    device: crate::device_keys::DeviceOptions,
}

/// How long a refused login stands for the requests that come after it.
const REFUSAL_STANDS: Duration = Duration::from_secs(60);

/// The hub's last definitive no to a fresh login (a ban, a kick). A program
/// that polls would otherwise log in again on every call and use up the hub's
/// login limit for everyone behind its address.
struct Refusal {
    at: std::time::Instant,
    why: RefusedWith,
}

enum RefusedWith {
    Status(u16, String, Option<String>, Vec<String>),
    Auth(AuthError),
}

impl Refusal {
    fn of(error: &Error) -> Option<Self> {
        let why = match error {
            Error::Status {
                status,
                body,
                code,
                args,
            } => RefusedWith::Status(*status, body.clone(), code.clone(), args.clone()),
            Error::Auth(e) => RefusedWith::Auth(e.clone()),
            _ => return None,
        };
        Some(Self {
            at: std::time::Instant::now(),
            why,
        })
    }

    fn error(&self) -> Error {
        match &self.why {
            RefusedWith::Status(status, body, code, args) => Error::Status {
                status: *status,
                body: body.clone(),
                code: code.clone(),
                args: args.clone(),
            },
            RefusedWith::Auth(e) => Error::Auth(e.clone()),
        }
    }
}

/// A session with one hub. Cheap to clone; clones share the session.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

impl Client {
    /// Reads `GET /info`, then authenticates. Both retry transient failures.
    pub async fn connect(
        hub_url: &str,
        identity: Identity,
        opts: ConnectOptions,
    ) -> Result<Client> {
        Self::connect_requiring(hub_url, identity, opts, None).await
    }

    /// `connect`, refusing before any login when `/info` lacks `capability`:
    /// a hub that cannot serve what the caller is about to sign in for gets
    /// no signature.
    pub(crate) async fn connect_requiring(
        hub_url: &str,
        identity: Identity,
        opts: ConnectOptions,
        capability: Option<&str>,
    ) -> Result<Client> {
        let base = hub_url.trim_end_matches('/').to_string();
        if !(base.starts_with("http://") || base.starts_with("https://")) {
            return Err(Error::Url(format!("{hub_url} is not an http(s) url")));
        }
        let http = match opts.http {
            Some(http) => http,
            None => reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .user_agent(concat!("wavvon-sdk-rust/", env!("CARGO_PKG_VERSION")))
                .build()
                .map_err(|e| Error::Request(e.to_string()))?,
        };
        let session = Session::default();
        let adopted = opts.session;
        if let Some(a) = &adopted {
            session.set(Some(a.token.clone()));
        }
        let api = generated::Client::new_with_client(&base, http.clone(), session.clone());
        let (state, _) = watch::channel(ConnectionState::Connected);
        let client = Client {
            inner: Arc::new(Inner {
                base,
                http,
                identity,
                invite_code: opts.invite_code,
                certifications: opts.certifications,
                certification_provider: opts.certification_provider,
                security: opts.security,
                challenge_token: opts.challenge_token,
                alliance_voice_grant: opts.alliance_voice_grant,
                no_farm_auth: opts.no_farm_auth,
                on_session: opts.on_session,
                on_hub_key_rotation: opts.on_hub_key_rotation,
                known_hub_key: RwLock::new(opts.hub_public_key),
                farm_url: RwLock::new(None),
                auth_session: RwLock::new(adopted.clone()),
                retry: opts.retry,
                session,
                api,
                info: RwLock::new((String::new(), Capabilities::default())),
                reauth: Mutex::new(None),
                state,
                device: opts.device,
                store: opts
                    .store
                    .unwrap_or_else(|| Arc::new(MemoryStore::default())),
            }),
        };
        client.refresh_info().await?;
        if let Some(cap) = capability {
            client.require(cap)?;
        }
        if adopted.is_none() {
            client.login().await?;
        }
        Ok(client)
    }

    /// The identity this client logs in with.
    pub fn identity(&self) -> &Identity {
        &self.inner.identity
    }

    pub(crate) fn store(&self) -> &dyn StateStore {
        self.inner.store.as_ref()
    }

    pub(crate) fn device_options(&self) -> &crate::device_keys::DeviceOptions {
        &self.inner.device
    }

    pub(crate) fn http_client(&self) -> reqwest::Client {
        self.inner.http.clone()
    }

    #[cfg(feature = "voice")]
    pub(crate) fn no_farm_auth(&self) -> bool {
        self.inner.no_farm_auth
    }

    pub(crate) fn store_arc(&self) -> Arc<dyn StateStore> {
        self.inner.store.clone()
    }

    pub fn public_key(&self) -> String {
        self.inner.identity.public_key_hex()
    }

    /// The identity the hub attributes this session to: for a device of a controlled
    /// identity the identity id, not `public_key()`. `None` only if no session exists.
    pub fn canonical_pubkey(&self) -> Option<String> {
        self.session().map(|s| s.canonical_pubkey)
    }

    /// The current session (token, scope, canonical key), to persist and adopt later.
    pub fn session(&self) -> Option<AuthSession> {
        self.inner
            .auth_session
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The hub's own Ed25519 key, from `/info`: what a webhook verifier trusts.
    pub fn hub_public_key(&self) -> String {
        self.inner
            .info
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .0
            .clone()
    }

    pub fn capabilities(&self) -> Capabilities {
        self.inner
            .info
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .1
            .clone()
    }

    /// `Err(UnsupportedByHub)` unless `/info` listed exactly this string.
    pub fn require(&self, capability: &str) -> Result<()> {
        self.capabilities().require(capability)
    }

    /// The hub's clock, unix seconds, read now; this device's when the hub is
    /// too old to say it.
    pub(crate) async fn hub_now(&self) -> Result<u64> {
        let info: Value = self.json(Method::GET, "/info", &[], None, false).await?;
        Ok(info["now"].as_u64().unwrap_or_else(unix_now))
    }

    pub async fn refresh_info(&self) -> Result<()> {
        let info: HubInfo = self.json(Method::GET, "/info", &[], None, false).await?;
        self.follow_key_rotation(&info)?;
        *self
            .inner
            .farm_url
            .write()
            .unwrap_or_else(|e| e.into_inner()) = info.farm_url.clone();
        *self.inner.info.write().unwrap_or_else(|e| e.into_inner()) =
            (info.public_key, Capabilities::new(info.capabilities));
        Ok(())
    }

    fn follow_key_rotation(&self, info: &HubInfo) -> Result<()> {
        let mut known = self
            .inner
            .known_hub_key
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let Some(old) = known.clone() else {
            return Ok(());
        };
        if info.public_key.is_empty() || info.public_key == old {
            return Ok(());
        }
        let endorsed = info
            .rotation
            .clone()
            .and_then(|v| serde_json::from_value::<HubKeyRotation>(v).ok())
            .is_some_and(|r| r.new_pubkey == info.public_key && r.applies_to(&old));
        if !endorsed {
            return Err(Error::HubIdentityChanged {
                known: old,
                presented: info.public_key.clone(),
            });
        }
        *known = Some(info.public_key.clone());
        drop(known);
        if let Some(hook) = &self.inner.on_hub_key_rotation {
            (hook.0)(&old, &info.public_key);
        }
        Ok(())
    }

    pub fn state(&self) -> watch::Receiver<ConnectionState> {
        self.inner.state.subscribe()
    }

    pub(crate) fn set_state(&self, s: ConnectionState) {
        self.inner.state.send_replace(s);
    }

    pub(crate) fn token(&self) -> Option<String> {
        self.inner.session.get()
    }

    pub(crate) fn base(&self) -> &str {
        &self.inner.base
    }

    pub(crate) fn retry_policy(&self) -> &RetryPolicy {
        &self.inner.retry
    }

    /// The generated REST client for the whole API, carrying this session's
    /// token. Calls made directly have no retry; wrap them in [`Client::call`].
    pub fn rest(&self) -> generated::Client {
        self.inner.api.clone()
    }

    /// Runs a generated call with the SDK's retry and re-auth rules. A POST or
    /// PATCH is repeated only after a 429; after a 408, a 5xx or a connection
    /// error it returns `Error::Transient` at once, since the hub may have acted:
    ///
    /// ```ignore
    /// client.call(|api| async move { api.list_channels().send().await }).await?;
    /// ```
    pub async fn call<T, E, F, Fut>(&self, f: F) -> Result<generated::ResponseValue<T>>
    where
        F: Fn(generated::Client) -> Fut,
        Fut: Future<Output = std::result::Result<generated::ResponseValue<T>, generated::Error<E>>>,
        E: std::fmt::Debug,
    {
        call_generated(self.retry_policy(), &self.inner.api, Some(self), f).await
    }

    async fn backoff(&self, attempt: u32) {
        tokio::time::sleep(self.inner.retry.delay(attempt)).await;
    }

    /// [`Client::call`], with the 2xx answer as the hub sent it: every field
    /// kept, and no refusal when it does not match the generated type (an
    /// older hub missing a field, a newer one with an enum value the spec does
    /// not list). For a program that relays answers rather than reads them.
    pub async fn call_json<T, E, F, Fut>(&self, f: F) -> Result<Value>
    where
        F: Fn(generated::Client) -> Fut,
        Fut: Future<Output = std::result::Result<generated::ResponseValue<T>, generated::Error<E>>>,
        E: std::fmt::Debug,
    {
        call_json_generated(self.retry_policy(), &self.inner.api, Some(self), f).await
    }

    /// [`Client::call`], with whatever the hub answered as status and bytes:
    /// a 2xx, a refusal in the hub's own words, or the last 429 or 5xx once
    /// the retries are spent. An error only when nothing answered (or a
    /// re-login failed). For a program that relays answers to a person.
    pub async fn call_raw<T, E, F, Fut>(&self, f: F) -> Result<HubResponse>
    where
        F: Fn(generated::Client) -> Fut,
        Fut: Future<Output = std::result::Result<generated::ResponseValue<T>, generated::Error<E>>>,
        E: std::fmt::Debug,
    {
        let sink = Arc::new(std::sync::Mutex::new(None));
        let typed = crate::session::RAW_ANSWER
            .scope(
                sink.clone(),
                call_generated(self.retry_policy(), &self.inner.api, Some(self), f),
            )
            .await;
        let raw = sink.lock().unwrap_or_else(|e| e.into_inner()).take();
        match (typed, raw) {
            (Ok(_) | Err(Error::Decode(_)), Some((status, body, _))) => {
                Ok(HubResponse { status, body })
            }
            (Ok(_), None) => Ok(HubResponse {
                status: 204,
                body: Vec::new(),
            }),
            (Err(Error::Status { status, body, .. }), _) => Ok(HubResponse {
                status,
                body: body.into_bytes(),
            }),
            (
                Err(Error::Transient {
                    answer: Some(answer),
                    ..
                }),
                _,
            ) => Ok(answer),
            (Err(e), _) => Err(e),
        }
    }

    /// One request with the retry rules. A 429 or 5xx never comes back as an
    /// answer; a 401 on an authenticated call re-authenticates once.
    pub(crate) async fn execute(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
        authed: bool,
    ) -> Result<reqwest::Response> {
        let auth = if authed { Auth::Session } else { Auth::None };
        self.execute_at(&self.inner.base, method, path, query, body.into(), auth)
            .await
    }

    /// One authenticated request to this hub with any body, under the retry rules.
    pub(crate) async fn execute_body(
        &self,
        method: Method,
        path: &str,
        body: Body<'_>,
    ) -> Result<reqwest::Response> {
        self.execute_at(&self.inner.base, method, path, &[], body, Auth::Session)
            .await
    }

    /// [`Client::execute`] against another origin, optionally with an explicit
    /// bearer (a token not yet adopted as the session).
    async fn execute_at(
        &self,
        base: &str,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Body<'_>,
        auth: Auth<'_>,
    ) -> Result<reqwest::Response> {
        let authed = matches!(auth, Auth::Session);
        let policy = &self.inner.retry;
        let url = format!("{base}{path}");
        let mut reauthed = false;
        let mut last = String::new();
        let mut answer = None;
        for attempt in 0..policy.max_attempts {
            let used = self.token();
            let mut req = self.inner.http.request(method.clone(), &url).query(query);
            match auth {
                Auth::None => {}
                Auth::Bearer(t) => req = req.bearer_auth(t),
                Auth::Session => {
                    if let Some(t) = &used {
                        req = req.bearer_auth(t);
                    }
                }
            }
            match body {
                Body::None => {}
                Body::Json(b) => req = req.json(b),
                Body::Raw {
                    content_type,
                    bytes,
                } => {
                    req = req
                        .header(reqwest::header::CONTENT_TYPE, content_type)
                        .timeout(UNBOUNDED)
                        .body(bytes.to_vec());
                }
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
                    self.backoff(attempt).await;
                }
                Ok(resp) => match classify(resp.status().as_u16()) {
                    Verdict::Answer => return Ok(resp),
                    Verdict::Reauth if !authed || reauthed => return Ok(resp),
                    Verdict::Reauth => {
                        reauthed = true;
                        self.reauth(used).await?;
                    }
                    Verdict::Retry => {
                        let status = resp.status().as_u16();
                        (last, answer) = refusal(resp).await;
                        if !may_repeat(&method, path, Some(status)) {
                            return Err(Error::Transient {
                                attempts: attempt + 1,
                                last,
                                answer,
                            });
                        }
                        self.backoff(attempt).await;
                    }
                },
            }
        }
        Err(Error::Transient {
            attempts: policy.max_attempts,
            last,
            answer,
        })
    }

    /// A call to any hub route, including those the generated client does not
    /// cover, under the SDK's session and retry rules: the bearer is attached, a
    /// 401 re-authenticates once, reads are repeated on 408/429/5xx and a POST or
    /// PATCH only on 429 (see [`crate::retry::may_repeat`]). A 429 or 5xx that
    /// outlasts the policy is `Error::Transient`; every other status, 4xx
    /// included, comes back as the answer for the caller to read.
    pub async fn request(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> Result<HubResponse> {
        let resp = self.execute(method, path, query, body, true).await?;
        HubResponse::read(resp).await
    }

    /// [`Client::request`] with a body sent as is, for uploads and multipart
    /// forms (`content_type` carries the boundary). A body that cannot be cloned
    /// cannot be sent twice, so this makes exactly one attempt and applies no
    /// per-attempt timeout: a 429 or 5xx is `Error::Transient` with
    /// `attempts: 1`, and a 401 re-authenticates so the next call works, then
    /// comes back as the answer for the caller to resend.
    pub async fn request_raw(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        content_type: &str,
        body: impl Into<reqwest::Body>,
    ) -> Result<HubResponse> {
        let used = self.token();
        let mut req = self
            .inner
            .http
            .request(method, format!("{}{path}", self.inner.base))
            .query(query)
            .header(reqwest::header::CONTENT_TYPE, content_type)
            .timeout(UNBOUNDED);
        if let Some(t) = &used {
            req = req.bearer_auth(t);
        }
        let resp = match req.body(body).send().await {
            Err(e) if e.is_builder() => return Err(Error::Request(e.to_string())),
            Err(e) => {
                return Err(Error::Transient {
                    attempts: 1,
                    last: e.to_string(),
                    answer: None,
                })
            }
            Ok(r) => r,
        };
        let status = resp.status().as_u16();
        match classify(status) {
            Verdict::Answer => {}
            Verdict::Reauth => self.reauth(used).await?,
            Verdict::Retry => {
                let (last, answer) = refusal(resp).await;
                return Err(Error::Transient {
                    attempts: 1,
                    last,
                    answer,
                });
            }
        }
        HubResponse::read(resp).await
    }

    pub(crate) async fn json<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
        authed: bool,
    ) -> Result<T> {
        let resp = self.execute(method, path, query, body, authed).await?;
        let resp = ok_or_status(resp).await?;
        resp.json().await.map_err(|e| Error::Decode(e.to_string()))
    }

    /// Re-authenticates unless another caller already did since `stale` was
    /// read. A definitive refusal stands for a minute: callers get it back
    /// without another login.
    pub(crate) async fn reauth(&self, stale: Option<String>) -> Result<()> {
        let mut refused = self.inner.reauth.lock().await;
        if self.token() != stale {
            return Ok(());
        }
        if let Some(r) = refused.as_ref().filter(|r| r.at.elapsed() < REFUSAL_STANDS) {
            return Err(r.error());
        }
        *refused = None;
        self.set_state(ConnectionState::Reconnecting { attempt: 1 });
        match Box::pin(self.login()).await {
            Ok(()) => Ok(()),
            Err(e) => {
                *refused = Refusal::of(&e);
                if refused.is_some() {
                    self.set_state(ConnectionState::Closed);
                }
                Err(e)
            }
        }
    }

    /// Where `/auth/*` lives: the farm origin `/info.farm_url` names when it
    /// shares the hub's, else the hub. A paired device never goes to the farm: it
    /// cannot resolve a subkey.
    fn auth_base(&self) -> String {
        if self.inner.no_farm_auth || self.inner.identity.subkey_cert().is_some() {
            return self.inner.base.clone();
        }
        let farm = self
            .inner
            .farm_url
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        crate::farm::farm_auth_url(farm.as_deref(), &self.inner.base)
    }

    /// The key of the server at `auth_base`: the hub's `/info`, or a farm's
    /// `/farm/info`. Never a key from the challenge response.
    async fn server_key_at(&self, auth_base: &str) -> Result<String> {
        if auth_base == self.inner.base {
            return Ok(self.hub_public_key());
        }
        let mut last = Error::Request(format!("cannot learn the public key of {auth_base}"));
        for path in ["/info", "/farm/info"] {
            let resp = self
                .execute_at(auth_base, Method::GET, path, &[], Body::None, Auth::None)
                .await?;
            if !resp.status().is_success() {
                let (status, headers) = (resp.status().as_u16(), resp.headers().clone());
                last = Error::refused(status, resp.text().await.unwrap_or_default(), &headers);
                continue;
            }
            #[derive(Deserialize)]
            struct Key {
                public_key: String,
            }
            let key: Key = resp
                .json()
                .await
                .map_err(|e| Error::Decode(e.to_string()))?;
            return Ok(key.public_key);
        }
        Err(last)
    }

    /// A farm token carries no invite, and an invite-only hub refuses a
    /// non-member holding one. Probes `/me` first: `/join/{code}` spends an
    /// invite use even for a member. Without a code the refusal is returned.
    async fn admit_farm_token(&self, token: &str) -> Result<()> {
        let base = &self.inner.base;
        let probe = self
            .execute_at(
                base,
                Method::GET,
                "/me",
                &[],
                Body::None,
                Auth::Bearer(token),
            )
            .await?;
        if probe.status().is_success() {
            return Ok(());
        }
        let status = probe.status().as_u16();
        let headers = probe.headers().clone();
        let body = probe.text().await.unwrap_or_default();
        if !(status == 403 && body.to_lowercase().contains("requires an invite code")) {
            return Ok(());
        }
        let Some(code) = &self.inner.invite_code else {
            return Err(Error::refused(status, body, &headers));
        };
        let resp = self
            .execute_at(
                base,
                Method::POST,
                &format!("/join/{}", encode(code)),
                &[],
                Body::None,
                Auth::Bearer(token),
            )
            .await?;
        ok_or_status(resp).await.map(|_| ())
    }

    /// challenge, sign, verify. A 401 on verify (a challenge that expired or
    /// was spent by a request whose answer was lost) gets one fresh round.
    async fn login(&self) -> Result<()> {
        let identity = &self.inner.identity;
        let pubkey = self.public_key();
        let auth_base = self.auth_base();
        let mut certifications = self.inner.certifications.clone();
        if let Some(provider) = &self.inner.certification_provider {
            certifications.extend(
                (provider.0)(CertificationContext {
                    public_key: pubkey.clone(),
                    identity_id: identity.identity_id(),
                    auth_url: auth_base.clone(),
                })
                .await,
            );
        }
        for round in 0..2 {
            let resp = self
                .execute_at(
                    &auth_base,
                    Method::POST,
                    "/auth/challenge",
                    &[],
                    Body::Json(&json!({ "public_key": pubkey })),
                    Auth::None,
                )
                .await?;
            let ch: ChallengeResponse = ok_or_status(resp)
                .await?
                .json()
                .await
                .map_err(|e| Error::Decode(e.to_string()))?;
            let server_key =
                if ch.scheme.as_deref() == Some(crate::auth::BOUND_AUTH_CHALLENGE_SCHEME) {
                    self.server_key_at(&auth_base).await?
                } else {
                    String::new()
                };
            let signature =
                identity.sign_challenge(&ch.challenge, ch.scheme.as_deref(), &server_key)?;
            let mut body = json!({
                "public_key": pubkey,
                "challenge": ch.challenge,
                "signature": signature,
            });
            if let Some(code) = &self.inner.invite_code {
                body["invite_code"] = json!(code);
            }
            if !certifications.is_empty() {
                body["certifications"] = json!(certifications);
            }
            if let Some(p) = self.inner.security {
                body["security_nonce"] = json!(p.nonce);
                body["security_level"] = json!(p.level);
            }
            if let Some(cert) = identity.subkey_cert() {
                body["subkey_cert"] = to_value(&cert)?;
                let chain = identity.control_chain();
                if !chain.is_empty() {
                    body["control_chain"] = to_value(&chain)?;
                }
            }
            if let Some(t) = &self.inner.challenge_token {
                body["challenge_token"] = json!(t);
            }
            if let Some(g) = &self.inner.alliance_voice_grant {
                body["alliance_voice_grant"] = g.clone();
            }
            let resp = self
                .execute_at(
                    &auth_base,
                    Method::POST,
                    "/auth/verify",
                    &[],
                    Body::Json(&body),
                    Auth::None,
                )
                .await?;
            if resp.status().as_u16() == 401 && round == 0 {
                continue;
            }
            let verified: Verified = ok_or_status(resp)
                .await?
                .json()
                .await
                .map_err(|e| Error::Decode(e.to_string()))?;
            if auth_base != self.inner.base {
                self.admit_farm_token(&verified.token).await?;
            }
            let session = AuthSession {
                token: verified.token,
                scope: verified.scope.unwrap_or_else(|| "member".into()),
                canonical_pubkey: verified
                    .canonical_pubkey
                    .filter(|k| !k.is_empty())
                    .unwrap_or_else(|| pubkey.clone()),
            };
            self.inner.session.set(Some(session.token.clone()));
            *self
                .inner
                .auth_session
                .write()
                .unwrap_or_else(|e| e.into_inner()) = Some(session.clone());
            self.set_state(ConnectionState::Connected);
            if let Some(hook) = &self.inner.on_session {
                (hook.0)(&session);
            }
            return Ok(());
        }
        unreachable!("second round always returns")
    }

    // ---- messages ----

    pub async fn send_message(
        &self,
        channel_id: &str,
        content: &str,
        reply_to: Option<&str>,
    ) -> Result<ChatMessage> {
        let mut body = json!({ "content": content });
        if let Some(r) = reply_to {
            body["reply_to"] = json!(r);
        }
        self.json(
            Method::POST,
            &format!("/channels/{}/messages", encode(channel_id)),
            &[],
            Some(&body),
            true,
        )
        .await
    }

    /// Every member, paging `GET /users` to exhaustion. Needs `list.cursor`:
    /// without it the hub ignores the cursor and one page is all there is.
    pub fn users(
        &self,
        limit: u64,
    ) -> Result<BoxStream<'static, Result<generated::types::UserInfo>>> {
        self.require(caps::LIST_CURSOR)?;
        let me = self.clone();
        Ok(pager(
            limit,
            |u: &generated::types::UserInfo| Some(u.public_key.clone()),
            move |cursor, limit| {
                let me = me.clone();
                async move {
                    let rv = me
                        .call(|api| {
                            let cursor = cursor.clone();
                            async move {
                                let mut req = api.list_users();
                                if let Some(n) = std::num::NonZeroU64::new(limit) {
                                    req = req.limit(n);
                                }
                                if let Some(c) = cursor {
                                    req = req.cursor(c);
                                }
                                req.send().await
                            }
                        })
                        .await?;
                    Ok(rv.into_inner())
                }
            },
        ))
    }

    // ---- app registration (apps.register) ----

    /// `None` when this identity has registered nothing yet.
    pub async fn app_registration(&self) -> Result<Option<AppRegistration>> {
        self.require(caps::APPS_REGISTER)?;
        match self.json(Method::GET, "/me/app", &[], None, true).await {
            Ok(r) => Ok(Some(r)),
            Err(Error::Status { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Register before opening the event stream: the hub pushes `hub_event`
    /// only to a socket whose identity already had a profile when it connected.
    ///
    /// On a hub without `apps.needs`, `profile.needs` is left out and the
    /// rest of the profile is still registered.
    pub async fn put_app_profile(&self, profile: &AppProfile) -> Result<AppRegistration> {
        self.require(caps::APPS_REGISTER)?;
        let mut body = to_value(profile)?;
        if !self.capabilities().has(caps::APPS_NEEDS) {
            if let Some(o) = body.as_object_mut() {
                o.remove("needs");
            }
        }
        self.json(Method::PUT, "/me/app/profile", &[], Some(&body), true)
            .await
    }

    pub async fn put_app_commands(&self, commands: &[AppCommand]) -> Result<()> {
        self.require(caps::APPS_REGISTER)?;
        let resp = self
            .execute(
                Method::PUT,
                "/me/app/commands",
                &[],
                Some(&json!({ "commands": to_value(&commands)? })),
                true,
            )
            .await?;
        ok_or_status(resp).await.map(|_| ())
    }

    /// Returns how many rows the hub stored.
    pub async fn put_app_subscriptions(&self, subscriptions: &[Subscription]) -> Result<u64> {
        self.require(caps::APPS_REGISTER)?;
        let v: Value = self
            .json(
                Method::PUT,
                "/me/app/subscriptions",
                &[],
                Some(&json!({ "subscriptions": to_value(&subscriptions)? })),
                true,
            )
            .await?;
        v.get("count")
            .and_then(Value::as_u64)
            .ok_or_else(|| Error::Decode("subscriptions response has no count".into()))
    }

    // ---- polling transport ----

    /// `GET /me/events`: the same `hub_event` envelopes the socket replays,
    /// oldest first, after `cursor` (the last `seq` handled). Nothing is
    /// acknowledged. No cursor starts at the beginning of the 72-hour window;
    /// a cursor older than it is [`Error::ReplayUnavailable`].
    pub async fn poll_events(
        &self,
        cursor: Option<i64>,
        limit: Option<u32>,
    ) -> Result<Vec<HubEvent>> {
        let mut query: Vec<(&str, String)> = Vec::new();
        if let Some(c) = cursor {
            query.push(("cursor", c.to_string()));
        }
        if let Some(l) = limit {
            query.push(("limit", l.to_string()));
        }
        let resp = self
            .execute(Method::GET, "/me/events", &query, None, true)
            .await?;
        if resp.status() == reqwest::StatusCode::GONE {
            #[derive(Deserialize)]
            struct Gone {
                earliest_seq: i64,
                earliest_at: i64,
            }
            let g: Gone = resp
                .json()
                .await
                .map_err(|e| Error::Decode(e.to_string()))?;
            return Err(Error::ReplayUnavailable {
                earliest_seq: g.earliest_seq,
                earliest_at: g.earliest_at,
            });
        }
        ok_or_status(resp)
            .await?
            .json()
            .await
            .map_err(|e| Error::Decode(e.to_string()))
    }

    // ---- websocket ----

    /// The hub WebSocket URL [`Client::events`] itself opens: a single-use
    /// ticket when the hub offers `ws.ticket`, else the session token. For a
    /// program that hands the socket to another process (a webview) and keeps
    /// the session here. A ticket is good for one connection: ask again for
    /// each. On a hub that offers tickets a failed ticket request is an error
    /// ([`Error::Transient`] while the hub is unreachable), never the token.
    pub async fn socket_url(&self) -> Result<String> {
        crate::ws::socket_url(self).await
    }

    /// Opens the event loop on a background task. It reconnects on its own,
    /// re-authenticating when the token is refused and sending `resume` from
    /// the last `seq` it saw. Progress is visible on [`Client::state`].
    pub fn events(&self, opts: EventsOptions) -> EventStream {
        let (out_tx, out_rx) = mpsc::channel(256);
        let (cmd_tx, cmd_rx) = mpsc::channel(64);
        let last_seq = Arc::new(AtomicI64::new(opts.resume_from.unwrap_or(-1)));
        let shared = Arc::new(crate::ws::Shared::new());
        tokio::spawn(crate::ws::run(
            self.clone(),
            out_tx,
            cmd_rx,
            last_seq.clone(),
            shared.clone(),
            opts.ping_interval.filter(|d| !d.is_zero()),
        ));
        EventStream {
            rx: out_rx,
            last_seq,
            shared,
            sender: EventSender {
                tx: cmd_tx,
                app_id: self.public_key(),
            },
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct EventsOptions {
    /// Replay from this `seq` on the first connect (the last one you processed).
    pub resume_from: Option<i64>,
    /// Send an app-level `ping` this often while the socket is open, which
    /// feeds [`EventStream::connection_stats`]. Wavvon's own clients use 2 s.
    /// Default `None`: no probes.
    pub ping_interval: Option<Duration>,
}

/// Where the socket is, as opposed to the session ([`ConnectionState`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketState {
    /// Dialling, before the first `hello`.
    Connecting,
    /// A `hello` arrived on the current connection.
    Open,
    /// The socket dropped; waiting out the backoff to dial again.
    Reconnecting,
    /// The stream ended and will not reconnect.
    Closed,
}

/// Events from the hub. `next` returns `None` only after a definitive refusal
/// (yielded just before as `Err`) or when the stream is dropped.
pub struct EventStream {
    rx: mpsc::Receiver<Result<Event>>,
    last_seq: Arc<AtomicI64>,
    shared: Arc<crate::ws::Shared>,
    sender: EventSender,
}

impl EventStream {
    pub async fn next(&mut self) -> Option<Result<Event>> {
        self.rx.recv().await
    }

    /// The last `hub_event` `seq` seen; persist it to resume after a restart.
    pub fn last_seq(&self) -> Option<i64> {
        Some(self.last_seq.load(Ordering::Relaxed)).filter(|s| *s >= 0)
    }

    pub fn sender(&self) -> EventSender {
        self.sender.clone()
    }

    pub fn socket_state(&self) -> SocketState {
        *self.shared.socket.subscribe().borrow()
    }

    /// Follows the socket itself, also while a voice room holds the stream.
    /// Unlike [`Client::state`] it does not move when a REST call logs in
    /// again over a socket that stayed open.
    pub fn socket_states(&self) -> watch::Receiver<SocketState> {
        self.shared.socket.subscribe()
    }

    /// Resolves once the socket has greeted (`hello`); `Err(Closed)` if the
    /// stream ends first, `Err(Transient)` after `timeout`.
    pub async fn when_open(&self, timeout: Duration) -> Result<()> {
        let mut rx = self.shared.socket.subscribe();
        let wait = async {
            loop {
                match *rx.borrow_and_update() {
                    SocketState::Open => return Ok(()),
                    SocketState::Closed => return Err(Error::Closed),
                    _ => {}
                }
                if rx.changed().await.is_err() {
                    return Err(Error::Closed);
                }
            }
        };
        tokio::time::timeout(timeout, wait)
            .await
            .unwrap_or_else(|_| {
                Err(Error::Transient {
                    attempts: 1,
                    last: "socket did not open in time".into(),
                    answer: None,
                })
            })
    }

    /// Skips the backoff wait and dials now. Does nothing unless the stream
    /// is waiting to reconnect.
    pub fn reconnect_now(&self) {
        if self.socket_state() == SocketState::Reconnecting {
            self.shared.wake.notify_one();
        }
    }

    /// Round trip (median, jitter) from the last probes; empty before the
    /// first pong. Needs [`EventsOptions::ping_interval`] or [`EventSender::ping`].
    pub fn connection_stats(&self) -> RttStats {
        self.shared.rtt()
    }

    /// Outbound voice loss the hub reported on the last pong. `None` is "no
    /// number" (hub does not report it, or this identity is not sending
    /// voice), never 0.
    pub fn outbound_loss_percent(&self) -> Option<f32> {
        self.shared.loss_pct()
    }
}

/// Writes to the socket. Messages queue while the socket is reconnecting.
#[derive(Clone)]
pub struct EventSender {
    pub(crate) tx: mpsc::Sender<Value>,
    app_id: String,
}

impl EventSender {
    pub async fn send(&self, msg: ClientMessage) -> Result<()> {
        self.send_raw(to_value(&msg)?).await
    }

    /// Sends any frame, for a message type newer than [`ClientMessage`].
    pub async fn send_raw(&self, frame: Value) -> Result<()> {
        self.tx.send(frame).await.map_err(|_| Error::Closed)
    }

    /// One round-trip probe now; the nonce is the send time, so the hub keeps
    /// no state. The pong feeds [`EventStream::connection_stats`].
    pub async fn ping(&self) -> Result<()> {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as i64);
        self.send(ClientMessage::Ping { nonce }).await
    }

    /// Queues without waiting, for callers that cannot await. A full queue
    /// is `Closed` and the message is not sent.
    pub fn try_send(&self, msg: ClientMessage) -> Result<()> {
        self.tx.try_send(to_value(&msg)?).map_err(|_| Error::Closed)
    }

    /// Needed only for channels created after the socket connected.
    pub async fn subscribe(&self, channel_id: &str) -> Result<()> {
        self.send(ClientMessage::Subscribe {
            channel_id: channel_id.into(),
        })
        .await
    }

    /// Mini-app host: post a launch card in a channel. The hub answers the
    /// players' `app_join` itself.
    pub async fn announce_mini_app(
        &self,
        channel_id: &str,
        title: &str,
        description: &str,
    ) -> Result<()> {
        self.send(ClientMessage::AppAnnounce {
            title: title.into(),
            description: description.into(),
            channel_id: channel_id.into(),
        })
        .await
    }

    pub async fn dismiss_mini_app(&self, channel_id: &str) -> Result<()> {
        self.send(ClientMessage::AppDismiss {
            channel_id: channel_id.into(),
        })
        .await
    }

    /// Mini-app host: relay a payload to one joined player (there is no
    /// channel-wide broadcast). The payload travels as a JSON-encoded string.
    pub async fn send_to_player<T: Serialize>(
        &self,
        channel_id: &str,
        player_pubkey: &str,
        payload: &T,
    ) -> Result<()> {
        self.send(ClientMessage::MiniAppMessage {
            app_id: self.app_id.clone(),
            channel_id: channel_id.into(),
            payload: serde_json::to_string(payload).map_err(|e| Error::Request(e.to_string()))?,
            to_pubkey: Some(player_pubkey.into()),
        })
        .await
    }
}

fn to_value<T: Serialize>(v: &T) -> Result<Value> {
    serde_json::to_value(v).map_err(|e| Error::Request(e.to_string()))
}

pub(crate) fn encode(segment: &str) -> String {
    segment
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

pub(crate) async fn ok_or_status(resp: reqwest::Response) -> Result<reqwest::Response> {
    if resp.status().is_success() {
        return Ok(resp);
    }
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    Err(Error::refused(
        status,
        resp.text().await.unwrap_or_default(),
        &headers,
    ))
}

/// A request body. A raw one is held in memory, so it can be sent again.
#[derive(Clone, Copy)]
pub(crate) enum Body<'a> {
    None,
    Json(&'a Value),
    Raw {
        content_type: &'a str,
        bytes: &'a [u8],
    },
}

impl<'a> From<Option<&'a Value>> for Body<'a> {
    fn from(body: Option<&'a Value>) -> Self {
        body.map_or(Body::None, Body::Json)
    }
}

/// Longer than any upload; reqwest has no "no timeout" per request, only the
/// client default to override.
const UNBOUNDED: Duration = Duration::from_secs(60 * 60 * 24);

/// A hub answer: the status and the whole body.
#[derive(Clone, Debug)]
pub struct HubResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

impl HubResponse {
    async fn read(resp: reqwest::Response) -> Result<Self> {
        let status = resp.status().as_u16();
        let body = resp
            .bytes()
            .await
            .map_err(|e| Error::Transient {
                attempts: 1,
                last: e.to_string(),
                answer: None,
            })?
            .to_vec();
        Ok(Self { status, body })
    }

    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// Decodes the body; a non-2xx status is `Error::Status` instead.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T> {
        if !self.is_success() {
            return Err(Error::status(self.status, self.text()));
        }
        serde_json::from_slice(&self.body).map_err(|e| Error::Decode(e.to_string()))
    }
}

/// [`call_generated`] keeping the 2xx body as sent; see [`Client::call_json`].
pub(crate) async fn call_json_generated<T, E, F, Fut>(
    policy: &RetryPolicy,
    api: &generated::Client,
    session: Option<&Client>,
    f: F,
) -> Result<Value>
where
    F: Fn(generated::Client) -> Fut,
    Fut: Future<Output = std::result::Result<generated::ResponseValue<T>, generated::Error<E>>>,
    E: std::fmt::Debug,
{
    let sink = Arc::new(std::sync::Mutex::new(None));
    let typed = crate::session::RAW_ANSWER
        .scope(sink.clone(), call_generated(policy, api, session, f))
        .await;
    let raw = sink
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .filter(|(status, _, _)| (200..300).contains(status));
    match (typed, raw) {
        (Ok(_) | Err(Error::Decode(_)), Some((_, body, _))) if body.is_empty() => Ok(Value::Null),
        (Ok(_) | Err(Error::Decode(_)), Some((_, body, _))) => {
            serde_json::from_slice(&body).map_err(|e| Error::Decode(e.to_string()))
        }
        (Ok(_), None) => Ok(Value::Null),
        (Err(e), _) => Err(e),
    }
}

/// The retry loop behind [`Client::call`] and [`crate::PublicClient::call`].
/// With no session a 401 is an answer like any other 4xx.
pub(crate) async fn call_generated<T, E, F, Fut>(
    policy: &RetryPolicy,
    api: &generated::Client,
    session: Option<&Client>,
    f: F,
) -> Result<generated::ResponseValue<T>>
where
    F: Fn(generated::Client) -> Fut,
    Fut: Future<Output = std::result::Result<generated::ResponseValue<T>, generated::Error<E>>>,
    E: std::fmt::Debug,
{
    let mut reauthed = false;
    let mut last = String::new();
    let mut answer = None;
    let sent = Arc::new(std::sync::Mutex::new(None));
    for attempt in 0..policy.max_attempts {
        let used = session.and_then(Client::token);
        let raw = crate::session::RAW_ANSWER
            .try_with(Arc::clone)
            .unwrap_or_default();
        let outcome = crate::session::RAW_ANSWER
            .scope(raw.clone(), SENT_METHOD.scope(sent.clone(), f(api.clone())))
            .await;
        let method = sent.lock().unwrap_or_else(|e| e.into_inner()).take();
        let raw_body = |status: u16| {
            raw.lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .filter(|(s, _, _)| *s == status)
                .map(|(_, body, named)| (String::from_utf8_lossy(body).into_owned(), named.clone()))
        };
        let repeat =
            |status: Option<u16>| method.as_ref().is_none_or(|m| may_repeat(m, "", status));
        let (status, detail, (code, args)) = match outcome {
            Ok(v) => return Ok(v),
            Err(generated::Error::ErrorResponse(rv)) => {
                let status = rv.status().as_u16();
                let named = crate::error::refusal_code(rv.headers());
                match raw_body(status) {
                    Some((detail, named)) => (status, detail, named),
                    None => (status, format!("{:?}", rv.into_inner()), named),
                }
            }
            Err(generated::Error::UnexpectedResponse(resp)) => {
                let status = resp.status();
                if status.is_success() {
                    return Err(Error::Decode(format!("unexpected success status {status}")));
                }
                let named = crate::error::refusal_code(resp.headers());
                (
                    status.as_u16(),
                    resp.text().await.unwrap_or_default(),
                    named,
                )
            }
            Err(generated::Error::InvalidRequest(m) | generated::Error::Custom(m)) => {
                return Err(Error::Request(m))
            }
            Err(generated::Error::InvalidResponsePayload(_, e)) => {
                return Err(Error::Decode(e.to_string()))
            }
            Err(
                generated::Error::CommunicationError(e)
                | generated::Error::ResponseBodyError(e)
                | generated::Error::InvalidUpgrade(e),
            ) => {
                if e.is_builder() {
                    return Err(Error::Request(e.to_string()));
                }
                last = e.to_string();
                answer = None;
                if !repeat(None) {
                    return Err(Error::Transient {
                        attempts: attempt + 1,
                        last,
                        answer,
                    });
                }
                tokio::time::sleep(policy.delay(attempt)).await;
                continue;
            }
        };
        match classify(status) {
            Verdict::Answer => {
                return Err(Error::Status {
                    status,
                    body: detail,
                    code,
                    args,
                })
            }
            Verdict::Reauth if !reauthed && session.is_some() => {
                reauthed = true;
                if let Some(client) = session {
                    client.reauth(used).await?;
                }
            }
            Verdict::Reauth => {
                return Err(Error::Status {
                    status,
                    body: detail,
                    code,
                    args,
                })
            }
            Verdict::Retry => {
                last = not_now(status, &detail);
                answer = Some(HubResponse {
                    status,
                    body: detail.into_bytes(),
                });
                if !repeat(Some(status)) {
                    return Err(Error::Transient {
                        attempts: attempt + 1,
                        last,
                        answer,
                    });
                }
                tokio::time::sleep(policy.delay(attempt)).await;
            }
        }
    }
    Err(Error::Transient {
        attempts: policy.max_attempts,
        last,
        answer,
    })
}
