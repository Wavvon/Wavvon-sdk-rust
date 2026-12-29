use std::sync::{Arc, RwLock};

/// The bearer token every generated call carries. Shared, so a re-auth is
/// seen by clients that were cloned before it happened.
#[derive(Clone, Default)]
pub struct Session {
    token: Arc<RwLock<Option<String>>>,
}

impl Session {
    pub(crate) fn set(&self, token: Option<String>) {
        *self.token.write().unwrap_or_else(|e| e.into_inner()) = token;
    }

    pub(crate) fn get(&self) -> Option<String> {
        self.token.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// An answer as the hub sent it: status, body and the refusal code and
/// values its headers named.
pub(crate) type RawAnswer = (u16, Vec<u8>, (Option<String>, Vec<String>));

tokio::task_local! {
    /// Set by [`Client::call`](crate::Client::call) around one attempt so the
    /// pre-hook can tell it which method the generated request used.
    pub(crate) static SENT_METHOD: std::sync::Arc<std::sync::Mutex<Option<reqwest::Method>>>;
}

/// Pre-hook of the generated client: adds `Authorization: Bearer`.
pub(crate) async fn attach_bearer(
    session: &Session,
    request: &mut reqwest::Request,
) -> Result<(), String> {
    let _ = SENT_METHOD.try_with(|m| {
        *m.lock().unwrap_or_else(|e| e.into_inner()) = Some(request.method().clone());
    });
    if let Some(token) = session.get() {
        let value = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|e| e.to_string())?;
        request
            .headers_mut()
            .insert(reqwest::header::AUTHORIZATION, value);
    }
    Ok(())
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Session(..)")
    }
}

/// What a login produced: the token, its scope and the identity the hub
/// attributes it to. Store it to adopt the session later
/// ([`ConnectOptions::session`](crate::ConnectOptions)) without logging in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthSession {
    pub token: String,
    /// `"member"`, or `"lobby"` on a hub that holds newcomers back.
    pub scope: String,
    /// The identity the hub attributes this session's actions to. For a paired
    /// device this is the master's key, not the device's.
    pub canonical_pubkey: String,
}

tokio::task_local! {
    /// Set around each attempt of a generated call: the answer's status and
    /// body as the hub sent them, for `call_json` and for the words of a
    /// refusal the spec declares (which the generated code parses away).
    pub(crate) static RAW_ANSWER: std::sync::Arc<std::sync::Mutex<Option<RawAnswer>>>;
}

impl progenitor_client::ClientHooks<Session> for crate::generated::Client {
    /// Sends the request; when a raw answer is wanted, keeps the body and
    /// hands the generated code an identical response rebuilt from it.
    async fn exec(
        &self,
        request: reqwest::Request,
        _info: &progenitor_client::OperationInfo,
    ) -> reqwest::Result<reqwest::Response> {
        use progenitor_client::ClientInfo;
        let resp = self.client().execute(request).await?;
        let Ok(sink) = RAW_ANSWER.try_with(std::sync::Arc::clone) else {
            return Ok(resp);
        };
        let status = resp.status();
        let version = resp.version();
        let headers = resp.headers().clone();
        let body = resp.bytes().await?;
        *sink.lock().unwrap_or_else(|e| e.into_inner()) = Some((
            status.as_u16(),
            body.to_vec(),
            crate::error::refusal_code(&headers),
        ));
        let mut rebuilt = http::Response::new(body);
        *rebuilt.status_mut() = status;
        *rebuilt.version_mut() = version;
        *rebuilt.headers_mut() = headers;
        Ok(reqwest::Response::from(rebuilt))
    }
}
