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
