//! End-to-end encrypted DMs for a program (sdk-dm.md): 1:1 double ratchet
//! (v2 send, v2 and v1 receive); direct messages are 1:1 only. The crypto is
//! `wavvon_identity::dm`; this module keeps the sessions and drives the REST
//! endpoints. Nothing here ever falls back to plaintext: that is the separate,
//! explicit [`Dms::send_plaintext`].

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, LazyLock, Mutex, Weak};

use rand::RngExt;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use wavvon_identity::dm as crypto;
use wavvon_identity::{
    dm_envelope_signing_bytes, dr_envelope_signing_bytes, federated_plaintext_dm_signing_bytes,
    federated_plaintext_dm_v2_signing_bytes, verify_signature, SubkeyCert,
};

use crate::client::{encode, Client};
use crate::dh::{self, key32};
use crate::error::{DmError, Error, Result};
use crate::store::{get_json, put_json, StateStore};

const MAX_SKIP: usize = 1000;
const PLAIN_CACHE: usize = 2048;
const SEEN_CAP: usize = 4096;
const ALT_CAP: usize = 3;

/// State shared by every [`Dms`] over one store: one lock so a ratchet is
/// never advanced by two tasks at once, a cache of what was already
/// decrypted, and which messages `poll` has handed out.
#[derive(Default)]
struct Shared {
    lock: tokio::sync::Mutex<()>,
    plain: Mutex<Cache>,
    seen: Mutex<Seen>,
}

type Registry = HashMap<usize, (Weak<dyn StateStore>, Arc<Shared>)>;

static SHARED: LazyLock<Mutex<Registry>> = LazyLock::new(|| Mutex::new(HashMap::new()));

// Keyed by the store address and kept for as long as the store lives, so the
// plaintext cache and the poll state survive between `client.dms()` calls.
fn shared_for(store: &Arc<dyn StateStore>) -> Arc<Shared> {
    let key = Arc::as_ptr(store).cast::<()>() as usize;
    let mut map = SHARED.lock().unwrap_or_else(|e| e.into_inner());
    map.retain(|_, (store, _)| store.strong_count() > 0);
    map.entry(key)
        .or_insert_with(|| (Arc::downgrade(store), Arc::new(Shared::default())))
        .1
        .clone()
}

// A ratchet message key is used once, so reading a message a second time
// needs the plaintext kept from the first. Bounded; a restart forgets it.
#[derive(Default)]
struct Cache {
    map: HashMap<String, DmPlaintext>,
    order: VecDeque<String>,
}

#[derive(Default)]
struct Seen {
    set: HashSet<String>,
    order: VecDeque<String>,
}

/// What a DM carries inside its ciphertext.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct DmPlaintext {
    #[serde(default)]
    pub content: String,
    /// Attachment descriptors as the clients write them. Omitted when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<Value>,
}

impl DmPlaintext {
    pub fn text(content: impl Into<String>) -> Self {
        Self {
            content: content.into(),
            attachments: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct Conversation {
    pub id: String,
    /// `"dm"`: direct messages are 1:1 only.
    pub conv_type: String,
    pub members: Vec<String>,
    #[serde(default)]
    pub created_at: Option<i64>,
    #[serde(default)]
    pub last_activity_at: Option<i64>,
}

/// One message of a conversation as read. `content` is per message: a program
/// keeps going past one it cannot read. A row the hub stored in the clear has
/// `encrypted == false`; what to do about that is the program's call.
#[derive(Debug)]
pub struct DmMessage {
    pub id: String,
    pub conversation_id: String,
    pub sender: String,
    pub sender_name: Option<String>,
    pub created_at: i64,
    pub encrypted: bool,
    pub content: Result<DmPlaintext>,
    pub delivery_failed: bool,
}

#[derive(Debug)]
pub struct Sent {
    pub id: String,
    pub created_at: i64,
    /// False when the message went out but our readable copy could not be
    /// stored (always false for a plaintext send).
    pub stashed: bool,
}

/// Where a person on another hub is reached, for [`Dms::create_conversation_via`].
#[derive(Clone, Debug)]
pub struct Via {
    pub hub_url: String,
    /// Their master key, when known.
    pub master_pubkey: Option<String>,
}

/// What [`Client::dms`] leaves to the program; see [`Dms::new`].
#[derive(Clone, Default)]
pub struct DmsOptions {
    /// Where ratchet sessions (`dr/<conv>`, `dr-alt/<conv>`), pinned DH keys (`dh-pin/<pubkey>`),
    /// each conversation's pinned peer (`peer/<conv>`) and the program's own
    /// sent plaintext (`own/<message id>`) live. Default: the client's store.
    pub store: Option<Arc<dyn StateStore>>,
    /// The key conversations know this program by (a paired device's master).
    /// Default: what the hub's session says.
    pub canonical_pubkey: Option<String>,
    /// Where peers' DH keys are looked up. Default: the DM hub's own client.
    pub key_client: Option<Client>,
}

#[derive(Clone, Debug, Default)]
pub struct MessagesPage {
    /// 1..=100, the hub's default when unset.
    pub limit: Option<u32>,
    /// Page backwards: the `id` of the oldest message already held.
    pub cursor: Option<String>,
}

#[derive(Deserialize)]
struct Row {
    id: String,
    conversation_id: String,
    sender: String,
    #[serde(default)]
    sender_name: Option<String>,
    #[serde(default)]
    content: Option<String>,
    created_at: i64,
    #[serde(default)]
    attachments: Vec<Value>,
    #[serde(default)]
    is_encrypted: bool,
    #[serde(default)]
    delivery_failed: bool,
    #[serde(default)]
    encrypted_envelope: Option<Value>,
}

// ---------------------------------------------------------------------------
// Double ratchet session (the persisted shape matches the desktop client's)
// ---------------------------------------------------------------------------

#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct DrSession {
    rk: String,
    cks: Option<String>,
    ckr: Option<String>,
    ns: u32,
    nr: u32,
    pn: u32,
    dhs_priv: String,
    dhs_pub: String,
    dhr: Option<String>,
    mkskipped: HashMap<String, String>,
}

/// What a conversation keeps besides its current session (`dr/<conv>`), under
/// `dr-alt/<conv>`. Ratchet state is per device while a person's devices share
/// the conversation and the static DH key, so a device that joins later starts
/// its own session. The receiver keeps the sessions it has seen, opens with
/// whichever one a message came on and replies on the one the newest message
/// came on; a device that sees it is no longer on the peer's newest session
/// sets its own aside, so its next send starts one the peer can follow.
#[derive(Clone, Default, Serialize, Deserialize)]
struct DrMeta {
    /// `created_at` of the newest message the current session sent or opened.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last: Option<i64>,
    /// Earlier sessions, most recent first, still readable when a device writes on one.
    #[serde(default)]
    alts: Vec<DrSession>,
}

impl DrMeta {
    fn is_newer(&self, at: i64) -> bool {
        self.last.is_none_or(|last| at > last)
    }
}

fn h32(s: &str) -> std::result::Result<[u8; 32], DmError> {
    key32(s).ok_or_else(|| DmError::Malformed("expected 32 bytes of hex".into()))
}

fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    rand::rng().fill(&mut b);
    b
}

fn x_pub(secret: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::x25519(*secret, x25519_dalek::X25519_BASEPOINT_BYTES)
}

fn crypto_err(e: impl std::fmt::Display) -> DmError {
    DmError::Crypto(e.to_string())
}

impl DrSession {
    fn initiator(my_static: &[u8; 32], their_static: &[u8; 32], conv: &str, eph: [u8; 32]) -> Self {
        let init = crypto::dr_initiator_init(my_static, their_static, conv, &eph);
        Self {
            rk: hex::encode(init.rk),
            cks: Some(hex::encode(init.cks)),
            dhs_priv: hex::encode(eph),
            dhs_pub: hex::encode(init.eph_pub),
            ..Self::default()
        }
    }

    fn responder(
        my_static: &[u8; 32],
        their_static: &[u8; 32],
        conv: &str,
        incoming_dhr: &str,
        eph: [u8; 32],
    ) -> std::result::Result<Self, DmError> {
        let init =
            crypto::dr_responder_init(my_static, their_static, conv, &h32(incoming_dhr)?, &eph);
        Ok(Self {
            rk: hex::encode(init.rk),
            cks: Some(hex::encode(init.cks)),
            ckr: Some(hex::encode(init.ckr)),
            dhs_priv: hex::encode(eph),
            dhs_pub: hex::encode(init.eph_pub),
            dhr: Some(incoming_dhr.to_string()),
            ..Self::default()
        })
    }

    /// Seals `plaintext`; returns `(ciphertext, message_index, prev_count)`
    /// and advances the sending chain.
    fn seal(&mut self, plaintext: &[u8]) -> std::result::Result<(Vec<u8>, u32, u32), DmError> {
        let cks = self.cks.as_deref().ok_or(DmError::NoSession)?;
        let (mk, next) = crypto::dr_kdf_ck(&h32(cks)?);
        let ct = crypto::dr_message_seal(&mk, plaintext).map_err(crypto_err)?;
        let out = (ct, self.ns, self.pn);
        self.cks = Some(hex::encode(next));
        self.ns += 1;
        Ok(out)
    }

    /// The receive algorithm of e2e-encryption.md "1:1 DM Encryption - v2":
    /// skipped-key cache, DH-ratchet step on a new remote key, chain advance.
    /// The caller works on a copy and keeps it only on success.
    fn open(
        &mut self,
        dh_pub: &str,
        index: u32,
        prev: u32,
        ct: &[u8],
    ) -> std::result::Result<Vec<u8>, DmError> {
        if let Some(mk) = self.mkskipped.remove(&format!("{dh_pub}:{index}")) {
            return crypto::dr_message_open(&h32(&mk)?, ct).map_err(|_| DmError::DecryptionFailed);
        }
        if self.dhr.as_deref() != Some(dh_pub) {
            if let Some(ckr) = self.ckr.clone() {
                let old = self.dhr.clone().unwrap_or_default();
                self.skip(&old, h32(&ckr)?, self.nr, prev)?;
            }
            let their = h32(dh_pub)?;
            let (rk, ckr) = crypto::dr_kdf_rk(
                &h32(&self.rk)?,
                &crypto::dr_dh(&h32(&self.dhs_priv)?, &their),
            );
            let new_priv = random32();
            let (rk, cks) = crypto::dr_kdf_rk(&rk, &crypto::dr_dh(&new_priv, &their));
            self.rk = hex::encode(rk);
            self.cks = Some(hex::encode(cks));
            self.pn = self.ns;
            self.ns = 0;
            self.nr = 0;
            self.dhr = Some(dh_pub.to_string());
            self.ckr = Some(hex::encode(ckr));
            self.dhs_priv = hex::encode(new_priv);
            self.dhs_pub = hex::encode(x_pub(&new_priv));
        }
        let ckr = h32(self.ckr.as_deref().ok_or(DmError::NoSession)?)?;
        let ckr = self.skip(dh_pub, ckr, self.nr, index)?;
        let (mk, next) = crypto::dr_kdf_ck(&ckr);
        let plain = crypto::dr_message_open(&mk, ct).map_err(|_| DmError::DecryptionFailed)?;
        self.ckr = Some(hex::encode(next));
        self.nr = index + 1;
        Ok(plain)
    }

    /// Caches the message keys of chain `dh` from `from` up to (not
    /// including) `to`; returns the chain key at `to`.
    fn skip(
        &mut self,
        dh: &str,
        mut ck: [u8; 32],
        from: u32,
        to: u32,
    ) -> std::result::Result<[u8; 32], DmError> {
        if self.mkskipped.len() + to.saturating_sub(from) as usize > MAX_SKIP {
            return Err(DmError::TooManySkipped);
        }
        for n in from..to {
            let (mk, next) = crypto::dr_kdf_ck(&ck);
            self.mkskipped.insert(format!("{dh}:{n}"), hex::encode(mk));
            ck = next;
        }
        Ok(ck)
    }
}

// ---------------------------------------------------------------------------
// Envelope checks
// ---------------------------------------------------------------------------

/// Whether `sender` (the member the hub names) signed this envelope:
/// directly, or through a device whose `SubkeyCert` carries a valid master signature and whose subkey signed the envelope. The hub
/// checked too; a program does not rely on that.
fn verify_envelope(
    conv: &str,
    env: &Value,
    sender: &str,
) -> std::result::Result<Option<String>, DmError> {
    let bad = DmError::NotSignedBySender;
    let text = |k: &str| env[k].as_str().unwrap_or_default();
    let int = |k: &str| env[k].as_u64().and_then(|v| u32::try_from(v).ok());
    if text("sender_pubkey") != sender || text("conv_id") != conv {
        return Err(bad);
    }
    let signed = if env["v"].as_u64() == Some(2) {
        let (Some(index), Some(prev)) = (int("message_index"), int("prev_count")) else {
            return Err(bad);
        };
        dr_envelope_signing_bytes(
            conv,
            index,
            prev,
            text("ciphertext_hex"),
            text("dh_pubkey_hex"),
        )
    } else {
        dm_envelope_signing_bytes(
            conv,
            text("ciphertext_hex"),
            text("nonce_hex"),
            text("dh_pubkey_hex"),
        )
    };
    let sig = hex::decode(text("signature_hex")).map_err(|_| DmError::NotSignedBySender)?;
    let (signer, master) = match env.get("signer_cert").filter(|c| !c.is_null()) {
        None => (sender.to_string(), None),
        Some(cert) => {
            let cert: SubkeyCert =
                serde_json::from_value(cert.clone()).map_err(|_| DmError::NotSignedBySender)?;
            if cert.verify().is_err() {
                return Err(DmError::NotSignedBySender);
            }
            // For an account that began on another device the canonical key
            // and the master differ: the caller pins the master.
            let master = (cert.master_pubkey != sender).then_some(cert.master_pubkey);
            (cert.subkey_pubkey, master)
        }
    };
    verify_signature(&signer, &signed, &sig).map_err(|_| DmError::NotSignedBySender)?;
    Ok(master)
}

fn is_direct(c: &Conversation) -> bool {
    c.conv_type == "dm" && c.members.len() == 2
}

fn parse_plaintext(bytes: &[u8]) -> std::result::Result<DmPlaintext, DmError> {
    serde_json::from_slice(bytes).map_err(|e| DmError::Malformed(format!("plaintext JSON: {e}")))
}

fn hex_field(env: &Value, k: &str) -> std::result::Result<Vec<u8>, DmError> {
    hex::decode(env[k].as_str().unwrap_or_default())
        .map_err(|_| DmError::Malformed(format!("{k} is not hex")))
}

fn u32_field(env: &Value, k: &str) -> std::result::Result<u32, DmError> {
    env[k]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| DmError::Malformed(format!("{k} missing")))
}

/// Errors that belong to one message, not to the call that read it.
pub(crate) fn per_message(e: &Error) -> bool {
    matches!(
        e,
        Error::Dm(_)
            | Error::RecipientHasNoKey { .. }
            | Error::DhKeyChanged { .. }
            | Error::DhKeyUnsigned { .. }
    )
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// The API
// ---------------------------------------------------------------------------

impl Client {
    /// E2E DMs on this hub with the defaults: the client's store, the session's
    /// canonical key, peers' keys looked up on this hub. Publish the DH key
    /// first ([`Client::publish_dh_key`]).
    pub fn dms(&self) -> Dms {
        Dms::new(self, DmsOptions::default())
    }
}

/// A program's DMs. Cheap to clone; clones share the state, and so does every
/// other `Dms` over the same store.
#[derive(Clone)]
pub struct Dms {
    client: Client,
    key_client: Client,
    store: Arc<dyn StateStore>,
    canonical: Option<String>,
    shared: Arc<Shared>,
}

impl Dms {
    /// `client` is the hub the DMs live on: the program's home hub, not
    /// whichever hub it is looking at.
    pub fn new(client: &Client, opts: DmsOptions) -> Dms {
        let store = opts.store.unwrap_or_else(|| client.store_arc());
        Dms {
            shared: shared_for(&store),
            key_client: opts.key_client.unwrap_or_else(|| client.clone()),
            canonical: opts.canonical_pubkey,
            client: client.clone(),
            store,
        }
    }

    fn me(&self) -> String {
        self.canonical
            .clone()
            .or_else(|| self.client.canonical_pubkey())
            .unwrap_or_else(|| self.client.public_key())
    }

    fn store(&self) -> &dyn StateStore {
        self.store.as_ref()
    }

    pub async fn conversation(&self, id: &str) -> Result<Conversation> {
        self.client
            .json(
                Method::GET,
                &format!("/conversations/{}", encode(id)),
                &[],
                None,
                true,
            )
            .await
    }

    /// Every conversation, paged to exhaustion where the hub pages
    /// (`list.cursor.lists`).
    pub async fn conversations(&self) -> Result<Vec<Conversation>> {
        let paged = self.client.capabilities().has("list.cursor.lists");
        let mut out: Vec<Conversation> = Vec::new();
        loop {
            let mut query = Vec::new();
            if paged {
                query.push(("limit", "500".to_string()));
                if let Some(last) = out.last() {
                    query.push(("cursor", last.id.clone()));
                }
            }
            let page: Vec<Conversation> = self
                .client
                .json(Method::GET, "/conversations", &query, None, true)
                .await?;
            let n = page.len();
            out.extend(page);
            if !paged || n < 500 {
                // Direct messages are 1:1 only: a group an older hub still
                // holds is not listed.
                out.retain(is_direct);
                return Ok(out);
            }
        }
    }

    /// A direct conversation with `member`; the hub adds the caller. One
    /// with a member you already talk to is returned, not duplicated.
    pub async fn create_conversation(&self, member: &str) -> Result<Conversation> {
        self.create(member, None).await
    }

    /// [`Dms::create_conversation`] for a person on another hub: where to
    /// reach them and, when known, their master key.
    pub async fn create_conversation_via(&self, member: &str, via: &Via) -> Result<Conversation> {
        self.create(member, Some(via)).await
    }

    async fn create(&self, member: &str, via: Option<&Via>) -> Result<Conversation> {
        let mut body = json!({ "members": [member] });
        if let Some(via) = via {
            body["member_hubs"] = json!({ member: via.hub_url });
            if let Some(master) = &via.master_pubkey {
                body["member_masters"] = json!({ member: master });
            }
        }
        self.client
            .json(Method::POST, "/conversations", &[], Some(&body), true)
            .await
    }

    // ---- peer keys ----

    /// The other member of a direct conversation, held to the one first seen.
    fn peer_of(&self, c: &Conversation, me: &str) -> std::result::Result<String, Error> {
        let mut others: Vec<&String> = c.members.iter().filter(|m| m.as_str() != me).collect();
        others.dedup();
        let [peer] = others.as_slice() else {
            return Err(DmError::NoPeer.into());
        };
        let key = format!("peer/{}", c.id);
        match self.store().get(&key)? {
            Some(pinned) if pinned != peer.as_bytes() => Err(DmError::PeerChanged.into()),
            Some(_) => Ok((*peer).clone()),
            None => {
                self.store().put(&key, peer.as_bytes())?;
                Ok((*peer).clone())
            }
        }
    }

    /// The peer of `c` when their DH key changed since it was pinned, for a
    /// warning on opening a conversation; `None` otherwise. A failed lookup is
    /// not a change: sending checks again and refuses then.
    pub async fn peer_key_changed(&self, c: &Conversation) -> Option<String> {
        let me = self.me();
        let peer = c.members.iter().find(|m| **m != me)?;
        match dh::peer_dh_key(&self.key_client, self.store(), peer).await {
            Err(Error::DhKeyChanged { .. }) => Some(peer.clone()),
            _ => None,
        }
    }

    /// The user checked with `pubkey` and accepts the key the hub now holds.
    pub async fn accept_dh_key(&self, pubkey: &str) -> Result<()> {
        dh::accept_dh_key(&self.key_client, self.store(), pubkey).await
    }

    // ---- send ----

    pub async fn send_text(&self, conv: &str, text: &str) -> Result<Sent> {
        self.send(conv, &DmPlaintext::text(text)).await
    }

    /// Encrypts with the double ratchet and sends. Fails with
    /// `RecipientHasNoKey`, `DhKeyChanged` or a hub error (a transient lookup
    /// failure included) rather than ever sending in the clear.
    pub async fn send(&self, conv: &str, message: &DmPlaintext) -> Result<Sent> {
        let me = self.me();
        let c = self.conversation(conv).await?;
        if !is_direct(&c) {
            return Err(DmError::Malformed("not a direct conversation".into()).into());
        }
        let plaintext = serde_json::to_vec(message).map_err(|e| Error::Request(e.to_string()))?;
        let body = {
            let _guard = self.shared.lock.lock().await;
            self.seal_dr(&c, &me, &plaintext).await?
        };
        let mut sent = self.post_message(conv, &body).await?;
        {
            let _guard = self.shared.lock.lock().await;
            self.touch(conv, sent.created_at)?;
        }
        // A ratchet cannot read its own output: keep what we sent.
        sent.stashed = put_json(self.store(), &format!("own/{}", sent.id), message).is_ok();
        Ok(sent)
    }

    /// The explicit, signed plaintext DM. Whether to ever call it is the
    /// program's decision; `send` never does. A device signing with a key
    /// other than the canonical one sends its cert where the hub takes it
    /// (`dms.plaintext.signercert`), and otherwise sends unsigned (a recipient
    /// on another hub refuses that).
    pub async fn send_plaintext(&self, conv: &str, content: &str) -> Result<Sent> {
        self.send_plaintext_with(conv, content, &[]).await
    }

    /// [`Dms::send_plaintext`] with attachment descriptors.
    pub async fn send_plaintext_with(
        &self,
        conv: &str,
        content: &str,
        attachments: &[Value],
    ) -> Result<Sent> {
        let me = self.me();
        let c = self.conversation(conv).await?;
        let caps = self.client.capabilities();
        let v2 = caps.has("dms.plaintext.v2");
        let id = self.client.identity();
        let as_self = id.public_key_hex() == me;
        let cert = id.subkey_cert();
        let cert_ok = !as_self && cert.is_some() && caps.has("dms.plaintext.signercert");
        let message_id = {
            let mut b = [0u8; 16];
            rand::rng().fill(&mut b);
            uuid::Builder::from_random_bytes(b).into_uuid().to_string()
        };
        let created_at = unix_now();
        let signing = if v2 {
            federated_plaintext_dm_v2_signing_bytes(
                conv,
                &c.conv_type,
                content,
                &message_id,
                created_at,
                &c.members,
            )
        } else {
            federated_plaintext_dm_signing_bytes(conv, &c.conv_type, content)
        };
        let mut body = json!({ "content": content, "attachments": attachments });
        if as_self || cert_ok {
            body["plaintext_signature"] = json!(id.sign_hex(&signing));
            if v2 {
                body["message_id"] = json!(message_id);
                body["created_at"] = json!(created_at);
            }
        }
        if let (true, Some(cert)) = (cert_ok, cert) {
            body["plaintext_signer_cert"] =
                serde_json::to_value(cert).map_err(|e| Error::Request(e.to_string()))?;
        }
        self.post_message(conv, &body).await
    }

    async fn post_message(&self, conv: &str, body: &Value) -> Result<Sent> {
        let v: Value = self
            .client
            .json(
                Method::POST,
                &format!("/conversations/{}/messages", encode(conv)),
                &[],
                Some(body),
                true,
            )
            .await?;
        Ok(Sent {
            id: v["id"].as_str().unwrap_or_default().to_string(),
            created_at: v["created_at"].as_i64().unwrap_or_default(),
            stashed: false,
        })
    }

    // ---- 1:1 send ----

    async fn seal_dr(&self, c: &Conversation, me: &str, plaintext: &[u8]) -> Result<Value> {
        let peer = self.peer_of(c, me)?;
        let id = self.client.identity();
        let as_self = id.public_key_hex() == me;
        let cert = id.subkey_cert();
        // Checked before the ratchet moves: a refusal must not burn a key.
        if !as_self && cert.is_none() {
            return Err(DmError::NotCanonicalSigner.into());
        }
        let key = format!("dr/{}", c.id);
        let mut session = match get_json::<DrSession>(self.store(), &key)? {
            Some(s) => {
                // The session no longer needs the key, but the pin still
                // decides whether anything may be sent: a changed key refuses
                // here as on the first send. A key that is gone is not a change.
                match dh::peer_dh_key(&self.key_client, self.store(), &peer).await {
                    Ok(_) | Err(Error::RecipientHasNoKey { .. }) => {}
                    Err(e) => return Err(e),
                }
                s
            }
            None => {
                let their = dh::peer_dh_key(&self.key_client, self.store(), &peer).await?;
                // A new session has carried nothing yet: the send sets when it did.
                let alts = get_json::<DrMeta>(self.store(), &format!("dr-alt/{}", c.id))?
                    .map(|m| m.alts)
                    .unwrap_or_default();
                self.save_meta(&c.id, &DrMeta { last: None, alts })?;
                DrSession::initiator(&id.dh_secret(), &their, &c.id, random32())
            }
        };
        let dh_pub = session.dhs_pub.clone();
        let (ct, index, prev) = session.seal(plaintext)?;
        // Persisted before the POST: a key is never used twice, and a failed
        // send leaves a gap the receiver skips over.
        put_json(self.store(), &key, &session)?;
        let ct_hex = hex::encode(ct);
        let signature = id.sign_hex(&dr_envelope_signing_bytes(
            &c.id, index, prev, &ct_hex, &dh_pub,
        ));
        let mut envelope = json!({
            "sender_pubkey": me,
            "conv_id": c.id,
            "ciphertext_hex": ct_hex,
            "nonce_hex": "",
            "dh_pubkey_hex": dh_pub,
            "signature_hex": signature,
            "v": 2,
            "message_index": index,
            "prev_count": prev,
        });
        if let (false, Some(cert)) = (as_self, cert) {
            envelope["signer_cert"] =
                serde_json::to_value(cert).map_err(|e| Error::Request(e.to_string()))?;
        }
        Ok(json!({ "encrypted_envelope": envelope }))
    }

    // ---- receive ----

    /// A page of a conversation, oldest first, each message decrypted.
    /// Transient hub failures are the call's error; a message that cannot be
    /// read is that message's `content`.
    pub async fn messages(&self, conv: &str, page: &MessagesPage) -> Result<Vec<DmMessage>> {
        let mut query = Vec::new();
        if let Some(l) = page.limit {
            query.push(("limit", l.to_string()));
        }
        if let Some(c) = &page.cursor {
            query.push(("cursor", c.clone()));
        }
        let rows = self.rows(conv, &query).await?;
        let me = self.me();
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(self.read_row(conv, row, &me).await?);
        }
        Ok(out)
    }

    /// Messages this handle has not returned yet, oldest first. The first
    /// call for a conversation returns its newest page, so a program that
    /// only wants what arrives from now on calls [`Dms::skip_existing`] first.
    /// The hub's `dm` event says a message arrived; this fetches it.
    pub async fn poll(&self, conv: &str) -> Result<Vec<DmMessage>> {
        let me = self.me();
        let mut out = Vec::new();
        for row in self.rows(conv, &[("limit", "100".to_string())]).await? {
            if self.is_seen(&row.id) {
                continue;
            }
            let id = row.id.clone();
            out.push(self.read_row(conv, row, &me).await?);
            self.mark_seen(&id);
        }
        Ok(out)
    }

    /// Marks what is in the conversation now as delivered, without decrypting
    /// it: [`Dms::poll`] then returns only later messages.
    pub async fn skip_existing(&self, conv: &str) -> Result<()> {
        for row in self.rows(conv, &[("limit", "100".to_string())]).await? {
            self.mark_seen(&row.id);
        }
        Ok(())
    }

    async fn rows(&self, conv: &str, query: &[(&str, String)]) -> Result<Vec<Row>> {
        let rows: Vec<Value> = self
            .client
            .json(
                Method::GET,
                &format!("/conversations/{}/messages", encode(conv)),
                query,
                None,
                true,
            )
            .await?;
        rows.into_iter()
            .map(|raw| {
                serde_json::from_value(raw).map_err(|e| Error::Decode(format!("DM row: {e}")))
            })
            .collect()
    }

    fn is_seen(&self, id: &str) -> bool {
        let seen = self.shared.seen.lock().unwrap_or_else(|e| e.into_inner());
        seen.set.contains(id)
    }

    fn mark_seen(&self, id: &str) {
        let mut seen = self.shared.seen.lock().unwrap_or_else(|e| e.into_inner());
        if seen.set.insert(id.to_string()) {
            seen.order.push_back(id.to_string());
            if seen.order.len() > SEEN_CAP {
                if let Some(old) = seen.order.pop_front() {
                    seen.set.remove(&old);
                }
            }
        }
    }

    async fn read_row(&self, conv: &str, row: Row, me: &str) -> Result<DmMessage> {
        let encrypted = row.is_encrypted || row.encrypted_envelope.is_some();
        let content = match self.open_row(conv, &row, me, encrypted).await {
            Err(e) if !per_message(&e) => return Err(e),
            other => other,
        };
        Ok(DmMessage {
            id: row.id,
            conversation_id: row.conversation_id,
            sender: row.sender,
            sender_name: row.sender_name,
            created_at: row.created_at,
            encrypted,
            content,
            delivery_failed: row.delivery_failed,
        })
    }

    async fn open_row(
        &self,
        conv: &str,
        row: &Row,
        me: &str,
        encrypted: bool,
    ) -> Result<DmPlaintext> {
        if !encrypted {
            return Ok(DmPlaintext {
                content: row.content.clone().unwrap_or_default(),
                attachments: row.attachments.clone(),
            });
        }
        if let Some(hit) = self
            .shared
            .plain
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .map
            .get(&row.id)
        {
            return Ok(hit.clone());
        }
        if row.sender == me {
            if let Some(own) = get_json::<DmPlaintext>(self.store(), &format!("own/{}", row.id))? {
                return Ok(own);
            }
            if let Some(env) = row.encrypted_envelope.as_ref() {
                if env["v"].as_u64() == Some(2) {
                    let _guard = self.shared.lock.lock().await;
                    self.other_device_wrote(conv, env, row.created_at)?;
                }
            }
            return Err(DmError::OwnMessage.into());
        }
        let env = row.encrypted_envelope.as_ref().ok_or_else(|| {
            DmError::Malformed("the hub sent an encrypted message without its envelope".into())
        })?;
        if let Some(master) = verify_envelope(conv, env, &row.sender)? {
            // No hub endpoint exposes a sender master: the first one it
            // chains to is pinned, like a DH key, and a different one later
            // is not that sender.
            let key = format!("master/{}", row.sender);
            match self.store().get(&key)? {
                None => self.store().put(&key, master.as_bytes())?,
                Some(pinned) if pinned == master.as_bytes() => {}
                Some(_) => return Err(DmError::NotSignedBySender.into()),
            }
        }
        let plain = {
            let _guard = self.shared.lock.lock().await;
            let bytes = if env["v"].as_u64() == Some(2) {
                self.open_dr(conv, env, &row.sender, row.created_at).await?
            } else {
                self.open_v1(conv, env)?
            };
            parse_plaintext(&bytes)?
        };
        let mut cache = self.shared.plain.lock().unwrap_or_else(|e| e.into_inner());
        if cache.map.insert(row.id.clone(), plain.clone()).is_none() {
            cache.order.push_back(row.id.clone());
            if cache.order.len() > PLAIN_CACHE {
                if let Some(old) = cache.order.pop_front() {
                    cache.map.remove(&old);
                }
            }
        }
        Ok(plain)
    }

    fn open_v1(&self, conv: &str, env: &Value) -> Result<Vec<u8>> {
        let their = key32(env["dh_pubkey_hex"].as_str().unwrap_or_default())
            .ok_or_else(|| DmError::Malformed("dh_pubkey_hex".into()))?;
        let key = crypto::dm_key_v1(&self.client.identity().dh_secret(), &their, conv);
        crypto::dm_v1_open(
            &key,
            &hex_field(env, "nonce_hex")?,
            &hex_field(env, "ciphertext_hex")?,
        )
        .map_err(|_| DmError::DecryptionFailed.into())
    }

    fn dr_meta(&self, conv: &str, has_current: bool) -> Result<DrMeta> {
        if let Some(meta) = get_json::<DrMeta>(self.store(), &format!("dr-alt/{conv}"))? {
            return Ok(meta);
        }
        if !has_current {
            return Ok(DrMeta::default());
        }
        // A session from before this record existed: when it last carried a
        // message is unknown, so it counts as now and nothing older displaces it.
        let meta = DrMeta {
            last: Some(unix_now() as i64),
            alts: Vec::new(),
        };
        self.save_meta(conv, &meta)?;
        Ok(meta)
    }

    fn save_meta(&self, conv: &str, meta: &DrMeta) -> Result<()> {
        put_json(self.store(), &format!("dr-alt/{conv}"), meta)
    }

    /// Our message at `at` went out on the current session.
    fn touch(&self, conv: &str, at: i64) -> Result<()> {
        let mut meta = self.dr_meta(conv, true)?;
        if meta.is_newer(at) {
            meta.last = Some(at);
            self.save_meta(conv, &meta)?;
        }
        Ok(())
    }

    /// `session` carried the newest message: it becomes the one we reply on.
    fn adopt(
        &self,
        conv: &str,
        session: &DrSession,
        current: Option<DrSession>,
        mut alts: Vec<DrSession>,
        at: i64,
    ) -> Result<()> {
        put_json(self.store(), &format!("dr/{conv}"), session)?;
        if let Some(c) = current {
            alts.insert(0, c);
        }
        alts.truncate(ALT_CAP);
        self.save_meta(
            conv,
            &DrMeta {
                last: Some(at),
                alts,
            },
        )
    }

    /// The peer has moved on from the current session (another of our
    /// devices wrote, or they wrote on a session we do not hold): keep it
    /// readable but stop sending on it, so the next send starts a session
    /// they can open.
    fn set_aside(&self, conv: &str, current: DrSession, mut meta: DrMeta) -> Result<()> {
        meta.alts.insert(0, current);
        meta.alts.truncate(ALT_CAP);
        self.save_meta(conv, &meta)?;
        Ok(self.store().delete(&format!("dr/{conv}"))?)
    }

    fn other_device_wrote(&self, conv: &str, env: &Value, at: i64) -> Result<()> {
        let Some(current) = get_json::<DrSession>(self.store(), &format!("dr/{conv}"))? else {
            return Ok(());
        };
        // Our own chain carries our current ratchet key: that is this device.
        if env["dh_pubkey_hex"].as_str() == Some(current.dhs_pub.as_str()) {
            return Ok(());
        }
        let meta = self.dr_meta(conv, true)?;
        if meta.is_newer(at) {
            self.set_aside(conv, current, meta)?;
        }
        Ok(())
    }

    async fn open_dr(&self, conv: &str, env: &Value, sender: &str, at: i64) -> Result<Vec<u8>> {
        let key = format!("dr/{conv}");
        let current = get_json::<DrSession>(self.store(), &key)?;
        let mut meta = self.dr_meta(conv, current.is_some())?;
        let newer = meta.is_newer(at);
        let dh_pub = env["dh_pubkey_hex"].as_str().unwrap_or_default();
        let index = u32_field(env, "message_index")?;
        let prev = env["prev_count"].as_u64().unwrap_or(0) as u32;
        let ct = hex_field(env, "ciphertext_hex")?;
        let mut failure: Option<DmError> = None;
        let mut attempt = |mut s: DrSession| match s.open(dh_pub, index, prev, &ct) {
            Ok(plain) => Some((s, plain)),
            Err(e) => {
                failure.get_or_insert(e);
                None
            }
        };

        if let Some(c) = &current {
            if let Some((s, plain)) = attempt(c.clone()) {
                put_json(self.store(), &key, &s)?;
                if newer {
                    meta.last = Some(at);
                    self.save_meta(conv, &meta)?;
                }
                return Ok(plain);
            }
        }
        for i in 0..meta.alts.len() {
            let Some((s, plain)) = attempt(meta.alts[i].clone()) else {
                continue;
            };
            if newer {
                let mut rest = meta.alts.clone();
                rest.remove(i);
                self.adopt(conv, &s, current, rest, at)?;
            } else {
                meta.alts[i] = s;
                self.save_meta(conv, &meta)?;
            }
            return Ok(plain);
        }
        // A chain that never took a DH ratchet step may be a fresh start from
        // the static keys: the first message of a conversation, or of a device
        // of the peer's that has no session yet. A key we already ratcheted
        // onto is not.
        let known = current
            .iter()
            .chain(meta.alts.iter())
            .any(|s| s.dhr.as_deref() == Some(dh_pub));
        if prev == 0 && !known {
            let their = dh::peer_dh_key(&self.key_client, self.store(), sender).await?;
            match DrSession::responder(
                &self.client.identity().dh_secret(),
                &their,
                conv,
                dh_pub,
                random32(),
            ) {
                Ok(fresh) => {
                    if let Some((s, plain)) = attempt(fresh) {
                        if newer {
                            self.adopt(conv, &s, current, meta.alts, at)?;
                        }
                        return Ok(plain);
                    }
                }
                Err(e) => {
                    failure.get_or_insert(e);
                }
            }
        }
        // A newer message we cannot open was written on a session we do not hold.
        if let (Some(c), true) = (current, newer) {
            self.set_aside(conv, c, meta)?;
        }
        Err(failure.unwrap_or(DmError::DecryptionFailed).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (DrSession, DrSession) {
        let (a, b) = ([0x11u8; 32], [0x22u8; 32]);
        let (a_pub, b_pub) = (x_pub(&a), x_pub(&b));
        let alice = DrSession::initiator(&a, &b_pub, "c", random32());
        let first = alice.dhs_pub.clone();
        let bob = DrSession::responder(&b, &a_pub, "c", &first, random32()).unwrap();
        (alice, bob)
    }

    #[test]
    fn ratchet_round_trips_out_of_order_and_across_a_reply() {
        let (mut alice, mut bob) = pair();
        let sent: Vec<_> = (0..3)
            .map(|i| {
                let dh = alice.dhs_pub.clone();
                let (ct, idx, prev) = alice.seal(format!("m{i}").as_bytes()).unwrap();
                (dh, idx, prev, ct)
            })
            .collect();
        // Delivered 2, 0, 1: the skip cache covers the gap.
        for i in [2usize, 0, 1] {
            let (dh, idx, prev, ct) = &sent[i];
            assert_eq!(
                bob.open(dh, *idx, *prev, ct).unwrap(),
                format!("m{i}").as_bytes()
            );
        }
        let bob_dh = bob.dhs_pub.clone();
        let (ct, idx, prev) = bob.seal(b"reply").unwrap();
        assert_eq!(alice.open(&bob_dh, idx, prev, &ct).unwrap(), b"reply");
        // Alice's next message uses a fresh ratchet key, which Bob steps to.
        let dh = alice.dhs_pub.clone();
        assert_ne!(dh, sent[0].0);
        let (ct, idx, prev) = alice.seal(b"again").unwrap();
        assert_eq!(bob.open(&dh, idx, prev, &ct).unwrap(), b"again");
    }

    #[test]
    fn a_replayed_or_tampered_message_is_refused() {
        let (mut alice, mut bob) = pair();
        let dh = alice.dhs_pub.clone();
        let (ct, idx, prev) = alice.seal(b"once").unwrap();
        let before = bob.clone();
        assert!(bob.open(&dh, idx, prev, &ct).is_ok());
        let mut replay = bob.clone();
        assert!(matches!(
            replay.open(&dh, idx, prev, &ct),
            Err(DmError::DecryptionFailed)
        ));
        let mut bad = ct.clone();
        bad[0] ^= 1;
        let mut tampered = before;
        assert!(matches!(
            tampered.open(&dh, idx, prev, &bad),
            Err(DmError::DecryptionFailed)
        ));
    }

    #[test]
    fn a_huge_gap_is_refused_not_cached() {
        let (alice, mut bob) = pair();
        assert!(matches!(
            bob.open(&alice.dhs_pub, 5000, 0, &[0; 32]),
            Err(DmError::TooManySkipped)
        ));
    }

    #[test]
    fn an_envelope_its_named_sender_did_not_sign_is_refused() {
        use ed25519_dalek::{Signer, SigningKey};
        let key = SigningKey::from_bytes(&[7; 32]);
        let sender = hex::encode(key.verifying_key().to_bytes());
        let ct = "aa";
        let sig = key.sign(&dr_envelope_signing_bytes("c", 1, 0, ct, "bb"));
        let env = json!({
            "sender_pubkey": sender, "conv_id": "c", "v": 2, "message_index": 1, "prev_count": 0,
            "ciphertext_hex": ct, "dh_pubkey_hex": "bb",
            "signature_hex": hex::encode(sig.to_bytes()),
        });
        assert_eq!(verify_envelope("c", &env, &sender).unwrap(), None);
        assert!(verify_envelope("other-conv", &env, &sender).is_err());
        assert!(verify_envelope("c", &env, "someone-else").is_err());
    }
}
