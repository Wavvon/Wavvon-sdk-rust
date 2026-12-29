//! End-to-end encrypted DMs for a program (sdk-dm.md, multi-device-dms.md):
//! every linked device reads and writes every conversation. A message is
//! sealed once under a fresh key K (envelope v3), and K is wrapped in one slot
//! per device of the peer and of this program's own other devices, each
//! through a double ratchet between the two device keys. The crypto is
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
    federated_plaintext_dm_signing_bytes, federated_plaintext_dm_v2_signing_bytes,
    verify_signature, ControlChain, DmEnvelopeV3, DmSlot,
};

use crate::client::{encode, Client};
use crate::device_keys::{DeviceList, Devices, ListOptions};
use crate::error::{DmError, Error, Result};
use crate::history::HistoryMessage;
use crate::store::{get_json, put_json, StateStore};

const MAX_SKIP: usize = 1000;
const PLAIN_CACHE: usize = 2048;
const SEEN_CAP: usize = 4096;
const SEND_ATTEMPTS: usize = 4;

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

/// A recovery guardian invitation or its answer, riding in a DM
/// (wire-format.md, "DM plaintext"). Nothing in it is trusted as received:
/// verify an acceptance (`friend_guardian` does) and match its identity id to
/// the invitation sent.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GuardianMessage {
    Invitation {
        identity_id: String,
    },
    Acceptance {
        acceptance: Box<wavvon_identity::GuardianAcceptance>,
    },
    Decline {
        identity_id: String,
    },
}

/// One option of a poll carried in a DM.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct DmPollOption {
    pub id: String,
    pub text: String,
}

/// A poll or a vote, riding in a DM (wire-format.md, "DM plaintext"). The
/// hub cannot read a DM, so the tally is the reader's: a person's latest vote
/// counts, by the envelope's sender.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DmPollMessage {
    Poll {
        id: String,
        question: String,
        options: Vec<DmPollOption>,
        max_choices: i64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ends_at: Option<i64>,
    },
    Vote {
        poll_id: String,
        option_ids: Vec<String>,
    },
}

/// An answer to an event carried in a DM.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DmRsvpStatus {
    Going,
    Maybe,
    NotGoing,
}

/// An event or an answer to one, riding in a DM like a poll.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DmEventMessage {
    Event {
        id: String,
        title: String,
        starts_at: i64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ends_at: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        location: Option<String>,
    },
    Rsvp {
        event_id: String,
        status: DmRsvpStatus,
    },
}

fn is_item_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
}

fn lenient_poll<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<DmPollMessage>, D::Error> {
    let v = Value::deserialize(d)?;
    Ok(match serde_json::from_value::<DmPollMessage>(v) {
        Ok(DmPollMessage::Poll {
            ref id,
            ref options,
            max_choices,
            ..
        }) if !is_item_id(id)
            || options.len() < 2
            || max_choices < 1
            || !options.iter().all(|o| is_item_id(&o.id))
            || options
                .iter()
                .map(|o| o.id.as_str())
                .collect::<HashSet<_>>()
                .len()
                != options.len() =>
        {
            None
        }
        Ok(DmPollMessage::Vote {
            ref poll_id,
            ref option_ids,
        }) if !is_item_id(poll_id) || !option_ids.iter().all(|o| is_item_id(o)) => None,
        Ok(p) => Some(p),
        Err(_) => None,
    })
}

fn lenient_event<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<DmEventMessage>, D::Error> {
    let v = Value::deserialize(d)?;
    Ok(match serde_json::from_value::<DmEventMessage>(v) {
        Ok(DmEventMessage::Event { ref id, .. }) if !is_item_id(id) => None,
        Ok(DmEventMessage::Rsvp { ref event_id, .. }) if !is_item_id(event_id) => None,
        Ok(e) => Some(e),
        Err(_) => None,
    })
}

/// A sticker sealed with its bytes, so a reader needs no hub to show it, and
/// its origin, so they can save it (wire-format.md, "DM plaintext").
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DmSticker {
    pub name: String,
    pub mime: String,
    /// Standard base64 of the image.
    pub data_b64: String,
    /// Lowercase hex SHA-256 of the decoded bytes; checked on decode.
    pub sha256: String,
    pub origin_hub_url: String,
    pub origin_hub_name: String,
}

/// The largest sticker any hub accepts (`stickers_max_file_bytes`).
pub const DM_STICKER_MAX_BYTES: usize = 4 * 1024 * 1024;

fn lenient_sticker<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<DmSticker>, D::Error> {
    use base64::Engine as _;
    use sha2::Digest as _;
    let v = Value::deserialize(d)?;
    let Ok(s) = serde_json::from_value::<DmSticker>(v) else {
        return Ok(None);
    };
    let is_hex64 =
        |h: &str| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !s.mime.starts_with("image/")
        || !is_hex64(&s.sha256)
        || !(s.origin_hub_url.starts_with("https://") || s.origin_hub_url.starts_with("http://"))
    {
        return Ok(None);
    }
    let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&s.data_b64) else {
        return Ok(None);
    };
    if bytes.is_empty() || bytes.len() > DM_STICKER_MAX_BYTES {
        return Ok(None);
    }
    // A hash that does not match the bytes: the message reads as its content.
    if hex::encode(sha2::Sha256::digest(&bytes)) != s.sha256 {
        return Ok(None);
    }
    Ok(Some(s))
}

/// What a DM carries inside its ciphertext.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct DmPlaintext {
    #[serde(default)]
    pub content: String,
    /// Attachment descriptors as the clients write them. Omitted when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<Value>,
    /// Only on a guardian invitation or its answer; `content` still reads as
    /// a sentence. One this SDK does not recognise is dropped, not an error.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lenient_guardian"
    )]
    pub guardian: Option<GuardianMessage>,
    /// A poll or a vote; `content` still reads as a sentence. One without
    /// the shape wire-format.md gives is dropped, not an error.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lenient_poll"
    )]
    pub poll: Option<DmPollMessage>,
    /// An event or an answer to one; dropped the same way.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lenient_event"
    )]
    pub event: Option<DmEventMessage>,
    /// A sticker; `content` still reads as a sentence. One that is
    /// misshapen, too large or whose hash does not match is dropped.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lenient_sticker"
    )]
    pub sticker: Option<DmSticker>,
    /// Ids of messages of the other person that this device could not open,
    /// for them to know; `content` still reads as a sentence. At most 50.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "lenient_unreadable"
    )]
    pub unreadable: Vec<String>,
}

fn lenient_unreadable<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Vec<String>, D::Error> {
    let v = Value::deserialize(d)?;
    let ids = serde_json::from_value::<Vec<String>>(v).unwrap_or_default();
    let ok = ids.len() <= 50 && ids.iter().all(|id| is_item_id(id));
    Ok(if ok { ids } else { Vec::new() })
}

fn lenient_guardian<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<GuardianMessage>, D::Error> {
    let v = Value::deserialize(d)?;
    let is_id =
        |id: &str| id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    Ok(match serde_json::from_value::<GuardianMessage>(v) {
        Ok(GuardianMessage::Invitation { identity_id }) if !is_id(&identity_id) => None,
        Ok(GuardianMessage::Decline { identity_id }) if !is_id(&identity_id) => None,
        Ok(g) => Some(g),
        Err(_) => None,
    })
}

impl DmPlaintext {
    pub fn text(content: impl Into<String>) -> Self {
        Self {
            content: content.into(),
            ..Default::default()
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct Conversation {
    pub id: String,
    /// `"dm"`: direct messages are 1:1 only.
    pub conv_type: String,
    pub members: Vec<String>,
    /// The name of each member the hub knows one for, by key. An older hub sends none.
    #[serde(default)]
    pub member_names: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub created_at: Option<i64>,
    #[serde(default)]
    pub last_activity_at: Option<i64>,
}

/// One message of a conversation as read. `content` is per message: a program
/// keeps going past one it cannot read (`DmError::NotForThisDevice` for one
/// sealed before this device was linked). A row the hub stored in the clear
/// has `encrypted == false`; what to do about that is the program's call.
#[derive(Debug)]
pub struct DmMessage {
    pub id: String,
    pub conversation_id: String,
    pub sender: String,
    pub sender_name: Option<String>,
    pub created_at: i64,
    pub encrypted: bool,
    /// The device that sent it, for an encrypted message.
    pub sender_device_id: Option<String>,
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
    /// How many devices it was sealed to (the peer's and this program's other ones).
    pub devices: usize,
}

/// Where a person on another hub is reached, for [`Dms::create_conversation_via`].
#[derive(Clone, Debug)]
pub struct Via {
    pub hub_url: String,
}

/// What [`Client::dms`] leaves to the program; see [`Dms::new`].
#[derive(Clone, Default)]
pub struct DmsOptions {
    /// The key conversations know this program by. Default: what the hub's
    /// session says.
    pub canonical_pubkey: Option<String>,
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
// Double ratchet session, one per pair of devices in a conversation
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

fn key32(hex_str: &str) -> Option<[u8; 32]> {
    hex::decode(hex_str).ok()?.try_into().ok()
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

/// Whether `sender` (the member the hub names) signed this envelope: directly,
/// or through a cert live under `chain` (the sender's chain, as pinned)
/// whose subkey signed the envelope. Returns the signing key. Which device
/// signed is the caller's check. The hub checked too; a program does not rely
/// on that.
fn verify_envelope(
    conv: &str,
    env: &DmEnvelopeV3,
    sender: &str,
    chain: Option<&ControlChain>,
) -> std::result::Result<String, DmError> {
    if env.v != 3 {
        return Err(DmError::Malformed("not an envelope v3".into()));
    }
    if env.sender_pubkey != sender || env.conv_id != conv {
        return Err(DmError::NotSignedBySender);
    }
    let sig = hex::decode(&env.signature_hex).map_err(|_| DmError::NotSignedBySender)?;
    let signer = match &env.signer_cert {
        None => sender.to_string(),
        Some(cert) => {
            let chain = chain.ok_or(DmError::UnknownChain)?;
            if cert.identity_id != sender || chain.verify_cert(cert).is_err() {
                return Err(DmError::NotSignedBySender);
            }
            cert.subkey_pubkey.clone()
        }
    };
    verify_signature(&signer, &env.to_signing_bytes(), &sig)
        .map_err(|_| DmError::NotSignedBySender)?;
    Ok(signer)
}

fn is_direct(c: &Conversation) -> bool {
    c.conv_type == "dm" && c.members.len() == 2
}

fn parse_plaintext(bytes: &[u8]) -> std::result::Result<DmPlaintext, DmError> {
    serde_json::from_slice(bytes).map_err(|e| DmError::Malformed(format!("plaintext JSON: {e}")))
}

/// Errors that belong to one message, not to the call that read it.
pub(crate) fn per_message(e: &Error) -> bool {
    matches!(
        e,
        Error::Dm(_)
            | Error::RecipientHasNoDevices { .. }
            | Error::IdentityConflict { .. }
            | Error::ControlRollback { .. }
    )
}

fn new_uuid() -> String {
    let mut b = [0u8; 16];
    rand::rng().fill(&mut b);
    uuid::Builder::from_random_bytes(b).into_uuid().to_string()
}

fn session_key(conv: &str, mine: &str, theirs: &str) -> String {
    format!("dr3/{conv}/{mine}/{theirs}")
}

fn prev_key(conv: &str, mine: &str, theirs: &str) -> String {
    format!("dr3prev/{conv}/{mine}/{theirs}")
}

/// What a send seals: the conversation, who sends, and to whom.
struct SealFor<'a> {
    conv: &'a str,
    me: &'a str,
    message_id: &'a str,
    peer: &'a str,
    mine: &'a DeviceList,
    theirs: &'a DeviceList,
}

// ---------------------------------------------------------------------------
// The API
// ---------------------------------------------------------------------------

impl Client {
    /// E2E DMs on this hub with the defaults: the client's store and device
    /// layer, the session's canonical key.
    pub fn dms(&self) -> Dms {
        Dms::new(self, DmsOptions::default())
    }
}

/// A program's DMs. Cheap to clone; clones share the state, and so does every
/// other `Dms` over the same store.
#[derive(Clone)]
pub struct Dms {
    client: Client,
    devices: Devices,
    store: Arc<dyn StateStore>,
    canonical: Option<String>,
    shared: Arc<Shared>,
}

impl Dms {
    /// `client` is the hub the DMs live on: the program's home hub, not
    /// whichever hub it is looking at.
    pub fn new(client: &Client, opts: DmsOptions) -> Dms {
        let store = client.store_arc();
        Dms {
            shared: shared_for(&store),
            devices: client.devices(),
            canonical: opts.canonical_pubkey,
            client: client.clone(),
            store,
        }
    }

    /// The device layer these DMs seal with.
    pub fn devices(&self) -> &Devices {
        &self.devices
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

    /// Every direct conversation, paged to exhaustion where the hub pages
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
    /// reach them. `member` is their identity id.
    pub async fn create_conversation_via(&self, member: &str, via: &Via) -> Result<Conversation> {
        self.create(member, Some(via)).await
    }

    async fn create(&self, member: &str, via: Option<&Via>) -> Result<Conversation> {
        let mut body = json!({ "members": [member] });
        if let Some(via) = via {
            body["member_hubs"] = json!({ member: via.hub_url });
        }
        let c = self
            .client
            .json(Method::POST, "/conversations", &[], Some(&body), true)
            .await?;
        if let Some(via) = via {
            self.devices.remember_peer(member, Some(&via.hub_url))?;
        }
        Ok(c)
    }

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

    /// `Some` when the conversation is blocked by an identity conflict (two
    /// transfers of the peer's identity: the whole-conversation warning). A
    /// failed lookup is not a conflict: sending checks again and refuses then.
    pub async fn peer_identity_conflict(&self, c: &Conversation) -> Option<Error> {
        let me = self.me();
        let peer = c.members.iter().find(|m| **m != me)?;
        match self.devices.list(peer, &ListOptions::default()).await {
            Err(e @ Error::IdentityConflict { .. }) => Some(e),
            _ => None,
        }
    }

    /// The user checked with the peer out of band and accepts the identity
    /// chain served now.
    pub async fn accept_identity_head(&self, identity_id: &str) -> Result<()> {
        self.devices.accept_identity_head(identity_id).await
    }

    /// The user checked and accepts the new key of one known device.
    pub fn accept_device_key(&self, identity_id: &str, device_id: &str) -> Result<()> {
        self.devices.accept_device_key(identity_id, device_id)
    }

    // ---- send ----

    pub async fn send_text(&self, conv: &str, text: &str) -> Result<Sent> {
        self.send(conv, &DmPlaintext::text(text)).await
    }

    /// Seals the message once and wraps its key for every live device of the
    /// peer and of this program's other devices, then sends. A
    /// `devices_changed` answer refreshes the lists and seals again. Fails
    /// with `RecipientHasNoDevices`, `IdentityConflict` or a hub error (a
    /// transient lookup failure included) rather than ever sending in the clear.
    pub async fn send(&self, conv: &str, message: &DmPlaintext) -> Result<Sent> {
        self.send_as(conv, message, None).await
    }

    /// [`Dms::send`] under an id (a UUID) the caller made. Keep it for every
    /// attempt at the same message: the hub stores it once and answers a
    /// repeat with what is stored.
    pub async fn send_with_id(&self, conv: &str, id: &str, message: &DmPlaintext) -> Result<Sent> {
        self.send_as(conv, message, Some(id)).await
    }

    async fn send_as(
        &self,
        conv: &str,
        message: &DmPlaintext,
        given: Option<&str>,
    ) -> Result<Sent> {
        self.client.require("dms.devices")?;
        self.devices.ensure_published().await?;
        let me = self.me();
        let c = self.conversation(conv).await?;
        if !is_direct(&c) {
            return Err(DmError::Malformed("not a direct conversation".into()).into());
        }
        let peer = self.peer_of(&c, &me)?;
        self.drop_legacy(conv)?;
        let plaintext = serde_json::to_vec(message).map_err(|e| Error::Request(e.to_string()))?;
        let cert = self.devices.own_cert()?;
        let own_identity = self.devices.own_identity()?;
        let mut message_id = given.map_or_else(new_uuid, str::to_string);
        let mut fresh = false;
        for _ in 0..SEND_ATTEMPTS {
            let opts = ListOptions { hub: None, fresh };
            let mine = self.devices.list(&own_identity, &opts).await?;
            let theirs = self.devices.list(&peer, &opts).await?;
            let mut env = {
                let _guard = self.shared.lock.lock().await;
                self.seal(
                    &SealFor {
                        conv: &c.id,
                        me: &me,
                        message_id: &message_id,
                        peer: &peer,
                        mine: &mine,
                        theirs: &theirs,
                    },
                    &plaintext,
                )?
            };
            env.signer_cert = Some(cert.clone());
            env.signature_hex = self.client.identity().sign_hex(&env.to_signing_bytes());
            // A blocked device has no slot; naming it lets the hub accept the
            // send for the others instead of answering devices_changed.
            let own_id = self.devices.own_key()?.device_id;
            let left_out: Vec<&str> = theirs
                .devices
                .iter()
                .chain(mine.devices.iter().filter(|d| d.record.device_id != own_id))
                .filter(|d| d.blocked)
                .map(|d| d.record.device_id.as_str())
                .collect();
            let body = json!({ "encrypted_envelope": env, "left_out_devices": left_out });
            // A ratchet cannot read its own output: keep what we send, and
            // before the hub is asked, since the answer may be what gets lost.
            let own = format!("own/{message_id}");
            let is_new = matches!(self.store().get(&own), Ok(None));
            let stashed = put_json(self.store(), &own, message).is_ok();
            let resp = self
                .client
                .request(
                    Method::POST,
                    &format!("/conversations/{}/messages", encode(conv)),
                    &[],
                    Some(&body),
                )
                .await?;
            if resp.status == 409 {
                let text = resp.text();
                // `message_id_taken` on a hub before 0.13.
                if text.contains("id_taken") {
                    // The id is another message's: ours must not be read in its place.
                    if is_new {
                        let _ = self.store().delete(&own);
                    }
                    if given.is_none() {
                        message_id = new_uuid();
                        continue;
                    }
                }
                let parsed: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
                if parsed["error"] == "devices_changed" {
                    if let Some(masters) = parsed["masters"].as_object() {
                        self.devices.ingest_from_conflict(masters).await?;
                    }
                    fresh = true;
                    continue;
                }
                return Err(Error::status(409, text));
            }
            if !resp.is_success() {
                return Err(Error::status(resp.status, resp.text()));
            }
            let v: Value =
                serde_json::from_slice(&resp.body).map_err(|e| Error::Decode(e.to_string()))?;
            let id = v["id"].as_str().unwrap_or_default().to_string();
            return Ok(Sent {
                id,
                created_at: v["created_at"].as_i64().unwrap_or_default(),
                stashed,
                devices: env.slots.len(),
            });
        }
        Err(DmError::DevicesChanged.into())
    }

    fn seal(&self, to: &SealFor<'_>, plaintext: &[u8]) -> Result<DmEnvelopeV3> {
        let own = self.devices.own_key()?;
        let secret = self.devices.own_secret()?;
        let peer_targets: Vec<_> = to.theirs.devices.iter().filter(|d| !d.blocked).collect();
        if peer_targets.is_empty() {
            return Err(Error::RecipientHasNoDevices {
                pubkey: to.peer.to_string(),
            });
        }
        let targets = peer_targets.into_iter().chain(
            to.mine
                .devices
                .iter()
                .filter(|d| !d.blocked && d.record.device_id != own.device_id),
        );
        let k = crypto::generate_message_key();
        let mut nonce = [0u8; 12];
        rand::rng().fill(&mut nonce);
        let body = crypto::dm_v3_body_seal(&k, &nonce, to.conv, to.message_id, plaintext)
            .map_err(crypto_err)?;
        let mut slots = Vec::new();
        for t in targets {
            let theirs_id = &t.record.device_id;
            let sk = session_key(to.conv, &own.device_id, theirs_id);
            let mut session = match get_json::<DrSession>(self.store(), &sk)? {
                Some(s) => s,
                None => DrSession::initiator(
                    &secret,
                    &h32(&t.record.dh_pubkey_hex)?,
                    to.conv,
                    random32(),
                ),
            };
            let dh_pub = session.dhs_pub.clone();
            let (key_ct, index, prev) = session.seal(&k)?;
            // Persisted before the POST: a key is never used twice, and a
            // failed send leaves a gap the receiver skips over.
            put_json(self.store(), &sk, &session)?;
            slots.push(DmSlot {
                device_id: theirs_id.clone(),
                dh_pubkey_hex: dh_pub,
                message_index: index,
                prev_count: prev,
                key_ct_hex: hex::encode(key_ct),
            });
        }
        Ok(DmEnvelopeV3 {
            v: 3,
            conv_id: to.conv.to_string(),
            message_id: to.message_id.to_string(),
            sender_pubkey: to.me.to_string(),
            sender_device_id: own.device_id,
            signer_cert: None,
            body_nonce_hex: hex::encode(nonce),
            body_ct_hex: hex::encode(body),
            slots,
            signature_hex: String::new(),
        })
    }

    /// Sessions of the shared-key model are deleted: they can never be read again.
    fn drop_legacy(&self, conv: &str) -> Result<()> {
        self.store().delete(&format!("dr/{conv}"))?;
        Ok(self.store().delete(&format!("dr-alt/{conv}"))?)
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
        self.send_plaintext_with_id(conv, &new_uuid(), content, attachments)
            .await
    }

    /// [`Dms::send_plaintext_with`] under an id the caller made; see
    /// [`Dms::send_with_id`].
    pub async fn send_plaintext_with_id(
        &self,
        conv: &str,
        message_id: &str,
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
        let signs = as_self || cert_ok;
        // The hub refuses a time far from its own clock, and this device's may be off.
        let created_at = if v2 && signs {
            self.client.hub_now().await?
        } else {
            0
        };
        let signing = if v2 {
            federated_plaintext_dm_v2_signing_bytes(
                conv,
                &c.conv_type,
                content,
                message_id,
                created_at,
                &c.members,
            )
        } else {
            federated_plaintext_dm_signing_bytes(conv, &c.conv_type, content)
        };
        let mut body =
            json!({ "content": content, "attachments": attachments, "message_id": message_id });
        if signs {
            body["plaintext_signature"] = json!(id.sign_hex(&signing));
            if v2 {
                body["created_at"] = json!(created_at);
            }
        }
        if let (true, Some(cert)) = (cert_ok, cert) {
            body["plaintext_signer_cert"] =
                serde_json::to_value(cert).map_err(|e| Error::Request(e.to_string()))?;
        }
        let v: Value = self
            .client
            .json(
                Method::POST,
                &format!("/conversations/{}/messages", encode(conv)),
                &[],
                Some(&body),
                true,
            )
            .await?;
        Ok(Sent {
            id: v["id"].as_str().unwrap_or_default().to_string(),
            created_at: v["created_at"].as_i64().unwrap_or_default(),
            stashed: false,
            devices: 0,
        })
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

    /// History handed over at pairing
    /// ([`PairedDevice::history`](crate::pairing::PairedDevice::history)): each
    /// message is kept by id, and the rows the hub lists render from it where
    /// this device has no slot. Returns how many were kept.
    pub fn import_history(&self, messages: &[HistoryMessage]) -> Result<usize> {
        for m in messages {
            put_json(
                self.store(),
                &format!("hist/{}", m.message_id),
                &DmPlaintext {
                    content: m.content.clone(),
                    attachments: m.attachments.clone(),
                    ..Default::default()
                },
            )?;
        }
        Ok(messages.len())
    }

    /// What this device can show of its conversations (all of them, or
    /// `convs`), for "Transfer message history" when pairing a new device
    /// ([`ApprovePairing::history`](crate::pairing::ApprovePairing::history)).
    /// A message this device cannot read is left out.
    pub async fn export_history(&self, convs: Option<&[String]>) -> Result<Vec<HistoryMessage>> {
        let ids: Vec<String> = match convs {
            Some(c) => c.to_vec(),
            None => self
                .conversations()
                .await?
                .into_iter()
                .map(|c| c.id)
                .collect(),
        };
        let me = self.me();
        let mut out = Vec::new();
        for conv in ids {
            let mut cursor: Option<String> = None;
            loop {
                let mut query = vec![("limit", "100".to_string())];
                if let Some(c) = &cursor {
                    query.push(("cursor", c.clone()));
                }
                let rows = self.rows(&conv, &query).await?;
                let n = rows.len();
                let oldest = rows
                    .iter()
                    .min_by_key(|r| r.created_at)
                    .map(|r| r.id.clone());
                for row in rows {
                    let m = self.read_row(&conv, row, &me).await?;
                    if let Ok(p) = m.content {
                        out.push(HistoryMessage {
                            conv_id: conv.clone(),
                            message_id: m.id,
                            sender: m.sender,
                            created_at: m.created_at,
                            content: p.content,
                            attachments: p.attachments,
                        });
                    }
                }
                if n < 100 {
                    break;
                }
                cursor = oldest;
            }
        }
        Ok(out)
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
        let sender_device_id = row
            .encrypted_envelope
            .as_ref()
            .and_then(|e| e["sender_device_id"].as_str())
            .map(str::to_string);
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
            sender_device_id,
            content,
            delivery_failed: row.delivery_failed,
        })
    }

    fn cached(&self, id: &str) -> Result<Option<DmPlaintext>> {
        if let Some(hit) = self
            .shared
            .plain
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .map
            .get(id)
        {
            return Ok(Some(hit.clone()));
        }
        if let Some(p) = get_json::<DmPlaintext>(self.store(), &format!("own/{id}"))? {
            return Ok(Some(p));
        }
        get_json::<DmPlaintext>(self.store(), &format!("rx/{id}"))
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
                ..Default::default()
            });
        }
        if let Some(hit) = self.cached(&row.id)? {
            return Ok(hit);
        }
        match self.decrypt(conv, row, me).await {
            Ok(p) => Ok(p),
            Err(e) => {
                // Sent before this device was linked: the history handed over at pairing has it.
                if let Some(h) = get_json::<DmPlaintext>(self.store(), &format!("hist/{}", row.id))?
                {
                    return Ok(h);
                }
                Err(e)
            }
        }
    }

    fn keep_read(&self, id: &str, plain: &DmPlaintext) {
        {
            let mut cache = self.shared.plain.lock().unwrap_or_else(|e| e.into_inner());
            if cache.map.insert(id.to_string(), plain.clone()).is_none() {
                cache.order.push_back(id.to_string());
                if cache.order.len() > PLAIN_CACHE {
                    if let Some(old) = cache.order.pop_front() {
                        cache.map.remove(&old);
                    }
                }
            }
        }
        let _ = put_json(self.store(), &format!("rx/{id}"), plain);
    }

    async fn decrypt(&self, conv: &str, row: &Row, me: &str) -> Result<DmPlaintext> {
        let raw = row.encrypted_envelope.as_ref().ok_or_else(|| {
            DmError::Malformed("the hub sent an encrypted message without its envelope".into())
        })?;
        let env: DmEnvelopeV3 = serde_json::from_value(raw.clone())
            .map_err(|_| DmError::Malformed("not an envelope v3".into()))?;
        if env.message_id != row.id {
            return Err(DmError::NotSignedBySender.into());
        }
        let sender_chain = match &env.signer_cert {
            Some(_) => Some(self.sender_chain(&row.sender, me).await?),
            None => None,
        };
        let signer = verify_envelope(conv, &env, &row.sender, sender_chain.as_ref())?;
        let own = self.devices.own_key()?;
        if row.sender == me && env.sender_device_id == own.device_id {
            return Err(DmError::NotForThisDevice.into());
        }
        let sender_dh = self.sender_device(&row.sender, me, &env, &signer).await?;
        let slot = env
            .slots
            .iter()
            .find(|s| s.device_id == own.device_id)
            .ok_or(DmError::NotForThisDevice)?;
        let nonce = hex::decode(&env.body_nonce_hex)
            .map_err(|_| DmError::Malformed("body_nonce_hex".into()))?;
        let ct =
            hex::decode(&env.body_ct_hex).map_err(|_| DmError::Malformed("body_ct_hex".into()))?;
        // A ratchet message key is spent by its first read, so the plaintext is
        // kept before the lock goes: a second read at the same moment finds it.
        let _guard = self.shared.lock.lock().await;
        if let Some(read) = self.cached(&row.id)? {
            return Ok(read);
        }
        let k = self.open_slot(
            conv,
            &own.device_id,
            &env.sender_device_id,
            &sender_dh,
            slot,
        )?;
        let bytes = crypto::dm_v3_body_open(&k, &nonce, conv, &env.message_id, &ct)
            .map_err(|_| DmError::DecryptionFailed)?;
        let plain = parse_plaintext(&bytes)?;
        self.keep_read(&row.id, &plain);
        Ok(plain)
    }

    /// The sender's chain as pinned (refreshed through its device list), to
    /// check an envelope's cert against.
    async fn sender_chain(&self, sender: &str, me: &str) -> Result<ControlChain> {
        let id = if sender == me {
            self.devices.own_identity()?
        } else {
            sender.to_string()
        };
        match self.devices.list(&id, &ListOptions::default()).await {
            Ok(l) => return Ok(l.chain),
            Err(Error::IdentityConflict { .. }) => return Err(DmError::IdentityConflict.into()),
            Err(Error::RecipientHasNoDevices { .. } | Error::ControlRollback { .. }) => {}
            Err(e) => return Err(e),
        }
        self.devices
            .pinned_chain(&id)?
            .ok_or_else(|| DmError::UnknownDevice.into())
    }

    /// The sending device's DM key: a device of the sender's identity, whose
    /// record is signed by the key that signed the envelope, and not one
    /// whose key changed. One that has left the list since is read from its pin.
    async fn sender_device(
        &self,
        sender: &str,
        me: &str,
        env: &DmEnvelopeV3,
        signer: &str,
    ) -> Result<String> {
        let identity_id = if sender == me {
            self.devices.own_identity()?
        } else {
            sender.to_string()
        };
        let list = match self
            .devices
            .list(&identity_id, &ListOptions::default())
            .await
        {
            Ok(l) => Some(l),
            Err(Error::IdentityConflict { .. }) => return Err(DmError::IdentityConflict.into()),
            Err(Error::RecipientHasNoDevices { .. }) => None,
            Err(e) => return Err(e),
        };
        if env
            .signer_cert
            .as_ref()
            .is_some_and(|c| c.identity_id != identity_id)
        {
            return Err(DmError::NotSignedBySender.into());
        }
        if let Some(live) = list.as_ref().and_then(|l| {
            l.devices
                .iter()
                .find(|d| d.record.device_id == env.sender_device_id)
        }) {
            if live.blocked {
                return Err(DmError::DeviceBlocked.into());
            }
            if live.record.signer_pubkey != signer {
                return Err(DmError::NotSignedBySender.into());
            }
            return Ok(live.record.dh_pubkey_hex.clone());
        }
        let gone = list
            .as_ref()
            .and_then(|l| {
                l.detached
                    .iter()
                    .find(|d| d.record.device_id == env.sender_device_id)
            })
            .map(|d| d.record.clone());
        let pin = self
            .devices
            .pinned_device(&identity_id, &env.sender_device_id)?;
        if let Some(g) = gone {
            if pin.as_ref().is_none_or(|p| p.dh == g.dh_pubkey_hex) && g.signer_pubkey == signer {
                return Ok(g.dh_pubkey_hex);
            }
        }
        match pin {
            Some(p) if p.blocked.is_none() && p.signer.as_deref().is_none_or(|s| s == signer) => {
                Ok(p.dh)
            }
            _ => Err(DmError::UnknownDevice.into()),
        }
    }

    fn open_slot(
        &self,
        conv: &str,
        mine: &str,
        theirs: &str,
        their_dh: &str,
        slot: &DmSlot,
    ) -> Result<[u8; 32]> {
        let secret = self.devices.own_secret()?;
        let key_ct =
            hex::decode(&slot.key_ct_hex).map_err(|_| DmError::Malformed("key_ct_hex".into()))?;
        let sk = session_key(conv, mine, theirs);
        let pk = prev_key(conv, mine, theirs);
        let current = get_json::<DrSession>(self.store(), &sk)?;
        let previous = get_json::<DrSession>(self.store(), &pk)?;
        let mut failure: Option<DmError> = None;
        let mut attempt = |mut s: DrSession| match s.open(
            &slot.dh_pubkey_hex,
            slot.message_index,
            slot.prev_count,
            &key_ct,
        ) {
            Ok(k) => match <[u8; 32]>::try_from(k.as_slice()) {
                Ok(k) => Some((s, k)),
                Err(_) => {
                    failure.get_or_insert(DmError::Malformed("slot key is not 32 bytes".into()));
                    None
                }
            },
            Err(e) => {
                failure.get_or_insert(e);
                None
            }
        };
        if let Some(c) = &current {
            if let Some((s, k)) = attempt(c.clone()) {
                put_json(self.store(), &sk, &s)?;
                return Ok(k);
            }
        }
        if let Some(p) = &previous {
            if let Some((s, k)) = attempt(p.clone()) {
                put_json(self.store(), &pk, &s)?;
                return Ok(k);
            }
        }
        // A chain that never took a DH-ratchet step is a fresh start from the
        // two device keys: the first message of this pair, or both sides
        // starting at once, where the incoming session is adopted and ours
        // kept for what is in flight.
        let known = current
            .iter()
            .chain(previous.iter())
            .any(|s| s.dhr.as_deref() == Some(slot.dh_pubkey_hex.as_str()));
        if slot.prev_count == 0 && !known {
            match DrSession::responder(
                &secret,
                &h32(their_dh)?,
                conv,
                &slot.dh_pubkey_hex,
                random32(),
            ) {
                Ok(fresh) => {
                    if let Some((s, k)) = attempt(fresh) {
                        if let Some(c) = &current {
                            put_json(self.store(), &pk, c)?;
                        }
                        put_json(self.store(), &sk, &s)?;
                        return Ok(k);
                    }
                }
                Err(e) => {
                    failure.get_or_insert(e);
                }
            }
        }
        Err(failure.unwrap_or(DmError::DecryptionFailed).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_guardian_object_round_trips_and_an_unknown_one_is_dropped() {
        let id = "ab".repeat(32);
        let sent = DmPlaintext {
            content: "Will you be my recovery guardian?".into(),
            guardian: Some(GuardianMessage::Invitation {
                identity_id: id.clone(),
            }),
            ..Default::default()
        };
        let bytes = serde_json::to_vec(&sent).unwrap();
        let back: DmPlaintext = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(back, sent);
        let json = String::from_utf8(bytes).unwrap();
        assert!(json.contains(r#""guardian":{"type":"invitation","identity_id":""#));

        for odd in [
            r#"{"content":"x","guardian":{"type":"invitation","identity_id":"not hex"}}"#,
            r#"{"content":"x","guardian":{"type":"something_new"}}"#,
            r#"{"content":"x","guardian":7}"#,
        ] {
            let p: DmPlaintext = serde_json::from_str(odd).unwrap();
            assert_eq!(p, DmPlaintext::text("x"));
        }
        let plain: DmPlaintext = serde_json::from_str(r#"{"content":"y"}"#).unwrap();
        assert_eq!(serde_json::to_string(&plain).unwrap(), r#"{"content":"y"}"#);
    }

    #[test]
    fn unreadable_ids_round_trip_and_a_wrong_shape_is_dropped() {
        let sent = DmPlaintext {
            content: "x".into(),
            unreadable: vec!["m1".into(), "m2".into()],
            ..Default::default()
        };
        let json = serde_json::to_string(&sent).unwrap();
        assert_eq!(json, r#"{"content":"x","unreadable":["m1","m2"]}"#);
        assert_eq!(serde_json::from_str::<DmPlaintext>(&json).unwrap(), sent);
        for odd in ["[7]", "[\"\"]", "\"m1\""] {
            let json = format!(r#"{{"content":"x","unreadable":{odd}}}"#);
            let p: DmPlaintext = serde_json::from_str(&json).unwrap();
            assert_eq!(p, DmPlaintext::text("x"));
        }
    }

    #[test]
    fn a_sticker_round_trips_and_a_wrong_hash_or_shape_is_dropped() {
        use base64::Engine as _;
        use sha2::Digest as _;
        let bytes = b"RIFF\x01\x02\x03\x04";
        let sticker = DmSticker {
            name: "wave".into(),
            mime: "image/webp".into(),
            data_b64: base64::engine::general_purpose::STANDARD.encode(bytes),
            sha256: hex::encode(sha2::Sha256::digest(bytes)),
            origin_hub_url: "https://hub.example".into(),
            origin_hub_name: "Hub".into(),
        };
        let sent = DmPlaintext {
            content: "Sticker: wave".into(),
            sticker: Some(sticker.clone()),
            ..Default::default()
        };
        let back: DmPlaintext =
            serde_json::from_slice(&serde_json::to_vec(&sent).unwrap()).unwrap();
        assert_eq!(back, sent);
        let odd = |s: DmSticker| -> DmPlaintext {
            let mut v = serde_json::to_value(&s).unwrap();
            if s.origin_hub_name.is_empty() {
                v.as_object_mut().unwrap().remove("origin_hub_name");
            }
            serde_json::from_value(json!({ "content": "x", "sticker": v })).unwrap()
        };
        for bad in [
            DmSticker {
                sha256: "0".repeat(64),
                ..sticker.clone()
            },
            DmSticker {
                mime: "text/html".into(),
                ..sticker.clone()
            },
            DmSticker {
                origin_hub_url: "javascript:alert(1)".into(),
                ..sticker.clone()
            },
            DmSticker {
                origin_hub_name: String::new(),
                ..sticker.clone()
            },
        ] {
            assert_eq!(odd(bad), DmPlaintext::text("x"));
        }
    }

    #[test]
    fn a_poll_and_an_event_round_trip_and_a_misshapen_one_is_dropped() {
        let sent = DmPlaintext {
            content: "Poll: Sabato?".into(),
            poll: Some(DmPollMessage::Poll {
                id: "p1".into(),
                question: "Sabato?".into(),
                options: vec![
                    DmPollOption {
                        id: "0".into(),
                        text: "Sì".into(),
                    },
                    DmPollOption {
                        id: "1".into(),
                        text: "No".into(),
                    },
                ],
                max_choices: 1,
                ends_at: None,
            }),
            event: Some(DmEventMessage::Rsvp {
                event_id: "e1".into(),
                status: DmRsvpStatus::NotGoing,
            }),
            ..Default::default()
        };
        let json = serde_json::to_string(&sent).unwrap();
        assert!(json.contains(r#""event":{"type":"rsvp","event_id":"e1","status":"not_going"}"#));
        assert_eq!(serde_json::from_str::<DmPlaintext>(&json).unwrap(), sent);
        let ts: DmPlaintext = serde_json::from_str(
            r#"{"content":"x","poll":{"type":"poll","id":"p","question":"q","options":[{"id":"0","text":"a"},{"id":"1","text":"b"}],"max_choices":1},"event":{"type":"event","id":"e","title":"t","starts_at":5}}"#,
        )
        .unwrap();
        assert!(ts.poll.is_some() && ts.event.is_some());

        for odd in [
            r#"{"content":"x","poll":{"type":"poll","id":"p","question":"q","options":[{"id":"0","text":"a"}],"max_choices":1}}"#,
            r#"{"content":"x","poll":{"type":"poll","id":"p","question":"q","options":[{"id":"0","text":"a"},{"id":"0","text":"b"}],"max_choices":1}}"#,
            r#"{"content":"x","poll":{"type":"poll","id":"p","question":"q","options":[{"id":"0","text":"a"},{"id":"1","text":"b"}],"max_choices":0}}"#,
            r#"{"content":"x","event":{"type":"rsvp","event_id":"e","status":"forse"}}"#,
            r#"{"content":"x","event":{"type":"event","id":"e","title":"t"}}"#,
            r#"{"content":"x","poll":{"type":"something_new"}}"#,
        ] {
            let p: DmPlaintext = serde_json::from_str(odd).unwrap();
            assert_eq!(p, DmPlaintext::text("x"), "{odd}");
        }
    }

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
}
