/// Everything the SDK can refuse with.
///
/// `Status` is a definitive answer from the hub; `Transient` is the absence of
/// one. They are separate variants so a caller can never read "the hub was
/// unreachable" as "no".
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("hub answered {status}: {body}")]
    Status {
        status: u16,
        body: String,
        /// The refusal's fixed code (`x-wavvon-error-code`, on a hub with
        /// `errors.codes`): translate by it, show `body` for one you do not know.
        code: Option<String>,
        /// The values the refusal names, in the order its English text has
        /// them (`x-wavvon-error-args`).
        args: Vec<String>,
    },
    /// A definitive refusal from a directory, with the reason it gave.
    #[error("directory answered {status}: {reason}")]
    Directory { status: u16, reason: String },
    /// `answer` is the last 408, 429 or 5xx in full when there was one (a
    /// slowmode refusal says how long to wait), `None` when nothing answered.
    #[error("no answer from the hub after {attempts} attempts (last: {last})")]
    Transient {
        attempts: u32,
        last: String,
        answer: Option<crate::client::HubResponse>,
    },
    #[error("this hub does not advertise the `{0}` capability")]
    UnsupportedByHub(String),
    #[error(transparent)]
    Auth(#[from] AuthError),
    /// The hub at this address presents a key the one held never endorsed: a
    /// different hub, or a reinstall. Never adopted silently.
    #[error("the hub now presents {presented} with no verifiable endorsement from {known}")]
    HubIdentityChanged { known: String, presented: String },
    #[error("bad hub url: {0}")]
    Url(String),
    #[error("could not build the request: {0}")]
    Request(String),
    #[error("unexpected response: {0}")]
    Decode(String),
    #[error("the event stream is closed")]
    Closed,
    /// The peer has no device that can be sealed to (none published, or every
    /// one left out because its key changed). Never sent in the clear instead.
    #[error("{pubkey} has no device a message can be sealed to")]
    RecipientHasNoDevices { pubkey: String },
    /// A control chain that does not verify, or a record that does not
    /// extend one.
    #[error("control chain: {0}")]
    ControlChain(String),
    /// A hub served a chain whose head is below the one this program has
    /// seen: the hub is behind or hiding newer records. Refused.
    #[error("{} served control sequence {served_sequence} for {identity_id}, below the {pinned_sequence} already seen", hub_url.as_deref().unwrap_or("a hub"))]
    ControlRollback {
        identity_id: String,
        pinned_sequence: u64,
        served_sequence: u64,
        hub_url: Option<String>,
    },
    /// Two transfers extend the same head of an identity: possible only with
    /// a stolen controller key. The conversation is blocked until the program
    /// accepts the head ([`Devices::accept_identity_head`](crate::Devices::accept_identity_head)).
    #[error("two control records extend the same head of {identity_id}: an identity conflict")]
    IdentityConflict {
        identity_id: String,
        pinned_head: String,
        fetched_head: String,
    },
    /// This device is not the master: only the master signs certs, unlinks,
    /// the home hub list, the recovery policy, transfers and cancels.
    #[error("only the master device can {0}")]
    NotMaster(String),
    /// The identity has no home hub yet: DMs, linking a device, synced
    /// preferences and recovery wait for one.
    #[error("Choose a home hub first: this identity has none")]
    NoHomeHub,
    /// A program identity has one device and no recovery.
    #[error("a program identity has one device and no recovery: it cannot {0}")]
    ProgramIdentity(String),
    /// This device was unlinked (for going unused, or retired by another
    /// device). Its DM key stays until the program calls `Devices::retire`.
    /// A paired device must then be linked again (`must_relink`); the master
    /// publishes a new device on its next start.
    #[error("this device ({device_id}) was unlinked")]
    DeviceDetached {
        device_id: String,
        must_relink: bool,
        idle_days: Option<u32>,
    },
    #[error(transparent)]
    Dm(#[from] DmError),
    #[error(transparent)]
    Store(#[from] crate::store::StoreError),
    #[error(transparent)]
    Voice(#[from] VoiceError),
    #[error(transparent)]
    Pairing(#[from] PairingError),
    #[error(transparent)]
    Backup(#[from] BackupError),
    /// A key, phrase or wrapped secret that does not decode or open.
    #[error("identity crypto: {0}")]
    Crypto(String),
    /// A paged list ran past the page cap the caller set. The rows already
    /// yielded are real but the list is not complete.
    #[error(
        "the list is longer than {max_pages} pages; stopped rather than return a truncated list"
    )]
    PageCapReached { max_pages: usize },
    /// A poll cursor is older than the hub's 72-hour window: events after it
    /// were missed. Resynchronise from REST, then poll without a cursor.
    #[error("events before seq {earliest_seq} are outside the hub's replay window")]
    ReplayUnavailable { earliest_seq: i64, earliest_at: i64 },
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Why one DM could not be read or sent. Per message: a program keeps going.
#[derive(Debug, thiserror::Error)]
pub enum DmError {
    /// The envelope is not signed by the member the hub names as its sender
    /// (directly or through a cert that member issued). Not decrypted.
    #[error("envelope is not signed by its sender")]
    NotSignedBySender,
    /// The message has no slot for this device: it was sent before this
    /// device was linked (the history handed over at pairing has it), or it
    /// is this device's own and its stored copy is gone.
    #[error("the message was not sealed to this device")]
    NotForThisDevice,
    /// The sending device is not one of its sender's devices.
    #[error("the sending device is not a known device of its sender")]
    UnknownDevice,
    /// The sending device's key changed since it was pinned; left out until
    /// the program accepts it.
    #[error("the sending device's key changed since it was pinned")]
    DeviceBlocked,
    /// Two transfers of the sender's identity: blocked until accepted.
    #[error("the sender's identity is in conflict")]
    IdentityConflict,
    /// No chain is known for the sender, so its cert cannot be checked.
    #[error("the sender's control chain is not known")]
    UnknownChain,
    /// The device lists kept changing while sending.
    #[error("the device lists kept changing while sending")]
    DevicesChanged,
    #[error("malformed envelope: {0}")]
    Malformed(String),
    #[error("decryption failed")]
    DecryptionFailed,
    #[error("the conversation does not name exactly one other member")]
    NoPeer,
    #[error("the conversation's other member changed since it was first seen")]
    PeerChanged,
    #[error("no ratchet session for this conversation")]
    NoSession,
    #[error("more than 1000 skipped messages")]
    TooManySkipped,
    #[error("{0}")]
    Crypto(String),
}

/// Why a voice call could not proceed.
#[derive(Debug, thiserror::Error)]
pub enum VoiceError {
    /// Talk power is below the channel's threshold, so the relay would drop
    /// every datagram. Lifted by `VoiceEvent::TalkGranted`.
    #[error("may_speak is false in this channel")]
    MayNotSpeak,
    /// Anything but exactly 20 ms of Opus: the desktop decoder cannot play it.
    #[error("opus packet is not a single 20 ms frame: {0}")]
    BadFrame(String),
    #[error("a {0}-byte packet does not fit a datagram")]
    PacketTooLarge(usize),
    /// After `leave`, or between a dropped socket and the rejoin.
    #[error("not in a voice room right now")]
    NotInRoom,
    #[error("the hub refused: {0}")]
    Refused(String),
    #[error("zone {0} is not in this room")]
    UnknownZone(String),
    #[error("position has {got} coordinates, the zone takes {want}")]
    BadPosition { got: usize, want: usize },
    #[error("transport: {0}")]
    Transport(String),
    #[error("opus codec: {0}")]
    Codec(String),
}

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum AuthError {
    /// The hub named no scheme, or one this SDK does not sign. Never answered raw.
    #[error("hub named no supported challenge scheme (got {0:?})")]
    UnknownScheme(Option<String>),
    #[error("challenge is not hex")]
    ChallengeNotHex,
    #[error("challenge is {0} bytes, expected 32")]
    BadChallengeLength(usize),
    #[error("seed must be 32 bytes of hex")]
    BadSeed,
    #[error("the subkey cert names a different device key")]
    CertNotForThisKey,
    #[error("the subkey cert is not signed by its era's controller")]
    CertSignatureInvalid,
    #[error("the control chain does not verify, or is for another identity")]
    BadChain,
}

/// Why a webhook delivery was not accepted.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum VerifyError {
    #[error("missing header {0}")]
    MissingHeader(&'static str),
    #[error("malformed header {0}")]
    BadHeader(&'static str),
    #[error("delivery names a different hub than the one this program trusts")]
    WrongHub,
    #[error("signature does not match")]
    BadSignature,
    #[error("timestamp is {skew} s from now, outside the 300 s window")]
    Stale { skew: u64 },
    #[error("webhook secret must be base64url (no padding) of 32 bytes")]
    BadSecret,
}

/// Why a device pairing stopped. Mirrors the TypeScript SDK's `PairingError` kinds.
#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone, Copy)]
pub enum PairingError {
    /// The code is not JSON, lacks a field, or its master signature does not verify.
    #[error("invalid code")]
    InvalidCode,
    #[error("expired")]
    Expired,
    /// The master turned this device down.
    #[error("refused")]
    Refused,
    /// No home hub in the offer took the claim.
    #[error("unreachable")]
    Unreachable,
    /// The hub answered with a cert for a different master or device, or a bad signature.
    #[error("wrong identity")]
    WrongIdentity,
    #[error("timeout")]
    Timeout,
}

impl Error {
    /// A refusal that carries no code (built here, or from an older hub).
    pub(crate) fn status(status: u16, body: String) -> Self {
        Error::Status {
            status,
            body,
            code: None,
            args: Vec::new(),
        }
    }

    /// A refusal as the hub sent it, with the code and values its headers name.
    pub(crate) fn refused(status: u16, body: String, headers: &reqwest::header::HeaderMap) -> Self {
        let (code, args) = refusal_code(headers);
        Error::Status {
            status,
            body,
            code,
            args,
        }
    }
}

/// The code and values a hub with `errors.codes` names a refusal by.
pub(crate) fn refusal_code(headers: &reqwest::header::HeaderMap) -> (Option<String>, Vec<String>) {
    let code = headers
        .get("x-wavvon-error-code")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let args = headers
        .get("x-wavvon-error-args")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| serde_json::from_str::<Vec<String>>(v).ok())
        .unwrap_or_default();
    (code, args)
}

/// Why a `.wavvon-backup` file or an archive did not open.
#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone, Copy)]
pub enum BackupError {
    #[error("unsupported backup format")]
    UnsupportedBackupFormat,
    #[error("unsupported archive format")]
    UnsupportedArchiveFormat,
    #[error("archive too new")]
    ArchiveTooNew,
    /// A wrong passphrase or damaged ciphertext.
    #[error("decrypt failed")]
    DecryptFailed,
}
