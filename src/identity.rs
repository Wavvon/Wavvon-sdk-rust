//! What one device of a controlled identity holds (identity-control.md §2-§8):
//! its subkey and cert, the control chain as last seen (the own pin) and, on
//! the master device only, the controller key. A program is a one-device
//! identity: its key file holds the controller key and its subkey, and it
//! never links a device or sets up recovery. [`Identity::from_seed`] is the
//! bare key of a tier-1 program that needs no devices, DMs or home hub.

use std::sync::{Arc, Mutex, MutexGuard};

use ed25519_dalek::{Signer, SigningKey};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use wavvon_identity::{
    ControlChain, ControlKind, ControlPin, ControlRecord, ControllerCandidate, ControllerKey,
    DeviceIdlePolicy, DeviceKeyRetirement, DeviceSubkey, HomeHubList, PairingOffer, PolicyHub,
    RecoveryCancel, RecoveryPolicy, RevocationEntry, SubkeyCert,
};

use crate::control::{chain_of, compare_chains, ChainVerdict};
use crate::error::{AuthError, Error, Result};

pub const IDENTITY_KEYS_FORMAT: &str = "wavvon.identity-keys";

pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn random_seed() -> [u8; 32] {
    let mut b = [0u8; 32];
    rand::rng().fill(&mut b);
    b
}

/// The persisted form of an [`Identity`]. It holds secrets: keep it as
/// private as any private key. The genesis key is never in it (it is dropped
/// when the identity is made).
#[derive(Clone, Serialize, Deserialize)]
pub struct IdentityKeyFile {
    pub format: String,
    pub v: u32,
    pub identity_id: String,
    #[serde(default)]
    pub device_label: String,
    pub subkey_seed_hex: String,
    pub cert: SubkeyCert,
    /// The chain as last seen, genesis first: this device's own pin.
    pub control: Vec<ControlRecord>,
    /// Only on the master device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_seed_hex: Option<String>,
    /// A controller key this device offered in a transfer and is waiting to be handed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_seed_hex: Option<String>,
    /// The prefs-blob key, random, handed to every device at pairing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_key_hex: Option<String>,
    /// A program identity: one device, never linked to another, never recovered.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub program: bool,
}

/// What changed when a newer chain was adopted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainChange {
    pub verdict: ChainVerdict,
    /// The head moved by a transfer: the master device changed.
    pub transfer: bool,
    /// The head moved by a recovery: every device of the old era is unlinked.
    pub recovery: bool,
    /// This device just became the master (its candidate was taken).
    pub became_master: bool,
    /// This device handed the master role over (or lost it to a recovery).
    pub lost_master: bool,
    /// This device's cert is dead at the new head: it must be linked again.
    pub unlinked: bool,
}

impl ChainChange {
    fn same() -> Self {
        Self {
            verdict: ChainVerdict::Same,
            transfer: false,
            recovery: false,
            became_master: false,
            lost_master: false,
            unlinked: false,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct CreateIdentityOptions {
    /// This device's name in other devices' lists.
    pub device_label: String,
    /// Proof-of-work level to mine for the identity id (0 = none).
    pub security_target: u32,
    pub issued_at: Option<u64>,
}

/// The body of a recovery policy the master signs; the identity id and the
/// era are the keys'.
#[derive(Clone, Debug)]
pub struct RecoveryPolicyBody {
    pub sequence: u64,
    pub threshold: u32,
    pub wait_seconds: u64,
    pub home_hubs: Vec<PolicyHub>,
    pub factors: Vec<wavvon_identity::Factor>,
    pub issued_at: u64,
}

/// What a cert names beyond the subkey.
#[derive(Clone, Debug, Default)]
pub struct CertOptions {
    pub issued_at: Option<u64>,
    pub not_after: Option<u64>,
    pub fallback_hubs: Vec<String>,
}

struct Controlled {
    identity_id: String,
    device_label: String,
    cert: SubkeyCert,
    chain: ControlChain,
    controller: Option<[u8; 32]>,
    candidate: Option<[u8; 32]>,
    blob_key: Option<[u8; 32]>,
    program: bool,
}

type Listener = Arc<dyn Fn(&Identity) -> std::io::Result<()> + Send + Sync>;

struct Inner {
    key: SigningKey,
    controlled: Mutex<Option<Controlled>>,
    listeners: Mutex<Vec<Listener>>,
    /// Why the last change could not be written, if it could not.
    unsaved: Mutex<Option<String>>,
}

/// The keys of one device. What a [`Client`](crate::Client) logs in with: the
/// subkey signs, and the cert and chain ride along. A cheap handle: clones
/// share the chain, so a chain adopted through one is seen by all. Call
/// [`Identity::to_json`] (or listen with [`Identity::on_change`]) to persist it.
#[derive(Clone)]
pub struct Identity(Arc<Inner>);

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Identity({})", self.public_key_hex())
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether `cert` linked its subkey before a later record cut it off. A
/// recovery may have replaced the very record the cert was signed under.
fn linked_once(chain: &wavvon_identity::ControlChain, cert: &SubkeyCert) -> bool {
    let until = usize::try_from(cert.control_seq).unwrap_or(usize::MAX);
    let then: Vec<ControlRecord> = chain
        .records()
        .iter()
        .take(until.saturating_add(1))
        .cloned()
        .collect();
    chain_of(chain.identity_id(), &then).is_ok_and(|c| c.verify_cert(cert).is_ok())
        || chain
            .records()
            .iter()
            .any(|r| r.kind == ControlKind::Recovery)
}

fn seed_of(hex_str: &str, what: &str) -> Result<[u8; 32]> {
    hex::decode(hex_str.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| Error::Crypto(format!("the {what} is not 32 bytes of hex")))
}

fn pub_of(seed: &[u8; 32]) -> String {
    hex::encode(SigningKey::from_bytes(seed).verifying_key().to_bytes())
}

impl Identity {
    fn new(key: SigningKey, controlled: Option<Controlled>) -> Self {
        Self(Arc::new(Inner {
            key,
            controlled: Mutex::new(controlled),
            listeners: Mutex::new(Vec::new()),
            unsaved: Mutex::new(None),
        }))
    }

    /// A bare key from a 32-byte Ed25519 seed: it signs in as itself, with no
    /// identity behind it, so it has no devices, no DMs and no home hub. A
    /// program that needs those holds a controlled identity instead.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self::new(SigningKey::from_bytes(&seed), None)
    }

    pub fn from_seed_hex(seed_hex: &str) -> std::result::Result<Self, AuthError> {
        let bytes = hex::decode(seed_hex.trim()).map_err(|_| AuthError::BadSeed)?;
        let seed: [u8; 32] = bytes.try_into().map_err(|_| AuthError::BadSeed)?;
        Ok(Self::from_seed(seed))
    }

    /// Creates an identity on this device (identity-control.md §2): a genesis
    /// key that signs record 0 and is then dropped, a controller key, this
    /// device's subkey and its cert. No phrase, no home hub, no recovery:
    /// those are chosen and signed later, by the user or the program.
    pub fn create(opts: CreateIdentityOptions) -> Result<Self> {
        Self::create_with(opts, false)
    }

    /// A program identity: one device, its own master, never linked, never recovered.
    pub fn create_program(opts: CreateIdentityOptions) -> Result<Self> {
        Self::create_with(opts, true)
    }

    fn create_with(opts: CreateIdentityOptions, program: bool) -> Result<Self> {
        let issued_at = opts.issued_at.unwrap_or_else(unix_now);
        let new =
            wavvon_identity::create_identity(&opts.device_label, issued_at, opts.security_target)
                .map_err(|e| Error::ControlChain(e.to_string()))?;
        let chain = ControlChain::from_genesis(new.genesis.clone())
            .map_err(|e| Error::ControlChain(e.to_string()))?;
        let subkey_seed = *new.subkey.secret_bytes();
        Ok(Self::new(
            SigningKey::from_bytes(&subkey_seed),
            Some(Controlled {
                identity_id: new.identity_id,
                device_label: opts.device_label,
                cert: new.cert,
                chain,
                controller: Some(*new.controller.secret_bytes()),
                candidate: None,
                blob_key: (!program).then(random_seed),
                program,
            }),
        ))
    }

    /// Loads a key file: the chain is verified, the cert must name the subkey,
    /// and a controller key that is not the head's is dropped. Errors on
    /// anything else. A device a recovery or a transfer has since cut off
    /// still loads, so the app can say so: `chain().verify_cert()` refuses it.
    pub fn load(file: &IdentityKeyFile) -> Result<Self> {
        if file.format != IDENTITY_KEYS_FORMAT || file.v != 1 {
            return Err(Error::Crypto("not a Wavvon identity key file".into()));
        }
        let chain = chain_of(&file.identity_id, &file.control)?;
        let subkey = seed_of(&file.subkey_seed_hex, "subkey seed")?;
        let key = SigningKey::from_bytes(&subkey);
        if file.cert.subkey_pubkey != hex::encode(key.verifying_key().to_bytes())
            || file.cert.identity_id != file.identity_id
            || !(chain.verify_cert(&file.cert).is_ok() || linked_once(&chain, &file.cert))
        {
            return Err(Error::ControlChain(
                "the cert does not link this device's subkey under the chain's head".into(),
            ));
        }
        let controller = file
            .controller_seed_hex
            .as_deref()
            .map(|h| seed_of(h, "controller seed"))
            .transpose()?
            .filter(|s| pub_of(s) == chain.head_controller());
        Ok(Self::new(
            key,
            Some(Controlled {
                identity_id: file.identity_id.clone(),
                device_label: file.device_label.clone(),
                cert: file.cert.clone(),
                chain,
                controller,
                candidate: file
                    .candidate_seed_hex
                    .as_deref()
                    .map(|h| seed_of(h, "candidate seed"))
                    .transpose()?,
                blob_key: file
                    .blob_key_hex
                    .as_deref()
                    .map(|h| seed_of(h, "blob key"))
                    .transpose()?,
                program: file.program,
            }),
        ))
    }

    pub fn load_json(json: &str) -> Result<Self> {
        let file: IdentityKeyFile =
            serde_json::from_str(json).map_err(|e| Error::Decode(format!("key file: {e}")))?;
        Self::load(&file)
    }

    /// A device that was just linked by pairing: its subkey, the cert the
    /// master signed, and the chain it was issued under (verified here). Not
    /// a master.
    pub fn from_pairing(
        subkey_seed: [u8; 32],
        cert: SubkeyCert,
        control: &[ControlRecord],
        device_label: &str,
        blob_key: Option<[u8; 32]>,
    ) -> Result<Self> {
        let chain = chain_of(&cert.identity_id, control)?;
        let key = SigningKey::from_bytes(&subkey_seed);
        if cert.subkey_pubkey != hex::encode(key.verifying_key().to_bytes())
            || chain.verify_cert(&cert).is_err()
        {
            return Err(Error::ControlChain(
                "the cert does not link this subkey".into(),
            ));
        }
        Ok(Self::new(
            key,
            Some(Controlled {
                identity_id: chain.identity_id().to_string(),
                device_label: device_label.to_string(),
                cert,
                chain,
                controller: None,
                candidate: None,
                blob_key,
                program: false,
            }),
        ))
    }

    /// The device that completed a recovery: the new controller and subkey it
    /// made for the request, the chain ending in its recovery record. It signs
    /// its own cert in the new era.
    pub fn from_recovery(
        controller_seed: [u8; 32],
        subkey_seed: [u8; 32],
        control: &[ControlRecord],
        device_label: &str,
        issued_at: Option<u64>,
    ) -> Result<Self> {
        let head = control
            .last()
            .ok_or_else(|| Error::ControlChain("an empty chain".into()))?;
        let chain = chain_of(&head.identity_id, control)?;
        let controller = ControllerKey::from_secret_bytes(&controller_seed);
        let subkey = DeviceSubkey::from_secret_bytes(&subkey_seed, device_label.to_string());
        if chain.head_controller() != controller.public_key_hex()
            || chain.head().controller_subkey != subkey.public_key_hex()
        {
            return Err(Error::ControlChain(
                "the chain's head does not name this device's keys".into(),
            ));
        }
        let cert = SubkeyCert::issue(
            &controller,
            chain.identity_id(),
            chain.sequence(),
            &subkey.public_key_hex(),
            device_label,
            issued_at.unwrap_or_else(unix_now),
            None,
            vec![],
        );
        Ok(Self::new(
            SigningKey::from_bytes(&subkey_seed),
            Some(Controlled {
                identity_id: chain.identity_id().to_string(),
                device_label: device_label.to_string(),
                cert,
                chain,
                controller: Some(controller_seed),
                candidate: None,
                blob_key: Some(random_seed()),
                program: false,
            }),
        ))
    }

    /// The key file to persist. It holds secrets. `None` for a bare key.
    pub fn to_file(&self) -> Option<IdentityKeyFile> {
        let guard = lock(&self.0.controlled);
        let c = guard.as_ref()?;
        Some(IdentityKeyFile {
            format: IDENTITY_KEYS_FORMAT.into(),
            v: 1,
            identity_id: c.identity_id.clone(),
            device_label: c.device_label.clone(),
            subkey_seed_hex: hex::encode(self.0.key.to_bytes()),
            cert: c.cert.clone(),
            control: c.chain.records().to_vec(),
            controller_seed_hex: c.controller.map(hex::encode),
            candidate_seed_hex: c.candidate.map(hex::encode),
            blob_key_hex: c.blob_key.map(hex::encode),
            program: c.program,
        })
    }

    pub fn to_json(&self) -> Option<String> {
        self.to_file()
            .map(|f| serde_json::to_string_pretty(&f).expect("a key file serializes"))
    }

    /// Called after every change the program should persist (a new chain, the
    /// master role moving, a new blob key).
    pub fn on_change(&self, f: impl Fn(&Identity) + Send + Sync + 'static) {
        self.on_save(move |keys| {
            f(keys);
            Ok(())
        });
    }

    /// Like [`Identity::on_change`], for a write that can fail: a new
    /// controller key is never used before it was written ([`Identity::saved`]).
    pub fn on_save(&self, f: impl Fn(&Identity) -> std::io::Result<()> + Send + Sync + 'static) {
        lock(&self.0.listeners).push(Arc::new(f));
    }

    /// Whether the last change was written by every listener.
    pub fn saved(&self) -> Result<()> {
        match &*lock(&self.0.unsaved) {
            Some(why) => Err(Error::Request(format!(
                "the key file could not be saved: {why}"
            ))),
            None => Ok(()),
        }
    }

    fn changed(&self) {
        let listeners: Vec<Listener> = lock(&self.0.listeners).clone();
        let mut failed = None;
        for l in listeners {
            if let Err(e) = l(self) {
                failed = Some(e.to_string());
            }
        }
        *lock(&self.0.unsaved) = failed;
    }

    // ---- what the login presents ----

    /// This device's subkey (or the bare key): what signs in, DMs and voice.
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.0.key.verifying_key().to_bytes())
    }

    pub(crate) fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.0.key.sign(message).to_bytes()
    }

    pub(crate) fn sign_hex(&self, message: &[u8]) -> String {
        hex::encode(self.sign(message))
    }

    /// Answers `POST /auth/challenge`: returns the hex signature for
    /// `POST /auth/verify`. `server_pubkey` is the key the server's own
    /// `GET /info` presented, never one from the challenge response.
    pub fn sign_challenge(
        &self,
        challenge_hex: &str,
        scheme: Option<&str>,
        server_pubkey: &str,
    ) -> std::result::Result<String, AuthError> {
        let challenge = hex::decode(challenge_hex).map_err(|_| AuthError::ChallengeNotHex)?;
        let bytes = crate::auth::challenge_signing_bytes(&challenge, scheme, server_pubkey)?;
        Ok(hex::encode(self.0.key.sign(&bytes).to_bytes()))
    }

    /// Whether this is a controlled identity (not a bare key).
    pub fn is_controlled(&self) -> bool {
        lock(&self.0.controlled).is_some()
    }

    /// The identity id: stable, what contacts pin and hubs seat. For a bare
    /// key, the key itself.
    pub fn identity_id(&self) -> String {
        lock(&self.0.controlled)
            .as_ref()
            .map_or_else(|| self.public_key_hex(), |c| c.identity_id.clone())
    }

    /// The cert a device of a controlled identity presents; `None` for a bare key.
    pub fn subkey_cert(&self) -> Option<SubkeyCert> {
        lock(&self.0.controlled).as_ref().map(|c| c.cert.clone())
    }

    /// The control chain the cert verifies under, genesis first; empty for a bare key.
    pub fn control_chain(&self) -> Vec<ControlRecord> {
        lock(&self.0.controlled)
            .as_ref()
            .map_or_else(Vec::new, |c| c.chain.records().to_vec())
    }

    /// The verified chain as last seen.
    pub fn chain(&self) -> Option<ControlChain> {
        lock(&self.0.controlled).as_ref().map(|c| c.chain.clone())
    }

    pub fn pin(&self) -> Option<ControlPin> {
        self.chain().and_then(|c| ControlPin::of(&c).ok())
    }

    pub fn device_label(&self) -> String {
        lock(&self.0.controlled)
            .as_ref()
            .map_or_else(String::new, |c| c.device_label.clone())
    }

    pub fn is_program(&self) -> bool {
        lock(&self.0.controlled).as_ref().is_some_and(|c| c.program)
    }

    /// Whether this device holds the head's controller key.
    pub fn is_master(&self) -> bool {
        lock(&self.0.controlled)
            .as_ref()
            .is_some_and(|c| c.controller.is_some())
    }

    /// The prefs-blob key, when this device holds one (the master makes it;
    /// pairing hands it over).
    pub fn blob_key(&self) -> Option<[u8; 32]> {
        lock(&self.0.controlled).as_ref().and_then(|c| c.blob_key)
    }

    /// Stores the blob key a linked device was handed at pairing, or one the program chose.
    pub fn set_blob_key(&self, key: [u8; 32]) {
        if let Some(c) = lock(&self.0.controlled).as_mut() {
            c.blob_key = Some(key);
        }
        self.changed();
    }

    /// Errors when this device's cert is dead at the head (a recovery unlinked it).
    pub fn assert_linked(&self) -> Result<()> {
        let guard = lock(&self.0.controlled);
        let c = guard
            .as_ref()
            .ok_or_else(|| Error::Request("a bare key has no cert".into()))?;
        if c.chain.verify_cert(&c.cert).is_err() {
            return Err(Error::DeviceDetached {
                device_id: String::new(),
                must_relink: c.controller.is_none(),
                idle_days: None,
            });
        }
        Ok(())
    }

    // ---- the chain ----

    /// Adopts a chain read from the home hubs (or pushed by
    /// `identity_control_changed`). Verified here; a strict prefix of what this
    /// device holds is [`Error::ControlRollback`]. A fork is settled by the
    /// fork rule (a losing branch changes nothing); two transfers are
    /// [`Error::IdentityConflict`]. On a transfer to a key this device made
    /// (its candidate, or the one of [`Identity::sign_policy_transfer`]) it
    /// uses that key from then on; on any move away from its controller key
    /// the key is dropped.
    pub fn adopt_chain(
        &self,
        records: &[ControlRecord],
        hub_url: Option<&str>,
    ) -> Result<ChainChange> {
        let change = {
            let mut guard = lock(&self.0.controlled);
            let c = guard
                .as_mut()
                .ok_or_else(|| Error::Request("a bare key has no chain".into()))?;
            let chain = chain_of(&c.identity_id, records)?;
            let verdict = compare_chains(&c.chain, &chain, hub_url)?;
            let from = match verdict {
                ChainVerdict::Same | ChainVerdict::Loses => return Ok(ChainChange::same()),
                ChainVerdict::Replaced { at } => at,
                ChainVerdict::Advances => c.chain.sequence() + 1,
            };
            let fresh: Vec<&ControlRecord> = chain
                .records()
                .iter()
                .filter(|r| r.sequence >= from)
                .collect();
            let mut change = ChainChange {
                verdict,
                transfer: fresh.iter().any(|r| r.kind == ControlKind::Transfer),
                recovery: fresh.iter().any(|r| r.kind == ControlKind::Recovery),
                ..ChainChange::same()
            };
            let was_master = c.controller.is_some();
            let candidate = c.candidate.as_ref().map(pub_of);
            let any_fresh = !fresh.is_empty();
            let head_controller = chain.head_controller().to_string();
            c.chain = chain;
            if candidate.as_deref() == Some(head_controller.as_str()) {
                c.controller = c.candidate.take();
                change.became_master = !was_master;
            } else {
                if c.controller.as_ref().map(pub_of).as_deref() != Some(head_controller.as_str())
                    && c.controller.is_some()
                {
                    c.controller = None;
                    change.lost_master = was_master;
                }
                if candidate.is_some() && any_fresh {
                    c.candidate = None;
                }
            }
            change.unlinked = c.chain.verify_cert(&c.cert).is_err();
            change
        };
        self.changed();
        Ok(change)
    }

    // ---- what the master signs ----

    fn with_master<T>(
        &self,
        what: &str,
        f: impl FnOnce(&Controlled, &ControllerKey) -> Result<T>,
    ) -> Result<T> {
        let guard = lock(&self.0.controlled);
        let c = guard
            .as_ref()
            .ok_or_else(|| Error::Request("a bare key has no identity to sign for".into()))?;
        let seed = c
            .controller
            .ok_or_else(|| Error::NotMaster(what.to_string()))?;
        f(c, &ControllerKey::from_secret_bytes(&seed))
    }

    /// Ed25519 by the controller key over `message`; `Error::NotMaster` on a
    /// linked device.
    pub(crate) fn controller_sign(&self, what: &str, message: &[u8]) -> Result<[u8; 64]> {
        self.with_master(what, |_, k| Ok(k.sign(message).to_bytes()))
    }

    fn not_program(&self, what: &str) -> Result<()> {
        if self.is_program() {
            return Err(Error::ProgramIdentity(what.to_string()));
        }
        Ok(())
    }

    /// A cert for a device subkey, in the head's era.
    pub fn issue_cert(
        &self,
        subkey_pubkey: &str,
        device_label: &str,
        opts: CertOptions,
    ) -> Result<SubkeyCert> {
        self.not_program("link a device")?;
        self.with_master("link a device", |c, ctl| {
            Ok(SubkeyCert::issue(
                ctl,
                &c.identity_id,
                c.chain.sequence(),
                subkey_pubkey,
                device_label,
                opts.issued_at.unwrap_or_else(unix_now),
                opts.not_after,
                opts.fallback_hubs,
            ))
        })
    }

    /// A pairing offer against the head.
    pub fn sign_pairing_offer(
        &self,
        home_hubs: Vec<String>,
        pairing_token: &str,
        issued_at: u64,
        expires_at: u64,
    ) -> Result<PairingOffer> {
        self.not_program("link a device")?;
        self.with_master("link a device", |c, ctl| {
            let head_hash = c
                .chain
                .head_hash()
                .map_err(|e| Error::ControlChain(e.to_string()))?;
            let sb = PairingOffer::signing_bytes(
                &c.identity_id,
                c.chain.sequence(),
                &head_hash,
                &home_hubs,
                pairing_token,
                issued_at,
                expires_at,
            );
            Ok(PairingOffer {
                identity_id: c.identity_id.clone(),
                control_seq: c.chain.sequence(),
                head_hash,
                home_hubs,
                pairing_token: pairing_token.to_string(),
                issued_at,
                expires_at,
                signature: ctl.sign_hex(&sb),
            })
        })
    }

    /// The home hub list the user or the program chose. `sequence` must exceed
    /// the one the hubs hold.
    pub fn sign_home_hub_list(
        &self,
        hubs: Vec<String>,
        sequence: u64,
        issued_at: Option<u64>,
    ) -> Result<HomeHubList> {
        self.with_master("choose the home hubs", |c, ctl| {
            Ok(HomeHubList::issue(
                ctl,
                &c.identity_id,
                c.chain.sequence(),
                hubs,
                issued_at.unwrap_or_else(unix_now),
                sequence,
            ))
        })
    }

    /// Unlinks a device subkey, in the head's era.
    pub fn sign_revocation(
        &self,
        subkey_pubkey: &str,
        revoked_at: Option<u64>,
    ) -> Result<RevocationEntry> {
        self.with_master("unlink a device", |c, ctl| {
            Ok(RevocationEntry::issue(
                ctl,
                &c.identity_id,
                c.chain.sequence(),
                subkey_pubkey,
                revoked_at.unwrap_or_else(unix_now),
            ))
        })
    }

    /// How long a linked device may go unused (0 = never); the master sets every limit.
    pub fn sign_idle_policy(
        &self,
        device_id: &str,
        max_idle_days: u32,
        sequence: u64,
        issued_at: Option<u64>,
    ) -> Result<DeviceIdlePolicy> {
        self.with_master("set a device's idle limit", |c, ctl| {
            let issued_at = issued_at.unwrap_or_else(unix_now);
            let control_seq = c.chain.sequence();
            let sb = DeviceIdlePolicy::signing_bytes(
                &c.identity_id,
                control_seq,
                device_id,
                max_idle_days,
                sequence,
                issued_at,
            );
            Ok(DeviceIdlePolicy {
                identity_id: c.identity_id.clone(),
                control_seq,
                device_id: device_id.to_string(),
                max_idle_days,
                sequence,
                issued_at,
                signature: ctl.sign_hex(&sb),
            })
        })
    }

    /// Retires a device's DM key: the master for any device, or a device for itself.
    pub fn sign_retirement(
        &self,
        device_id: &str,
        by_self: bool,
        retired_at: Option<u64>,
    ) -> Result<DeviceKeyRetirement> {
        let retired_at = retired_at.unwrap_or_else(unix_now);
        let build = |c: &Controlled, signer: String, sign: &dyn Fn(&[u8]) -> String| {
            let control_seq = c.chain.sequence();
            let sb = DeviceKeyRetirement::signing_bytes(
                &c.identity_id,
                control_seq,
                device_id,
                retired_at,
            );
            DeviceKeyRetirement {
                identity_id: c.identity_id.clone(),
                control_seq,
                device_id: device_id.to_string(),
                retired_at,
                signer_pubkey: signer,
                signature: sign(&sb),
            }
        };
        if by_self {
            let guard = lock(&self.0.controlled);
            let c = guard
                .as_ref()
                .ok_or_else(|| Error::Request("a bare key has no identity to sign for".into()))?;
            return Ok(build(c, self.public_key_hex(), &|b| self.sign_hex(b)));
        }
        self.with_master("retire another device", |c, ctl| {
            Ok(build(c, ctl.public_key_hex(), &|b| ctl.sign_hex(b)))
        })
    }

    /// The recovery policy the user chose; validated before signing (the
    /// single-hub refusal included).
    pub fn sign_recovery_policy(&self, body: RecoveryPolicyBody) -> Result<RecoveryPolicy> {
        self.not_program("set up recovery")?;
        self.with_master("set up recovery", |c, ctl| {
            let mut policy = RecoveryPolicy {
                identity_id: c.identity_id.clone(),
                control_seq: c.chain.sequence(),
                sequence: body.sequence,
                threshold: body.threshold,
                wait_seconds: body.wait_seconds,
                home_hubs: body.home_hubs,
                factors: body.factors,
                issued_at: body.issued_at,
                signature: String::new(),
            };
            policy
                .validate()
                .map_err(|e| Error::Request(format!("recovery policy: {e}")))?;
            policy.signature = ctl.sign_hex(&policy.to_signing_bytes());
            Ok(policy)
        })
    }

    /// Stops a recovery request. Only the master cancels.
    pub fn sign_recovery_cancel(
        &self,
        request_hash: &str,
        cancelled_at: Option<u64>,
    ) -> Result<RecoveryCancel> {
        self.with_master("cancel a recovery", |c, ctl| {
            let cancelled_at = cancelled_at.unwrap_or_else(unix_now);
            let sb = RecoveryCancel::signing_bytes(&c.identity_id, request_hash, cancelled_at);
            Ok(RecoveryCancel {
                identity_id: c.identity_id.clone(),
                request_hash: request_hash.to_string(),
                cancelled_at,
                signature: ctl.sign_hex(&sb),
            })
        })
    }

    // ---- transfer ----

    /// A linked device offers to become the master: a fresh controller key,
    /// kept here until the transfer names it, and the candidate signed by this
    /// device's subkey. Show `device_fingerprint(candidate.candidate_pubkey)`.
    pub fn offer_controller_candidate(&self) -> Result<ControllerCandidate> {
        let candidate = {
            let mut guard = lock(&self.0.controlled);
            let c = guard
                .as_mut()
                .ok_or_else(|| Error::Request("a bare key has no identity".into()))?;
            if c.controller.is_some() {
                return Err(Error::Request("this device is already the master".into()));
            }
            let seed = random_seed();
            c.candidate = Some(seed);
            let head_hash = c
                .chain
                .head_hash()
                .map_err(|e| Error::ControlChain(e.to_string()))?;
            let candidate_pubkey = pub_of(&seed);
            let subkey = self.public_key_hex();
            let sb = ControllerCandidate::signing_bytes(
                &c.identity_id,
                &head_hash,
                &candidate_pubkey,
                &subkey,
            );
            ControllerCandidate {
                identity_id: c.identity_id.clone(),
                head_hash,
                candidate_pubkey,
                subkey,
                signature: self.sign_hex(&sb),
            }
        };
        self.changed();
        Ok(candidate)
    }

    /// How a recovery policy enters the chain (identity-recovery-guardians.md
    /// §3): the master moves to a new controller key on this same device, and
    /// the record carries `carried_records`, the policy's hash among them. The
    /// new key is kept in the key file from here on, so save it
    /// ([`Identity::on_change`]) before the record leaves;
    /// [`Identity::adopt_chain`] starts using it.
    /// `recovery::anchor_recovery_policy` does all of this.
    pub fn sign_policy_transfer(
        &self,
        carried_subkeys: &[String],
        carried_records: &[String],
        issued_at: Option<u64>,
    ) -> Result<ControlRecord> {
        self.not_program("set up recovery")?;
        let me = self.public_key_hex();
        let mut subkeys = carried_subkeys.to_vec();
        if !subkeys.contains(&me) {
            subkeys.push(me.clone());
        }
        let seed = random_seed();
        let record = self.with_master("set up recovery", |c, ctl| {
            ControlRecord::transfer(
                c.chain.head(),
                ctl,
                &pub_of(&seed),
                &me,
                subkeys,
                carried_records.to_vec(),
                issued_at.unwrap_or_else(unix_now),
            )
            .map_err(|e| Error::ControlChain(e.to_string()))
        })?;
        if let Some(c) = lock(&self.0.controlled).as_mut() {
            c.candidate = Some(seed);
        }
        self.changed();
        Ok(record)
    }

    /// The master signs the transfer to `candidate`. `carried_subkeys` are the
    /// live subkeys (this device's and the candidate's are added),
    /// `carried_records` the hashes of the live home hub list, recovery policy
    /// and idle policies. The record still has to reach a home hub; then
    /// [`Identity::adopt_chain`] drops this device's controller key.
    pub fn sign_transfer(
        &self,
        candidate: &ControllerCandidate,
        carried_subkeys: &[String],
        carried_records: &[String],
        issued_at: Option<u64>,
    ) -> Result<ControlRecord> {
        let me = self.public_key_hex();
        self.with_master("hand the master role over", |c, ctl| {
            if candidate.identity_id != c.identity_id || candidate.verify_signature().is_err() {
                return Err(Error::ControlChain(
                    "the candidate is not signed by a device of this identity".into(),
                ));
            }
            let head_hash = c
                .chain
                .head_hash()
                .map_err(|e| Error::ControlChain(e.to_string()))?;
            if candidate.head_hash != head_hash {
                return Err(Error::ControlChain(
                    "the candidate was made against another head".into(),
                ));
            }
            let mut subkeys: Vec<String> = carried_subkeys.to_vec();
            for k in [me, candidate.subkey.clone()] {
                if !subkeys.contains(&k) {
                    subkeys.push(k);
                }
            }
            ControlRecord::transfer(
                c.chain.head(),
                ctl,
                &candidate.candidate_pubkey,
                &candidate.subkey,
                subkeys,
                carried_records.to_vec(),
                issued_at.unwrap_or_else(unix_now),
            )
            .map_err(|e| Error::ControlChain(e.to_string()))
        })
    }
}
