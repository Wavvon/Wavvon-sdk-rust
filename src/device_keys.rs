//! Multi-device DM keys (multi-device-dms.md, identity-control.md §6 and §8):
//! this install's own random X25519 device key, its publication on every home
//! hub, use reports, the idle setting, and everyone's device lists, verified
//! here against the identity's control chain so a hub can hide a device but
//! never add one. Every chain is pinned (id, sequence, head) and never allowed
//! to go back. The pins and the notices they raise live here too;
//! [`Dms`](crate::Dms) and voice seal to what this hands them.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::{Duration, Instant};

use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::broadcast;
use wavvon_identity::{
    ControlChain, ControlKind, ControlRecord, DeviceIdlePolicy, DeviceKeyRecord,
    DeviceKeyRetirement, RevocationEntry, SubkeyCert,
};

use crate::client::{encode, Client};
use crate::control::{chain_of, compare_chains, to_every_hub, ChainVerdict};
use crate::devices::post_device_revocation;
use crate::error::{Error, Result};
use crate::home_hub::get_home_hub_designation;
use crate::hub_http::{hub_call, HubCallOptions};
use crate::identity::{unix_now, Identity};
use crate::retry::RetryPolicy;
use crate::store::{get_json, put_json, StateStore};

/// The idle settings a user picks from, in days; 0 is never.
pub const IDLE_DAY_CHOICES: [u32; 6] = [7, 30, 90, 180, 365, 0];
/// What a newly linked device carries when the user chose nothing.
pub const DEFAULT_IDLE_DAYS: u32 = 90;

const CACHE_FOR: Duration = Duration::from_secs(600);
const SEEN_EVERY: Duration = Duration::from_secs(24 * 60 * 60);
const WARN_BEFORE: u64 = 7 * 86_400;

/// This device's name, set on
/// [`ConnectOptions::device`](crate::ConnectOptions::device).
#[derive(Clone, Debug, Default)]
pub struct DeviceOptions {
    /// This device's name in the user's other devices' lists. Default: the
    /// cert's device label.
    pub label: Option<String>,
}

/// This install's device id and DM public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnDeviceKey {
    pub device_id: String,
    pub dh_pubkey_hex: String,
    pub label: String,
}

/// A device that can be sealed to.
#[derive(Clone, Debug)]
pub struct LiveDevice {
    pub record: DeviceKeyRecord,
    pub idle_policy: Option<DeviceIdlePolicy>,
    /// Shown only to the user's own devices.
    pub last_seen_at: Option<u64>,
    /// This device's subkey is the head's master subkey.
    pub is_master: bool,
    /// Its key differs from the one pinned: left out until
    /// [`Devices::accept_device_key`].
    pub blocked: bool,
}

/// A device its home hubs unlinked for going unused.
#[derive(Clone, Debug)]
pub struct DetachedDevice {
    pub record: DeviceKeyRecord,
    pub idle_policy: Option<DeviceIdlePolicy>,
    pub detached_at: u64,
}

/// An identity's devices as every reachable home hub reported them, each
/// checked here against the control chain.
#[derive(Clone, Debug)]
pub struct DeviceList {
    pub identity_id: String,
    /// The chain the list was checked against: the pinned one, or a newer one
    /// adopted now.
    pub chain: ControlChain,
    pub devices: Vec<LiveDevice>,
    pub detached: Vec<DetachedDevice>,
    /// Device ids retired by a verified retirement from any home hub.
    pub retired: Vec<String>,
    /// Home hubs that served a chain below what is pinned: behind, or hiding
    /// newer records.
    pub behind_hubs: Vec<String>,
}

/// Why a device stopped being live.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemovedReason {
    Retired,
    Detached,
    Gone,
}

/// What a chain move was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlMove {
    Transfer,
    Recovery,
}

/// What the device layer tells the program; each is a notice for the user,
/// except `IdentityConflict` and `DeviceKeyChanged`, which need an answer.
#[derive(Clone, Debug)]
pub enum DeviceEvent {
    /// A device appeared under an identity already pinned (the user's own or a
    /// peer's): a notice, not a block.
    DeviceAdded {
        identity_id: String,
        own: bool,
        record: Box<DeviceKeyRecord>,
    },
    /// A device stopped being live: retired, detached for being unused,
    /// unlinked by a recovery, or gone from every list.
    DeviceRemoved {
        identity_id: String,
        own: bool,
        device_id: String,
        label: String,
        reason: RemovedReason,
        idle_days: Option<u32>,
    },
    /// A known device id now carries another key: only that device is left
    /// out until [`Devices::accept_device_key`].
    DeviceKeyChanged {
        identity_id: String,
        own: bool,
        device_id: String,
        label: String,
        pinned: String,
        fetched: String,
    },
    /// The control chain moved past the pin. `Transfer`: the master device
    /// changed (for a contact: show nothing). `Recovery`: the identity was
    /// recovered, vouched by `vouched_by` (a contact shows a notice in the
    /// conversation; the owner's old devices are unlinked).
    IdentityChanged {
        identity_id: String,
        own: bool,
        kind: ControlMove,
        sequence: u64,
        vouched_by: Option<String>,
    },
    /// Two transfers extend the same head: the conversation is blocked until
    /// [`Devices::accept_identity_head`].
    IdentityConflict {
        identity_id: String,
        pinned_head: String,
        fetched_head: String,
    },
    /// A hub served a control chain below the pin: show it as behind or hiding.
    ControlBehind {
        identity_id: String,
        hub_url: String,
        pinned_sequence: u64,
        served_sequence: u64,
    },
    /// This device was unlinked; its DM key is deleted.
    DeviceDetached {
        device_id: String,
        must_relink: bool,
        idle_days: Option<u32>,
    },
    /// One of the user's own devices will be detached soon unless it is used.
    DeviceIdleWarning {
        device_id: String,
        label: String,
        detaches_at: u64,
    },
    /// The master revoked a detached device's subkey.
    DeviceRevoked {
        device_id: String,
        label: String,
        subkey_pubkey: String,
    },
    /// The master signed the idle limit of a linked device that had none (the
    /// user's choice at linking, else 90 days).
    IdleLimitSet { device_id: String, days: u32 },
    /// An identity's device list changed (`dm_devices_changed`, or a send the
    /// hub refused with `devices_changed`).
    DevicesChanged { identity_id: String },
}

/// What this program remembers of a device it has seen.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PinnedDevice {
    pub dh: String,
    pub label: String,
    /// The subkey that signed its record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gone: bool,
    /// The key it now presents, when that differs from `dh`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredKey {
    device_id: String,
    secret_hex: String,
    label: String,
    issued_at: u64,
    /// The sequence of the last recovery in the chain when the key was made: a
    /// recovery gives every device a new id.
    #[serde(default)]
    recovery_seq: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredConflict {
    pinned: String,
    fetched: String,
}

#[derive(Clone, Default, Deserialize)]
pub(crate) struct WireList {
    #[serde(default)]
    control: Option<Vec<ControlRecord>>,
    #[serde(default)]
    devices: Vec<WireDevice>,
    #[serde(default)]
    retirements: Vec<Value>,
    #[serde(default)]
    detached: Vec<WireDetached>,
}

#[derive(Clone, Deserialize)]
struct WireDevice {
    record: Value,
    #[serde(default)]
    idle_policy: Option<Value>,
    #[serde(default)]
    last_seen_at: Option<u64>,
}

#[derive(Clone, Deserialize)]
struct WireDetached {
    record: Value,
    #[serde(default)]
    idle_policy: Option<Value>,
    #[serde(default)]
    detached_at: u64,
}

pub(crate) type Pins = HashMap<String, PinnedDevice>;

struct Shared {
    events: broadcast::Sender<DeviceEvent>,
    cache: Mutex<HashMap<String, (Instant, DeviceList)>>,
    identity_of_key: Mutex<HashMap<String, String>>,
    warned: Mutex<HashSet<String>>,
    publish: tokio::sync::Mutex<Option<DeviceKeyRecord>>,
    timer: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Default for Shared {
    fn default() -> Self {
        Self {
            events: broadcast::channel(256).0,
            cache: Mutex::default(),
            identity_of_key: Mutex::default(),
            warned: Mutex::default(),
            publish: tokio::sync::Mutex::new(None),
            timer: Mutex::default(),
        }
    }
}

type Registry = HashMap<usize, (Weak<dyn StateStore>, Arc<Shared>)>;
static SHARED: LazyLock<Mutex<Registry>> = LazyLock::new(|| Mutex::new(HashMap::new()));

// One device layer per store, so every `client.devices()` sees the same
// caches, pins and publication.
fn shared_for(store: &Arc<dyn StateStore>) -> Arc<Shared> {
    let key = Arc::as_ptr(store).cast::<()>() as usize;
    let mut map = SHARED.lock().unwrap_or_else(|e| e.into_inner());
    map.retain(|_, (store, _)| store.strong_count() > 0);
    map.entry(key)
        .or_insert_with(|| (Arc::downgrade(store), Arc::new(Shared::default())))
        .1
        .clone()
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn x_pub_hex(secret: &[u8; 32]) -> String {
    hex::encode(x25519_dalek::x25519(
        *secret,
        x25519_dalek::X25519_BASEPOINT_BYTES,
    ))
}

fn trim_url(u: &str) -> String {
    u.trim_end_matches('/').to_string()
}

fn is_conflict(e: &Error, what: &str) -> bool {
    matches!(e, Error::Status { status: 409, body } if body.contains(what))
}

fn last_recovery(chain: &ControlChain) -> u64 {
    chain
        .records()
        .iter()
        .filter(|r| r.kind == ControlKind::Recovery)
        .map(|r| r.sequence)
        .next_back()
        .unwrap_or(0)
}

/// A device record verified against the chain (its cert live under it), the
/// cert not expired at `now` (0 skips the expiry).
pub fn verify_device_record(record: &DeviceKeyRecord, chain: &ControlChain, now: u64) -> bool {
    record.verify(chain).is_ok()
        && record
            .signer_cert
            .not_after
            .is_none_or(|t| now == 0 || t > now)
}

/// Builds and signs this device's record.
pub fn build_device_key_record(
    identity: &Identity,
    cert: SubkeyCert,
    device_id: &str,
    dh_pubkey_hex: &str,
    label: &str,
    issued_at: u64,
) -> DeviceKeyRecord {
    let signer_pubkey = identity.public_key_hex();
    let bytes = DeviceKeyRecord::signing_bytes(
        &cert.identity_id,
        device_id,
        &signer_pubkey,
        dh_pubkey_hex,
        label,
        issued_at,
    );
    DeviceKeyRecord {
        identity_id: cert.identity_id.clone(),
        device_id: device_id.to_string(),
        signer_pubkey,
        dh_pubkey_hex: dh_pubkey_hex.to_string(),
        label: label.to_string(),
        issued_at,
        signer_cert: cert,
        signature: identity.sign_hex(&bytes),
    }
}

impl Client {
    /// This install's device DM key and everyone's device lists. Call
    /// [`Devices::start`] on connect and pass `dm_devices_changed` and
    /// `identity_control_changed` frames to [`Devices::handle_event`]. Every
    /// `Devices` over the client's store shares one state.
    pub fn devices(&self) -> Devices {
        Devices {
            shared: shared_for(&self.store_arc()),
            client: self.clone(),
        }
    }
}

/// The device layer of a program; see [`Client::devices`]. Cheap to clone.
#[derive(Clone)]
pub struct Devices {
    client: Client,
    shared: Arc<Shared>,
}

impl Devices {
    fn store(&self) -> &dyn StateStore {
        self.client.store()
    }

    fn identity(&self) -> &Identity {
        self.client.identity()
    }

    fn http(&self, retry: Option<RetryPolicy>) -> HubCallOptions {
        HubCallOptions {
            http: Some(self.client.http_client()),
            retry: retry.unwrap_or_else(|| self.client.retry_policy().clone()),
        }
    }

    fn quick(&self) -> HubCallOptions {
        let mut retry = self.client.retry_policy().clone();
        retry.max_attempts = retry.max_attempts.min(2);
        self.http(Some(retry))
    }

    fn own_hub(&self) -> String {
        trim_url(self.client.base())
    }

    /// Device notices as they happen; see [`DeviceEvent`].
    pub fn subscribe(&self) -> broadcast::Receiver<DeviceEvent> {
        self.shared.events.subscribe()
    }

    fn emit(&self, e: DeviceEvent) {
        let _ = self.shared.events.send(e);
    }

    // ---- own identity ----

    /// The identity this program belongs to. Errors for a bare key: devices
    /// need a controlled identity.
    pub fn own_identity(&self) -> Result<String> {
        self.own_cert().map(|c| c.identity_id)
    }

    fn own_identity_opt(&self) -> Option<String> {
        self.identity().subkey_cert().map(|c| c.identity_id)
    }

    /// This device's cert, as presented at login.
    pub fn own_cert(&self) -> Result<SubkeyCert> {
        self.identity().subkey_cert().ok_or_else(|| {
            Error::Request(
                "devices need a controlled identity: log in with an Identity made by create, load or pairing"
                    .into(),
            )
        })
    }

    /// The own chain as this device holds it (the pin).
    pub fn own_chain(&self) -> Result<ControlChain> {
        self.identity()
            .chain()
            .ok_or_else(|| Error::Request("devices need a controlled identity".into()))
    }

    /// Whether this device is the master (holds the head's controller key).
    pub fn is_master(&self) -> bool {
        self.identity().is_master()
    }

    fn require_master(&self, what: &str) -> Result<()> {
        if self.is_master() {
            Ok(())
        } else {
            Err(Error::NotMaster(what.to_string()))
        }
    }

    /// The home hubs the identity's master chose, read from the program's hub
    /// and checked against the chain. Nothing is chosen here: with none chosen
    /// this is [`Error::NoHomeHub`], and the program asks its user or operator
    /// (then [`publish_home_hubs`](crate::publish_home_hubs) on the master).
    pub async fn home_hubs(&self) -> Result<Vec<String>> {
        let chain = self.own_chain()?;
        let list = match get_home_hub_designation(
            &self.own_hub(),
            chain.identity_id(),
            Some(&chain),
            &self.http(None),
        )
        .await
        {
            Ok(l) => l,
            Err(e) => {
                if let Some(cached) = get_json::<Vec<String>>(self.store(), "home/own")? {
                    if !cached.is_empty() {
                        return Ok(cached);
                    }
                }
                return Err(e);
            }
        };
        let hubs: Vec<String> = list
            .map(|l| l.hubs)
            .unwrap_or_default()
            .iter()
            .map(|h| trim_url(h))
            .collect();
        if hubs.is_empty() {
            return Err(Error::NoHomeHub);
        }
        put_json(self.store(), "home/own", &hubs)?;
        Ok(hubs)
    }

    fn with_own_hub(&self, hubs: Vec<String>) -> Vec<String> {
        let own = self.own_hub();
        std::iter::once(own.clone())
            .chain(hubs.into_iter().filter(|h| *h != own))
            .collect()
    }

    fn stored_key(&self) -> Result<StoredKey> {
        let era = last_recovery(&self.own_chain()?);
        if let Some(k) = get_json::<StoredKey>(self.store(), "device/self")? {
            if k.recovery_seq == era {
                return Ok(k);
            }
        }
        let (secret, _) = wavvon_identity::dm::generate_device_dh_keypair();
        let k = StoredKey {
            device_id: wavvon_identity::dm::generate_device_id(),
            secret_hex: hex::encode(secret),
            label: self
                .client
                .device_options()
                .label
                .clone()
                .unwrap_or(self.own_cert()?.device_label),
            issued_at: unix_now(),
            recovery_seq: era,
        };
        put_json(self.store(), "device/self", &k)?;
        Ok(k)
    }

    /// This install's device id and DM public key, made on first use (and
    /// again after a recovery).
    pub fn own_key(&self) -> Result<OwnDeviceKey> {
        let k = self.stored_key()?;
        Ok(OwnDeviceKey {
            dh_pubkey_hex: x_pub_hex(&self.secret_of(&k)?),
            device_id: k.device_id,
            label: k.label,
        })
    }

    fn secret_of(&self, k: &StoredKey) -> Result<[u8; 32]> {
        hex::decode(&k.secret_hex)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| Error::Crypto("the stored device key is not 32 bytes of hex".into()))
    }

    /// X25519 with this device's DM secret.
    pub(crate) fn own_secret(&self) -> Result<[u8; 32]> {
        self.secret_of(&self.stored_key()?)
    }

    /// This device's signed record.
    pub fn own_record(&self) -> Result<DeviceKeyRecord> {
        let k = self.stored_key()?;
        Ok(build_device_key_record(
            self.identity(),
            self.own_cert()?,
            &k.device_id,
            &x_pub_hex(&self.secret_of(&k)?),
            &k.label,
            k.issued_at,
        ))
    }

    // ---- publication and use ----

    /// Makes sure the device can seal and be sealed to: its record on every
    /// home hub and a use report. Done once; [`Devices::start`] forces it
    /// again. Fails with [`Error::NoHomeHub`] while the identity has no home
    /// hub and `Error::DeviceDetached` when the hubs say this device was
    /// unlinked.
    pub async fn ensure_published(&self) -> Result<DeviceKeyRecord> {
        self.publish(false).await
    }

    /// The record a voice join carries. Voice needs no home hub: the record
    /// travels inline in `voice_join`, and the hub and every peer check it
    /// against the chain sent with it. With a home hub it is also published,
    /// as for DMs; without one it is only checked against the own chain.
    pub async fn voice_record(&self) -> Result<DeviceKeyRecord> {
        match self.ensure_published().await {
            Err(Error::NoHomeHub) => {}
            other => return other,
        }
        if self.own_chain()?.verify_cert(&self.own_cert()?).is_err() {
            return Err(self.detached(None, None).await);
        }
        self.own_record()
    }

    async fn publish(&self, refresh: bool) -> Result<DeviceKeyRecord> {
        let mut published = self.shared.publish.lock().await;
        if let (false, Some(r)) = (refresh, published.as_ref()) {
            return Ok(r.clone());
        }
        self.client.require("dms.devices")?;
        let chain = self.own_chain()?;
        if chain.verify_cert(&self.own_cert()?).is_err() {
            *published = None;
            return Err(self.detached(None, None).await);
        }
        let hubs = self.with_own_hub(self.home_hubs().await?);
        let record = self.own_record()?;
        let body = json!({ "record": record });
        let own = self.own_hub();
        let path = format!("/identity/{}/device-keys", encode(&record.identity_id));
        for hub in &hubs {
            if let Err(e) =
                hub_call(hub, Method::PUT, &path, Some(&body), &[], &self.http(None)).await
            {
                if is_conflict(&e, "device_detached") || is_conflict(&e, "device_retired") {
                    *published = None;
                    return Err(self.detached(Some(&record), None).await);
                }
                if *hub == own {
                    return Err(e);
                }
            }
        }
        if let Err(e) = self.report_seen(&record).await {
            *published = None;
            return Err(e);
        }
        *published = Some(record.clone());
        Ok(record)
    }

    /// Reports that this device is in use (on connect and every 24 hours; see
    /// [`Devices::start`]).
    pub async fn seen(&self) -> Result<()> {
        let record = self.ensure_published().await?;
        self.report_seen(&record).await
    }

    async fn report_seen(&self, record: &DeviceKeyRecord) -> Result<()> {
        let path = format!(
            "/identity/{}/device-keys/{}/seen",
            encode(&record.identity_id),
            encode(&record.device_id)
        );
        let resp = self.client.request(Method::POST, &path, &[], None).await?;
        if resp.is_success() {
            return Ok(());
        }
        let body = resp.text();
        if resp.status == 409 && body.contains("device_detached") {
            *self.shared.publish.lock().await = None;
            return Err(self.detached(Some(record), None).await);
        }
        Err(Error::Status {
            status: resp.status,
            body,
        })
    }

    /// Publishes, reports use now and then every 24 hours in a task of its
    /// own. [`Devices::stop`] ends the task.
    pub async fn start(&self) -> Result<DeviceKeyRecord> {
        let record = self.publish(true).await?;
        let mut timer = lock(&self.shared.timer);
        if timer.as_ref().is_none_or(|t| t.is_finished()) {
            let me = self.clone();
            *timer = Some(tokio::spawn(async move {
                loop {
                    tokio::time::sleep(SEEN_EVERY).await;
                    if let Err(Error::DeviceDetached { .. }) = me.seen().await {
                        return;
                    }
                }
            }));
        }
        Ok(record)
    }

    pub fn stop(&self) {
        if let Some(t) = lock(&self.shared.timer).take() {
            t.abort();
        }
    }

    /// Follows a `dm_devices_changed` or `identity_control_changed` frame: the
    /// list is fetched again (with its chain) and its notices emitted. Other
    /// frames are ignored.
    pub async fn handle_event(&self, event: &crate::Event) {
        match event {
            crate::Event::DmDevicesChanged { master } => {
                self.invalidate(master);
                self.emit(DeviceEvent::DevicesChanged {
                    identity_id: master.clone(),
                });
                let _ = self.list(master, &ListOptions::default()).await;
            }
            crate::Event::IdentityControlChanged { identity_id, .. } => {
                self.invalidate(identity_id);
                let _ = self.list(identity_id, &ListOptions::fresh()).await;
            }
            _ => {}
        }
    }

    /// Forgets the cached list of `identity_id`, so the next use fetches it.
    pub fn invalidate(&self, identity_id: &str) {
        lock(&self.shared.cache).remove(identity_id);
    }

    /// This device was unlinked: it gives itself up with its own signature
    /// (when its record still verifies), deletes its DM key and says so.
    /// Returns the error to hand back. It must be linked again.
    async fn detached(&self, record: Option<&DeviceKeyRecord>, idle_days: Option<u32>) -> Error {
        let device_id = record
            .map(|r| r.device_id.clone())
            .or_else(|| {
                get_json::<StoredKey>(self.store(), "device/self")
                    .ok()
                    .flatten()
                    .map(|k| k.device_id)
            })
            .unwrap_or_default();
        if let Some(record) = record {
            if let Ok(ret) =
                self.identity()
                    .sign_retirement(&record.device_id, true, Some(unix_now()))
            {
                let hubs = self.with_own_hub(self.home_hubs().await.unwrap_or_default());
                let path = format!(
                    "/identity/{}/device-keys/{}/retire",
                    encode(&ret.identity_id),
                    encode(&ret.device_id)
                );
                if let Ok(body) = serde_json::to_value(&ret) {
                    for hub in &hubs {
                        let _ = hub_call(hub, Method::POST, &path, Some(&body), &[], &self.quick())
                            .await;
                    }
                }
            }
        }
        let _ = self.store().delete("device/self");
        let must_relink = !self.is_master();
        self.emit(DeviceEvent::DeviceDetached {
            device_id: device_id.clone(),
            must_relink,
            idle_days,
        });
        Error::DeviceDetached {
            device_id,
            must_relink,
            idle_days,
        }
    }

    // ---- the master's settings of the user's devices ----

    /// Posts a retirement or idle policy to every home hub; the program's own
    /// hub must take it.
    async fn to_home_hubs(&self, method: Method, path: &str, body: &Value) -> Result<()> {
        let own = self.own_hub();
        for hub in self.with_own_hub(self.home_hubs().await?) {
            if let Err(e) = hub_call(
                &hub,
                method.clone(),
                path,
                Some(body),
                &[],
                &self.http(None),
            )
            .await
            {
                if hub == own {
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    /// Sets how long a linked device may go unused before its home hubs detach
    /// it (0 = never; see [`IDLE_DAY_CHOICES`]). Master only; the master device
    /// itself is never detached.
    pub async fn set_idle_days(&self, device_id: &str, days: u32) -> Result<DeviceIdlePolicy> {
        self.require_master("set a device's idle limit")?;
        let id = self.own_identity()?;
        let list = self.list(&id, &ListOptions::fresh()).await?;
        let device = list
            .devices
            .iter()
            .find(|d| d.record.device_id == device_id);
        if device.is_some_and(|d| d.is_master) {
            return Err(Error::Request(
                "the master device is never detached for being idle".into(),
            ));
        }
        let sequence = device
            .and_then(|d| d.idle_policy.as_ref())
            .map_or(0, |p| p.sequence)
            + 1;
        let policy =
            self.identity()
                .sign_idle_policy(device_id, days, sequence, Some(unix_now()))?;
        let path = format!(
            "/identity/{}/device-keys/{}/idle-policy",
            encode(&policy.identity_id),
            encode(device_id)
        );
        let body = serde_json::to_value(&policy).map_err(|e| Error::Request(e.to_string()))?;
        self.to_home_hubs(Method::PUT, &path, &body).await?;
        self.invalidate(&id);
        Ok(policy)
    }

    /// The idle limit of a device in days (0 = never: a device without a
    /// policy is never detached). `None` is this device.
    pub async fn idle_days(&self, device_id: Option<&str>) -> Result<u32> {
        let own = self.own_key()?;
        let target = device_id.unwrap_or(&own.device_id);
        let list = self
            .list(&self.own_identity()?, &ListOptions::fresh())
            .await?;
        Ok(list
            .devices
            .iter()
            .find(|d| d.record.device_id == target)
            .and_then(|d| d.idle_policy.as_ref())
            .map_or(0, |p| p.max_idle_days))
    }

    /// Retires a device's DM key for good. Any device may give itself up
    /// ("Remove this device": its DM key is then deleted); another device's
    /// needs the master. To end the device's link as well, the master also
    /// unlinks its subkey ([`Devices::unlink`]). `None` is this device.
    pub async fn retire(&self, device_id: Option<&str>) -> Result<DeviceKeyRetirement> {
        let own = self.own_key()?;
        let target = device_id.unwrap_or(&own.device_id).to_string();
        let is_own = target == own.device_id;
        let ret = self
            .identity()
            .sign_retirement(&target, is_own, Some(unix_now()))?;
        let path = format!(
            "/identity/{}/device-keys/{}/retire",
            encode(&ret.identity_id),
            encode(&target)
        );
        let body = serde_json::to_value(&ret).map_err(|e| Error::Request(e.to_string()))?;
        self.to_home_hubs(Method::POST, &path, &body).await?;
        if is_own {
            self.store().delete("device/self")?;
            *self.shared.publish.lock().await = None;
        }
        self.invalidate(&ret.identity_id);
        Ok(ret)
    }

    /// Master only: unlinks a device (revokes its subkey on every home hub)
    /// and retires its DM key when it published one.
    pub async fn unlink(&self, subkey_pubkey: &str) -> Result<RevocationEntry> {
        self.require_master("unlink a device")?;
        if subkey_pubkey == self.identity().public_key_hex() {
            return Err(Error::Request(
                "the master device cannot unlink itself: hand the master role over first".into(),
            ));
        }
        let id = self.own_identity()?;
        let list = self.list(&id, &ListOptions::fresh()).await?;
        for d in &list.devices {
            if d.record.signer_pubkey != subkey_pubkey {
                continue;
            }
            let ret =
                self.identity()
                    .sign_retirement(&d.record.device_id, false, Some(unix_now()))?;
            let path = format!(
                "/identity/{}/device-keys/{}/retire",
                encode(&ret.identity_id),
                encode(&ret.device_id)
            );
            if let Ok(body) = serde_json::to_value(&ret) {
                let _ = self.to_home_hubs(Method::POST, &path, &body).await;
            }
        }
        let entry = self.revoke_subkey(subkey_pubkey).await?;
        self.invalidate(&id);
        Ok(entry)
    }

    async fn revoke_subkey(&self, subkey: &str) -> Result<RevocationEntry> {
        self.require_master("unlink a device")?;
        let entry = self.identity().sign_revocation(subkey, Some(unix_now()))?;
        let hubs = self.with_own_hub(self.home_hubs().await?);
        let opts = self.http(None);
        let out = to_every_hub(&hubs, |hub| {
            let entry = entry.clone();
            let opts = opts.clone();
            async move { post_device_revocation(&hub, &entry, &opts).await }
        })
        .await;
        let own = self.own_hub();
        if let Some((_, e)) = out.failed.into_iter().find(|(h, _)| *h == own) {
            return Err(e);
        }
        Ok(entry)
    }

    // ---- lists ----

    /// The verified device list of `pubkey`: an identity id (a roster pubkey is
    /// one, for anyone who presented a cert). The chain served with it is
    /// verified and compared with the pin: a chain below it is refused
    /// ([`DeviceList::behind_hubs`] names the hubs), two transfers are
    /// [`Error::IdentityConflict`]. Every record's cert is checked against the
    /// chain, so a hub can hide a device but never add one; retirements and
    /// detachments are the union of every home hub that answers. Fails with
    /// `RecipientHasNoDevices` when no hub knows a device for it.
    pub async fn list(&self, pubkey: &str, opts: &ListOptions) -> Result<DeviceList> {
        let known = lock(&self.shared.identity_of_key)
            .get(pubkey)
            .cloned()
            .unwrap_or_else(|| pubkey.to_string());
        if let Some(c) = get_json::<StoredConflict>(self.store(), &format!("conflict/{known}"))? {
            return Err(Error::IdentityConflict {
                identity_id: known,
                pinned_head: c.pinned,
                fetched_head: c.fetched,
            });
        }
        let hit = lock(&self.shared.cache)
            .get(&known)
            .filter(|(at, _)| !opts.fresh && at.elapsed() < CACHE_FOR)
            .map(|(_, l)| l.clone());
        if let Some(list) = hit {
            return Ok(list);
        }
        let hub = match &opts.hub {
            Some(h) => Some(h.clone()),
            None => self
                .store()
                .get(&format!("hub/{pubkey}"))?
                .map(|b| String::from_utf8_lossy(&b).into_owned()),
        };
        let mut query = Vec::new();
        if let Some(h) = &hub {
            query.push(("hub", h.clone()));
        }
        let path = format!("/identity/{}/device-keys", encode(pubkey));
        let resp = self
            .client
            .request(Method::GET, &path, &query, None)
            .await?;
        if resp.status == 404 {
            return Err(Error::RecipientHasNoDevices {
                pubkey: pubkey.to_string(),
            });
        }
        if !resp.is_success() {
            return Err(Error::Status {
                status: resp.status,
                body: resp.text(),
            });
        }
        let wire: WireList = serde_json::from_slice(&resp.body)
            .map_err(|e| Error::Decode(format!("device list: {e}")))?;
        self.ingest(pubkey, wire, hub.as_deref()).await
    }

    /// The lists a hub sent with a 409 `devices_changed`, keyed by identity id.
    pub(crate) async fn ingest_from_conflict(
        &self,
        lists: &serde_json::Map<String, Value>,
    ) -> Result<()> {
        for (id, list) in lists {
            self.invalidate(id);
            self.emit(DeviceEvent::DevicesChanged {
                identity_id: id.clone(),
            });
            let wire: WireList = serde_json::from_value(list.clone()).unwrap_or_default();
            self.ingest(id, wire, None).await?;
        }
        Ok(())
    }

    /// The pinned chain of an identity, or `None` for one never seen.
    pub fn pinned_chain(&self, identity_id: &str) -> Result<Option<ControlChain>> {
        if self.own_identity_opt().as_deref() == Some(identity_id) {
            return self.own_chain().map(Some);
        }
        match get_json::<Vec<ControlRecord>>(self.store(), &format!("control/{identity_id}"))? {
            Some(records) => chain_of(identity_id, &records).map(Some),
            None => Ok(None),
        }
    }

    /// Checks a chain served for `identity_id` against the pin and adopts it
    /// when it advances or wins a fork. Returns the chain to trust. Emits
    /// `IdentityChanged`, `ControlBehind` and `IdentityConflict`.
    pub fn check_chain(
        &self,
        identity_id: &str,
        records: Option<&[ControlRecord]>,
        served_by: Option<&str>,
    ) -> Result<ControlChain> {
        let pinned = self.pinned_chain(identity_id)?;
        let Some(records) = records.filter(|r| !r.is_empty()) else {
            return pinned.ok_or_else(|| Error::RecipientHasNoDevices {
                pubkey: identity_id.to_string(),
            });
        };
        let fetched = chain_of(identity_id, records)?;
        let Some(pinned) = pinned else {
            put_json(
                self.store(),
                &format!("control/{identity_id}"),
                &fetched.records().to_vec(),
            )?;
            return Ok(fetched);
        };
        let own = self.own_identity_opt().as_deref() == Some(identity_id);
        let hub_url = served_by.map_or_else(|| self.own_hub(), str::to_string);
        let behind = |me: &Self| {
            me.emit(DeviceEvent::ControlBehind {
                identity_id: identity_id.to_string(),
                hub_url: hub_url.clone(),
                pinned_sequence: pinned.sequence(),
                served_sequence: fetched.sequence(),
            });
        };
        let verdict = match compare_chains(&pinned, &fetched, served_by) {
            Ok(v) => v,
            Err(Error::ControlRollback { .. }) => {
                behind(self);
                return Ok(pinned);
            }
            Err(Error::IdentityConflict {
                pinned_head,
                fetched_head,
                ..
            }) => {
                put_json(
                    self.store(),
                    &format!("conflict/{identity_id}"),
                    &StoredConflict {
                        pinned: pinned_head.clone(),
                        fetched: fetched_head.clone(),
                    },
                )?;
                self.emit(DeviceEvent::IdentityConflict {
                    identity_id: identity_id.to_string(),
                    pinned_head: pinned_head.clone(),
                    fetched_head: fetched_head.clone(),
                });
                return Err(Error::IdentityConflict {
                    identity_id: identity_id.to_string(),
                    pinned_head,
                    fetched_head,
                });
            }
            Err(e) => return Err(e),
        };
        let from = match verdict {
            ChainVerdict::Same => return Ok(pinned),
            ChainVerdict::Loses => {
                behind(self);
                return Ok(pinned);
            }
            ChainVerdict::Replaced { at } => at,
            ChainVerdict::Advances => pinned.sequence() + 1,
        };
        if own {
            self.identity().adopt_chain(fetched.records(), served_by)?;
        } else {
            put_json(
                self.store(),
                &format!("control/{identity_id}"),
                &fetched.records().to_vec(),
            )?;
        }
        for r in fetched.records().iter().skip(from as usize) {
            let kind = match r.kind {
                ControlKind::Transfer => ControlMove::Transfer,
                ControlKind::Recovery => ControlMove::Recovery,
                ControlKind::Genesis => continue,
            };
            self.emit(DeviceEvent::IdentityChanged {
                identity_id: identity_id.to_string(),
                own,
                kind,
                sequence: r.sequence,
                vouched_by: (kind == ControlMove::Recovery)
                    .then(|| r.evidence.as_ref().map(|e| e.vouch.hub_pubkey.clone()))
                    .flatten(),
            });
        }
        Ok(fetched)
    }

    async fn ingest(
        &self,
        pubkey: &str,
        primary: WireList,
        hint: Option<&str>,
    ) -> Result<DeviceList> {
        let first_record = primary
            .devices
            .iter()
            .map(|d| &d.record)
            .chain(primary.detached.iter().map(|d| &d.record))
            .filter_map(|v| serde_json::from_value::<DeviceKeyRecord>(v.clone()).ok())
            .map(|r| r.identity_id)
            .next();
        let identity_id = primary
            .control
            .as_ref()
            .and_then(|c| c.first())
            .map(|r| r.identity_id.clone())
            .or(first_record)
            .or_else(|| lock(&self.shared.identity_of_key).get(pubkey).cloned())
            .unwrap_or_else(|| pubkey.to_string());
        if pubkey != identity_id {
            lock(&self.shared.identity_of_key).insert(pubkey.to_string(), identity_id.clone());
        }

        let mut chain = self.check_chain(&identity_id, primary.control.as_deref(), hint)?;
        let mut sources: Vec<(WireList, Option<String>)> =
            vec![(primary, hint.map(str::to_string))];
        for hub in self.other_home_hubs(&identity_id, &chain, hint).await {
            let path = format!("/identity/{}/device-keys", encode(&identity_id));
            let Ok(resp) = hub_call(&hub, Method::GET, &path, None, &[], &self.quick()).await
            else {
                continue;
            };
            let Ok(list) = resp.json::<WireList>().await else {
                continue;
            };
            match self.check_chain(&identity_id, list.control.as_deref(), Some(&hub)) {
                Ok(c) => chain = c,
                Err(e @ Error::IdentityConflict { .. }) => return Err(e),
                Err(_) => continue,
            }
            sources.push((list, Some(hub)));
        }
        let mut behind_hubs = Vec::new();
        for (list, hub) in &sources {
            if let Some(control) = &list.control {
                if (control.len() as u64).saturating_sub(1) < chain.sequence() {
                    behind_hubs.push(hub.clone().unwrap_or_else(|| self.own_hub()));
                }
            }
        }

        let now = unix_now();
        let mut records: HashMap<String, DeviceKeyRecord> = HashMap::new();
        let mut live: Vec<LiveDevice> = Vec::new();
        let mut detached: Vec<DetachedDevice> = Vec::new();
        let mut retired: Vec<String> = Vec::new();
        for (src, _) in &sources {
            for d in &src.devices {
                let Ok(record) = serde_json::from_value::<DeviceKeyRecord>(d.record.clone()) else {
                    continue;
                };
                if record.identity_id != identity_id || !verify_device_record(&record, &chain, now)
                {
                    continue;
                }
                let policy = d
                    .idle_policy
                    .as_ref()
                    .and_then(|p| serde_json::from_value::<DeviceIdlePolicy>(p.clone()).ok())
                    .filter(|p| p.device_id == record.device_id && p.verify(&chain).is_ok());
                records.insert(record.device_id.clone(), record.clone());
                match live
                    .iter_mut()
                    .find(|l| l.record.device_id == record.device_id)
                {
                    None => live.push(LiveDevice {
                        is_master: record.signer_pubkey == chain.head().controller_subkey,
                        record,
                        idle_policy: policy,
                        last_seen_at: d.last_seen_at,
                        blocked: false,
                    }),
                    Some(prev) => {
                        if let Some(p) = policy {
                            if prev
                                .idle_policy
                                .as_ref()
                                .is_none_or(|q| p.sequence > q.sequence)
                            {
                                prev.idle_policy = Some(p);
                            }
                        }
                        if let Some(at) = d.last_seen_at {
                            prev.last_seen_at = Some(prev.last_seen_at.unwrap_or(0).max(at));
                        }
                    }
                }
            }
            for d in &src.detached {
                let Ok(record) = serde_json::from_value::<DeviceKeyRecord>(d.record.clone()) else {
                    continue;
                };
                if record.identity_id != identity_id || !verify_device_record(&record, &chain, 0) {
                    continue;
                }
                records.insert(record.device_id.clone(), record.clone());
                if !detached
                    .iter()
                    .any(|x| x.record.device_id == record.device_id)
                {
                    detached.push(DetachedDevice {
                        idle_policy: d
                            .idle_policy
                            .as_ref()
                            .and_then(|p| serde_json::from_value(p.clone()).ok()),
                        detached_at: d.detached_at,
                        record,
                    });
                }
            }
        }
        for (src, _) in &sources {
            for r in &src.retirements {
                let Ok(r) = serde_json::from_value::<DeviceKeyRetirement>(r.clone()) else {
                    continue;
                };
                if r.identity_id == identity_id
                    && r.verify(&chain, records.get(&r.device_id)).is_ok()
                    && !retired.contains(&r.device_id)
                {
                    retired.push(r.device_id);
                }
            }
        }
        live.retain(|l| {
            !retired.contains(&l.record.device_id)
                && !detached
                    .iter()
                    .any(|d| d.record.device_id == l.record.device_id)
        });
        detached.retain(|d| !retired.contains(&d.record.device_id));

        let mut list = DeviceList {
            identity_id: identity_id.clone(),
            chain,
            devices: live,
            detached,
            retired,
            behind_hubs,
        };
        self.pin_devices(&mut list)?;
        lock(&self.shared.cache).insert(identity_id.clone(), (Instant::now(), list.clone()));
        if self.own_identity_opt().as_deref() == Some(identity_id.as_str()) {
            self.own_housekeeping(&list).await?;
        }
        Ok(list)
    }

    async fn other_home_hubs(
        &self,
        identity_id: &str,
        chain: &ControlChain,
        hint: Option<&str>,
    ) -> Vec<String> {
        let own_hub = self.own_hub();
        if self.own_identity_opt().as_deref() == Some(identity_id) {
            return self
                .home_hubs()
                .await
                .unwrap_or_default()
                .into_iter()
                .filter(|h| *h != own_hub)
                .collect();
        }
        let mut list = None;
        for hub in std::iter::once(own_hub.as_str()).chain(hint) {
            if let Ok(Some(l)) =
                get_home_hub_designation(hub, identity_id, Some(chain), &self.quick()).await
            {
                list = Some(l);
                break;
            }
        }
        list.map(|l| l.hubs)
            .unwrap_or_default()
            .iter()
            .map(|h| trim_url(h))
            .filter(|h| *h != own_hub && Some(h.as_str()) != hint)
            .collect()
    }

    pub(crate) fn pins(&self, identity_id: &str) -> Result<Option<Pins>> {
        get_json::<Pins>(self.store(), &format!("devs/{identity_id}"))
    }

    fn pin_devices(&self, list: &mut DeviceList) -> Result<()> {
        let own = self.own_identity_opt().as_deref() == Some(list.identity_id.as_str());
        let own_id = if own {
            get_json::<StoredKey>(self.store(), "device/self")?.map(|k| k.device_id)
        } else {
            None
        };
        let pins = self.pins(&list.identity_id)?;
        let had = pins.is_some();
        let mut next = pins.unwrap_or_default();
        for d in &mut list.devices {
            let id = d.record.device_id.clone();
            match next.get(&id).cloned() {
                None => {
                    next.insert(
                        id.clone(),
                        PinnedDevice {
                            dh: d.record.dh_pubkey_hex.clone(),
                            label: d.record.label.clone(),
                            signer: Some(d.record.signer_pubkey.clone()),
                            ..Default::default()
                        },
                    );
                    if had && own_id.as_deref() != Some(id.as_str()) {
                        self.emit(DeviceEvent::DeviceAdded {
                            identity_id: list.identity_id.clone(),
                            own,
                            record: Box::new(d.record.clone()),
                        });
                    }
                }
                Some(pin) if pin.dh != d.record.dh_pubkey_hex => {
                    d.blocked = true;
                    if pin.blocked.as_deref() != Some(d.record.dh_pubkey_hex.as_str()) {
                        self.emit(DeviceEvent::DeviceKeyChanged {
                            identity_id: list.identity_id.clone(),
                            own,
                            device_id: id.clone(),
                            label: pin.label.clone(),
                            pinned: pin.dh.clone(),
                            fetched: d.record.dh_pubkey_hex.clone(),
                        });
                        next.insert(
                            id,
                            PinnedDevice {
                                blocked: Some(d.record.dh_pubkey_hex.clone()),
                                ..pin
                            },
                        );
                    }
                }
                Some(pin) if pin.gone => {
                    // A device that came back under the same key is the same device.
                    next.insert(
                        id,
                        PinnedDevice {
                            dh: pin.dh,
                            label: d.record.label.clone(),
                            signer: Some(d.record.signer_pubkey.clone()),
                            ..Default::default()
                        },
                    );
                }
                Some(_) => {}
            }
        }
        let live: HashSet<&str> = list
            .devices
            .iter()
            .map(|d| d.record.device_id.as_str())
            .collect();
        for (id, pin) in next.iter_mut() {
            if live.contains(id.as_str()) || pin.gone {
                continue;
            }
            pin.gone = true;
            let det = list.detached.iter().find(|d| d.record.device_id == *id);
            let reason = if list.retired.contains(id) {
                RemovedReason::Retired
            } else if det.is_some() {
                RemovedReason::Detached
            } else {
                RemovedReason::Gone
            };
            if had && own_id.as_deref() != Some(id.as_str()) {
                self.emit(DeviceEvent::DeviceRemoved {
                    identity_id: list.identity_id.clone(),
                    own,
                    device_id: id.clone(),
                    label: pin.label.clone(),
                    reason,
                    idle_days: det
                        .and_then(|d| d.idle_policy.as_ref())
                        .map(|p| p.max_idle_days),
                });
            }
        }
        put_json(self.store(), &format!("devs/{}", list.identity_id), &next)
    }

    /// Own list: is this device still in it; on the master, revoke detached
    /// subkeys and sign the idle limit of linked devices that have none; warn
    /// about devices about to go.
    async fn own_housekeeping(&self, list: &DeviceList) -> Result<()> {
        let me = get_json::<StoredKey>(self.store(), "device/self")?;
        if let Some(me) = &me {
            let det = list
                .detached
                .iter()
                .find(|d| d.record.device_id == me.device_id);
            if det.is_some()
                || list.retired.contains(&me.device_id)
                || list.chain.verify_cert(&self.own_cert()?).is_err()
            {
                *self.shared.publish.lock().await = None;
                let record = match det {
                    Some(d) => Some(d.record.clone()),
                    None => self.own_record().ok(),
                };
                let idle = det
                    .and_then(|d| d.idle_policy.as_ref())
                    .map(|p| p.max_idle_days);
                let _ = self.detached(record.as_ref(), idle).await;
            }
        }
        if self.is_master() {
            let me_key = self.identity().public_key_hex();
            for d in &list.detached {
                let subkey = &d.record.signer_pubkey;
                let key = format!("revoked/{subkey}");
                if *subkey == me_key || self.store().get(&key)?.is_some() {
                    continue;
                }
                match self.revoke_subkey(subkey).await {
                    Ok(_) => {
                        self.store().put(&key, b"1")?;
                        self.emit(DeviceEvent::DeviceRevoked {
                            device_id: d.record.device_id.clone(),
                            label: d.record.label.clone(),
                            subkey_pubkey: subkey.clone(),
                        });
                    }
                    Err(Error::Status { .. } | Error::Transient { .. }) => {}
                    Err(e) => return Err(e),
                }
            }
            for d in &list.devices {
                if d.is_master || d.idle_policy.is_some() || d.record.signer_pubkey == me_key {
                    continue;
                }
                let pending_key = format!("idle/pending/{}", d.record.signer_pubkey);
                let days = self
                    .store()
                    .get(&pending_key)?
                    .and_then(|b| String::from_utf8_lossy(&b).parse::<u32>().ok())
                    .unwrap_or(DEFAULT_IDLE_DAYS);
                let policy = self.identity().sign_idle_policy(
                    &d.record.device_id,
                    days,
                    1,
                    Some(unix_now()),
                )?;
                let path = format!(
                    "/identity/{}/device-keys/{}/idle-policy",
                    encode(&policy.identity_id),
                    encode(&d.record.device_id)
                );
                let body =
                    serde_json::to_value(&policy).map_err(|e| Error::Request(e.to_string()))?;
                match self.to_home_hubs(Method::PUT, &path, &body).await {
                    Ok(()) => {
                        self.store().delete(&pending_key)?;
                        self.emit(DeviceEvent::IdleLimitSet {
                            device_id: d.record.device_id.clone(),
                            days,
                        });
                    }
                    Err(Error::Status { .. } | Error::Transient { .. }) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        let now = unix_now();
        for d in &list.devices {
            let days = d.idle_policy.as_ref().map_or(0, |p| p.max_idle_days);
            let (Some(seen), true) = (d.last_seen_at, days > 0) else {
                continue;
            };
            if d.is_master
                || me
                    .as_ref()
                    .is_some_and(|m| m.device_id == d.record.device_id)
            {
                continue;
            }
            let detaches_at = seen + u64::from(days) * 86_400;
            let tag = format!("{}/{detaches_at}", d.record.device_id);
            if detaches_at.saturating_sub(now) <= WARN_BEFORE
                && lock(&self.shared.warned).insert(tag)
            {
                self.emit(DeviceEvent::DeviceIdleWarning {
                    device_id: d.record.device_id.clone(),
                    label: d.record.label.clone(),
                    detaches_at,
                });
            }
        }
        Ok(())
    }

    // ---- decisions the user makes ----

    /// After an identity conflict: the user checked (out of band) and accepts
    /// the chain the hub serves now. The pin is replaced and the conversation
    /// unblocked.
    pub async fn accept_identity_head(&self, identity_id: &str) -> Result<()> {
        self.store().delete(&format!("conflict/{identity_id}"))?;
        self.store().delete(&format!("control/{identity_id}"))?;
        self.invalidate(identity_id);
        self.list(identity_id, &ListOptions::fresh())
            .await
            .map(|_| ())
    }

    /// The user checked and accepts the new key of a known device of `identity_id`.
    pub fn accept_device_key(&self, identity_id: &str, device_id: &str) -> Result<()> {
        let mut pins = self.pins(identity_id)?.unwrap_or_default();
        if let Some(pin) = pins.get_mut(device_id) {
            if let Some(key) = pin.blocked.take() {
                pin.dh = key;
                pin.signer = None;
            }
        }
        put_json(self.store(), &format!("devs/{identity_id}"), &pins)?;
        self.invalidate(identity_id);
        Ok(())
    }

    /// Where an identity on another hub is reached.
    pub fn remember_peer(&self, pubkey: &str, hub_url: Option<&str>) -> Result<()> {
        if let Some(h) = hub_url {
            self.store()
                .put(&format!("hub/{pubkey}"), trim_url(h).as_bytes())?;
        }
        Ok(())
    }

    /// The pinned key of a known device, for reading what it sent after it
    /// left the list.
    pub fn pinned_device(
        &self,
        identity_id: &str,
        device_id: &str,
    ) -> Result<Option<PinnedDevice>> {
        Ok(self
            .pins(identity_id)?
            .and_then(|mut p| p.remove(device_id)))
    }

    /// A record a peer presented inline (a voice roster), with the chain it
    /// came with: the chain is checked against the pin, the record against the
    /// chain, the key against the device pins. `Ok(true)` to use it,
    /// `Ok(false)` when the device's key changed since it was pinned.
    pub fn check_presented(
        &self,
        record: &DeviceKeyRecord,
        control: Option<&[ControlRecord]>,
    ) -> Result<bool> {
        let chain = self.check_chain(&record.identity_id, control, None)?;
        if !verify_device_record(record, &chain, unix_now()) {
            return Err(Error::Crypto("the device record does not verify".into()));
        }
        let mut pins = self.pins(&record.identity_id)?.unwrap_or_default();
        match pins.get(&record.device_id) {
            Some(pin) => Ok(pin.dh == record.dh_pubkey_hex),
            None => {
                pins.insert(
                    record.device_id.clone(),
                    PinnedDevice {
                        dh: record.dh_pubkey_hex.clone(),
                        label: record.label.clone(),
                        signer: Some(record.signer_pubkey.clone()),
                        ..Default::default()
                    },
                );
                put_json(self.store(), &format!("devs/{}", record.identity_id), &pins)?;
                Ok(true)
            }
        }
    }
}

/// How [`Devices::list`] reads a list.
#[derive(Clone, Debug, Default)]
pub struct ListOptions {
    /// Where an identity on another hub lives (default: what
    /// [`Devices::remember_peer`] stored).
    pub hub: Option<String>,
    /// Skip the ten-minute cache.
    pub fresh: bool,
}

impl ListOptions {
    pub fn fresh() -> Self {
        Self {
            hub: None,
            fresh: true,
        }
    }
}
