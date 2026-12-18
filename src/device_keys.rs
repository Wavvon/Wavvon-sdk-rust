//! Multi-device DM keys (multi-device-dms.md): this install's own random
//! X25519 device key, its publication on every home hub, use reports, the
//! idle setting, and everyone's device lists, verified here so a hub can hide
//! a device but never add one. The pins and the notices they raise live here
//! too; [`Dms`](crate::Dms) and voice seal to what this hands them.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::{Duration, Instant};

use ed25519_dalek::{Signer as _, SigningKey};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::broadcast;
use wavvon_identity::{
    DeviceIdlePolicy, DeviceKeyRecord, DeviceKeyRetirement, HomeHubList, RevocationEntry,
    SubkeyCert,
};

use crate::client::{encode, Client};
use crate::devices::{list_device_certs, post_device_revocation, register_device_cert};
use crate::error::{Error, Result};
use crate::home_hub::{build_home_hub_list, get_home_hub_designation, put_home_hub_designation};
use crate::hub_http::{hub_call, HubCallOptions};
use crate::identity_wire::{build_revocation, build_subkey_cert, SubkeyCertSpec};
use crate::master::public_key_of;
use crate::retry::RetryPolicy;
use crate::store::{get_json, put_json, StateStore};

/// The idle settings a user picks from, in days; 0 is never.
pub const IDLE_DAY_CHOICES: [u32; 6] = [7, 30, 90, 180, 365, 0];
/// What a newly published device carries.
pub const DEFAULT_IDLE_DAYS: u32 = 90;

const CACHE_FOR: Duration = Duration::from_secs(600);
const SEEN_EVERY: Duration = Duration::from_secs(24 * 60 * 60);
const WARN_BEFORE: u64 = 7 * 86_400;

/// This device's name and default idle setting, set on
/// [`ConnectOptions::device`](crate::ConnectOptions::device).
#[derive(Clone, Debug)]
pub struct DeviceOptions {
    /// This device's name in the user's other devices' lists.
    pub label: String,
    /// The idle setting a newly published device carries, in days (0 = never).
    pub idle_days: u32,
}

impl Default for DeviceOptions {
    fn default() -> Self {
        Self {
            label: String::new(),
            idle_days: DEFAULT_IDLE_DAYS,
        }
    }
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

/// A verified device list.
#[derive(Clone, Debug)]
pub struct DeviceList {
    pub master: String,
    pub devices: Vec<LiveDevice>,
    pub detached: Vec<DetachedDevice>,
    pub retired: Vec<String>,
}

/// Why a device stopped being live.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemovedReason {
    Retired,
    Detached,
    Gone,
}

/// What the device layer tells the program; each is a notice for the user.
#[derive(Clone, Debug)]
pub enum DeviceEvent {
    /// A device appeared under a master already pinned: a notice, not a block.
    DeviceAdded {
        master: String,
        own: bool,
        record: Box<DeviceKeyRecord>,
    },
    /// A device stopped being live.
    DeviceRemoved {
        master: String,
        own: bool,
        device_id: String,
        label: String,
        reason: RemovedReason,
        idle_days: Option<u32>,
    },
    /// A known device id now carries another key: only that device is left
    /// out until [`Devices::accept_device_key`].
    DeviceKeyChanged {
        master: String,
        own: bool,
        device_id: String,
        label: String,
        pinned: String,
        fetched: String,
    },
    /// The devices of `pubkey` belong to another master: the conversation is
    /// blocked until [`Devices::accept_master`].
    MasterChanged {
        pubkey: String,
        pinned: String,
        fetched: String,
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
    /// A detached paired device's subkey was revoked by this install, which
    /// holds the phrase.
    DeviceRevoked {
        device_id: String,
        label: String,
        subkey_pubkey: String,
    },
    /// A list changed (`dm_devices_changed`, or a send the hub refused).
    DevicesChanged { master: String },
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
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct StoredIdle {
    days: u32,
    sequence: u64,
    #[serde(default)]
    published: bool,
}

#[derive(Clone, Default, Deserialize)]
pub(crate) struct WireList {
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
    master_of_key: Mutex<HashMap<String, String>>,
    warned: Mutex<HashSet<String>>,
    publish: tokio::sync::Mutex<Option<DeviceKeyRecord>>,
    timer: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Default for Shared {
    fn default() -> Self {
        Self {
            events: broadcast::channel(256).0,
            cache: Mutex::default(),
            master_of_key: Mutex::default(),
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

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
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

fn sign_hex(key: &SigningKey, bytes: &[u8]) -> String {
    hex::encode(key.sign(bytes).to_bytes())
}

/// A device record, its signature and the cert checked, the cert not expired at `now`.
pub fn verify_device_record(record: &DeviceKeyRecord, now: u64) -> bool {
    record.verify().is_ok()
        && record
            .signer_cert
            .not_after
            .is_none_or(|t| now == 0 || t > now)
}

/// Builds and signs this device's record.
pub fn build_device_key_record(
    signer: &SigningKey,
    cert: SubkeyCert,
    device_id: &str,
    dh_pubkey_hex: &str,
    label: &str,
    issued_at: u64,
) -> DeviceKeyRecord {
    let signer_pubkey = hex::encode(signer.verifying_key().to_bytes());
    let bytes = DeviceKeyRecord::signing_bytes(
        &cert.master_pubkey,
        device_id,
        &signer_pubkey,
        dh_pubkey_hex,
        label,
        issued_at,
    );
    DeviceKeyRecord {
        master_pubkey: cert.master_pubkey.clone(),
        device_id: device_id.to_string(),
        signer_pubkey,
        dh_pubkey_hex: dh_pubkey_hex.to_string(),
        label: label.to_string(),
        issued_at,
        signer_cert: cert,
        signature: sign_hex(signer, &bytes),
    }
}

/// A retirement of `device_id`, signed by the master or by the device itself.
pub fn build_device_retirement(
    signer: &SigningKey,
    master: &str,
    device_id: &str,
    retired_at: u64,
) -> DeviceKeyRetirement {
    DeviceKeyRetirement {
        master_pubkey: master.to_string(),
        device_id: device_id.to_string(),
        retired_at,
        signer_pubkey: hex::encode(signer.verifying_key().to_bytes()),
        signature: sign_hex(
            signer,
            &DeviceKeyRetirement::signing_bytes(master, device_id, retired_at),
        ),
    }
}

/// An idle setting for `device_id`, signed by the master or by the device itself.
pub fn build_device_idle_policy(
    signer: &SigningKey,
    master: &str,
    device_id: &str,
    max_idle_days: u32,
    sequence: u64,
    issued_at: u64,
) -> DeviceIdlePolicy {
    DeviceIdlePolicy {
        master_pubkey: master.to_string(),
        device_id: device_id.to_string(),
        max_idle_days,
        sequence,
        issued_at,
        signer_pubkey: hex::encode(signer.verifying_key().to_bytes()),
        signature: sign_hex(
            signer,
            &DeviceIdlePolicy::signing_bytes(master, device_id, max_idle_days, sequence, issued_at),
        ),
    }
}

impl Client {
    /// This install's device DM key and everyone's device lists. Call
    /// [`Devices::start`] on connect and pass `dm_devices_changed` frames to
    /// [`Devices::handle_event`]. Every `Devices` over the client's store
    /// shares one state.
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

    fn signer(&self) -> SigningKey {
        SigningKey::from_bytes(&self.client.identity().seed())
    }

    fn master_key(&self) -> Option<SigningKey> {
        self.client
            .identity()
            .master_seed()
            .map(|m| SigningKey::from_bytes(&m))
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

    /// The master this program belongs to.
    pub fn own_master(&self) -> String {
        let id = self.client.identity();
        match (id.subkey_cert(), id.master_seed()) {
            (Some(cert), _) => cert.master_pubkey.clone(),
            (None, Some(seed)) => public_key_of(&seed),
            (None, None) => id.public_key_hex(),
        }
    }

    /// The cert that chains the signing key to the master: a paired device's
    /// own, or the self-cert of an install with the phrase, made and
    /// registered once.
    pub async fn own_cert(&self) -> Result<SubkeyCert> {
        let id = self.client.identity();
        if let Some(cert) = id.subkey_cert() {
            return Ok(cert.clone());
        }
        if let Some(stored) = get_json::<SubkeyCert>(self.store(), "device/cert")? {
            if stored.subkey_pubkey == id.public_key_hex() {
                return Ok(stored);
            }
        }
        let master = id.master_seed().ok_or_else(|| {
            Error::Request("the identity holds neither a cert nor the phrase".into())
        })?;
        let cert = build_subkey_cert(
            &master,
            SubkeyCertSpec {
                subkey_pubkey: id.public_key_hex(),
                device_label: self.client.device_options().label.clone(),
                issued_at: unix_now(),
                not_after: None,
                fallback_hubs: vec![self.own_hub()],
            },
        );
        put_json(self.store(), "device/cert", &cert)?;
        register_device_cert(&self.client, &cert).await?;
        Ok(cert)
    }

    /// The hubs the master designated; the program's own hub becomes the
    /// first one when none is designated yet and this install holds the phrase.
    pub async fn home_hubs(&self) -> Result<Vec<String>> {
        let master = self.own_master();
        let own = self.own_hub();
        let list = get_home_hub_designation(&own, &master, &self.http(None)).await?;
        if let Some(list) = &list {
            if !list.hubs.is_empty() {
                return Ok(list.hubs.iter().map(|h| trim_url(h)).collect());
            }
        }
        if list.is_none() {
            if let Some(seed) = self.client.identity().master_seed() {
                let fresh = build_home_hub_list(&seed, vec![own.clone()], unix_now(), 1);
                put_home_hub_designation(&own, &fresh, &self.http(None)).await?;
            }
        }
        Ok(vec![own])
    }

    fn with_own_hub(&self, hubs: Vec<String>) -> Vec<String> {
        let own = self.own_hub();
        std::iter::once(own.clone())
            .chain(hubs.into_iter().filter(|h| *h != own))
            .collect()
    }

    fn stored_key(&self) -> Result<StoredKey> {
        if let Some(k) = get_json::<StoredKey>(self.store(), "device/self")? {
            return Ok(k);
        }
        let (secret, _) = wavvon_identity::dm::generate_device_dh_keypair();
        let k = StoredKey {
            device_id: wavvon_identity::dm::generate_device_id(),
            secret_hex: hex::encode(secret),
            label: self.client.device_options().label.clone(),
            issued_at: unix_now(),
        };
        put_json(self.store(), "device/self", &k)?;
        Ok(k)
    }

    /// This install's device id and DM public key, made on first use.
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
    pub async fn own_record(&self) -> Result<DeviceKeyRecord> {
        let k = self.stored_key()?;
        let cert = self.own_cert().await?;
        Ok(build_device_key_record(
            &self.signer(),
            cert,
            &k.device_id,
            &x_pub_hex(&self.secret_of(&k)?),
            &k.label,
            k.issued_at,
        ))
    }

    // ---- publication and use ----

    /// Makes sure the device can seal and be sealed to: the self-cert and the
    /// home hub designation where the program holds the phrase, the record
    /// (with the default idle setting the first time) on every home hub, and
    /// a use report. Done once; [`Devices::start`] forces it again. Fails with
    /// `Error::DeviceDetached` when the hubs say this device was unlinked.
    pub async fn ensure_published(&self) -> Result<DeviceKeyRecord> {
        self.publish(false).await
    }

    async fn publish(&self, refresh: bool) -> Result<DeviceKeyRecord> {
        let mut published = self.shared.publish.lock().await;
        if let (false, Some(r)) = (refresh, published.as_ref()) {
            return Ok(r.clone());
        }
        self.client.require("dms.devices")?;
        let record = self.own_record().await?;
        let hubs = self.with_own_hub(self.home_hubs().await?);
        let idle = get_json::<StoredIdle>(self.store(), "device/idle")?;
        let policy = match &idle {
            Some(i) if i.published => None,
            _ => Some(build_device_idle_policy(
                &self.signer(),
                &record.master_pubkey,
                &record.device_id,
                idle.as_ref()
                    .map_or(self.client.device_options().idle_days, |i| i.days),
                idle.as_ref().map_or(1, |i| i.sequence.max(1)),
                unix_now(),
            )),
        };
        let mut body = json!({ "record": record });
        if let Some(p) = &policy {
            body["idle_policy"] =
                serde_json::to_value(p).map_err(|e| Error::Request(e.to_string()))?;
        }
        let own = self.own_hub();
        let path = format!("/identity/{}/device-keys", encode(&record.master_pubkey));
        for hub in &hubs {
            if let Err(e) =
                hub_call(hub, Method::PUT, &path, Some(&body), &[], &self.http(None)).await
            {
                if is_conflict(&e, "device_detached") || is_conflict(&e, "device_retired") {
                    *published = None;
                    return Err(self.detached(&record, None).await);
                }
                if *hub == own {
                    return Err(e);
                }
            }
        }
        if let Some(p) = policy {
            put_json(
                self.store(),
                "device/idle",
                &StoredIdle {
                    days: p.max_idle_days,
                    sequence: p.sequence,
                    published: true,
                },
            )?;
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
            encode(&record.master_pubkey),
            encode(&record.device_id)
        );
        let resp = self.client.request(Method::POST, &path, &[], None).await?;
        if resp.is_success() {
            return Ok(());
        }
        let body = resp.text();
        if resp.status == 409 && body.contains("device_detached") {
            *self.shared.publish.lock().await = None;
            return Err(self.detached(record, None).await);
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

    /// Follows a `dm_devices_changed` frame: the list is fetched again and
    /// its notices emitted. Other frames are ignored.
    pub async fn handle_event(&self, event: &crate::Event) {
        if let crate::Event::DmDevicesChanged { master } = event {
            self.invalidate(master);
            self.emit(DeviceEvent::DevicesChanged {
                master: master.clone(),
            });
            let _ = self.list(master, &ListOptions::default()).await;
        }
    }

    /// Forgets the cached list of `master`, so the next use fetches it.
    pub fn invalidate(&self, master: &str) {
        lock(&self.shared.cache).remove(master);
    }

    /// This device was unlinked: it gives itself up with its own signature,
    /// deletes its DM key and says so. Returns the error to hand back.
    async fn detached(&self, record: &DeviceKeyRecord, idle_days: Option<u32>) -> Error {
        let ret = build_device_retirement(
            &self.signer(),
            &record.master_pubkey,
            &record.device_id,
            unix_now(),
        );
        let hubs = self.with_own_hub(self.home_hubs().await.unwrap_or_default());
        let path = format!(
            "/identity/{}/device-keys/{}/retire",
            encode(&ret.master_pubkey),
            encode(&ret.device_id)
        );
        if let Ok(body) = serde_json::to_value(&ret) {
            for hub in &hubs {
                let _ = hub_call(hub, Method::POST, &path, Some(&body), &[], &self.quick()).await;
            }
        }
        let _ = self.store().delete("device/self");
        let _ = self.store().delete("device/idle");
        let must_relink = !self.client.identity().holds_master();
        self.emit(DeviceEvent::DeviceDetached {
            device_id: record.device_id.clone(),
            must_relink,
            idle_days,
        });
        Error::DeviceDetached {
            device_id: record.device_id.clone(),
            must_relink,
            idle_days,
        }
    }

    // ---- settings of the user's own devices ----

    /// Sets how long a device may go unused before its home hubs detach it
    /// (0 = never; see [`IDLE_DAY_CHOICES`]). This device signs its own;
    /// another device's needs the phrase. `device_id` `None` is this device.
    pub async fn set_idle_days(
        &self,
        days: u32,
        device_id: Option<&str>,
    ) -> Result<DeviceIdlePolicy> {
        let own = self.own_key()?;
        let target = device_id.unwrap_or(&own.device_id).to_string();
        let master = self.own_master();
        let list = self.list(&master, &ListOptions::fresh()).await?;
        let current = list
            .devices
            .iter()
            .find(|d| d.record.device_id == target)
            .and_then(|d| d.idle_policy.as_ref())
            .map_or(0, |p| p.sequence);
        let is_own = target == own.device_id;
        let signer = if is_own {
            self.signer()
        } else {
            self.master_key().ok_or_else(|| {
                Error::Request("only the device itself or one that holds the phrase can change a device's idle setting".into())
            })?
        };
        let stored = if is_own {
            get_json::<StoredIdle>(self.store(), "device/idle")?.map_or(0, |i| i.sequence)
        } else {
            0
        };
        let policy = build_device_idle_policy(
            &signer,
            &master,
            &target,
            days,
            current.max(stored) + 1,
            unix_now(),
        );
        let body = serde_json::to_value(&policy).map_err(|e| Error::Request(e.to_string()))?;
        let path = format!(
            "/identity/{}/device-keys/{}/idle-policy",
            encode(&master),
            encode(&target)
        );
        let own_hub = self.own_hub();
        for hub in self.with_own_hub(self.home_hubs().await?) {
            if let Err(e) =
                hub_call(&hub, Method::PUT, &path, Some(&body), &[], &self.http(None)).await
            {
                if hub == own_hub {
                    return Err(e);
                }
            }
        }
        if is_own {
            put_json(
                self.store(),
                "device/idle",
                &StoredIdle {
                    days,
                    sequence: policy.sequence,
                    published: true,
                },
            )?;
        }
        self.invalidate(&master);
        Ok(policy)
    }

    /// The idle setting of a device in days (0 = never: a device without a
    /// policy is never detached). `None` is this device.
    pub async fn idle_days(&self, device_id: Option<&str>) -> Result<u32> {
        let own = self.own_key()?;
        let target = device_id.unwrap_or(&own.device_id);
        let list = self
            .list(&self.own_master(), &ListOptions::default())
            .await?;
        Ok(list
            .devices
            .iter()
            .find(|d| d.record.device_id == target)
            .and_then(|d| d.idle_policy.as_ref())
            .map_or(0, |p| p.max_idle_days))
    }

    /// Retires a device for good. This device may always give itself up (its
    /// DM key is then deleted); another device needs the phrase. `None` is
    /// this device.
    pub async fn retire(&self, device_id: Option<&str>) -> Result<DeviceKeyRetirement> {
        let own = self.own_key()?;
        let target = device_id.unwrap_or(&own.device_id).to_string();
        let is_own = target == own.device_id;
        let signer = if is_own {
            self.signer()
        } else {
            self.master_key().ok_or_else(|| {
                Error::Request(
                    "only the device itself or one that holds the phrase can retire a device"
                        .into(),
                )
            })?
        };
        let master = self.own_master();
        let ret = build_device_retirement(&signer, &master, &target, unix_now());
        let body = serde_json::to_value(&ret).map_err(|e| Error::Request(e.to_string()))?;
        let path = format!(
            "/identity/{}/device-keys/{}/retire",
            encode(&master),
            encode(&target)
        );
        let own_hub = self.own_hub();
        for hub in self.with_own_hub(self.home_hubs().await?) {
            if let Err(e) = hub_call(
                &hub,
                Method::POST,
                &path,
                Some(&body),
                &[],
                &self.http(None),
            )
            .await
            {
                if hub == own_hub {
                    return Err(e);
                }
            }
        }
        if is_own {
            self.store().delete("device/self")?;
            self.store().delete("device/idle")?;
            *self.shared.publish.lock().await = None;
        }
        self.invalidate(&master);
        Ok(ret)
    }

    /// The upgrade step for an install that holds the phrase: every subkey it
    /// paired before multi-device DMs is revoked, once, so those devices are
    /// linked again. A subkey that already published a device record is kept.
    pub async fn revoke_legacy_pairings(&self) -> Result<Vec<RevocationEntry>> {
        let Some(seed) = self.client.identity().master_seed() else {
            return Ok(Vec::new());
        };
        if self.store().get("upgrade/v3")?.is_some() {
            return Ok(Vec::new());
        }
        let master = public_key_of(&seed);
        let certs = list_device_certs(&self.own_hub(), &master, &self.http(None)).await?;
        let list = self.list(&master, &ListOptions::fresh()).await?;
        let current: HashSet<String> = list
            .devices
            .iter()
            .map(|d| d.record.signer_pubkey.clone())
            .chain(list.detached.iter().map(|d| d.record.signer_pubkey.clone()))
            .collect();
        let me = self.client.identity().public_key_hex();
        let mut out = Vec::new();
        for cert in certs {
            if cert.subkey_pubkey == me || current.contains(&cert.subkey_pubkey) {
                continue;
            }
            out.push(self.revoke_subkey(&seed, &cert.subkey_pubkey).await?);
        }
        self.store().put("upgrade/v3", b"1")?;
        Ok(out)
    }

    async fn revoke_subkey(&self, seed: &[u8; 32], subkey: &str) -> Result<RevocationEntry> {
        let entry = build_revocation(seed, subkey, unix_now());
        let own_hub = self.own_hub();
        for hub in self.with_own_hub(self.home_hubs().await?) {
            if let Err(e) = post_device_revocation(&hub, &entry, &self.http(None)).await {
                if hub == own_hub {
                    return Err(e);
                }
            }
        }
        Ok(entry)
    }

    // ---- lists ----

    /// The verified device list of `pubkey`: a master, or a member's roster
    /// key, which the hub resolves to its master. Every record chain is
    /// checked here, so a hub can hide a device but never add one;
    /// retirements and detachments are the union of every home hub that
    /// answers. Fails with `RecipientHasNoDevices` when the hub knows no
    /// device for it, `MasterChanged` when the master differs from the one
    /// pinned for `pubkey`.
    pub async fn list(&self, pubkey: &str, opts: &ListOptions) -> Result<DeviceList> {
        let known = lock(&self.shared.master_of_key)
            .get(pubkey)
            .cloned()
            .unwrap_or_else(|| pubkey.to_string());
        let hit = lock(&self.shared.cache)
            .get(&known)
            .filter(|(at, _)| !opts.fresh && at.elapsed() < CACHE_FOR)
            .map(|(_, l)| l.clone());
        if let Some(list) = hit {
            self.check_master_pin(pubkey, &list.master)?;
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

    /// The lists a hub sent with a 409 `devices_changed`, keyed by master.
    pub(crate) async fn ingest_from_conflict(
        &self,
        masters: &serde_json::Map<String, Value>,
    ) -> Result<()> {
        for (master, list) in masters {
            self.invalidate(master);
            self.emit(DeviceEvent::DevicesChanged {
                master: master.clone(),
            });
            let wire: WireList = serde_json::from_value(list.clone()).unwrap_or_default();
            self.ingest(master, wire, None).await?;
        }
        Ok(())
    }

    fn own_master_opt(&self) -> Option<String> {
        let id = self.client.identity();
        (id.subkey_cert().is_some() || id.holds_master()).then(|| self.own_master())
    }

    fn is_master_key(&self, pubkey: &str) -> bool {
        lock(&self.shared.cache).contains_key(pubkey)
            || lock(&self.shared.master_of_key)
                .values()
                .any(|m| m == pubkey)
    }

    async fn ingest(
        &self,
        pubkey: &str,
        primary: WireList,
        hint: Option<&str>,
    ) -> Result<DeviceList> {
        let own = self.own_master_opt();
        let fetched = primary
            .devices
            .iter()
            .map(|d| &d.record)
            .chain(primary.detached.iter().map(|d| &d.record))
            .filter_map(|v| serde_json::from_value::<DeviceKeyRecord>(v.clone()).ok())
            .find(|r| verify_device_record(r, 0))
            .map(|r| r.master_pubkey);
        let master = if own.as_deref() == Some(pubkey) {
            pubkey.to_string()
        } else if let Some(m) = fetched {
            m
        } else {
            match self.store().get(&format!("master/{pubkey}"))? {
                Some(p) => String::from_utf8_lossy(&p).into_owned(),
                None if self.is_master_key(pubkey) => pubkey.to_string(),
                None => {
                    return Err(Error::RecipientHasNoDevices {
                        pubkey: pubkey.to_string(),
                    })
                }
            }
        };
        if pubkey != master {
            self.check_master_pin(pubkey, &master)?;
        }

        let mut sources = vec![primary];
        for hub in self.other_home_hubs(&master, hint).await {
            let path = format!("/identity/{}/device-keys", encode(&master));
            if let Ok(resp) = hub_call(&hub, Method::GET, &path, None, &[], &self.quick()).await {
                if let Ok(list) = resp.json::<WireList>().await {
                    sources.push(list);
                }
            }
        }

        let now = unix_now();
        let mut records: HashMap<String, DeviceKeyRecord> = HashMap::new();
        let mut live: Vec<LiveDevice> = Vec::new();
        let mut detached: Vec<DetachedDevice> = Vec::new();
        let mut retired: Vec<String> = Vec::new();
        for src in &sources {
            for d in &src.devices {
                let Ok(record) = serde_json::from_value::<DeviceKeyRecord>(d.record.clone()) else {
                    continue;
                };
                if record.master_pubkey != master || !verify_device_record(&record, now) {
                    continue;
                }
                let policy = d
                    .idle_policy
                    .as_ref()
                    .and_then(|p| serde_json::from_value::<DeviceIdlePolicy>(p.clone()).ok())
                    .filter(|p| p.verify(Some(&record)).is_ok());
                records.insert(record.device_id.clone(), record.clone());
                match live
                    .iter_mut()
                    .find(|l| l.record.device_id == record.device_id)
                {
                    None => live.push(LiveDevice {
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
                if record.master_pubkey != master || !verify_device_record(&record, 0) {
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
        for src in &sources {
            for r in &src.retirements {
                let Ok(r) = serde_json::from_value::<DeviceKeyRetirement>(r.clone()) else {
                    continue;
                };
                if r.master_pubkey == master
                    && r.verify(records.get(&r.device_id)).is_ok()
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

        if pubkey != master {
            lock(&self.shared.master_of_key).insert(pubkey.to_string(), master.clone());
        }
        let mut list = DeviceList {
            master: master.clone(),
            devices: live,
            detached,
            retired,
        };
        self.pin_devices(&mut list)?;
        lock(&self.shared.cache).insert(master.clone(), (Instant::now(), list.clone()));
        if own.as_deref() == Some(master.as_str()) {
            self.own_housekeeping(&list).await?;
        }
        Ok(list)
    }

    async fn other_home_hubs(&self, master: &str, hint: Option<&str>) -> Vec<String> {
        let own_hub = self.own_hub();
        if self.own_master_opt().as_deref() == Some(master) {
            return self
                .home_hubs()
                .await
                .unwrap_or_default()
                .into_iter()
                .filter(|h| *h != own_hub)
                .collect();
        }
        let mut list: Option<HomeHubList> = None;
        for hub in std::iter::once(own_hub.as_str()).chain(hint) {
            if let Ok(Some(l)) = get_home_hub_designation(hub, master, &self.quick()).await {
                list = Some(l);
                break;
            }
        }
        list.map(|l| l.hubs)
            .unwrap_or_default()
            .iter()
            .map(|h| trim_url(h))
            .filter(|h| *h != own_hub)
            .collect()
    }

    fn check_master_pin(&self, pubkey: &str, master: &str) -> Result<()> {
        let own = self.own_master_opt();
        if pubkey == master || own.as_deref() == Some(pubkey) {
            return Ok(());
        }
        if Some(pubkey.to_string()) == self.client.canonical_pubkey()
            || pubkey == self.client.public_key()
        {
            let own = self.own_master();
            if master != own {
                return Err(Error::MasterChanged {
                    pubkey: pubkey.to_string(),
                    pinned: own,
                    fetched: master.to_string(),
                });
            }
            return Ok(());
        }
        let key = format!("master/{pubkey}");
        match self.store().get(&key)? {
            None => Ok(self.store().put(&key, master.as_bytes())?),
            Some(p) if p == master.as_bytes() => Ok(()),
            Some(p) => {
                let pinned = String::from_utf8_lossy(&p).into_owned();
                self.emit(DeviceEvent::MasterChanged {
                    pubkey: pubkey.to_string(),
                    pinned: pinned.clone(),
                    fetched: master.to_string(),
                });
                Err(Error::MasterChanged {
                    pubkey: pubkey.to_string(),
                    pinned,
                    fetched: master.to_string(),
                })
            }
        }
    }

    pub(crate) fn pins(&self, master: &str) -> Result<Option<Pins>> {
        get_json::<Pins>(self.store(), &format!("devs/{master}"))
    }

    fn pin_devices(&self, list: &mut DeviceList) -> Result<()> {
        let own = self.own_master_opt().as_deref() == Some(list.master.as_str());
        let own_id = if own {
            get_json::<StoredKey>(self.store(), "device/self")?.map(|k| k.device_id)
        } else {
            None
        };
        let pins = self.pins(&list.master)?;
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
                            master: list.master.clone(),
                            own,
                            record: Box::new(d.record.clone()),
                        });
                    }
                }
                Some(pin) if pin.dh != d.record.dh_pubkey_hex => {
                    d.blocked = true;
                    if pin.blocked.as_deref() != Some(d.record.dh_pubkey_hex.as_str()) {
                        self.emit(DeviceEvent::DeviceKeyChanged {
                            master: list.master.clone(),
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
                    master: list.master.clone(),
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
        put_json(self.store(), &format!("devs/{}", list.master), &next)
    }

    /// Own list: is this device still in it, should a detached paired subkey
    /// be revoked, is any device about to go.
    async fn own_housekeeping(&self, list: &DeviceList) -> Result<()> {
        let me = get_json::<StoredKey>(self.store(), "device/self")?;
        if let Some(me) = &me {
            let det = list
                .detached
                .iter()
                .find(|d| d.record.device_id == me.device_id);
            if det.is_some() || list.retired.contains(&me.device_id) {
                let record = match det {
                    Some(d) => d.record.clone(),
                    None => self.own_record().await?,
                };
                *self.shared.publish.lock().await = None;
                let idle = det
                    .and_then(|d| d.idle_policy.as_ref())
                    .map(|p| p.max_idle_days);
                let _ = self.detached(&record, idle).await;
            }
        }
        if let Some(seed) = self.client.identity().master_seed() {
            let me_key = self.client.identity().public_key_hex();
            for d in &list.detached {
                let subkey = &d.record.signer_pubkey;
                let key = format!("revoked/{subkey}");
                if *subkey == me_key || self.store().get(&key)?.is_some() {
                    continue;
                }
                match self.revoke_subkey(&seed, subkey).await {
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
        }
        let now = unix_now();
        for d in &list.devices {
            let days = d.idle_policy.as_ref().map_or(0, |p| p.max_idle_days);
            let (Some(seen), true) = (d.last_seen_at, days > 0) else {
                continue;
            };
            if me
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

    /// The user checked and accepts the master now served for `pubkey`.
    pub async fn accept_master(&self, pubkey: &str) -> Result<()> {
        self.store().delete(&format!("master/{pubkey}"))?;
        lock(&self.shared.master_of_key).remove(pubkey);
        self.list(pubkey, &ListOptions::fresh()).await.map(|_| ())
    }

    /// The user checked and accepts the new key of a known device of `master`.
    pub fn accept_device_key(&self, master: &str, device_id: &str) -> Result<()> {
        let mut pins = self.pins(master)?.unwrap_or_default();
        if let Some(pin) = pins.get_mut(device_id) {
            if let Some(key) = pin.blocked.take() {
                pin.dh = key;
                pin.signer = None;
            }
        }
        put_json(self.store(), &format!("devs/{master}"), &pins)?;
        self.invalidate(master);
        Ok(())
    }

    /// Where a member of another hub is reached, and (when the program knows
    /// it) the master it belongs to.
    pub fn remember_peer(
        &self,
        pubkey: &str,
        hub_url: Option<&str>,
        master_pubkey: Option<&str>,
    ) -> Result<()> {
        if let Some(h) = hub_url {
            self.store()
                .put(&format!("hub/{pubkey}"), trim_url(h).as_bytes())?;
        }
        if let Some(m) = master_pubkey {
            let key = format!("master/{pubkey}");
            if self.store().get(&key)?.is_none() {
                self.store().put(&key, m.as_bytes())?;
            }
        }
        Ok(())
    }

    /// The pinned key of a known device, for reading what it sent after it
    /// left the list.
    pub fn pinned_device(&self, master: &str, device_id: &str) -> Result<Option<PinnedDevice>> {
        Ok(self.pins(master)?.and_then(|mut p| p.remove(device_id)))
    }

    /// A record a peer presented inline (a voice roster), verified and
    /// checked against the pins: `Ok(true)` to use it, `Ok(false)` when the
    /// device's key changed since it was pinned.
    pub fn check_presented(&self, pubkey: &str, record: &DeviceKeyRecord) -> Result<bool> {
        if !verify_device_record(record, unix_now()) {
            return Err(Error::Crypto("the device record does not verify".into()));
        }
        self.check_master_pin(pubkey, &record.master_pubkey)?;
        let mut pins = self.pins(&record.master_pubkey)?.unwrap_or_default();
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
                put_json(
                    self.store(),
                    &format!("devs/{}", record.master_pubkey),
                    &pins,
                )?;
                Ok(true)
            }
        }
    }
}

/// How [`Devices::list`] reads a list.
#[derive(Clone, Debug, Default)]
pub struct ListOptions {
    /// Where a member of another hub lives (default: what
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
