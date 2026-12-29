//! A program in a voice channel (sdk-voice.md). It does exactly what the
//! desktop and web clients do: voice signalling rides one chat WebSocket, the
//! audio rides a WebRTC data channel, and every packet is sealed with a
//! per-sender key wrapped to the device key each listener joined with.
//!
//! The SDK owns the mechanisms (key distribution and rotation, 20 ms pacing,
//! the replay watermark, the proximity rate limit). It decides nothing for the
//! program: mute, deafen, AFK moves and what to do with a changed device key are
//! events and calls.

mod opus;
mod room;
mod transport;

pub use crate::events::WhisperTarget;
pub use room::VoicePins;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rand::RngExt;
use serde_json::Value;
use tokio::sync::mpsc;
use tokio::time::Instant;
use wavvon_identity::{
    voice_key_unwrap, voice_key_wrap, voice_packet_open, voice_packet_seal, DeviceKeyRecord,
};

use crate::client::{Client, EventSender, EventStream, EventsOptions, SocketState};
use crate::device_keys::Devices;
use crate::error::{Error, Result, VoiceError};
use crate::events::{
    ClientMessage, Event, VoiceKeyBundle, VoiceParticipantInfo, VoiceZoneSnapshot,
};

const FRAME: Duration = Duration::from_millis(20);
const FRAME_SAMPLES: u32 = 960;
/// A program this far behind is re-anchored instead of bursting to catch up.
const MAX_LAG_FRAMES: u32 = 3;
/// More than one position every 50 ms risks the hub's silent 30 ms rate drop.
const POSITION_EVERY: Duration = Duration::from_millis(50);
const SPEAKING_IDLE: Duration = Duration::from_millis(200);
const STEP_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Debug, Default)]
pub struct VoiceOptions {
    /// `voice-pcm` only: encode with the `audio` application (music) instead
    /// of `voip`.
    pub music: bool,
    /// `voice-pcm` only: encoder bitrate in bits per second; the encoder's own
    /// choice when unset.
    pub bitrate: Option<u32>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Participant {
    pub public_key: String,
    pub sender_id: u16,
    pub display_name: Option<String>,
    /// The device this participant joined with; `None` for a keyless join
    /// (nothing is wrapped to it).
    pub device_id: Option<String>,
    /// An alliance-voice visitor: the hub that vouched for them. Render the
    /// name as mediated ("name · hub"), never as a local member.
    pub visiting_from: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Zone {
    pub zone_id: String,
    pub name: String,
    /// `"2d"` or `"3d"`.
    pub coordinate_system: String,
    pub attenuation: Value,
    pub positions: HashMap<String, Vec<f64>>,
}

/// One decrypted 20 ms packet from one speaker. Jitter buffering is the
/// program's: frames arrive as they come, with `ts` and `ctr` to order by.
#[derive(Clone, Debug)]
pub struct AudioFrame {
    pub from: String,
    pub sender_id: u16,
    pub key_id: u32,
    /// 48 kHz sample clock, +960 per frame.
    pub ts: u32,
    pub ctr: u64,
    pub whisper: bool,
    pub opus: Vec<u8>,
    /// Decoded 48 kHz mono PCM, with `voice-pcm`.
    pub pcm: Option<Vec<f32>>,
}

#[derive(Clone, Debug)]
pub enum VoiceEvent {
    Audio(AudioFrame),
    /// Who is in the room, after any change.
    Roster(Vec<Participant>),
    Speaking {
        public_key: String,
        speaking: bool,
    },
    /// The room's zones, after any change.
    Zones(Vec<Zone>),
    Position {
        zone_id: String,
        public_key: String,
        position: Vec<f64>,
    },
    /// The hub refused a position update (unknown zone, or a creator-only
    /// zone this program did not create). The program decides what to do.
    PositionRefused {
        reason: String,
    },
    /// A moderator gave this program the floor; `may_speak` is now true.
    TalkGranted,
    /// A moderator, or the AFK sweep (`auto`), asks the program to move. The
    /// hub moves no one: the program decides.
    MoveRequested {
        target_channel_id: String,
        target_channel_name: String,
        source_channel_id: Option<String>,
        event_id: Option<String>,
        auto: bool,
    },
    /// A moderator removed this program from the room. The room is closed and
    /// not rejoined; joining again is allowed at once.
    Kicked,
    /// The socket dropped, which ended the room on the hub; the SDK is
    /// joining again with a fresh key. If that fails, the error is reported
    /// and the room closes.
    Rejoining,
    /// The room is joined again. Its roster, sender ids and `may_speak` are
    /// new, and the hub forgot what it held with the old session: an open
    /// camera, the mute and deafen state. Comes ahead of what the hub sends
    /// right after the join.
    Rejoined,
    /// A participant could not be given this program's key (its device key
    /// changed, or its master did), so it cannot hear the program.
    KeySkipped {
        public_key: String,
        reason: String,
    },
    /// The raised hands of the room (the floor in a room with a talk-power
    /// threshold), after any change.
    Hands {
        public_keys: Vec<String>,
    },
    /// The room's stage pins, after any change.
    Pins {
        public_keys: Vec<String>,
    },
    /// A participant reported its own mute and deafen.
    SelfState {
        public_key: String,
        muted: bool,
        deafened: bool,
    },
    /// Someone started or stopped whispering to this program.
    Whisper {
        public_key: String,
        active: bool,
    },
    /// A `voice_*` frame this module does not act on (a type newer than the
    /// SDK is [`Event::Unknown`]); with a lent stream, also every event that
    /// is not about the room, so the program's own loop keeps seeing them.
    Other(Box<Event>),
}

struct OwnKey {
    key: [u8; 32],
    salt: [u8; 4],
    key_id: u32,
    ctr: u64,
}

struct Pacing {
    next: Instant,
    ts: u32,
}

struct State {
    channel_id: String,
    sender_id: u16,
    in_room: bool,
    may_speak: bool,
    muted: bool,
    deafened: bool,
    roster: HashMap<u16, Participant>,
    own: OwnKey,
    remote: HashMap<(String, u32), ([u8; 32], [u8; 4])>,
    marks: HashMap<(u16, u32), u64>,
    zones: Vec<Zone>,
    conn: Option<Arc<transport::Link>>,
    pacing: Option<Pacing>,
    speaking: bool,
    last_send: Instant,
    position: Option<(String, Vec<f64>)>,
    last_position: Instant,
}

#[cfg(feature = "voice-pcm")]
type Decoders = HashMap<u16, audiopus::coder::Decoder>;
#[cfg(not(feature = "voice-pcm"))]
type Decoders = ();

enum Cmd {
    Leave,
}

type Reclaim = tokio::sync::oneshot::Sender<EventStream>;

struct Core {
    client: Client,
    sender: EventSender,
    /// Voice rides a stream the program lent: its other events are forwarded
    /// and `leave` leaves the socket open.
    lent: bool,
    state: Mutex<State>,
    out: mpsc::UnboundedSender<Result<VoiceEvent>>,
    cmd: mpsc::UnboundedSender<Cmd>,
    devices: Devices,
    /// This device's record, sent with every join.
    record: DeviceKeyRecord,
    /// The control chain sent with the record, so peers can verify it.
    chain: Vec<wavvon_identity::ControlRecord>,
    secret: [u8; 32],
    /// The record each participant joined with, by pubkey.
    records: Mutex<HashMap<String, DeviceKeyRecord>>,
    /// The chain each participant presented with its record, by pubkey.
    chains: Mutex<HashMap<String, Vec<wavvon_identity::ControlRecord>>>,
    /// Checked records, by `pubkey/device_id`: the peer's device DM key, or why it is skipped.
    checked: Mutex<HashMap<String, std::result::Result<[u8; 32], String>>>,
    /// Bundles and key requests that came before the record they need.
    waiting: Mutex<HashMap<String, Vec<Pending>>>,
    #[cfg(feature = "voice-pcm")]
    encoder: Mutex<audiopus::coder::Encoder>,
}

/// A joined voice room. Cheap to clone: one task can `send_*` while another
/// reads `next`.
#[derive(Clone)]
pub struct Voice {
    core: Arc<Core>,
    events: Arc<tokio::sync::Mutex<mpsc::UnboundedReceiver<Result<VoiceEvent>>>>,
    reclaim: Arc<tokio::sync::Mutex<Option<tokio::sync::oneshot::Receiver<EventStream>>>>,
}

impl Client {
    /// Publishes the device key, joins the channel's voice room with its record and opens the
    /// audio session. One room per client: the hub allows one per identity.
    pub async fn join_voice(&self, channel_id: &str) -> Result<Voice> {
        self.join_voice_with(channel_id, VoiceOptions::default())
            .await
    }

    pub async fn join_voice_with(&self, channel_id: &str, opts: VoiceOptions) -> Result<Voice> {
        self.join_voice_inner(channel_id, opts, None).await
    }

    /// [`Client::join_voice_with`] riding `events`, the program's main
    /// stream, instead of opening a socket of its own. The room takes the
    /// stream: events that are not about the room come back as
    /// [`VoiceEvent::Other`], and [`Voice::reclaim_stream`] hands the stream
    /// back after `leave` or a kick. A socket that drops ends the room on the
    /// hub, and the room joins again on the next `hello`. Pass a stream whose
    /// `hello` you already read, or one that has not opened yet. A failed join
    /// drops the stream with the error: open another with
    /// [`Client::events`].
    pub async fn join_voice_on(
        &self,
        channel_id: &str,
        events: EventStream,
        opts: VoiceOptions,
    ) -> Result<Voice> {
        self.join_voice_inner(channel_id, opts, Some(events)).await
    }

    async fn join_voice_inner(
        &self,
        channel_id: &str,
        opts: VoiceOptions,
        lent: Option<EventStream>,
    ) -> Result<Voice> {
        self.require("channels.voice")?;
        // Voice transport v3: a hub without it speaks only WebTransport, which
        // this SDK no longer carries.
        self.require("voice.webrtc")?;
        // Keys are wrapped to the device that joined.
        self.require("voice.devicekeys")?;
        // Without a record nobody wraps a voice key to this program and it
        // cannot unwrap theirs: it would be deaf and mute. No home hub is
        // needed for it.
        let devices = self.devices();
        let chain = devices.own_chain()?.records().to_vec();
        let record = devices.voice_record().await?;
        let secret = devices.own_secret()?;
        // A socket of its own: the hub ties the room to the connection, so
        // this one carries voice and nothing else the program reads.
        let was_lent = lent.is_some();
        let mut events = lent.unwrap_or_else(|| self.events(EventsOptions::default()));
        let sender = events.sender();
        // A lent socket that is already open said hello before this room listened.
        if !was_lent || events.socket_state() != SocketState::Open {
            step(wait_hello(&mut events)).await??;
        }

        let (out, out_rx) = mpsc::unbounded_channel();
        let (cmd, cmd_rx) = mpsc::unbounded_channel();
        let core = Arc::new(Core {
            client: self.clone(),
            sender,
            lent: was_lent,
            state: Mutex::new(State::new(channel_id)),
            out,
            cmd,
            devices,
            record,
            chain,
            secret,
            records: Mutex::new(HashMap::new()),
            chains: Mutex::new(HashMap::new()),
            checked: Mutex::new(HashMap::new()),
            waiting: Mutex::new(HashMap::new()),
            #[cfg(feature = "voice-pcm")]
            encoder: Mutex::new(new_encoder(&opts)?),
        });
        let _ = &opts;
        establish(&core, &mut events, channel_id, false).await?;
        let (give_back, reclaim) = tokio::sync::oneshot::channel();
        tokio::spawn(run(core.clone(), events, cmd_rx, give_back));
        Ok(Voice {
            core,
            events: Arc::new(tokio::sync::Mutex::new(out_rx)),
            reclaim: Arc::new(tokio::sync::Mutex::new(Some(reclaim))),
        })
    }
}

impl State {
    fn new(channel_id: &str) -> Self {
        Self {
            channel_id: channel_id.to_string(),
            sender_id: 0,
            in_room: false,
            may_speak: true,
            muted: false,
            deafened: false,
            roster: HashMap::new(),
            own: OwnKey {
                key: [0; 32],
                salt: [0; 4],
                key_id: 0,
                ctr: 0,
            },
            remote: HashMap::new(),
            marks: HashMap::new(),
            zones: Vec::new(),
            conn: None,
            pacing: None,
            speaking: false,
            last_send: Instant::now(),
            position: None,
            last_position: Instant::now() - POSITION_EVERY,
        }
    }
}

async fn step<T>(f: impl std::future::Future<Output = T>) -> Result<T> {
    tokio::time::timeout(STEP_TIMEOUT, f)
        .await
        .map_err(|_| VoiceError::Transport("timed out waiting for the hub".into()).into())
}

async fn wait_hello(events: &mut EventStream) -> Result<()> {
    loop {
        match events.next().await {
            Some(Ok(Event::Hello { .. })) => return Ok(()),
            Some(Err(e)) => return Err(e),
            None => return Err(Error::Closed),
            Some(Ok(_)) => {}
        }
    }
}

fn participant(p: &VoiceParticipantInfo) -> Option<Participant> {
    Some(Participant {
        public_key: p.public_key.clone(),
        sender_id: p.sender_id?,
        display_name: p.display_name.clone(),
        device_id: p.device_record.as_ref().map(|r| r.device_id.clone()),
        visiting_from: p.visiting_from.clone(),
    })
}

/// A key bundle or request that came before the record it needs.
enum Pending {
    Request,
    Bundle {
        sender_device_id: String,
        ciphertext_hex: String,
        nonce_hex: String,
    },
}

fn zone(
    zone_id: &str,
    name: &str,
    coordinate_system: &str,
    attenuation: &crate::events::AttenuationConfig,
    positions: HashMap<String, Vec<f64>>,
) -> Zone {
    Zone {
        zone_id: zone_id.to_string(),
        name: name.to_string(),
        coordinate_system: coordinate_system.to_string(),
        attenuation: serde_json::to_value(attenuation).unwrap_or_default(),
        positions,
    }
}

fn snapshot(z: &VoiceZoneSnapshot) -> Zone {
    zone(
        &z.zone_id,
        &z.name,
        &z.coordinate_system,
        &z.attenuation,
        z.positions.clone(),
    )
}

/// The fields of `voice_joined` the session is built from.
struct Joined {
    channel_id: String,
    sender_id: u16,
    participants: Vec<VoiceParticipantInfo>,
    voice_token: String,
    may_speak: Option<bool>,
}

/// `voice_join` to an open session: joined, audio connected, key offered.
/// Used for the first join and again after every dropped socket.
/// `voice_join` to an open session. False when, on a rejoin, the socket
/// dropped once more: what was asked went with it, so ask again.
async fn establish(
    core: &Arc<Core>,
    events: &mut EventStream,
    channel_id: &str,
    again: bool,
) -> Result<bool> {
    core.sender
        .send(ClientMessage::VoiceJoin {
            channel_id: channel_id.to_string(),
            device_record: Some(core.record.clone()),
            device_chain: Some(core.chain.clone()),
        })
        .await?;
    let joined = step(async {
        loop {
            match events.next().await {
                Some(Ok(Event::VoiceJoined {
                    channel_id,
                    sender_id,
                    participants,
                    voice_token,
                    may_speak,
                })) => {
                    return Ok(Some(Joined {
                        channel_id,
                        sender_id,
                        participants,
                        voice_token,
                        may_speak,
                    }))
                }
                Some(Ok(Event::Error { context, message })) if context == "voice_join" => {
                    return Err(VoiceError::Refused(message).into())
                }
                Some(Ok(Event::Hello { .. })) if again => return Ok(None),
                Some(Err(e)) => return Err(e),
                None => return Err(Error::Closed),
                Some(Ok(_)) => {}
            }
        }
    })
    .await??;
    let Some(joined) = joined else {
        return Ok(false);
    };

    let token = joined.voice_token.clone();
    let Some((link, deferred)) = connect_transport(core, events, &token, again).await? else {
        return Ok(false);
    };
    let conn = Arc::new(link);

    let participants: Vec<Participant> =
        joined.participants.iter().filter_map(participant).collect();
    {
        let mut records = lock(&core.records);
        records.clear();
        let mut chains = lock(&core.chains);
        chains.clear();
        for p in &joined.participants {
            if let Some(r) = &p.device_record {
                records.insert(p.public_key.clone(), r.clone());
                if let Some(c) = &p.device_chain {
                    chains.insert(p.public_key.clone(), c.clone());
                }
            }
        }
        lock(&core.checked).clear();
        lock(&core.waiting).clear();
    }
    let me = core.me();
    let mut key = [0u8; 32];
    let mut salt = [0u8; 4];
    rand::rng().fill(&mut key);
    rand::rng().fill(&mut salt);
    let others: Vec<String> = participants
        .iter()
        .filter(|p| p.public_key != me)
        .map(|p| p.public_key.clone())
        .collect();
    {
        let mut st = lock(&core.state);
        // The key id never goes back: a rejoin must not reuse a (sender,
        // key_id) pair whose replay watermark listeners still hold.
        let key_id = st.own.key_id + 1;
        st.channel_id = joined.channel_id.clone();
        st.sender_id = joined.sender_id;
        st.own = OwnKey {
            key,
            salt,
            key_id,
            ctr: 0,
        };
        // A hub without `voice.talk` omits the field; absence is not "muted".
        st.may_speak = joined.may_speak.unwrap_or(true);
        st.roster = participants.into_iter().map(|p| (p.sender_id, p)).collect();
        st.remote.clear();
        st.marks.clear();
        st.pacing = None;
        st.speaking = false;
        st.conn = Some(conn);
        st.in_room = true;
    }
    if again {
        core.emit(VoiceEvent::Rejoined);
    }
    spawn_offer(core, others);
    // What arrived while the answer was awaited, a key bundle above all:
    // dropping it would leave this room unable to open that speaker.
    for ev in deferred {
        handle_event(core, ev);
    }
    Ok(true)
}

/// Offers a WebRTC session bound by the voice token and waits for the hub's
/// answer on the same socket, keeping every other event that arrives meanwhile.
async fn connect_transport(
    core: &Arc<Core>,
    events: &mut EventStream,
    token: &str,
    again: bool,
) -> Result<Option<(transport::Link, Vec<Event>)>> {
    let bad = |e: String| -> Error { VoiceError::Transport(e).into() };
    let host = url::Url::parse(core.client.base())
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .ok_or_else(|| bad("hub URL has no host".into()))?;
    let (offer, sdp) = transport::Offer::new(&host).await.map_err(bad)?;
    core.sender
        .send(ClientMessage::VoiceRtcOffer {
            token: token.to_string(),
            sdp,
        })
        .await?;
    let mut deferred = Vec::new();
    let answer = step(async {
        loop {
            match events.next().await {
                Some(Ok(Event::VoiceRtcAnswer { sdp })) => return Ok(Some(sdp)),
                Some(Ok(Event::Error { context, message })) if context == "voice_rtc_offer" => {
                    return Err(VoiceError::Refused(message).into())
                }
                Some(Ok(Event::Hello { .. })) if again => return Ok(None),
                Some(Err(e)) => return Err(e),
                None => return Err(Error::Closed),
                Some(Ok(ev)) => deferred.push(ev),
            }
        }
    })
    .await??;
    let Some(answer) = answer else {
        return Ok(None);
    };
    Ok(Some((offer.accept(&answer).map_err(bad)?, deferred)))
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Core {
    fn emit(&self, ev: VoiceEvent) {
        let _ = self.out.send(Ok(ev));
    }

    /// The room identity: the canonical key the hub attributes the session
    /// to (a paired device's master), which is what the roster names.
    fn me(&self) -> String {
        self.client
            .canonical_pubkey()
            .unwrap_or_else(|| self.client.public_key())
    }

    fn fail(&self, e: Error) {
        let _ = self.out.send(Err(e));
    }

    /// The DM key of the device `pubkey` joined with, after its record is
    /// verified against the chain pinned for `pubkey` and the key pinned for
    /// that device. `None` when it joined without one (or its join is not
    /// seen yet); `Err` says why the peer is skipped.
    fn device_key(
        &self,
        pubkey: &str,
        device_id: Option<&str>,
    ) -> Result<Option<std::result::Result<[u8; 32], String>>> {
        let Some(rec) = lock(&self.records).get(pubkey).cloned() else {
            return Ok(None);
        };
        if device_id.is_some_and(|d| d != rec.device_id) {
            return Ok(Some(Err(
                "the bundle names another device than the one that joined".into(),
            )));
        }
        let tag = format!("{pubkey}/{}", rec.device_id);
        if let Some(hit) = lock(&self.checked).get(&tag) {
            return Ok(Some(hit.clone()));
        }
        let chain = lock(&self.chains).get(pubkey).cloned();
        let out = match self.devices.check_presented(&rec, chain.as_deref()) {
            Ok(true) => hex::decode(&rec.dh_pubkey_hex)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or_else(|| "the device key is not 32 bytes".to_string()),
            Ok(false) => Err("the device's key changed since it was pinned".to_string()),
            Err(
                e @ (Error::IdentityConflict { .. }
                | Error::ControlRollback { .. }
                | Error::RecipientHasNoDevices { .. }
                | Error::ControlChain(_)
                | Error::Crypto(_)),
            ) => Err(e.to_string()),
            Err(e) => return Err(e),
        };
        lock(&self.checked).insert(tag, out.clone());
        Ok(Some(out))
    }
}

/// Wraps the current sender key to the device each of `to` joined with and
/// sends one offer. A peer whose device key changed is skipped and reported,
/// as every client does; a keyless one gets nothing.
fn spawn_offer(core: &Arc<Core>, to: Vec<String>) {
    if to.is_empty() {
        return;
    }
    let core = core.clone();
    tokio::spawn(async move {
        let (channel, key, salt, key_id) = {
            let st = lock(&core.state);
            (
                st.channel_id.clone(),
                st.own.key,
                st.own.salt,
                st.own.key_id,
            )
        };
        let mut bundles = Vec::new();
        for pubkey in to {
            let dh = match core.device_key(&pubkey, None) {
                Ok(None) => continue,
                Ok(Some(Ok(k))) => k,
                Ok(Some(Err(reason))) => {
                    core.emit(VoiceEvent::KeySkipped {
                        public_key: pubkey,
                        reason,
                    });
                    continue;
                }
                Err(e) => {
                    core.fail(e);
                    return;
                }
            };
            let Some(device_id) = lock(&core.records)
                .get(&pubkey)
                .map(|r| r.device_id.clone())
            else {
                continue;
            };
            match voice_key_wrap(&core.secret, &dh, &channel, &key, &salt, key_id) {
                Ok((ct, nonce)) => bundles.push(VoiceKeyBundle {
                    recipient_pubkey: pubkey,
                    recipient_device_id: device_id,
                    ciphertext_hex: hex::encode(ct),
                    nonce_hex: hex::encode(nonce),
                }),
                Err(e) => core.fail(VoiceError::Codec(e.to_string()).into()),
            }
        }
        if bundles.is_empty() {
            return;
        }
        let offer = ClientMessage::VoiceKeyOffer {
            channel_id: channel,
            bundles,
        };
        if let Err(e) = core.sender.send(offer).await {
            core.fail(e);
        }
    });
}

fn unwrap_bundle(
    core: &Arc<Core>,
    from: String,
    sender_device_id: String,
    ciphertext_hex: String,
    nonce_hex: String,
) {
    {
        let channel = lock(&core.state).channel_id.clone();
        let (Ok(ct), Ok(nonce)) = (hex::decode(&ciphertext_hex), hex::decode(&nonce_hex)) else {
            return;
        };
        let Ok(nonce) = <[u8; 12]>::try_from(nonce) else {
            return;
        };
        let dh = match core.device_key(&from, Some(&sender_device_id)) {
            Ok(Some(Ok(k))) => k,
            Ok(None) => {
                let mut waiting = lock(&core.waiting);
                let list = waiting.entry(from).or_default();
                list.push(Pending::Bundle {
                    sender_device_id,
                    ciphertext_hex,
                    nonce_hex,
                });
                let excess = list.len().saturating_sub(8);
                list.drain(..excess);
                return;
            }
            Ok(Some(Err(reason))) => {
                core.emit(VoiceEvent::KeySkipped {
                    public_key: from,
                    reason,
                });
                return;
            }
            Err(e) => {
                core.fail(e);
                return;
            }
        };
        // A bundle that does not open is dropped: there is no key to use.
        let Ok((key, salt, key_id)) = voice_key_unwrap(&core.secret, &dh, &channel, &ct, &nonce)
        else {
            return;
        };
        let mut st = lock(&core.state);
        // A new key for this pair restarts its counter.
        let ids: Vec<u16> = st
            .roster
            .values()
            .filter(|p| p.public_key == from)
            .map(|p| p.sender_id)
            .collect();
        for id in ids {
            st.marks.remove(&(id, key_id));
        }
        st.remote.insert((from, key_id), (key, salt));
    }
}

async fn run(
    core: Arc<Core>,
    mut events: EventStream,
    mut cmds: mpsc::UnboundedReceiver<Cmd>,
    give_back: Reclaim,
) {
    let mut tick = tokio::time::interval(Duration::from_millis(25));
    #[cfg_attr(not(feature = "voice-pcm"), allow(clippy::let_unit_value))]
    let mut decoders = Decoders::default();
    loop {
        let conn = lock(&core.state).conn.clone();
        tokio::select! {
            biased;
            _ = cmds.recv() => break,
            _ = core.out.closed() => break,
            ev = events.next() => match ev {
                None => break,
                Some(Err(e)) => core.fail(e),
                Some(Ok(Event::Hello { .. })) => {
                    if !rejoin(&core, &mut events).await {
                        break;
                    }
                }
                Some(Ok(ev)) => handle_event(&core, ev),
            },
            dg = receive(&conn) => match dg {
                Ok(payload) => handle_datagram(&core, &payload, &mut decoders),
                Err(e) => {
                    let mut st = lock(&core.state);
                    st.conn = None;
                    // After leave or during a rejoin the close is ours.
                    if st.in_room {
                        drop(st);
                        core.fail(VoiceError::Transport(e).into());
                    }
                }
            },
            _ = tick.tick() => housekeeping(&core),
        }
    }
    // A lent stream goes back to its owner; an own one closes with the room.
    if core.lent {
        let _ = give_back.send(events);
    }
}

async fn receive(conn: &Option<Arc<transport::Link>>) -> std::result::Result<Vec<u8>, String> {
    match conn {
        Some(c) => c.recv().await,
        None => std::future::pending().await,
    }
}

/// A second `hello` means the socket dropped and came back: the hub already
/// ran `leave_voice`, so the old session is dead. Join again. False when that
/// failed: there is no room any more.
async fn rejoin(core: &Arc<Core>, events: &mut EventStream) -> bool {
    let channel = {
        let mut st = lock(&core.state);
        st.in_room = false;
        // Dropping the link ends its session.
        st.conn = None;
        st.channel_id.clone()
    };
    core.emit(VoiceEvent::Rejoining);
    loop {
        match establish(core, events, &channel, true).await {
            Ok(true) => return true,
            Ok(false) => {}
            Err(e) => {
                core.fail(e);
                return false;
            }
        }
    }
}

fn handle_event(core: &Arc<Core>, ev: Event) {
    let me = core.me();
    // Messages about another room are not this session's.
    let ours = |channel_id: &str| lock(&core.state).channel_id == channel_id;
    match ev {
        Event::Error { context, message } if context == "voice_position_update" => {
            core.emit(VoiceEvent::PositionRefused { reason: message });
        }
        Event::Error { context, message } if context.starts_with("voice") => {
            core.fail(VoiceError::Refused(format!("{context}: {message}")).into());
        }
        Event::VoiceParticipantJoined {
            channel_id,
            participant: info,
        } if ours(&channel_id) => {
            if let Some(rec) = &info.device_record {
                lock(&core.records).insert(info.public_key.clone(), rec.clone());
                match &info.device_chain {
                    Some(c) => lock(&core.chains).insert(info.public_key.clone(), c.clone()),
                    None => lock(&core.chains).remove(&info.public_key),
                };
                lock(&core.checked).retain(|k, _| !k.starts_with(&format!("{}/", info.public_key)));
                let pending = lock(&core.waiting)
                    .remove(&info.public_key)
                    .unwrap_or_default();
                for p in pending {
                    match p {
                        Pending::Request => spawn_offer(core, vec![info.public_key.clone()]),
                        Pending::Bundle {
                            sender_device_id,
                            ciphertext_hex,
                            nonce_hex,
                        } => unwrap_bundle(
                            core,
                            info.public_key.clone(),
                            sender_device_id,
                            ciphertext_hex,
                            nonce_hex,
                        ),
                    }
                }
            }
            if let Some(p) = participant(&info) {
                let mut st = lock(&core.state);
                st.roster.insert(p.sender_id, p);
                let list = roster_list(&st);
                drop(st);
                core.emit(VoiceEvent::Roster(list));
            }
        }
        Event::VoiceParticipantLeft {
            channel_id,
            public_key: left,
        } if ours(&channel_id) => {
            let (list, remaining) = {
                let mut st = lock(&core.state);
                let ids: Vec<u16> = st
                    .roster
                    .values()
                    .filter(|p| p.public_key == left)
                    .map(|p| p.sender_id)
                    .collect();
                for id in ids {
                    st.roster.remove(&id);
                    st.marks.retain(|(s, _), _| *s != id);
                }
                st.remote.retain(|(pk, _), _| *pk != left);
                lock(&core.records).remove(&left);
                lock(&core.chains).remove(&left);
                lock(&core.waiting).remove(&left);
                // Whoever left kept the key: a new one for the rest.
                let mut key = [0u8; 32];
                let mut salt = [0u8; 4];
                rand::rng().fill(&mut key);
                rand::rng().fill(&mut salt);
                st.own = OwnKey {
                    key,
                    salt,
                    key_id: st.own.key_id + 1,
                    ctr: 0,
                };
                let remaining: Vec<String> = st
                    .roster
                    .values()
                    .filter(|p| p.public_key != me)
                    .map(|p| p.public_key.clone())
                    .collect();
                (roster_list(&st), remaining)
            };
            core.emit(VoiceEvent::Roster(list));
            spawn_offer(core, remaining);
        }
        Event::VoiceRosterUpdate {
            channel_id,
            participants,
        } if ours(&channel_id) => {
            let mut st = lock(&core.state);
            st.roster = participants
                .into_iter()
                .map(|e| {
                    // A roster update carries neither the device nor the
                    // vouching hub: both stay as the join told them.
                    let known = st.roster.get(&e.sender_id);
                    (
                        e.sender_id,
                        Participant {
                            device_id: known.and_then(|p| p.device_id.clone()),
                            visiting_from: known.and_then(|p| p.visiting_from.clone()),
                            public_key: e.public_key,
                            sender_id: e.sender_id,
                            display_name: e.display_name,
                        },
                    )
                })
                .collect();
            let list = roster_list(&st);
            drop(st);
            core.emit(VoiceEvent::Roster(list));
        }
        Event::VoiceParticipantSpeaking {
            channel_id,
            public_key,
            speaking,
        } if ours(&channel_id) => core.emit(VoiceEvent::Speaking {
            public_key,
            speaking,
        }),
        Event::VoiceKeyRequest {
            channel_id,
            new_sender_id,
            new_pubkey: newcomer,
            new_device_id,
        } if ours(&channel_id) => {
            lock(&core.state)
                .roster
                .entry(new_sender_id)
                .or_insert_with(|| Participant {
                    public_key: newcomer.clone(),
                    sender_id: new_sender_id,
                    display_name: None,
                    device_id: new_device_id.clone(),
                    visiting_from: None,
                });
            if newcomer != me {
                if let Some(id) = new_device_id {
                    let joined_with = lock(&core.records)
                        .get(&newcomer)
                        .map(|r| r.device_id.clone());
                    if joined_with.as_deref() == Some(id.as_str()) {
                        spawn_offer(core, vec![newcomer]);
                    } else {
                        lock(&core.waiting)
                            .entry(newcomer)
                            .or_default()
                            .push(Pending::Request);
                    }
                }
            }
        }
        Event::VoiceKeyReceived {
            channel_id,
            from_sender_id,
            from_pubkey,
            sender_device_id,
            recipient_device_id,
            ciphertext_hex,
            nonce_hex,
        } if ours(&channel_id) => {
            lock(&core.state)
                .roster
                .entry(from_sender_id)
                .or_insert_with(|| Participant {
                    public_key: from_pubkey.clone(),
                    sender_id: from_sender_id,
                    display_name: None,
                    device_id: Some(sender_device_id.clone()),
                    visiting_from: None,
                });
            // A bundle wrapped to another of this user's devices is not ours.
            if recipient_device_id == core.record.device_id {
                unwrap_bundle(
                    core,
                    from_pubkey,
                    sender_device_id,
                    ciphertext_hex,
                    nonce_hex,
                );
            }
        }
        Event::VoiceTalkGranted {
            channel_id,
            public_key,
        } if ours(&channel_id) && public_key == me => {
            lock(&core.state).may_speak = true;
            core.emit(VoiceEvent::TalkGranted);
        }
        // The hub already dropped us: no voice_leave, and no rejoin.
        Event::VoiceKicked { channel_id } => {
            let mut st = lock(&core.state);
            if channel_id != st.channel_id {
                return;
            }
            st.in_room = false;
            st.conn = None;
            drop(st);
            core.emit(VoiceEvent::Kicked);
            let _ = core.cmd.send(Cmd::Leave);
        }
        Event::VoiceMove {
            target_channel_id,
            target_channel_name,
            source_channel_id,
            event_id,
            auto,
        } => core.emit(VoiceEvent::MoveRequested {
            target_channel_id,
            target_channel_name,
            source_channel_id,
            event_id,
            auto,
        }),
        Event::VoiceZoneState { channel_id, zones } if ours(&channel_id) => {
            let zones: Vec<Zone> = zones.iter().map(snapshot).collect();
            lock(&core.state).zones = zones.clone();
            core.emit(VoiceEvent::Zones(zones));
        }
        Event::VoiceZoneCreated {
            channel_id,
            zone_id,
            name,
            coordinate_system,
            attenuation,
        } if ours(&channel_id) => {
            let z = zone(
                &zone_id,
                &name,
                &coordinate_system,
                &attenuation,
                HashMap::new(),
            );
            let mut st = lock(&core.state);
            st.zones.retain(|x| x.zone_id != z.zone_id);
            st.zones.push(z);
            let zones = st.zones.clone();
            drop(st);
            core.emit(VoiceEvent::Zones(zones));
        }
        Event::VoiceZoneDestroyed {
            channel_id,
            zone_id,
        } if ours(&channel_id) => {
            let mut st = lock(&core.state);
            st.zones.retain(|z| z.zone_id != zone_id);
            let zones = st.zones.clone();
            drop(st);
            core.emit(VoiceEvent::Zones(zones));
        }
        Event::VoicePositionUpdated {
            channel_id,
            zone_id,
            pubkey,
            position,
        } if ours(&channel_id) => {
            if let Some(z) = lock(&core.state)
                .zones
                .iter_mut()
                .find(|z| z.zone_id == zone_id)
            {
                z.positions.insert(pubkey.clone(), position.clone());
            }
            core.emit(VoiceEvent::Position {
                zone_id,
                public_key: pubkey,
                position,
            });
        }
        // Answered during establish; a stray copy is not news.
        Event::VoiceJoined { .. } => {}
        Event::VoiceHands {
            channel_id,
            public_keys,
        } if ours(&channel_id) => core.emit(VoiceEvent::Hands { public_keys }),
        Event::VoicePins {
            channel_id,
            public_keys,
        } if ours(&channel_id) => core.emit(VoiceEvent::Pins { public_keys }),
        Event::VoiceParticipantSelfState {
            channel_id,
            public_key,
            muted,
            deafened,
            ..
        } if ours(&channel_id) => core.emit(VoiceEvent::SelfState {
            public_key,
            muted,
            deafened,
        }),
        Event::VoiceWhisperStarted { sender_pubkey } => core.emit(VoiceEvent::Whisper {
            public_key: sender_pubkey,
            active: true,
        }),
        Event::VoiceWhisperStopped { sender_pubkey } => core.emit(VoiceEvent::Whisper {
            public_key: sender_pubkey,
            active: false,
        }),
        ev => {
            let surfaced = core.lent
                || matches!(&ev, Event::Unknown { kind, .. } if kind.starts_with("voice_"));
            if surfaced {
                core.emit(VoiceEvent::Other(Box::new(ev)));
            }
        }
    }
}

fn roster_list(st: &State) -> Vec<Participant> {
    let mut v: Vec<Participant> = st.roster.values().cloned().collect();
    v.sort_by_key(|p| p.sender_id);
    v
}

fn handle_datagram(core: &Arc<Core>, payload: &[u8], decoders: &mut Decoders) {
    // sender_id[2] || packet_type[1] || key_id[4] || ctr[8] || ts[4] || AEAD
    if payload.len() < 3 + 32 {
        return;
    }
    let sender_id = u16::from_be_bytes([payload[0], payload[1]]);
    let whisper = payload[2] == 1;
    let sealed = &payload[3..];
    let key_id = u32::from_be_bytes(sealed[0..4].try_into().expect("4 bytes"));
    let ctr = u64::from_be_bytes(sealed[4..12].try_into().expect("8 bytes"));
    let mut st = lock(&core.state);
    if st.deafened {
        return;
    }
    let Some(from) = st.roster.get(&sender_id).map(|p| p.public_key.clone()) else {
        return;
    };
    let Some(&(key, salt)) = st.remote.get(&(from.clone(), key_id)) else {
        return;
    };
    if st
        .marks
        .get(&(sender_id, key_id))
        .is_some_and(|m| ctr <= *m)
    {
        return;
    }
    // The watermark moves only for a packet that opened: a forged one must
    // not be able to lock the real sender out.
    let Ok((_, _, ts, opus)) = voice_packet_open(&key, &salt, sealed) else {
        return;
    };
    st.marks.insert((sender_id, key_id), ctr);
    drop(st);
    #[cfg(feature = "voice-pcm")]
    let pcm = decode(core, decoders, sender_id, &opus);
    #[cfg(not(feature = "voice-pcm"))]
    let pcm = {
        let _ = decoders;
        None
    };
    core.emit(VoiceEvent::Audio(AudioFrame {
        from,
        sender_id,
        key_id,
        ts,
        ctr,
        whisper,
        opus,
        pcm,
    }));
}

#[cfg(feature = "voice-pcm")]
fn decode(core: &Core, decoders: &mut Decoders, sender_id: u16, opus: &[u8]) -> Option<Vec<f32>> {
    use audiopus::{Channels, SampleRate};
    let dec = match decoders.entry(sender_id) {
        std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
        std::collections::hash_map::Entry::Vacant(e) => {
            match audiopus::coder::Decoder::new(SampleRate::Hz48000, Channels::Mono) {
                Ok(d) => e.insert(d),
                Err(err) => {
                    core.fail(VoiceError::Codec(err.to_string()).into());
                    return None;
                }
            }
        }
    };
    let mut pcm = vec![0f32; FRAME_SAMPLES as usize];
    match dec.decode_float(Some(opus), &mut pcm, false) {
        Ok(n) => {
            pcm.truncate(n);
            Some(pcm)
        }
        Err(err) => {
            core.fail(VoiceError::Codec(err.to_string()).into());
            None
        }
    }
}

#[cfg(feature = "voice-pcm")]
fn new_encoder(opts: &VoiceOptions) -> Result<audiopus::coder::Encoder> {
    use audiopus::{Application, Bitrate, Channels, SampleRate};
    let app = if opts.music {
        Application::Audio
    } else {
        Application::Voip
    };
    let mut enc = audiopus::coder::Encoder::new(SampleRate::Hz48000, Channels::Mono, app)
        .map_err(|e| VoiceError::Codec(e.to_string()))?;
    if let Some(bps) = opts.bitrate {
        enc.set_bitrate(Bitrate::BitsPerSecond(bps as i32))
            .map_err(|e| VoiceError::Codec(e.to_string()))?;
    }
    Ok(enc)
}

/// Every 25 ms: end a transmission that went quiet, and send the trailing
/// position if one is waiting and the hub's 30 ms limit is safely behind.
fn housekeeping(core: &Arc<Core>) {
    let mut msgs = Vec::new();
    {
        let mut st = lock(&core.state);
        if !st.in_room {
            return;
        }
        if st.speaking && st.last_send.elapsed() > SPEAKING_IDLE {
            st.speaking = false;
            msgs.push(ClientMessage::VoiceSpeaking {
                channel_id: st.channel_id.clone(),
                speaking: false,
            });
        }
        if st.position.is_some() && st.last_position.elapsed() >= POSITION_EVERY {
            if let Some((zone_id, position)) = st.position.take() {
                st.last_position = Instant::now();
                msgs.push(ClientMessage::VoicePositionUpdate { zone_id, position });
            }
        }
    }
    for m in msgs {
        if let Err(e) = core.sender.try_send(m) {
            core.fail(e);
        }
    }
}

impl Voice {
    /// The next thing that happened in the room. `None` after `leave`.
    pub async fn next(&self) -> Option<Result<VoiceEvent>> {
        self.events.lock().await.recv().await
    }

    pub fn channel_id(&self) -> String {
        lock(&self.core.state).channel_id.clone()
    }

    /// This program's relay id in the room.
    pub fn sender_id(&self) -> u16 {
        lock(&self.core.state).sender_id
    }

    pub fn roster(&self) -> Vec<Participant> {
        roster_list(&lock(&self.core.state))
    }

    pub fn zones(&self) -> Vec<Zone> {
        lock(&self.core.state).zones.clone()
    }

    /// False means the relay drops what this program sends; `send_*` then
    /// fails with `MayNotSpeak` until `VoiceEvent::TalkGranted`.
    pub fn may_speak(&self) -> bool {
        lock(&self.core.state).may_speak
    }

    /// Local: the hub has no self-mute. Stops sending (calls to `send_*`
    /// still wait their slot and return) and ends the speaking indication.
    pub fn set_muted(&self, muted: bool) {
        let msg = {
            let mut st = lock(&self.core.state);
            st.muted = muted;
            (muted && st.speaking).then(|| {
                st.speaking = false;
                ClientMessage::VoiceSpeaking {
                    channel_id: st.channel_id.clone(),
                    speaking: false,
                }
            })
        };
        if let Some(m) = msg {
            let _ = self.core.sender.try_send(m);
        }
    }

    /// Local: stops delivering `Audio`. Key distribution keeps running, so
    /// undeafening is instant.
    pub fn set_deafened(&self, deafened: bool) {
        lock(&self.core.state).deafened = deafened;
    }

    /// One 20 ms Opus packet, held until its slot on a monotonic clock. A
    /// source that runs faster than real time is slowed to it; one that falls
    /// more than three frames behind is re-anchored, `ts` jumping by the
    /// slots it missed.
    pub async fn send_opus(&self, packet: &[u8]) -> Result<()> {
        opus::check_20ms(packet).map_err(VoiceError::BadFrame)?;
        let (slot, ts) = {
            let mut st = lock(&self.core.state);
            if !st.in_room {
                return Err(VoiceError::NotInRoom.into());
            }
            if !st.may_speak {
                return Err(VoiceError::MayNotSpeak.into());
            }
            // 3 relay prefix bytes are added by the hub, not by us.
            if 16 + packet.len() + 16 + 3 > transport::MAX_PACKET {
                return Err(VoiceError::PacketTooLarge(packet.len()).into());
            }
            let now = Instant::now();
            let p = st.pacing.get_or_insert(Pacing { next: now, ts: 0 });
            if now > p.next + FRAME * MAX_LAG_FRAMES {
                let missed = ((now - p.next).as_millis() / FRAME.as_millis()) as u32;
                p.ts = p.ts.wrapping_add(FRAME_SAMPLES * missed);
                p.next = now;
            }
            let out = (p.next, p.ts);
            p.next += FRAME;
            p.ts = p.ts.wrapping_add(FRAME_SAMPLES);
            out
        };
        tokio::time::sleep_until(slot).await;
        let (sealed, conn, started) = {
            let mut st = lock(&self.core.state);
            if !st.in_room {
                return Err(VoiceError::NotInRoom.into());
            }
            if st.muted {
                return Ok(());
            }
            let Some(conn) = st.conn.clone() else {
                return Err(VoiceError::NotInRoom.into());
            };
            let (key, salt, key_id, ctr) = (st.own.key, st.own.salt, st.own.key_id, st.own.ctr);
            st.own.ctr += 1;
            let started = !st.speaking;
            st.speaking = true;
            st.last_send = Instant::now();
            (
                voice_packet_seal(&key, &salt, key_id, ctr, ts, packet),
                conn,
                started,
            )
        };
        if started {
            let channel_id = self.channel_id();
            self.core
                .sender
                .send(ClientMessage::VoiceSpeaking {
                    channel_id,
                    speaking: true,
                })
                .await?;
        }
        conn.send(&sealed).map_err(VoiceError::Transport)?;
        Ok(())
    }

    /// One 20 ms frame of 48 kHz mono PCM (960 samples), encoded and sent as
    /// [`Voice::send_opus`].
    #[cfg(feature = "voice-pcm")]
    pub async fn send_pcm(&self, frame: &[f32]) -> Result<()> {
        if frame.len() != FRAME_SAMPLES as usize {
            return Err(VoiceError::BadFrame(format!("{} samples, not 960", frame.len())).into());
        }
        let mut buf = [0u8; 1275];
        let n = lock_enc(&self.core)
            .encode_float(frame, &mut buf)
            .map_err(|e| VoiceError::Codec(e.to_string()))?;
        self.send_opus(&buf[..n]).await
    }

    /// Latest position in a zone of this room. At most one reaches the hub
    /// every 50 ms (it silently drops one under 30 ms after the last); the
    /// newest is always the one sent. Checked here, because the hub drops a
    /// bad one without an answer.
    pub fn set_position(&self, zone_id: &str, position: &[f64]) -> Result<()> {
        let mut st = lock(&self.core.state);
        let z = st
            .zones
            .iter()
            .find(|z| z.zone_id == zone_id)
            .ok_or_else(|| VoiceError::UnknownZone(zone_id.to_string()))?;
        let want = match z.coordinate_system.as_str() {
            "2d" => 2,
            "3d" => 3,
            _ => position.len().clamp(1, 3),
        };
        if position.len() != want {
            return Err(VoiceError::BadPosition {
                got: position.len(),
                want,
            }
            .into());
        }
        st.position = Some((zone_id.to_string(), position.to_vec()));
        Ok(())
    }

    /// Reports this program's own mute and deafen to the room
    /// (`voice_self_state`) and applies them locally as [`Voice::set_muted`]
    /// and [`Voice::set_deafened`] do.
    pub async fn set_self_state(&self, muted: bool, deafened: bool) -> Result<()> {
        self.set_muted(muted);
        self.set_deafened(deafened);
        let channel_id = self.channel_id();
        self.core
            .sender
            .send(ClientMessage::VoiceSelfState {
                channel_id,
                muted,
                deafened,
            })
            .await
    }

    /// Whispers to `targets` until [`Voice::stop_whisper`]; frames sent
    /// meanwhile reach only them. The hub resolves users, channels and roles.
    pub async fn start_whisper(&self, targets: &[WhisperTarget]) -> Result<()> {
        self.core
            .sender
            .send(ClientMessage::VoiceWhisperStart {
                targets: targets.to_vec(),
            })
            .await
    }

    pub async fn stop_whisper(&self) -> Result<()> {
        self.core.sender.send(ClientMessage::VoiceWhisperStop).await
    }

    /// Refuses incoming whispers. Held by the hub per connection, so it
    /// outlives the room.
    pub async fn set_whisper_optout(&self, enabled: bool) -> Result<()> {
        self.core
            .sender
            .send(ClientMessage::VoiceWhisperOptout { enabled })
            .await
    }

    /// Asks the floor in a room with a talk-power threshold.
    pub async fn raise_hand(&self) -> Result<()> {
        self.core.client.raise_hand(&self.channel_id()).await
    }

    pub async fn lower_hand(&self, public_key: &str) -> Result<()> {
        self.core
            .client
            .lower_hand(&self.channel_id(), public_key)
            .await
    }

    pub async fn raised_hands(&self) -> Result<Vec<String>> {
        self.core.client.raised_hands(&self.channel_id()).await
    }

    /// Needs the moderator's talk-grant permission; see [`Client::grant_talk`].
    pub async fn grant_talk(&self, public_key: &str) -> Result<()> {
        self.core
            .client
            .grant_talk(&self.channel_id(), public_key)
            .await
    }

    pub async fn list_pins(&self) -> Result<VoicePins> {
        self.core.client.list_voice_pins(&self.channel_id()).await
    }

    pub async fn pin(&self, public_key: &str) -> Result<()> {
        self.core
            .client
            .pin_voice(&self.channel_id(), public_key)
            .await
    }

    pub async fn unpin(&self, public_key: &str) -> Result<()> {
        self.core
            .client
            .unpin_voice(&self.channel_id(), public_key)
            .await
    }

    /// Removes `public_key` from the room only (`voice.kick`).
    pub async fn kick(&self, public_key: &str) -> Result<()> {
        self.core
            .client
            .kick_voice(&self.channel_id(), public_key)
            .await
    }

    /// Asks `public_key` to move to another channel (they get
    /// [`VoiceEvent::MoveRequested`]); the hub moves no one.
    pub async fn request_move(
        &self,
        public_key: &str,
        target_channel_id: &str,
        event_id: Option<&str>,
    ) -> Result<()> {
        self.core
            .sender
            .send(ClientMessage::VoiceMove {
                target_pubkey: public_key.into(),
                target_channel_id: target_channel_id.into(),
                event_id: event_id.map(str::to_string),
            })
            .await
    }

    /// The stream lent to [`Client::join_voice_on`], once the room has ended
    /// (after `leave` or a kick). `None` for a room on its own socket, when
    /// already taken, or if the stream ended with the room. Waits for the
    /// room to end.
    pub async fn reclaim_stream(&self) -> Option<EventStream> {
        let rx = self.reclaim.lock().await.take()?;
        rx.await.ok()
    }

    /// Needs `channels.manage` on the channel. `attenuation` is the hub's
    /// `{model, max_radius, ref_dist, rolloff}` object; `{}` takes the
    /// defaults. `auth_mode` is `creator_only` or `any_channel_member`.
    pub async fn create_zone(
        &self,
        zone_id: &str,
        name: &str,
        coordinate_system: &str,
        attenuation: Value,
        auth_mode: &str,
    ) -> Result<()> {
        self.core
            .sender
            .send(ClientMessage::VoiceZoneCreate {
                zone_id: zone_id.into(),
                name: name.into(),
                coordinate_system: coordinate_system.into(),
                attenuation,
                auth_mode: auth_mode.into(),
                session_id: None,
            })
            .await
    }

    pub async fn destroy_zone(&self, zone_id: &str) -> Result<()> {
        self.core
            .sender
            .send(ClientMessage::VoiceZoneDestroy {
                zone_id: zone_id.into(),
            })
            .await
    }

    /// `voice_leave`, then the audio session closes. Closing the session alone
    /// would not leave the roster.
    pub async fn leave(&self) -> Result<()> {
        // The room already ended (a kick): there is nothing to leave.
        if self.core.cmd.is_closed() {
            return Ok(());
        }
        let (channel_id, was_speaking, conn) = {
            let mut st = lock(&self.core.state);
            st.in_room = false;
            (st.channel_id.clone(), st.speaking, st.conn.take())
        };
        if was_speaking {
            self.core
                .sender
                .send(ClientMessage::VoiceSpeaking {
                    channel_id: channel_id.clone(),
                    speaking: false,
                })
                .await?;
        }
        self.core
            .sender
            .send(ClientMessage::VoiceLeave { channel_id })
            .await?;
        drop(conn);
        // Lets the hub read voice_leave before the socket closes.
        if !self.core.lent {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let _ = self.core.cmd.send(Cmd::Leave);
        Ok(())
    }
}

#[cfg(feature = "voice-pcm")]
fn lock_enc(core: &Core) -> std::sync::MutexGuard<'_, audiopus::coder::Encoder> {
    core.encoder.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_participant_tells_the_hub_that_vouched_for_a_visitor() {
        let info: VoiceParticipantInfo = serde_json::from_value(serde_json::json!({
            "public_key": "peer", "sender_id": 2, "visiting_from": "Officina"
        }))
        .unwrap();
        assert_eq!(
            participant(&info).unwrap().visiting_from.as_deref(),
            Some("Officina")
        );
        let local: VoiceParticipantInfo =
            serde_json::from_value(serde_json::json!({ "public_key": "me", "sender_id": 1 }))
                .unwrap();
        assert_eq!(participant(&local).unwrap().visiting_from, None);
    }
}
