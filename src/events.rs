use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The `hub_event` envelope: live WebSocket push, replay, and outgoing webhooks
/// (ws-protocol.md). `event` stays a string so a type this SDK has never heard
/// of still arrives intact.
#[derive(Clone, Debug, Deserialize)]
pub struct HubEvent {
    pub seq: i64,
    pub event: String,
    pub hub_url: String,
    pub at: i64,
    #[serde(default)]
    pub payload: Value,
    #[serde(default)]
    pub actor_pubkey: Option<String>,
    #[serde(default)]
    pub target_pubkey: Option<String>,
    #[serde(default)]
    pub channel_id: Option<String>,
    #[serde(default)]
    pub replayed: bool,
    /// Outgoing webhooks only.
    #[serde(default)]
    pub webhook_id: Option<String>,
    /// Outgoing webhooks only: `payload` was cut to the size cap.
    #[serde(default)]
    pub truncated: bool,
}

/// A reaction tally on one message.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
pub struct Reaction {
    pub emoji: String,
    pub count: i64,
    /// Whether the member this socket belongs to is one of the reactors.
    pub me: bool,
}

/// The message a reply points at.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
pub struct ReplyContext {
    pub message_id: String,
    pub sender: String,
    #[serde(default)]
    pub sender_name: Option<String>,
    pub content_preview: String,
}

/// A chat message as pushed over the socket (the hub's `MessageResponse`).
/// Attachments, embeds and the other rich parts stay JSON: their shapes belong
/// to the REST types, and a program that needs them reads the value.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ChatMessage {
    pub id: String,
    pub channel_id: String,
    pub sender: String,
    #[serde(default)]
    pub sender_name: Option<String>,
    pub content: String,
    pub created_at: i64,
    #[serde(default)]
    pub edited_at: Option<i64>,
    /// Set on ephemeral replies: only that member should see the message.
    #[serde(default)]
    pub visible_to_pubkey: Option<String>,
    #[serde(default)]
    pub attachments: Vec<Value>,
    #[serde(default)]
    pub reactions: Vec<Reaction>,
    #[serde(default)]
    pub reply_to: Option<ReplyContext>,
    /// Direct replies to this message; 0 for replies themselves.
    #[serde(default)]
    pub reply_count: i64,
    #[serde(default)]
    pub embeds: Option<Vec<Value>>,
    #[serde(default)]
    pub game: Option<Value>,
    #[serde(default)]
    pub components: Option<Vec<Value>>,
    #[serde(default)]
    pub masquerade: Option<Value>,
    #[serde(default)]
    pub sticker: Option<Value>,
    /// The poll this message is the card of.
    #[serde(default)]
    pub poll_id: Option<String>,
}

/// One voice participant as the hub lists them.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
pub struct VoiceParticipantInfo {
    pub public_key: String,
    /// The device this participant joined with: voice keys are wrapped to its
    /// key. Absent for a keyless join (nothing is wrapped to it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_record: Option<wavvon_identity::DeviceKeyRecord>,
    /// The control chain presented with `device_record`; peers check the
    /// record against it and their pin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_chain: Option<Vec<wavvon_identity::ControlRecord>>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub sender_id: Option<u16>,
    /// Alliance-voice visitor: the vouching hub's name. Hub-asserted, never a
    /// local member.
    #[serde(default)]
    pub visiting_from: Option<String>,
    #[serde(default)]
    pub muted: bool,
    #[serde(default)]
    pub deafened: bool,
    /// Whether their camera is on; `None` from a hub that does not say.
    #[serde(default)]
    pub camera: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
pub struct VoiceRosterEntry {
    pub sender_id: u16,
    pub public_key: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_record: Option<wavvon_identity::DeviceKeyRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_chain: Option<Vec<wavvon_identity::ControlRecord>>,
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
pub struct AttenuationConfig {
    pub model: String,
    pub max_radius: f64,
    pub ref_dist: f64,
    pub rolloff: f64,
}

/// One zone in a `voice_zone_state` snapshot.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
pub struct VoiceZoneSnapshot {
    pub zone_id: String,
    pub name: String,
    pub coordinate_system: String,
    pub attenuation: AttenuationConfig,
    /// Public key to position.
    pub positions: HashMap<String, Vec<f64>>,
}

/// One active stream in a `hub_streams` snapshot.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
pub struct HubStreamInfo {
    pub channel_id: String,
    pub stream_id: String,
    pub sharer_pubkey: String,
    pub kind: String,
    pub mime: String,
    pub has_audio: bool,
}

/// One server-to-client WebSocket frame: every variant of the hub's
/// `WsServerMessage` plus the frames it builds as plain JSON (`hello`,
/// `hub_event`, `replay_complete`, `replay_unavailable`). A frame of a type
/// this SDK has never heard of, or a known type whose fields do not fit,
/// arrives as [`Event::Unknown`] with the raw JSON: nothing is dropped.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "type")]
pub enum Event {
    #[serde(rename = "hello")]
    Hello { live_seq: i64 },
    /// Generic error toast. `context` is a short machine-readable hint such as
    /// `voice_join`.
    #[serde(rename = "error")]
    Error { context: String, message: String },
    /// Echo of a `ping`: `nonce` comes back untouched.
    #[serde(rename = "pong")]
    Pong {
        nonce: i64,
        /// Absent until the sender is in voice with a counter span: absent is
        /// "no number", never 0.
        #[serde(default)]
        outbound_loss_pct: Option<f32>,
    },
    /// What this connection may read or join changed: refetch the channel list.
    #[serde(rename = "access_changed")]
    AccessChanged,
    #[serde(rename = "message")]
    Message {
        channel_id: String,
        message: ChatMessage,
    },
    #[serde(rename = "message_edited")]
    MessageEdited {
        channel_id: String,
        message: ChatMessage,
    },
    #[serde(rename = "message_deleted")]
    MessageDeleted {
        channel_id: String,
        message_id: String,
    },
    #[serde(rename = "message_pinned")]
    MessagePinned {
        channel_id: String,
        message_id: String,
    },
    #[serde(rename = "message_unpinned")]
    MessageUnpinned {
        channel_id: String,
        message_id: String,
    },
    #[serde(rename = "reactions_updated")]
    ReactionsUpdated {
        channel_id: String,
        message_id: String,
        reactions: Vec<Reaction>,
    },
    #[serde(rename = "typing")]
    Typing {
        channel_id: String,
        public_key: String,
        #[serde(default)]
        display_name: Option<String>,
        typing: bool,
    },
    /// A DM arrived. For an encrypted one `content` is the placeholder
    /// `[encrypted]`: fetch and decrypt with [`Dms::poll`](crate::Dms::poll).
    #[serde(rename = "dm")]
    Dm {
        conversation_id: String,
        /// `None` from a hub before 0.13.
        #[serde(default)]
        message_id: Option<String>,
        sender: String,
        #[serde(default)]
        sender_name: Option<String>,
        content: String,
        timestamp: i64,
    },
    /// No home hub of the recipient took a DM of yours, after about 35 minutes
    /// of tries.
    #[serde(rename = "dm_delivery_failed")]
    DmDeliveryFailed {
        conversation_id: String,
        message_id: String,
    },
    #[serde(rename = "dm_typing")]
    DmTyping {
        conversation_id: String,
        sender: String,
        #[serde(default)]
        sender_name: Option<String>,
        typing: bool,
    },
    /// A device of an identity was added, retired or detached: its list is
    /// fetched again ([`Devices::handle_event`](crate::Devices::handle_event)).
    /// `master` is the identity id (the hub keeps the old field name).
    #[serde(rename = "dm_devices_changed")]
    DmDevicesChanged { master: String },
    /// The identity's control chain moved (a transfer, a recovery or a new
    /// controller): re-read it from the home hubs
    /// ([`refresh_control`](crate::refresh_control)). Sent to the identity's
    /// own sessions.
    #[serde(rename = "identity_control_changed")]
    IdentityControlChanged { identity_id: String, sequence: u64 },
    /// A recovery request exists for this identity: the master shows Cancel, a
    /// linked device shows the request and who can cancel it.
    #[serde(rename = "identity_recovery_requested")]
    IdentityRecoveryRequested {
        identity_id: String,
        request_id: String,
        request_hash: String,
        running_hub: String,
        device_label: String,
        opened_at: u64,
        #[serde(default)]
        wait_ends_at: Option<u64>,
    },
    /// A recovery names this hub's admin as a guardian and waits for a
    /// decision; sent to every member holding `identity.recovery.approve`.
    /// A hint: the queue is [`list_admin_recovery_requests`](crate::recovery::list_admin_recovery_requests).
    #[serde(rename = "recovery_admin_decision_needed")]
    RecoveryAdminDecisionNeeded {
        identity_id: String,
        request_id: String,
        request_hash: String,
        factor_id: String,
        device_label: String,
        opened_at: u64,
    },
    /// This member is a recovery guardian of `identity_id` and a request needs
    /// their approval. A hint: fetch the request from the running hub first
    /// ([`approve_as_friend`](crate::recovery::approve_as_friend)).
    #[serde(rename = "recovery_approval_requested")]
    RecoveryApprovalRequested {
        friend_id: String,
        identity_id: String,
        request_id: String,
        request_hash: String,
        factor_id: String,
        salt: String,
        running_hub_url: String,
        device_label: String,
        opened_at: u64,
    },
    #[serde(rename = "dm_member_changed")]
    DmMemberChanged {
        conversation_id: String,
        #[serde(default)]
        added: Vec<String>,
        #[serde(default)]
        removed: Vec<String>,
    },
    /// Who can read the channel, or how they look, changed.
    #[serde(rename = "channel_members_changed")]
    ChannelMembersChanged { channel_id: String },
    /// Events of an ally's channel were missed: read it again.
    #[serde(rename = "channel_resync")]
    ChannelResync { channel_id: String },
    /// A forum post or reply; `event` carries the typed payload as JSON.
    #[serde(rename = "forum_event")]
    ForumEvent { channel_id: String, event: Value },
    /// The card message stays, with no poll to show.
    #[serde(rename = "poll_deleted")]
    PollDeleted { channel_id: String, poll_id: String },
    #[serde(rename = "poll_vote_updated")]
    PollVoteUpdated {
        channel_id: String,
        poll_id: String,
        totals: HashMap<String, i64>,
    },
    #[serde(rename = "soundboard_played")]
    SoundboardPlayed {
        channel_id: String,
        clip_id: String,
        clip_name: String,
        #[serde(default)]
        emoji: Option<String>,
        public_key: String,
    },
    #[serde(rename = "member_online")]
    MemberOnline { public_key: String },
    #[serde(rename = "member_offline")]
    MemberOffline {
        public_key: String,
        /// No longer a member: they left, or were kicked or banned.
        #[serde(default)]
        left: bool,
    },
    #[serde(rename = "member_updated")]
    MemberUpdated {
        public_key: String,
        #[serde(default)]
        display_name: Option<String>,
        #[serde(default)]
        avatar: Option<String>,
        #[serde(default)]
        name_color: Option<String>,
        /// The worn crest: `None` from a hub that does not send it (leave
        /// the crest as it was), `Some(None)` when the member took it off.
        #[serde(default, with = "crate::double_option")]
        crest: Option<Option<Box<crate::generated::types::WornCrest>>>,
    },
    /// `status` is `None` for plain online.
    #[serde(rename = "member_status")]
    MemberStatus {
        public_key: String,
        #[serde(default)]
        status: Option<String>,
        #[serde(default)]
        custom: Option<String>,
    },
    /// The channel list changed: refetch it.
    #[serde(rename = "channels_updated")]
    ChannelsUpdated,
    /// Hub branding or settings changed: refetch `/info`.
    #[serde(rename = "hub_updated")]
    HubUpdated,
    #[serde(rename = "roles_updated")]
    RolesUpdated,
    /// The hub dropped `count` messages for this connection: refetch what you
    /// care about.
    #[serde(rename = "lagged")]
    Lagged { count: u64 },
    #[serde(rename = "recovery_attestation_requested")]
    RecoveryAttestationRequested { request_id: String },
    #[serde(rename = "webhook_disabled")]
    WebhookDisabled {
        webhook_id: String,
        reason: String,
        #[serde(default)]
        last_error: Option<String>,
    },
    #[serde(rename = "voice_joined")]
    VoiceJoined {
        channel_id: String,
        sender_id: u16,
        participants: Vec<VoiceParticipantInfo>,
        voice_token: String,
        /// Absent on a hub without `voice.talk`: do not read that as "muted".
        #[serde(default)]
        may_speak: Option<bool>,
    },
    #[serde(rename = "voice_participant_joined")]
    VoiceParticipantJoined {
        channel_id: String,
        participant: VoiceParticipantInfo,
    },
    #[serde(rename = "voice_participant_left")]
    VoiceParticipantLeft {
        channel_id: String,
        public_key: String,
    },
    #[serde(rename = "voice_participant_speaking")]
    VoiceParticipantSpeaking {
        channel_id: String,
        public_key: String,
        speaking: bool,
    },
    #[serde(rename = "voice_participant_self_state")]
    VoiceParticipantSelfState {
        channel_id: String,
        public_key: String,
        muted: bool,
        deafened: bool,
        /// Whether their camera is on; `None` from a hub that does not say.
        #[serde(default)]
        camera: Option<bool>,
    },
    #[serde(rename = "voice_roster_update")]
    VoiceRosterUpdate {
        channel_id: String,
        participants: Vec<VoiceRosterEntry>,
    },
    #[serde(rename = "voice_hands")]
    VoiceHands {
        channel_id: String,
        public_keys: Vec<String>,
    },
    #[serde(rename = "voice_pins")]
    VoicePins {
        channel_id: String,
        public_keys: Vec<String>,
    },
    #[serde(rename = "voice_talk_granted")]
    VoiceTalkGranted {
        channel_id: String,
        public_key: String,
    },
    /// A moderator removed this member from the room.
    #[serde(rename = "voice_kicked")]
    VoiceKicked { channel_id: String },
    #[serde(rename = "voice_rtc_answer")]
    VoiceRtcAnswer { sdp: String },
    #[serde(rename = "voice_key_received")]
    VoiceKeyReceived {
        channel_id: String,
        from_sender_id: u16,
        from_pubkey: String,
        /// The device that wrapped it.
        #[serde(default)]
        sender_device_id: String,
        /// The device it is wrapped to: anything but this one's is not ours.
        #[serde(default)]
        recipient_device_id: String,
        ciphertext_hex: String,
        nonce_hex: String,
    },
    #[serde(rename = "voice_key_request")]
    VoiceKeyRequest {
        channel_id: String,
        new_sender_id: u16,
        new_pubkey: String,
        /// The device the newcomer joined with.
        #[serde(default)]
        new_device_id: Option<String>,
    },
    /// A moderator or the AFK sweep (`auto`) asks this member to move; the hub
    /// moves no one.
    #[serde(rename = "voice_move")]
    VoiceMove {
        target_channel_id: String,
        target_channel_name: String,
        #[serde(default)]
        source_channel_id: Option<String>,
        #[serde(default)]
        event_id: Option<String>,
        auto: bool,
    },
    #[serde(rename = "voice_whisper_started")]
    VoiceWhisperStarted { sender_pubkey: String },
    #[serde(rename = "voice_whisper_stopped")]
    VoiceWhisperStopped { sender_pubkey: String },
    #[serde(rename = "voice_zone_created")]
    VoiceZoneCreated {
        channel_id: String,
        zone_id: String,
        name: String,
        coordinate_system: String,
        attenuation: AttenuationConfig,
    },
    #[serde(rename = "voice_zone_destroyed")]
    VoiceZoneDestroyed { channel_id: String, zone_id: String },
    #[serde(rename = "voice_position_updated")]
    VoicePositionUpdated {
        channel_id: String,
        zone_id: String,
        pubkey: String,
        position: Vec<f64>,
    },
    #[serde(rename = "voice_zone_state")]
    VoiceZoneState {
        channel_id: String,
        zones: Vec<VoiceZoneSnapshot>,
    },
    #[serde(rename = "video_participant_enabled")]
    VideoParticipantEnabled { channel_id: String, pubkey: String },
    #[serde(rename = "video_participant_disabled")]
    VideoParticipantDisabled { channel_id: String, pubkey: String },
    #[serde(rename = "video_participants")]
    VideoParticipants {
        channel_id: String,
        pubkeys: Vec<String>,
    },
    /// Someone opened (or closed) this program's camera.
    #[serde(rename = "video_request_in")]
    VideoRequestIn {
        channel_id: String,
        from_pubkey: String,
        to_pubkey: String,
        watch: bool,
    },
    #[serde(rename = "video_offer_in")]
    VideoOfferIn {
        channel_id: String,
        from_pubkey: String,
        to_pubkey: String,
        sdp: String,
    },
    #[serde(rename = "video_answer_in")]
    VideoAnswerIn {
        channel_id: String,
        from_pubkey: String,
        to_pubkey: String,
        sdp: String,
    },
    #[serde(rename = "video_ice_in")]
    VideoIceIn {
        channel_id: String,
        from_pubkey: String,
        to_pubkey: String,
        candidate: String,
    },
    #[serde(rename = "screen_share_started")]
    ScreenShareStarted {
        channel_id: String,
        stream_id: String,
        sharer_pubkey: String,
        kind: String,
        mime: String,
        has_audio: bool,
    },
    #[serde(rename = "screen_share_stopped")]
    ScreenShareStopped {
        channel_id: String,
        stream_id: String,
        sharer_pubkey: String,
    },
    #[serde(rename = "hub_streams")]
    HubStreams { streams: Vec<HubStreamInfo> },
    #[serde(rename = "stream_publish_answer")]
    StreamPublishAnswer { stream_id: String, sdp: String },
    #[serde(rename = "stream_view_answer")]
    StreamViewAnswer { stream_id: String, sdp: String },
    /// A stream offer the hub refused or could not answer; nothing opened.
    #[serde(rename = "stream_rtc_error")]
    StreamRtcError { stream_id: String, message: String },
    #[serde(rename = "hub_event")]
    Hub(HubEvent),
    #[serde(rename = "replay_complete")]
    ReplayComplete { replayed: i64, live_from_seq: i64 },
    /// `resume` asked for a sequence older than the hub's 72-hour retention:
    /// events were lost and the program must decide what that means.
    #[serde(rename = "replay_unavailable")]
    ReplayUnavailable { earliest_seq: i64, earliest_at: i64 },
    #[serde(rename = "app_launch")]
    AppLaunch {
        app_id: String,
        title: String,
        description: String,
        channel_id: String,
    },
    #[serde(rename = "app_open")]
    AppOpen {
        app_id: String,
        channel_id: String,
        mini_app_url: String,
        session_token: String,
        #[serde(default)]
        requires_camera: bool,
    },
    #[serde(rename = "app_close")]
    AppClose { app_id: String, channel_id: String },
    /// A player's mini-app session talking to this program (`from_pubkey` set).
    #[serde(rename = "mini_app_message")]
    MiniAppMessage(MiniAppMessage),
    /// A frame this SDK does not model, a known type whose fields drifted, a
    /// binary frame (`kind` is `"binary"`, `raw` its bytes as an array) or text
    /// that is not JSON (`kind` is empty, `raw` the text).
    #[serde(skip)]
    Unknown { kind: String, raw: Value },
}

#[derive(Clone, Debug, Deserialize)]
pub struct MiniAppMessage {
    pub app_id: String,
    pub channel_id: String,
    /// Opaque JSON-encoded string; the hub never reads it.
    pub payload: String,
    #[serde(default)]
    pub from_pubkey: Option<String>,
}

impl MiniAppMessage {
    pub fn payload_json<T: serde::de::DeserializeOwned>(&self) -> serde_json::Result<T> {
        serde_json::from_str(&self.payload)
    }
}

impl Event {
    /// Decodes one JSON frame. A known `type` whose fields do not fit is
    /// `Unknown` too, so a hub that drifts is visible rather than skipped.
    pub fn from_value(raw: Value) -> Event {
        match Event::deserialize(&raw) {
            Ok(event) => event,
            Err(_) => Event::Unknown {
                kind: raw
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                raw,
            },
        }
    }

    /// Decodes a text frame; text that is not JSON is `Unknown` with an empty `kind`.
    pub fn from_text(text: &str) -> Event {
        match serde_json::from_str(text) {
            Ok(raw) => Event::from_value(raw),
            Err(_) => Event::Unknown {
                kind: String::new(),
                raw: Value::String(text.to_string()),
            },
        }
    }

    /// A binary frame: the hub sends none on `/ws`, so it is surfaced rather
    /// than dropped.
    pub fn from_binary(bytes: &[u8]) -> Event {
        Event::Unknown {
            kind: "binary".into(),
            raw: Value::Array(bytes.iter().map(|b| Value::from(*b)).collect()),
        }
    }
}

/// One wrapped voice sender key for one recipient (`voice_key_offer`).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct VoiceKeyBundle {
    pub recipient_pubkey: String,
    pub recipient_device_id: String,
    pub ciphertext_hex: String,
    pub nonce_hex: String,
}

/// One whisper target.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct WhisperTarget {
    /// `user`, `channel` or `role`.
    #[serde(rename = "type")]
    pub kind: String,
    pub id: String,
}

/// What a client may send on its socket: every variant of the hub's
/// `WsClientMessage`. For a type newer than this enum use
/// [`EventSender::send_raw`](crate::EventSender::send_raw).
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "type")]
pub enum ClientMessage {
    #[serde(rename = "subscribe")]
    Subscribe { channel_id: String },
    #[serde(rename = "unsubscribe")]
    Unsubscribe { channel_id: String },
    #[serde(rename = "typing")]
    Typing { channel_id: String, typing: bool },
    #[serde(rename = "dm_typing")]
    DmTyping {
        conversation_id: String,
        typing: bool,
    },
    /// `online` clears it; `invisible` reads as offline to everyone else.
    #[serde(rename = "set_status")]
    SetStatus {
        status: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        custom: Option<String>,
    },
    /// Round-trip probe; the hub echoes `nonce` in a `pong`.
    #[serde(rename = "ping")]
    Ping { nonce: i64 },
    #[serde(rename = "resume")]
    Resume { since_seq: i64 },
    #[serde(rename = "component_interaction")]
    ComponentInteraction {
        message_id: String,
        custom_id: String,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        values: Vec<String>,
    },
    #[serde(rename = "app_announce")]
    AppAnnounce {
        title: String,
        description: String,
        channel_id: String,
    },
    #[serde(rename = "app_join")]
    AppJoin { app_id: String, channel_id: String },
    #[serde(rename = "app_dismiss")]
    AppDismiss { channel_id: String },
    #[serde(rename = "mini_app_message")]
    MiniAppMessage {
        app_id: String,
        channel_id: String,
        payload: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        to_pubkey: Option<String>,
    },
    #[serde(rename = "voice_join")]
    VoiceJoin {
        channel_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        device_record: Option<wavvon_identity::DeviceKeyRecord>,
        /// The control chain the record verifies under.
        #[serde(skip_serializing_if = "Option::is_none")]
        device_chain: Option<Vec<wavvon_identity::ControlRecord>>,
    },
    #[serde(rename = "voice_leave")]
    VoiceLeave { channel_id: String },
    #[serde(rename = "voice_watch")]
    VoiceWatch { channel_id: String },
    #[serde(rename = "voice_unwatch")]
    VoiceUnwatch,
    /// Binds the WebRTC voice transport with the token from `voice_joined`.
    #[serde(rename = "voice_rtc_offer")]
    VoiceRtcOffer { token: String, sdp: String },
    #[serde(rename = "voice_speaking")]
    VoiceSpeaking { channel_id: String, speaking: bool },
    #[serde(rename = "voice_self_state")]
    VoiceSelfState {
        channel_id: String,
        muted: bool,
        deafened: bool,
    },
    #[serde(rename = "voice_key_offer")]
    VoiceKeyOffer {
        channel_id: String,
        bundles: Vec<VoiceKeyBundle>,
    },
    #[serde(rename = "voice_whisper_start")]
    VoiceWhisperStart { targets: Vec<WhisperTarget> },
    #[serde(rename = "voice_whisper_stop")]
    VoiceWhisperStop,
    #[serde(rename = "voice_whisper_optout")]
    VoiceWhisperOptout { enabled: bool },
    #[serde(rename = "voice_move")]
    VoiceMove {
        target_pubkey: String,
        target_channel_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        event_id: Option<String>,
    },
    #[serde(rename = "voice_position_update")]
    VoicePositionUpdate { zone_id: String, position: Vec<f64> },
    #[serde(rename = "voice_zone_create")]
    VoiceZoneCreate {
        zone_id: String,
        name: String,
        coordinate_system: String,
        attenuation: Value,
        auth_mode: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
    },
    #[serde(rename = "voice_zone_destroy")]
    VoiceZoneDestroy { zone_id: String },
    #[serde(rename = "video_enable")]
    VideoEnable { channel_id: String },
    #[serde(rename = "video_disable")]
    VideoDisable { channel_id: String },
    #[serde(rename = "video_request")]
    VideoRequest {
        channel_id: String,
        to_pubkey: String,
        watch: bool,
    },
    #[serde(rename = "video_offer")]
    VideoOffer {
        channel_id: String,
        to_pubkey: String,
        sdp: String,
    },
    #[serde(rename = "video_answer")]
    VideoAnswer {
        channel_id: String,
        to_pubkey: String,
        sdp: String,
    },
    #[serde(rename = "video_ice")]
    VideoIce {
        channel_id: String,
        to_pubkey: String,
        candidate: String,
    },
    #[serde(rename = "screen_share_start")]
    ScreenShareStart {
        channel_id: String,
        stream_id: String,
        kind: String,
        mime: String,
        has_audio: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        width: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        height: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        fps: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        kbps: Option<u32>,
        /// `room`: only the voice room sees it; anything else, the whole hub.
        #[serde(skip_serializing_if = "Option::is_none")]
        audience: Option<String>,
    },
    #[serde(rename = "screen_share_stop")]
    ScreenShareStop {
        channel_id: String,
        stream_id: String,
    },
    #[serde(rename = "stream_list")]
    StreamList,
    #[serde(rename = "stream_publish_offer")]
    StreamPublishOffer { stream_id: String, sdp: String },
    #[serde(rename = "stream_view_offer")]
    StreamViewOffer { stream_id: String, sdp: String },
    #[serde(rename = "stream_view_close")]
    StreamViewClose { stream_id: String },
}
