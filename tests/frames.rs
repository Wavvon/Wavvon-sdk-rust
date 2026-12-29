//! One fixture per frame, shaped as the hub serialises it (`WsServerMessage`
//! in crates/hub/src/routes/chat_models.rs, plus the frames built as plain
//! JSON), and the client messages as the hub's `WsClientMessage` reads them.

use serde_json::{json, Value};
use wavvon_sdk::events::{ClientMessage, Event, WhisperTarget};

const PK: &str = "aa11";
const CH: &str = "chan-1";

fn message() -> Value {
    json!({
        "id": "m1", "channel_id": CH, "sender": PK, "sender_name": "Ann",
        "content": "hi", "created_at": 10, "edited_at": null,
        "attachments": [], "reactions": [{"emoji": "x", "count": 2, "me": true}],
        "reply_to": {"message_id": "m0", "sender": PK, "sender_name": null, "content_preview": "yo"},
        "reply_count": 0
    })
}

fn participant() -> Value {
    json!({"public_key": PK, "display_name": "Ann", "sender_id": 3, "muted": false, "deafened": false})
}

fn attenuation() -> Value {
    json!({"model": "linear", "max_radius": 200.0, "ref_dist": 20.0, "rolloff": 1.0})
}

/// (frame, expected variant name)
fn fixtures() -> Vec<(Value, &'static str)> {
    vec![
        (json!({"type":"hello","live_seq":9}), "Hello"),
        (
            json!({"type":"error","context":"voice_join","message":"no"}),
            "Error",
        ),
        (json!({"type":"pong","nonce":1700000000000_i64}), "Pong"),
        (
            json!({"type":"pong","nonce":5,"outbound_loss_pct":1.5}),
            "Pong",
        ),
        (json!({"type":"access_changed"}), "AccessChanged"),
        (
            json!({"type":"message","channel_id":CH,"message":message()}),
            "Message",
        ),
        (
            json!({"type":"message_edited","channel_id":CH,"message":message()}),
            "MessageEdited",
        ),
        (
            json!({"type":"message_deleted","channel_id":CH,"message_id":"m1"}),
            "MessageDeleted",
        ),
        (
            json!({"type":"message_pinned","channel_id":CH,"message_id":"m1"}),
            "MessagePinned",
        ),
        (
            json!({"type":"message_unpinned","channel_id":CH,"message_id":"m1"}),
            "MessageUnpinned",
        ),
        (
            json!({"type":"reactions_updated","channel_id":CH,"message_id":"m1","reactions":[{"emoji":"x","count":1,"me":false}]}),
            "ReactionsUpdated",
        ),
        (
            json!({"type":"typing","channel_id":CH,"public_key":PK,"display_name":null,"typing":true}),
            "Typing",
        ),
        (
            json!({"type":"dm","conversation_id":"c","message_id":"m","sender":PK,"sender_name":null,"content":"[encrypted]","timestamp":4}),
            "Dm",
        ),
        (
            json!({"type":"dm_delivery_failed","conversation_id":"c","message_id":"m"}),
            "DmDeliveryFailed",
        ),
        (
            json!({"type":"dm_typing","conversation_id":"c","sender":PK,"sender_name":"Ann","typing":false}),
            "DmTyping",
        ),
        (
            json!({"type":"dm_member_changed","conversation_id":"c","added":[PK],"removed":[]}),
            "DmMemberChanged",
        ),
        (
            json!({"type":"channel_members_changed","channel_id":CH}),
            "ChannelMembersChanged",
        ),
        (
            json!({"type":"channel_resync","channel_id":CH}),
            "ChannelResync",
        ),
        (
            json!({"type":"forum_event","channel_id":CH,"event":{"type":"post_created","post_id":"p"}}),
            "ForumEvent",
        ),
        (
            json!({"type":"poll_deleted","channel_id":CH,"poll_id":"p"}),
            "PollDeleted",
        ),
        (
            json!({"type":"poll_vote_updated","channel_id":CH,"poll_id":"p","totals":{"a":2,"b":0}}),
            "PollVoteUpdated",
        ),
        (
            json!({"type":"soundboard_played","channel_id":CH,"clip_id":"c","clip_name":"n","emoji":null,"public_key":PK}),
            "SoundboardPlayed",
        ),
        (
            json!({"type":"member_online","public_key":PK}),
            "MemberOnline",
        ),
        (
            json!({"type":"member_offline","public_key":PK}),
            "MemberOffline",
        ),
        (
            json!({"type":"member_updated","public_key":PK,"display_name":"A","avatar":null,"name_color":null}),
            "MemberUpdated",
        ),
        (
            json!({"type":"member_status","public_key":PK,"status":"away","custom":null}),
            "MemberStatus",
        ),
        (json!({"type":"channels_updated"}), "ChannelsUpdated"),
        (json!({"type":"hub_updated"}), "HubUpdated"),
        (json!({"type":"roles_updated"}), "RolesUpdated"),
        (json!({"type":"lagged","count":12}), "Lagged"),
        (
            json!({"type":"recovery_attestation_requested","request_id":"r"}),
            "RecoveryAttestationRequested",
        ),
        (
            json!({"type":"webhook_disabled","webhook_id":"w","reason":"failures"}),
            "WebhookDisabled",
        ),
        (
            json!({"type":"voice_joined","channel_id":CH,"sender_id":3,"participants":[participant()],"voice_token":"t","may_speak":true}),
            "VoiceJoined",
        ),
        (
            json!({"type":"voice_participant_joined","channel_id":CH,"participant":participant()}),
            "VoiceParticipantJoined",
        ),
        (
            json!({"type":"voice_participant_left","channel_id":CH,"public_key":PK}),
            "VoiceParticipantLeft",
        ),
        (
            json!({"type":"voice_participant_speaking","channel_id":CH,"public_key":PK,"speaking":true}),
            "VoiceParticipantSpeaking",
        ),
        (
            json!({"type":"voice_participant_self_state","channel_id":CH,"public_key":PK,"muted":true,"deafened":false}),
            "VoiceParticipantSelfState",
        ),
        (
            json!({"type":"voice_roster_update","channel_id":CH,"participants":[{"sender_id":3,"public_key":PK}]}),
            "VoiceRosterUpdate",
        ),
        (
            json!({"type":"voice_hands","channel_id":CH,"public_keys":[PK]}),
            "VoiceHands",
        ),
        (
            json!({"type":"voice_pins","channel_id":CH,"public_keys":[PK]}),
            "VoicePins",
        ),
        (
            json!({"type":"voice_talk_granted","channel_id":CH,"public_key":PK}),
            "VoiceTalkGranted",
        ),
        (
            json!({"type":"voice_kicked","channel_id":CH}),
            "VoiceKicked",
        ),
        (
            json!({"type":"voice_rtc_answer","sdp":"v=0"}),
            "VoiceRtcAnswer",
        ),
        (
            json!({"type":"voice_key_received","channel_id":CH,"from_sender_id":2,"from_pubkey":PK,"sender_device_id":"aa","recipient_device_id":"bb","ciphertext_hex":"00","nonce_hex":"11"}),
            "VoiceKeyReceived",
        ),
        (
            json!({"type":"voice_key_request","channel_id":CH,"new_sender_id":4,"new_pubkey":PK,"new_device_id":"aa"}),
            "VoiceKeyRequest",
        ),
        (
            json!({"type":"dm_devices_changed","master":PK}),
            "DmDevicesChanged",
        ),
        (
            json!({"type":"identity_control_changed","identity_id":PK,"sequence":2}),
            "IdentityControlChanged",
        ),
        (
            json!({"type":"identity_recovery_requested","identity_id":PK,"request_id":"r","request_hash":"aa","running_hub":"https://h","device_label":"phone","opened_at":1,"wait_ends_at":99}),
            "IdentityRecoveryRequested",
        ),
        (
            json!({"type":"recovery_approval_requested","friend_id":PK,"identity_id":PK,"request_id":"r","request_hash":"aa","factor_id":"f","salt":"bb","running_hub_url":"https://h","device_label":"phone","opened_at":1}),
            "RecoveryApprovalRequested",
        ),
        (
            json!({"type":"recovery_admin_decision_needed","identity_id":PK,"request_id":"r","request_hash":"aa","factor_id":"admin-1","device_label":"phone","opened_at":1}),
            "RecoveryAdminDecisionNeeded",
        ),
        (
            json!({"type":"voice_move","target_channel_id":"t","target_channel_name":"Lounge","source_channel_id":null,"event_id":null,"auto":false}),
            "VoiceMove",
        ),
        (
            json!({"type":"voice_whisper_started","sender_pubkey":PK}),
            "VoiceWhisperStarted",
        ),
        (
            json!({"type":"voice_whisper_stopped","sender_pubkey":PK}),
            "VoiceWhisperStopped",
        ),
        (
            json!({"type":"voice_zone_created","channel_id":CH,"zone_id":"z","name":"n","coordinate_system":"2d","attenuation":attenuation()}),
            "VoiceZoneCreated",
        ),
        (
            json!({"type":"voice_zone_destroyed","channel_id":CH,"zone_id":"z"}),
            "VoiceZoneDestroyed",
        ),
        (
            json!({"type":"voice_position_updated","channel_id":CH,"zone_id":"z","pubkey":PK,"position":[1.0,2.0]}),
            "VoicePositionUpdated",
        ),
        (
            json!({"type":"voice_zone_state","channel_id":CH,"zones":[{"zone_id":"z","name":"n","coordinate_system":"2d","attenuation":attenuation(),"positions":{PK:[1.0,2.0]}}]}),
            "VoiceZoneState",
        ),
        (
            json!({"type":"video_participant_enabled","channel_id":CH,"pubkey":PK}),
            "VideoParticipantEnabled",
        ),
        (
            json!({"type":"video_participant_disabled","channel_id":CH,"pubkey":PK}),
            "VideoParticipantDisabled",
        ),
        (
            json!({"type":"video_participants","channel_id":CH,"pubkeys":[PK]}),
            "VideoParticipants",
        ),
        (
            json!({"type":"video_request_in","channel_id":CH,"from_pubkey":PK,"to_pubkey":"b","watch":true}),
            "VideoRequestIn",
        ),
        (
            json!({"type":"video_offer_in","channel_id":CH,"from_pubkey":PK,"to_pubkey":"b","sdp":"s"}),
            "VideoOfferIn",
        ),
        (
            json!({"type":"video_answer_in","channel_id":CH,"from_pubkey":PK,"to_pubkey":"b","sdp":"s"}),
            "VideoAnswerIn",
        ),
        (
            json!({"type":"video_ice_in","channel_id":CH,"from_pubkey":PK,"to_pubkey":"b","candidate":"c"}),
            "VideoIceIn",
        ),
        (
            json!({"type":"screen_share_started","channel_id":CH,"stream_id":"s","sharer_pubkey":PK,"kind":"screen","mime":"video/vp8","has_audio":true}),
            "ScreenShareStarted",
        ),
        (
            json!({"type":"screen_share_stopped","channel_id":CH,"stream_id":"s","sharer_pubkey":PK}),
            "ScreenShareStopped",
        ),
        (
            json!({"type":"hub_streams","streams":[{"channel_id":CH,"stream_id":"s","sharer_pubkey":PK,"kind":"screen","mime":"video/vp8","has_audio":false}]}),
            "HubStreams",
        ),
        (
            json!({"type":"stream_publish_answer","stream_id":"s","sdp":"v=0"}),
            "StreamPublishAnswer",
        ),
        (
            json!({"type":"stream_view_answer","stream_id":"s","sdp":"v=0"}),
            "StreamViewAnswer",
        ),
        (
            json!({"type":"stream_rtc_error","stream_id":"s","message":"no"}),
            "StreamRtcError",
        ),
        (
            json!({"type":"hub_event","seq":4,"event":"member.joined","hub_url":"h","at":1,"payload":{"a":1},"actor_pubkey":PK,"replayed":true}),
            "Hub",
        ),
        (
            json!({"type":"replay_complete","replayed":3,"live_from_seq":7}),
            "ReplayComplete",
        ),
        (
            json!({"type":"replay_unavailable","earliest_seq":5,"earliest_at":2}),
            "ReplayUnavailable",
        ),
        (
            json!({"type":"app_launch","app_id":"a","title":"t","description":"d","channel_id":CH}),
            "AppLaunch",
        ),
        (
            json!({"type":"app_open","app_id":"a","channel_id":CH,"mini_app_url":"u","session_token":"t","requires_camera":false}),
            "AppOpen",
        ),
        (
            json!({"type":"app_close","app_id":"a","channel_id":CH}),
            "AppClose",
        ),
        (
            json!({"type":"mini_app_message","app_id":"a","channel_id":CH,"payload":"{}","from_pubkey":PK}),
            "MiniAppMessage",
        ),
    ]
}

#[test]
fn every_frame_decodes_to_its_own_variant() {
    let all = fixtures();
    assert!(all.len() >= 70, "one fixture per frame type");
    let mut types = std::collections::BTreeSet::new();
    for (frame, variant) in all {
        types.insert(frame["type"].as_str().unwrap().to_string());
        let ev = Event::from_value(frame.clone());
        let dbg = format!("{ev:?}");
        assert!(
            dbg.starts_with(&format!("{variant} "))
                || dbg.starts_with(&format!("{variant}("))
                || dbg == variant,
            "{frame} decoded as {dbg}, wanted {variant}"
        );
    }
    assert_eq!(types.len(), 76);
}

#[test]
fn optional_fields_may_be_absent_or_null() {
    let ev = Event::from_value(json!({"type":"pong","nonce":5}));
    assert!(matches!(
        ev,
        Event::Pong {
            outbound_loss_pct: None,
            ..
        }
    ));
    let ev = Event::from_value(json!({"type":"pong","nonce":5,"outbound_loss_pct":2.5}));
    assert!(matches!(ev, Event::Pong { outbound_loss_pct: Some(p), .. } if p == 2.5));
    let ev = Event::from_value(
        json!({"type":"voice_joined","channel_id":CH,"sender_id":1,"participants":[],"voice_token":"t"}),
    );
    assert!(
        matches!(
            ev,
            Event::VoiceJoined {
                may_speak: None,
                ..
            }
        ),
        "absent is not muted"
    );
    let ev = Event::from_value(
        json!({"type":"webhook_disabled","webhook_id":"w","reason":"r","last_error":"boom"}),
    );
    assert!(matches!(ev, Event::WebhookDisabled { last_error: Some(e), .. } if e == "boom"));
}

#[test]
fn member_updated_tells_a_crest_taken_off_from_a_hub_that_never_sends_one() {
    let base = json!({"type":"member_updated","public_key":PK,"display_name":"A","avatar":null});
    let ev = Event::from_value(base.clone());
    assert!(matches!(ev, Event::MemberUpdated { crest: None, .. }));
    let mut off = base.clone();
    off["crest"] = Value::Null;
    assert!(matches!(
        Event::from_value(off),
        Event::MemberUpdated {
            crest: Some(None),
            ..
        }
    ));
    let mut worn = base;
    worn["crest"] = json!({"hub_url":"https://a.example","hub_name":"A","level":0,"level_name":"Member","kind":"editor","text":"ORB9","colors":[],"verified":true});
    assert!(matches!(
        Event::from_value(worn),
        Event::MemberUpdated { crest: Some(Some(c)), .. } if c.text.as_deref() == Some("ORB9")
    ));
}

#[test]
fn message_keeps_reactions_and_reply_context() {
    let Event::Message { message, .. } =
        Event::from_value(json!({"type":"message","channel_id":CH,"message":message()}))
    else {
        panic!("not a message")
    };
    assert_eq!(message.reactions[0].count, 2);
    assert!(message.reactions[0].me);
    assert_eq!(message.reply_to.unwrap().content_preview, "yo");
}

#[test]
fn unknown_and_drifted_frames_are_kept_whole() {
    let raw = json!({"type":"from_the_future","x":1});
    match Event::from_value(raw.clone()) {
        Event::Unknown { kind, raw: got } => {
            assert_eq!(kind, "from_the_future");
            assert_eq!(got, raw);
        }
        other => panic!("{other:?}"),
    }
    let drifted = json!({"type":"hub_event","seq":"not a number"});
    assert!(
        matches!(Event::from_value(drifted), Event::Unknown { kind, .. } if kind == "hub_event")
    );
    assert!(
        matches!(Event::from_value(json!({"no":"type"})), Event::Unknown { kind, .. } if kind.is_empty())
    );
    assert!(matches!(Event::from_text("not json"), Event::Unknown { kind, .. } if kind.is_empty()));
    match Event::from_binary(&[1, 2]) {
        Event::Unknown { kind, raw } => {
            assert_eq!(kind, "binary");
            assert_eq!(raw, json!([1, 2]));
        }
        other => panic!("{other:?}"),
    }
    // A frame cannot claim to be the SDK's own Unknown.
    assert!(matches!(
        Event::from_value(json!({"type":"Unknown"})),
        Event::Unknown { .. }
    ));
}

fn ser(m: ClientMessage) -> Value {
    serde_json::to_value(m).unwrap()
}

#[test]
fn client_messages_serialize_as_the_hub_reads_them() {
    let s = |x: &str| x.to_string();
    let cases: Vec<(ClientMessage, Value)> = vec![
        (
            ClientMessage::Subscribe { channel_id: s("c") },
            json!({"type":"subscribe","channel_id":"c"}),
        ),
        (
            ClientMessage::Unsubscribe { channel_id: s("c") },
            json!({"type":"unsubscribe","channel_id":"c"}),
        ),
        (
            ClientMessage::Typing {
                channel_id: s("c"),
                typing: true,
            },
            json!({"type":"typing","channel_id":"c","typing":true}),
        ),
        (
            ClientMessage::DmTyping {
                conversation_id: s("d"),
                typing: false,
            },
            json!({"type":"dm_typing","conversation_id":"d","typing":false}),
        ),
        (
            ClientMessage::SetStatus {
                status: s("dnd"),
                custom: None,
            },
            json!({"type":"set_status","status":"dnd"}),
        ),
        (
            ClientMessage::SetStatus {
                status: s("away"),
                custom: Some(s("brb")),
            },
            json!({"type":"set_status","status":"away","custom":"brb"}),
        ),
        (
            ClientMessage::Ping { nonce: 42 },
            json!({"type":"ping","nonce":42}),
        ),
        (
            ClientMessage::Resume { since_seq: 3 },
            json!({"type":"resume","since_seq":3}),
        ),
        (
            ClientMessage::ComponentInteraction {
                message_id: s("m"),
                custom_id: s("b"),
                values: vec![],
            },
            json!({"type":"component_interaction","message_id":"m","custom_id":"b"}),
        ),
        (
            ClientMessage::ComponentInteraction {
                message_id: s("m"),
                custom_id: s("b"),
                values: vec![s("a")],
            },
            json!({"type":"component_interaction","message_id":"m","custom_id":"b","values":["a"]}),
        ),
        (
            ClientMessage::AppAnnounce {
                title: s("t"),
                description: s("d"),
                channel_id: s("c"),
            },
            json!({"type":"app_announce","title":"t","description":"d","channel_id":"c"}),
        ),
        (
            ClientMessage::AppJoin {
                app_id: s("a"),
                channel_id: s("c"),
            },
            json!({"type":"app_join","app_id":"a","channel_id":"c"}),
        ),
        (
            ClientMessage::AppDismiss { channel_id: s("c") },
            json!({"type":"app_dismiss","channel_id":"c"}),
        ),
        (
            ClientMessage::MiniAppMessage {
                app_id: s("a"),
                channel_id: s("c"),
                payload: s("{}"),
                to_pubkey: Some(s("p")),
            },
            json!({"type":"mini_app_message","app_id":"a","channel_id":"c","payload":"{}","to_pubkey":"p"}),
        ),
        (
            ClientMessage::VoiceJoin {
                channel_id: s("c"),
                device_record: None,
                device_chain: None,
            },
            json!({"type":"voice_join","channel_id":"c"}),
        ),
        (
            ClientMessage::VoiceLeave { channel_id: s("c") },
            json!({"type":"voice_leave","channel_id":"c"}),
        ),
        (
            ClientMessage::VoiceWatch { channel_id: s("c") },
            json!({"type":"voice_watch","channel_id":"c"}),
        ),
        (ClientMessage::VoiceUnwatch, json!({"type":"voice_unwatch"})),
        (
            ClientMessage::VoiceRtcOffer {
                token: s("t"),
                sdp: s("v"),
            },
            json!({"type":"voice_rtc_offer","token":"t","sdp":"v"}),
        ),
        (
            ClientMessage::VoiceSpeaking {
                channel_id: s("c"),
                speaking: true,
            },
            json!({"type":"voice_speaking","channel_id":"c","speaking":true}),
        ),
        (
            ClientMessage::VoiceSelfState {
                channel_id: s("c"),
                muted: true,
                deafened: false,
            },
            json!({"type":"voice_self_state","channel_id":"c","muted":true,"deafened":false}),
        ),
        (
            ClientMessage::VoiceKeyOffer {
                channel_id: s("c"),
                bundles: vec![wavvon_sdk::events::VoiceKeyBundle {
                    recipient_pubkey: s("r"),
                    recipient_device_id: s("d"),
                    ciphertext_hex: s("00"),
                    nonce_hex: s("11"),
                }],
            },
            json!({"type":"voice_key_offer","channel_id":"c","bundles":[{"recipient_pubkey":"r","recipient_device_id":"d","ciphertext_hex":"00","nonce_hex":"11"}]}),
        ),
        (
            ClientMessage::VoiceWhisperStart {
                targets: vec![WhisperTarget {
                    kind: s("role"),
                    id: s("r1"),
                }],
            },
            json!({"type":"voice_whisper_start","targets":[{"type":"role","id":"r1"}]}),
        ),
        (
            ClientMessage::VoiceWhisperStop,
            json!({"type":"voice_whisper_stop"}),
        ),
        (
            ClientMessage::VoiceWhisperOptout { enabled: false },
            json!({"type":"voice_whisper_optout","enabled":false}),
        ),
        (
            ClientMessage::VoiceMove {
                target_pubkey: s("p"),
                target_channel_id: s("t"),
                event_id: None,
            },
            json!({"type":"voice_move","target_pubkey":"p","target_channel_id":"t"}),
        ),
        (
            ClientMessage::VoicePositionUpdate {
                zone_id: s("z"),
                position: vec![1.0, 2.0],
            },
            json!({"type":"voice_position_update","zone_id":"z","position":[1.0,2.0]}),
        ),
        (
            ClientMessage::VoiceZoneCreate {
                zone_id: s("z"),
                name: s("n"),
                coordinate_system: s("2d"),
                attenuation: attenuation(),
                auth_mode: s("any_channel_member"),
                session_id: None,
            },
            json!({"type":"voice_zone_create","zone_id":"z","name":"n","coordinate_system":"2d","attenuation":attenuation(),"auth_mode":"any_channel_member"}),
        ),
        (
            ClientMessage::VoiceZoneDestroy { zone_id: s("z") },
            json!({"type":"voice_zone_destroy","zone_id":"z"}),
        ),
        (
            ClientMessage::VideoEnable { channel_id: s("c") },
            json!({"type":"video_enable","channel_id":"c"}),
        ),
        (
            ClientMessage::VideoDisable { channel_id: s("c") },
            json!({"type":"video_disable","channel_id":"c"}),
        ),
        (
            ClientMessage::VideoOffer {
                channel_id: s("c"),
                to_pubkey: s("p"),
                sdp: s("s"),
            },
            json!({"type":"video_offer","channel_id":"c","to_pubkey":"p","sdp":"s"}),
        ),
        (
            ClientMessage::VideoAnswer {
                channel_id: s("c"),
                to_pubkey: s("p"),
                sdp: s("s"),
            },
            json!({"type":"video_answer","channel_id":"c","to_pubkey":"p","sdp":"s"}),
        ),
        (
            ClientMessage::VideoIce {
                channel_id: s("c"),
                to_pubkey: s("p"),
                candidate: s("x"),
            },
            json!({"type":"video_ice","channel_id":"c","to_pubkey":"p","candidate":"x"}),
        ),
        (
            ClientMessage::ScreenShareStart {
                channel_id: s("c"),
                stream_id: s("s"),
                kind: s("screen"),
                mime: s("video/vp8"),
                has_audio: true,
                width: Some(1280),
                height: None,
                fps: Some(30),
                kbps: None,
                audience: Some(s("room")),
            },
            json!({"type":"screen_share_start","channel_id":"c","stream_id":"s","kind":"screen","mime":"video/vp8","has_audio":true,"width":1280,"fps":30,"audience":"room"}),
        ),
        (
            ClientMessage::ScreenShareStop {
                channel_id: s("c"),
                stream_id: s("s"),
            },
            json!({"type":"screen_share_stop","channel_id":"c","stream_id":"s"}),
        ),
        (ClientMessage::StreamList, json!({"type":"stream_list"})),
        (
            ClientMessage::StreamPublishOffer {
                stream_id: s("s"),
                sdp: s("v"),
            },
            json!({"type":"stream_publish_offer","stream_id":"s","sdp":"v"}),
        ),
        (
            ClientMessage::StreamViewOffer {
                stream_id: s("s"),
                sdp: s("v"),
            },
            json!({"type":"stream_view_offer","stream_id":"s","sdp":"v"}),
        ),
        (
            ClientMessage::StreamViewClose { stream_id: s("s") },
            json!({"type":"stream_view_close","stream_id":"s"}),
        ),
    ];
    assert!(cases.len() >= 40);
    for (msg, want) in cases {
        let label = format!("{msg:?}");
        assert_eq!(ser(msg), want, "{label}");
    }
}
