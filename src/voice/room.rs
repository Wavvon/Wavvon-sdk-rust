//! The room's REST operations (floor, stage, kick) and alliance voice. They
//! address a channel, so they work from a joined [`Voice`](super::Voice) and
//! from a program that only moderates.

use reqwest::Method;
use serde::Deserialize;
use serde_json::{json, Value};

use super::{Voice, VoiceOptions};
use crate::client::{encode, ok_or_status, Client, ConnectOptions};
use crate::error::{Error, Result};

/// The stage pins of a room.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoicePins {
    /// In pin order.
    pub public_keys: Vec<String>,
    /// The caller's own `voice.stage` in this channel.
    pub can_pin: bool,
}

#[derive(Deserialize)]
struct PinsBody {
    #[serde(default)]
    public_keys: Vec<String>,
    #[serde(default)]
    can_pin: bool,
}

#[derive(Deserialize)]
struct Hand {
    pubkey: String,
}

#[derive(Deserialize)]
struct Minted {
    #[serde(default)]
    grant: Option<Value>,
    #[serde(default)]
    owner_hub_url: Option<String>,
    #[serde(default)]
    owner_hub_pubkey: Option<String>,
}

impl Client {
    async fn room_call(&self, method: Method, path: String) -> Result<()> {
        let resp = self.execute(method, &path, &[], None, true).await?;
        ok_or_status(resp).await?;
        Ok(())
    }

    /// Asks for the floor in a room with a talk-power threshold.
    pub async fn raise_hand(&self, channel_id: &str) -> Result<()> {
        self.room_call(
            Method::POST,
            format!("/channels/{}/raise-hand", encode(channel_id)),
        )
        .await
    }

    /// Lowers `public_key`'s hand: your own, or anyone's with `moderation.mute`.
    pub async fn lower_hand(&self, channel_id: &str, public_key: &str) -> Result<()> {
        self.room_call(
            Method::DELETE,
            format!(
                "/channels/{}/raise-hand/{}",
                encode(channel_id),
                encode(public_key)
            ),
        )
        .await
    }

    /// The public keys of the raised hands, oldest first.
    pub async fn raised_hands(&self, channel_id: &str) -> Result<Vec<String>> {
        // The spec leaves this response untyped: the hub answers [{ pubkey, .. }].
        let rows: Vec<Hand> = self
            .json(
                Method::GET,
                &format!("/channels/{}/raise-hands", encode(channel_id)),
                &[],
                None,
                true,
            )
            .await?;
        Ok(rows.into_iter().map(|h| h.pubkey).collect())
    }

    /// Gives `public_key` the floor; they get [`VoiceEvent::TalkGranted`](super::VoiceEvent::TalkGranted).
    pub async fn grant_talk(&self, channel_id: &str, public_key: &str) -> Result<()> {
        self.room_call(
            Method::POST,
            format!(
                "/channels/{}/talk-grants/{}",
                encode(channel_id),
                encode(public_key)
            ),
        )
        .await
    }

    pub async fn list_voice_pins(&self, channel_id: &str) -> Result<VoicePins> {
        let body: PinsBody = self
            .json(
                Method::GET,
                &format!("/channels/{}/voice-pins", encode(channel_id)),
                &[],
                None,
                true,
            )
            .await?;
        Ok(VoicePins {
            public_keys: body.public_keys,
            can_pin: body.can_pin,
        })
    }

    /// Needs `voice.stage`.
    pub async fn pin_voice(&self, channel_id: &str, public_key: &str) -> Result<()> {
        self.room_call(
            Method::POST,
            format!(
                "/channels/{}/voice-pins/{}",
                encode(channel_id),
                encode(public_key)
            ),
        )
        .await
    }

    /// Anyone off the stage with `moderation.mute`, or yourself.
    pub async fn unpin_voice(&self, channel_id: &str, public_key: &str) -> Result<()> {
        self.room_call(
            Method::DELETE,
            format!(
                "/channels/{}/voice-pins/{}",
                encode(channel_id),
                encode(public_key)
            ),
        )
        .await
    }

    /// Removes `public_key` from the room only (`voice.kick`); they may
    /// rejoin at once.
    pub async fn kick_voice(&self, channel_id: &str, public_key: &str) -> Result<()> {
        self.room_call(
            Method::POST,
            format!(
                "/channels/{}/voice-kick/{}",
                encode(channel_id),
                encode(public_key)
            ),
        )
        .await
    }

    /// Joins a voice room on another hub of an alliance.
    /// See [`Client::join_alliance_voice_with`].
    pub async fn join_alliance_voice(&self, alliance_id: &str, channel_id: &str) -> Result<Voice> {
        self.join_alliance_voice_with(alliance_id, channel_id, VoiceOptions::default())
            .await
    }

    /// This hub vouches for its member with a short-lived grant; the owning
    /// hub re-checks it and admits a voice-only visitor session, on a client
    /// of its own. Needs `voice.alliance` on both hubs, checked before
    /// anything is signed for the owner. The returned [`Voice`] talks to the
    /// owning hub: its floor and pin calls go there; the device key and its
    /// pins are this client's, published on the home hubs, not the owner.
    pub async fn join_alliance_voice_with(
        &self,
        alliance_id: &str,
        channel_id: &str,
        opts: VoiceOptions,
    ) -> Result<Voice> {
        let visitor = self.visit_alliance_room(alliance_id, channel_id).await?;
        // The visitor shares this client's store, so it joins with this
        // record and publishes nothing on the owning hub. No home hub is
        // needed: the record travels inline.
        self.devices().voice_record().await?;
        visitor.join_voice_with(channel_id, opts).await
    }

    /// A session with the hub that owns an ally's voice room, for that room
    /// only, without joining it: its events carry the room's screen shares.
    pub async fn visit_alliance_room(&self, alliance_id: &str, channel_id: &str) -> Result<Client> {
        self.require("voice.alliance")?;
        let minted: Minted = self
            .json(
                Method::POST,
                &format!("/alliances/{}/voice-grant", encode(alliance_id)),
                &[],
                Some(&json!({ "channel_id": channel_id })),
                true,
            )
            .await?;
        let (Some(grant), Some(owner_url)) = (
            minted
                .grant
                .filter(|g| g.as_object().is_some_and(|o| !o.is_empty())),
            minted.owner_hub_url,
        ) else {
            return Err(Error::Decode("voice-grant answered without a grant".into()));
        };
        Client::connect_requiring(
            &owner_url,
            self.identity().clone(),
            ConnectOptions {
                alliance_voice_grant: Some(grant),
                hub_public_key: minted.owner_hub_pubkey,
                http: Some(self.http_client()),
                retry: self.retry_policy().clone(),
                store: Some(self.store_arc()),
                no_farm_auth: self.no_farm_auth(),
                ..Default::default()
            },
            Some("voice.alliance"),
        )
        .await
    }
}
