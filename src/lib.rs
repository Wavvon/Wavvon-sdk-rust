//! Rust SDK for Wavvon hubs, tier 1: programs (bots and apps).
//!
//! A program is a client like any other: a keypair, the same challenge, the
//! same session. See `docs/docs/sdk.md` in Wavvon-docs for the contract.

pub mod apps;
pub mod archive;
pub mod auth;
#[cfg(feature = "axum")]
pub mod axum_handler;
pub mod backup;
pub mod caps;
mod client;
pub mod connection_stats;
pub mod control;
pub mod device_keys;
pub mod devices;
pub mod directory;
pub mod dm;
pub mod double_option;
pub mod ecies;
pub mod error;
pub mod events;
pub mod farm;
#[rustfmt::skip]
#[allow(unused_variables, rustdoc::invalid_html_tags, clippy::all)]
pub mod generated;
pub mod history;
pub mod home_hub;
pub mod hub_http;
pub mod identity;
pub mod identity_control;
pub mod identity_wire;
pub mod media;
pub mod pager;
pub mod pairing;
pub mod pow;
pub mod prefs_blob;
pub mod recovery;
pub mod retry;
pub mod rotation;
pub mod session;
pub mod store;
pub mod uploads;
#[cfg(feature = "voice")]
pub mod voice;
pub mod webhooks;
mod ws;

pub use auth::Identity;
pub use caps::Capabilities;
pub use client::{
    CertificationContext, CertificationProvider, Client, ConnectOptions, ConnectionState,
    EventSender, EventStream, EventsOptions, HubResponse, RotationHook, SessionHook, SocketState,
};
pub use connection_stats::RttStats;
pub use control::{
    compare_chains, from_every_hub, get_control_chain, get_control_records, post_control_chain,
    read_control_chain, to_every_hub, ChainVerdict, ControlAnswer, ControlSource, FanOut,
    ReadControlChain, SLOW_HUB_GRACE, SLOW_HUB_WRITE_GRACE,
};
pub use device_keys::{ControlMove, DeviceEvent, DeviceList, DeviceOptions, Devices, ListOptions};
pub use directory::{
    build_controlled_identity_listing, publish_listing, unpublish_listing, Contact, Listing,
};
pub use dm::{
    DmEventMessage, DmMessage, DmPlaintext, DmPollMessage, DmPollOption, DmRsvpStatus, DmSticker,
    Dms, DmsOptions, GuardianMessage, Sent, Via, DM_STICKER_MAX_BYTES,
};
pub use error::{BackupError, DmError, Error, PairingError, Result};
pub use events::{ClientMessage, Event, HubEvent};
pub use history::HistoryMessage;
pub use home_hub::{publish_home_hubs, read_home_hubs, PublishHomeHubs};
pub use hub_http::{hub_info, HubCallOptions, PublicClient};
pub use identity::{
    CertOptions, ChainChange, CreateIdentityOptions, IdentityKeyFile, RecoveryPolicyBody,
    IDENTITY_KEYS_FORMAT,
};
pub use identity_control::{
    controller_candidates, live_state, offer_to_become_master, refresh_control, transfer_control,
    LiveState, RefreshControl, Transferred,
};
pub use pow::SecurityProof;
pub use rotation::HubKeyRotation;
pub use session::AuthSession;
pub use store::{MemoryStore, StateStore};
pub use uploads::FilePart;
