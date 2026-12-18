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
pub mod identity_wire;
pub mod master;
pub mod media;
pub mod pager;
pub mod pairing;
pub mod phrase;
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
pub use device_keys::{DeviceEvent, DeviceList, DeviceOptions, Devices, ListOptions};
pub use directory::{publish_listing, unpublish_listing, Contact, Listing};
pub use dm::{DmMessage, DmPlaintext, Dms, DmsOptions, Sent, Via};
pub use error::{BackupError, DmError, Error, PairingError, Result};
pub use events::{ClientMessage, Event, HubEvent};
pub use history::HistoryMessage;
pub use hub_http::{hub_info, HubCallOptions, PublicClient};
pub use pow::SecurityProof;
pub use rotation::HubKeyRotation;
pub use session::AuthSession;
pub use store::{MemoryStore, StateStore};
pub use uploads::FilePart;
