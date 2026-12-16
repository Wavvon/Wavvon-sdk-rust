//! Rust SDK for Wavvon hubs, tier 1: programs (bots and apps).
//!
//! A program is a client like any other: a keypair, the same challenge, the
//! same session. See `docs/docs/sdk.md` in Wavvon-docs for the contract.

pub mod apps;
pub mod auth;
#[cfg(feature = "axum")]
pub mod axum_handler;
pub mod caps;
mod client;
pub mod connection_stats;
mod dh;
pub mod directory;
pub mod dm;
mod dm_import;
pub mod error;
pub mod events;
pub mod farm;
#[rustfmt::skip]
#[allow(unused_variables, rustdoc::invalid_html_tags, clippy::all)]
pub mod generated;
pub mod pager;
pub mod pow;
pub mod retry;
pub mod rotation;
pub mod session;
pub mod store;
#[cfg(feature = "voice")]
pub mod voice;
pub mod webhooks;
mod ws;

pub use auth::Identity;
pub use caps::Capabilities;
pub use client::{
    CertificationContext, CertificationProvider, Client, ConnectOptions, ConnectionState,
    EventSender, EventStream, EventsOptions, RotationHook, SessionHook, SocketState,
};
pub use connection_stats::RttStats;
pub use dh::DhSigner;
pub use directory::{publish_listing, unpublish_listing, Contact, Listing};
pub use dm::{DmMessage, DmPlaintext, Dms, DmsOptions, Via};
pub use dm_import::{import_desktop_state, DesktopDmState, ImportReport};
pub use error::{DmError, Error, Result};
pub use events::{ClientMessage, Event, HubEvent};
pub use pow::SecurityProof;
pub use rotation::HubKeyRotation;
pub use session::AuthSession;
pub use store::{MemoryStore, StateStore};
