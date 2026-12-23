# wavvon-sdk (Rust)

[![crates.io](https://img.shields.io/crates/v/wavvon-sdk)](https://crates.io/crates/wavvon-sdk)
[![docs.rs](https://img.shields.io/docsrs/wavvon-sdk)](https://docs.rs/wavvon-sdk)
[![CI](https://github.com/Wavvon/Wavvon-sdk-rust/actions/workflows/ci.yml/badge.svg)](https://github.com/Wavvon/Wavvon-sdk-rust/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![MSRV](https://img.shields.io/badge/rust-1.88%2B-orange?logo=rust)](Cargo.toml)

Tier 1 of the Wavvon SDK: write a **bot or app** that talks to a [Wavvon](https://github.com/Wavvon) hub.
A program is a client like any other: a keypair, the same challenge, the same session. There is no bot account.

Design and contract: <https://github.com/Wavvon/Wavvon-docs/blob/main/docs/sdk.md>

Licence: Apache-2.0. The signing primitives come from `wavvon-identity`, the hub's own wire-format crate (also
Apache-2.0), and are still checked against the shared conformance vectors.

## Install

Not published yet. Use a path or git dependency:

```toml
wavvon-sdk = { git = "https://github.com/Wavvon/Wavvon-sdk-rust", features = ["axum"] }
```

Feature `axum` adds a ready webhook endpoint (`wavvon_sdk::axum_handler`). Feature `voice` adds voice (a WebRTC
data channel through `str0m`, on hubs with `voice.webrtc`; Opus passthrough; DTLS comes from `aws-lc-rs`, which
builds C code); `voice-pcm` adds `send_pcm` and decoded PCM on receive (links libopus through `audiopus`, which needs
a C compiler and cmake).

TLS roots: REST (reqwest) always verifies through the platform verifier, so a hub behind a corporate CA installed in the
OS store works. The WebSocket trusts the bundled Mozilla roots by default (feature `webpki-roots`); feature
`native-roots` also loads the platform's root certificates for it (`rustls-native-certs`). For the OS store only,
use `default-features = false, features = ["native-roots"]`.

## Quick start

```rust
use wavvon_sdk::apps::{AppNeed, AppProfile};
use wavvon_sdk::{Client, ConnectOptions, Event, EventsOptions, Identity};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let identity = Identity::from_seed_hex(&std::env::var("WAVVON_SEED")?)?; // never sent anywhere
    let opts = ConnectOptions { invite_code: std::env::var("WAVVON_INVITE").ok(), ..Default::default() };
    let client = Client::connect("https://hub.example", identity, opts).await?;

    // Register before opening the socket: hub_event is pushed only to a socket
    // whose identity already had a profile when it connected.
    client
        .put_app_profile(&AppProfile {
            name: "echo".into(),
            // What the program needs to run, so an admin sees what is missing. Grants nothing.
            needs: Some(vec![AppNeed::hub("messages.send")]),
            ..Default::default()
        })
        .await?;

    let me = client.public_key();
    let mut events = client.events(EventsOptions::default());
    while let Some(event) = events.next().await {
        if let Event::Message { channel_id, message } = event? {
            if message.sender != me {
                client.send_message(&channel_id, &message.content, None).await?;
            }
        }
    }
    Ok(())
}
```

A fuller bot with a slash command is `examples/echo_bot.rs`.

## What is in it

| Piece | Where |
|---|---|
| Generated REST client, whole API (`client.rest()`; wrap in `client.call(..)` for retry and re-auth) | `generated`, `Client::call` |
| Auth: `tagged-v2` signing bound to the hub key from `/info` (`tagged-v1` for older hubs); a missing or unknown scheme is refused | `auth` |
| Retry: capped exponential backoff with jitter on 429/5xx/408/network; transient is `Error::Transient`, never an answer | `retry`, `Client` |
| Re-auth on 401, observable `ConnectionState` | `Client::state` |
| Any hub route the generated client lacks, under the same session, retry and re-auth rules: `request(method, path, query, json)`; `request_raw(.., content_type, body)` for uploads and multipart (one attempt, no per-attempt timeout, since the body cannot be repeated) | `Client::request`, `Client::request_raw`, `HubResponse` |
| Capabilities from `GET /info`, typed `Error::UnsupportedByHub` | `caps`, `Client::require` |
| Keyset pager as a `Stream` (`Client::users`) | `pager` |
| WebSocket loop: seq tracking, `resume`, `replay_unavailable` surfaced, `Event::Unknown { kind, raw }`, every hub frame typed | `Client::events` |
| HTTP polling `GET /me/events` | `Client::poll_events` (cursor = last `seq`) |
| App registration | `Client::put_app_profile`, `put_app_commands`, `put_app_subscriptions`, `app_registration` |
| Declared permission needs, read back with `held` per entry | `AppProfile::needs`, `AppRegistration::needs` |
| Slash/component dispatch verifier, invocation decoding, reply shapes | `webhooks::verify_dispatch`, `apps` |
| Outgoing-webhook verifier (HKDF + HMAC) | `webhooks::verify_outgoing_webhook` |
| Invite-directory listing: publish and remove this program's signed `wavvon.identity` listing | `publish_listing`, `unpublish_listing`, `directory` |
| Mini-app host side | `EventSender::announce_mini_app`, `send_to_player`, `Event::MiniAppMessage` |
| Voice: join, 20 ms-paced `send_opus` / `send_pcm`, mute, deafen, proximity, key rotation, rejoin on a dropped socket (features `voice`, `voice-pcm`) | `Client::join_voice`, `voice::Voice` |
| Voice room: whisper, self state, floor (raise/lower hand, grant talk), stage pins, kick, move request; also from a program that only moderates; alliance voice; voice on the program's own stream | `Voice::start_whisper` .. `request_move`, `Client::raise_hand` .. `kick_voice`, `Client::join_alliance_voice`, `Client::join_voice_on` |
| E2E DMs on every device: envelope v3 sealed to every live device of both users, a double ratchet per device pair, `devices_changed` refresh, signature checks incl. `signer_cert`; never a silent plaintext fallback | `Client::dms()` |
| Device keys: publish on every home hub, idle setting (signed only when you call it), seen reports, verified device lists, changed-key notices, retirement, detach | `Client::devices()`, `device_keys` |
| Message history handed to a newly paired device | `ApprovePairing::history`, `PairedDevice::history`, `Dms::import_history`, `history` |
| Device key, pins, ratchet sessions and read plaintext behind a store trait (in-memory default) | `StateStore`, `ConnectOptions::store` |

### Capabilities each feature needs

| Feature | Capability |
|---|---|
| `put_app_profile`, `put_app_commands`, `put_app_subscriptions`, `app_registration` | `apps.register` (and a role holding it) |
| `needs` in `put_app_profile` (left out, not refused, on a hub without it) | `apps.needs` |
| `Client::users` paging | `list.cursor` |
| Other `limit` + `cursor` lists (via the generated client) | `list.cursor.lists` |
| `join_voice` | `channels.voice`, `voice.webrtc`, `voice.devicekeys`, `dms.devices` |
| `join_alliance_voice` | `voice.alliance` on both hubs |
| `Dms::send`, `Client::devices()` publishing | `dms.devices` |
| v2 signed plaintext in `Dms::send_plaintext` | `dms.plaintext.v2` |
| A hub that sends `X-Wavvon-Signature-V1` (the verifiers require it) | `webhooks.signedtimestamp` |

The SDK never compares hub versions. A missing string is `Error::UnsupportedByHub`.

## Listing a program in the directory

A Wavvon directory keeps an invite directory: signed `wavvon.identity`
listings of people and programs that want to be found and invited
([invite-directory.md](https://github.com/Wavvon/Wavvon-docs/blob/main/docs/invite-directory.md)).
`publish_listing` builds the document with `pubkey` from the identity (the
same bytes the Wavvon clients build), signs it and posts it;
`unpublish_listing` sends the signed delete. The seed never leaves the process.
A controlled identity is filed under its identity id: the listing carries
the control chain and is signed by the controller key, so only the master
device publishes or removes it; a linked device gets `Error::NotMaster`
before anything is sent.

```rust
use wavvon_sdk::{publish_listing, unpublish_listing, Contact, Identity, Listing};

let listing = Listing {
    tagline: "Repeats what you say".into(),
    tags: vec!["utility".into()],
    ..Listing::new("Echo", Contact::HomeHub("https://hub.example".into()))
};
let url = publish_listing(&identity, &listing, "https://directory.example").await?;
unpublish_listing(&identity, "https://directory.example").await?;
```

`Contact` is one route by construction (`HomeHub` or `Endpoint`). `kind`
defaults to `Program` and `listed_at` to now: the directory keeps only the
newest listing per key. A refusal is `Error::Directory { status, reason }`;
429 and 5xx retry and end as `Error::Transient`. See
[examples/publish_listing.rs](examples/publish_listing.rs).

## Voice

```rust
let voice = client.join_voice(&channel_id).await?;   // publishes the device key, joins with its record, opens the audio session
voice.send_opus(&packet).await?;                      // one 20 ms Opus packet, held to its slot
while let Some(ev) = voice.next().await {
    if let VoiceEvent::Audio(frame) = ev? { /* frame.from, frame.opus, frame.pcm (voice-pcm) */ }
}
voice.leave().await?;
```

The SDK carries audio and judges none of it. Refusals are interop facts: a packet that is not exactly 20 ms (desktop
cannot decode it), `MayNotSpeak` while talk power is missing. Mute and deafen are local; `VoiceEvent::MoveRequested` is
a request the program may ignore. The room lives on a WebSocket of its own, so `client.events()` does not repeat voice
messages. Pass your own stream with `join_voice_on(channel, events, opts)` to ride it instead: events that are not about
the room come back as `VoiceEvent::Other`, and `voice.reclaim_stream()` returns the stream after `leave` or a kick.
`join_alliance_voice(alliance_id, channel_id)` mints a grant on this hub and joins the owning hub as a voice-only visitor;
the returned `Voice`'s floor and pin calls go to the owning hub. Voice keys are wrapped to the device each participant joined
with (`voice.devicekeys`); a participant whose device key changed is skipped with `VoiceEvent::KeySkipped`. Examples: `examples/voice_ogg.rs` (play an Ogg Opus file), `examples/smoke_voice.rs` (real hub).

## Encrypted DMs

```rust
client.devices().start().await?;           // on connect: publish the device key, report it seen, every 24 h after
                                           // (needs a controlled identity and a home hub the master named: NoHomeHub otherwise)
let dms = client.dms();
let conv = dms.create_conversation(&peer).await?;
dms.send_text(&conv.id, "hello").await?;   // RecipientHasNoDevices / IdentityConflict, never plaintext
for m in dms.poll(&conv.id).await? { /* m.content is per message */ }
```

Every linked device of both users reads and writes every conversation: a message is sealed once and its key wrapped
for each live device (envelope v3). Conversations name people by identity id. Pass each event to
`client.devices().handle_event(&ev)` so `dm_devices_changed` and `identity_control_changed` drop the cached list; a send the hub answers with `devices_changed` is sealed again by itself.
`client.devices().subscribe()` carries the notices: a new device of a known person (`DeviceAdded`), a known device with
another key (`DeviceKeyChanged`, that device is left out until `Dms::accept_device_key`), the identity's control chain
moving (`IdentityChanged`: a transfer is silent for a contact, a recovery is a notice), two transfers of one head
(`IdentityConflict`, the conversation is blocked until `Dms::accept_identity_head`), a hub serving a chain below the
pin (`ControlBehind`), and this device detached for inactivity (`DeviceDetached`; a linked device must be linked
again). Every peer chain is pinned (id, sequence, head) and never allowed to go back. The master sets the idle
setting with `Devices::set_idle_days` (7, 30, 90, 180, 365 or 0 for never; nothing is signed unless you call it; the master device is exempt). Reading a list never signs, revokes or retires anything: it reports detached devices and the events, and your program decides.

A message sealed before a device was linked has no slot for it (`DmError::NotForThisDevice`), unless history came over
at pairing: `Dms::export_history` on the old device into `ApprovePairing::history`, `Dms::import_history` with
`PairedDevice::history` on the new one. Read plaintext is kept in the `StateStore` (a ratchet key is spent once): lose
the store and those messages stop being readable.
Examples: `examples/dm_echo.rs`, `examples/smoke_dm.rs`.

## Webhook verification (any framework)

```rust
use wavvon_sdk::webhooks::{verify_dispatch, DeliveryHeaders, unix_now};

let headers = DeliveryHeaders {
    hub_pubkey: header("x-wavvon-hub-pubkey"),
    signature_v1: header("x-wavvon-signature-v1"),
    timestamp: header("x-wavvon-timestamp"),
};
verify_dispatch(&client.hub_public_key(), &headers, raw_body_bytes, unix_now())?;
```

Pass the hub key *you* trust (`Client::hub_public_key`), not the one in the request: a signature checked against a key
the sender names proves nothing. Verify the raw bytes before parsing. The 300 s window is enforced.

## Identity control, devices, pairing, recovery, backup (tier 2)

On top of `wavvon-identity`, mirroring the TypeScript SDK. An identity id is the genesis public key; a hash-linked
control chain says which controller key acts (the master device holds it), and a linked device holds a subkey plus a
cert the master signed. Everything the controller signs is checked against the chain here, never against a key a hub
supplies. **Nothing is chosen for the user**: the SDK never designates a home hub, makes a master or starts a recovery by
itself; the program calls the explicit method. Calls that carry no session take an explicit hub URL and a
`HubCallOptions`; the ones that need a session (`devices::register_device_cert`, guardian setup) take the `Client`.

- `Identity`: the login type. `Identity::from_seed` is a bare key (tier 1 bots). `Identity::create` /
  `create_program`, `load`, `from_pairing`, `from_recovery` make a controlled one (a cheap-clone handle; clones see a
  chain adopted by any of them); `to_json` / `on_change` persist it (the file holds secrets). Master-only signers return
  `Error::NotMaster` on a linked device.
- `control`: read, publish and compare chains (`read_control_chain` across hubs, the fork rule, `ControlRollback`,
  `IdentityConflict`). `identity_control`: `refresh_control`, `offer_to_become_master`, `controller_candidates`,
  `transfer_control`.
- `identity_wire`: verify subkey certs, revocations, pairing offers and claims against a chain.
- `devices`: list and register certs, list and post revocations, `revoke_device` (the master unlinks a device).
- `home_hub`: read the master-signed designation, `publish_home_hubs` (master only, to every hub).
- `pairing`: both sides of a pairing, with an optional message history sealed for the new device. The new device ends
  in a `PairedDevice` whose `identity` is ready to log in.
- `recovery`: the guardian recovery flow (identity-recovery-guardians.md): `start_recovery` on the new device, proofs
  (phrase, authenticator app, passkey, friend, hub admin), `RecoveryAttempt::complete`, `cancel_recovery` and
  `publish_recovery_policy` on the master (it also moves the master to a new controller key, so save the key file on
  `Identity::on_change`), `accept_guardian_role` / `approve_as_friend` on a friend. Typed frames:
  `IdentityRecoveryRequested`, `RecoveryApprovalRequested`, `IdentityControlChanged`. For 30 days a recovery can also
  start from a policy that was replaced, with every one of its guardians: `recovery_policies` lists them, `StartRecovery::from` picks one.
- `prefs_blob`: encrypt, sign, push and pull the prefs blob. Any linked device reads and writes it with the blob key the
  master made and pairing handed over (`PrefsBlobSync`); it pulls the highest verified version from any home hub, pushes
  to all of them and recovers from a lost version race. `pull` returns `Ok(None)` only when at least one target answered
  without a readable blob; when none answered it is `Error::Transient`. Fields the SDK does not know are carried forward.
- `backup`, `archive`, `ecies`: the `.wavvon-backup` (identity id, label, home hubs) and archive envelopes (Argon2id is
  heavy: call from `spawn_blocking`), the key wrap.

## Conformance

`tests/conformance.rs` asserts the tier-1 vectors (`auth_challenge`, `webhook_delivery_hub`,
`webhook_delivery_outgoing`) and the identity-control ones (the chain, certs, home hub list, revocation, pairing, retire,
recovery policy, cancel, phrase proof, guardian acceptance) from `wire-vectors.json`, owned by Wavvon-server
(`crates/identity/wire-vectors.json`). It reads `WAVVON_WIRE_VECTORS`, else
`../../server/crates/identity/wire-vectors.json`. A missing file fails when `CI` is set and prints a loud skip otherwise.

Pin: the CI workflow fetches the vectors at `WIRE_VECTORS_REF` (`.github/workflows/ci.yml`), currently Wavvon-server
`e079a4bcd31cb0a13e2631899c6a719dcb27c126`; bump it in the PR that takes new vectors. The generated REST code is pinned to the Wavvon-docs commit in `src/generated/SPEC_COMMIT`.

## Regenerating the REST client

```sh
cargo xtask generate [docs-path] [--ref <git-ref>]   # default docs-path ../../docs
```

It prints each spec fix it applies (see `CLAUDE.md`). Use `--ref` so the recorded commit is the spec you built from.

## Smoke test against a real hub

```sh
WAVVON_SMOKE_HUB=http://localhost:3400 cargo run --example smoke --features axum
```

The identity must hold `apps.register` (a hub owner does), and the hub must be allowed to call a loopback webhook
(`WAVVON_ALLOW_PRIVATE_WEBHOOKS=true`). It authenticates, posts, registers `/smokecmd`, then receives and answers its
invocation.

## Not here

Tier 2 is in (above). `/auth/*` always goes to the hub itself, not to a
farm in front of it.
