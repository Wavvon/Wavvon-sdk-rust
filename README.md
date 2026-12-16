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
| E2E DMs: publish the DH key, send double-ratchet v2, read v2 and v1 (1:1 only), signature checks incl. `signer_cert`; never a silent plaintext fallback | `Client::publish_dh_key`, `Client::dms()` |
| DH pins and ratchet sessions behind a store trait (in-memory default) | `StateStore`, `ConnectOptions::store` |

### Capabilities each feature needs

| Feature | Capability |
|---|---|
| `put_app_profile`, `put_app_commands`, `put_app_subscriptions`, `app_registration` | `apps.register` (and a role holding it) |
| `needs` in `put_app_profile` (left out, not refused, on a hub without it) | `apps.needs` |
| `Client::users` paging | `list.cursor` |
| Other `limit` + `cursor` lists (via the generated client) | `list.cursor.lists` |
| `join_voice` | `channels.voice`, `voice.webrtc` |
| `join_alliance_voice` | `voice.alliance` on both hubs |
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
let voice = client.join_voice(&channel_id).await?;   // publishes the DH key, joins, opens the audio session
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
the returned `Voice`'s floor, pin and DH calls go to the owning hub. An identity with a DH override is refused
(`AuthError::VoiceNeedsSeedDhKey`) until `wavvon-identity` can wrap a voice key to a DH scalar. Examples: `examples/voice_ogg.rs` (play an Ogg Opus file), `examples/smoke_voice.rs` (real hub).

## Encrypted DMs

```rust
client.publish_dh_key().await?;            // once per hub; nobody can encrypt to you without it
let dms = client.dms();
let conv = dms.create_conversation(&[peer]).await?;
dms.send_text(&conv.id, "hello").await?;   // RecipientHasNoKey / DhKeyChanged, never plaintext
for m in dms.poll(&conv.id).await? { /* m.content is per message */ }
```

`Event::Dm` says a message arrived; `poll` fetches and decrypts it. A ratchet cannot read what it sent itself, and a
key is spent once: the SDK keeps decrypted text in a bounded in-memory cache so history can be read again. State
lives in a `StateStore` (memory by default): lose it and the conversations it belongs to stop being readable.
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

## Devices, pairing, recovery, backup (tier 2)

On top of `wavvon-identity`, mirroring the TypeScript SDK. Calls that carry no session take an explicit hub URL and a
`HubCallOptions`; the one that needs a session (`devices::register_device_cert`, `ensure_self_device_cert`) takes the
`Client`, and the hub accepts a cert only for the session's own key.

- `master`: master seed and pubkey from entropy, DH scalar, prefs-blob key.
- `identity_wire`: build and verify subkey certs, revocations, pairing offers and claims, recovery proofs.
- `devices`: list and register certs, list, post and sign revocations.
- `pairing`: both sides of a pairing. The new device ends in a `PairedDevice` whose `identity()` is
  `Identity::device(seed, cert, Some(dh_scalar))`.
- `recovery`: contacts (session), rotation requests and attestations (no session).
- `home_hub`: build, sign, read and publish the home hub designation; `ensure_home_hub_designation` makes the first hub home and never overrides a choice.
- `prefs_blob`: derive, encrypt, sign, push and pull the prefs blob. `PrefsBlobSync` pulls the highest verified version from any home hub, pushes to all of them and recovers from a lost version race; a paired device reads with the handed-over key (`PrefsBlobSync::read_only`) and cannot write. `pull` returns `Ok(None)` only when at least one target answered without a readable blob; when none answered it is `Error::Transient`. Fields the SDK does not know are carried forward.
- `backup`, `archive`, `phrase`, `ecies`: the `.wavvon-backup` and archive envelopes (Argon2id is heavy: call from
  `spawn_blocking`), the 24-word phrase, the key wrap.

## Conformance

`tests/conformance.rs` asserts the tier-1 vectors (`auth_challenge`, `webhook_delivery_hub`,
`webhook_delivery_outgoing`) from `wire-vectors.json`, owned by Wavvon-server
(`crates/identity/wire-vectors.json`). It reads `WAVVON_WIRE_VECTORS`, else
`../../server/crates/identity/wire-vectors.json`. A missing file fails when `CI` is set and prints a loud skip otherwise.

Pin: the CI workflow fetches the vectors at `WIRE_VECTORS_REF` (`.github/workflows/ci.yml`), currently Wavvon-server
`0af4f86a7a5b8087064f8b00f2b65bbb579e3797`; bump it in the PR that takes new vectors. The generated REST code is pinned to the Wavvon-docs commit in `src/generated/SPEC_COMMIT`.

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
