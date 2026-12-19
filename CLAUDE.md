# CLAUDE.md

Guidance for Claude Code working in this repository.

## What this is

`wavvon-sdk`: the Rust SDK for [Wavvon](https://github.com/Wavvon) hubs, tier 1 (bots and apps). Apache-2.0.
Contract: <https://github.com/Wavvon/Wavvon-docs/blob/main/docs/sdk.md>. Branch: `develop`.

## Check

`scripts/check` = fmt --check, clippy `-D warnings` (workspace, all targets, all features), tests, docs. CI runs the
same. Run `rustup update stable` first; toolchain skew breaks clippy.

## Layout

- `src/generated/` is progenitor output from Wavvon-docs `openapi.yaml`. **Never edit by hand.** `SPEC_COMMIT` holds
  the docs commit. Regenerate with `cargo xtask generate [docs] [--ref <ref>]`.
- `xtask/` is the generator. The only in-memory spec change left drops the operations with a non-JSON body
  (`POST /channels/{id}/upload`, `POST /stickers/packs/{id}/stickers`, `POST /soundboard`, `POST /hub/themes`,
  `PUT /hub/themes/{id}`, `PUT /hub/languages`), which progenitor cannot generate; it prints what it dropped.
  The generator also rewrites the progenitor output (syn AST): each optional `nullable: true` property of a request body (inline or via `$ref`) becomes `Option<Option<T>>` with `crate::double_option` (absent `None`, `null` `Some(None)`), in `types` and `types::builder`, because the hub reads null and absent differently on PATCH; the builder setter takes `Some(v)` or `None::<T>`. It panics if a spec pair is not found in the output.
  A spec gap belongs in Wavvon-docs, not in a new patch here. `src/uploads.rs` carries those six by hand as typed
  `Client` methods (body held in memory, so a 401 or 429 resends it); `tests/uploads_flow.rs`.
- `src/session.rs`: the bearer token shared with the generated client (its pre-hook), and its `ClientHooks::exec`
  (generated with `HooksMode::Expected`), which keeps each answer's status and body for the length of a call:
  `call_json` returns a 2xx answer as the hub sent it, `call_raw` any answer as status and bytes, and `call` puts a
  declared refusal's own words in `Error::Status`. For relaying clients that must not refuse a hub older or newer than
  the spec, nor change what it said.
- `src/client.rs`, `src/ws.rs`: session, retry, re-auth, paging, registration, the WebSocket task. `call_generated` is the one retry loop behind `Client::call` and `PublicClient::call`.
- `src/auth.rs`, `src/webhooks.rs`: thin wrappers over `wavvon-identity` (Wavvon-server `crates/identity`,
  Apache-2.0 since 2026-10-18, a git dependency pinned by rev until it is on crates.io) for the signing bytes, the
  webhook key and HMAC, and the header names. Bump the rev to pick up a wire-format change.
- `src/farm.rs`, `src/pow.rs`, `src/rotation.rs`: farm auth origin, the security-level solver, hub key rotation endorsements. `Identity` (src/identity.rs) is the one login type: a bare key (`from_seed`) or a controlled identity (genesis public key = identity id, a subkey, its `SubkeyCert` v2 and the control chain, plus the controller key on the master device); `ConnectOptions::session` adopts a stored session and `on_session` reports each new one. `tests/device_session_flow.rs` covers them.
- `src/identity.rs`, `control.rs`, `identity_control.rs`, `identity_wire.rs`, `home_hub.rs`, `devices.rs`, `pairing.rs`, `recovery.rs`, `prefs_blob.rs`, `backup.rs`, `archive.rs`, `ecies.rs`, `hub_http.rs`: tier 2 (sdk.md section 8), a mirror of the TypeScript SDK on `wavvon-identity` (identity-control.md and its sibling design docs in Wavvon-docs). The chain is verified here, pinned (id + sequence + head hash) and never allowed to go back; everything the controller signs is checked against it, never against a hub-supplied key. **Nothing is automatic**: no home hub designation, no master, no recovery is made unless the program calls the method (`publish_home_hubs`, `Identity::create`, `start_recovery`); `Devices::home_hubs` is `Error::NoHomeHub` until the master named one. `hub_http` is the session-less call path, with `PublicClient` (the generated client with no bearer, retried by `call` without a re-login; `tests/public_client_flow.rs`) and `hub_info`; only `register_device_cert` and guardian setup take a `Client` (the hub wants the session's bearer). The recovery REST endpoints are not in the generated client and are called by hand with local serde types. `tests/identity_flow.rs` (chains, home hubs, devices, pairing, prefs, transfer) and `tests/recovery_flow.rs` (guardian recovery, cancel, lock) run against fake hubs that verify what a hub verifies; the identity vectors are in `tests/conformance.rs` (the identity is rebuilt from the vector chain), the backup and archive vectors in their modules.
- `src/media.rs`: URLs of a hub's public media (`/uploads/{id}`, `/stickers/{sha256}`, `/hub/landing-image`) for clients that render them; `Client::socket_url` gives the socket URL the event stream uses (ticket where offered), for a program that hands the socket to another process.
- `src/directory.rs`: signed invite-directory listings (`publish_listing`); the document matches the Wavvon clients' builder byte for byte.
- `src/device_keys.rs`, `src/dm.rs`, `src/history.rs`, `src/store.rs`: multi-device E2E DMs. `device_keys` owns this install's random device DM key (publish on every home hub, idle setting, seen reports, detach), everyone's verified device lists keyed by identity id (each served with its control chain: a hub may hide a device, never add one; retirements are the union across home hubs) and the pins behind the changed-key notices, the chain pins and the identity-conflict block. `dm` seals envelope v3 with one double-ratchet session per device pair (`dr3/<conv>/<mine>/<theirs>`) and keeps read plaintext (`rx/`, `own/`, `hist/`). `history` is the pairing history bundle. `tests/conformance_dm_voice.rs` asserts the device, DM and voice vectors; `tests/dm_flow.rs` runs DMs against a fake hub that checks device coverage and answers 409 `devices_changed`.
- `src/voice/` (features `voice`, `voice-pcm`): a program in a voice room; `examples/smoke_voice.rs` is its real-hub check. `voice/room.rs` has the floor, pin and kick REST calls on `Client` and alliance voice; `tests/voice_room_flow.rs` runs them against fake hubs (a fake cannot answer WebRTC, so joins end at the hub's refusal).
- `tests/conformance.rs`: byte equality against `wire-vectors.json` (Wavvon-server owns it). Never copy the file in.
- `tests/session_flow.rs`: retry, re-auth and resume against an in-process fake hub.
  `examples/smoke.rs` is the real-hub check.
- `examples/smoke_tier2.rs` is the tier-2 real-hub check, a mirror of the TypeScript SDK's `test/smoke-tier2.mjs`: session adoption, proof of work, the master's login with its chain, the explicit home hub publication, pairing and a paired device's login, revocation by the master only, a recovery policy and a cancelled request, prefs blob sync (stale retry, any linked device writes), multi-device DMs between three identities with a paired device reading and sending as the identity (history handed over at pairing), the typed `message`/`dm`/`dm_typing` frames and a transfer of the master role. Run it with `WAVVON_SMOKE_HUB=<url> cargo run --example smoke_tier2` against a hub that is not invite-only (or give `WAVVON_SMOKE_INVITE`); fresh random identities, a pause after each step to stay under the hub's per-IP limiter. With `WAVVON_SMOKE_TS_SDK=<path to the TS SDK dist/index.js>` it also spawns `examples/smoke_tier2_ts_peer.mjs` (node) and trades DMs with the TypeScript SDK in both directions. Step 7f checks that the paired device reads the other device's own messages.

## Rules

- **Wire formats**: never invent one. A new signed byte sequence needs a server-side change and a vector first.
- **Capabilities, never versions.** A feature needing a string the hub lacks returns `Error::UnsupportedByHub`.
- **Transient is never an answer.** 429, 5xx, timeouts and socket drops end as `Error::Transient`, not `None`,
  empty or false.
- **Unknown is loud.** Unmatched WebSocket types are `Event::Unknown { kind, raw }`; no `_ => {}`.
- **The seed never leaves the process.** No `is_bot`; a program is not a kind of account.
- **Webhook verifiers take the hub key the caller trusts**, never the key named in the request.
- No `#[allow(dead_code)]`; delete what a lint flags. Comments in English, only for a non-obvious why.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Facts that cost time

- `tagged-v2` (Wavvon-server#294) signs the hub key from `/info`, never one from the challenge response;
  `wavvon_identity::bound_auth_challenge_signing_bytes` builds the bytes.
- The challenge is **hex**: decode it and sign the bytes. The OpenAPI text saying "UTF-8 bytes of the string" is stale.
- `hub_event` and `resume` work only on a socket whose identity had an app profile when it connected: register first.
- The hub answers `app_join` itself; the host side is `app_announce`/`app_dismiss` plus `mini_app_message`.
- `GET /me/events` reads the audit log (Wavvon-server#183): `hub_event` envelopes after a `seq` cursor, 410 outside the 72-hour window, no ack.
- A fresh hub has no channel; the smoke example creates one.

## Releasing

Bump `version` in `Cargo.toml` on `develop`, open a PR from `develop` to
`main`; a maintainer merges it with a merge commit. `.github/workflows/release.yml`
then runs on `main`: if tag `v<version>` does not exist a `build` job with no
credentials runs the check and `cargo package`; a separate `publish` job (environment
`release`, the only one holding `id-token: write`) runs `cargo publish --no-verify`, so no
dependency code runs while it holds the token. It publishes to crates.io through trusted publishing (`rust-lang/crates-io-auth-action`
exchanges the workflow's OIDC identity for a short-lived token; nothing is
stored), tags the commit and creates the GitHub release. A version already on
crates.io is only tagged. The `wavvon-identity` dependency carries both a
`version` and a pinned `git` rev: builds use the rev, `cargo publish` strips it
and depends on the crates.io version, so keep the two in step.
