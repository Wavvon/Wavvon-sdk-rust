//! Tier-2 smoke against a real hub: the identity layer and E2E DMs that the
//! in-process fakes can only imitate. Mirrors the TypeScript SDK's
//! `test/smoke-tier2.mjs`.
//!
//!   WAVVON_SMOKE_HUB=http://localhost:3300 [WAVVON_SMOKE_INVITE=code] \
//!   [WAVVON_SMOKE_TS_SDK=<path to @wavvon/sdk dist/index.js>] \
//!   cargo run --example smoke_tier2
//!
//! Needs a hub that is not invite-only (or an invite in `WAVVON_SMOKE_INVITE`).
//! Every identity is fresh and random. With `WAVVON_SMOKE_TS_SDK` set, a node
//! process running the TypeScript SDK trades DMs with the Rust SDK.

use std::future::Future;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::RngExt;
use wavvon_sdk::control::get_control_chain;
use wavvon_sdk::devices::{
    list_device_certs, list_device_revocations, register_device_cert, revoke_device,
};
use wavvon_sdk::dm::MessagesPage;
use wavvon_sdk::history::HistoryMessage;
use wavvon_sdk::home_hub::{get_home_hub_designation, publish_home_hubs};
use wavvon_sdk::identity_control::{
    controller_candidates, offer_to_become_master, refresh_control, transfer_control,
};
use wavvon_sdk::pairing::{
    approve_pairing, await_pairing_claim, await_pairing_complete, claim_pairing,
    create_pairing_offer, parse_pairing_code, ApprovePairing, CreatePairingOffer, PairedDevice,
    PairingPollOptions,
};
use wavvon_sdk::pow::{solve_security_level, verify_security_level};
use wavvon_sdk::prefs_blob::PrefsBlobSync;
use wavvon_sdk::recovery::{
    cancel_recovery, phrase_factor, policy_hubs, publish_recovery_policy, start_recovery,
    PolicyDraft, RecoveryPhrase, RequestState, StartRecovery,
};
use wavvon_sdk::{
    AuthSession, Client, ClientMessage, ConnectOptions, CreateIdentityOptions, DmMessage, Error,
    Event, EventsOptions, HubCallOptions, Identity, SessionHook,
};

type E = Box<dyn std::error::Error>;
type Res<T = String> = Result<T, E>;

fn seed() -> [u8; 32] {
    let mut s = [0u8; 32];
    rand::rng().fill(&mut s);
    s
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

macro_rules! must {
    ($cond:expr, $($msg:tt)+) => {
        if !$cond {
            return Err(format!($($msg)+).into());
        }
    };
}

struct Report {
    results: Vec<(String, bool)>,
}

impl Report {
    async fn step(&mut self, name: &str, f: impl Future<Output = Res>) -> bool {
        let out = f.await;
        // The hub's limiter is burst 30, then 10/s.
        tokio::time::sleep(Duration::from_millis(300)).await;
        match out {
            Ok(note) => {
                if note.is_empty() {
                    println!("PASS {name}");
                } else {
                    println!("PASS {name} - {note}");
                }
                self.results.push((name.into(), true));
                true
            }
            Err(e) => {
                println!("FAIL {name}\n     {e}\n     {e:?}");
                self.results.push((name.into(), false));
                false
            }
        }
    }
}

fn texts(msgs: &[DmMessage]) -> Vec<String> {
    msgs.iter()
        .map(|m| match &m.content {
            Ok(p) => p.content.clone(),
            Err(e) => format!("ERR({e})"),
        })
        .collect()
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v
}

async fn connect(hub: &str, identity: Identity, invite: &Option<String>) -> Res<Client> {
    let opts = ConnectOptions {
        invite_code: invite.clone(),
        ..Default::default()
    };
    Ok(Client::connect(hub, identity, opts).await?)
}

async fn me_key(c: &Client) -> Res {
    let me = c
        .call(|api| async move { api.get_me().send().await })
        .await?
        .into_inner();
    let v = serde_json::to_value(&me)?;
    Ok(v["public_key"].as_str().unwrap_or_default().to_string())
}

async fn open_socket(c: &Client) -> Res<wavvon_sdk::EventStream> {
    let stream = c.events(EventsOptions::default());
    stream.when_open(Duration::from_secs(10)).await?;
    tokio::time::sleep(Duration::from_millis(500)).await;
    Ok(stream)
}

#[tokio::main]
async fn main() -> Result<(), E> {
    let hub = std::env::var("WAVVON_SMOKE_HUB")
        .unwrap_or_else(|_| "http://localhost:3300".into())
        .trim_end_matches('/')
        .to_string();
    let invite = std::env::var("WAVVON_SMOKE_INVITE").ok();
    let call = HubCallOptions::default();
    let poll = PairingPollOptions {
        call: call.clone(),
        interval: Duration::from_millis(500),
        timeout: Duration::from_secs(30),
    };
    let hubs = vec![hub.clone()];

    let info: serde_json::Value = reqwest::get(format!("{hub}/info")).await?.json().await?;
    println!(
        "hub {} {}, invite_only={}, min_security_level={}",
        info["name"], info["version"], info["invite_only"], info["min_security_level"]
    );

    let mut r = Report { results: vec![] };
    let keys_a = new_identity("smoke A")?;
    let id_a = keys_a.identity_id();
    let bare_seed = seed();
    let mut a = None::<Client>;
    let mut paired = None::<PairedDevice>;
    let mut d = None::<Client>;

    r.step("1 login + session adoption (a bare key)", async {
        let sessions = std::sync::Arc::new(std::sync::Mutex::new(Vec::<AuthSession>::new()));
        let log = sessions.clone();
        let opts = ConnectOptions {
            invite_code: invite.clone(),
            on_session: Some(SessionHook::new(move |s| {
                log.lock().unwrap().push(s.clone())
            })),
            ..Default::default()
        };
        let c = Client::connect(&hub, Identity::from_seed(bare_seed), opts).await?;
        let s = c.session().ok_or("no session after login")?;
        must!(
            sessions.lock().unwrap().len() == 1,
            "on_session fired {} times after login",
            sessions.lock().unwrap().len()
        );
        let adopted_log = std::sync::Arc::new(std::sync::Mutex::new(0u32));
        let counter = adopted_log.clone();
        let c2 = Client::connect(
            &hub,
            Identity::from_seed(bare_seed),
            ConnectOptions {
                session: Some(s.clone()),
                on_session: Some(SessionHook::new(move |_| *counter.lock().unwrap() += 1)),
                ..Default::default()
            },
        )
        .await?;
        must!(
            c2.session().as_ref() == Some(&s),
            "adopted client lost the session"
        );
        let me = me_key(&c2).await?;
        must!(
            *adopted_log.lock().unwrap() == 0,
            "on_session fired for an adopted session"
        );
        must!(
            sessions.lock().unwrap().len() == 1,
            "original on_session fired again"
        );
        must!(me == s.canonical_pubkey, "GET /me answered {me}");
        Ok(format!(
            "canonical {}, scope {}",
            &s.canonical_pubkey[..12],
            s.scope
        ))
    })
    .await;

    r.step("2 proof of work", async {
        let required = info["min_security_level"].as_u64().unwrap_or(0) as u32;
        let level = if required > 0 { required } else { 8 };
        let s = seed();
        let id = Identity::from_seed(s);
        let pubkey = id.public_key_hex();
        let key = pubkey.clone();
        let proof = tokio::task::spawn_blocking(move || solve_security_level(&key, level)).await?;
        must!(
            proof.level >= level,
            "solved level {} < {level}",
            proof.level
        );
        must!(
            verify_security_level(&pubkey, proof.nonce, level),
            "verify_security_level disagrees with the solver"
        );
        let c = connect_with(&hub, id, &invite, Some(proof)).await?;
        let key = me_key(&c).await?;
        must!(key == pubkey, "GET /me answered {key}");
        Ok(format!(
            "level {level}, solved {} at nonce {}",
            proof.level, proof.nonce
        ))
    })
    .await;

    r.step("3a master login presents the chain", async {
        let c = connect(&hub, keys_a.clone(), &invite).await?;
        let canonical = c.canonical_pubkey().unwrap_or_default();
        must!(
            canonical == id_a,
            "canonical {canonical}, expected the identity id {id_a}"
        );
        let cert = keys_a.subkey_cert().ok_or("the master has no cert")?;
        register_device_cert(&c, &cert).await?;
        let chain = get_control_chain(&hub, &id_a, &call)
            .await?
            .ok_or("the hub does not serve the chain")?;
        must!(
            chain.sequence() == 0
                && chain.head_controller() == keys_a.chain().unwrap().head_controller(),
            "the hub does not serve the genesis chain"
        );
        let certs = list_device_certs(&hub, &id_a, &call).await?;
        must!(
            certs
                .iter()
                .any(|c| c.subkey_pubkey == keys_a.public_key_hex()),
            "certs: {certs:?}"
        );
        a = Some(c);
        Ok(format!("identity {}", &id_a[..12]))
    })
    .await;

    r.step(
        "3b nothing is chosen for the user: no home hub until the master names one",
        async {
            let none =
                get_home_hub_designation(&hub, &id_a, keys_a.chain().as_ref(), &call).await?;
            must!(
                none.is_none(),
                "a home hub list exists before anyone chose one"
            );
            let e = create_pairing_offer(&keys_a, &[], CreatePairingOffer::default(), &call).await;
            must!(
                matches!(e, Err(Error::NoHomeHub)),
                "pairing started with no home hub: {e:?}"
            );
            Ok(String::new())
        },
    )
    .await;

    r.step("3c master names this hub as home hub", async {
        let out = publish_home_hubs(&keys_a, &hubs, &[], &call).await?;
        must!(
            out.fan_out.accepted.len() == 1,
            "failed: {:?}",
            out.fan_out.failed
        );
        let got = get_home_hub_designation(&hub, &id_a, keys_a.chain().as_ref(), &call)
            .await?
            .ok_or("designation not readable")?;
        must!(
            got.signature == out.list.signature && got.control_seq == 0,
            "read back {got:?}"
        );
        Ok(format!("hubs {:?}", got.hubs))
    })
    .await;

    r.step("4a pairing flow", async {
        let mut host =
            create_pairing_offer(&keys_a, &hubs, CreatePairingOffer::default(), &call).await?;
        let offer = parse_pairing_code(&host.code, now())?;
        must!(
            offer.identity_id == id_a && offer.control_seq == 0,
            "the offer names the wrong identity or era"
        );
        let blob_key = keys_a.blob_key().ok_or("the master holds no blob key")?;
        let existing = async {
            let claim = await_pairing_claim(&mut host, &poll).await?;
            approve_pairing(
                &host,
                &keys_a,
                &claim,
                ApprovePairing {
                    now: now(),
                    history: Some(vec![HistoryMessage {
                        conv_id: "smoke-conv".into(),
                        message_id: "smoke-message".into(),
                        sender: id_a.clone(),
                        created_at: now() as i64,
                        content: "history before pairing".into(),
                        attachments: vec![],
                    }]),
                    ..Default::default()
                },
                &call,
            )
            .await?;
            Ok::<_, wavvon_sdk::Error>(claim)
        };
        let newcomer = async {
            let claimed = claim_pairing(&offer, "smoke device D", None, &call).await?;
            let done = await_pairing_complete(&claimed, &poll).await?;
            Ok::<_, wavvon_sdk::Error>((claimed, done))
        };
        let (claim, (claimed, done)) = tokio::try_join!(existing, newcomer)?;
        must!(
            claim.fingerprint == claimed.fingerprint,
            "fingerprints differ"
        );
        must!(
            done.history
                .as_ref()
                .and_then(|h| h.first())
                .map(|m| m.content.as_str())
                == Some("history before pairing"),
            "history not handed over: {:?} {:?}",
            done.history,
            done.history_error
        );
        must!(done.blob_key == Some(blob_key), "blob key not handed over");
        must!(
            !done.identity.is_master() && done.identity.identity_id() == id_a,
            "the paired device is not a linked device of A"
        );
        paired = Some(done);
        Ok(format!("fingerprint {}", claim.fingerprint))
    })
    .await;

    r.step("4b paired device login", async {
        let p = paired.as_ref().ok_or("no paired device")?;
        let device_key = p.identity.public_key_hex();
        let c = connect(&hub, p.identity.clone(), &invite).await?;
        let canonical = c.canonical_pubkey().unwrap_or_default();
        must!(canonical == id_a, "canonical {canonical}; identity {id_a}");
        register_device_cert(&c, &p.cert).await?;
        let certs = list_device_certs(&hub, &id_a, &call).await?;
        must!(
            certs.iter().any(|c| c.subkey_pubkey == device_key),
            "the paired device is not in the device list"
        );
        d = Some(c);
        Ok("canonical = the identity id".into())
    })
    .await;

    let revoked = Identity::from_seed(seed()).public_key_hex();
    r.step("4c revocation by the master only", async {
        let (entry, fan) = revoke_device(&keys_a, &revoked, &hubs, Some(now()), &call).await?;
        must!(fan.accepted.len() == 1, "failed: {:?}", fan.failed);
        let revs = list_device_revocations(&hub, &id_a, &call).await?;
        must!(
            revs.iter()
                .any(|r| r.subkey_pubkey == revoked && r.signature == entry.signature),
            "list: {revs:?}"
        );
        let p = paired.as_ref().ok_or("no paired device")?;
        must!(
            revoke_device(&p.identity, &revoked, &hubs, None, &call)
                .await
                .is_err(),
            "a linked device signed a revocation"
        );
        Ok(format!("{} revocation(s)", revs.len()))
    })
    .await;

    r.step(
        "5 recovery policy, request, a proof, master cancel",
        async {
            let phrases = [RecoveryPhrase::generate(), RecoveryPhrase::generate()];
            let factors = phrases
                .iter()
                .enumerate()
                .map(|(i, p)| phrase_factor(&format!("phrase-{i}"), p))
                .collect();
            let (policy, fan) = publish_recovery_policy(
                &keys_a,
                PolicyDraft {
                    threshold: 2,
                    wait_seconds: 86_400,
                    home_hubs: policy_hubs(&hubs, &call).await?,
                    factors,
                    sequence: None,
                    issued_at: None,
                },
                &call,
            )
            .await?;
            must!(
                fan.accepted.len() == 1,
                "the hub refused the policy: {:?}",
                fan.failed
            );
            let attempt = start_recovery(
                &id_a,
                &hubs,
                StartRecovery {
                    device_label: "smoke recovery".into(),
                    ..Default::default()
                },
                &call,
            )
            .await?;
            // One proof of two: a request with every factor proven is locked,
            // and the hub refuses its cancel by design.
            attempt.prove_phrase(&phrases[0], &call).await?;
            let view = attempt.status(&call).await?;
            must!(
                view.proven_factor_ids.len() == 1,
                "proven: {:?}",
                view.proven_factor_ids
            );
            must!(
                view.vouch.is_none(),
                "the hub vouched before the wait was over"
            );
            let (_, fan) =
                cancel_recovery(&keys_a, attempt.request_hash(), &hubs, None, &call).await?;
            must!(fan.accepted.len() == 1, "the cancel was refused");
            must!(
                attempt.status(&call).await?.state == RequestState::Cancelled,
                "the request is still open"
            );
            Ok(format!(
                "policy v{}, request {} proven then cancelled",
                policy.sequence,
                &attempt.request_id()[..8]
            ))
        },
    )
    .await;

    r.step("6 prefs blob sync, any linked device", async {
        let new_sync =
            |id: &Identity| PrefsBlobSync::new(id.clone(), None, hubs.clone(), call.clone());
        let put = |v: &'static str| {
            move |c: &mut wavvon_sdk::prefs_blob::PrefsBlobContents| {
                c.settings
                    .get_or_insert_with(Default::default)
                    .insert("smoke".into(), v.into());
            }
        };
        let mut stale = new_sync(&keys_a)?;
        let mut p1 = new_sync(&keys_a)?;
        p1.pull().await?;
        must!(p1.push(put("v1")).await?, "first push refused");
        let mut p2 = new_sync(&keys_a)?;
        let snap = p2.pull().await?.ok_or("second client pulled nothing")?;
        must!(
            snap.contents.settings.as_ref().and_then(|s| s.get("smoke")) == Some(&"v1".into()),
            "second client pulled {snap:?}"
        );
        must!(
            !stale.push(put("stale")).await?,
            "a stale push was accepted"
        );
        must!(
            stale.push(put("v2")).await?,
            "the retry after a stale push was refused"
        );
        let again = p2.pull().await?.ok_or("pull after retry empty")?;
        must!(
            again.version == snap.version + 1
                && again
                    .contents
                    .settings
                    .as_ref()
                    .and_then(|s| s.get("smoke"))
                    == Some(&"v2".into()),
            "after retry: {again:?}"
        );
        let p = paired.as_ref().ok_or("no paired device")?;
        let mut pd = new_sync(&p.identity)?;
        let got = pd.pull().await?.ok_or("paired device pulled nothing")?;
        must!(
            got.contents.settings.as_ref().and_then(|s| s.get("smoke")) == Some(&"v2".into()),
            "paired device pulled {got:?}"
        );
        must!(
            pd.push(put("v3")).await?,
            "the paired device could not write"
        );
        Ok(format!(
            "v{} -> stale refused -> v{}, the paired device reads and writes it",
            snap.version, again.version
        ))
    })
    .await;

    // DMs
    let keys_b = new_identity("smoke B")?;
    let id_b = keys_b.identity_id();
    let keys_c = new_identity("smoke C")?;
    let id_c = keys_c.identity_id();
    let mut b = None::<Client>;
    let mut c = None::<Client>;
    let mut conv = None::<String>;
    let mut conv_dc = None::<String>;

    r.step("7a publish device keys (the paired device's too)", async {
        let cb = connect(&hub, keys_b.clone(), &invite).await?;
        publish_home_hubs(&keys_b, &hubs, &[], &call).await?;
        b = Some(cb);
        a.as_ref().ok_or("no A")?.devices().start().await?;
        b.as_ref().unwrap().devices().start().await?;
        d.as_ref()
            .ok_or("no paired device client")?
            .devices()
            .start()
            .await?;
        let own = a
            .as_ref()
            .unwrap()
            .devices()
            .list(&id_a, &wavvon_sdk::ListOptions::fresh())
            .await?;
        must!(
            own.devices.len() == 2,
            "A lists {} devices",
            own.devices.len()
        );
        Ok(String::new())
    })
    .await;

    r.step("7b A -> B, 3 ratchet messages", async {
        let (a, b) = (a.as_ref().ok_or("no A")?, b.as_ref().ok_or("no B")?);
        let cv = a.dms().create_conversation(&id_b).await?;
        for t in ["one", "two", "three"] {
            a.dms().send_text(&cv.id, t).await?;
        }
        let got = b.dms().messages(&cv.id, &MessagesPage::default()).await?;
        let t = texts(&got);
        must!(sorted(t.clone()) == ["one", "three", "two"], "B read {t:?}");
        must!(
            got.iter().all(|m| m.encrypted && m.sender == id_a),
            "not encrypted or wrong sender"
        );
        conv = Some(cv.id);
        Ok(format!("hub order {t:?}"))
    })
    .await;

    r.step("7c B replies, A reads", async {
        let (a, b) = (a.as_ref().ok_or("no A")?, b.as_ref().ok_or("no B")?);
        let cv = conv.as_ref().ok_or("no conversation")?;
        b.dms().send_text(cv, "reply from B").await?;
        let t = texts(&a.dms().poll(cv).await?);
        must!(t.iter().any(|x| x == "reply from B"), "A read {t:?}");
        must!(!t.iter().any(|x| x.starts_with("ERR")), "A read {t:?}");
        Ok(String::new())
    })
    .await;

    r.step(
        "7d C writes to A's identity, the paired device reads",
        async {
            let d = d.as_ref().ok_or("no paired device client")?;
            let cl = connect(&hub, keys_c.clone(), &invite).await?;
            publish_home_hubs(&keys_c, &hubs, &[], &call).await?;
            cl.devices().start().await?;
            let cv = cl.dms().create_conversation(&id_a).await?;
            cl.dms().send_text(&cv.id, "hi paired device").await?;
            let got = d.dms().messages(&cv.id, &MessagesPage::default()).await?;
            must!(
                got.len() == 1 && got[0].sender == id_c,
                "D saw {:?}",
                got.iter().map(|m| m.sender.clone()).collect::<Vec<_>>()
            );
            must!(
                texts(&got) == ["hi paired device"],
                "D read {:?}",
                texts(&got)
            );
            conv_dc = Some(cv.id);
            c = Some(cl);
            Ok(String::new())
        },
    )
    .await;

    r.step("7e paired device replies as the identity, C reads", async {
        let (d, cl) = (d.as_ref().ok_or("no D")?, c.as_ref().ok_or("no C")?);
        let cv = conv_dc.as_ref().ok_or("no D conversation")?;
        let sent = d.dms().send_text(cv, "from the paired device").await?;
        let got: Vec<_> = cl
            .dms()
            .poll(cv)
            .await?
            .into_iter()
            .filter(|m| m.id == sent.id)
            .collect();
        must!(
            got.len() == 1 && got[0].sender == id_a,
            "C saw {:?}",
            got.iter().map(|m| m.sender.clone()).collect::<Vec<_>>()
        );
        must!(
            texts(&got) == ["from the paired device"],
            "C read {:?}",
            texts(&got)
        );
        Ok(String::new())
    })
    .await;

    r.step(
        "7f paired device reads the A<->B conversation, A's own messages included",
        async {
            let d = d.as_ref().ok_or("no D")?;
            let cv = conv.as_ref().ok_or("no conversation")?;
            let got = d.dms().messages(cv, &MessagesPage::default()).await?;
            let t = sorted(texts(&got));
            must!(t == ["one", "reply from B", "three", "two"], "D read {t:?}");
            Ok(format!("{t:?}"))
        },
    )
    .await;

    r.step("8 typed message / dm / dm_typing / control frames", async {
        let (a, b) = (a.as_ref().ok_or("no A")?, b.as_ref().ok_or("no B")?);
        let cv = conv.as_ref().ok_or("no conversation")?;
        let mut stream = open_socket(b).await?;
        let channels = a
            .call(|api| async move { api.list_channels().send().await })
            .await?
            .into_inner();
        let channel = channels
            .iter()
            .find(|c| !c.is_category && c.channel_type == "text")
            .map(|c| c.id.clone())
            .ok_or("no text channel: a fresh hub has none, and its owner makes one")?;
        stream.sender().subscribe(&channel).await?;
        let stream_a = open_socket(a).await?;
        let text = format!("tier2 smoke {}", now());
        let posted = a.send_message(&channel, &text, None).await;
        let post_note = posted.as_ref().err().map(|e| e.to_string());
        stream_a
            .sender()
            .send(ClientMessage::DmTyping {
                conversation_id: cv.clone(),
                typing: true,
            })
            .await?;
        a.dms().send_text(cv, "event smoke").await?;

        let (mut message, mut dm, mut typing) = (false, false, false);
        let mut unknown = vec![];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        while tokio::time::Instant::now() < deadline
            && !((message || post_note.is_some()) && dm && typing)
        {
            let Ok(Some(ev)) =
                tokio::time::timeout(Duration::from_millis(500), stream.next()).await
            else {
                continue;
            };
            match ev? {
                Event::Message {
                    channel_id,
                    message: m,
                } if channel_id == channel && m.content == text => message = true,
                Event::Dm {
                    conversation_id,
                    sender,
                    ..
                } if &conversation_id == cv && sender == id_a => dm = true,
                Event::DmTyping {
                    conversation_id,
                    sender,
                    typing: t,
                    ..
                } if &conversation_id == cv && sender == id_a && t => typing = true,
                Event::Unknown { kind, .. } => unknown.push(kind),
                _ => {}
            }
        }
        let mut problems = vec![];
        if post_note.is_none() && !message {
            problems.push("no message frame".to_string());
        }
        if !dm {
            problems.push("no dm frame".into());
        }
        if !typing {
            problems.push("no dm_typing frame".into());
        }
        let bad: Vec<_> = unknown
            .iter()
            .filter(|k| ["message", "dm", "dm_typing"].contains(&k.as_str()))
            .collect();
        if !bad.is_empty() {
            problems.push(format!("delivered as unknown: {bad:?}"));
        }
        must!(problems.is_empty(), "{}", problems.join("; "));
        if let Some(n) = post_note {
            return Err(format!("dm/dm_typing OK; could not post: {n}").into());
        }
        Ok("message, dm, dm_typing all typed".into())
    })
    .await;

    r.step("9 the master role moves to the paired device", async {
        let p = paired.as_ref().ok_or("no paired device")?;
        let (candidate, fan) = offer_to_become_master(&p.identity, &hubs, &call).await?;
        must!(
            fan.accepted.len() == 1,
            "the candidate was refused: {:?}",
            fan.failed
        );
        let waiting = controller_candidates(&keys_a, &hubs, &call).await?;
        must!(
            waiting
                .iter()
                .any(|w| w.candidate_pubkey == candidate.candidate_pubkey),
            "the master does not see the candidate"
        );
        let before = keys_a.chain().map_or(0, |c| c.sequence());
        let done = transfer_control(&keys_a, &candidate, &hubs, Some(now()), &call).await?;
        must!(done.fan_out.accepted.len() == 1, "the transfer was refused");
        must!(
            !keys_a.is_master(),
            "the old master kept its controller key"
        );
        let seen = refresh_control(&p.identity, &hubs, &call).await?;
        must!(
            seen.change.became_master && p.identity.is_master(),
            "the paired device did not become the master"
        );
        let chain = get_control_chain(&hub, &id_a, &call)
            .await?
            .ok_or("no chain after the transfer")?;
        must!(
            chain.sequence() == before + 1,
            "the hub serves sequence {}",
            chain.sequence()
        );
        Ok("transfer to the linked device, adopted by both".into())
    })
    .await;

    match std::env::var("WAVVON_SMOKE_TS_SDK") {
        Ok(ts) => {
            r.step("10 cross-SDK DMs with the TypeScript SDK", async {
                cross_sdk(&hub, &invite, &ts).await
            })
            .await;
        }
        Err(_) => println!("SKIP 10 cross-SDK DMs (set WAVVON_SMOKE_TS_SDK)"),
    }

    let passed = r.results.iter().filter(|(_, ok)| *ok).count();
    println!("\n{passed}/{} passed", r.results.len());
    std::process::exit(if passed == r.results.len() { 0 } else { 1 })
}

fn new_identity(label: &str) -> Res<Identity> {
    Ok(Identity::create(CreateIdentityOptions {
        device_label: label.into(),
        ..Default::default()
    })?)
}

async fn connect_with(
    hub: &str,
    identity: Identity,
    invite: &Option<String>,
    security: Option<wavvon_sdk::pow::SecurityProof>,
) -> Res<Client> {
    let opts = ConnectOptions {
        invite_code: invite.clone(),
        security,
        ..Default::default()
    };
    Ok(Client::connect(hub, identity, opts).await?)
}

async fn cross_sdk(hub: &str, invite: &Option<String>, ts_sdk: &str) -> Res {
    let keys_x = new_identity("smoke X")?;
    let pub_x = keys_x.identity_id();
    let hubs = vec![hub.to_string()];
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/examples/smoke_tier2_ts_peer.mjs"
    );
    let mut child = Command::new("node")
        .arg(script)
        .env("WAVVON_SMOKE_HUB", hub)
        .env("WAVVON_SMOKE_TS_SDK", ts_sdk)
        .env("PEER_OTHER", &pub_x)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let stdout = child.stdout.take().ok_or("no child stdout")?;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    std::thread::spawn(move || {
        use std::io::BufRead;
        for line in std::io::BufReader::new(stdout)
            .lines()
            .map_while(|l| l.ok())
        {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let result = async {
        let pub_y = next(&mut rx, "READY").await?;
        let x = connect(hub, keys_x.clone(), invite).await?;
        publish_home_hubs(&keys_x, &hubs, &[], &HubCallOptions::default()).await?;
        x.devices().start().await?;
        let cv = x.dms().create_conversation(&pub_y).await?;
        x.dms().send_text(&cv.id, "rust one").await?;
        x.dms().send_text(&cv.id, "rust two").await?;
        let got = next(&mut rx, "GOT").await?;
        must!(
            sorted(serde_json::from_str::<Vec<String>>(&got)?) == ["rust one", "rust two"],
            "TS read {got}"
        );
        next(&mut rx, "REPLIED").await?;
        let t = texts(&x.dms().poll(&cv.id).await?);
        must!(
            t.iter().any(|m| m == "reply from TS") && !t.iter().any(|m| m.starts_with("ERR")),
            "Rust read {t:?}"
        );
        let conv2 = next(&mut rx, "CONV2").await?;
        let t2 = texts(&x.dms().poll(&conv2).await?);
        must!(
            t2 == ["TS first"],
            "Rust read {t2:?} in the TS-opened conversation"
        );
        Ok("Rust -> TS (2 msgs), TS -> Rust reply, TS-opened conversation read by Rust".into())
    }
    .await;
    let _ = child.kill();
    let _ = child.wait();
    result
}

async fn next(rx: &mut tokio::sync::mpsc::UnboundedReceiver<String>, prefix: &str) -> Res {
    loop {
        let line = tokio::time::timeout(Duration::from_secs(60), rx.recv())
            .await
            .map_err(|_| format!("timed out waiting for {prefix} from the TS peer"))?
            .ok_or_else(|| format!("TS peer exited before {prefix}"))?;
        if let Some(rest) = line.strip_prefix(prefix) {
            return Ok(rest.trim().to_string());
        }
    }
}
