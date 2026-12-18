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
use wavvon_sdk::auth::SubkeyCert;
use wavvon_sdk::devices::{
    ensure_self_device_cert, list_device_certs, list_device_revocations, post_device_revocation,
    EnsureSelfDeviceCert,
};
use wavvon_sdk::dm::MessagesPage;
use wavvon_sdk::history::HistoryMessage;
use wavvon_sdk::home_hub::{ensure_home_hub_designation, get_home_hub_designation};
use wavvon_sdk::identity_wire::build_revocation;
use wavvon_sdk::master::{master_public_key, master_seed_from_entropy, public_key_of};
use wavvon_sdk::pairing::{
    approve_pairing, await_pairing_claim, await_pairing_complete, claim_pairing,
    create_pairing_offer, parse_pairing_code, ApprovePairing, CreatePairingOffer, PairedDevice,
    PairingPollOptions,
};
use wavvon_sdk::pow::{solve_security_level, verify_security_level};
use wavvon_sdk::prefs_blob::{resolve_prefs_targets, PrefsBlobSync, PrefsTargets};
use wavvon_sdk::{
    AuthSession, Client, ClientMessage, ConnectOptions, DmMessage, Event, EventsOptions,
    HubCallOptions, Identity, SessionHook,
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

    let info: serde_json::Value = reqwest::get(format!("{hub}/info")).await?.json().await?;
    println!(
        "hub {} {}, invite_only={}, min_security_level={}",
        info["name"], info["version"], info["invite_only"], info["min_security_level"]
    );

    let mut r = Report { results: vec![] };
    let seed_a = seed();
    let pub_a = public_key_of(&seed_a);
    let master_a = master_public_key(&seed_a)?;
    let mut a = None::<Client>;
    let mut self_cert = None::<SubkeyCert>;
    let mut paired = None::<PairedDevice>;
    let mut d = None::<Client>;

    r.step("1 login + session adoption", async {
        let sessions = std::sync::Arc::new(std::sync::Mutex::new(Vec::<AuthSession>::new()));
        let log = sessions.clone();
        let opts = ConnectOptions {
            invite_code: invite.clone(),
            on_session: Some(SessionHook::new(move |s| {
                log.lock().unwrap().push(s.clone())
            })),
            ..Default::default()
        };
        let c = Client::connect(&hub, Identity::from_seed(seed_a), opts).await?;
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
            Identity::from_seed(seed_a),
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
        a = Some(c);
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
        let pubkey = public_key_of(&s);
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
        let c = connect_with(&hub, Identity::from_seed(s), &invite, Some(proof)).await?;
        let key = me_key(&c).await?;
        must!(key == pubkey, "GET /me answered {key}");
        Ok(format!(
            "level {level}, solved {} at nonce {}",
            proof.level, proof.nonce
        ))
    })
    .await;

    r.step("3a ensure_self_device_cert", async {
        let client = a.as_ref().ok_or("no client A")?;
        let cert = ensure_self_device_cert(
            client,
            &seed_a,
            EnsureSelfDeviceCert {
                existing: None,
                device_label: "smoke A".into(),
                now: now(),
                persist: None,
            },
        )
        .await?;
        must!(
            cert.master_pubkey == master_a && cert.subkey_pubkey == pub_a,
            "cert names the wrong keys"
        );
        self_cert = Some(cert);
        Ok(String::new())
    })
    .await;

    r.step("3b list_device_certs shows it", async {
        let certs = list_device_certs(&hub, &master_a, &call).await?;
        must!(
            certs.iter().any(|c| c.subkey_pubkey == pub_a),
            "list: {certs:?}"
        );
        Ok(format!("{} cert(s)", certs.len()))
    })
    .await;

    r.step("3c login presenting the self cert", async {
        let cert = self_cert.clone().ok_or("no self cert")?;
        let id = Identity::device(seed_a, cert)?;
        let c = connect(&hub, id, &invite).await?;
        let canonical = c.canonical_pubkey().unwrap_or_default();
        must!(
            canonical == pub_a,
            "canonical {canonical}, expected A's key {pub_a}"
        );
        a = Some(c);
        Ok("canonical stays A's key".into())
    })
    .await;

    let revoked = public_key_of(&seed());
    r.step("3d post + list revocation", async {
        let entry = build_revocation(&master_seed_from_entropy(&seed_a)?, &revoked, now());
        post_device_revocation(&hub, &entry, &call).await?;
        let revs = list_device_revocations(&hub, &master_a, &call).await?;
        must!(
            revs.iter()
                .any(|r| r.subkey_pubkey == revoked && r.signature == entry.signature),
            "list: {revs:?}"
        );
        Ok(format!("{} revocation(s)", revs.len()))
    })
    .await;

    r.step("4a pairing flow", async {
        let host =
            create_pairing_offer(&hub, &seed_a, CreatePairingOffer::default(), &call).await?;
        let offer = parse_pairing_code(&host.code, now())?;
        let blob_key =
            wavvon_sdk::master::derive_prefs_blob_key(&master_seed_from_entropy(&seed_a)?);
        let existing = async {
            let claim = await_pairing_claim(&host, &poll).await?;
            approve_pairing(
                &host,
                &seed_a,
                &claim,
                ApprovePairing {
                    now: now(),
                    blob_key: Some(blob_key),
                    history: Some(vec![HistoryMessage {
                        conv_id: "smoke-conv".into(),
                        message_id: "smoke-message".into(),
                        sender: pub_a.clone(),
                        created_at: now() as i64,
                        content: "history before pairing".into(),
                        attachments: vec![],
                    }]),
                    include_attachments: true,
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
        paired = Some(done);
        Ok(format!("fingerprint {}", claim.fingerprint))
    })
    .await;

    r.step("4b paired device login", async {
        let p = paired.as_ref().ok_or("no paired device")?;
        let id = p.identity()?;
        let device_key = id.public_key_hex();
        let c = connect(&hub, id, &invite).await?;
        let canonical = c.canonical_pubkey().unwrap_or_default();
        must!(
            canonical == pub_a,
            "canonical {canonical}; A's key {pub_a}, master {master_a}"
        );
        let certs = list_device_certs(&hub, &master_a, &call).await?;
        must!(
            certs.iter().any(|c| c.subkey_pubkey == device_key),
            "the paired device is not in the device list"
        );
        d = Some(c);
        Ok(format!(
            "canonical = A's account key (master {} linked)",
            &master_a[..12]
        ))
    })
    .await;

    r.step("5 home hub designation", async {
        let list = ensure_home_hub_designation(&hub, &seed_a, now(), &call)
            .await?
            .ok_or("ensure published nothing for a fresh master")?;
        let got = get_home_hub_designation(&hub, &master_a, &call)
            .await?
            .ok_or("designation not readable")?;
        must!(
            got.sequence == list.sequence && got.signature == list.signature,
            "read back {got:?}"
        );
        must!(got.hubs == [hub.clone()], "hubs {:?}", got.hubs);
        must!(
            ensure_home_hub_designation(&hub, &seed_a, now(), &call)
                .await?
                .is_none(),
            "second ensure published again"
        );
        Ok(format!("hubs {:?}", got.hubs))
    })
    .await;

    r.step("6 prefs blob sync", async {
        let targets =
            resolve_prefs_targets(&hub, &master_a, &PrefsTargets::default(), &call).await?;
        must!(targets == [hub.clone()], "targets {targets:?}");
        let new_sync = || PrefsBlobSync::from_entropy(&seed_a, targets.clone(), call.clone());
        let mut stale = new_sync()?;
        let mut p1 = new_sync()?;
        p1.pull().await?;
        must!(
            p1.push(|c| {
                c.settings
                    .get_or_insert_with(Default::default)
                    .insert("smoke".into(), "v1".into());
            })
            .await?,
            "first push refused"
        );
        let mut p2 = new_sync()?;
        let snap = p2.pull().await?.ok_or("second client pulled nothing")?;
        must!(
            snap.contents.settings.as_ref().and_then(|s| s.get("smoke")) == Some(&"v1".into()),
            "second client pulled {snap:?}"
        );
        let put = |v: &'static str| {
            move |c: &mut wavvon_sdk::prefs_blob::PrefsBlobContents| {
                c.settings
                    .get_or_insert_with(Default::default)
                    .insert("smoke".into(), v.into());
            }
        };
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
        let mut ro = PrefsBlobSync::read_only(
            p.blob_key.ok_or("no blob key")?,
            p.cert.master_pubkey.clone(),
            targets.clone(),
            call.clone(),
        );
        let got = ro.pull().await?.ok_or("paired device pulled nothing")?;
        must!(
            got.contents.settings.as_ref().and_then(|s| s.get("smoke")) == Some(&"v2".into()),
            "paired device pulled {got:?}"
        );
        must!(
            ro.push(|_| {}).await.is_err(),
            "a read-only device was allowed to push"
        );
        Ok(format!(
            "v{} -> stale refused -> v{}, paired device reads it, read-only cannot write",
            snap.version, again.version
        ))
    })
    .await;

    // DMs
    let seed_b = seed();
    let pub_b = public_key_of(&seed_b);
    let seed_c = seed();
    let pub_c = public_key_of(&seed_c);
    let mut b = None::<Client>;
    let mut c = None::<Client>;
    let mut conv = None::<String>;
    let mut conv_dc = None::<String>;

    r.step("7a publish device keys", async {
        b = Some(connect(&hub, Identity::from_seed(seed_b), &invite).await?);
        a.as_ref().ok_or("no A")?.devices().start().await?;
        b.as_ref().unwrap().devices().start().await?;
        d.as_ref()
            .ok_or("no paired device client")?
            .devices()
            .start()
            .await?;
        Ok(String::new())
    })
    .await;

    r.step("7b A -> B, 3 ratchet messages", async {
        let (a, b) = (a.as_ref().ok_or("no A")?, b.as_ref().ok_or("no B")?);
        let cv = a.dms().create_conversation(&pub_b).await?;
        for t in ["one", "two", "three"] {
            a.dms().send_text(&cv.id, t).await?;
        }
        let got = b.dms().messages(&cv.id, &MessagesPage::default()).await?;
        let t = texts(&got);
        must!(sorted(t.clone()) == ["one", "three", "two"], "B read {t:?}");
        must!(
            got.iter().all(|m| m.encrypted && m.sender == pub_a),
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

    // The paired device is another device of A's account, with its own device key.
    r.step(
        "7d C writes to A's account, the paired device reads",
        async {
            let d = d.as_ref().ok_or("no paired device client")?;
            let cl = connect(&hub, Identity::from_seed(seed_c), &invite).await?;
            cl.devices().start().await?;
            let cv = cl.dms().create_conversation(&pub_a).await?;
            cl.dms().send_text(&cv.id, "hi paired device").await?;
            let got = d.dms().messages(&cv.id, &MessagesPage::default()).await?;
            must!(
                got.len() == 1 && got[0].sender == pub_c,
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

    r.step("7e paired device replies as the master, C reads", async {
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
            got.len() == 1 && got[0].sender == pub_a,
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

    r.step("8 typed message / dm / dm_typing frames", async {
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
            .ok_or("no text channel")?;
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
                } if &conversation_id == cv && sender == pub_a => dm = true,
                Event::DmTyping {
                    conversation_id,
                    sender,
                    typing: t,
                    ..
                } if &conversation_id == cv && sender == pub_a && t => typing = true,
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

    match std::env::var("WAVVON_SMOKE_TS_SDK") {
        Ok(ts) => {
            r.step("9 cross-SDK DMs with the TypeScript SDK", async {
                cross_sdk(&hub, &invite, &ts).await
            })
            .await;
        }
        Err(_) => println!("SKIP 9 cross-SDK DMs (set WAVVON_SMOKE_TS_SDK)"),
    }

    let passed = r.results.iter().filter(|(_, ok)| *ok).count();
    println!("\n{passed}/{} passed", r.results.len());
    std::process::exit(if passed == r.results.len() { 0 } else { 1 })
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
    let seed_x = seed();
    let seed_y = seed();
    let (pub_x, pub_y) = (public_key_of(&seed_x), public_key_of(&seed_y));
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/examples/smoke_tier2_ts_peer.mjs"
    );
    let mut child = Command::new("node")
        .arg(script)
        .env("WAVVON_SMOKE_HUB", hub)
        .env("WAVVON_SMOKE_TS_SDK", ts_sdk)
        .env("PEER_SEED", hex::encode(seed_y))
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
        next(&mut rx, "READY").await?;
        let x = connect(hub, Identity::from_seed(seed_x), invite).await?;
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
