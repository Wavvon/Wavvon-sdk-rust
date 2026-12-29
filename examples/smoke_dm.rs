//! Smoke test of E2E DMs against a real hub, with fresh identities each run.
//!
//!   WAVVON_SMOKE_HUB=http://localhost:3400 [WAVVON_SMOKE_SEED=<64 hex>] \
//!   cargo run --example smoke_dm
//!
//! The seed identity (default `5a` repeated) must be a hub owner, so it can
//! mint the invites the others join with: start the hub with
//! `WAVVON_OWNER_PUBKEY` set to its public key.

use std::time::Duration;

use wavvon_sdk::dm::MessagesPage;
use wavvon_sdk::home_hub::publish_home_hubs;
use wavvon_sdk::{
    Client, ConnectOptions, CreateIdentityOptions, Error, Event, EventsOptions, HubCallOptions,
    Identity,
};

type Out = Result<(), Box<dyn std::error::Error>>;

async fn within<T>(what: &str, f: impl std::future::Future<Output = T>) -> Result<T, String> {
    tokio::time::timeout(Duration::from_secs(15), f)
        .await
        .map_err(|_| format!("timed out waiting for {what}"))
}

async fn join(hub: &str, owner: &Client) -> Result<Client, Box<dyn std::error::Error>> {
    let identity = Identity::create(CreateIdentityOptions {
        device_label: "smoke".into(),
        ..Default::default()
    })?;
    let pubkey = identity.public_key_hex();
    let invite = owner
        .call(|api| {
            let pubkey = pubkey.clone();
            async move {
                api.create_invite()
                    .body_map(|b| b.bound_pubkey(Some(pubkey)))
                    .send()
                    .await
            }
        })
        .await?
        .into_inner();
    let opts = ConnectOptions {
        invite_code: Some(invite.code),
        ..Default::default()
    };
    let client = Client::connect(hub, identity.clone(), opts).await?;
    publish_home_hubs(
        &identity,
        &[hub.to_string()],
        &[],
        &HubCallOptions::default(),
    )
    .await?;
    Ok(client)
}

fn text(m: &wavvon_sdk::DmMessage) -> Result<String, Box<dyn std::error::Error>> {
    match &m.content {
        Ok(p) => Ok(p.content.clone()),
        Err(e) => Err(format!("message {} unreadable: {e}", m.id).into()),
    }
}

#[tokio::main]
async fn main() -> Out {
    let hub = std::env::var("WAVVON_SMOKE_HUB").map_err(|_| "set WAVVON_SMOKE_HUB")?;
    let seed = std::env::var("WAVVON_SMOKE_SEED").unwrap_or_else(|_| "5a".repeat(32));
    let owner = Client::connect(
        &hub,
        Identity::from_seed_hex(&seed)?,
        ConnectOptions::default(),
    )
    .await?;
    let a = join(&hub, &owner).await?;
    let b = join(&hub, &owner).await?;
    let c = join(&hub, &owner).await?;
    println!(
        "joined A {} B {} C {}",
        a.identity().identity_id(),
        b.identity().identity_id(),
        c.identity().identity_id()
    );

    a.devices().start().await?;
    b.devices().start().await?;
    let first = b.devices().own_key()?.device_id;
    b.devices().ensure_published().await?;
    assert_eq!(
        b.devices().own_key()?.device_id,
        first,
        "a second publish keeps the device"
    );

    let mut b_events = b.events(EventsOptions::default());
    within("hello", async {
        loop {
            if let Some(Ok(Event::Hello { .. })) = b_events.next().await {
                break;
            }
        }
    })
    .await?;

    // No device published by C: encrypting to it is refused, never downgraded.
    let to_c = a
        .dms()
        .create_conversation(&c.identity().identity_id())
        .await?;
    match a.dms().send_text(&to_c.id, "secret").await {
        Err(Error::RecipientHasNoDevices { .. }) => println!("no device: refused, nothing sent"),
        other => return Err(format!("expected RecipientHasNoDevices, got {other:?}").into()),
    }
    assert!(
        a.dms()
            .messages(&to_c.id, &MessagesPage::default())
            .await?
            .is_empty(),
        "a refused send must leave nothing in the conversation"
    );

    // 1:1: A starts the ratchet, B answers, A ratchets forward.
    let conv = a
        .dms()
        .create_conversation(&b.identity().identity_id())
        .await?;
    let (da, db) = (a.dms(), b.dms());
    a.dms().send_text(&conv.id, "hello B").await?;
    a.dms().send_text(&conv.id, "second").await?;
    match within("a dm event on B", async {
        loop {
            if let Some(Ok(Event::Dm { .. })) = b_events.next().await {
                break;
            }
        }
    })
    .await
    {
        Ok(()) => println!("B's socket announced the new conversation's message"),
        Err(e) => println!("note: {e} (a conversation created after connect)"),
    }
    let got = db.poll(&conv.id).await?;
    let texts: Vec<_> = got.iter().map(text).collect::<Result<_, _>>()?;
    assert_eq!(texts, ["hello B", "second"]);
    assert!(got.iter().all(|m| m.encrypted));
    db.send_text(&conv.id, "hi A").await?;
    let got = da.poll(&conv.id).await?;
    let from_b: Vec<_> = got
        .iter()
        .filter(|m| m.sender == b.identity().identity_id())
        .map(text)
        .collect::<Result<_, _>>()?;
    assert_eq!(from_b, ["hi A"]);
    da.send_text(&conv.id, "third, after the reply").await?;
    let got = db.poll(&conv.id).await?;
    let texts: Vec<_> = got
        .iter()
        .filter(|m| m.sender == a.identity().identity_id())
        .map(text)
        .collect::<Result<_, _>>()?;
    assert_eq!(texts, ["third, after the reply"]);
    // Reading history again does not need the spent keys.
    let again = db
        .messages(&conv.id, &MessagesPage::default())
        .await?
        .iter()
        .filter(|m| m.content.is_ok())
        .count();
    assert!(again >= 3, "history re-read lost messages");
    println!("1:1 double ratchet: round trip, reply, ratchet step, re-read");

    let clear = a
        .dms()
        .send_plaintext(&conv.id, "explicit plaintext")
        .await?;
    let rows = db.messages(&conv.id, &MessagesPage::default()).await?;
    let plain = rows
        .iter()
        .find(|m| m.id == clear.id)
        .ok_or("plaintext row")?;
    assert!(!plain.encrypted && text(plain)? == "explicit plaintext");
    println!("DM SMOKE OK");
    Ok(())
}
