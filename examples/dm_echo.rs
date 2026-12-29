//! An echo program over end-to-end encrypted DMs: whoever writes to it gets
//! their own text back, encrypted. Shows the three things a DM program does:
//! publish its device key (and keep the device's lists fresh), learn of new
//! messages from `dm` events, read them with `poll`.
//!
//! The program is a program identity: one device, kept in a key file
//! (`WAVVON_IDENTITY_FILE`, made on the first run; it holds secrets). Its
//! home hub is named explicitly, once, by the program itself: nothing is
//! chosen for it.
//!
//!   WAVVON_HUB=http://localhost:3000 WAVVON_IDENTITY_FILE=echo.identity.json \
//!   [WAVVON_INVITE=code] cargo run --example dm_echo

use wavvon_sdk::home_hub::publish_home_hubs;
use wavvon_sdk::{
    Client, ConnectOptions, CreateIdentityOptions, Event, EventsOptions, HubCallOptions, Identity,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let hub = std::env::var("WAVVON_HUB")?;
    let path = std::env::var("WAVVON_IDENTITY_FILE")?;
    let identity = match std::fs::read_to_string(&path) {
        Ok(json) => Identity::load_json(&json)?,
        Err(_) => {
            let identity = Identity::create_program(CreateIdentityOptions {
                device_label: "dm echo".into(),
                ..Default::default()
            })?;
            std::fs::write(&path, identity.to_json().ok_or("no key file")?)?;
            identity
        }
    };
    let opts = ConnectOptions {
        invite_code: std::env::var("WAVVON_INVITE").ok(),
        ..Default::default()
    };
    let client = Client::connect(&hub, identity.clone(), opts).await?;
    publish_home_hubs(
        &identity,
        std::slice::from_ref(&hub),
        &[],
        &HubCallOptions::default(),
    )
    .await?;
    let dms = client.dms();
    // Without a published device key nobody can encrypt to this program.
    // `start` also reports the device seen now and every 24 hours.
    let devices = client.devices();
    devices.start().await?;
    println!("echoing DMs as {}", identity.identity_id());

    // Start from now: whatever is already there is not echoed.
    for conv in dms.conversations().await? {
        dms.skip_existing(&conv.id).await?;
    }

    let me = identity.identity_id();
    let mut events = client.events(EventsOptions::default());
    loop {
        let event = events.next().await.ok_or("event stream ended")??;
        // `dm_devices_changed` drops the cached device list of that master.
        devices.handle_event(&event).await;
        let conv = match event {
            Event::Dm {
                conversation_id, ..
            } => conversation_id,
            _ => continue,
        };
        for message in dms.poll(&conv).await? {
            if message.sender == me {
                continue;
            }
            match &message.content {
                Ok(body) => {
                    dms.send_text(&conv, &format!("echo: {}", body.content))
                        .await?;
                }
                Err(e) => eprintln!("cannot read {}: {e}", message.id),
            }
        }
    }
}
