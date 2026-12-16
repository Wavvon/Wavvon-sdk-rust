//! One-off import of the Wavvon desktop client's DM state files into a
//! [`StateStore`]. The desktop keeps `dr_sessions.json` (conversation id to
//! ratchet session), `dh_pins.json` (peer key to pinned DH key) and the own
//! sent-plaintext file (message id to plaintext). The session shape is the
//! one the SDK stores under `dr/<conv>`, so nothing is converted: each entry
//! is validated and written under the SDK's key. Losing a session leaves its
//! conversation unreadable, hence a refusal of the whole import when any entry
//! is malformed, rather than a partial one.

use std::collections::HashMap;

use serde::Deserialize;

use crate::dh::pin_key;
use crate::dm::{DmPlaintext, DrSession};
use crate::error::{Error, Result};
use crate::store::{put_json, StateStore};

/// The contents of the desktop's files; `None` for a file that does not exist.
#[derive(Clone, Copy, Debug, Default)]
pub struct DesktopDmState<'a> {
    pub dr_sessions: Option<&'a str>,
    pub dh_pins: Option<&'a str>,
    pub own_plaintexts: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub sessions: usize,
    pub pins: usize,
    pub own_plaintexts: usize,
    /// Entries the store already held: newer state wins, nothing is overwritten.
    pub skipped: usize,
}

// Entries written before attachments were stashed are bare strings.
#[derive(Deserialize)]
#[serde(untagged)]
enum Stashed {
    Full(DmPlaintext),
    Text(String),
}

fn parse<T: serde::de::DeserializeOwned>(
    what: &str,
    text: Option<&str>,
) -> Result<HashMap<String, T>> {
    match text {
        None => Ok(HashMap::new()),
        Some(t) => serde_json::from_str(t)
            .map_err(|e| Error::Decode(format!("desktop {what} file is not valid: {e}"))),
    }
}

/// Copies the desktop's DM state into `store`. Run it once, before the first
/// [`Dms`](crate::Dms) over that store reads.
pub fn import_desktop_state(
    store: &dyn StateStore,
    state: &DesktopDmState<'_>,
) -> Result<ImportReport> {
    let sessions: HashMap<String, DrSession> = parse("dr_sessions", state.dr_sessions)?;
    let pins: HashMap<String, String> = parse("dh_pins", state.dh_pins)?;
    let own: HashMap<String, Stashed> = parse("own plaintext", state.own_plaintexts)?;
    let mut report = ImportReport::default();
    let mut put = |key: String, write: &dyn Fn(&str) -> Result<()>, n: &mut usize| -> Result<()> {
        if store.get(&key)?.is_some() {
            report.skipped += 1;
            return Ok(());
        }
        write(&key)?;
        *n += 1;
        Ok(())
    };
    let (mut s, mut p, mut o) = (0, 0, 0);
    for (conv, session) in &sessions {
        put(
            format!("dr/{conv}"),
            &|k| put_json(store, k, session),
            &mut s,
        )?;
    }
    for (pubkey, dh) in &pins {
        put(
            pin_key(pubkey),
            &|k| Ok(store.put(k, dh.as_bytes())?),
            &mut p,
        )?;
    }
    for (id, stashed) in own {
        let plain = match stashed {
            Stashed::Full(p) => p,
            Stashed::Text(content) => DmPlaintext::text(content),
        };
        put(format!("own/{id}"), &|k| put_json(store, k, &plain), &mut o)?;
    }
    report.sessions = s;
    report.pins = p;
    report.own_plaintexts = o;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{get_json, MemoryStore};

    const SESSIONS: &str = r#"{
      "conv-1": {
        "rk": "01", "cks": "02", "ckr": null, "ns": 3, "nr": 1, "pn": 0,
        "dhs_priv": "03", "dhs_pub": "04", "dhr": "05",
        "mkskipped": { "05:0": "06" }
      }
    }"#;

    #[test]
    fn desktop_files_land_under_the_sdk_keys_unchanged() {
        let store = MemoryStore::default();
        let report = import_desktop_state(
            &store,
            &DesktopDmState {
                dr_sessions: Some(SESSIONS),
                dh_pins: Some(r#"{ "alice": "aa" }"#),
                own_plaintexts: Some(
                    r#"{ "m1": "old bare string", "m2": { "content": "hi", "attachments": [{ "id": "a" }] } }"#,
                ),
            },
        )
        .unwrap();
        assert_eq!(
            report,
            ImportReport {
                sessions: 1,
                pins: 1,
                own_plaintexts: 2,
                skipped: 0
            }
        );
        let session: serde_json::Value = get_json(&store, "dr/conv-1").unwrap().unwrap();
        assert_eq!(
            session,
            serde_json::from_str::<serde_json::Value>(SESSIONS).unwrap()["conv-1"]
        );
        assert_eq!(store.get("dh-pin/alice").unwrap().unwrap(), b"aa");
        let m1: DmPlaintext = get_json(&store, "own/m1").unwrap().unwrap();
        assert_eq!(m1, DmPlaintext::text("old bare string"));
        let m2: DmPlaintext = get_json(&store, "own/m2").unwrap().unwrap();
        assert_eq!((m2.content.as_str(), m2.attachments.len()), ("hi", 1));
    }

    #[test]
    fn existing_state_is_kept_and_a_malformed_file_writes_nothing() {
        let store = MemoryStore::default();
        store.put("dh-pin/alice", b"newer").unwrap();
        let report = import_desktop_state(
            &store,
            &DesktopDmState {
                dh_pins: Some(r#"{ "alice": "aa" }"#),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!((report.pins, report.skipped), (0, 1));
        assert_eq!(store.get("dh-pin/alice").unwrap().unwrap(), b"newer");

        let err = import_desktop_state(
            &store,
            &DesktopDmState {
                dr_sessions: Some(SESSIONS),
                dh_pins: Some("not json"),
                own_plaintexts: None,
            },
        );
        assert!(err.is_err());
        assert!(store.get("dr/conv-1").unwrap().is_none());
    }
}
