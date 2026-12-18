//! Byte-for-byte checks against the shared vector file owned by Wavvon-server
//! (`crates/identity/wire-vectors.json`). Set WAVVON_WIRE_VECTORS to point at
//! another copy; CI fetches the pinned one.

use std::path::PathBuf;

use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;
use wavvon_sdk::auth::{
    challenge_signing_bytes, Identity, AUTH_CHALLENGE_SCHEME, BOUND_AUTH_CHALLENGE_SCHEME,
};
use wavvon_sdk::error::VerifyError;
use wavvon_sdk::webhooks::{
    delivery_signing_bytes, hmac_sha256, outgoing_signing_key, verify_dispatch,
    verify_outgoing_webhook, DeliveryHeaders,
};

struct Vectors {
    root: Value,
}

fn load() -> Option<Vectors> {
    let path = std::env::var("WAVVON_WIRE_VECTORS").map_or_else(
        |_| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../server/crates/identity/wire-vectors.json")
        },
        PathBuf::from,
    );
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            let root: Value = serde_json::from_str(&text).expect("vectors file is JSON");
            assert_eq!(root["format"], 1, "vector file format changed");
            Some(Vectors { root })
        }
        Err(e) if std::env::var_os("CI").is_some() => {
            panic!("conformance vectors missing at {}: {e}", path.display())
        }
        Err(e) => {
            eprintln!(
                "\n!!!!!! CONFORMANCE SKIPPED: no vectors at {} ({e}) !!!!!!\n",
                path.display()
            );
            None
        }
    }
}

impl Vectors {
    fn resolve(&self, v: &Value) -> Value {
        match v {
            Value::String(s) if s.starts_with('@') => self.root["fixtures"][&s[1..]].clone(),
            Value::Object(m) => Value::Object(
                m.iter()
                    .map(|(k, v)| (k.clone(), self.resolve(v)))
                    .collect(),
            ),
            Value::Array(a) => Value::Array(a.iter().map(|v| self.resolve(v)).collect()),
            other => other.clone(),
        }
    }

    fn vector(&self, name: &str) -> Value {
        self.resolve(&self.root["vectors"][name])
    }
}

fn s(v: &Value) -> &str {
    v.as_str().expect("string")
}

fn unhex(v: &Value) -> Vec<u8> {
    hex::decode(s(v)).expect("hex")
}

#[test]
fn auth_challenge() {
    let Some(vectors) = load() else { return };
    let v = vectors.vector("auth_challenge");
    let challenge = unhex(&v["inputs"]["challenge"]);
    let signing = challenge_signing_bytes(&challenge, Some(AUTH_CHALLENGE_SCHEME), "").unwrap();
    assert_eq!(hex::encode(signing), s(&v["signing_bytes"]));

    let id = Identity::from_seed_hex(s(&v["inputs"]["signer_seed"])).unwrap();
    let sig = id
        .sign_challenge(
            s(&v["inputs"]["challenge"]),
            Some(AUTH_CHALLENGE_SCHEME),
            "",
        )
        .unwrap();
    assert_eq!(sig, s(&v["signature"]));
}

#[test]
fn bound_auth_challenge() {
    let Some(vectors) = load() else { return };
    let v = vectors.vector("bound_auth_challenge");
    let server = s(&v["inputs"]["server_pubkey"]);
    let challenge = unhex(&v["inputs"]["challenge"]);
    let signing =
        challenge_signing_bytes(&challenge, Some(BOUND_AUTH_CHALLENGE_SCHEME), server).unwrap();
    assert_eq!(hex::encode(signing), s(&v["signing_bytes"]));

    let id = Identity::from_seed_hex(s(&v["inputs"]["signer_seed"])).unwrap();
    let sig = id
        .sign_challenge(
            s(&v["inputs"]["challenge"]),
            Some(BOUND_AUTH_CHALLENGE_SCHEME),
            server,
        )
        .unwrap();
    assert_eq!(sig, s(&v["signature"]));
}

#[test]
fn webhook_delivery_hub() {
    let Some(vectors) = load() else { return };
    let v = vectors.vector("webhook_delivery_hub");
    let ts = v["inputs"]["timestamp"].as_u64().unwrap();
    let body = s(&v["inputs"]["body"]).as_bytes();

    let signing = delivery_signing_bytes(ts, body);
    assert_eq!(hex::encode(&signing), s(&v["signing_bytes"]));

    let seed: [u8; 32] = unhex(&v["inputs"]["hub_seed"]).try_into().unwrap();
    let key = SigningKey::from_bytes(&seed);
    assert_eq!(
        hex::encode(key.verifying_key().to_bytes()),
        s(&v["hub_pubkey"])
    );
    assert_eq!(
        hex::encode(key.sign(&signing).to_bytes()),
        s(&v["signature_v1"])
    );

    let ts_text = ts.to_string();
    let headers = DeliveryHeaders {
        hub_pubkey: Some(s(&v["hub_pubkey"])),
        signature_v1: Some(s(&v["signature_v1"])),
        timestamp: Some(&ts_text),
    };
    assert_eq!(
        verify_dispatch(s(&v["hub_pubkey"]), &headers, body, ts + 299),
        Ok(())
    );
    assert_eq!(
        verify_dispatch(s(&v["hub_pubkey"]), &headers, body, ts + 301),
        Err(VerifyError::Stale { skew: 301 })
    );
    assert_eq!(
        v["headers"]["signature_v1"],
        wavvon_sdk::webhooks::HEADER_SIGNATURE_V1
    );
    assert_eq!(
        v["headers"]["timestamp"],
        wavvon_sdk::webhooks::HEADER_TIMESTAMP
    );
    assert_eq!(
        v["headers"]["hub_pubkey"],
        wavvon_sdk::webhooks::HEADER_HUB_PUBKEY
    );
}

#[test]
fn webhook_delivery_outgoing() {
    use base64::Engine;
    let Some(vectors) = load() else { return };
    let v = vectors.vector("webhook_delivery_outgoing");
    let ts = v["inputs"]["timestamp"].as_u64().unwrap();
    let body = s(&v["inputs"]["body"]).as_bytes();
    let shown = s(&v["inputs"]["secret_as_shown"]);

    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(shown)
        .unwrap();
    assert_eq!(hex::encode(&raw), s(&v["inputs"]["raw_secret"]));
    assert_eq!(s(&v["inputs"]["hkdf_salt"]), "wavvon-webhook-signing");
    assert_eq!(s(&v["inputs"]["hkdf_info"]), "");

    let key = outgoing_signing_key(&raw);
    assert_eq!(hex::encode(key), s(&v["signing_key"]));
    let signing = delivery_signing_bytes(ts, body);
    assert_eq!(hex::encode(&signing), s(&v["signing_bytes"]));
    assert_eq!(
        hex::encode(hmac_sha256(&key, &signing)),
        s(&v["signature_v1"])
    );

    let ts_text = ts.to_string();
    let headers = DeliveryHeaders {
        hub_pubkey: None,
        signature_v1: Some(s(&v["signature_v1"])),
        timestamp: Some(&ts_text),
    };
    assert_eq!(verify_outgoing_webhook(shown, &headers, body, ts), Ok(()));
    assert_eq!(
        verify_outgoing_webhook(s(&v["inputs"]["raw_secret"]), &headers, body, ts),
        Err(VerifyError::BadSecret),
        "the hex form of the secret is not the secret as shown"
    );
}

fn seed32(v: &Value) -> [u8; 32] {
    unhex(v).try_into().expect("32 bytes")
}

#[test]
fn master_from_entropy() {
    let Some(vectors) = load() else { return };
    let v = vectors.vector("master_from_entropy");
    let entropy = seed32(&v["inputs"]["entropy"]);
    assert_eq!(
        wavvon_sdk::master::master_public_key(&entropy).unwrap(),
        s(&v["public_key"])
    );
    let master_seed = wavvon_sdk::master::master_seed_from_entropy(&entropy).unwrap();
    assert_eq!(
        wavvon_sdk::master::public_key_of(&master_seed),
        s(&v["public_key"])
    );
}

#[test]
fn master_dh_pubkey() {
    let Some(vectors) = load() else { return };
    let v = vectors.vector("master_dh_pubkey");
    let scalar = wavvon_sdk::master::dh_scalar_from_seed(&seed32(&v["inputs"]["seed"]));
    assert_eq!(
        wavvon_sdk::master::dh_public_key_of(&scalar),
        s(&v["dh_pubkey"])
    );
}

#[test]
fn subkey_cert() {
    use wavvon_sdk::identity_wire::{build_subkey_cert, verify_subkey_cert, SubkeyCertSpec};
    let Some(vectors) = load() else { return };
    let v = vectors.vector("subkey_cert");
    let i = &v["inputs"];
    let cert = build_subkey_cert(
        &seed32(&i["signer_seed"]),
        SubkeyCertSpec {
            subkey_pubkey: s(&i["subkey_pubkey"]).into(),
            device_label: s(&i["device_label"]).into(),
            issued_at: i["issued_at"].as_u64().unwrap(),
            not_after: i["not_after"].as_u64(),
            fallback_hubs: vec![],
        },
    );
    assert_eq!(cert.master_pubkey, s(&i["master_pubkey"]));
    assert_eq!(hex::encode(cert.to_signing_bytes()), s(&v["signing_bytes"]));
    assert_eq!(cert.signature, s(&v["signature"]));
    assert!(verify_subkey_cert(&cert));
    let mut other = cert;
    other.device_label = "other".into();
    assert!(!verify_subkey_cert(&other));
}

#[test]
fn revocation() {
    use wavvon_sdk::identity_wire::{build_revocation, verify_revocation};
    let Some(vectors) = load() else { return };
    let v = vectors.vector("revocation");
    let i = &v["inputs"];
    let entry = build_revocation(
        &seed32(&i["signer_seed"]),
        s(&i["subkey_pubkey"]),
        i["revoked_at"].as_u64().unwrap(),
    );
    assert_eq!(entry.master_pubkey, s(&i["master_pubkey"]));
    assert_eq!(
        hex::encode(entry.to_signing_bytes()),
        s(&v["signing_bytes"])
    );
    assert_eq!(entry.signature, s(&v["signature"]));
    assert!(verify_revocation(&entry));
    let mut late = entry;
    late.revoked_at += 1;
    assert!(!verify_revocation(&late));
}

#[test]
fn pairing_offer() {
    use wavvon_sdk::identity_wire::{build_pairing_offer, verify_pairing_offer};
    let Some(vectors) = load() else { return };
    let v = vectors.vector("pairing_offer");
    let i = &v["inputs"];
    let hubs = i["home_hubs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| s(h).to_string())
        .collect();
    let offer = build_pairing_offer(
        &seed32(&i["signer_seed"]),
        hubs,
        s(&i["pairing_token"]),
        i["issued_at"].as_u64().unwrap(),
        i["expires_at"].as_u64().unwrap(),
    );
    assert_eq!(offer.master_pubkey, s(&i["master_pubkey"]));
    assert_eq!(
        hex::encode(offer.to_signing_bytes()),
        s(&v["signing_bytes"])
    );
    assert_eq!(offer.signature, s(&v["signature"]));
    assert!(verify_pairing_offer(&offer));
    let mut forged = offer;
    forged.home_hubs = vec!["https://evil.example".into()];
    assert!(!verify_pairing_offer(&forged));
}

#[test]
fn pairing_claim() {
    use wavvon_sdk::identity_wire::{build_pairing_claim, verify_pairing_claim};
    let Some(vectors) = load() else { return };
    let v = vectors.vector("pairing_claim");
    let i = &v["inputs"];
    let claim = build_pairing_claim(
        &seed32(&i["signer_seed"]),
        s(&i["pairing_token"]),
        s(&i["subkey_pubkey"]),
        s(&i["device_label"]),
    );
    assert_eq!(
        hex::encode(claim.to_signing_bytes()),
        s(&v["signing_bytes"])
    );
    assert_eq!(claim.proof, s(&v["proof"]));
    assert!(verify_pairing_claim(&claim));
}

#[test]
fn ecies_wrap() {
    use wavvon_sdk::ecies::{unwrap_blob_key, wrap_blob_key_with};
    let Some(vectors) = load() else { return };
    let v = vectors.vector("ecies_wrap");
    let i = &v["inputs"];
    let wrapped = wrap_blob_key_with(
        &seed32(&i["blob_key"]),
        s(&i["recipient_pubkey"]),
        seed32(&i["eph_secret"]),
        unhex(&i["nonce"]).try_into().unwrap(),
    )
    .unwrap();
    assert_eq!(wrapped, s(&v["wrapped"]));
    let subkey_seed = seed32(&vectors.vector("subkey_pubkey")["inputs"]["seed"]);
    assert_eq!(
        unwrap_blob_key(&wrapped, &subkey_seed).unwrap(),
        seed32(&i["blob_key"])
    );
    assert!(unwrap_blob_key(&wrapped, &[9; 32]).is_err());
}

#[test]
fn recovery_request() {
    use wavvon_sdk::identity_wire::sign_recovery_request;
    let Some(vectors) = load() else { return };
    let v = vectors.vector("recovery_request");
    let i = &v["inputs"];
    let bytes = wavvon_identity::recovery_request_signing_bytes(
        s(&i["hub_pubkey"]),
        s(&i["old_pubkey"]),
        s(&i["new_pubkey"]),
    );
    assert_eq!(hex::encode(bytes), s(&v["signing_bytes"]));
    assert_eq!(
        sign_recovery_request(
            &seed32(&i["signer_seed"]),
            s(&i["hub_pubkey"]),
            s(&i["old_pubkey"]),
            s(&i["new_pubkey"]),
        ),
        s(&v["proof"])
    );
}

#[test]
fn recovery_attestation() {
    use wavvon_sdk::identity_wire::sign_recovery_attestation;
    let Some(vectors) = load() else { return };
    let v = vectors.vector("recovery_attestation");
    let i = &v["inputs"];
    let bytes = wavvon_identity::recovery_attestation_signing_bytes(
        s(&i["hub_pubkey"]),
        s(&i["old_pubkey"]),
        s(&i["new_pubkey"]),
        s(&i["request_nonce"]),
    );
    assert_eq!(hex::encode(bytes), s(&v["signing_bytes"]));
    assert_eq!(
        sign_recovery_attestation(
            &seed32(&i["signer_seed"]),
            s(&i["hub_pubkey"]),
            s(&i["old_pubkey"]),
            s(&i["new_pubkey"]),
            s(&i["request_nonce"]),
        ),
        s(&v["signature"])
    );
}

#[test]
fn prefs_blob_key_matches_the_typescript_sdk() {
    use wavvon_sdk::master::{derive_prefs_blob_key, master_seed_from_entropy};
    let master = master_seed_from_entropy(&[
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
        26, 27, 28, 29, 30, 31, 32,
    ])
    .unwrap();
    assert_eq!(
        hex::encode(master),
        "5a5d527b13bccb7a21160cbe6d433b0c59e2793f27df43b74759da500b3b78c0"
    );
    assert_eq!(
        hex::encode(derive_prefs_blob_key(&master)),
        "1b9b7050c27e40bccaef1efec2981dfc4b676093619782655a5427c1d08eaedd"
    );
}

#[test]
fn home_hub_list() {
    use wavvon_sdk::home_hub::{build_home_hub_list, verify_home_hub_list};
    let Some(vectors) = load() else { return };
    let v = vectors.vector("home_hub_list");
    let i = &v["inputs"];
    let hubs = i["hubs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| s(h).to_string())
        .collect();
    let list = build_home_hub_list(
        &seed32(&i["signer_seed"]),
        hubs,
        i["issued_at"].as_u64().unwrap(),
        i["sequence"].as_u64().unwrap(),
    );
    assert_eq!(list.master_pubkey, s(&i["master_pubkey"]));
    assert_eq!(hex::encode(list.to_signing_bytes()), s(&v["signing_bytes"]));
    assert_eq!(list.signature, s(&v["signature"]));
    assert!(verify_home_hub_list(&list));
    let mut bumped = list;
    bumped.sequence = 2;
    assert!(!verify_home_hub_list(&bumped));
}

#[test]
fn prefs_blob() {
    use wavvon_sdk::prefs_blob::{build_prefs_blob, verify_prefs_blob};
    let Some(vectors) = load() else { return };
    let v = vectors.vector("prefs_blob");
    let i = &v["inputs"];
    let blob = build_prefs_blob(
        &seed32(&i["signer_seed"]),
        i["blob_version"].as_u64().unwrap(),
        s(&i["ciphertext"]),
    )
    .unwrap();
    assert_eq!(blob.master_pubkey, s(&i["master_pubkey"]));
    assert_eq!(
        hex::encode(blob.to_signing_bytes().unwrap()),
        s(&v["signing_bytes"])
    );
    assert_eq!(blob.signature, s(&v["signature"]));
    assert!(verify_prefs_blob(&blob));
    let mut other = blob;
    other.ciphertext_hex = hex::encode(b"other");
    assert!(!verify_prefs_blob(&other));
}

#[test]
fn a_blob_the_typescript_sdk_encrypted_opens() {
    use wavvon_sdk::master::{derive_prefs_blob_key, master_seed_from_entropy};
    use wavvon_sdk::prefs_blob::decrypt_prefs_blob;
    let master = master_seed_from_entropy(&[
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
        26, 27, 28, 29, 30, 31, 32,
    ])
    .unwrap();
    let ts = "8ad31bc3b1f53df61319997355c5e6f25c4a4bf3c940b4111fcdd19b61b6223a8f4f06d65283c31578b0e7341eb670f7f6d993429b7b5eb5aa05b2cc05052b420347cea9db66fd35e6b8d5dd017d87a3ecf179dc9bf6ff4bb7ac2bad768651c09955f2176234643a1fea10ba3c6a8d4a6ef27698ef43fb7a9eea03de449ec5b2abdf44ad9384a031100d9d2ab43124ab3d2bc347ff2530064d741e3311590e569a9935c123abb9989856130ddb22ca3e2677118986a67f5eb485317df502a43209176fc834b3c25462bfa8142f31c7a18b6334874f2c47e0380169";
    let opened = decrypt_prefs_blob(ts, &derive_prefs_blob_key(&master)).unwrap();
    assert_eq!(opened.blocked_users, vec!["aa".to_string()]);
    assert_eq!(opened.voice_settings, serde_json::json!({ "gain": 2 }));
    assert_eq!(opened.settings.unwrap()["a"], "b");
    assert_eq!(opened.stickers.unwrap()[0].saved_at, Some(5));
    assert_eq!(opened.extra["future_field"], serde_json::json!({ "x": 1 }));
}

#[test]
fn hub_rotation() {
    let Some(vectors) = load() else { return };
    let v = vectors.vector("hub_rotation");
    let i = &v["inputs"];
    let key = SigningKey::from_bytes(
        &hex::decode(s(&i["signer_seed"]))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let bytes = wavvon_sdk::rotation::rotation_signing_bytes(
        s(&i["old_pubkey"]),
        s(&i["new_pubkey"]),
        i["effective_at"].as_u64().unwrap(),
    );
    assert_eq!(hex::encode(&bytes), s(&v["signing_bytes"]));
    assert_eq!(hex::encode(key.sign(&bytes).to_bytes()), s(&v["signature"]));
    let endorsement = wavvon_sdk::HubKeyRotation {
        old_pubkey: s(&i["old_pubkey"]).to_string(),
        new_pubkey: s(&i["new_pubkey"]).to_string(),
        effective_at: i["effective_at"].as_u64().unwrap(),
        signature: s(&v["signature"]).to_string(),
    };
    assert!(endorsement.verify());
}
