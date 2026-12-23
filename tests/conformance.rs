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

fn record_of(
    vectors: &Vectors,
    name: &str,
    carried: Vec<String>,
) -> wavvon_identity::ControlRecord {
    let v = vectors.vector(name);
    let i = &v["inputs"];
    wavvon_identity::ControlRecord {
        identity_id: s(&i["identity_id"]).into(),
        sequence: i["sequence"].as_u64().unwrap(),
        prev_hash: i["prev"]
            .as_str()
            .map(|p| s(&vectors.root["vectors"][p]["record_hash"]).to_string())
            .unwrap_or_default(),
        kind: match s(&i["kind"]) {
            "genesis" => wavvon_identity::ControlKind::Genesis,
            "transfer" => wavvon_identity::ControlKind::Transfer,
            _ => wavvon_identity::ControlKind::Recovery,
        },
        controller_pubkey: s(&i["controller_pubkey"]).into(),
        controller_subkey: s(&i["controller_subkey"]).into(),
        carried_subkeys: i["carried_subkeys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| s(k).to_string())
            .collect(),
        carried_records: carried,
        issued_at: i["issued_at"].as_u64().unwrap(),
        evidence_hash: String::new(),
        signature: s(&v["signature"]).into(),
        evidence: None,
    }
}

fn vector_chain(vectors: &Vectors) -> Vec<wavvon_identity::ControlRecord> {
    let idle = vectors.vector("device_idle");
    let i = &idle["inputs"];
    let policy = wavvon_identity::DeviceIdlePolicy {
        identity_id: s(&i["identity_id"]).into(),
        control_seq: i["control_seq"].as_u64().unwrap(),
        device_id: s(&i["device_id"]).into(),
        max_idle_days: i["max_idle_days"].as_u64().unwrap() as u32,
        sequence: i["sequence"].as_u64().unwrap(),
        issued_at: i["issued_at"].as_u64().unwrap(),
        signature: s(&idle["signature"]).into(),
    };
    vec![
        record_of(vectors, "control_genesis", vec![]),
        record_of(
            vectors,
            "control_transfer",
            vec![
                policy.record_hash().unwrap(),
                s(&vectors.vector("recovery_policy")["record_hash"]).to_string(),
            ],
        ),
    ]
}

/// The master device of the vectors' identity at its transfer era: the
/// controller key of the head, and the first device's subkey and cert.
fn vector_master(vectors: &Vectors) -> Identity {
    master_with(vectors, vector_chain(vectors), "controller2_seed")
}

fn master_with(
    vectors: &Vectors,
    control: Vec<wavvon_identity::ControlRecord>,
    controller: &str,
) -> Identity {
    let f = &vectors.root["fixtures"];
    let cert: wavvon_identity::SubkeyCert =
        serde_json::from_value(subkey_cert_json(vectors)).unwrap();
    Identity::load(&wavvon_sdk::IdentityKeyFile {
        format: wavvon_sdk::IDENTITY_KEYS_FORMAT.into(),
        v: 1,
        identity_id: s(&f["genesis_pub"]).into(),
        device_label: "laptop".into(),
        subkey_seed_hex: s(&f["subkey_seed"]).into(),
        cert,
        control,
        controller_seed_hex: Some(s(&f[controller]).into()),
        candidate_seed_hex: None,
        blob_key_hex: None,
        program: false,
    })
    .unwrap()
}

fn subkey_cert_json(vectors: &Vectors) -> Value {
    let v = vectors.vector("subkey_cert");
    let i = &v["inputs"];
    serde_json::json!({
        "identity_id": i["identity_id"],
        "control_seq": i["control_seq"],
        "subkey_pubkey": i["subkey_pubkey"],
        "device_label": i["device_label"],
        "issued_at": i["issued_at"],
        "not_after": i["not_after"],
        "fallback_hubs": i["fallback_hubs"],
        "signature": v["signature"],
    })
}

#[test]
fn the_vector_chain_verifies_and_its_master_is_the_head_controller() {
    let Some(vectors) = load() else { return };
    let chain = wavvon_sdk::control::chain_of(
        s(&vectors.root["fixtures"]["genesis_pub"]),
        &vector_chain(&vectors),
    )
    .unwrap();
    assert_eq!(chain.sequence(), 1);
    for (name, rec) in ["control_genesis", "control_transfer"]
        .iter()
        .zip(chain.records())
    {
        let v = vectors.vector(name);
        assert_eq!(rec.hash().unwrap(), s(&v["record_hash"]));
    }
    let me = vector_master(&vectors);
    assert!(me.is_master());
    assert_eq!(
        me.identity_id(),
        s(&vectors.root["fixtures"]["genesis_pub"])
    );
    assert_eq!(
        me.public_key_hex(),
        s(&vectors.root["fixtures"]["subkey_pub"])
    );
}

#[test]
fn subkey_cert_verifies_live_under_the_head() {
    use wavvon_sdk::identity_wire::verify_subkey_cert;
    let Some(vectors) = load() else { return };
    let chain = vector_master(&vectors).chain().unwrap();
    let v = vectors.vector("subkey_cert");
    let cert: wavvon_identity::SubkeyCert =
        serde_json::from_value(subkey_cert_json(&vectors)).unwrap();
    assert_eq!(hex::encode(cert.to_signing_bytes()), s(&v["signing_bytes"]));
    assert!(verify_subkey_cert(&cert, &chain));
    let mut other = cert;
    other.device_label = "other".into();
    assert!(!verify_subkey_cert(&other, &chain));
}

#[test]
fn home_hub_list_signed_by_the_master_matches() {
    use wavvon_sdk::home_hub::verify_home_hub_list;
    let Some(vectors) = load() else { return };
    let me = vector_master(&vectors);
    let v = vectors.vector("home_hub_list");
    let i = &v["inputs"];
    let list = me
        .sign_home_hub_list(
            i["hubs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|h| s(h).to_string())
                .collect(),
            i["sequence"].as_u64().unwrap(),
            i["issued_at"].as_u64(),
        )
        .unwrap();
    assert_eq!(list.signature, s(&v["signature"]));
    assert!(verify_home_hub_list(&list, &me.chain().unwrap()));
    let mut forged = list;
    forged.hubs = vec!["https://evil.example".into()];
    assert!(!verify_home_hub_list(&forged, &me.chain().unwrap()));
}

#[test]
fn revocation_signed_by_the_master_matches() {
    use wavvon_sdk::identity_wire::verify_revocation;
    let Some(vectors) = load() else { return };
    let me = vector_master(&vectors);
    let v = vectors.vector("revocation");
    let i = &v["inputs"];
    let entry = me
        .sign_revocation(s(&i["subkey_pubkey"]), i["revoked_at"].as_u64())
        .unwrap();
    assert_eq!(entry.signature, s(&v["signature"]));
    assert!(verify_revocation(&entry, &me.chain().unwrap()));
    let mut late = entry;
    late.revoked_at += 1;
    assert!(!verify_revocation(&late, &me.chain().unwrap()));
}

#[test]
fn pairing_offer_and_claim_match() {
    use wavvon_sdk::identity_wire::{
        build_pairing_claim, verify_pairing_claim, verify_pairing_offer,
    };
    let Some(vectors) = load() else { return };
    let me = vector_master(&vectors);
    let v = vectors.vector("pairing_offer");
    let i = &v["inputs"];
    let offer = me
        .sign_pairing_offer(
            i["home_hubs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|h| s(h).to_string())
                .collect(),
            s(&i["pairing_token"]),
            i["issued_at"].as_u64().unwrap(),
            i["expires_at"].as_u64().unwrap(),
        )
        .unwrap();
    assert_eq!(offer.signature, s(&v["signature"]));
    assert!(verify_pairing_offer(&offer, &me.chain().unwrap()));
    let mut forged = offer;
    forged.home_hubs = vec!["https://evil.example".into()];
    assert!(!verify_pairing_offer(&forged, &me.chain().unwrap()));

    let v = vectors.vector("pairing_claim");
    let i = &v["inputs"];
    let claim = build_pairing_claim(
        &seed32(&i["signer_seed"]),
        s(&i["pairing_token"]),
        s(&i["subkey_pubkey"]),
        s(&i["device_label"]),
    );
    assert_eq!(claim.proof, s(&v["proof"]));
    assert!(verify_pairing_claim(&claim));
}

#[test]
fn device_retirement_signed_by_the_master_or_the_device_matches() {
    let Some(vectors) = load() else { return };
    let me = vector_master(&vectors);
    let v = vectors.vector("device_retire");
    let i = &v["inputs"];
    let by_master = me
        .sign_retirement(s(&i["device_id"]), false, i["retired_at"].as_u64())
        .unwrap();
    assert_eq!(by_master.signature, s(&v["signature"]));
    let by_device = me
        .sign_retirement(s(&i["device_id"]), true, i["retired_at"].as_u64())
        .unwrap();
    assert_eq!(by_device.signature, s(&v["signature_by_device"]));
}

#[test]
fn prefs_blob_signed_by_a_linked_device_matches() {
    use wavvon_sdk::prefs_blob::{build_prefs_blob, verify_prefs_blob};
    let Some(vectors) = load() else { return };
    let me = vector_master(&vectors);
    let v = vectors.vector("prefs_blob");
    let i = &v["inputs"];
    let blob = build_prefs_blob(
        &me,
        i["blob_version"].as_u64().unwrap(),
        s(&i["ciphertext"]),
    )
    .unwrap();
    assert_eq!(blob.signature, s(&v["signature"]));
    assert!(verify_prefs_blob(&blob, &me.chain().unwrap()));
    let mut forged = blob;
    forged.blob_version += 1;
    assert!(!verify_prefs_blob(&forged, &me.chain().unwrap()));
}

#[test]
fn the_controller_candidate_offered_by_a_device_matches() {
    let Some(vectors) = load() else { return };
    let f = &vectors.root["fixtures"];
    let v = vectors.vector("controller_candidate");
    let i = &v["inputs"];
    let signature = {
        use ed25519_dalek::Signer;
        let key = SigningKey::from_bytes(&seed32(&i["signer_seed"]));
        hex::encode(key.sign(&unhex(&v["signing_bytes"])).to_bytes())
    };
    assert_eq!(signature, s(&v["signature"]));
    assert_eq!(s(&f["new_pub"]), s(&i["candidate_pubkey"]));
}

#[test]
fn recovery_policy_signed_by_the_master_matches() {
    use wavvon_identity::{Factor, FactorKind, PasskeyCredential, PolicyHub};
    let Some(vectors) = load() else { return };
    // Signed before the transfer that carries it.
    let genesis = vector_chain(&vectors)[..1].to_vec();
    let me = master_with(&vectors, genesis, "controller_seed");
    let v = vectors.vector("recovery_policy");
    let i = &v["inputs"];
    let factors = i["factors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let kind = match s(&f["kind"]) {
                "phrase" => FactorKind::Phrase,
                "totp" => FactorKind::Totp,
                _ => FactorKind::Passkey,
            };
            let public_data = match f["passkeys"].as_array() {
                Some(pks) => pks
                    .iter()
                    .map(|p| {
                        PasskeyCredential {
                            hub_pubkey: s(&p["hub_pubkey"]).into(),
                            rp_id: s(&p["rp_id"]).into(),
                            credential_id_hex: s(&p["credential_id"]).into(),
                            alg: p["alg"].as_i64().unwrap() as i32,
                            public_key_hex: s(&p["public_key"]).into(),
                        }
                        .to_datum()
                    })
                    .collect(),
                None => f["public_data"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|d| s(d).to_string())
                    .collect(),
            };
            Factor {
                factor_id: s(&f["factor_id"]).into(),
                kind,
                admin_hub: None,
                public_data,
            }
        })
        .collect();
    let policy = me
        .sign_recovery_policy(wavvon_sdk::RecoveryPolicyBody {
            sequence: i["sequence"].as_u64().unwrap(),
            threshold: i["threshold"].as_u64().unwrap() as u32,
            wait_seconds: i["wait_seconds"].as_u64().unwrap(),
            home_hubs: i["home_hubs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|h| PolicyHub {
                    url: s(&h["url"]).into(),
                    hub_pubkey: s(&h["hub_pubkey"]).into(),
                })
                .collect(),
            factors,
            issued_at: i["issued_at"].as_u64().unwrap(),
        })
        .unwrap();
    assert_eq!(policy.signature, s(&v["signature"]));
    assert_eq!(policy.record_hash().unwrap(), s(&v["record_hash"]));
}

#[test]
fn recovery_cancel_signed_by_the_master_matches() {
    let Some(vectors) = load() else { return };
    let me = vector_master(&vectors);
    let v = vectors.vector("recovery_cancel");
    let hash = s(&vectors.root["vectors"]["recovery_request"]["request_hash"]).to_string();
    let cancel = me
        .sign_recovery_cancel(&hash, v["inputs"]["cancelled_at"].as_u64())
        .unwrap();
    assert_eq!(cancel.signature, s(&v["signature"]));
    assert!(cancel.verify(&me.chain().unwrap()).is_ok());
}

#[test]
fn the_recovery_phrase_proves_a_factor_as_the_vector_does() {
    use wavvon_sdk::recovery::RecoveryPhrase;
    let Some(vectors) = load() else { return };
    let v = vectors.vector("recovery_phrase");
    let phrase = RecoveryPhrase::from_entropy(seed32(&v["inputs"]["entropy"]));
    assert_eq!(&*phrase.words(), s(&v["words"]));
    assert_eq!(phrase.public_key_hex(), s(&v["ed_public_key"]));
    assert_eq!(phrase.dh_public_key_hex(), s(&v["dh_public_key"]));
    let request_hash = s(&vectors.root["vectors"]["recovery_request"]["request_hash"]);
    let proof = phrase.prove(request_hash, s(&v["inputs"]["factor_id"]));
    match proof {
        wavvon_identity::FactorProof::Phrase { signature, .. } => {
            assert_eq!(signature, s(&v["proof_signature"]))
        }
        other => panic!("not a phrase proof: {other:?}"),
    }
    assert!(RecoveryPhrase::from_words(&phrase.words()).is_ok());
    let factor = wavvon_sdk::recovery::phrase_factor("f-phrase", &phrase);
    let policy = vectors.vector("recovery_policy");
    assert_eq!(
        serde_json::to_value(&factor.public_data).unwrap(),
        policy["inputs"]["factors"][0]["public_data"]
    );
}

fn vector_device_record(vectors: &Vectors) -> wavvon_identity::DeviceKeyRecord {
    let v = vectors.vector("device_dh_key");
    let i = &v["inputs"];
    let me = vector_master(vectors);
    wavvon_sdk::device_keys::build_device_key_record(
        &me,
        me.subkey_cert().unwrap(),
        s(&i["device_id"]),
        s(&i["dh_pubkey"]),
        s(&i["label"]),
        i["issued_at"].as_u64().unwrap(),
    )
}

#[test]
fn device_dh_key_record_matches_and_verifies_under_the_chain() {
    use wavvon_sdk::device_keys::verify_device_record;
    let Some(vectors) = load() else { return };
    let v = vectors.vector("device_dh_key");
    let chain = vector_master(&vectors).chain().unwrap();
    let record = vector_device_record(&vectors);
    assert_eq!(record.signature, s(&v["signature"]));
    assert!(verify_device_record(&record, &chain, 0));
    let mut relabelled = record.clone();
    relabelled.label = "phone".into();
    assert!(!verify_device_record(&relabelled, &chain, 0));
    let mut foreign = record;
    foreign.signer_cert.signature = s(&v["signature"]).into();
    assert!(!verify_device_record(&foreign, &chain, 0));
}

#[test]
fn device_idle_policy_of_the_old_era_verifies_under_the_chain() {
    let Some(vectors) = load() else { return };
    let chain = vector_master(&vectors).chain().unwrap();
    let v = vectors.vector("device_idle");
    let i = &v["inputs"];
    let policy = wavvon_identity::DeviceIdlePolicy {
        identity_id: s(&i["identity_id"]).into(),
        control_seq: i["control_seq"].as_u64().unwrap(),
        device_id: s(&i["device_id"]).into(),
        max_idle_days: i["max_idle_days"].as_u64().unwrap() as u32,
        sequence: i["sequence"].as_u64().unwrap(),
        issued_at: i["issued_at"].as_u64().unwrap(),
        signature: s(&v["signature"]).into(),
    };
    policy.verify(&chain).unwrap();
    let mut changed = policy;
    changed.max_idle_days = 7;
    assert!(changed.verify(&chain).is_err());
}

#[test]
fn the_controlled_identity_signs_the_login_challenge_with_its_subkey() {
    use wavvon_sdk::auth::AUTH_CHALLENGE_SCHEME;
    let Some(vectors) = load() else { return };
    let me = vector_master(&vectors);
    let fixtures = &vectors.root["fixtures"];
    let plain = Identity::from_seed(seed32(&fixtures["subkey_seed"]));
    let challenge = "00".repeat(32);
    assert_eq!(
        me.sign_challenge(&challenge, Some(AUTH_CHALLENGE_SCHEME), "")
            .unwrap(),
        plain
            .sign_challenge(&challenge, Some(AUTH_CHALLENGE_SCHEME), "")
            .unwrap()
    );
    assert!(!plain.is_controlled());
    assert!(plain.subkey_cert().is_none());
}

#[test]
fn a_key_file_whose_cert_is_not_live_under_the_chain_does_not_load() {
    let Some(vectors) = load() else { return };
    let f = &vectors.root["fixtures"];
    let mut cert: wavvon_identity::SubkeyCert =
        serde_json::from_value(subkey_cert_json(&vectors)).unwrap();
    cert.device_label = "tablet".into();
    let file = wavvon_sdk::IdentityKeyFile {
        format: wavvon_sdk::IDENTITY_KEYS_FORMAT.into(),
        v: 1,
        identity_id: s(&f["genesis_pub"]).into(),
        device_label: "laptop".into(),
        subkey_seed_hex: s(&f["subkey_seed"]).into(),
        cert,
        control: vector_chain(&vectors),
        controller_seed_hex: None,
        candidate_seed_hex: None,
        blob_key_hex: None,
        program: false,
    };
    assert!(Identity::load(&file).is_err());
}

#[test]
fn a_friends_acceptance_and_the_policy_commitment_match() {
    use wavvon_identity::{ControlRecord, ControllerKey, SubkeyCert};
    use wavvon_sdk::recovery::{accept_guardian_role, friend_factor, friend_guardian};
    let Some(vectors) = load() else { return };
    let f = &vectors.root["fixtures"];
    let genesis =
        wavvon_identity::Identity::from_secret_key_bytes(&seed32(&f["friend_genesis_seed"]));
    let record = ControlRecord::genesis(
        &genesis,
        s(&f["friend_controller_pub"]),
        s(&f["friend_subkey_pub"]),
        1_700_000_000,
    )
    .unwrap();
    let cert = SubkeyCert::issue(
        &ControllerKey::from_secret_bytes(&seed32(&f["friend_controller_seed"])),
        s(&f["friend_genesis_pub"]),
        0,
        s(&f["friend_subkey_pub"]),
        "friend phone",
        1_700_000_000,
        None,
        vec![],
    );
    let friend = Identity::load(&wavvon_sdk::IdentityKeyFile {
        format: wavvon_sdk::IDENTITY_KEYS_FORMAT.into(),
        v: 1,
        identity_id: s(&f["friend_genesis_pub"]).into(),
        device_label: "friend phone".into(),
        subkey_seed_hex: s(&f["friend_subkey_seed"]).into(),
        cert,
        control: vec![record],
        controller_seed_hex: None,
        candidate_seed_hex: None,
        blob_key_hex: None,
        program: false,
    })
    .unwrap();

    let acc = vectors.vector("guardian_acceptance");
    let ai = &acc["inputs"];
    let acceptance =
        accept_guardian_role(&friend, s(&ai["identity_id"]), ai["accepted_at"].as_u64()).unwrap();
    assert_eq!(acceptance.signature, s(&acc["signature"]));
    acceptance.verify().unwrap();

    let guardian = friend_guardian(s(&ai["identity_id"]), acceptance, vec![]).unwrap();
    assert!(friend_guardian(&"00".repeat(32), guardian.acceptance.clone(), vec![]).is_err());
    let mut named = guardian;
    let ap = vectors.vector("guardian_approval");
    named.salt = s(&ap["inputs"]["salt"]).to_string();
    let factor = friend_factor("f-friend", &named).unwrap();
    assert_eq!(factor.public_data, vec![s(&ap["commitment"]).to_string()]);
}
