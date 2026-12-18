//! The device, DM (envelope v3, ratchet v3, history) and voice vectors of
//! `wire-vectors.json`, asserted against the SDK and the crypto it builds on.

use std::path::PathBuf;

use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;
use wavvon_identity::{
    DeviceIdlePolicy, DeviceKeyRecord, DeviceKeyRetirement, DmEnvelopeV3, DmSlot,
};
use wavvon_sdk::auth::{Identity, SubkeyCert};
use wavvon_sdk::device_keys::{
    build_device_idle_policy, build_device_key_record, build_device_retirement,
    verify_device_record,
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
        Ok(text) => Some(Vectors {
            root: serde_json::from_str(&text).expect("vectors file is JSON"),
        }),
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

fn b32(v: &Value) -> [u8; 32] {
    unhex(v).try_into().expect("32 bytes")
}

fn n32(v: &Value) -> u32 {
    v.as_u64().expect("number") as u32
}

fn x_pub(secret: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::x25519(*secret, x25519_dalek::X25519_BASEPOINT_BYTES)
}

fn subkey_cert(vectors: &Vectors) -> SubkeyCert {
    let v = vectors.vector("subkey_cert");
    let i = &v["inputs"];
    SubkeyCert {
        master_pubkey: s(&i["master_pubkey"]).into(),
        subkey_pubkey: s(&i["subkey_pubkey"]).into(),
        device_label: s(&i["device_label"]).into(),
        issued_at: i["issued_at"].as_u64().unwrap(),
        not_after: None,
        fallback_hubs: vec![],
        signature: s(&v["signature"]).into(),
    }
}

fn check_signed(vectors: &Vectors, name: &str, signing: Vec<u8>) {
    let v = vectors.vector(name);
    assert_eq!(hex::encode(&signing), s(&v["signing_bytes"]), "{name}");
    let key = SigningKey::from_bytes(&b32(&v["inputs"]["signer_seed"]));
    assert_eq!(
        hex::encode(key.sign(&signing).to_bytes()),
        s(&v["signature"]),
        "{name}"
    );
}

#[test]
fn voice_key_wrap_v2() {
    let Some(vectors) = load() else { return };
    let v = vectors.vector("voice_key_wrap_v2");
    let i = &v["inputs"];
    let (a, b) = (
        b32(&i["sender_device_scalar"]),
        b32(&i["recipient_device_scalar"]),
    );
    let key = b32(&i["sender_key"]);
    let salt: [u8; 4] = unhex(&i["nonce_salt"]).try_into().unwrap();
    let nonce: [u8; 12] = unhex(&i["wrap_nonce"]).try_into().unwrap();
    let key_id = n32(&i["key_id"]);
    let channel = s(&i["channel_id"]);
    let ct = wavvon_identity::voice_key_wrap_with_nonce(
        &a,
        &x_pub(&b),
        channel,
        &key,
        &salt,
        key_id,
        &nonce,
    )
    .unwrap();
    assert_eq!(hex::encode(&ct), s(&v["ciphertext"]));
    let opened = wavvon_identity::voice_key_unwrap(&b, &x_pub(&a), channel, &ct, &nonce).unwrap();
    assert_eq!(opened, (key, salt, key_id));
    assert!(wavvon_identity::voice_key_unwrap(&b, &x_pub(&b), channel, &ct, &nonce).is_err());
}

#[test]
fn voice_packets() {
    let Some(vectors) = load() else { return };
    for name in ["voice_packet_ctr0", "voice_packet_ctr7"] {
        let v = vectors.vector(name);
        let i = &v["inputs"];
        let key = b32(&i["sender_key"]);
        let salt: [u8; 4] = unhex(&i["nonce_salt"]).try_into().unwrap();
        let (key_id, ts) = (n32(&i["key_id"]), n32(&i["timestamp"]));
        let ctr = i["counter"].as_u64().unwrap();
        let opus = unhex(&i["opus"]);
        let packet = wavvon_identity::voice_packet_seal(&key, &salt, key_id, ctr, ts, &opus);
        assert_eq!(hex::encode(&packet), s(&v["packet"]), "{name}");
        let opened = wavvon_identity::voice_packet_open(&key, &salt, &packet).unwrap();
        assert_eq!(opened, (key_id, ctr, ts, opus), "{name}");
    }
}

#[test]
fn plaintext_dm_signatures() {
    use wavvon_identity::*;
    let Some(vectors) = load() else { return };
    let i = vectors.vector("federated_plaintext_dm")["inputs"].clone();
    check_signed(
        &vectors,
        "federated_plaintext_dm",
        federated_plaintext_dm_signing_bytes(
            s(&i["conversation_id"]),
            s(&i["kind"]),
            s(&i["content"]),
        ),
    );
    let i = vectors.vector("federated_plaintext_dm_v2")["inputs"].clone();
    let members: Vec<String> = i["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| s(x).to_string())
        .collect();
    check_signed(
        &vectors,
        "federated_plaintext_dm_v2",
        federated_plaintext_dm_v2_signing_bytes(
            s(&i["conversation_id"]),
            s(&i["kind"]),
            s(&i["content"]),
            s(&i["message_id"]),
            i["created_at"].as_u64().unwrap(),
            &members,
        ),
    );
}

fn device_record(vectors: &Vectors) -> DeviceKeyRecord {
    let v = vectors.vector("device_dh_key");
    let i = &v["inputs"];
    build_device_key_record(
        &SigningKey::from_bytes(&b32(&i["signer_seed"])),
        subkey_cert(vectors),
        s(&i["device_id"]),
        s(&i["dh_pubkey"]),
        s(&i["label"]),
        i["issued_at"].as_u64().unwrap(),
    )
}

#[test]
fn device_dh_key() {
    let Some(vectors) = load() else { return };
    let v = vectors.vector("device_dh_key");
    let i = &v["inputs"];
    check_signed(
        &vectors,
        "device_dh_key",
        DeviceKeyRecord::signing_bytes(
            s(&i["master_pubkey"]),
            s(&i["device_id"]),
            s(&i["signer_pubkey"]),
            s(&i["dh_pubkey"]),
            s(&i["label"]),
            i["issued_at"].as_u64().unwrap(),
        ),
    );
    let record = device_record(&vectors);
    assert_eq!(record.signature, s(&v["signature"]));
    assert!(verify_device_record(&record, 0));
    let mut relabelled = record.clone();
    relabelled.label = "phone".into();
    assert!(!verify_device_record(&relabelled, 0));
    let mut foreign = record;
    foreign.signer_cert.signature = s(&v["signature"]).into();
    assert!(!verify_device_record(&foreign, 0));
    let alice = b32(&vectors.vector("dr_session_v3")["inputs"]["alice_device_scalar"]);
    assert_eq!(
        hex::encode(wavvon_identity::dm::device_dh_public(&alice)),
        s(&i["dh_pubkey"])
    );
}

#[test]
fn device_retire_and_idle() {
    let Some(vectors) = load() else { return };
    let record = device_record(&vectors);
    for name in ["device_retire", "device_idle"] {
        let v = vectors.vector(name);
        let i = &v["inputs"];
        let master = SigningKey::from_bytes(&b32(&i["signer_seed"]));
        let device = SigningKey::from_bytes(&b32(&i["device_signer_seed"]));
        let (mk, id) = (s(&i["master_pubkey"]), s(&i["device_id"]));
        if name == "device_retire" {
            let at = i["retired_at"].as_u64().unwrap();
            check_signed(
                &vectors,
                name,
                DeviceKeyRetirement::signing_bytes(mk, id, at),
            );
            let by_master = build_device_retirement(&master, mk, id, at);
            let by_device = build_device_retirement(&device, mk, id, at);
            assert_eq!(by_master.signature, s(&v["signature"]));
            assert_eq!(by_device.signature, s(&v["signature_by_device"]));
            by_master.verify(None).unwrap();
            by_device.verify(Some(&record)).unwrap();
            assert!(by_device.verify(None).is_err());
        } else {
            let (days, seq, at) = (
                n32(&i["max_idle_days"]),
                i["sequence"].as_u64().unwrap(),
                i["issued_at"].as_u64().unwrap(),
            );
            check_signed(
                &vectors,
                name,
                DeviceIdlePolicy::signing_bytes(mk, id, days, seq, at),
            );
            let by_master = build_device_idle_policy(&master, mk, id, days, seq, at);
            let by_device = build_device_idle_policy(&device, mk, id, days, seq, at);
            assert_eq!(by_master.signature, s(&v["signature"]));
            assert_eq!(by_device.signature, s(&v["signature_by_device"]));
            by_master.verify(None).unwrap();
            by_device.verify(Some(&record)).unwrap();
            let mut changed = by_device;
            changed.max_idle_days = 7;
            assert!(changed.verify(Some(&record)).is_err());
        }
    }
}

#[test]
fn dm_envelope_v3() {
    use wavvon_identity::dm::*;
    let Some(vectors) = load() else { return };
    let v = vectors.vector("dm_envelope_v3");
    let i = &v["inputs"];
    let k = b32(&i["message_key"]);
    let nonce: [u8; 12] = unhex(&i["body_nonce"]).try_into().unwrap();
    let (conv, mid) = (s(&i["conversation_id"]), s(&i["message_id"]));
    let plaintext = s(&i["plaintext"]).as_bytes();
    let body = dm_v3_body_seal(&k, &nonce, conv, mid, plaintext).unwrap();
    assert_eq!(hex::encode(&body), s(&v["body_ciphertext"]));
    assert_eq!(
        dm_v3_body_open(&k, &nonce, conv, mid, &body).unwrap(),
        plaintext
    );
    assert!(dm_v3_body_open(&k, &nonce, conv, "another-id", &body).is_err());
    let slots: Vec<DmSlot> = i["slots"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(n, slot)| {
            let mk = b32(&slot["message_key"]);
            let ct = dm_v3_slot_seal(&mk, &k).unwrap();
            assert_eq!(hex::encode(&ct), s(&v["slot_key_ciphertexts"][n]));
            assert_eq!(dm_v3_slot_open(&mk, &ct).unwrap(), k);
            DmSlot {
                device_id: s(&slot["device_id"]).into(),
                dh_pubkey_hex: s(&slot["dh_pubkey"]).into(),
                message_index: n32(&slot["message_index"]),
                prev_count: n32(&slot["prev_count"]),
                key_ct_hex: hex::encode(ct),
            }
        })
        .collect();
    let signer = SigningKey::from_bytes(&b32(&i["signer_seed"]));
    let mut env = DmEnvelopeV3 {
        v: 3,
        conv_id: conv.into(),
        message_id: mid.into(),
        sender_pubkey: hex::encode(signer.verifying_key().to_bytes()),
        sender_device_id: s(&i["sender_device_id"]).into(),
        signer_cert: None,
        body_nonce_hex: s(&i["body_nonce"]).into(),
        body_ct_hex: s(&v["body_ciphertext"]).into(),
        slots,
        signature_hex: s(&v["signature"]).into(),
    };
    check_signed(&vectors, "dm_envelope_v3", env.to_signing_bytes());
    env.slots.reverse();
    assert_eq!(
        hex::encode(env.to_signing_bytes()),
        s(&v["signing_bytes"]),
        "slots are signed in device_id order"
    );
}

#[test]
fn dr_session_v3() {
    use wavvon_identity::dm::*;
    let Some(vectors) = load() else { return };
    let v = vectors.vector("dr_session_v3");
    let i = &v["inputs"];
    let (a, b) = (b32(&i["alice_device_scalar"]), b32(&i["bob_device_scalar"]));
    let (a_pub, b_pub) = (x_pub(&a), x_pub(&b));
    let conv = s(&i["conversation_id"]);
    let (a_eph, b_eph) = (b32(&i["alice_eph_secret"]), b32(&i["bob_eph_secret"]));
    let want = |k: &str| s(&v[k]).to_string();

    let rk0 = dr_root_key(&a, &b_pub, conv);
    assert_eq!(rk0, dr_root_key(&b, &a_pub, conv));
    assert_eq!(hex::encode(rk0), want("rk0"));
    let alice = dr_initiator_init(&a, &b_pub, conv, &a_eph);
    assert_eq!(hex::encode(alice.eph_pub), want("alice_eph_pub"));
    assert_eq!(hex::encode(alice.rk), want("alice_rk"));
    assert_eq!(hex::encode(alice.cks), want("alice_cks"));
    let (mk, next) = dr_kdf_ck(&alice.cks);
    assert_eq!(hex::encode(mk), want("message_key"));
    assert_eq!(hex::encode(dr_derive_nonce(&mk)), want("nonce"));
    assert_eq!(hex::encode(next), want("next_cks"));
    let ct = dr_message_seal(&mk, s(&i["plaintext"]).as_bytes()).unwrap();
    assert_eq!(hex::encode(&ct), want("ciphertext"));

    let bob = dr_responder_init(&b, &a_pub, conv, &alice.eph_pub, &b_eph);
    assert_eq!(hex::encode(bob.rk), want("bob_rk"));
    assert_eq!(hex::encode(bob.ckr), want("bob_ckr"));
    assert_eq!(hex::encode(bob.cks), want("bob_cks"));
    assert_eq!(hex::encode(bob.eph_pub), want("bob_eph_pub"));
    let (reply_mk, _) = dr_kdf_ck(&bob.cks);
    assert_eq!(hex::encode(reply_mk), want("reply_message_key"));
    let reply = dr_message_seal(&reply_mk, s(&i["reply_plaintext"]).as_bytes()).unwrap();
    assert_eq!(hex::encode(&reply), want("reply_ciphertext"));
    let (step_rk, step_ckr) = dr_kdf_rk(&alice.rk, &dr_dh(&a_eph, &x_pub(&b_eph)));
    assert_eq!(hex::encode(step_rk), want("reply_step_rk"));
    assert_eq!(hex::encode(step_ckr), want("reply_step_ckr"));
}

#[test]
fn history_wrap() {
    use wavvon_sdk::ecies::{unwrap_blob_key, wrap_blob_key_with};
    let Some(vectors) = load() else { return };
    let v = vectors.vector("history_wrap");
    let i = &v["inputs"];
    let key = b32(&i["history_key"]);
    let wrapped = wrap_blob_key_with(
        &key,
        s(&i["recipient_pubkey"]),
        b32(&i["eph_secret"]),
        unhex(&i["nonce"]).try_into().unwrap(),
    )
    .unwrap();
    assert_eq!(wrapped, s(&v["wrapped_history_key_hex"]));
    assert_eq!(
        wavvon_identity::history_sha256_hex(&unhex(&i["bundle_ciphertext"])),
        s(&v["history_sha256"])
    );
    let subkey_seed: [u8; 32] = unhex(&vectors.root["fixtures"]["subkey_seed"])
        .try_into()
        .unwrap();
    assert_eq!(unwrap_blob_key(&wrapped, &subkey_seed).unwrap(), key);
}

#[test]
fn device_identity_over_the_subkey_cert_vector() {
    use wavvon_sdk::auth::AUTH_CHALLENGE_SCHEME;
    use wavvon_sdk::error::AuthError;
    let Some(vectors) = load() else { return };
    let v = vectors.vector("subkey_cert");
    let cert = subkey_cert(&vectors);
    let fixtures = &vectors.root["fixtures"];
    let seed32 = |name: &str| -> [u8; 32] { unhex(&fixtures[name]).try_into().unwrap() };

    let device = Identity::device(seed32("subkey_seed"), cert.clone()).unwrap();
    assert_eq!(device.public_key_hex(), s(&fixtures["subkey_pub"]));
    assert_eq!(device.master_public_key_hex(), s(&fixtures["master_pub"]));
    assert!(!device.holds_master());
    assert_eq!(
        device.subkey_cert().unwrap().to_signing_bytes(),
        unhex(&v["signing_bytes"])
    );
    let plain = Identity::from_seed(seed32("subkey_seed"));
    let challenge = "00".repeat(32);
    assert_eq!(
        device
            .sign_challenge(&challenge, Some(AUTH_CHALLENGE_SCHEME), "")
            .unwrap(),
        plain
            .sign_challenge(&challenge, Some(AUTH_CHALLENGE_SCHEME), "")
            .unwrap()
    );

    assert_eq!(
        Identity::device(seed32("master_seed"), cert.clone()).err(),
        Some(AuthError::CertNotForThisKey)
    );
    let mut forged = cert;
    forged.device_label = "tablet".into();
    assert_eq!(
        Identity::device(seed32("subkey_seed"), forged).err(),
        Some(AuthError::CertSignatureInvalid)
    );
}
