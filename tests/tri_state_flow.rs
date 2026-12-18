//! An optional `nullable` request property is `Option<Option<T>>`: absent, `null` and a value stay distinct.

use serde_json::{json, Value};
use wavvon_sdk::generated::types;

fn round_trip(v: Value) -> Value {
    let body: types::UpdateChannelBody = serde_json::from_value(v).unwrap();
    serde_json::to_value(&body).unwrap()
}

#[test]
fn null_survives_a_round_trip() {
    assert_eq!(
        round_trip(json!({"parent_id": null})),
        json!({"parent_id": null})
    );
}

#[test]
fn absent_stays_absent() {
    assert_eq!(round_trip(json!({})), json!({}));
}

#[test]
fn value_is_kept() {
    assert_eq!(
        round_trip(json!({"parent_id": "x"})),
        json!({"parent_id": "x"})
    );
}

#[test]
fn a_plain_optional_field_still_skips_none() {
    assert_eq!(round_trip(json!({"name": "a"})), json!({"name": "a"}));
}

#[test]
fn builder_sends_null_value_or_nothing() {
    let to_json = |b: types::builder::UpdateChannelBody| {
        serde_json::to_value(types::UpdateChannelBody::try_from(b).unwrap()).unwrap()
    };
    let none = types::UpdateChannelBody::builder();
    assert_eq!(to_json(none), json!({}));
    let null = types::UpdateChannelBody::builder().parent_id(None::<String>);
    assert_eq!(to_json(null), json!({"parent_id": null}));
    let value = types::UpdateChannelBody::builder().parent_id(Some("x".to_string()));
    assert_eq!(to_json(value), json!({"parent_id": "x"}));
}
