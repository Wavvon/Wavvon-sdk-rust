//! serde helpers for an optional, nullable request field: absent is `None`, `null` is `Some(None)`, a value is
//! `Some(Some(v))`. The generated types name this module in
//! `#[serde(default, skip_serializing_if = "Option::is_none", with = "crate::double_option")]`, so a typed body can
//! send an explicit `null` where the hub reads it differently from an absent field.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub fn serialize<T: Serialize, S: Serializer>(
    value: &Option<Option<T>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match value {
        Some(inner) => inner.serialize(serializer),
        None => serializer.serialize_none(),
    }
}

pub fn deserialize<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(deserializer).map(Some)
}
