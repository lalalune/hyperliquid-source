// MIT. Registry-independent Rust probes of the field and result layouts.
#![allow(dead_code)]
use serde::{Deserialize, de::DeserializeOwned};
use std::hint::black_box;
use ruint::aliases::U256;

// Same field set as the request decoder in RE-002-node115-deps-wave-requests.
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
enum Snapshot {
    ReferrerStates,
    L4Snapshots {
        include_users: bool,
        include_trigger_orders: bool,
        coin: Option<String>,
        #[serde(default)]
        include_l4_details: bool,
    },
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Buffered {
    Bool(bool),
    Pair(bool, bool),
    Other { counter: u64, enabled: bool },
}

#[derive(Deserialize)]
struct Fields {
    a: u64, b: u64, c: u64, d: u64, e: u64,
}

#[inline(never)]
fn decode<T: DeserializeOwned>(data: &[u8]) {
    let _ = black_box(rmp_serde::from_slice::<T>(data));
}

#[inline(never)]
pub fn decode_all(data: &[u8]) {
    decode::<Fields>(data);
    decode::<Snapshot>(data);
    decode::<Buffered>(data);
    decode::<U256>(data);
    decode::<(U256, U256)>(data);
    decode::<Vec<U256>>(data);
    let _ = black_box(rmp_serde::from_read::<_, U256>(data));
    let _ = black_box(rmp_serde::from_read::<_, Fields>(data));
    let _ = black_box(serde_json::from_slice::<Snapshot>(data));
    let _ = black_box(serde_json::from_slice::<Buffered>(data));
    type Json<'a> = serde::__private229::de::ContentDeserializer<'a, serde_json::Error>;
    black_box(<bool as Deserialize>::deserialize::<Json> as *const ());
    type Content<'a> = serde::__private229::de::ContentDeserializer<'a, rmp_serde::decode::Error>;
    black_box(<bool as Deserialize>::deserialize::<Content> as *const ());
}
