#![allow(dead_code)]
use alt_state_decode::{Unvalidated, votes::ReferenceOracleMode};
use serde::{Deserialize, __private229::de::{Content, ContentDeserializer}};
use small_map::SmallMap;
use std::hint::black_box;

use alt_state_decode::votes::ReferenceOracleScalar;
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
struct DecimalString(String);
#[derive(Deserialize)]
struct Units(u64);
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnvalidatedReferenceOracleConfigChange {
    m: Option<ReferenceOracleMode>,
    n: Option<Units>,
    r: Option<Unvalidated<DecimalString>>,
    k: Option<bool>,
    c: Option<bool>,
}
type Changes = SmallMap<ReferenceOracleScalar, UnvalidatedReferenceOracleConfigChange>;
const _: () = assert!(size_of::<(ReferenceOracleScalar, UnvalidatedReferenceOracleConfigChange)>() == 56);

#[inline(never)]
pub fn exercise(data: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<Changes>(data)));
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Changes>(text)));
    }
    let raw = black_box(Content::Bytes(data));
    drop(black_box(Changes::deserialize(ContentDeserializer::<serde_json::Error>::new(raw))));
    let raw = black_box(Content::Bytes(data));
    drop(black_box(Changes::deserialize(ContentDeserializer::<rmp_serde::decode::Error>::new(raw))));
}
