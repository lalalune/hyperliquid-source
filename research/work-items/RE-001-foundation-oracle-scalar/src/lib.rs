use alt_state_decode::votes::{ReferenceOracleScalar, UnvalidatedReferenceOracleConfigChange};
use serde::{Deserialize, __private229::de::{Content, ContentDeserializer}};
use small_map::SmallMap;
use std::hint::black_box;

type Changes = SmallMap<ReferenceOracleScalar, UnvalidatedReferenceOracleConfigChange>;
const _: () = assert!(size_of::<(ReferenceOracleScalar, UnvalidatedReferenceOracleConfigChange)>() == 56);

#[inline(never)]
pub fn exercise(data: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<Changes>(data)));
    drop(black_box(rmp_serde::from_slice::<UnvalidatedReferenceOracleConfigChange>(data)));
    drop(black_box(rmp_serde::from_slice::<Vec<UnvalidatedReferenceOracleConfigChange>>(data)));
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Changes>(text)));
        drop(black_box(serde_json::from_str::<UnvalidatedReferenceOracleConfigChange>(text)));
    }
    let raw = black_box(Content::Bytes(data));
    drop(black_box(Changes::deserialize(ContentDeserializer::<serde_json::Error>::new(raw))));
    let raw = black_box(Content::Bytes(data));
    drop(black_box(Changes::deserialize(ContentDeserializer::<rmp_serde::decode::Error>::new(raw))));
}
