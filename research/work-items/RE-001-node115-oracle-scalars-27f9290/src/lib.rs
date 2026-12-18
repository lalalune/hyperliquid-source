use alt_state_decode::votes::{
    ReferenceOracleScalar, UnvalidatedReferenceOracleConfigChange as Change,
};
use serde::Deserialize;
use small_map::SmallMap;
use std::hint::black_box;

type Entry = Change;

type Scalars = SmallMap<ReferenceOracleScalar, Entry>;
const _: () = assert!(size_of::<(ReferenceOracleScalar, Entry)>() == 56);

#[derive(Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum Buffered {
    Scalars(Scalars),
}

#[inline(never)]
pub fn exercise(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Scalars>(text)));
        drop(black_box(serde_json::from_str::<Buffered>(text)));
    }
    drop(black_box(rmp_serde::from_slice::<Buffered>(data)));
}
