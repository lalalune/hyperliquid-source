use alt_state_decode::votes::UnvalidatedReferenceOracleConfigChange as Change;
use serde::Deserialize;
use small_map::SmallMap;
use std::hint::black_box;

type Entry = Change;

type Strings = SmallMap<String, Entry>;
const _: () = assert!(size_of::<(String, Entry)>() == 72);

#[derive(Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum Buffered {
    Strings(Strings),
}

#[inline(never)]
pub fn exercise(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Strings>(text)));
        drop(black_box(serde_json::from_str::<Buffered>(text)));
    }
}
