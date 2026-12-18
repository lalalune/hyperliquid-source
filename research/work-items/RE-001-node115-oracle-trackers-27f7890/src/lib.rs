use alt_state_decode::*;
use small_map::SmallMap;
use std::hint::black_box;

#[derive(serde::Deserialize)]
#[serde(transparent)]
pub struct Entry(pub oracle_hip3::MedianStreamTracker<Px>);
type Map = SmallMap<oracle_hip3::ReferenceOracleKey, Entry>;


#[inline(never)]
pub fn exercise(data: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<Map>(data)));
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Map>(text)));
    }
}
