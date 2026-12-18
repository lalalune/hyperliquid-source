use alt_state_decode::*;
use small_map::SmallMap;
use std::hint::black_box;

#[derive(serde::Deserialize)]
#[serde(transparent)]
pub struct Entry(pub ValidatorState);
type Map = SmallMap<User, Entry>;


#[inline(never)]
pub fn exercise(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Map>(text)));
    }
}
