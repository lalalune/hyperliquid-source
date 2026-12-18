use alt_state_decode::Unvalidated;
use small_map::SmallMap;
use std::hint::black_box;
use std::num::NonZeroU32;

type Map = SmallMap<Unvalidated<String>, Unvalidated<NonZeroU32>>;

#[inline(never)]
pub fn exercise(data: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<Map>(data)));
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Map>(text)));
    }
}
