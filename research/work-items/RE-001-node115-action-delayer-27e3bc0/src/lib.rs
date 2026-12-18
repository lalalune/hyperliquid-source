use fam_a_decode::{Time, misc::DelayedAction};
use small_map::SmallMap;
use std::hint::black_box;
type Delays = SmallMap<Time, Vec<DelayedAction>>;
const _: () = assert!(size_of::<DelayedAction>() == 328);
const _: () = assert!(size_of::<(Time, Vec<DelayedAction>)>() == 40);
#[inline(never)]
pub fn exercise(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Delays>(text)));
    }
    drop(black_box(rmp_serde::from_slice::<Delays>(data)));
}
