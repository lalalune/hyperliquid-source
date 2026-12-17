use alt_state_decode::book::{Level, PerpMarket};
use small_map::SmallMap;
use std::hint::black_box;

type LevelKey = std::num::NonZeroI64;
type Levels = SmallMap<LevelKey, Level<PerpMarket>>;
const _: () = assert!(size_of::<(LevelKey, Level<PerpMarket>)>() == 136);

#[inline(never)]
pub fn exercise(data: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<Levels>(data)));
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Levels>(text)));
    }
    use alt_state_decode::book::{BookOrderKey, PriorityKey};
    let priorities = black_box(std::collections::BTreeMap::<PriorityKey, BookOrderKey>::new());
    drop(black_box(priorities.into_iter()));
    let _ = black_box(small_map::build::<LevelKey, Level<PerpMarket>> as fn(_) -> _);
}
