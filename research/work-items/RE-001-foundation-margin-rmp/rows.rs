use margin::MarginTable;
use small_map::SmallMap;
use std::hint::black_box;
use std::num::NonZeroU32;

#[derive(serde::Deserialize, PartialEq, Eq, PartialOrd, Ord)]
struct MarginTableId(NonZeroU32);

type Tables = SmallMap<MarginTableId, MarginTable>;
const _: () = assert!(size_of::<(MarginTableId, MarginTable)>() == 72);

#[inline(never)]
pub fn exercise(data: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<Tables>(data)));
}
