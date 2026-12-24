//! Book level maps keyed by signed nonzero prices, read from MessagePack.
use crate::book::{Level, PerpMarket, SpotMarket};
use std::num::NonZeroI64;
use crate::L1Map;

pub type SpotLevels = L1Map<NonZeroI64, Level<SpotMarket>>;
pub type PerpLevels = L1Map<NonZeroI64, Level<PerpMarket>>;
const _: () = assert!(size_of::<(NonZeroI64, Level<SpotMarket>)>() == 136);
const _: () = assert!(size_of::<(NonZeroI64, Level<PerpMarket>)>() == 136);

pub fn run(b: &[u8]) {
    drop(std::hint::black_box(rmp_serde::from_slice::<SpotLevels>(b)));
    drop(std::hint::black_box(rmp_serde::from_slice::<PerpLevels>(b)));
    use crate::book::{BookOrderKey, PriorityKey};
    let priorities = std::hint::black_box(std::collections::BTreeMap::<PriorityKey, BookOrderKey>::new());
    drop(std::hint::black_box(priorities.into_iter()));
    let _ = std::hint::black_box(SpotLevels::from_unique_rows as fn(_) -> _);
    let _ = std::hint::black_box(PerpLevels::from_unique_rows as fn(_) -> _);
}
