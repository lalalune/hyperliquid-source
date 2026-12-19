#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
mod jem;
use std::collections::BTreeMap;
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum Choice {
    A,
    B,
    C,
}
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum Key {
    Short(bool),
    Long(u64, Choice),
}
#[cfg(pair)]
type Search = (u64, u64);
#[cfg(not(pair))]
type Search = Key;
#[inline(never)]
#[unsafe(no_mangle)]
pub fn anchor() {
    std::hint::black_box(BTreeMap::<Search, Option<[u64; 4]>>::remove::<Search> as *const ());
}
