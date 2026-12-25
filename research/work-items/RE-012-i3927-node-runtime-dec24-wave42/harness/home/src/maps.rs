//! Other users of the same code. Nothing here is claimed.
use base::{l1_map::L1Map, *};

#[inline(never)]
pub fn other(map: &mut L1Map<Round, Signed>, a: Signed, b: Signed) -> Option<(Round, Signed)> {
    map.insert(Round(1), a);
    map.pop_first();
    map.clear();
    map.insert(Round(2), b);
    map.clear();
    map.pop_first()
}
#[inline(never)]
pub fn first(map: &mut std::collections::BTreeMap<Round, Signed>) -> Option<(Round, Signed)> {
    map.pop_first();
    map.pop_first()
}
