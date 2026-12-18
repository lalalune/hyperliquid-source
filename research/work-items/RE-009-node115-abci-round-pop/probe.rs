// RE-009 #3923. MIT. Live producer pop and companion entry specialization.
// NaiveDate is inferred from the caller. u64 models quantity bits.
include!("../RE-009-node115-abci-round-outcome-map/probe/alloc.rs");
use std::collections::btree_map::IntoIter;
use chrono::NaiveDate;
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;

#[inline(never)]
fn oldest<K: Ord, V>(map: &mut L1Map<K, V>) -> Option<(K, V)> {
    let row = match map {
        L1Map::Small(q) => q.pop_front(),
        L1Map::Large(t) => t.pop_first(),
    };
    shrink(map);
    row
}

#[inline]
fn shrink<K: Ord, V>(map: &mut L1Map<K, V>) {
    if let L1Map::Large(t) = map
        && t.len() < 32
    {
        *map = L1Map::Small(std::mem::take(t).into_iter().collect());
    }
}

fn main() {
    use std::hint::black_box as b;
    b(oldest::<NaiveDate, u64> as fn(&mut _) -> _);
    b(L1Map::<NaiveDate, u64>::entry as *const ());
    b(l1_map::Entry::<NaiveDate, u64>::or_default as *const ());
    b(IntoIter::<NaiveDate, u64>::next as fn(&mut _) -> _);
}
