// MIT. Layout model for the 72-byte value of node #115's history insertion.
#![allow(dead_code)]
#[path = "../RE-001-node115-foundation-l1map-insert-calls/src/l1_map/mod.rs"]
mod base;
#[cfg(not(test))]
#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
mod jem;
use base::L1Map;
use std::{collections::BTreeMap, num::NonZeroU64};

#[repr(C)]
pub struct History {
    tag: Option<u64>,
    members: L1Map<[u8; 20], (NonZeroU64, NonZeroU64)>,
    heights: BTreeMap<u64, u64>,
}

#[unsafe(no_mangle)]
pub fn record(map: &mut L1Map<u64, History>, k: u64, v: History) -> Option<History> {
    map.insert(k, v)
}

#[test]
fn promote_on_miss_and_replace_in_both_representations() {
    use std::{collections::VecDeque, mem::size_of};
    assert_eq!(size_of::<History>(), 72);
    assert_eq!(size_of::<Option<History>>(), 72);
    assert_eq!(size_of::<(u64, History)>(), 80);
    let row = |key| History {
        tag: Some(key),
        members: L1Map::Small(VecDeque::new()),
        heights: BTreeMap::from([(key, key)]),
    };
    let mut m = L1Map::Small(VecDeque::new());
    for k in (0..64).rev() {
        assert!(record(&mut m, k, row(k)).is_none());
    }
    assert_eq!(record(&mut m, 0, row(65)).unwrap().tag, Some(0));
    assert!(matches!(&m, L1Map::Small(v) if v.len() == 64));
    assert!(record(&mut m, u64::MAX, row(66)).is_none());
    assert!(matches!(&m, L1Map::Large(t) if t.len() == 65));
    assert_eq!(record(&mut m, 0, row(67)).unwrap().heights[&65], 65);
    let L1Map::Large(t) = &mut m else { unreachable!() };
    t.retain(|k, _| *k < 32);
    assert_eq!(record(&mut m, 1, row(1)).unwrap().tag, Some(1));
    let L1Map::Large(t) = &mut m else { unreachable!() };
    t.remove(&31);
    assert_eq!(record(&mut m, 2, row(2)).unwrap().tag, Some(2));
    assert!(matches!(&m, L1Map::Small(v) if v.len() == 31));
}
