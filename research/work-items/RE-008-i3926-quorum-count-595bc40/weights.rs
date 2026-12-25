// The two sets are independent. Do not substitute the stake map length for
// the membership denominator or treat a zero-weight entry as a missing key.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
pub type Key = [u8; 20];

pub enum Map {
    Ring(VecDeque<(Key, u64)>),
    Tree(BTreeMap<Key, u64>),
}

#[repr(C)]
pub struct Stakes {
    pub weights: Map,
    pub members: BTreeSet<Key>,
}
const _: () = assert!(std::mem::offset_of!(Stakes, members) == 32);

// Semantic implementation of the preceding test. Its code generation is
// outside the comparison. The widening happens after the saturating folds.
#[inline(never)]
pub fn stake(s: &Stakes, signers: &BTreeSet<Key>) -> bool {
    let weight = |key: &Key| match &s.weights {
        Map::Tree(m) => m.get(key).copied(),
        Map::Ring(entries) => entries.iter().find(|(k, _)| k == key).map(|p| p.1),
    };
    let voted = signers.iter().filter_map(weight).fold(0u64, u64::saturating_add);
    let total = match &s.weights {
        Map::Tree(m) => m.values().copied().fold(0u64, u64::saturating_add),
        Map::Ring(entries) => entries.iter().map(|p| p.1).fold(0u64, u64::saturating_add),
    };
    3 * u128::from(voted) > 2 * u128::from(total)
}
