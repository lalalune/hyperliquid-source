#![allow(dead_code)]
// Layout stand-ins (names are ours). The node clones a BTreeMap<[u64; 4], C7> (clone_subtree 0x5235990), which
// calls the derived C7::clone out of line (0x51f9480). The declaration order n, o, r, m, a, x, b is the only one of
// the 840 orders that keeps n, o, m in sequence whose clone equals 0x51f9480 (offline.log).
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

// A small map is a ring of pairs, a large one a tree. The tag sits in the ring's capacity.
#[derive(Clone)]
pub enum Rep<K, V> {
    Small(VecDeque<(K, V)>),
    Big(BTreeMap<K, V>),
}
#[derive(Clone)]
pub struct L1Map<K, V>(Rep<K, V>);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct A(pub [u8; 20]);

// Value type of the tree cloned by 0x5235990; the map's clone_subtree is 0x521d7f0 and its ring clone 0x5834f80.
#[derive(Clone)]
pub struct C7 {
    n: String,
    o: String,
    r: [u32; 3],
    m: L1Map<A, (u64, Option<bool>)>,
    a: A,
    x: u64,
    b: bool,
}

#[inline(never)]
pub fn run() {
    black_box(<BTreeMap<[u64; 4], C7> as Clone>::clone as fn(&BTreeMap<[u64; 4], C7>) -> BTreeMap<[u64; 4], C7>);
}
