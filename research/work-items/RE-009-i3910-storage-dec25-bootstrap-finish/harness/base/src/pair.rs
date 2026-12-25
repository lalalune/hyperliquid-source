// MIT.
use std::collections::{BTreeMap, VecDeque};

/// Small sorted storage in a deque, large storage in a tree.
pub enum Store<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub struct Pair { pub first: Store<u64, [u64; 11]>, pub second: Store<u64, [u64; 11]>, pub rest: [u64; 8] }

/// Other code of this module. It only keeps the module in a codegen unit of its own.
pub fn other<const N: usize>(v: &mut [u64; 8]) {
    macro_rules! step { ($($i:literal)*) => { $(v[$i % 8] = v[($i + N) % 8].wrapping_mul($i + 3) ^ v[($i * 5) % 8].rotate_left($i);)* } }
    step!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31);
}
