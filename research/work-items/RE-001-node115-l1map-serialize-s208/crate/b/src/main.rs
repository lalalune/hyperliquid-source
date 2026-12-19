use l1map_ser::{L1Map, V200};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

fn main() {
    let n = std::env::args().count() as u64;
    let v: V200 = ([n; 16], [n; 9]);
    let a: L1Map<u64, V200> = if n > 1 { L1Map::Small(VecDeque::from(vec![(n, v)])) } else { L1Map::Large(BTreeMap::from([(n, v)])) };
    black_box(rmp_serde::to_vec(&a).ok());
    black_box(rmp_serde::to_vec_named(&a).ok());
}
