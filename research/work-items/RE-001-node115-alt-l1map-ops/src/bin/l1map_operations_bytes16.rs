#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../layouts.rs"]
mod layouts;

operations! {
    m3: Bytes<16> => (L1Map<u64, u64>, L1Map<u64, u64>, L1Map<u64, u64>);
    mm: Bytes<16> => L1Map<u64, L1Map<u64, u64>>;
    m: Bytes<16> => L1Map<u64, u64>;
    m2: Bytes<16> => (L1Map<u64, u64>, L1Map<u64, u64>);
    vs: Bytes<16> => Vec<String>;
    mu: Bytes<16> => (L1Map<u64, u64>, u64);
    t72: Bytes<16> => Pair<Option<u64>, [u64; 7]>;
}
