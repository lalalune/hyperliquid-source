#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../layouts.rs"]
mod layouts;

operations! {
    c104: Three => Pair<Pair<[u64; 4], Pair<u16, bool>>, [u64; 8]>;
    c88: Three => Pair<u64, Pair<bool, [u64; 9]>>;
    vs: Three => Vec<String>;
    h8b: Three => Pair<u32, bool>;
    v64: Three => Vec<u64>;
    mm: Three => L1Map<u64, L1Map<u64, u64>>;
    f2: Three => (f64, f64);
    c64: Three => Pair<Option<u32>, [u64; 7]>;
    s3: Three => (String, String, String);
}
