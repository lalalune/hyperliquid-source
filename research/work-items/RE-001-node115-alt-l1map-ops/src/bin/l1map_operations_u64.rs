#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../layouts.rs"]
mod layouts;

operations! {
    v64: u64 => Vec<u64>;
    u64: u64 => u64;
    o176: u64 => Pair<Option<u64>, [u64; 20]>;
    mu: u64 => (L1Map<u64, u64>, u64);
    m: u64 => L1Map<u64, u64>;
    m2: u64 => (L1Map<u64, u64>, L1Map<u64, u64>);
    m3: u64 => (L1Map<u64, u64>, L1Map<u64, u64>, L1Map<u64, u64>);
    mw2: u64 => (L1Map<u64, u64>, Words<2>);
    mw4: u64 => (L1Map<u64, u64>, Words<4>);
    mm: u64 => L1Map<u64, L1Map<u64, u64>>;
    nz12: u64 => Pair<NonZeroU32, [u32; 2]>;
}
