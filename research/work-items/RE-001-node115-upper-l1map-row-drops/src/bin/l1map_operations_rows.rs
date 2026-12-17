#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../../../RE-001-node115-alt-l1map-ops/src/layouts.rs"]
mod layouts;

// Row layouts of 136, 152, 168 and 304 bytes whose value owns nested heap data, so the ring destructor stays out of line.
operations! {
    v136: Three => (Vec<String>, [u64; 13]);
    v152: Three => (Vec<String>, [u64; 15]);
    v168: Three => (Vec<String>, [u64; 17]);
    v304: Three => (Vec<String>, [u64; 34]);
    m152: Three => (L1Map<u64, u64>, [u64; 15]);
    m168: Three => (L1Map<u64, u64>, [u64; 17]);
    m304: Three => (L1Map<u64, u64>, [u64; 34]);
}
