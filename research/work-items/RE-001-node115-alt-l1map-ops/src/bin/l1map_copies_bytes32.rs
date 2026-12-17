#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../layouts.rs"]
mod layouts;

copies! {
    m2: Bytes<32> => (L1Map<u64, u64>, L1Map<u64, u64>);
}
