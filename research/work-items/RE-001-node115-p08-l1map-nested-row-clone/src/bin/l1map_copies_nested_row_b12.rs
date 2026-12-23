#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../../../RE-001-node115-alt-l1map-ops/src/layouts.rs"]
mod layouts;

/// A row value that holds an inner L1Map and a 12-byte value, declared in that order.
#[derive(Clone)]
pub struct Inner(pub layouts::L1Map<u64, u64>, pub layouts::Bytes<12>);

copies! {
    u64_inner_b12: u64 => crate::Inner;
}
