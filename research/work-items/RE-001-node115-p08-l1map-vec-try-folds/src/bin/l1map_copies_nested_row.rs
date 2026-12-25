#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../../../RE-001-node115-alt-l1map-ops/src/layouts.rs"]
mod layouts;

/// A row value that holds a flag and an inner L1Map. The flag is declared first, so it is cloned first.
#[derive(Clone)]
pub struct Inner(pub u8, pub layouts::L1Map<u64, u64>);

copies! {
    u64_inner: u64 => crate::Inner;
}
