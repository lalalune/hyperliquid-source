#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../probe_layouts.rs"]
mod layouts;

trees! {
    v0: Bytes<32> => R2<Option<Bytes<32>>, One<L1Map<Bytes<20>, (One<L1Map<u64, u64>>, Bytes<32>)>>>;
}
