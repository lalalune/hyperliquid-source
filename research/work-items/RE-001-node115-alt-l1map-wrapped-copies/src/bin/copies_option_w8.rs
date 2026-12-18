#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../probe_layouts.rs"]
mod layouts;

trees! {
    v0: Words<8> => R2<Option<Words<4>>, One<L1Map<Bytes<20>, (One<L1Map<u64, u64>>, Bytes<32>)>>>;
}
