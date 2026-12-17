#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../probe_layouts.rs"]
mod layouts;

trees! {
    v0: u64 => R2<u8, One<One<L1Map<u64, u64>>>>;
    v1: u64 => R2<u8, One<L1Map<u64, One<Bytes<20>>>>>;
    v2: u64 => One<R2<u8, One<L1Map<u64, Words<3>>>>>;
    v3: u64 => R2<One<u8>, One<L1Map<u64, String>>>;
    v4: u64 => R2<u8, One<(L1Map<u64, u32>,)>>;
}
