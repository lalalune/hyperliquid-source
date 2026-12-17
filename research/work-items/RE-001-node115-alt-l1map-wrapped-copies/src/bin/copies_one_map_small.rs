#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../layouts.rs"]
mod layouts;

trees! {
    v0: u64 => One<L1Map<u64, u64>>;
    v1: u64 => (One<L1Map<u64, Bytes<20>>>, Words<1>);
    v2: u64 => (One<L1Map<u64, Words<3>>>, Words<2>);
    v3: u64 => (One<L1Map<u64, (u64, bool)>>, Words<3>);
    v4: u64 => (One<L1Map<u64, String>>, Words<4>);
    v5: u64 => (One<L1Map<u64, Words<7>>>, Words<5>);
    v6: u64 => (One<L1Map<u64, u32>>, Words<7>);
}
