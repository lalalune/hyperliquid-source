#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../layouts.rs"]
mod layouts;

trees! {
    v0: u64 => (One<L1Map<u64, Bytes<32>>>, Words<8>);
    v1: u64 => (One<L1Map<u64, Words<2>>>, Words<9>);
    v2: u64 => (One<L1Map<u64, Bytes<16>>>, Words<10>);
    v3: u64 => (One<L1Map<u64, Words<5>>>, Words<12>);
    v4: u64 => (One<L1Map<u64, bool>>, Words<14>);
    v5: u64 => (One<L1Map<u64, Words<9>>>, Words<15>);
    v6: u64 => (One<L1Map<u64, Words<12>>>, Words<16>);
}
