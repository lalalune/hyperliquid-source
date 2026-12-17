#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../layouts.rs"]
mod layouts;

trees! {
    v0: u64 => (One<L1Map<u64, Bytes<32>>>, One<L1Map<u64, Words<9>>>, One<L1Map<u64, Words<6>>>, Words<10>);
    v1: u64 => (One<L1Map<u64, Words<2>>>, One<L1Map<u64, Words<12>>>, One<L1Map<u64, Words<8>>>, Words<11>);
    v2: u64 => (One<L1Map<u64, Bytes<16>>>, One<L1Map<u64, (u64, u32)>>, One<L1Map<u64, u64>>, Words<13>);
    v3: u64 => (One<L1Map<u64, Words<5>>>, One<L1Map<u64, Three>>, One<L1Map<u64, Bytes<20>>>, Words<15>);
    v4: u64 => (One<L1Map<u64, bool>>, One<L1Map<u64, Words<6>>>, One<L1Map<u64, Words<3>>>, Words<21>);
    v5: u64 => (One<L1Map<u64, Words<9>>>, One<L1Map<u64, Words<8>>>, One<L1Map<u64, (u64, bool)>>, Words<25>);
}
