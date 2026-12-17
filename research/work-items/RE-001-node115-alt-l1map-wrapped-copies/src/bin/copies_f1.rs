#![allow(dead_code)]
#[path = "../l1m2.rs"]
mod l1_map;
#[macro_use]
#[path = "../probe_layouts.rs"]
mod layouts;

trees! {
    v0: u64 => R2<u8, L1Map<u64, u64>>;
    v1: u64 => R2<u8, One<L1Map<u64, Bytes<20>>>>;
    v2: u64 => L1Map<u64, Words<3>>;
    v3: u64 => One<L1Map<u64, String>>;
    v4: Bytes<20> => R2<u8, L1Map<u64, Words<3>>>;
    v5: Bytes<20> => R2<u8, One<L1Map<u64, String>>>;
    v6: Bytes<20> => L1Map<u64, u32>;
    v7: Bytes<20> => One<L1Map<u64, Bytes<32>>>;
}
