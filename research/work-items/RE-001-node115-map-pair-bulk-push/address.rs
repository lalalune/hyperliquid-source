// MIT. Compile-only layout probe for Linux x86-64 node #115. The names are stand-ins.
#![allow(dead_code)]
mod allocator;
#[path = "base/src/l1_map/mod.rs"]
mod l1_map;
use l1_map::L1Map;
use std::{collections::BTreeMap, hint::black_box, mem::size_of};

type Address = [u8; 20];
type Wide = [u64; 8];
type Narrow = [u64; 2];

#[repr(C)]
struct Value(L1Map<u64, Wide>, u64, L1Map<u32, Narrow>, [u64; 6]);

const _: () = {
    assert!(size_of::<(u64, Wide)>() == 72 && size_of::<(u32, Narrow)>() == 24);
    assert!(size_of::<Value>() == 120 && size_of::<(Address, Value)>() == 144);
};

fn main() {
    black_box(L1Map::<Address, Value>::insert as *const ());
    // Both trees have a second by-value reader, so both iterator steps stay separate functions.
    walk::<u64, Wide>(black_box(Default::default()));
    walk::<u32, Narrow>(black_box(Default::default()));
}

#[inline(never)]
fn walk<K, V>(map: BTreeMap<K, V>) {
    for row in map {
        black_box(row);
    }
}
