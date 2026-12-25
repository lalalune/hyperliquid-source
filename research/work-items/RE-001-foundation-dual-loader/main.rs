// MIT. Compile-only layout probe for Linux x86-64 #115.
#![allow(dead_code)]
mod allocator;
#[path = "base/src/l1_map/mod.rs"]
mod l1_map;
use l1_map::L1Map;
use std::{collections::BTreeMap, hint::black_box, mem::size_of};

type Key = u64;
type Small = L1Map<u64, u32>;
type Wide = L1Map<[u64; 4], u32>;
#[repr(C)]
struct Value(Small, Wide, [u64; 12]);

// The second probe exposes row destruction with a single call per entire row.
#[repr(C)]
struct Row(Key, Small, Wide, [u64; 12]);

const _: () = {
    assert!(size_of::<(u64, u32)>() == 16);
    assert!(size_of::<([u64; 4], u32)>() == 40);
    assert!(size_of::<Value>() == 160);
    assert!(size_of::<(Key, Value)>() == 168);
    assert!(size_of::<Row>() == 168);
    assert!(std::mem::offset_of!((Key, Value), 1) == std::mem::offset_of!(Row, 1));
    assert!(std::mem::offset_of!(Row, 2) == 40);
};

fn main() {
    #[cfg(not(row))]
    black_box(L1Map::<Key, Value>::insert as *const ());
    #[cfg(row)]
    {
        black_box(std::ptr::drop_in_place::<Row> as *const ());
        black_box(std::ptr::drop_in_place::<std::vec::IntoIter<Row>> as *const ());
    }
    walk::<u64>(black_box(Default::default()));
    walk::<[u64; 4]>(black_box(Default::default()));
}

#[inline(never)]
fn walk<K>(m: BTreeMap<K, u32>) {
    for row in m {
        black_box(row);
    }
}
