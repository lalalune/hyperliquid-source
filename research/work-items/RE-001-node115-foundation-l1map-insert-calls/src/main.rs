//! Callers that leave `L1Map::entry` and `L1Map::insert` separate functions for seven row layouts.
//! The types are layout stand-ins. rebuild.py says which emitted functions equal which node windows.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod l1_map;
use l1_map::L1Map;
use std::hint::black_box;
use std::num::{NonZeroU32, NonZeroU64};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bytes<const N: usize>([u8; N]);

/// Declaration order is memory order.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Pair<A, B>(A, B);

// `entry` has three users per layout, so rustc keeps it a separate function that `insert` calls.
macro_rules! layouts {
    ($($name:ident: $key:ty => $value:ty;)*) => {
        $(pub mod $name {
            use super::*;
            type Map = L1Map<$key, $value>;
            pub fn insert(map: &mut Map, key: $key, value: $value) -> Option<$value> {
                map.insert(key, value)
            }
            pub fn first(map: &mut Map, key: $key, value: $value, next: $value) {
                *map.entry(key).or_insert(value) = next;
            }
            pub fn second(map: &mut Map, key: $key, value: fn() -> $value, next: $value) {
                *map.entry(key).or_insert_with(value) = next;
            }
        })*
        fn main() {
            $(
                black_box($name::insert as *const ());
                black_box($name::first as *const ());
                black_box($name::second as *const ());
            )*
        }
    };
}

layouts! {
    u64_u64: u64 => u64;
    u64_nonzero: u64 => NonZeroU64;
    u64_b21: u64 => [u8; 21];
    u64_tag64: u64 => Pair<Option<u32>, [u64; 7]>;
    u64_tag176: u64 => Pair<Option<u64>, [u64; 20]>;
    a20_u64: Bytes<20> => u64;
    a20_nz12: Bytes<20> => Pair<NonZeroU32, [u32; 2]>;
}
