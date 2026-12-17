//! `L1Map::insert` with `entry` inlined: no other function of a layout uses `entry`.
//! The types are layout stand-ins. The first four layouts are new, the others repeat a registered packet as controls.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod l1_map;
use l1_map::L1Map;
use std::hint::black_box;
use std::num::{NonZeroU32, NonZeroU64};

/// One byte, three values, so `None` is stored as 3.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Three {
    A,
    B,
    C,
}

/// Twenty-one bytes with the tag first and `None` stored as 3.
#[derive(Clone, Copy)]
pub enum AddressChoice {
    A([u8; 20]),
    B([u8; 20]),
    C,
}

/// Declaration order is memory order, which puts the niche where the node stores it.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Pair<A, B>(A, B);

macro_rules! layouts {
    ($($name:ident: $key:ty => $value:ty;)*) => {
        $(pub fn $name(map: &mut L1Map<$key, $value>, key: $key, value: $value) -> Option<$value> {
            map.insert(key, value)
        })*
        fn main() { $(black_box($name as *const ());)* }
    };
}

layouts! {
    a20_unit: [u8; 20] => ();
    e3_nz24: Three => Pair<NonZeroU64, [u64; 2]>;
    str_b20: String => [u8; 20];
    str_f64: String => f64;
    u64_u64: u64 => u64;
    u64_f64: u64 => f64;
    u64_opt_u64: u64 => Option<u64>;
    u64_nonzero: u64 => NonZeroU64;
    u64_three: u64 => Three;
    u64_b20: u64 => [u8; 20];
    u64_b32: u64 => [u8; 32];
    u64_q16: u64 => [u32; 4];
    u64_w3: u64 => [u64; 3];
    u64_w9: u64 => [u64; 9];
    u64_opt_w3: u64 => Option<[u64; 3]>;
    u64_tag176: u64 => Pair<Option<u64>, [u64; 20]>;
    u64_flag88: u64 => Pair<u64, Pair<bool, [u64; 9]>>;
    u64_flag104: u64 => Pair<Pair<[u64; 4], Pair<u16, bool>>, [u64; 8]>;
    a20_bool: [u8; 20] => bool;
    a20_u64: [u8; 20] => u64;
    a20_u64_bool: [u8; 20] => (u64, bool);
    a20_w9: [u8; 20] => [u64; 9];
    a20_tag64: [u8; 20] => Pair<Option<u32>, [u64; 7]>;
    a20_role: [u8; 20] => AddressChoice;
    a20_nz24: [u8; 20] => Pair<NonZeroU64, [u64; 2]>;
    a20_nz12: [u8; 20] => Pair<NonZeroU32, [u32; 2]>;
    a32_w9: [u8; 32] => [u64; 9];
}
