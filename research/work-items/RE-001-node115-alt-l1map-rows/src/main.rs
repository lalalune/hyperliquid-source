//! Callers that make rustc emit the standard-library code behind `L1Map` for 88 row layouts.
//! The types are layout stand-ins. rebuild.py says which emitted functions equal which node windows.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod l1_map;
use l1_map::L1Map;
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bytes<const N: usize>([u8; N]);

#[derive(Clone, Copy)]
pub struct Words<const N: usize>([u64; N]);

/// Declaration order is memory order.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Pair<A, B>(A, B);

#[derive(Clone, Copy)]
pub enum AddressChoice { A(Bytes<20>), B(Bytes<20>), C }

/// One byte, three ordered values.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Three { A, B, C }

#[derive(Clone, Copy)]
pub enum Tagged { A(u64), B(u64) }

// Each layout inserts twice in both forms and uses `entry` three times, so `insert` and `entry` stay separate functions.
macro_rules! layouts {
    ($($name:ident: $key:ty => $value:ty;)*) => {
        $(pub mod $name {
            use super::*;
            type Map = L1Map<$key, $value>;
            pub fn insert(map: &mut Map, key: $key, value: $value) -> Option<$value> {
                map.insert(key, value)
            }
            pub fn insert_again(map: &mut Map, key: $key, value: $value) -> Option<$value> {
                black_box(1u8);
                map.insert(key, value)
            }
            pub fn replace(map: &mut Map, key: $key, value: $value) -> Option<$value> {
                map.insert_in_place(key, value)
            }
            pub fn replace_again(map: &mut Map, key: $key, value: $value) -> Option<$value> {
                black_box(1u8);
                map.insert_in_place(key, value)
            }
            pub fn first(map: &mut Map, key: $key, value: $value, next: $value) {
                black_box(1u8);
                *map.entry(key).or_insert(value) = next;
            }
            pub fn second(map: &mut Map, key: $key, value: $value, next: $value) {
                black_box(2u8);
                *map.entry(key).or_insert(value) = next;
            }
            pub fn third(map: &mut Map, key: $key, value: $value, next: $value) {
                black_box(3u8);
                *map.entry(key).or_insert(value) = next;
            }
        })*
        fn main() {
            black_box(in_place_option as *const ());
            black_box(in_place_words as *const ());
            $(
                black_box($name::insert as *const ());
                black_box($name::insert_again as *const ());
                black_box($name::replace as *const ());
                black_box($name::replace_again as *const ());
                black_box($name::first as *const ());
                black_box($name::second as *const ());
                black_box($name::third as *const ());
            )*
        }
    };
}

layouts! {
    u64_b20: u64 => Bytes<20>;
    u64_bm: u64 => BTreeMap<u64, u64>;
    u64_bool: u64 => bool;
    u64_c104: u64 => Pair<Pair<[u64; 4], Pair<u16, bool>>, [u64; 8]>;
    u64_c64: u64 => Pair<Option<u32>, [u64; 7]>;
    u64_c88: u64 => Pair<u64, Pair<bool, [u64; 9]>>;
    u64_ee: u64 => Tagged;
    u64_mu: u64 => (L1Map<u64, u64>, u64);
    u64_mw2: u64 => (L1Map<u64, u64>, Words<2>);
    u64_nz12: u64 => Pair<NonZeroU32, [u32; 2]>;
    u64_nz8b: u64 => Pair<NonZeroU32, u32>;
    u64_o176: u64 => Pair<Option<u64>, [u64; 20]>;
    u64_o3: u64 => Option<(u64, u64, u64)>;
    u64_u64: u64 => u64;
    u64_vs: u64 => Vec<String>;
    u64_w15: u64 => Words<15>;
    u64_w16: u64 => Words<16>;
    u64_w21: u64 => Words<21>;
    u64_w27: u64 => Words<27>;
    u64_w6b: u64 => (Words<6>, bool);
    u64_w9: u64 => Words<9>;
    u32_ee: u32 => Tagged;
    u32_m2: u32 => (L1Map<u64, u64>, L1Map<u64, u64>);
    u32_nzo: u32 => Option<NonZeroU64>;
    u32_ow5: u32 => Option<Words<5>>;
    u32_t16: u32 => Pair<u64, bool>;
    u32_u64: u32 => u64;
    u32_w3b: u32 => (Words<3>, bool);
    u16_m3: u16 => (L1Map<u64, u64>, L1Map<u64, u64>, L1Map<u64, u64>);
    u8_stru: u8 => (String, u64);
    u8_v64: u8 => Vec<u64>;
    u8_v8: u8 => Vec<u8>;
    p64_m2: (u64, u64) => (L1Map<u64, u64>, L1Map<u64, u64>);
    p6432_m2: (u64, u32) => (L1Map<u64, u64>, L1Map<u64, u64>);
    p6432_m3: (u64, u32) => (L1Map<u64, u64>, L1Map<u64, u64>, L1Map<u64, u64>);
    a20_a3: Bytes<20> => AddressChoice;
    a20_arc: Bytes<20> => Arc<String>;
    a20_b1: Bytes<20> => [u8; 1];
    a20_b4: Bytes<20> => [u8; 4];
    a20_bm2: Bytes<20> => (BTreeMap<u64, u64>, Words<2>);
    a20_c64: Bytes<20> => Pair<Option<u32>, [u64; 7]>;
    a20_mm: Bytes<20> => L1Map<u64, L1Map<u64, u64>>;
    a20_nz24: Bytes<20> => Pair<NonZeroU64, [u64; 2]>;
    a20_o176: Bytes<20> => Pair<Option<u64>, [u64; 20]>;
    a20_rf: Bytes<20> => &'static u64;
    a20_sw10: Bytes<20> => (String, Words<10>);
    a20_t104: Bytes<20> => Pair<Option<u64>, [u64; 11]>;
    a20_t16: Bytes<20> => Pair<u64, bool>;
    a20_u64: Bytes<20> => u64;
    a20_unit: Bytes<20> => ();
    a20_v64: Bytes<20> => Vec<u64>;
    a20_v8: Bytes<20> => Vec<u8>;
    a20_w14: Bytes<20> => Words<14>;
    a20_w15: Bytes<20> => Words<15>;
    a20_w23: Bytes<20> => Words<23>;
    a20_w28: Bytes<20> => Words<28>;
    a20_w9: Bytes<20> => Words<9>;
    a16_bm: Bytes<16> => BTreeMap<u64, u64>;
    a16_bs: Bytes<16> => BTreeSet<u64>;
    a16_f64: Bytes<16> => f64;
    a16_m2: Bytes<16> => (L1Map<u64, u64>, L1Map<u64, u64>);
    a16_m3: Bytes<16> => (L1Map<u64, u64>, L1Map<u64, u64>, L1Map<u64, u64>);
    a16_mw2: Bytes<16> => (L1Map<u64, u64>, Words<2>);
    a16_ow4: Bytes<16> => Option<Words<4>>;
    a16_q10: Bytes<16> => [u32; 10];
    a16_rf: Bytes<16> => &'static u64;
    a32_a28b: Bytes<32> => Pair<Bytes<20>, u64>;
    a32_arc: Bytes<32> => Arc<String>;
    a32_f64: Bytes<32> => f64;
    a32_w16: Bytes<32> => Words<16>;
    a32_w9: Bytes<32> => Words<9>;
    str_a28b: String => Pair<Bytes<20>, u64>;
    str_b20: String => Bytes<20>;
    str_b65: String => Bytes<65>;
    str_f64: String => f64;
    str_mw2: String => (L1Map<u64, u64>, Words<2>);
    str_ostr: String => Option<String>;
    str_sw8: String => (String, Words<8>);
    str_u64: String => u64;
    str_w14: String => Words<14>;
    str_w16: String => Words<16>;
    str_w2: String => Words<2>;
    str_w3d: String => (String, Words<1>);
    str_w8: String => Words<8>;
    ap_nz12: (Bytes<20>, u64) => Pair<NonZeroU32, [u32; 2]>;
    e3_m3: Three => (L1Map<u64, u64>, L1Map<u64, u64>, L1Map<u64, u64>);
    e3_mm: Three => L1Map<u64, L1Map<u64, u64>>;
    pe_s2: (Three, u64) => (String, String);
}

// These two maps have no other `entry` user, so rustc inlines `entry` into the insert.
pub fn in_place_option(
    map: &mut L1Map<u64, Option<NonZeroU64>>, key: u64, value: Option<NonZeroU64>,
) -> Option<Option<NonZeroU64>> {
    map.insert_in_place(key, value)
}

pub fn in_place_words(
    map: &mut L1Map<u64, Pair<NonZeroU32, Pair<u32, u32>>>, key: u64, value: Pair<NonZeroU32, Pair<u32, u32>>,
) -> Option<Pair<NonZeroU32, Pair<u32, u32>>> {
    map.insert_in_place(key, value)
}
