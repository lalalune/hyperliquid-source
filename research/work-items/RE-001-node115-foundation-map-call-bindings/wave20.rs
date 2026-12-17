//! Function-pointer roots for the integrated L1 map, with the 35 layout witnesses of RE-012 wave 20.
#![allow(dead_code)]
use node115_base::l1_map::{Entry, L1Map, OccupiedEntry};
use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
#[derive(Default)]
pub struct F2 {
    c: Cell<Option<u64>>,
    d: u64,
    a: VecDeque<u64>,
    b: VecDeque<u64>,
}
#[derive(Default, Clone, Copy)]
pub enum Ec {
    A([u8; 32]),
    #[default]
    B,
}
#[derive(Default)]
pub struct H35 {
    e: Ec,
    v: Vec<u64>,
    n: u64,
}
#[repr(C)]
pub struct M1 {
    a: u64,
    b: u64,
    c: f64,
    d: u64,
    e: Option<[u32; 3]>,
}
impl Default for M1 {
    fn default() -> Self {
        Self {
            a: 0,
            b: 0,
            c: 30.0,
            d: 0,
            e: None,
        }
    }
}
pub struct Q1 {
    e: bool,
    a: u64,
    b: u64,
    c: u64,
    d: u32,
}
impl Default for Q1 {
    fn default() -> Self {
        Self {
            e: false,
            a: 0,
            b: 0,
            c: 16138266,
            d: 0,
        }
    }
}
pub struct S1b {
    e: bool,
    v: Vec<u64>,
    n: u64,
}
impl Default for S1b {
    fn default() -> Self {
        Self {
            e: true,
            v: Vec::new(),
            n: 0,
        }
    }
}
#[derive(Ord, PartialOrd, Eq, PartialEq, Clone, Copy)]
pub enum E3 {
    A,
    B,
    C,
}
#[derive(Ord, PartialOrd, Eq, PartialEq, Clone, Copy)]
pub enum E23 {
    V0,
    V1,
    V2,
    V3,
    V4,
    V5,
    V6,
    V7,
    V8,
    V9,
    V10,
    V11,
    V12,
    V13,
    V14,
    V15,
    V16,
    V17,
    V18,
    V19,
    V20,
    V21,
    V22,
}
#[derive(Ord, PartialOrd, Eq, PartialEq, Clone, Copy)]
pub enum E5 {
    V0,
    V1,
    V2,
    V3,
    V4,
}
#[derive(Default)]
pub struct VDeque2(VecDeque<u64>, VecDeque<u64>);
#[derive(Default)]
pub struct VD8(VecDeque<u8>, VecDeque<u8>);
#[derive(Default)]
pub enum E56 {
    A([u64; 6]),
    #[default]
    B,
}
#[derive(Default)]
pub struct U1 {
    e: E56,
    v: Vec<u64>,
    n: u64,
}
#[derive(Default)]
pub struct X4 {
    a: u32,
    b: u32,
    v: Vec<u64>,
    n: u64,
}
#[derive(Default)]
pub enum E40 {
    A([u64; 4]),
    #[default]
    B,
}
#[derive(Default)]
pub struct U3 {
    e: E40,
    v: Vec<u64>,
    n: u64,
}
pub struct Y1 {
    a: u64,
    c: u64,
    d: u32,
    q: VecDeque<u64>,
}
impl Default for Y1 {
    fn default() -> Self {
        Self {
            a: 0,
            c: 16138266,
            d: 0,
            q: VecDeque::new(),
        }
    }
}

// The second caller shape borrows the occupied entry while replacing the value.
pub fn borrowed_insert<K: Ord, V>(map: &mut L1Map<K, V>, key: K, value: V) -> Option<V> {
    match map.entry(key) {
        Entry::Occupied(mut entry) => Some(entry.insert(value)),
        Entry::Vacant(entry) => {
            entry.insert(value);
            None
        }
    }
}

macro_rules! inst {
    ($module:ident, $key:ty, $val:ty $(, $def:ident)?) => {
        pub mod $module {
            use super::*;
            type Oc = OccupiedEntry<'static, $key, $val>;
            type En = Entry<'static, $key, $val>;
            type Map = L1Map<$key, $val>;
            pub static GET: fn(&Oc) -> &$val = Oc::get;
            pub static TREE_REMOVE: fn(std::collections::btree_map::OccupiedEntry<'static, $key, $val>) -> ($key, $val) = std::collections::btree_map::OccupiedEntry::remove_entry;
            pub static ENTRY: for<'a> fn(&'a mut Map, $key) -> Entry<'a, $key, $val> = Map::entry;
            pub static REPLACE: fn(&mut Oc, $val) -> $val = Oc::insert;
            pub static REMOVE: fn(Oc) -> ($key,$val) = Oc::remove_entry;
            pub static INSERT: fn(En,$val) -> &'static mut $val = En::or_insert;
            pub static BORROWED: fn(&mut Map, $key, $val) -> Option<$val> = borrowed_insert;
            pub static MAP_INSERT: fn(&mut Map, $key, $val) -> Option<$val> = Map::insert;
            $(pub static $def: fn(En) -> &'static mut $val = En::or_default;)?
        }
    };
}

inst!(i_k01, [u8; 20], L1Map<u64, u64>, DEFAULT);
inst!(i_k02, u64, u64, DEFAULT);
inst!(i_k03, [u8; 20], (u64, u64), DEFAULT);
inst!(i_k04, u32, (u64, u64), DEFAULT);
inst!(i_k05, [u8; 20], [u64; 6], DEFAULT);
inst!(i_k06, [u8; 20], [u32; 3], DEFAULT);
inst!(i_k07, u64, BTreeMap<u64, u64>, DEFAULT);
inst!(i_k08, [u8; 20], (u64, Option<[u32; 3]>), DEFAULT);
inst!(i_k09, [u8; 20], Vec<String>, DEFAULT);
inst!(i_k10, u32, (u64, bool), DEFAULT);
inst!(i_k11, [u8; 20], u64, DEFAULT);
inst!(i_k12, [u8; 20], [u32; 7], DEFAULT);
inst!(i_k13, u8, [u64; 22], DEFAULT);
inst!(i_k14, [u8; 32], [u64; 9], DEFAULT);
inst!(i_k15, [u8; 20], F2, DEFAULT);
inst!(i_k16, u64, H35, DEFAULT);
inst!(i_k17, u64, M1, DEFAULT);
inst!(i_k18, [u8; 20], (u64, u64, Option<[u32; 3]>), DEFAULT);
inst!(i_k19, [u8; 20], Q1, DEFAULT);
inst!(i_k20, u64, std::num::NonZeroU64);
inst!(i_k21, u64, S1b, DEFAULT);
inst!(i_k22, E3, Vec<u64>, DEFAULT);
inst!(i_k23, E23, (Option<u64>, u64), DEFAULT);
inst!(i_k24, E5, (Option<u64>, u64), DEFAULT);
inst!(i_k25, [u8; 32], VDeque2, DEFAULT);
inst!(i_k26, [u8; 32], VD8, DEFAULT);
inst!(i_k27, u64, Vec<u32>, DEFAULT);
inst!(i_k28, [u8; 20], S1b, DEFAULT);
inst!(i_k29, u64, U1, DEFAULT);
inst!(i_k30, [u8; 20], X4, DEFAULT);
inst!(i_k31, [u8; 20], Vec<u128>, DEFAULT);
inst!(i_k32, [u64; 6], VDeque2, DEFAULT);
inst!(i_k33, [u8; 32], U3, DEFAULT);
inst!(i_k34, [u8; 32], H35, DEFAULT);
inst!(i_k35, [u8; 20], Y1, DEFAULT);
