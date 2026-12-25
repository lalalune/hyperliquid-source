//! Layouts of the six #115 VacantEntry::insert_entry copies (base/src/l1_map). Value and key types are
//! layout stand-ins: only size, alignment and niche matter to these bodies.
pub mod l1_map;
use l1_map::*;
use std::collections::{btree_map, BTreeMap};

pub type H160 = [u8; 20];

/// 176-byte key whose first word carries 20 niche values (the Small vacant entry takes the 21st).
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum NicheKey {
    A(String, [u64; 19]),
    B0, B1, B2, B3, B4, B5, B6, B7, B8, B9, B10, B11, B12, B13, B14, B15, B16, B17, B18, B19,
}

macro_rules! layouts { ($($n:ident: $k:ty => $v:ty;)*) => { $(
    pub mod $n {
        use super::*;
        /// In #115 each copy has one caller and stays out of line; taking its address does the same here.
        #[inline(never)]
        pub fn insert_entry() -> *const () { VacantEntry::<$k, $v>::insert_entry as *const () }
        pub fn insert(m: &mut L1Map<$k, $v>, k: $k, v: $v) -> Option<$v> { m.insert(k, v) }
        /// Further users of the std tree entry, so its own insert_entry stays a separate function as in #115.
        #[inline(never)]
        pub fn tree_vacant(m: &mut BTreeMap<$k, $v>, k: $k, v: $v) -> bool {
            match m.entry(k) { btree_map::Entry::Vacant(e) => { e.insert_entry(v); true } _ => false }
        }
        #[inline(never)]
        pub fn tree_or_insert(m: &mut BTreeMap<$k, $v>, k: $k, v: $v) -> *mut $v { m.entry(k).or_insert(v) }
        #[inline(never)]
        pub fn tree_insert(m: &mut BTreeMap<$k, $v>, k: $k, v: $v) { m.insert(k, v); }
        pub fn all() -> [*const (); 5] {
            [insert_entry(), insert as *const (), tree_vacant as *const (), tree_or_insert as *const (), tree_insert as *const ()]
        }
    }
)* } }

layouts! {
    h160_u32x3: H160 => [u32; 3];
    h160_u64x4: H160 => [u64; 4];
    u64pair_u64: (u64, u64) => u64;
    u64_u64: u64 => u64;
    u64_u64x22: u64 => [u64; 22];
    u64_u64x20: u64 => [u64; 20];
    niche_u64x16: NicheKey => [u64; 16];
}

pub fn all() -> Vec<*const ()> {
    [h160_u32x3::all(), h160_u64x4::all(), u64pair_u64::all(), u64_u64::all(), u64_u64x22::all(), u64_u64x20::all(), niche_u64x16::all()].concat()
}
