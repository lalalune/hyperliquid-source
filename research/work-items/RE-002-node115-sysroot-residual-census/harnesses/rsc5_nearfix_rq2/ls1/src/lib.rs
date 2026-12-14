#![forbid(unsafe_code)]
#![allow(dead_code)]
//! nearfix round 5: a copy of rsc3_strpairs_b plus one cold-branch Reverse clone of the T33b deque-or-map. strpairs package, round 3: std Result<VecDeque<T>, BTreeMap<K, V>>::clone and the BTreeMap::clone /
//! VecDeque::clone / drop_in_place callees it links, over std tuples whose layouts are read from #115's
//! clone_subtree (leaf size, key stride and field loads) and VecDeque::clone element copies. Nested tuples
//! keep the field offsets #115 uses (a tuple keeps its last field last; the rest are reordered like a
//! struct's). Instantiated through fn pointers only: no harness closure, comparator or other harness code
//! in any std generic argument.
use core::hint::black_box;
use std::collections::{BTreeMap, VecDeque};
use std::cmp::Reverse;

#[inline(never)]
pub fn cl<T: Clone + 'static>() {
    black_box(<T as Clone>::clone as fn(&T) -> T);
    black_box(core::ptr::drop_in_place::<T> as unsafe fn(*mut T));
}
#[inline(never)]
pub fn res<T: Clone + 'static, M: Clone + 'static>() {
    cl::<VecDeque<T>>();
    cl::<M>();
    cl::<Result<VecDeque<T>, M>>();
    cl::<Result<M, VecDeque<T>>>();
}

type OS = Option<String>;
// 48-byte key: u128@0, Option<String>@0x10, three bytes @0x28..0x2a (clone_subtree 0x2462840, leaf 0x228)
type K48a = (u128, OS, u8, u8, u8);
type K48b = (u128, OS, bool, bool, u8);
type K48c = (u128, OS, u8, bool, bool);
type K48d = (u128, OS, bool, bool, bool);
// 56-byte element: u8@0, 16 bytes@8, Option<String>@0x18, u16@0x30, u8@0x32 (VecDeque::clone 0x24f4d90 fold 0x29e0a40)
type T56a = (u8, ([u64; 2], OS, u16, u8));
type T56b = (bool, ([u64; 2], OS, u16, u8));
type T56c = (u8, ((u64, u64), OS, u16, u8));
type T56d = (u8, ([u64; 2], OS, u16, bool));
// 33-byte element / 32-byte key (VecDeque::clone 0x24f32c0, clone_subtree 0x245d180)
type T33a = ([u8; 32], u8);
type T33b = ([u8; 32], bool);
type K32 = [u8; 32];

#[inline(never)]
pub fn run_all(_n: usize) {
    res::<T56a, BTreeMap<K48a, u8>>();
    res::<T56a, BTreeMap<K48a, bool>>();
    res::<T56b, BTreeMap<K48b, bool>>();
    res::<T56c, BTreeMap<K48c, u8>>();
    res::<T56d, BTreeMap<K48d, bool>>();
    res::<T33a, BTreeMap<K32, u8>>();
    res::<T33b, BTreeMap<K32, bool>>();
    res::<T33a, BTreeMap<K32, bool>>();
    black_box(cb(Reverse(Ok::<VecDeque<T33b>, BTreeMap<K32, bool>>(VecDeque::new())), _n));
}
#[cold] #[inline(never)] fn coldmark() { black_box(()); }
#[inline(never)] pub fn coldbr<T: Clone>(a: &T, n: usize) -> Option<T> { if n == 7 { coldmark(); Some(a.clone()) } else { None } }
fn cb<T: Clone>(t: T, n: usize) -> usize { let x = coldbr(&t, n); let k = x.is_some() as usize; black_box(x); black_box(t); k }

