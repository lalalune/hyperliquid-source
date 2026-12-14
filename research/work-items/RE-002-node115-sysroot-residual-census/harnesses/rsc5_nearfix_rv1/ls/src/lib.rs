#![forbid(unsafe_code)]
#![allow(dead_code)]
//! nearfix reviewer probe rv1 (context s, a copy of rsc5_nearfix_rq/ls plus Vec clones of String-pair deque-or-map elements): a copy of rsc3_strpairs_b plus cold-branch Reverse clones. strpairs package, round 3: std Result<VecDeque<T>, BTreeMap<K, V>>::clone and the BTreeMap::clone /
//! VecDeque::clone / drop_in_place callees it links, over std tuples whose layouts are read from #115's
//! clone_subtree (leaf size, key stride and field loads) and VecDeque::clone element copies. Nested tuples
//! keep the field offsets #115 uses (a tuple keeps its last field last; the rest are reordered like a
//! struct's). Instantiated through fn pointers only: no harness closure, comparator or other harness code
//! in any std generic argument.
use core::hint::black_box;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::cmp::Reverse;
use std::num::NonZero;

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
    black_box(extra(_n));
    black_box(rv1(_n));
}


#[cold] #[inline(never)] fn coldmark2() { black_box(()); }
#[inline(never)] pub fn coldbr2<T: Clone>(a: &T, n: usize) -> Option<T> { if n == 7 { coldmark2(); Some(a.clone()) } else { None } }
#[inline(never)] pub fn cl2<T: Clone>(a: &T) -> T { a.clone() }
fn dq<T: Clone>(n: usize) -> usize { let d: VecDeque<T> = black_box(VecDeque::new()); let e = cl2(&d); let k = e.len() + n; black_box(e); k }
fn vv<T: Clone>(n: usize) -> usize { let d: Vec<T> = black_box(Vec::new()); let e = cl2(&d); let k = e.len() + n; black_box(e); k }
fn cb<T: Clone>(t: T, n: usize) -> usize { let x = coldbr2(&t, n); let k = x.is_some() as usize; black_box(x); black_box(t); k }

pub fn extra(mut n: usize) -> usize {
    n += cb(Reverse(Ok::<VecDeque<([u8; 20], bool)>, BTreeMap<[u8; 20], bool>>(VecDeque::new())), n);
    n += cb(Reverse(Ok::<VecDeque<([u8; 20], bool)>, BTreeMap<[u32; 5], [u8; 1]>>(VecDeque::new())), n);
    n += cb(Reverse(Ok::<VecDeque<([u8; 32], bool)>, BTreeMap<[u32; 5], [u8; 1]>>(VecDeque::new())), n);
    n += cb(Reverse(Ok::<VecDeque<([u8; 32], bool)>, BTreeMap<[u8; 32], bool>>(VecDeque::new())), n);
    n += cb(Reverse(Ok::<VecDeque<(String, String)>, BTreeMap<String, String>>(VecDeque::new())), n);
    n += cb(Reverse(Ok::<VecDeque<(NonZero<u64>, bool)>, BTreeMap<[u64; 1], [u8; 1]>>(VecDeque::new())), n);
    n += cb(Reverse(Ok::<VecDeque<(u64, bool)>, BTreeMap<u64, bool>>(VecDeque::new())), n);
    n += cb(BTreeSet::<char>::new(), n);
    n += cb(BTreeMap::<char, ()>::new(), n);
    n += dq::<([u8; 20], BTreeSet<char>)>(n);
    n += vv::<([u8; 20], BTreeSet<char>)>(n);
    n += dq::<([u8; 20], BTreeMap<char, ()>)>(n);
    n += vv::<([u8; 20], BTreeMap<char, ()>)>(n);
    n
}

type SR = Result<VecDeque<(String, String)>, BTreeMap<String, String>>;
#[inline(never)]
pub fn vfp<T: Clone + 'static>() { black_box(<Vec<T> as Clone>::clone as fn(&Vec<T>) -> Vec<T>); }
pub fn rv1(mut n: usize) -> usize {
    n += vv::<SR>(n);
    n += vv::<(String, SR)>(n);
    n += vv::<Reverse<SR>>(n);
    vfp::<SR>();
    vfp::<(String, SR)>();
    n
}
