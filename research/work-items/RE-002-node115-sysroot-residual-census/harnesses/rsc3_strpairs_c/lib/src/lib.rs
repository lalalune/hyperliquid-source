#![forbid(unsafe_code)]
#![allow(dead_code)]
//! strpairs package, round 3b. (1) Result<VecDeque<T>, BTreeMap<K, u8>>::clone and its BTreeMap::clone /
//! VecDeque::clone callees for the exact nested-tuple layouts #115 uses: K = ([u64; 2], (Option<String>, u8,
//! u8, u8)) (16 bytes @0, Option<String> @0x10, bytes @0x28..0x2a; 48-byte stride, leaf 0x228) and
//! T = (u8, ([u64; 2], (Option<String>, u16, u8))) (u8 @0, 16 bytes @8, Option<String> @0x18, u16 @0x30,
//! u8 @0x32; 56 bytes). (2) BTreeMap::from_iter (DedupSortedIter + bulk_push) collect profile, as in
//! rsc2_a1_col, for 20-byte keys with BTreeSet / Vec values and ((u64, bool), BTreeSet<[u8; 32]>).
//! Keys and values come from fn pointers; no harness closure or comparator in a std generic argument.
use core::hint::black_box;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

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
#[inline(never)]
pub fn collect<K: Ord, V>(n: usize, fk: fn(usize) -> K, fv: fn(usize) -> V) -> usize {
    let mut v: Vec<(K, V)> = Vec::with_capacity(n);
    for i in 0..n {
        v.push((fk(i), fv(i)));
    }
    #[allow(unused_mut)]
    let mut m: BTreeMap<K, V> = black_box(v).into_iter().collect();
    let mut acc = 0;
    for kv in m.iter() {
        black_box(kv);
        acc += 1;
    }
    drop(m);
    acc
}

type OS = Option<String>;
type K48a = ([u64; 2], (OS, u8, u8, u8));
type K48b = ([u64; 2], (OS, bool, bool, u8));
type K48c = ([u8; 16], (OS, u8, u8, u8));
type T56a = (u8, ([u64; 2], (OS, u16, u8)));
type T56b = (bool, ([u64; 2], (OS, u16, u8)));
type T56c = (u8, ([u8; 16], (OS, u16, u8)));

fn a20(i: usize) -> [u8; 20] { let mut a = [0u8; 20]; a[0] = i as u8; a }
fn u5(i: usize) -> [u32; 5] { [i as u32, 0, 0, 0, 0] }
fn k16u32(i: usize) -> ([u8; 16], u32) { let mut a = [0u8; 16]; a[0] = i as u8; (a, i as u32) }
fn k_u64b(i: usize) -> (u64, bool) { (i as u64, i & 1 == 0) }
fn set_u64b(i: usize) -> BTreeSet<(u64, bool)> { let mut s = BTreeSet::new(); s.insert((i as u64, false)); s }
fn set_u64(i: usize) -> BTreeSet<u64> { let mut s = BTreeSet::new(); s.insert(i as u64); s }
fn set_u32(i: usize) -> BTreeSet<u32> { let mut s = BTreeSet::new(); s.insert(i as u32); s }
fn set_a32(i: usize) -> BTreeSet<[u8; 32]> { let mut s = BTreeSet::new(); s.insert([i as u8; 32]); s }
fn vec152(i: usize) -> Vec<[u64; 19]> { vec![[i as u64; 19]] }
fn vec72(i: usize) -> Vec<[u64; 9]> { vec![[i as u64; 9]] }

#[inline(never)]
pub fn run_all(n: usize) -> usize {
    res::<T56a, BTreeMap<K48a, u8>>();
    res::<T56a, BTreeMap<K48a, bool>>();
    res::<T56b, BTreeMap<K48b, bool>>();
    res::<T56c, BTreeMap<K48c, u8>>();
    let n = black_box(n);
    let mut acc = 0usize;
    acc = acc.wrapping_add(collect(n, a20, set_u64b));
    acc = acc.wrapping_add(collect(n, a20, set_u64));
    acc = acc.wrapping_add(collect(n, a20, set_u32));
    acc = acc.wrapping_add(collect(n, u5, set_u64b));
    acc = acc.wrapping_add(collect(n, u5, set_u64));
    acc = acc.wrapping_add(collect(n, u5, set_u32));
    acc = acc.wrapping_add(collect(n, k16u32, set_u64b));
    acc = acc.wrapping_add(collect(n, k_u64b, set_a32));
    acc = acc.wrapping_add(collect(n, a20, vec152));
    acc = acc.wrapping_add(collect(n, a20, vec72));
    acc = acc.wrapping_add(collect(n, u5, vec152));
    acc = acc.wrapping_add(collect(n, u5, vec72));
    acc
}
