#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]

use crate::{CopyU32, CopyU64, CopyU8, DropU32, DropU64};
use std::cmp::Ordering;
use std::collections::{btree_map, BTreeMap, BTreeSet};

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OpaqueKey<const N: usize>(pub [u64; N]);
impl<const N: usize> Default for OpaqueKey<N> {
    fn default() -> Self { Self([0; N]) }
}
impl<const N: usize> Ord for OpaqueKey<N> {
    #[inline(never)]
    fn cmp(&self, other: &Self) -> Ordering { self.0.cmp(&other.0) }
}
impl<const N: usize> PartialOrd for OpaqueKey<N> {
    #[inline(never)]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> { Some(self.cmp(other)) }
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OpaqueKeyU32<const N: usize>(pub [u32; N]);
impl<const N: usize> Default for OpaqueKeyU32<N> {
    fn default() -> Self { Self([0; N]) }
}
impl<const N: usize> Ord for OpaqueKeyU32<N> {
    #[inline(never)]
    fn cmp(&self, other: &Self) -> Ordering { self.0.cmp(&other.0) }
}
impl<const N: usize> PartialOrd for OpaqueKeyU32<N> {
    #[inline(never)]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> { Some(self.cmp(other)) }
}

#[repr(C)]
#[derive(Clone, PartialEq, Eq)]
pub struct OpaqueDropKey<const N: usize>(pub [u64; N]);
impl<const N: usize> Default for OpaqueDropKey<N> {
    fn default() -> Self { Self([0; N]) }
}
impl<const N: usize> Drop for OpaqueDropKey<N> {
    #[inline(never)]
    fn drop(&mut self) { core::hint::black_box(&self.0); }
}
impl<const N: usize> Ord for OpaqueDropKey<N> {
    #[inline(never)]
    fn cmp(&self, other: &Self) -> Ordering { self.0.cmp(&other.0) }
}
impl<const N: usize> PartialOrd for OpaqueDropKey<N> {
    #[inline(never)]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> { Some(self.cmp(other)) }
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bytes20(pub [u8; 20]);
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bytes32(pub [u8; 32]);

#[inline(never)]
fn pin_iter_fns<K: Ord + Clone + 'static, V: Clone + 'static>() {
    core::hint::black_box(<btree_map::IntoIter<K, V> as Iterator>::next as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
    core::hint::black_box(<btree_map::IntoIter<K, V> as DoubleEndedIterator>::next_back as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
    core::hint::black_box(<btree_map::Iter<'static, K, V> as Iterator>::next as fn(&mut btree_map::Iter<'static, K, V>) -> Option<(&'static K, &'static V)>);
    core::hint::black_box(<btree_map::Iter<'static, K, V> as DoubleEndedIterator>::next_back as fn(&mut btree_map::Iter<'static, K, V>) -> Option<(&'static K, &'static V)>);
    core::hint::black_box(<btree_map::IterMut<'static, K, V> as Iterator>::next as fn(&mut btree_map::IterMut<'static, K, V>) -> Option<(&'static K, &'static mut V)>);
    core::hint::black_box(<btree_map::Range<'static, K, V> as Iterator>::next as fn(&mut btree_map::Range<'static, K, V>) -> Option<(&'static K, &'static V)>);
    core::hint::black_box(<BTreeMap<K, V> as Clone>::clone as fn(&BTreeMap<K, V>) -> BTreeMap<K, V>);
    core::hint::black_box(core::mem::drop::<BTreeMap<K, V>> as fn(BTreeMap<K, V>));
    core::hint::black_box(core::mem::drop::<btree_map::IntoIter<K, V>> as fn(btree_map::IntoIter<K, V>));
}

#[inline(never)]
pub fn ex_btree<K: Ord + Clone + 'static, V: Clone + 'static>(k1: K, k2: K, v1: V, v2: V) {
    pin_iter_fns::<K, V>();
    let mut m: BTreeMap<K, V> = BTreeMap::new();
    m.insert(k1.clone(), v1.clone());
    m.entry(k2.clone()).or_insert(v2.clone());
    let _ = core::hint::black_box(m.get(&k1));
    let _ = core::hint::black_box(m.remove(&k1));
    let _ = core::hint::black_box(m.pop_first());
    let _ = core::hint::black_box(m.pop_last());
    let mut m2: BTreeMap<K, V> = vec![(k1.clone(), v1.clone()), (k2.clone(), v2.clone())].into_iter().collect();
    m.append(&mut m2);
    let tail = m.split_off(&k2);
    let mut it = tail.into_iter();
    let _ = core::hint::black_box(it.next());
    let _ = core::hint::black_box(it.next_back());
    drop(it);
    let mut c = m.clone();
    c.retain(|_, _| core::hint::black_box(true));
    c.clear();
    core::hint::black_box(m);
    core::hint::black_box(c);
}

#[inline(never)]
pub fn ex_bset<K: Ord + Clone + 'static>(k1: K, k2: K) {
    let mut s: BTreeSet<K> = vec![k1.clone(), k2.clone()].into_iter().collect();
    s.insert(k1.clone());
    let _ = core::hint::black_box(s.remove(&k1));
    let mut s2 = s.clone();
    s.append(&mut s2);
    let _ = core::hint::black_box(s.pop_first());
    let _ = core::hint::black_box(s.pop_last());
    core::hint::black_box(s);
}

macro_rules! sweep_vals {
    ($k1:expr, $k2:expr) => {
        ex_btree($k1.clone(), $k2.clone(), (), ());
        ex_btree($k1.clone(), $k2.clone(), false, true);
        ex_btree($k1.clone(), $k2.clone(), 0u8, 1u8);
        ex_btree($k1.clone(), $k2.clone(), 0u16, 1u16);
        ex_btree($k1.clone(), $k2.clone(), 0u32, 1u32);
        ex_btree($k1.clone(), $k2.clone(), 0u64, 1u64);
        ex_btree($k1.clone(), $k2.clone(), 0u128, 1u128);
        ex_btree($k1.clone(), $k2.clone(), CopyU8::<20>::default(), CopyU8::<20>::default());
        ex_btree($k1.clone(), $k2.clone(), CopyU8::<32>::default(), CopyU8::<32>::default());
        ex_btree($k1.clone(), $k2.clone(), CopyU32::<3>::default(), CopyU32::<3>::default());
        ex_btree($k1.clone(), $k2.clone(), CopyU32::<5>::default(), CopyU32::<5>::default());
        ex_btree($k1.clone(), $k2.clone(), CopyU32::<7>::default(), CopyU32::<7>::default());
        ex_btree($k1.clone(), $k2.clone(), CopyU64::<2>::default(), CopyU64::<2>::default());
        ex_btree($k1.clone(), $k2.clone(), CopyU64::<3>::default(), CopyU64::<3>::default());
        ex_btree($k1.clone(), $k2.clone(), CopyU64::<4>::default(), CopyU64::<4>::default());
        ex_btree($k1.clone(), $k2.clone(), CopyU64::<5>::default(), CopyU64::<5>::default());
        ex_btree($k1.clone(), $k2.clone(), CopyU64::<6>::default(), CopyU64::<6>::default());
        ex_btree($k1.clone(), $k2.clone(), CopyU64::<7>::default(), CopyU64::<7>::default());
        ex_btree($k1.clone(), $k2.clone(), CopyU64::<8>::default(), CopyU64::<8>::default());
        ex_btree($k1.clone(), $k2.clone(), CopyU64::<9>::default(), CopyU64::<9>::default());
        ex_btree($k1.clone(), $k2.clone(), CopyU64::<10>::default(), CopyU64::<10>::default());
        ex_btree($k1.clone(), $k2.clone(), CopyU64::<12>::default(), CopyU64::<12>::default());
        ex_btree($k1.clone(), $k2.clone(), CopyU64::<14>::default(), CopyU64::<14>::default());
        ex_btree($k1.clone(), $k2.clone(), CopyU64::<16>::default(), CopyU64::<16>::default());
        ex_btree($k1.clone(), $k2.clone(), CopyU64::<20>::default(), CopyU64::<20>::default());
        ex_btree($k1.clone(), $k2.clone(), CopyU64::<24>::default(), CopyU64::<24>::default());
        ex_btree($k1.clone(), $k2.clone(), Vec::<u8>::new(), Vec::<u8>::new());
        ex_btree($k1.clone(), $k2.clone(), String::new(), String::new());
        ex_btree($k1.clone(), $k2.clone(), DropU32::<3>::default(), DropU32::<3>::default());
        ex_btree($k1.clone(), $k2.clone(), DropU64::<1>::default(), DropU64::<1>::default());
        ex_btree($k1.clone(), $k2.clone(), DropU64::<2>::default(), DropU64::<2>::default());
        ex_btree($k1.clone(), $k2.clone(), DropU64::<3>::default(), DropU64::<3>::default());
        ex_btree($k1.clone(), $k2.clone(), DropU64::<4>::default(), DropU64::<4>::default());
        ex_btree($k1.clone(), $k2.clone(), DropU64::<5>::default(), DropU64::<5>::default());
        ex_btree($k1.clone(), $k2.clone(), DropU64::<6>::default(), DropU64::<6>::default());
        ex_btree($k1.clone(), $k2.clone(), DropU64::<7>::default(), DropU64::<7>::default());
        ex_btree($k1.clone(), $k2.clone(), DropU64::<8>::default(), DropU64::<8>::default());
        ex_btree($k1.clone(), $k2.clone(), DropU64::<10>::default(), DropU64::<10>::default());
        ex_btree($k1.clone(), $k2.clone(), DropU64::<12>::default(), DropU64::<12>::default());
        ex_btree($k1.clone(), $k2.clone(), DropU64::<16>::default(), DropU64::<16>::default());
        ex_btree($k1.clone(), $k2.clone(), DropU64::<20>::default(), DropU64::<20>::default());
        ex_bset($k1.clone(), $k2.clone());
    };
}

pub fn run_btree(_n: usize) {
    sweep_vals!(0u8, 1u8);
    sweep_vals!(0u16, 1u16);
    sweep_vals!(0u32, 1u32);
    sweep_vals!(0u64, 1u64);
    sweep_vals!(0u128, 1u128);
    sweep_vals!(Bytes20([0; 20]), Bytes20([1; 20]));
    sweep_vals!(Bytes32([0; 32]), Bytes32([1; 32]));
    sweep_vals!(String::new(), String::from("a"));
    sweep_vals!((0u32, 0u32), (1u32, 1u32));
    sweep_vals!((0u64, 0u64), (1u64, 1u64));
    sweep_vals!((Bytes20([0; 20]), 0u32), (Bytes20([1; 20]), 1u32));
    sweep_vals!((Bytes20([0; 20]), 0u64), (Bytes20([1; 20]), 1u64));
    sweep_vals!(OpaqueKeyU32::<3>([0; 3]), OpaqueKeyU32::<3>([1; 3]));
    sweep_vals!(OpaqueKey::<1>([0]), OpaqueKey::<1>([1]));
    sweep_vals!(OpaqueKey::<2>([0; 2]), OpaqueKey::<2>([1; 2]));
    sweep_vals!(OpaqueKey::<3>([0; 3]), OpaqueKey::<3>([1; 3]));
    sweep_vals!(OpaqueKey::<4>([0; 4]), OpaqueKey::<4>([1; 4]));
    sweep_vals!(OpaqueKey::<5>([0; 5]), OpaqueKey::<5>([1; 5]));
    sweep_vals!(OpaqueDropKey::<3>([0; 3]), OpaqueDropKey::<3>([1; 3]));
    sweep_vals!(OpaqueDropKey::<4>([0; 4]), OpaqueDropKey::<4>([1; 4]));
}
