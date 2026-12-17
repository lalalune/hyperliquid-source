//! Independent Rust for node #115 FDE 0x3dd9480, the per-validator stake rows.
//! Names are ours. The body is the standard library's `Vec::from_iter`, compiled
//! for this map iterator and the closure in `stake_rows`.
#![allow(dead_code)]
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
use std::hint::black_box;
use std::panic::Location;
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
fn flags(layout: Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}
struct Jemalloc;
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let f = flags(layout);
        if f == 0 {
            unsafe { _rjem_malloc(layout.size()) }
        } else {
            unsafe { _rjem_mallocx(layout.size(), f) }
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { _rjem_sdallocx(ptr, layout.size(), flags(layout)) }
    }
}
#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address([u8; 20]);
pub type ValidatorKey = [u8; 32];
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub enum Iter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(r) => r.next().map(|(k, v)| (k, v)),
            Self::Large(r) => tree_step(r),
        }
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(r) => r.size_hint(),
            Self::Large(r) => r.size_hint(),
        }
    }
}
pub struct Values<'a, K, V>(Iter<'a, K, V>);
impl<'a, K, V> Iterator for Values<'a, K, V> {
    type Item = &'a V;
    #[inline]
    fn next(&mut self) -> Option<&'a V> {
        self.0.next().map(|(_, v)| v)
    }
}
/// Contract for 0x37c5530.
#[inline(never)]
fn tree_step<'a, K, V>(rows: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    rows.next()
}
impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Self::Small(r) => Iter::Small(r.iter()),
            Self::Large(r) => Iter::Large(r.iter()),
        }
    }
    fn values(&self) -> Values<'_, K, V> {
        Values(self.iter())
    }
}
#[repr(C)]
pub struct Validator {
    stakes: L1Map<Address, u64>,
    signer: Address,
    other: Address,
}
/// Contract for 0x4351de0, rebuilt in batch 1.
#[inline(never)]
#[track_caller]
fn saturating_sum(stakes: Values<'_, Address, u64>) -> u64 {
    black_box(Location::caller());
    stakes.fold(0, |t, s| t.saturating_add(*s))
}
#[unsafe(no_mangle)]
pub fn stake_rows(validators: Iter<'_, ValidatorKey, Validator>) -> Vec<(ValidatorKey, u64)> {
    validators
        .map(|(key, validator)| (*key, saturating_sum(validator.stakes.values())))
        .collect()
}
/// Second callers, so the contracts keep their general signatures.
#[unsafe(no_mangle)]
pub fn keep(
    v: &mut btree_map::Iter<'static, ValidatorKey, Validator>,
    s: Values<'static, Address, u64>,
) -> u64 {
    tree_step(v).is_some() as u64 + saturating_sum(s)
}

#[unsafe(no_mangle)]
pub fn other(v: &mut Vec<u64>, n: usize) {
    v.reserve(n)
}
#[unsafe(no_mangle)]
pub fn other2(v: &mut Vec<[u8; 3]>, n: usize) {
    v.reserve(n)
}
