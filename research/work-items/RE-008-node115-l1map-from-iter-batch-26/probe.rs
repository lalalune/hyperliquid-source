//! Independent Rust reconstruction of three complete `L1Map::from_iter`
//! monomorphizations in node #115 (`0x3bcb350..0x3bcc837`), next to the nine
//! in RE-008-node115-staking-identity-batch-25:
//! - l1map_from_iter_btree_u32_flag  (0x3bcb350..0x3bcb547, 503 B)
//! - l1map_from_iter_btree_unit_64   (0x3bcbb10..0x3bcbc78, 360 B)
//! - l1map_from_iter_range_deque_40  (0x3bcc710..0x3bcc837, 295 B)
//!
//! All function, type, and field names are ours.

#![allow(dead_code)]

use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

fn flags(layout: Layout) -> i32 {
    let natural = layout.align() <= 16 && layout.align() <= layout.size();
    if natural { 0 } else { layout.align().trailing_zeros() as i32 }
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

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Key32([u8; 32]);

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline(always)]
    fn from_sorted_vec(vec: Vec<(K, V)>) -> Self {
        if vec.len() > 64 {
            Self::Large(vec.into_iter().collect())
        } else {
            let mut d = VecDeque::from(vec);
            d.shrink_to_fit();
            Self::Small(d)
        }
    }
}

impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    #[inline(never)]
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut vec: Vec<(K, V)> = iter.into_iter().collect();
        vec.sort_by(|(a, _), (b, _)| a.cmp(b));
        vec.dedup_by(|a, b| {
            if a.0 == b.0 {
                std::mem::swap(a, b);
                true
            } else {
                false
            }
        });
        Self::from_sorted_vec(vec)
    }
}

pub struct Drop16([u64; 2]);
impl Drop for Drop16 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
    }
}

pub struct Drop64([u64; 8]);
impl Drop for Drop64 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
    }
}

pub struct Source {
    pad: [u64; 10],
    round: u64,
}

#[unsafe(no_mangle)]
pub fn trigger_btree_u32_flag(m: BTreeMap<u32, bool>) -> L1Map<u32, bool> {
    L1Map::from_iter(m)
}

#[unsafe(no_mangle)]
pub fn trigger_btree_unit_64(m: BTreeMap<(), Drop64>) -> L1Map<(), Drop64> {
    L1Map::from_iter(m)
}

#[unsafe(no_mangle)]
pub fn trigger_range_deque_40(src: &Source, n: u64) -> L1Map<u64, VecDeque<Drop16>> {
    (0..n).map(move |i| (src.round * 10000 + i, VecDeque::new())).collect()
}
