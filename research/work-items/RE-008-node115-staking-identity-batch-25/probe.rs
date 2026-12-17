//! Independent Rust reconstruction of nine complete `L1Map::from_iter`
//! monomorphizations in node #115 (`staking` inventory, `0x3bcb550..0x3bcc709`):
//! - l1map_from_iter_k32_u64_72   (0x3bcb550..0x3bcb6b7, 359 B)
//! - l1map_from_iter_k32_u64_120  (0x3bcb810..0x3bcb99e, 398 B)
//! - l1map_from_iter_addr_u64_80a (0x3bcb9a0..0x3bcbb02, 354 B)
//! - l1map_from_iter_btree_u64    (0x3bcbde0..0x3bcbf63, 387 B)
//! - l1map_from_iter_vec_u64_24   (0x3bcbf70..0x3bcc17a, 522 B)
//! - l1map_from_iter_drop200_72a  (0x3bcc180..0x3bcc2da, 346 B)
//! - l1map_from_iter_drop200_72b  (0x3bcc2e0..0x3bcc43a, 346 B)
//! - l1map_from_iter_addr_u64_80b (0x3bcc440..0x3bcc5a2, 354 B)
//! - l1map_from_iter_addr_u64_64  (0x3bcc5b0..0x3bcc709, 345 B)
//!
//! All function, type, and field names are ours.

#![allow(dead_code)]

use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::marker::PhantomData;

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

pub struct DropRowA([u64; 25]);
impl Drop for DropRowA {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
    }
}

pub struct DropRowB([u64; 25]);
impl Drop for DropRowB {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
    }
}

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

macro_rules! def_iter {
    ($name:ident, $words:expr) => {
        #[repr(C)]
        pub struct $name<T>([usize; $words], PhantomData<T>);
        impl<T> Iterator for $name<T> {
            type Item = T;
            #[inline(never)]
            fn next(&mut self) -> Option<T> {
                black_box(self);
                black_box(None)
            }
        }
    };
}

def_iter!(Iter64, 8);
def_iter!(Iter72, 9);
def_iter!(Iter80A, 10);
def_iter!(Iter80B, 10);
def_iter!(Iter120, 15);

#[unsafe(no_mangle)]
pub fn trigger_k32_u64_72(it: Iter72<(Key32, u64)>) -> L1Map<Key32, u64> {
    L1Map::from_iter(it)
}

#[unsafe(no_mangle)]
pub fn trigger_k32_u64_120(it: Iter120<(Key32, u64)>) -> L1Map<Key32, u64> {
    L1Map::from_iter(it)
}

#[unsafe(no_mangle)]
pub fn trigger_addr_u64_80a(it: Iter80A<(Address, u64)>) -> L1Map<Address, u64> {
    L1Map::from_iter(it)
}

#[unsafe(no_mangle)]
pub fn trigger_btree_u64(m: BTreeMap<Address, u64>) -> L1Map<Address, u64> {
    L1Map::from_iter(m)
}

#[unsafe(no_mangle)]
pub fn trigger_vec_u64_24(v: Vec<(u64, [u64; 2])>) -> L1Map<u64, [u64; 2]> {
    L1Map::from_iter(v)
}

#[unsafe(no_mangle)]
pub fn trigger_drop200_72a(it: Iter72<(Address, DropRowA)>) -> L1Map<Address, DropRowA> {
    L1Map::from_iter(it)
}

#[unsafe(no_mangle)]
pub fn trigger_drop200_72b(it: Iter72<(Address, DropRowB)>) -> L1Map<Address, DropRowB> {
    L1Map::from_iter(it)
}

#[unsafe(no_mangle)]
pub fn trigger_addr_u64_80b(it: Iter80B<(Address, u64)>) -> L1Map<Address, u64> {
    L1Map::from_iter(it)
}

#[unsafe(no_mangle)]
pub fn trigger_addr_u64_64(it: Iter64<(Address, u64)>) -> L1Map<Address, u64> {
    L1Map::from_iter(it)
}
