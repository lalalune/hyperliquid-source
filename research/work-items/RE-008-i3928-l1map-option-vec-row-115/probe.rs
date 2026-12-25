//! L1Map::from_iter 0x3c6dac0 and Vec::dedup_by 0x3d99c40 of node 115 (RE-008-i3928-l1map-option-vec-row-115):
//! the probe of RE-008-i3928-l1map-dedup-by-115 plus trigger_e with the 64-byte (Address, (Option<Vec<[u64; 2]>>, [u64; 2])) row.
//!
//! Independent Rust reconstruction of four complete L1Map::from_iter
//! monomorphizations in node 115 (0x3c6d480..0x3c6d93a), owners by caller:
//! - from_iter_addr_pair    (0x3c6d480..0x3c6d61c, 412 B) 22-byte rows, align 1
//! - from_iter_u64_drop32   (0x3c6d620..0x3c6d7a5, 389 B) 40-byte rows, unwinding drop
//! - from_iter_addr_set     (0x3c6d7b0..0x3c6d93a, 394 B) 20-byte rows (address set)
//! - from_iter_u64_vec_row  (0x3c6d940..0x3c6dabb, 379 B) 104-byte rows holding a Vec
//!
//! Unlike batch-26 these build the Vec with Vec::new() + extend in a helper of
//! another module (vecs::collect_extend) that ThinLTO inlines, so the pre-move
//! Vec is dropped with that unit's drop_in_place copy. The source iterators
//! (Src, SrcH) are stand-ins sized like the node's (16..48 B); SrcH's inlined
//! next() only makes extend too large to inline, a build device.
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
        let mut vec: Vec<(K, V)> = vecs::collect_extend(iter);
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

pub struct DropN<const N: usize>([u64; N]);
impl<const N: usize> Drop for DropN<N> {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
    }
}

pub struct Src<T, const N: usize>([u64; N], std::marker::PhantomData<T>);
impl<T, const N: usize> Iterator for Src<T, N> {
    type Item = T;
    #[inline(never)]
    fn next(&mut self) -> Option<T> {
        black_box(None)
    }
}

#[unsafe(no_mangle)]
pub fn trigger_a(s: SrcH<(Address, [u8; 2]), 6>) -> L1Map<Address, [u8; 2]> { L1Map::from_iter(s) }
#[unsafe(no_mangle)]
pub fn trigger_b(s: Src<(K2, std::collections::BTreeSet<Address>), 5>) -> L1Map<K2, std::collections::BTreeSet<Address>> { L1Map::from_iter(s) }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct K2(pub u64, pub bool);
#[unsafe(no_mangle)]
pub fn trigger_c(s: SrcH<(Address, ()), 3>) -> L1Map<Address, ()> { L1Map::from_iter(s) }
#[unsafe(no_mangle)]
pub fn trigger_d(s: Src<(u64, (Vec<[u64; 9]>, [u64; 9])), 3>) -> L1Map<u64, (Vec<[u64; 9]>, [u64; 9])> { L1Map::from_iter(s) }

pub mod vecs {
    pub fn collect_extend<T, I: IntoIterator<Item = T>>(iter: I) -> Vec<T> {
        let mut v = Vec::new();
        v.extend(iter);
        v
    }
}


pub struct SrcH<T, const N: usize>([u64; N], std::marker::PhantomData<T>);
impl<T, const N: usize> Iterator for SrcH<T, N> {
    type Item = T;
    #[inline]
    fn next(&mut self) -> Option<T> {
        let mut acc = 0u64;
        for i in 0..N {
            acc ^= black_box(self.0[i]).rotate_left(i as u32 * 7).wrapping_mul(0x9e3779b97f4a7c15);
            if black_box(acc) == 3 {
                self.0[i] = black_box(acc);
            }
        }
        if acc == self.0[N - 1] {
            return None;
        }
        self.0[0] += 1;
        let mut v = std::mem::MaybeUninit::<T>::zeroed();
        black_box(&mut v);
        Some(unsafe { v.assume_init() })
    }
}

#[unsafe(no_mangle)]
pub fn trigger_e(s: Src<(Address, (Option<Vec<[u64; 2]>>, [u64; 2])), 3>) -> L1Map<Address, (Option<Vec<[u64; 2]>>, [u64; 2])> { L1Map::from_iter(s) }
