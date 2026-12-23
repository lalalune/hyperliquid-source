#![allow(dead_code)]

use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, VecDeque};

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

fn flags(layout: Layout) -> i32 {
    let natural = layout.align() <= 16 && layout.align() <= layout.size();
    if natural {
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

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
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

        let sorted = vec;
        if sorted.len() > 64 {
            Self::Large(sorted.into_iter().collect())
        } else {
            let mut d = VecDeque::from(sorted);
            d.shrink_to_fit();
            Self::Small(d)
        }
    }
}

/// Layout representative of the 72-byte value of 0x231a970 (drop order +0, +0x30, +0x18 as in 0x2311360).
pub struct V72 { pub s: String, pub opt: Option<String>, pub list: Vec<String> }
#[unsafe(no_mangle)]
pub fn build72(v: Vec<(u64, V72)>) -> L1Map<u64, V72> { v.into_iter().collect() }
#[unsafe(no_mangle)]
pub fn build40(v: Vec<(u32, [u32; 9])>) -> L1Map<u32, [u32; 9]> { v.into_iter().collect() }
/// Extra users of the V72 drop glue: with them LLVM keeps drop_in_place::<V72> out of line and
/// inlines the tuple drop into dedup_by, as in 0x231a970.
#[unsafe(no_mangle)]
pub fn use1(x: V72) { drop(x) }
#[unsafe(no_mangle)]
pub fn use2(x: Option<V72>, y: Option<V72>) { drop(y); drop(x) }
#[unsafe(no_mangle)]
pub fn use3(x: Vec<V72>) { drop(x) }
/// End of extra users
/// Layout representative of the 128-byte value of 0x231a160 (one owned buffer at +0x50).
#[repr(C)]
pub struct V128 { pub pre: [u64; 10], pub s: String, pub post: [u64; 3] }
#[unsafe(no_mangle)]
pub fn build128(v: Vec<(u64, V128)>) -> L1Map<u64, V128> { v.into_iter().collect() }

pub fn build104(v: Vec<(u64, [u64; 12])>) -> L1Map<u64, [u64; 12]> { v.into_iter().collect() }
