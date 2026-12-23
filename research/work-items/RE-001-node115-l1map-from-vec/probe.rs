//! L1Map::from_vec instances of node 115 (base/src/l1_map): sort a Vec of pairs by key, keep the last pair
//! of equal keys, then store at most 64 pairs in a VecDeque and more in a BTreeMap. Same algorithm as
//! RE-001-node115-base-l1map-from-iter, taking the Vec itself. from_vec is an inline function, so each user
//! crate gets its own internal copy while the sort instance is shared from the crate that made it first.
//! Keys and values are layout representatives; all names are ours.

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
        if f == 0 { unsafe { _rjem_malloc(layout.size()) } } else { unsafe { _rjem_mallocx(layout.size(), f) } }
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

    #[inline]
    pub fn from_vec(mut vec: Vec<(K, V)>) -> Self {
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

macro_rules! users {
    ($($name:ident: $key:ty, $value:ty;)*) => {
        $(
            #[inline(never)]
            fn $name(v: Vec<($key, $value)>) -> L1Map<$key, $value> {
                L1Map::from_vec(v)
            }
        )*
        /// Keeps every instance reachable from the linked executable.
        pub fn keep() -> usize {
            $(black_box($name(black_box(Vec::new())));)*
            0
        }
    };
}

users! {
    v_u64_bool: u64, bool;
    v_u64_f64: u64, f64;
}
