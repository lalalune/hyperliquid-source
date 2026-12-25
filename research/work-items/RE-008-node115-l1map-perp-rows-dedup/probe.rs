//! Vec::dedup_by body of node 115 at 0x3d9a700 (RE-008-node115-l1map-perp-rows-dedup).
//!
//! L1Map::from_iter source of RE-001-vote-map-3bcbb10 (lib.rs, unchanged) with the jemalloc global
//! allocator of RE-008-i3928-l1map-dedup-by-115, a row (usize, L1Map<u64, [u64; 10]>) and one other
//! user of BTreeMap<u64, [u64; 10]>::into_iter (fn it). Without that user, LLVM inlines dying_next
//! into the BTreeMap drop, the drop is not inlined into dedup_by and the body is 492 B, not 699 B
//! (negatives.py). All function, type, and field names are ours.

use std::alloc::{GlobalAlloc, Layout};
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
use std::collections::{BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    #[inline(never)]
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut v: Vec<(K, V)> = iter.into_iter().collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v.dedup_by(|a, b| {
            if a.0 == b.0 {
                std::mem::swap(a, b);
                true
            } else {
                false
            }
        });
        Self::pack(v)
    }
}
impl<K: Ord, V> L1Map<K, V> {
    #[inline(always)]
    fn pack(v: Vec<(K, V)>) -> Self {
        if v.len() > 64 {
            L1Map::Large(v.into_iter().collect())
        } else {
            let mut d = VecDeque::from(v);
            d.shrink_to_fit();
            L1Map::Small(d)
        }
    }
}

pub type Inner = L1Map<u64, [u64; 10]>;
#[unsafe(no_mangle)]
#[inline(never)]
pub fn collect(m: BTreeMap<usize, Inner>) -> L1Map<usize, Inner> {
    L1Map::from_iter(m)
}
pub fn it(m: BTreeMap<u64, [u64; 10]>) -> u64 {
    m.into_iter().map(|(k, v)| k ^ v[0]).sum()
}
