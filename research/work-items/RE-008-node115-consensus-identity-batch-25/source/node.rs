//! Model of node #115 map construction. MIT. Names are descriptive.
use rules::*;
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

/// Sized jemalloc entry points under their prefixed names. Alignments of at most
/// sixteen bytes that do not exceed the size need no flags.
struct SizedAlloc;

extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_realloc(ptr: *mut u8, size: usize) -> *mut u8;
    fn _rjem_rallocx(ptr: *mut u8, size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

#[inline(always)]
fn align_flags(layout: &Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}

unsafe impl GlobalAlloc for SizedAlloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match align_flags(&layout) {
            0 => _rjem_malloc(layout.size()),
            flags => _rjem_mallocx(layout.size(), flags),
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        _rjem_sdallocx(ptr, layout.size(), align_flags(&layout))
    }
    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        match align_flags(&Layout::from_size_align_unchecked(size, layout.align())) {
            0 => _rjem_realloc(ptr, size),
            flags => _rjem_rallocx(ptr, size, flags),
        }
    }
}

#[global_allocator]
static ALLOC: SizedAlloc = SizedAlloc;

pub mod map {
    use super::*;

    /// Sorted by key, the last of equal keys kept, a ring up to 64 entries.
    #[inline(never)]
    fn build<K: Ord, V>(mut entries: Vec<(K, V)>) -> L1Map<K, V> {
        order(&mut entries);
        entries.dedup_by(|later, kept| {
            let same = later.0 == kept.0;
            if same {
                std::mem::swap(later, kept);
            }
            same
        });
        sorted(entries)
    }
    fn sorted<K: Ord, V>(entries: Vec<(K, V)>) -> L1Map<K, V> {
        if entries.len() > 64 {
            L1Map::Large(entries.into_iter().collect())
        } else {
            let mut ring = VecDeque::from(entries);
            ring.shrink_to_fit();
            L1Map::Small(ring)
        }
    }
    /// The exported entry to `build`, which stays private to this unit.
    #[cold]
    pub fn assemble<K: Ord, V>(entries: Vec<(K, V)>) -> L1Map<K, V> {
        build(entries)
    }
}

/// Other users of library functions, so that they stay out of line.
pub mod users {
    use super::*;
    #[inline(never)]
    pub fn tree<K: Ord, V>(entries: Vec<(K, V)>) -> BTreeMap<K, V> {
        entries.into_iter().collect()
    }
    #[inline(never)]
    pub fn shrink<K, V>(ring: &mut VecDeque<(K, V)>) {
        ring.shrink_to_fit()
    }
}

fn keep<K: Ord, V>() {
    black_box(map::assemble::<K, V> as fn(_) -> _);
    black_box(users::tree::<K, V> as fn(_) -> _);
    black_box(users::shrink::<K, V> as fn(_));
}

fn main() {
    keep::<Address, Word>();
    keep::<Address, Four>();
    keep::<Address, Pair>();
    keep::<Address, Nine>();
    keep::<u64, Quad>();
}
