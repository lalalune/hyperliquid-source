//! Debug for the insertion-ordered SeqMap of node 115: borrow every entry, collect the pairs into a
//! key-sorted L1Map (the from_iter of RE-001-node115-base-l1map-from-iter) and format that map.
//! Entry rows, keys and values are layout representatives; all names are ours.

#![allow(dead_code)]

use std::alloc::{GlobalAlloc, Layout};
use std::fmt;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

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

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address([u8; 20]);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Key32([u8; 32]);

#[derive(Clone, Copy, Eq, PartialOrd, Ord)]
pub struct Hash16([u8; 16]);

// The node compares this key as a byte slice (a 16-byte memcmp), not as one 128-bit integer.
impl PartialEq for Hash16 {
    fn eq(&self, other: &Hash16) -> bool {
        self.0[..] == other.0[..]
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


impl fmt::Debug for Hash16 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(black_box("h"))
    }
}
impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(black_box("a"))
    }
}

// Map formatter, registered separately in RE-001-node115-residual-map-debug; here only its call matters.
impl<K: fmt::Debug, V: fmt::Debug> fmt::Debug for L1Map<K, V> {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        match self {
            L1Map::Small(pairs) => map.entries(pairs.iter().map(|(k, v)| (k, v))),
            L1Map::Large(tree) => map.entries(tree.iter()),
        };
        map.finish()
    }
}

// IndexMap entries come first in the map, as a Vec of buckets; the hash index table follows.
pub struct SeqMap<R> {
    entries: Vec<R>,
    indices: [usize; 4],
}

#[repr(C)]
pub struct KeyLast<const N: usize, K> {
    value: [u64; N],
    key: K,
}
#[repr(C)]
pub struct KeyFirst {
    key: Hash16,
    gap: u64,
    value: u64,
}
#[repr(C)]
pub struct KeyMiddle {
    gap: u64,
    key: u64,
    value: u64,
}

macro_rules! debug_by_sorted_map {
    ($row:ty) => {
        impl fmt::Debug for SeqMap<$row> {
            #[inline]
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let sorted: L1Map<_, _> = self.entries.iter().map(|row| (&row.key, &row.value)).collect();
                sorted.fmt(f)
            }
        }
    };
}
debug_by_sorted_map!(KeyMiddle);
debug_by_sorted_map!(KeyFirst);
debug_by_sorted_map!(KeyLast<17, Address>);
debug_by_sorted_map!(KeyLast<3, u64>);

#[unsafe(no_mangle)]
pub static DEBUG_KEY_MIDDLE_24: fn(&&'static SeqMap<KeyMiddle>, &mut fmt::Formatter<'_>) -> fmt::Result =
    <&'static SeqMap<KeyMiddle> as fmt::Debug>::fmt;
#[unsafe(no_mangle)]
pub static DEBUG_KEY_FIRST_32: fn(&&'static SeqMap<KeyFirst>, &mut fmt::Formatter<'_>) -> fmt::Result =
    <&'static SeqMap<KeyFirst> as fmt::Debug>::fmt;
#[unsafe(no_mangle)]
pub static DEBUG_KEY_LAST_160: fn(&&'static SeqMap<KeyLast<17, Address>>, &mut fmt::Formatter<'_>) -> fmt::Result =
    <&'static SeqMap<KeyLast<17, Address>> as fmt::Debug>::fmt;

// Reached through a Debug vtable without the blanket impl for references (no extra load of the map pointer).
#[unsafe(no_mangle)]
pub static DEBUG_KEY_LAST_32: fn(&'static SeqMap<KeyLast<3, u64>>, &mut fmt::Formatter<'_>) -> fmt::Result =
    <SeqMap<KeyLast<3, u64>> as fmt::Debug>::fmt;

/// Keeps every instance reachable from the linked executable.
pub fn keep() -> usize {
    let mut s = 0;
    s ^= black_box(DEBUG_KEY_MIDDLE_24 as usize);
    s ^= black_box(DEBUG_KEY_FIRST_32 as usize);
    s ^= black_box(DEBUG_KEY_LAST_160 as usize);
    s ^= black_box(DEBUG_KEY_LAST_32 as usize);
    s
}

fn main() {
    std::process::exit(keep() as i32);
}
