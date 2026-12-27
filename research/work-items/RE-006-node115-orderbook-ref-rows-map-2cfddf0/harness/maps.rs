//! The sorted map built from an iterator over the rows of an insertion-ordered map (#115 0x2cfddf0). Compiled only, never run.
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

/// Sorted map: a ring of rows up to 64 entries, a tree above.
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

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Oid(pub u64);
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Slot(pub usize);

/// One row of 24 bytes; the key is at 8 and the value at 16.
pub struct Row<K, V> {
    hash: usize,
    key: K,
    value: V,
}
impl<K, V> Row<K, V> {
    fn refs(&self) -> (&K, &V) {
        (&self.key, &self.value)
    }
}
/// Rows in insertion order; the node reads the pointer at 8 and the length at 16.
pub struct Rows<K, V> {
    entries: Vec<Row<K, V>>,
    indices: [usize; 4],
}

/// The instance of 0x2cfddf0.
#[inline(never)]
pub fn sorted<'a>(rows: &'a Rows<Oid, Slot>) -> L1Map<&'a Oid, &'a Slot> {
    rows.entries.iter().map(Row::refs).map(|(k, v)| (k, v)).collect()
}

// Build context: other uses of the same generic code in the crate.
#[inline(never)]
pub fn sorted_from_vec<'a>(rows: &'a Rows<Oid, Slot>) -> L1Map<&'a Oid, &'a Slot> {
    let v: Vec<_> = rows.entries.iter().map(|r| (&r.key, &r.value)).collect();
    v.into_iter().collect()
}
#[inline(never)]
pub fn owned(rows: Vec<(Oid, Slot)>) -> L1Map<Oid, Slot> {
    rows.into_iter().collect()
}
#[inline(never)]
pub fn by_address(rows: &[(u64, Address, Oid)]) -> L1Map<Address, Oid> {
    rows.iter().map(|(_, a, b)| (*a, *b)).collect()
}
#[inline(never)]
pub fn shrink(ring: &mut VecDeque<(&'static Oid, &'static Slot)>, least: usize) {
    ring.shrink_to(least)
}

pub fn keep() {
    black_box(sorted as *const ());
    black_box(sorted_from_vec as *const ());
    black_box(owned as *const ());
    black_box(by_address as *const ());
    black_box(shrink as *const ());
}
