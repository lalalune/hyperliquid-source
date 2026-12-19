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

#[repr(C)]
#[derive(Clone)]
pub struct Record {
    pub head: Option<u64>,
    pub words: [u64; 4],
    pub list: Vec<u64>,
    pub pair: [u64; 2],
    pub hashes: Option<Vec<[u8; 32]>>,
    pub tail: [u64; 13],
}
#[repr(C)]
pub struct Source {
    pub tag: u32,
    pub record: Record,
    pub extra: u64,
}

pub enum Rows<'a, K, V> {
    Ring(std::collections::vec_deque::Iter<'a, (K, V)>),
    Tree(std::collections::btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Rows<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(iter) => iter.next().map(|(k, v)| (k, v)),
            Self::Tree(iter) => iter.next(),
        }
    }
}
#[unsafe(no_mangle)]
pub fn project(rows: Rows<'_, u64, Source>) -> L1Map<u64, Record> {
    rows.filter_map(|(key, src)| (src.tag == 2).then(|| (*key, src.record.clone())))
        .collect()
}
