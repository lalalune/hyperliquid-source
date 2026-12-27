//! Clone of a 0x80-byte value with a small ordered map and a queue (#115 0x51f8a10). Compiled only, never run.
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

/// Two-variant value of 16 bytes.
#[derive(Clone, Copy)]
pub enum Either {
    A(u64),
    B(u64),
}
#[derive(Clone, Copy)]
pub struct Pair {
    x: u64,
    y: u64,
}
#[derive(Clone)]
pub struct Entry {
    x: u64,
    y: u64,
}
/// Ordered map: a ring while small, a tree once large.
#[derive(Clone)]
pub enum L1Map<K, V> {
    Tree(BTreeMap<K, V>),
    Ring(VecDeque<(K, V)>),
}
#[derive(Clone)]
pub struct Map<K, V>(pub L1Map<K, V>);

/// The compiler places the fields at 0x00, 0x10, 0x50, 0x30, 0x20 and 0x70.
pub struct Holder {
    first: Either,
    second: Either,
    map: Map<u64, Entry>,
    queue: VecDeque<[u64; 4]>,
    third: Either,
    pair: Pair,
}
impl Clone for Holder {
    fn clone(&self) -> Self {
        Self {
            first: self.first.clone(),
            second: self.second.clone(),
            pair: self.pair.clone(),
            map: self.map.clone(),
            queue: self.queue.clone(),
            third: self.third.clone(),
        }
    }
}
#[inline(never)]
pub fn clone_holder(s: &Holder) -> Holder {
    s.clone()
}
fn main() {
    black_box(clone_holder as fn(&Holder) -> Holder);
}
