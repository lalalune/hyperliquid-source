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

#[derive(Clone)]
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

#[repr(C)]
#[derive(Clone)]
pub struct Record {
    pub head: Option<u64>,
    pub words: [u64; 4],
    pub list: Vec<u64>,
    pub pair: [u64; 2],
    pub hashes: Option<Vec<[u8; 32]>>,
    pub tail: [u64; 11],
}
#[repr(C)]
#[derive(Clone)]
pub struct Source {
    pub tag: u32,
    pub record: Record,
    pub extra: u64,
}

type Head = VecDeque<u64>;
type Tail = BTreeMap<u64, ()>;
type Events = L1Map<u64, Source>;
#[derive(Clone)]
pub struct Input {
    tail: Tail,
    head: Head,
    events: Events,
}
#[unsafe(no_mangle)]
pub fn duplicate(x: &Input) -> Input {
    copy_owner(x)
}
#[inline(never)]
fn copy_owner(x: &Input) -> Input {
    Input {
        tail: x.tail.clone(),
        head: x.head.clone(),
        events: x.events.clone(),
    }
}
