#![allow(dead_code)]
use rmp_serde::decode::Error;
use std::{
    alloc::{GlobalAlloc, Layout},
    collections::BTreeMap,
    hint::black_box,
    io,
    ptr::drop_in_place,
};

extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn sdallocx(p: *mut u8, size: usize, flags: i32);
}
struct Jemalloc;
unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        malloc(l.size())
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        std::hint::assert_unchecked(!p.is_null() && l.size() != 0);
        sdallocx(
            p,
            l.size(),
            if l.align() <= 16 && l.align() <= l.size() {
                0
            } else {
                l.align().trailing_zeros() as i32
            },
        )
    }
}
#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

#[cfg(not(feature = "drop_by_reference"))]
#[no_mangle]
#[inline(never)]
pub fn keep_one(p: *mut io::Error) {
    unsafe { drop_in_place(p) }
}
#[cfg(not(feature = "drop_by_reference"))]
#[no_mangle]
#[inline(never)]
pub fn keep_two(p: *mut [io::Error; 2]) {
    unsafe { drop_in_place(p) }
}
#[cfg(not(feature = "drop_by_reference"))]
fn keep() {
    black_box([keep_one as *const (), keep_two as *const ()]);
}
#[cfg(feature = "drop_by_reference")]
fn keep() {
    black_box(drop_in_place::<io::Error> as unsafe fn(_));
}

use std::collections::VecDeque;
enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
#[repr(C)]
struct Prefix([u64; 3], Map<[u64; 7], Map<u64, String>>);
fn main() {
    keep();
    black_box(drop_in_place::<Result<Prefix, Error>> as *const ());
    black_box(
        drop_in_place::<std::collections::btree_map::IntoIter<[u64; 7], Map<u64, String>>>
            as *const (),
    );
    black_box(drop_in_place::<[([u64; 7], Map<u64, String>)]> as *const ());
}
