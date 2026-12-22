#![allow(dead_code)]
use rmp_serde::decode::Error;
use std::{
    alloc::{GlobalAlloc, Layout},
    // Only compile the layout probe. No node code is linked.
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

use std::collections::{btree_map, BTreeMap, VecDeque};
enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
struct Row<K, V>(Map<K, V>, [u64; 2]);
fn sample<T>() {
    black_box(drop_in_place::<Result<T, Error>> as *const ());
}
#[inline(never)]
fn a<K, V>(x: btree_map::IntoIter<K, V>) {
    drop(x)
}
#[inline(never)]
fn b<K, V>(x: btree_map::IntoIter<K, V>) {
    drop(x)
}
#[inline(never)]
fn c<T>(x: VecDeque<T>) {
    drop(x)
}
#[inline(never)]
fn d<T>(x: VecDeque<T>) {
    drop(x)
}
fn retain<K, V>() {
    black_box([a::<K, V>, b::<K, V>]);
    black_box([c::<(K, V)>, d::<(K, V)>]);
    sample::<Map<K, V>>();
    sample::<Row<K, V>>();
}
#[repr(C)]
struct Offset<T>(u64, T, [u64; 2]);
#[repr(C)]
struct Leading<T>([u64; 4], T);
fn main() {
    keep();
    sample::<Offset<Map<u64, (Vec<String>, [u64; 4])>>>();
    sample::<Leading<Map<[u64; 4], (Vec<String>, [u64; 5])>>>();
    retain::<u64, (Vec<String>, [u64; 4])>();
    retain::<[u64; 4], (Vec<String>, [u64; 5])>();
}
