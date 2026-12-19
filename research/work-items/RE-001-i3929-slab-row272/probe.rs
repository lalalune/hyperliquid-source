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
        sdallocx(p, l.size(), 0)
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

#[repr(C)]
struct Payload {
    head: [u8; 72],
    small: Vec<u64>,
    pad: [u64; 2],
    large: Option<Vec<[u64; 4]>>,
    tail: [u64; 16],
}
#[repr(u32)]
enum Row {
    Vacant = 2,
    Occupied(Payload) = 1,
}
struct Slab(Vec<Row>, usize, usize);
fn main() {
    keep();
    black_box(drop_in_place::<Result<Slab, Error>> as *const ());
}
