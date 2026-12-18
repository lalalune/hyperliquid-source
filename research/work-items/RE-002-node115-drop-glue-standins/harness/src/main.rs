//! Layout stand-ins for drop glue of Vec<T> in node 115 (MIT). Each T is 8-aligned and owns one buffer (bytes, or 24-byte elements needing no drop) or two byte buffers.
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct T136o88 { pub a: [u64; 11], pub v: Vec<u8>, pub b: [u64; 3] }
#[repr(C)]
pub struct T128o80 { pub a: [u64; 10], pub v: Vec<u8>, pub b: [u64; 3] }
#[repr(C)]
pub struct T40n8 { pub a: [u64; 1], pub v: Option<Vec<[u64; 3]>>, pub b: [u64; 1] }
#[repr(C)]
pub struct T128w24o40 { pub a: [u64; 5], pub v: Vec<[u64; 3]>, pub b: [u64; 8] }
#[repr(C)]
pub struct T48nn { pub a: Option<Vec<u8>>, pub b: Option<Vec<u8>> }
#[repr(C)]
pub struct T48vn { pub a: Vec<u8>, pub b: Option<Vec<u8>> }
#[repr(C)]
pub struct T72vn40 { pub a: Vec<u8>, pub p: [u64; 2], pub b: Option<Vec<u8>>, pub c: [u64; 1] }
fn main() {
    black_box(core::ptr::drop_in_place::<Vec<T136o88>> as unsafe fn(*mut Vec<T136o88>));
    black_box(core::ptr::drop_in_place::<Vec<T128o80>> as unsafe fn(*mut Vec<T128o80>));
    black_box(core::ptr::drop_in_place::<Vec<T40n8>> as unsafe fn(*mut Vec<T40n8>));
    black_box(core::ptr::drop_in_place::<Vec<T128w24o40>> as unsafe fn(*mut Vec<T128w24o40>));
    black_box(core::ptr::drop_in_place::<Vec<T48nn>> as unsafe fn(*mut Vec<T48nn>));
    black_box(core::ptr::drop_in_place::<Vec<T48vn>> as unsafe fn(*mut Vec<T48vn>));
    black_box(core::ptr::drop_in_place::<Vec<T72vn40>> as unsafe fn(*mut Vec<T72vn40>));
}
