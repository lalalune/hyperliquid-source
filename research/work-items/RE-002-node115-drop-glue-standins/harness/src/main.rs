//! Layout stand-ins for drop glue of Vec<T> in node 115 (MIT). Each T is 8-aligned and owns one byte buffer.
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct T136o88 { pub a: [u64; 11], pub v: Vec<u8>, pub b: [u64; 3] }
#[repr(C)]
pub struct T128o80 { pub a: [u64; 10], pub v: Vec<u8>, pub b: [u64; 3] }
fn main() {
    black_box(core::ptr::drop_in_place::<Vec<T136o88>> as unsafe fn(*mut Vec<T136o88>));
    black_box(core::ptr::drop_in_place::<Vec<T128o80>> as unsafe fn(*mut Vec<T128o80>));
}
