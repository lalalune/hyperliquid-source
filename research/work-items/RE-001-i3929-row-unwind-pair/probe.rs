#![allow(dead_code)]
use std::{
    alloc::{GlobalAlloc, Layout},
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

struct Code([u64; 3]);
impl Drop for Code {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release_code(self.0.as_mut_ptr()) }
    }
}
struct Error(Box<(Code, usize, usize)>);
extern "C-unwind" {
    fn release_code(value: *mut u64);
    fn release(value: *mut u64);
}
struct Owned<const N: usize>([u64; N]);
impl<const N: usize> Drop for Owned<N> {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release(self.0.as_mut_ptr()) }
    }
}
#[repr(C)]
struct Row<const N: usize>([u64; 2], Owned<N>);
#[repr(C)]
struct Container<const N: usize>([u64; 3], Vec<Row<N>>);
fn main() {
    keep();
    black_box(drop_in_place::<Code> as *const ());
    black_box(drop_in_place::<Result<Vec<Row<39>>, Error>> as *const ());
    black_box(drop_in_place::<Result<Container<42>, Error>> as *const ());
    black_box(drop_in_place::<Error> as *const ());
}
