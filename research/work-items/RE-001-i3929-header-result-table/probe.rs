#![allow(dead_code)]
struct Io(usize);
extern "C-unwind" {
    fn free_io(value: *mut usize);
}
impl Drop for Io {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { free_io(&mut self.0) }
    }
}
enum Error {
    MarkerRead(Io),
    DataRead(Io),
    Mismatch(u8),
    Range,
    Length(u32),
    Other(String),
    Syntax(String),
    Utf8(std::str::Utf8Error),
    Depth,
}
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

#[repr(C)]
struct Table([usize; 4], fn(&mut [u64; 85], usize, usize));
#[repr(C)]
struct Header([u64; 8], &'static Table, usize, usize, [u64; 85]);
impl Drop for Header {
    fn drop(&mut self) {
        (self.1 .1)(&mut self.4, self.2, self.3)
    }
}
fn main() {
    keep();
    black_box(drop_in_place::<Result<Vec<Header>, Error>> as *const ());
}
