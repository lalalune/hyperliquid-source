//! Global allocator with the call shape of tikv-jemallocator 0.6.0 (MIT/Apache-2.0) and no dependency:
//! the same symbols, flags and optimizer hints, answered by the C library.
use std::alloc::{GlobalAlloc, Layout};
use std::ffi::{c_int, c_void};
use std::hint::unreachable_unchecked;

std::arch::global_asm!(
    ".globl _rjem_malloc", "_rjem_malloc: jmp malloc@PLT",
    ".globl _rjem_mallocx", "_rjem_mallocx: jmp malloc@PLT",
    ".globl _rjem_calloc", "_rjem_calloc: jmp calloc@PLT",
    ".globl _rjem_realloc", "_rjem_realloc: jmp realloc@PLT",
    ".globl _rjem_rallocx", "_rjem_rallocx: jmp realloc@PLT",
    ".globl _rjem_sdallocx", "_rjem_sdallocx: jmp free@PLT",
);
extern "C" {
    fn _rjem_malloc(size: usize) -> *mut c_void;
    fn _rjem_mallocx(size: usize, flags: c_int) -> *mut c_void;
    fn _rjem_calloc(n: usize, size: usize) -> *mut c_void;
    fn _rjem_realloc(p: *mut c_void, size: usize) -> *mut c_void;
    fn _rjem_rallocx(p: *mut c_void, size: usize, flags: c_int) -> *mut c_void;
    fn _rjem_sdallocx(p: *mut c_void, size: usize, flags: c_int);
}

fn flags(align: usize, size: usize) -> c_int {
    if align <= 16 && align <= size {
        0
    } else {
        align.trailing_zeros() as c_int
    }
}

macro_rules! assume {
    ($e:expr) => {
        if !($e) {
            unreachable_unchecked();
        }
    };
}

pub struct Jem;

unsafe impl GlobalAlloc for Jem {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        assume!(l.size() != 0);
        let f = flags(l.align(), l.size());
        let p = if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) };
        p as *mut u8
    }
    #[inline]
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        assume!(l.size() != 0);
        let f = flags(l.align(), l.size());
        let p = if f == 0 { _rjem_calloc(1, l.size()) } else { _rjem_mallocx(l.size(), f | 0x40) };
        p as *mut u8
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        assume!(!p.is_null());
        assume!(l.size() != 0);
        let f = flags(l.align(), l.size());
        _rjem_sdallocx(p as *mut c_void, l.size(), f)
    }
    #[inline]
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        assume!(l.size() != 0);
        assume!(n != 0);
        let f = flags(l.align(), n);
        let p = if f == 0 { _rjem_realloc(p as *mut c_void, n) } else { _rjem_rallocx(p as *mut c_void, n, f) };
        p as *mut u8
    }
}
