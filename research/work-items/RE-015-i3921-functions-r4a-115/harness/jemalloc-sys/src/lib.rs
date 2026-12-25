#![allow(non_snake_case)]
//! Declarations of the jemalloc entry points that the allocator crate names. The harness is never linked, so the C library is not built.
#![no_std]
use core::ffi::{c_int, c_void};

pub const MALLOCX_ZERO: c_int = 0x40;

#[inline]
pub const fn MALLOCX_ALIGN(align: usize) -> c_int {
    align.trailing_zeros() as c_int
}

extern "C" {
    #[link_name = "_rjem_malloc"]
    pub fn malloc(size: usize) -> *mut c_void;
    #[link_name = "_rjem_calloc"]
    pub fn calloc(number: usize, size: usize) -> *mut c_void;
    #[link_name = "_rjem_realloc"]
    pub fn realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
    #[link_name = "_rjem_mallocx"]
    pub fn mallocx(size: usize, flags: c_int) -> *mut c_void;
    #[link_name = "_rjem_rallocx"]
    pub fn rallocx(ptr: *mut c_void, size: usize, flags: c_int) -> *mut c_void;
    #[link_name = "_rjem_xallocx"]
    pub fn xallocx(ptr: *mut c_void, size: usize, extra: usize, flags: c_int) -> usize;
    #[link_name = "_rjem_nallocx"]
    pub fn nallocx(size: usize, flags: c_int) -> usize;
    #[link_name = "_rjem_sdallocx"]
    pub fn sdallocx(ptr: *mut c_void, size: usize, flags: c_int);
    #[link_name = "_rjem_malloc_usable_size"]
    pub fn malloc_usable_size(ptr: *const c_void) -> usize;
}
