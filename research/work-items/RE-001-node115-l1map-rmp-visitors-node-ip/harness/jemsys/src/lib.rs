//! Declarations only: lets objects be compiled on a host without a Linux C compiler.
#![no_std]
use core::ffi::{c_int, c_void};
pub const fn MALLOCX_ALIGN(a: usize) -> c_int { a.trailing_zeros() as c_int }
pub const MALLOCX_ZERO: c_int = 0x40;
extern "C" {
    #[link_name = "_rjem_malloc"] pub fn malloc(n: usize) -> *mut c_void;
    #[link_name = "_rjem_mallocx"] pub fn mallocx(n: usize, f: c_int) -> *mut c_void;
    #[link_name = "_rjem_calloc"] pub fn calloc(k: usize, n: usize) -> *mut c_void;
    #[link_name = "_rjem_realloc"] pub fn realloc(p: *mut c_void, n: usize) -> *mut c_void;
    #[link_name = "_rjem_rallocx"] pub fn rallocx(p: *mut c_void, n: usize, f: c_int) -> *mut c_void;
    #[link_name = "_rjem_sdallocx"] pub fn sdallocx(p: *mut c_void, n: usize, f: c_int);
    #[link_name = "_rjem_malloc_usable_size"] pub fn malloc_usable_size(p: *const c_void) -> usize;
}
