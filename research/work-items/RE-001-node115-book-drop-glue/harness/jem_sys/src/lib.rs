//! Declarations of the `_rjem_*` functions of jemalloc. They stay undefined: the harness is only compiled and compared, never linked or run.
#![no_std]
use core::ffi::{c_int, c_void};

pub const ZERO: c_int = 0x40;
pub const fn align_flag(align: usize) -> c_int {
    align.trailing_zeros() as c_int
}

extern "C" {
    #[link_name = "_rjem_malloc"]
    pub fn malloc(size: usize) -> *mut c_void;
    #[link_name = "_rjem_mallocx"]
    pub fn mallocx(size: usize, flags: c_int) -> *mut c_void;
    #[link_name = "_rjem_calloc"]
    pub fn calloc(count: usize, size: usize) -> *mut c_void;
    #[link_name = "_rjem_realloc"]
    pub fn realloc(at: *mut c_void, size: usize) -> *mut c_void;
    #[link_name = "_rjem_rallocx"]
    pub fn rallocx(at: *mut c_void, size: usize, flags: c_int) -> *mut c_void;
    #[link_name = "_rjem_sdallocx"]
    pub fn sdallocx(at: *mut c_void, size: usize, flags: c_int);
}
