// MIT-licensed extern declarations for offline tikv_jemallocator object-file compilation.
#![allow(non_camel_case_types, non_snake_case)]
use core::ffi::c_void;
pub type c_int = i32;
pub type size_t = usize;
pub const MALLOCX_ZERO: c_int = 0x40;
#[inline]
pub fn MALLOCX_ALIGN(a: usize) -> c_int {
    a.trailing_zeros() as c_int
}
unsafe extern "C" {
    #[link_name = "_rjem_malloc"]
    pub fn malloc(size: size_t) -> *mut c_void;
    #[link_name = "_rjem_calloc"]
    pub fn calloc(number: size_t, size: size_t) -> *mut c_void;
    #[link_name = "_rjem_mallocx"]
    pub fn mallocx(size: size_t, flags: c_int) -> *mut c_void;
    #[link_name = "_rjem_rallocx"]
    pub fn rallocx(ptr: *mut c_void, size: size_t, flags: c_int) -> *mut c_void;
    #[link_name = "_rjem_xallocx"]
    pub fn xallocx(ptr: *mut c_void, size: size_t, extra: size_t, flags: c_int) -> size_t;
    #[link_name = "_rjem_sallocx"]
    pub fn sallocx(ptr: *const c_void, flags: c_int) -> size_t;
    #[link_name = "_rjem_dallocx"]
    pub fn dallocx(ptr: *mut c_void, flags: c_int);
    #[link_name = "_rjem_sdallocx"]
    pub fn sdallocx(ptr: *mut c_void, size: size_t, flags: c_int);
    #[link_name = "_rjem_nallocx"]
    pub fn nallocx(size: size_t, flags: c_int) -> size_t;
    #[link_name = "_rjem_free"]
    pub fn free(ptr: *mut c_void);
    #[link_name = "_rjem_realloc"]
    pub fn realloc(ptr: *mut c_void, size: size_t) -> *mut c_void;
    #[link_name = "_rjem_malloc_usable_size"]
    pub fn malloc_usable_size(ptr: *const c_void) -> size_t;
}
