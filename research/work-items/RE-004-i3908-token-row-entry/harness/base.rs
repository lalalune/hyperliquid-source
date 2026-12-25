//! Spot metadata layout, the two callees of the row builder as boundaries, and the allocator calls.
use std::hint::black_box;

#[repr(C)]
pub struct Token {
    pub prefix: [usize; 9],
    pub size: u8,
    pub wei: u8,
    pub tail: [u8; 270],
}
#[repr(C)]
pub struct Meta {
    pub spots: Vec<[u64; 4]>,
    pub tokens: Vec<Token>,
    pub gap: [u64; 3],
    pub classes: Classes,
}
pub struct Classes(pub Vec<usize>);

/// Three or more states; only the comparison with the first one is observed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Class {
    A,
    B,
    C,
}

/// Boundary for `0x421b2e0`. The node's function returns the token's wire name.
#[inline(never)]
pub fn token_name(token: usize) -> String {
    format!("#{}", black_box(token))
}

impl Classes {
    /// Boundary for `0x3c07600`.
    #[inline(never)]
    pub fn class(&self, token: usize) -> Class {
        let at = self.0.iter().position(|&t| t == black_box(token));
        black_box([Class::A, Class::B, Class::C])[at.map_or(0, |i| 1 + i % 2)]
    }
}

unsafe extern "C" {
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
/// jemalloc entry points as in the node. Only declared: the comparison build is not linked.
pub struct Jemalloc;
unsafe impl std::alloc::GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        unsafe { _rjem_mallocx(layout.size(), 0) }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        unsafe { _rjem_sdallocx(ptr, layout.size(), 0) }
    }
}
