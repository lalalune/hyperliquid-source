//! Clean-room model of #115 0x5b5b5f0: Clone for a four-variant enum of an 8-byte Copy field with a
//! String or Option<String>. Only built, never run.
#![allow(dead_code)]
use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;

/// tikv-jemallocator 0.6 ABI: align <= 16 and align <= size map to flags 0.
struct Jemalloc;
#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    fn _rjem_rallocx(ptr: *mut u8, size: usize, flags: i32) -> *mut u8;
}
fn flags(l: &Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 }
}
// SAFETY: ABI model only; the harness binary is never executed.
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe { match flags(&l) { 0 => _rjem_malloc(l.size()), f => _rjem_mallocx(l.size(), f) } }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { unsafe { _rjem_sdallocx(p, l.size(), flags(&l)) } }
    #[inline]
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        unsafe { _rjem_rallocx(p, n, flags(&Layout::from_size_align_unchecked(n, l.align()))) }
    }
}


/// Four-variant enum, 40 bytes. #115 shows only the layout: tags 0x8000000000000000..2 in word 0
/// select variants 0..2 (string field at +8, 8-byte Copy field at +0x20); any other first word is
/// variant 3 (string at +0, Copy fields at +0x18 and +0x20). Variants 1 and 2 test the
/// Option<String> niche (0x8000000000000000 at +8). The Copy field type is unknown (u64, i64,
/// [u8; 8] and [u32; 2] give the same body); declaring it before the string is required.
pub enum X { A(u64, String), B(u64, Option<String>), C(u64, Option<String>), D(u64, u64, String) }

/// Arm-by-arm Clone exactly as derive(Clone) expands it. inline(never) stands in for the #115
/// caller (call at 0x5b3ead0) keeping this clone out of line.
impl Clone for X {
    #[inline(never)]
    fn clone(&self) -> Self {
        match self {
            X::A(b, a) => X::A(Clone::clone(b), Clone::clone(a)),
            X::B(b, a) => X::B(Clone::clone(b), Clone::clone(a)),
            X::C(b, a) => X::C(Clone::clone(b), Clone::clone(a)),
            X::D(b, c, a) => X::D(Clone::clone(b), Clone::clone(c), Clone::clone(a)),
        }
    }
}

#[inline(never)]
fn clone_all(p: &[u8]) -> usize {
    let xs: &[X] = unsafe { std::slice::from_raw_parts(p.as_ptr() as *const X, p.len() / std::mem::size_of::<X>()) };
    let mut out = Vec::new();
    for x in xs { out.push(x.clone()); black_box(&out); }
    out.len()
}

fn main() {
    black_box(clone_all(black_box(&[])));
}
