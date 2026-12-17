//! Clean-room model of #115 0x5b5c100: derive(Clone) for a struct {String, T}, where T is a
//! 0xb0-byte type whose own Clone stays out of line and may unwind. Only built, never run.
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

/// Stand-in for the unknown 0xb0-byte second field; #115 clones it out of line at 0x5b5ce60.
/// Only its size, alignment, out-of-line call and ability to unwind matter here.
struct Opaque176([u64; 22]);
impl Clone for Opaque176 {
    #[inline(never)]
    fn clone(&self) -> Self {
        let mut x = self.0;
        if x[1] == 7 { panic!("model") }
        x[0] = x[0].wrapping_add(1);
        Opaque176(x)
    }
}

/// Field-by-field Clone exactly as derive(Clone) expands it. inline(never) stands in for the
/// #115 caller (a large enum Clone at 0x5b3f..) that keeps this clone out of line.
struct Pair { name: String, rest: Opaque176 }
impl Clone for Pair {
    #[inline(never)]
    fn clone(&self) -> Self { Pair { name: Clone::clone(&self.name), rest: Clone::clone(&self.rest) } }
}

#[inline(never)]
fn clone_all(p: &[u8]) -> usize {
    let xs: &[Pair] = unsafe { std::slice::from_raw_parts(p.as_ptr() as *const Pair, p.len() / std::mem::size_of::<Pair>()) };
    let mut out = Vec::new();
    for x in xs { out.push(x.clone()); black_box(&out); }
    out.len()
}

fn main() { println!("{}", clone_all(black_box(&[]))); }
