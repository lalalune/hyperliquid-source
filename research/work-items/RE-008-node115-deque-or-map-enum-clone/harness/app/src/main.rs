//! Clean-room model of #115 0x5b5b7e0: Clone for a six-variant enum whose dataful variant holds
//! an inner enum of BTreeMap or VecDeque. Only built, never run.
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


use std::collections::BTreeMap;
use std::collections::VecDeque;

/// Inner payload. #115 shows its layout only: tag word 0x8000000000000000 selects the BTreeMap
/// variant (root, height, length at +8); any other first word is a VecDeque (cap, ptr, head, len).
/// The element types are stand-ins; only the out-of-line callees depend on them.
#[derive(Clone)]
pub enum Inner { Map(BTreeMap<u64, u64>), Deque(VecDeque<([u8; 20], u64)>) }

/// Outer enum: niche tags 0x8000000000000001.. for variants 0, 1, 3, 4, 5; variant 2 is untagged.
/// #115 copies 32 bytes for variants 0, 1 and 5 and writes only the tag for 3 and 4. The Copy
/// payload types are unknown: u8, u64, (u64, u64), [u8; 20] and [u64; 3] give the same body.
pub enum E { A([u64; 3]), B([u64; 3]), C(Inner), D, F, G([u64; 3]) }

/// Arm-by-arm Clone exactly as derive(Clone) expands it. inline(never) stands in for the #115
/// caller (call at 0x5b5a705) keeping this clone out of line.
impl Clone for E {
    #[inline(never)]
    fn clone(&self) -> Self {
        match self {
            E::A(a) => E::A(Clone::clone(a)),
            E::B(a) => E::B(Clone::clone(a)),
            E::C(a) => E::C(Clone::clone(a)),
            E::D => E::D,
            E::F => E::F,
            E::G(a) => E::G(Clone::clone(a)),
        }
    }
}

#[inline(never)]
fn clone_all(p: &[u8]) -> usize {
    let xs: &[E] = unsafe { std::slice::from_raw_parts(p.as_ptr() as *const E, p.len() / std::mem::size_of::<E>()) };
    let mut out = Vec::new();
    for x in xs { out.push(x.clone()); black_box(&out); }
    out.len()
}

/// Other users of VecDeque::clone, so that it stays out of line as in #115 (0x58323c0).
type Dq = VecDeque<([u8; 20], u64)>;
pub fn u1(d: &Dq) -> usize { let c = d.clone(); black_box(&c); c.len() }
pub fn u2(d: &Dq) -> usize { let c = d.clone(); black_box(&c); c.len() + 1 }
pub fn u3(d: &Dq) -> usize { let c = d.clone(); black_box(&c); c.len() + 2 }

fn main() {
    let e0: Dq = VecDeque::new();
    let d: &Dq = black_box(&e0);
    black_box(u1(d) + u2(d) + u3(d) + clone_all(black_box(&[])));
}
