#![allow(dead_code, improper_ctypes, improper_ctypes_definitions)]
use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;
extern "C" {
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    fn _rjem_malloc(size: usize) -> *mut u8;
}
extern "C-unwind" { fn opaque(kind: usize, ptr: *mut u8); }
struct Jemalloc;
unsafe impl GlobalAlloc for Jemalloc {
    #[inline] unsafe fn alloc(&self, l: Layout) -> *mut u8 { _rjem_malloc(l.size()) }
    #[inline] unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let flags = if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 };
        _rjem_sdallocx(p, l.size(), flags)
    }
}
#[global_allocator] static A: Jemalloc = Jemalloc;
#[inline(never)] pub fn keep<T: ?Sized>(f: unsafe fn(*mut T)) { black_box(f); }

/// Control (not part of the match): only the k_bt variant of drops_cgu4.rs. Built at codegen-units 1 to 8 it gives
/// 141 or 209 B, never the 176 B of #115 (offline.log). Description of the variant: drop_in_place of a row: a 0x18-byte field at
/// 0x58 dropped first and out of line (in #115 a BTreeMap drop), then a Vec<u64> at 0x18 and an L1Map-shaped enum
/// { VecDeque<(K, V)>, BTreeMap<K, V> } at 0x38 (0xe0-byte rows); 0x0..0x18 and 0x30..0x38 hold no drop.
/// Build devices, each tested in offline.log: the value frees only plain buffers, like the #115 VecDeque::drop
/// (0x458bc60) and BTreeMap drop (0x39337c0), so those calls cannot unwind; a repr(C) part keeps the #115 offsets with
/// the #115 drop order; drop_in_place::<BTreeMap> has its address taken and two more functions drop the VecDeque,
/// so both stay out of line while the RawVec free is inlined.
pub mod t452c1b0 {
    pub struct T(pub [u64; 3]);
    impl Drop for T { #[inline(never)] fn drop(&mut self) { unsafe { super::opaque(0x452c1b0, self as *mut Self as *mut u8) } } }
    #[repr(C)] pub struct Val { pub a: [u64; 6], pub v: Vec<u64>, pub b: [u64; 2], pub o: Option<Vec<[u8; 32]>>, pub c: [u64; 13] }
    pub type B = std::collections::BTreeMap<u64, Val>;
    pub type D = std::collections::VecDeque<(u64, Val)>;
    pub enum Map { Small(D), Large(B) }
    #[repr(C)] pub struct Part { pub p: [u64; 3], pub v: Vec<u64>, pub x: u64 }
    pub struct S { pub t: T, pub a: Part, pub m: Map }
    const _: () = assert!(std::mem::offset_of!(S, a) == 0 && std::mem::offset_of!(S, m) == 0x38 && std::mem::offset_of!(S, t) == 0x58);
    #[inline(never)] pub fn u1(d: D) { drop(d) }
    #[inline(never)] pub fn u2(d: D, e: D) { drop(e); drop(d) }
    pub fn run() {
        super::keep(core::ptr::drop_in_place::<S> as unsafe fn(*mut S));
        super::keep(core::ptr::drop_in_place::<B> as unsafe fn(*mut B));
        std::hint::black_box(u1 as fn(D));
        std::hint::black_box(u2 as fn(D, D));
    }
}

fn main() {
    t452c1b0::run();
}
