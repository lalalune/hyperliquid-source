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
#[inline(never)] pub fn keepf<T>(f: fn(&mut T)) { black_box(f); }
#[inline(never)] pub fn keep<T: ?Sized>(f: unsafe fn(*mut T)) { black_box(f); }

/// 0x452c1b0 0x452c260 (176 B): drop_in_place of a row: a 0x18-byte field at 0x58 dropped first and out of line
/// (in #115 a BTreeMap drop), then a Vec<u64> at 0x18 and an L1Map-shaped enum { VecDeque<(K, V)>, BTreeMap<K, V> }
/// at 0x38 (0xe0-byte rows); 0x0..0x18 and 0x30..0x38 hold no drop. The stand-in value frees only plain buffers, like
/// the #115 VecDeque::drop (0x458bc60) and BTreeMap drop (0x39337c0), so those calls cannot unwind.
/// The stand-in nests a repr(C) part so that rustc keeps the #115 offsets with the #115 drop order (a flat struct in
/// that drop order is laid out differently, and nesting the map as well makes rustc call the nested drop out of line).
/// Variants k_MBD: which of drop_in_place::<Map>, ::<BTreeMap>, ::<VecDeque> also have their address taken.
/// k_bt is the variant that reproduces #115: drop_in_place::<BTreeMap> address-taken and two more functions (u1, u2)
/// dropping the VecDeque, so <VecDeque as Drop>::drop stays out of line while its RawVec free is inlined.
/// This file is built with codegen-units 4 (build.sh). The other variants are company code and controls: the codegen
/// unit split of the whole file decides whether the VecDeque drop is known not to unwind at the call site
/// (a file holding only k_bt gives 141 or 209 B at codegen-units 1 to 8, see offline.log).
macro_rules! t452c1b0 { ($m:ident, $tag:expr, $($k:ident),*) => { pub mod $m {
    pub struct T(pub [u64; 3]);
    impl Drop for T { #[inline(never)] fn drop(&mut self) { unsafe { super::super::opaque($tag, self as *mut Self as *mut u8) } } }
    #[repr(C)] pub struct Val { pub a: [u64; 6], pub v: Vec<u64>, pub b: [u64; 2], pub o: Option<Vec<[u8; 32]>>, pub c: [u64; 13] }
    pub type B = std::collections::BTreeMap<u64, Val>;
    pub type D = std::collections::VecDeque<(u64, Val)>;
    pub type M = Map;
    pub enum Map { Small(D), Large(B) }
    #[repr(C)] pub struct Part { pub p: [u64; 3], pub v: Vec<u64>, pub x: u64 }
    pub struct S { pub t: T, pub a: Part, pub m: Map }
    const _: () = assert!(std::mem::offset_of!(S, a) == 0 && std::mem::offset_of!(S, m) == 0x38 && std::mem::offset_of!(S, t) == 0x58);
    pub fn run() {
        super::super::keep(core::ptr::drop_in_place::<S> as unsafe fn(*mut S));
        $(super::super::keep(core::ptr::drop_in_place::<$k> as unsafe fn(*mut $k));)*
    }
} } }
pub mod t452c1b0 {
    t452c1b0!(k_000, 0x452c1b0, );
    t452c1b0!(k_m00, 0x452c1b1, M);
    t452c1b0!(k_0b0, 0x452c1b2, B);
    t452c1b0!(k_00d, 0x452c1b3, D);
    t452c1b0!(k_mb0, 0x452c1b4, M, B);
    t452c1b0!(k_m0d, 0x452c1b5, M, D);
    t452c1b0!(k_0bd, 0x452c1b6, B, D);
    t452c1b0!(k_mbd, 0x452c1b7, M, B, D);
    t452c1b0!(k_bt, 0x452c1b8, B);
    #[inline(never)] pub fn u1(d: k_bt::D) { drop(d) }
    #[inline(never)] pub fn u2(d: k_bt::D, e: k_bt::D) { drop(e); drop(d) }
    pub fn kt() { std::hint::black_box(u1 as fn(k_bt::D)); std::hint::black_box(u2 as fn(k_bt::D, k_bt::D)); }
    t452c1b0!(k_t, 0x452c1b9, );
    #[inline(never)] pub fn w1(d: k_t::D) { drop(d) }
    #[inline(never)] pub fn w2(d: k_t::D, e: k_t::D) { drop(e); drop(d) }
    pub fn kt2() { std::hint::black_box(w1 as fn(k_t::D)); std::hint::black_box(w2 as fn(k_t::D, k_t::D)); }
    pub fn run() { kt(); kt2(); k_bt::run(); k_t::run(); k_000::run(); k_m00::run(); k_0b0::run(); k_00d::run(); k_mb0::run(); k_m0d::run(); k_0bd::run(); k_mbd::run(); }
}

fn main() { t452c1b0::run(); }
