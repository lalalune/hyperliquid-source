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

/// 0x4f31440 0x562c570 0x5a47a80 (366 B). Callers are rayon_core job functions (and one std function).
/// The outer enum has the shape of rayon_core::job::JobResult<T> { None, Ok(T), Panic(Box<dyn Any + Send>) };
/// T is a pair of Option<E> where E is a stand-in for an unidentified 0x48-byte enum of 46 variants (tag byte at 0;
/// variant 0x10 holds two byte buffers at 0x8 and 0x20, variants 0x13 and 0x20 one byte buffer at 0x8).
/// Variant keep_e keeps drop_in_place::<E> out of line as well; variant only keeps only the outer drop
/// (negative control: 352 B, no match).
macro_rules! t4f31440 { ($m:ident, $($k:ty),*) => { pub mod $m {
    pub enum E {
        V00([u64; 8]), V01(u8), V02(u32), V03, V04, V05, V06, V07, V08, V09, V0a, V0b, V0c, V0d, V0e, V0f,
        V10(String, String), V11, V12, V13(String), V14, V15, V16, V17, V18, V19, V1a, V1b, V1c, V1d, V1e, V1f,
        V20(String), V21, V22, V23, V24, V25, V26, V27, V28, V29, V2a, V2b, V2c, V2d,
    }
    pub enum JobResult<T> { None, Ok(T), Panic(Box<dyn std::any::Any + Send>) }
    pub type R = JobResult<(Option<E>, Option<E>)>;
    pub fn run() { $(super::super::keep(core::ptr::drop_in_place::<$k> as unsafe fn(*mut $k));)* }
} } }
pub mod t4f31440 {
    t4f31440!(only, R);
    t4f31440!(keep_e, R, E);
    pub fn run() { only::run(); keep_e::run(); }
}

/// 0x4f2e3b0 0x51b4b00 0x5b0fee0 (225 B): drop_in_place::<Vec<Row>> for a 0xf8-byte row: 8 bytes without drop,
/// a byte buffer at 0x8, a 0xb0-byte field at 0x20 dropped out of line (in #115 a copy of the rolling record Writer
/// drop, 0x5b1f1c0), 0x28 bytes without drop. Callers: driftsort_main and Vec from_iter over 248-byte L1Map rows.
pub mod t4f2e3b0 {
    pub struct W(pub [u64; 22]);
    impl Drop for W { #[inline(never)] fn drop(&mut self) { unsafe { super::opaque(0x4f2e3b0, self as *mut Self as *mut u8) } } }
    #[repr(C)] pub struct Row { pub a: u64, pub s: Vec<u8>, pub w: W, pub rest: [u64; 5] }
    pub fn run() { super::keep(core::ptr::drop_in_place::<Vec<Row>> as unsafe fn(*mut Vec<Row>)); }
}

/// 0x4f2fa10 0x51b7f50 0x5b13e50 (226 B): drop_in_place::<Vec<Row>> for a 0x198-byte row: 0x20 bytes without drop,
/// a buffer of 32-byte elements at 0x20, a 0x160-byte field at 0x38 dropped out of line (in #115 0x5b1fc50).
pub mod t4f2fa10 {
    pub struct W(pub [u64; 44]);
    impl Drop for W { #[inline(never)] fn drop(&mut self) { unsafe { super::opaque(0x4f2fa10, self as *mut Self as *mut u8) } } }
    #[repr(C)] pub struct Row { pub a: [u64; 4], pub v: Vec<[u8; 32]>, pub w: W }
    pub fn run() { super::keep(core::ptr::drop_in_place::<Vec<Row>> as unsafe fn(*mut Vec<Row>)); }
}

/// 0x4df7d90 0x4f33ea0 (465 B): drop_in_place of a struct (callers in consensus, node-runtime and a profiled
/// rw-lock closure): an L1Map-shaped enum { VecDeque<24-byte rows>, BTreeMap } at 0x0 (drop-free rows: only the ring buffer is freed), two BTreeMaps of one drop-free
/// entry type at 0x20 and 0x38 (inline dying_next loops), and a BTreeMap at 0x50 whose drop is out of line.
/// Build device (as in RE-001-i3929-rust-core-p06-userstates-drop): IntoIter::next of both drop-free entry types is
/// address-taken, so dying_next stays shared and BTreeMap::drop is inlined.
pub mod t4df7d90 {
    use std::collections::BTreeMap;
    pub enum Map { Small(std::collections::VecDeque<([u8; 20], u32)>), Large(BTreeMap<[u8; 20], u32>) }
    pub type C = BTreeMap<String, Vec<String>>;
    #[repr(C)] pub struct S { pub m: Map, pub a: std::collections::BTreeSet<[u8; 20]>, pub b: std::collections::BTreeSet<[u8; 20]>, pub c: C }
    pub fn run() {
        super::keep(core::ptr::drop_in_place::<S> as unsafe fn(*mut S));
        super::keep(core::ptr::drop_in_place::<C> as unsafe fn(*mut C));
        std::hint::black_box(<std::collections::btree_map::IntoIter<[u8; 20], u32> as Iterator>::next as *const ());
        std::hint::black_box(<std::collections::btree_set::IntoIter<[u8; 20]> as Iterator>::next as *const ());
    }
}

/// 0x46dc8b0 0x46dcc40 0x46dcd10 (199 B each): <&T as Debug>::fmt with T::fmt inlined, for the typed perp numbers
/// UsdcNtli(i64), Ntli(i64) and Ntl(u64). Same source as Ntli::fmt of RE-004-i3908-p02a-small-readers (registered
/// there at 0x46a69d0, 196 B, called directly): NAME(value, Perp).
pub mod t46dc8b0 {
    use std::fmt;
    static KIND: &str = "Perp";
    macro_rules! perp_debug { ($ty:ident, $w:ty, $name:expr) => {
        pub struct $ty(pub $w);
        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let name = $name;
                write!(f, "{}({}", name, { self.0 })?;
                write!(f, ", {}", KIND)?;
                write!(f, ")")
            }
        }
    } }
    perp_debug!(UsdcNtli, i64, "UsdcNtli");
    perp_debug!(Ntli, i64, "Ntli");
    perp_debug!(Ntl, u64, "Ntl");
    pub fn run() {
        let (a, b, c) = (UsdcNtli(std::hint::black_box(1)), Ntli(std::hint::black_box(2)), Ntl(std::hint::black_box(3)));
        let (ra, rb, rc) = (&a, &b, &c);
        std::hint::black_box(&ra as &dyn fmt::Debug);
        std::hint::black_box(&rb as &dyn fmt::Debug);
        std::hint::black_box(&rc as &dyn fmt::Debug);
    }
}

fn main() {
    t4f31440::run();
    t4f2e3b0::run();
    t4f2fa10::run();
    t4df7d90::run();
    t46dc8b0::run();
}
