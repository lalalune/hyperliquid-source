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

/// 0x43565a0 (34 B): drop_in_place of an enum whose dataful variant (niche at 0x0) is dropped out of line (in #115
/// the revm CallOutcome drop, 0x4357a90) and whose other variant holds a bytes::Bytes-shaped value at 0x8 (vtable, ptr,
/// len, data; drop through vtable slot 4). Bytes is a stand-in with the same layout and Drop body as bytes 1.x.
pub mod t43565a0 {
    use std::mem::ManuallyDrop;
    use std::sync::atomic::AtomicPtr;
    pub struct Vtable { pub clone: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> u64, pub to_vec: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> u64, pub to_mut: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> u64, pub is_unique: unsafe fn(&AtomicPtr<()>) -> bool, pub drop: unsafe fn(&mut AtomicPtr<()>, *const u8, usize) }
    #[repr(C)] pub struct Bytes { pub vtable: &'static Vtable, pub ptr: *const u8, pub len: usize, pub data: AtomicPtr<()> }
    impl Drop for Bytes { #[inline] fn drop(&mut self) { unsafe { (self.vtable.drop)(&mut self.data, self.ptr, self.len) } } }
    pub struct A { pub v: ManuallyDrop<Vec<u8>>, pub rest: [u64; 2] }
    impl Drop for A { #[inline(never)] fn drop(&mut self) { unsafe { super::opaque(0x43565a0, self as *mut Self as *mut u8) } } }
    pub enum E { A(A), B(Bytes) }
    const _: () = assert!(std::mem::size_of::<E>() == 40);
    pub fn run() { super::keep(core::ptr::drop_in_place::<E> as unsafe fn(*mut E)); }
}

/// 0x44df440 (81 B): drop_in_place::<Option<S>> with the niche at 0x0; S drops a 0xe0-byte field at 0x0 and a field
/// at 0xe0, both out of line (in #115 a dex state drop 0x44e0cd0 and the Option<Hip3StarState> drop 0x44e3970).
/// Its only caller is a risk function (0x447edf0).
pub mod t44df440 {
    use std::mem::ManuallyDrop;
    pub struct X { pub v: ManuallyDrop<Vec<u8>>, pub rest: [u64; 25] }
    impl Drop for X { #[inline(never)] fn drop(&mut self) { unsafe { super::opaque(0x44df440, self as *mut Self as *mut u8) } } }
    pub struct Y(pub [u64; 4]);
    impl Drop for Y { #[inline(never)] fn drop(&mut self) { unsafe { super::opaque(0x44df441, self as *mut Self as *mut u8) } } }
    #[repr(C)] pub struct S { pub x: X, pub y: Y }
    pub fn run() { super::keep(core::ptr::drop_in_place::<Option<S>> as unsafe fn(*mut Option<S>)); }
}

/// 0x45339a0 (180 B): the LinkedList<Vec<X>> pop-and-drop loop (0x28-byte nodes), X = ([u8; 20], L1Map-shaped
/// Map<u64, u64>), 0x38 bytes, the element type of the registered <Vec<X> as Drop>::drop at 0x3da66a0 that it calls.
/// Build device: the address set of RE-001-node115-foundation-nested-row-cleanup (drop_in_place of Vec<X>, X and
/// btree_map::IntoIter<u64, u64>, and mem::drop::<Vec<X>>), which reproduces 0x3da66a0 there. Here that callee compiles
/// to 934 B and is a declared stand-in. The matching body is the drop of the DropGuard of LinkedList::drop (same loop).
pub mod t45339a0 {
    use std::collections::LinkedList;
    pub enum Map { Small(std::collections::VecDeque<(u64, u64)>), Large(std::collections::BTreeMap<u64, u64>) }
    pub type X = ([u8; 20], Map);
    pub type LL = LinkedList<Vec<X>>;
    const _: () = assert!(std::mem::size_of::<X>() == 0x38);
    pub fn run() {
        super::keep(core::ptr::drop_in_place::<LL> as unsafe fn(*mut LL));
        std::hint::black_box([
            core::ptr::drop_in_place::<Vec<X>> as *const (),
            std::mem::drop::<Vec<X>> as *const (),
            core::ptr::drop_in_place::<X> as *const (),
            core::ptr::drop_in_place::<std::collections::btree_map::IntoIter<u64, u64>> as *const (),
        ]);
    }
}


/// 0x43756c0 (189 B): core::slice::sort::shared::smallsort::insertion_sort_shift_left for 32-byte elements, a 16-byte
/// value copied whole and an Option<u64> at 0x10, ordered by the Option value with None as 0 (sort_by_key with
/// unwrap_or(0)). The one direct caller (0x3698622) is first-party assets code. The element type is a layout stand-in.
pub mod t43756c0 {
    pub type E = ([u64; 2], Option<u64>);
    #[inline(never)] pub fn sort(v: &mut [E]) { v.sort_by_key(|e| e.1.unwrap_or(0)) }
    pub fn run() { let mut v: Vec<E> = std::hint::black_box(Vec::new()); sort(&mut v); }
}
/// 0x4f38ef0 (293 B): core::slice::sort::stable::driftsort_main for 0xf8-byte elements that need drop (in #115 reached
/// only through the GOT slot 0x64e51f8, from 0x23a0af0, owner table: foundation). T is a stand-in modelled on the
/// out-of-line element drop 0x5b4ff50: a u64 key, then at 0x18 an L1Map-shaped enum (Vec of 0x60-byte rows, or a
/// BTreeMap). This body matches when drops.rs is built at codegen-units 8 (build.sh, OUT/cgu8); at 16 it does not.
pub mod t4f38ef0 {
    pub enum M { V(Vec<[u8; 0x60]>), B(std::collections::BTreeMap<u64, u64>) }
    #[repr(C)] pub struct V { pub a: [u64; 2], pub m: M, pub rest: [u64; 24] }
    pub type T = (u64, V);
    const _: () = assert!(std::mem::size_of::<T>() == 0xf8);
    #[inline(never)] pub fn a(v: &mut [T]) { v.sort_by(|x, y| x.0.cmp(&y.0)) }
    #[inline(never)] pub fn b(v: &mut [T]) { v.sort_by_key(|x| x.0) }
    pub fn run() { let mut v: Vec<T> = std::hint::black_box(Vec::new()); a(&mut v); b(&mut v); super::keep(core::ptr::drop_in_place::<Vec<T>> as unsafe fn(*mut Vec<T>)); }
}

fn main() {
    t4f38ef0::run();
    t4f31440::run();
    t4f2e3b0::run();
    t4f2fa10::run();
    t4df7d90::run();
    t46dc8b0::run();
    t43565a0::run();
    t44df440::run();
    t45339a0::run();
    t43756c0::run();
}
