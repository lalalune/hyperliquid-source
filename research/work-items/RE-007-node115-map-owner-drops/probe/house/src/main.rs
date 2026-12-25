//! Drop glue of the 0x130-byte two-variant value at +0x378 of the clearinghouse element (layout model). Compiled only, never run.
#![allow(dead_code, non_camel_case_types)]
use indexmap::IndexMap;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use std::mem::{offset_of, size_of, ManuallyDrop};

/// The allocator has its own unit, as in the owner's probe (RE-002-node115-locus-state-drop).
mod heap { #[global_allocator] static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc; }

pub type U<const N: usize> = [u64; N];
pub type User = [u8; 20];
type P = *mut u8;

/// L1 map: a ring of pairs or, in the capacity niche, a tree.
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
/// The same shape with a stand-in for a tree whose drop is an out-of-line call.
pub enum Mod<D, M> { D(D), M(M) }
#[repr(u64)] #[derive(Clone, Copy)] pub enum T64 { A }
pub type Cap = ManuallyDrop<Vec<u8>>;

#[inline(never)] fn sink(a: u32, p: P) { if black_box((a, p)).0 == 0 { panic!() } }
/// A field or element whose node drop is an out-of-line call; the stand-in is named after the node callee.
macro_rules! leaf { ($n:ident, $f:ident, $p:ty) => {
    pub struct $n(pub $p);
    impl Drop for $n { #[inline] fn drop(&mut self) { unsafe { $f(self as *mut _ as P) } } }
    #[no_mangle] #[inline(never)] pub unsafe fn $f(p: P) { sink(line!(), p) }
};
    // u: another payload type for a callee defined by an earlier leaf.
    ($n:ident, $f:ident, u, $p:ty) => {
        pub struct $n(pub $p);
        impl Drop for $n { #[inline] fn drop(&mut self) { unsafe { $f(self as *mut _ as P) } } }
    };
    // r: the callee takes the payload by shared reference (readonly), as <VecDeque<T> as Drop>::drop is inferred to
    // only read the ring header; the owner then keeps the capacity in a register across the call.
    ($n:ident, $f:ident, r, $p:ty) => {
        pub struct $n(pub $p);
        impl Drop for $n { #[inline] fn drop(&mut self) { unsafe { $f(&self.0) } } }
        #[no_mangle] #[inline(never)] pub unsafe fn $f(p: &$p) { sink(line!(), p as *const $p as P) }
    };
}

leaf!(V64, n115_v64, U<8>); leaf!(M247ce70, n115_247ce70, U<3>); leaf!(M2471a30, n115_2471a30, U<3>); leaf!(M2470760, n115_2470760, U<3>); leaf!(M246fde0, n115_246fde0, U<3>);
leaf!(V49a, n115_v49a, U<4>); leaf!(V49b, n115_v49b, U<4>); pub struct V49(V49a, V49b);
pub struct N { a: Vec<U<12>>, b: Mod<VecDeque<(u64, V49)>, M247ce70>, c: L1Map<u64, U<3>>, d: (L1Map<u64, U<6>>, U<3>), e: Mod<VecDeque<U<6>>, M2471a30> }
pub struct A30d930 { n: N, f: (Mod<VecDeque<U<7>>, M2470760>, U<4>), g: Mod<VecDeque<U<7>>, M2470760>, h: Mod<VecDeque<U<2>>, M246fde0>, i: L1Map<u64, u64>, j: L1Map<u64, u64>, k: Mod<VecDeque<U<6>>, M2471a30> }

leaf!(M2474250, n115_2474250, U<3>); leaf!(E2310cb0, n115_2310cb0, (Option<Option<Cap>>, U<16>));
leaf!(V32a, n115_v32a, U<1>); leaf!(V32b, n115_v32b, U<2>); pub struct V32(V32a, V32b);
pub struct Boxed { a: String, b: String, c: L1Map<u64, u64>, d: Mod<VecDeque<(u64, V32)>, M2474250>, e: U<8> }
pub enum A2308660 { One { a: Mod<VecDeque<U<2>>, M246fde0>, c: L1Map<u64, u64>, d: U<2>, e: BTreeSet<u64> }, Two { b: Box<Boxed>, a: IndexMap<u64, U<3>>, c: E2310cb0, d: IndexMap<u64, U<4>> } }
#[no_mangle] pub static K_B: unsafe fn(*mut A2308660) = std::ptr::drop_in_place::<A2308660>;

/// Iterating consumers keep dying_next (and, for V48, the IntoIter drop) of each map out of line, as in the node.
macro_rules! users { ($($a:ident $b:ident $k:ty, $v:ty);* $(;)?) => { $(
    #[inline(never)] pub fn $a(m: BTreeMap<$k, $v>) { for (k, _v) in m { black_box(k); } }
    #[inline(never)] pub fn $b(m: BTreeMap<$k, $v>, n: &mut u64) { for (k, _v) in m { *n += 1; black_box(k); } }
)* pub fn keep_users() { $( black_box($a as fn(_)); black_box($b as fn(_, _)); )* } }; }
users!(c1 c2 u64, U<3>; d1 d2 u64, U<6>; f1 f2 u64, u64);
#[inline(never)] pub fn t1(m: BTreeSet<User>) { for k in m { black_box(k); } }
#[inline(never)] pub fn t2(m: BTreeSet<User>, n: &mut u64) { for k in m { *n += 1; black_box(k); } }
#[inline(never)] pub fn t3(m: BTreeSet<u64>) { for k in m { black_box(k); } }
#[inline(never)] pub fn t4(m: BTreeSet<u64>, n: &mut u64) { for k in m { *n += 1; black_box(k); } }

const _: () = { assert!(size_of::<A2308660>() == 0x130 && offset_of!(Boxed, d) == 0x50); };
const _: () = { assert!(size_of::<A30d930>() == 0x190 && offset_of!(A30d930, g) == 0xf0 && offset_of!(A30d930, f) == 0xb0); };
#[cfg(feature = "vectors")]
macro_rules! vectors { ($($n:ident $w:expr),*) => { $( #[inline(never)] pub fn $n(m: Vec<[u64; $w]>) { black_box(&m); } )* fn keep_vectors() { $( black_box($n as fn(_)); )* } } }
#[cfg(feature = "vectors")] vectors!(v5 5, v6 6, v7 7, v8 8, v9 9);
fn main() {
    #[cfg(feature = "vectors")] keep_vectors();
    keep_users();
    black_box(t1 as fn(_)); black_box(t2 as fn(_, _)); black_box(t3 as fn(_)); black_box(t4 as fn(_, _));
    unsafe { black_box(std::ptr::read_volatile(&raw const K_B)); }
}
