//! Drop glue of a record-vector-or-message value with an address-keyed map (layout models). Compiled only, never run.
#![allow(unused, non_camel_case_types)]
use std::collections::{BTreeMap, VecDeque};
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

#[inline(never)] fn sink(a: u32, p: P) { if black_box((a, p)).0 == 0 { panic!() } }
/// The same for a callee that cannot unwind.
#[inline(never)] fn quiet(a: u32, p: P) { black_box((a, p)); }
macro_rules! calm { ($n:ident, $f:ident, $p:ty) => {
    pub struct $n(pub $p);
    impl Drop for $n { #[inline] fn drop(&mut self) { unsafe { $f(self as *mut _ as P) } } }
    #[no_mangle] #[inline(never)] pub unsafe fn $f(p: P) { quiet(line!(), *(p as *const P)) }
};
}
/// A field or element whose node drop is an out-of-line call; the stand-in is named after the node callee.
macro_rules! leaf { ($n:ident, $f:ident, $p:ty) => {
    pub struct $n(pub $p);
    impl Drop for $n { #[inline] fn drop(&mut self) { unsafe { $f(self as *mut _ as P) } } }
    #[no_mangle] #[inline(never)] pub unsafe fn $f(p: P) { sink(line!(), *(p as *const P)) }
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
        #[no_mangle] #[inline(never)] pub unsafe fn $f(p: &$p) { sink(line!(), p.0.as_ptr() as P) }
    };
}


pub mod uk {
    use super::*;
    pub struct R23007c0(pub U<79>);
    impl Drop for R23007c0 { #[inline] fn drop(&mut self) { unsafe { n115_23007c0(self as *mut _ as P) } } }
    #[no_mangle] #[inline(never)] pub unsafe fn n115_23007c0(p: P) { black_box(*(p as *const P)); }
    pub enum Eb { X, S(String), Z }
    pub struct S { pub v: Vec<R23007c0>, pub m: L1Map<User, Vec<u64>> }
    pub enum Rc { A(S), B(Eb) }
    #[no_mangle] pub static K_RC: unsafe fn(*mut Rc) = std::ptr::drop_in_place::<Rc>;
}
pub mod uk2 {
    use super::*;
    pub struct R23023a0(pub U<81>);
    impl Drop for R23023a0 { #[inline] fn drop(&mut self) { unsafe { n115_23023a0(self as *mut _ as P) } } }
    #[no_mangle] #[inline(never)] pub unsafe fn n115_23023a0(p: P) { black_box(*(p as *const P)); }
    pub use super::uk::Eb;
    pub struct S { pub v: Vec<R23023a0>, pub m: L1Map<User, Vec<u64>> }
    pub enum Rc { A(S), B(Eb) }
    #[no_mangle] pub static K_RC2: unsafe fn(*mut Rc) = std::ptr::drop_in_place::<Rc>;
}
/// Iterating consumers keep dying_next of each map out of line, as in the node.
macro_rules! users { ($($a:ident $b:ident $k:ty, $v:ty);* $(;)?) => { $(
    #[inline(never)] pub fn $a(m: BTreeMap<$k, $v>) { for (k, _v) in m { black_box(k); } }
    #[inline(never)] pub fn $b(m: BTreeMap<$k, $v>, n: &mut u64) { for (k, _v) in m { *n += 1; black_box(k); } }
)* pub fn keep_users() { $( black_box($a as fn(_)); black_box($b as fn(_, _)); )* } }; }
users!(a1 a2 User, Vec<u64>);

fn main() {
    keep_users();
    macro_rules! keep { ($($p:path),*) => { $( black_box(std::ptr::read_volatile(&raw const $p)); )* } }
    unsafe { keep!(uk::K_RC, uk2::K_RC2); }
}
