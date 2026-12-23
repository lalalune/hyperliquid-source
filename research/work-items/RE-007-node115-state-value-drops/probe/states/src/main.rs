//! Drop glue of clearinghouse, order-book and map-builder values (layout models). Compiled only, never run.
#![allow(unused, non_camel_case_types)]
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

pub type LM<R, M> = Mod<VecDeque<R>, M>;
/// Plain payload with the niche of a Vec capacity (H) or of an L1 map (G), so that rustc orders it like the real field.
pub type H<const N: usize> = (ManuallyDrop<Vec<u8>>, U<N>);
pub type G<const N: usize> = (Option<ManuallyDrop<Vec<u8>>>, U<N>);

pub mod states {
    use super::*;
    leaf!(P5b20ed0, n115_5b20ed0, H<14>);
    leaf!(M52448f0, n115_52448f0, U<3>);
    leaf!(I59576c0, n115_59576c0, H<6>);
    pub struct States { a: IndexMap<u64, P5b20ed0>, b: BTreeMap<u64, U<4>>, c: LM<U<2>, M52448f0>, d: I59576c0, e: BTreeMap<u64, U<4>>, f: U<1> }
    const _: () = { assert!(size_of::<States>() == 0xe8 && offset_of!(States, b) == 0xb0 && offset_of!(States, c) == 0x90); };
    #[no_mangle] pub static K_STATES: unsafe fn(*mut States) = std::ptr::drop_in_place::<States>;
}
/// Iterating consumers keep dying_next of each map out of line, as in the node.
macro_rules! users { ($($a:ident $b:ident $k:ty, $v:ty);* $(;)?) => { $(
    #[inline(never)] pub fn $a(m: BTreeMap<$k, $v>) { for (k, _v) in m { black_box(k); } }
    #[inline(never)] pub fn $b(m: BTreeMap<$k, $v>, n: &mut u64) { for (k, _v) in m { *n += 1; black_box(k); } }
)* pub fn keep_users() { $( black_box($a as fn(_)); black_box($b as fn(_, _)); )* } }; }
users!(e1 e2 u64, U<4>; a1 a2 u64, u64);
fn main() {
    keep_users();
    macro_rules! keep { ($($p:path),*) => { $( black_box(std::ptr::read_volatile(&raw const $p)); )* } }
    unsafe { keep!(states::K_STATES); }
}
