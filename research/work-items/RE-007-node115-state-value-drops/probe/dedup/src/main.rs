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

pub mod dedup {
    use super::*;
    leaf!(M2477960, n115_2477960, U<3>);
    #[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy)] pub struct Key(u64, User);
    #[inline(never)] #[no_mangle] pub fn k_dedup(v: Vec<(Key, (L1Map<u64, U<12>>, LM<U<9>, M2477960>))>) -> BTreeMap<Key, (L1Map<u64, U<12>>, LM<U<9>, M2477960>)> { v.into_iter().collect() }
    leaf!(R70a, n115_r70a, U<4>);
    leaf!(R70b, n115_r70b, U<4>);
    pub type V70 = (R70a, R70b);
    pub struct Val { a: (Option<u64>, U<5>), m: L1Map<U<6>, V70> }
    #[inline(never)] #[no_mangle] pub fn k_dedup2(v: Vec<(u64, Val)>) -> BTreeMap<u64, Val> { v.into_iter().collect() }
    #[no_mangle] pub static K_RING70: unsafe fn(*mut VecDeque<(U<6>, V70)>) = std::ptr::drop_in_place::<VecDeque<(U<6>, V70)>>;
}
/// Iterating consumers keep dying_next of each map out of line, as in the node.
macro_rules! users { ($($a:ident $b:ident $k:ty, $v:ty);* $(;)?) => { $(
    #[inline(never)] pub fn $a(m: BTreeMap<$k, $v>) { for (k, _v) in m { black_box(k); } }
    #[inline(never)] pub fn $b(m: BTreeMap<$k, $v>, n: &mut u64) { for (k, _v) in m { *n += 1; black_box(k); } }
)* pub fn keep_users() { $( black_box($a as fn(_)); black_box($b as fn(_, _)); )* } }; }
users!(j1 j2 u64, U<12>; k1 k2 U<6>, dedup::V70);
/// IndexMap consumers: they decide which codegen unit holds the shared vector and table code.
#[inline(never)] pub fn zz0(m: &mut indexmap::IndexMap<u64, [u64; 5]>, k: u64) { m.insert(k, black_box([k; 5])); }
#[inline(never)] pub fn zz1(m: &mut indexmap::IndexMap<u64, [u64; 6]>, k: u64) { m.insert(k, black_box([k; 6])); }
fn main() {
    black_box(zz0 as fn(_, _)); black_box(zz1 as fn(_, _));
    keep_users();
    macro_rules! keep { ($($p:path),*) => { $( black_box(std::ptr::read_volatile(&raw const $p)); )* } }
    unsafe { keep!(dedup::K_RING70); }
    black_box(dedup::k_dedup as fn(_) -> _); black_box(dedup::k_dedup2 as fn(_) -> _);
}
