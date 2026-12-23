//! Drop glue of clearinghouse, order-book and map-builder values (layout models). Compiled only, never run.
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
        #[no_mangle] #[inline(never)] pub unsafe fn $f(p: &$p) { sink(line!(), p as *const $p as P) }
    };
}

pub type LM<R, M> = Mod<VecDeque<R>, M>;
/// Plain payload with the niche of a Vec capacity (H) or of an L1 map (G), so that rustc orders it like the real field.
pub type H<const N: usize> = (ManuallyDrop<Vec<u8>>, U<N>);
pub type G<const N: usize> = (Option<ManuallyDrop<Vec<u8>>>, U<N>);

/// Plain payload with the niche of a data enum's tag, larger than that of a Vec capacity.
pub type T<const N: usize> = (Option<u64>, U<N>);
pub mod book {
    use super::*;
    #[cfg(not(feature = "wide"))] calm!(Element, n115_23007c0, U<79>);
    #[cfg(feature = "wide")] calm!(Element, n115_23023a0, U<81>);
    pub struct Book { p: u64, q: u64, a: BTreeMap<u64, U<4>>, b: Option<BTreeMap<u64, U<4>>>, c: Vec<U<4>>, d: Vec<Element>, e: Vec<U<5>>, f: L1Map<User, Vec<u64>> }
    #[no_mangle] pub static K_OPT: unsafe fn(*mut Option<BTreeMap<u64, U<4>>>) = std::ptr::drop_in_place::<Option<BTreeMap<u64, U<4>>>>;
    #[no_mangle] pub static K_BOOK: unsafe fn(*mut Book) = std::ptr::drop_in_place::<Book>;
}
/// Iterating consumers keep dying_next of each map out of line, as in the node.
macro_rules! users { ($($a:ident $b:ident $k:ty, $v:ty);* $(;)?) => { $(
    #[inline(never)] pub fn $a(m: BTreeMap<$k, $v>) { for (k, _v) in m { black_box(k); } }
    #[inline(never)] pub fn $b(m: BTreeMap<$k, $v>, n: &mut u64) { for (k, _v) in m { *n += 1; black_box(k); } }
)* pub fn keep_users() { $( black_box($a as fn(_)); black_box($b as fn(_, _)); )* } }; }
users!(e1 e2 u64, U<4>; g1 g2 User, Vec<u64>);
/// VecDeque consumers: they keep the ring code in another codegen unit than the tree code.
#[inline(never)] pub fn zz0(m: &mut VecDeque<[u64; 5]>, k: u64) { m.push_back(black_box([k; 5])); }
#[inline(never)] pub fn zz1(m: &mut VecDeque<[u64; 6]>, k: u64) { m.push_back(black_box([k; 6])); }
#[inline(never)] pub fn zz2(m: &mut VecDeque<[u64; 7]>, k: u64) { m.push_back(black_box([k; 7])); }
#[inline(never)] pub fn zz3(m: &mut VecDeque<[u64; 8]>, k: u64) { m.push_back(black_box([k; 8])); }
#[inline(never)] pub fn zz4(m: &mut VecDeque<[u64; 9]>, k: u64) { m.push_back(black_box([k; 9])); }
#[inline(never)] pub fn zz5(m: &mut VecDeque<[u64; 10]>, k: u64) { m.push_back(black_box([k; 10])); }
#[inline(never)] pub fn zz6(m: &mut VecDeque<[u64; 11]>, k: u64) { m.push_back(black_box([k; 11])); }
#[inline(never)] pub fn zz7(m: &mut VecDeque<[u64; 12]>, k: u64) { m.push_back(black_box([k; 12])); }
fn main() {
    black_box(zz0 as fn(_, _)); black_box(zz1 as fn(_, _)); black_box(zz2 as fn(_, _)); black_box(zz3 as fn(_, _)); black_box(zz4 as fn(_, _)); black_box(zz5 as fn(_, _)); black_box(zz6 as fn(_, _)); black_box(zz7 as fn(_, _));
    keep_users();
    macro_rules! keep { ($($p:path),*) => { $( black_box(std::ptr::read_volatile(&raw const $p)); )* } }
    unsafe { keep!(book::K_BOOK, book::K_OPT); }
}
