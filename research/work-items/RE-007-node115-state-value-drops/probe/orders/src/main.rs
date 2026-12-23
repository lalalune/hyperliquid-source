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
        #[no_mangle] #[inline(never)] pub unsafe fn $f(p: &$p) { sink(line!(), p.0.as_ptr() as P) }
    };
}

pub type LM<R, M> = Mod<VecDeque<R>, M>;
/// Plain payload with the niche of a Vec capacity (H) or of an L1 map (G), so that rustc orders it like the real field.
pub type H<const N: usize> = (ManuallyDrop<Vec<u8>>, U<N>);
pub type G<const N: usize> = (Option<ManuallyDrop<Vec<u8>>>, U<N>);

/// Plain payload with the niche of a data enum's tag, larger than that of a Vec capacity.
pub type T<const N: usize> = (Option<u64>, U<N>);
pub mod orders {
    use super::*;
    // <VecDeque<T> as Drop>::drop reads the ring header by shared reference; the buffer is freed by its owner.
    leaf!(Ring88, n115_5859230, r, (Vec<U<17>>, u64));
    leaf!(Ring70, n115_585f000, r, (Vec<U<14>>, u64));
    leaf!(V88a, n115_v88a, U<8>);
    leaf!(V88b, n115_v88b, U<8>);
    leaf!(I594a950, n115_594a950, H<4>);
    leaf!(I5954130, n115_5954130, H<6>);
    leaf!(M524c780, n115_524c780, U<3>);
    pub type V88 = (V88a, V88b);
    pub struct R110 { o: T<8>, v: (Vec<u64>, U<2>), w: (Option<Vec<U<4>>>, U<16>) }
    pub struct Orders { m: [Mod<Ring88, BTreeMap<u64, V88>>; 2], a: I594a950, b: I5954130, v: (Vec<Option<R110>>, U<2>), r: Mod<Ring70, M524c780> }
    const _: () = { assert!(size_of::<Option<R110>>() == 0x110 && offset_of!(R110, v) == 0x50 && offset_of!(R110, w) == 0x78 && offset_of!(Orders, m) == 0xa8 && offset_of!(Orders, v) == 0x80); };
    #[no_mangle] pub static K_ORDERS: unsafe fn(*mut Orders) = std::ptr::drop_in_place::<Orders>;
}
/// Iterating consumers keep dying_next of each map out of line, as in the node.
macro_rules! users { ($($a:ident $b:ident $k:ty, $v:ty);* $(;)?) => { $(
    #[inline(never)] pub fn $a(m: BTreeMap<$k, $v>) { for (k, _v) in m { black_box(k); } }
    #[inline(never)] pub fn $b(m: BTreeMap<$k, $v>, n: &mut u64) { for (k, _v) in m { *n += 1; black_box(k); } }
)* pub fn keep_users() { $( black_box($a as fn(_)); black_box($b as fn(_, _)); )* } }; }
users!(j1 j2 u64, orders::V88; a1 a2 u64, u64);
fn main() {
    keep_users();
    macro_rules! keep { ($($p:path),*) => { $( black_box(std::ptr::read_volatile(&raw const $p)); )* } }
    unsafe { keep!(orders::K_ORDERS); }
}
