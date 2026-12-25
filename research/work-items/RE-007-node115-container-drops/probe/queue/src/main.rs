//! Drop glue of container values (layout models). Compiled only, never run.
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
pub mod queue {
    use super::*;
    pub type R24ae4a0 = (U<3>, L1Map<u64, U<3>>);
    #[no_mangle] pub static K_QS: unsafe fn(*mut Box<[R24ae4a0]>) = std::ptr::drop_in_place::<Box<[R24ae4a0]>>;
    pub struct M247d7d0(U<3>);
    impl Drop for M247d7d0 { #[inline] fn drop(&mut self) { unsafe { n115_247d7d0(self as *mut _ as P) } } }
    /// This callee keeps the owner's address, so the owner reads its capacity again after a call.
    #[no_mangle] #[inline(never)] pub unsafe fn n115_247d7d0(p: P) { sink(line!(), p) }
    pub struct M246ee80(U<3>);
    impl Drop for M246ee80 { #[inline] fn drop(&mut self) { unsafe { n115_246ee80(self as *mut _ as P) } } }
    /// This callee keeps the owner's address, so the owner reads its capacity again after a call.
    #[no_mangle] #[inline(never)] pub unsafe fn n115_246ee80(p: P) { sink(line!(), p) }
    pub struct Q2 { v: Vec<[u8; 21]>, y: U<9>, t: BTreeMap<u64, U<4>>, a: LM<R24ae4a0, M247d7d0>, b: LM<U<10>, M246ee80> }
    const _: () = { assert!(offset_of!(Q2, a) == 0x18 && offset_of!(Q2, b) == 0x38 && offset_of!(Q2, t) == 0xa0); };
    #[no_mangle] pub static K_QUEUE: unsafe fn(*mut Q2) = std::ptr::drop_in_place::<Q2>;
    #[no_mangle] pub static K_QA: unsafe fn(*mut LM<R24ae4a0, M247d7d0>) = std::ptr::drop_in_place::<LM<R24ae4a0, M247d7d0>>;
    #[no_mangle] pub static K_QB: unsafe fn(*mut LM<U<10>, M246ee80>) = std::ptr::drop_in_place::<LM<U<10>, M246ee80>>;
}
/// Iterating consumers keep dying_next of each map out of line, as in the node.
macro_rules! users { ($($a:ident $b:ident $k:ty, $v:ty);* $(;)?) => { $(
    #[inline(never)] pub fn $a(m: BTreeMap<$k, $v>) { for (k, _v) in m { black_box(k); } }
    #[inline(never)] pub fn $b(m: BTreeMap<$k, $v>, n: &mut u64) { for (k, _v) in m { *n += 1; black_box(k); } }
)* pub fn keep_users() { $( black_box($a as fn(_)); black_box($b as fn(_, _)); )* } }; }
users!(w1 w2 u64, U<4>; x1 x2 u64, U<3>);
fn main() {
    keep_users();
    macro_rules! keep { ($($p:path),*) => { $( black_box(std::ptr::read_volatile(&raw const $p)); )* } }
    unsafe { keep!(queue::K_QUEUE, queue::K_QB, queue::K_QS); }
}
