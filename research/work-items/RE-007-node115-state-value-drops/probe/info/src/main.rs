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
pub mod info {
    use super::*;
    leaf!(N168, n115_230af10, U<21>);
    leaf!(L29ef6b0, n115_29ef6b0, H<5>);
    leaf!(L29f4240, n115_29f4240, T<19>);
    pub struct R90(T<2>, String, U<11>);
    pub struct R58(Option<u64>, String, U<6>);
    pub struct V78(Option<u64>, String, U<10>);
    pub struct Info { z: Option<u64>, b8: (Vec<R90>, U<11>), v128: Vec<(String, U<3>)>, v140: Vec<N168>, v158: L29ef6b0, v198: Vec<U<15>>, m1c8: L1Map<u64, V78>, v10: L29f4240, v1b0: Vec<R58>, w: U<3>, m200: BTreeMap<User, String> }
    const _: () = { assert!(offset_of!(Info, b8) == 0xb8 && offset_of!(Info, v128) == 0x128 && offset_of!(Info, v140) == 0x140 && offset_of!(Info, v158) == 0x158); };
    const _: () = { assert!(offset_of!(Info, v198) == 0x198 && offset_of!(Info, m1c8) == 0x1c8 && offset_of!(Info, v10) == 0x10 && offset_of!(Info, v1b0) == 0x1b0 && offset_of!(Info, m200) == 0x200 && offset_of!(R90, 1) == 0x20 && offset_of!(R58, 1) == 0x10); };
    #[no_mangle] pub static K_INFO: unsafe fn(*mut Info) = std::ptr::drop_in_place::<Info>;
}
/// Iterating consumers keep dying_next of each map out of line, as in the node.
macro_rules! users { ($($a:ident $b:ident $k:ty, $v:ty);* $(;)?) => { $(
    #[inline(never)] pub fn $a(m: BTreeMap<$k, $v>) { for (k, _v) in m { black_box(k); } }
    #[inline(never)] pub fn $b(m: BTreeMap<$k, $v>, n: &mut u64) { for (k, _v) in m { *n += 1; black_box(k); } }
)* pub fn keep_users() { $( black_box($a as fn(_)); black_box($b as fn(_, _)); )* } }; }
users!(a1 a2 u64, info::V78; d1 d2 User, String);
fn main() {
    keep_users();
    macro_rules! keep { ($($p:path),*) => { $( black_box(std::ptr::read_volatile(&raw const $p)); )* } }
    unsafe { keep!(info::K_INFO); }
}
