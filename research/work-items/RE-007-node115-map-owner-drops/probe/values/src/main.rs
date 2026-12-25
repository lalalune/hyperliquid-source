//! Drop glue of clearinghouse, order-book and map-builder values (layout models). Compiled only, never run.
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

pub mod house {
    use super::*;
    leaf!(M2474250, n115_2474250, U<3>);
    leaf!(M2475590, n115_2475590, U<3>);
    leaf!(M246fde0, n115_246fde0, U<3>);
    leaf!(V32a, n115_v32a, U<1>);
    leaf!(V32b, n115_v32b, U<2>);
    pub struct V32(V32a, V32b);
    pub struct Pair { a: LM<[u16; 11], M2475590>, b: LM<U<2>, M246fde0> }
    pub struct Boxed { a: String, b: String, c: L1Map<u64, u64>, d: LM<(u64, V32), M2474250>, e: U<8> }
    pub enum House {
        One { a: LM<U<2>, M246fde0>, c: L1Map<u64, u64>, d: U<2>, e: BTreeSet<u64> },
        Two { b: Box<Boxed>, a: IndexMap<u64, U<3>>, c: (Option<Pair>, U<11>), d: IndexMap<u64, U<4>> },
    }
    const _: () = { assert!(size_of::<House>() == 0x130 && offset_of!(Boxed, d) == 0x50 && size_of::<Boxed>() == 0xb0); };
    #[no_mangle] pub static K_HOUSE: unsafe fn(*mut House) = std::ptr::drop_in_place::<House>;
    #[no_mangle] pub static K_PAIR: unsafe fn(*mut Option<Pair>) = std::ptr::drop_in_place::<Option<Pair>>;
    // A second owner of the box keeps its drop out of line, with the box passed by value.
    pub struct Second { b: Box<Boxed>, s: String }
    #[no_mangle] pub static K_SECOND: unsafe fn(*mut Second) = std::ptr::drop_in_place::<Second>;
}
pub mod elem {
    use super::*;
    leaf!(M2471e20, n115_2471e20, U<3>);
    leaf!(V48a, n115_v48a, U<4>);
    leaf!(V48b, n115_v48b, U<4>);
    pub struct V48(V48a, V48b);
    leaf!(L26b2cd0, n115_26b2cd0, H<26>);
    leaf!(L26b26d0, n115_26b26d0, H<51>);
    leaf!(M2470e10, n115_2470e10, U<3>);
    leaf!(L26adfb0, n115_26adfb0, G<39>);
    pub struct Head { a: Vec<(String, u64)>, b: LM<(u64, V48), M2471e20>, c: String, p: u64, q: u64 }
    pub struct Elem { s: Head, d: L26b2cd0, e: L26b26d0, f: LM<U<3>, M2470e10>, g: BTreeMap<User, ()>, h: L1Map<u64, u64>, i: L1Map<u64, u64>, j: L1Map<u64, u64>, k: L26adfb0, l: [u64; 5], m: u64 }
    const _: () = { assert!(size_of::<Elem>() == 0x510 && offset_of!(Elem, g) == 0x4c8 && offset_of!(Head, b) == 0x30 && offset_of!(Elem, e) == 0x148 && offset_of!(Elem, k) == 0x378); };
    #[no_mangle] pub static K_ELEM: unsafe fn(*mut Elem) = std::ptr::drop_in_place::<Elem>;
    #[no_mangle] pub static K_RING48: unsafe fn(*mut VecDeque<(u64, V48)>) = std::ptr::drop_in_place::<VecDeque<(u64, V48)>>;
}
pub mod states {
    use super::*;
    leaf!(P5b20ed0, n115_5b20ed0, U<17>);
    leaf!(M52448f0, n115_52448f0, U<3>);
    leaf!(I59576c0, n115_59576c0, H<6>);
    pub struct States { a: IndexMap<u64, P5b20ed0>, b: BTreeMap<u64, U<4>>, c: LM<U<2>, M52448f0>, d: I59576c0, e: BTreeMap<u64, U<4>>, f: U<1> }
    const _: () = { assert!(size_of::<States>() == 0xe8 && offset_of!(States, b) == 0xb0 && offset_of!(States, c) == 0x90); };
    #[no_mangle] pub static K_STATES: unsafe fn(*mut States) = std::ptr::drop_in_place::<States>;
}
pub mod named {
    use super::*;
    use super::house::*;
    pub struct Named { a: String, b: String, c: L1Map<String, u64>, d: LM<(u64, V32), M2474250>, e: L1Map<String, u64>, f: L1Map<String, u64>, g: L1Map<String, u64> }
    #[no_mangle] pub static K_NAMED: unsafe fn(*mut Option<Named>) = std::ptr::drop_in_place::<Option<Named>>;
}
pub mod risk {
    use super::*;
    leaf!(E288, n115_3d84600, U<81>);
    pub struct Risk { a: L1Map<User, Vec<U<2>>>, b: L1Map<User, Vec<U<2>>>, v: Vec<E288> }
    #[no_mangle] pub static K_RISK: unsafe fn(*mut Risk) = std::ptr::drop_in_place::<Risk>;
}
pub mod book {
    use super::*;
    leaf!(E278, n115_56441b0, U<79>);
    leaf!(E288, n115_5b13310, U<81>);
    pub struct Book<E> { p: u64, q: u64, a: BTreeMap<u64, U<4>>, b: Option<BTreeMap<u64, U<4>>>, c: Vec<U<4>>, d: Vec<E>, e: Vec<U<5>>, f: L1Map<User, Vec<u64>> }
    #[no_mangle] pub static K_BOOK1: unsafe fn(*mut Book<E278>) = std::ptr::drop_in_place::<Book<E278>>;
    #[no_mangle] pub static K_BOOK2: unsafe fn(*mut Book<E288>) = std::ptr::drop_in_place::<Book<E288>>;
}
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
pub mod shared {
    use super::*;
    use super::house::*;
    leaf!(M524ad30, n115_524ad30, U<3>);
    leaf!(V40a, n115_v40a, U<4>);
    leaf!(V40b, n115_v40b, U<3>);
    pub struct V40(V40a, V40b);
    pub struct Inner { a: (LM<(u64, V40), M524ad30>, u64), b: L1Map<u64, V32>, c: U<5>, d: BTreeMap<u64, U<4>>, e: u64 }
    #[repr(C)] pub struct Shared { z: u64, i: Inner }
    #[inline(never)] #[no_mangle] pub fn k_arc(a: std::sync::Arc<Shared>) { drop(a) }
    #[inline(never)] #[no_mangle] pub fn k_arc2(a: std::sync::Arc<Shared>) { black_box(1); drop(a) }
    #[no_mangle] pub static K_RING40: unsafe fn(*mut VecDeque<(u64, V40)>) = std::ptr::drop_in_place::<VecDeque<(u64, V40)>>;
    #[no_mangle] pub static K_RING20: unsafe fn(*mut VecDeque<(u64, V32)>) = std::ptr::drop_in_place::<VecDeque<(u64, V32)>>;
}

pub mod report {
    use super::*;
    pub struct Table { drop: unsafe fn(Error) }
    #[derive(Clone, Copy)] pub struct Error(std::ptr::NonNull<&'static Table>);
    pub struct Owned(Error);
    impl Drop for Owned { #[inline] fn drop(&mut self) { unsafe { (self.0 .0.as_ref().drop)(self.0) } } }
    #[repr(C)] pub struct Report { z: u64, s: String, m: L1Map<u64, (String, u64)>, p: U<3>, e: Option<Owned> }
    #[no_mangle] pub static K_REPORT: unsafe fn(*mut Report) = std::ptr::drop_in_place::<Report>;
}
/// Iterating consumers keep dying_next of each map out of line, as in the node.
macro_rules! users { ($($a:ident $b:ident $k:ty, $v:ty);* $(;)?) => { $(
    #[inline(never)] pub fn $a(m: BTreeMap<$k, $v>) { for (k, _v) in m { black_box(k); } }
    #[inline(never)] pub fn $b(m: BTreeMap<$k, $v>, n: &mut u64) { for (k, _v) in m { *n += 1; black_box(k); } }
)* pub fn keep_users() { $( black_box($a as fn(_)); black_box($b as fn(_, _)); )* } }; }
users!(c1 c2 u64, u64; d1 d2 String, u64; e1 e2 u64, U<4>; f1 f2 User, Vec<U<2>>; g1 g2 User, Vec<u64>; h1 h2 User, (); i1 i2 u64, (); j1 j2 u64, U<12>; k1 k2 U<6>, dedup::V70; l1 l2 u64, house::V32; m1 m2 u64, (String, u64));
fn main() {
    keep_users();
    macro_rules! keep { ($($p:path),*) => { $( black_box(std::ptr::read_volatile(&raw const $p)); )* } }
    unsafe { keep!(house::K_HOUSE, house::K_PAIR, house::K_SECOND, elem::K_ELEM, elem::K_RING48, states::K_STATES, named::K_NAMED, risk::K_RISK, book::K_BOOK1, book::K_BOOK2, dedup::K_RING70, shared::K_RING40, shared::K_RING20, report::K_REPORT); }
    black_box(dedup::k_dedup as fn(_) -> _); black_box(dedup::k_dedup2 as fn(_) -> _); black_box(shared::k_arc as fn(_)); black_box(shared::k_arc2 as fn(_));
}
