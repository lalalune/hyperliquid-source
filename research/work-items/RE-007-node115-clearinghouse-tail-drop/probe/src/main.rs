//! Drop glue of the 0x190-byte value at +0x148 of the 0x510-byte clearinghouse element (layout model). Never run.
#![allow(dead_code, non_camel_case_types)]
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::mem::{offset_of, size_of};

/// The allocator has its own unit, as in the owner's probe (RE-002-node115-locus-state-drop).
mod heap { #[global_allocator] static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc; }

pub type U<const N: usize> = [u64; N];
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
}

leaf!(M247ce70, n115_247ce70, U<3>);
leaf!(M2471a30, n115_2471a30, U<3>);
leaf!(M2470760, n115_2470760, U<3>);
leaf!(M246fde0, n115_246fde0, U<3>);
leaf!(V64a, n115_v64a, U<4>);
leaf!(V64b, n115_v64b, U<4>);
pub struct V64(V64a, V64b);
/// The first 0xb0 bytes are one nested value: it has its own abort-on-unwind block in the node.
pub struct Head { a: Vec<U<12>>, b: Mod<VecDeque<(u64, V64)>, M247ce70>, c: L1Map<u64, U<3>>, d: (L1Map<u64, U<6>>, U<3>), e: Mod<VecDeque<U<6>>, M2471a30> }
pub struct Tail { n: Head, f: (Mod<VecDeque<U<7>>, M2470760>, U<4>), g: Mod<VecDeque<U<7>>, M2470760>, h: Mod<VecDeque<U<2>>, M246fde0>, i: L1Map<u64, u64>, j: L1Map<u64, u64>, k: Mod<VecDeque<U<6>>, M2471a30> }

#[no_mangle] pub static K_TAIL: unsafe fn(*mut Tail) = std::ptr::drop_in_place::<Tail>;
// A second user keeps the ring drop of the 0x48-byte rows out of line.
#[no_mangle] pub static K_RING: unsafe fn(*mut VecDeque<(u64, V64)>) = std::ptr::drop_in_place::<VecDeque<(u64, V64)>>;
/// Iterating consumers keep dying_next of each map out of line, as in the node.
macro_rules! users { ($($a:ident $b:ident $k:ty, $v:ty);* $(;)?) => { $(
    #[inline(never)] pub fn $a(m: BTreeMap<$k, $v>) { for (k, _v) in m { black_box(k); } }
    #[inline(never)] pub fn $b(m: BTreeMap<$k, $v>, n: &mut u64) { for (k, _v) in m { *n += 1; black_box(k); } }
)* pub fn keep_users() { $( black_box($a as fn(_)); black_box($b as fn(_, _)); )* } }; }
users!(c1 c2 u64, U<3>; d1 d2 u64, U<6>; f1 f2 u64, u64);

const _: () = { assert!(size_of::<Tail>() == 0x190 && offset_of!(Tail, g) == 0xf0 && offset_of!(Tail, f) == 0xb0); };
fn main() {
    keep_users();
    unsafe { black_box(std::ptr::read_volatile(&raw const K_RING)); black_box(std::ptr::read_volatile(&raw const K_TAIL)); }
}
