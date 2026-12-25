//! Drop glue of the spot clearinghouse state (layout model). Compiled only, never run.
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

// A row value of 0x18 bytes with two owning parts, so ring and tree drops stay calls.
leaf!(V48a, n115_v48a, U<1>);
leaf!(V48b, n115_v48b, U<2>);
pub struct V48(V48a, V48b);
// ---- spot clearinghouse (+0x80 of the locus) ----
leaf!(E158, n115_23093f0, U<43>);
leaf!(M246e040, n115_246e040, U<3>);
leaf!(M24726c0, n115_24726c0, U<3>);
leaf!(M246f370, n115_246f370, U<3>);
leaf!(M2470e10, n115_2470e10, U<3>);
leaf!(Oracle, n115_2abf280, (Cap, U<56>));
leaf!(SpotUser, n115_22fa010, (Cap, U<7>));
leaf!(Settled, n115_2a92e30, (Cap, U<32>));
leaf!(V168a, n115_v168a, U<9>); leaf!(V168b, n115_v168b, U<9>);
pub struct V168(V168a, V168b);
leaf!(V96a, n115_v96a, U<4>); leaf!(V96b, n115_v96b, U<5>);
pub struct V96(V96a, V96b);
pub struct SpotMeta<W = V168> {
    a: Vec<U<4>>, b: Vec<E158>, c: Mod<VecDeque<U<3>>, M246e040>, d: Vec<u64>, e: L1Map<u64, u64>, f: BTreeSet<u64>,
    g: L1Map<String, User>, h: Mod<VecDeque<U<3>>, M24726c0>, i: BTreeSet<u64>, j: Mod<VecDeque<U<2>>, M246f370>,
    k: Oracle, l: L1Map<User, W>, m: IndexMap<String, U<3>>, n: U<1>,
}
pub struct Spot<W = V168> {
    head: (T64, U<1>), p: U<3>, meta: SpotMeta<W>, users: IndexMap<User, SpotUser>, a: Mod<VecDeque<U<3>>, M2470e10>,
    b: L1Map<User, V96>, c: L1Map<u64, u64>, d: L1Map<u64, u64>, e: BTreeSet<User>, f: L1Map<User, L1Map<u64, u64>>,
    g: L1Map<User, u64>, h: L1Map<User, V48>, i: Settled, j: U<2>,
}
const _: () = {
    assert!(size_of::<SpotMeta>() == 0x360 && size_of::<Spot>() == 0x5f0);
    assert!(offset_of!(Spot, meta) == 0x10 && offset_of!(Spot, users) == 0x370 && offset_of!(Spot, i) == 0x3b8);
    assert!(offset_of!(Spot, a) == 0x4d0 && offset_of!(Spot, h) == 0x590 && offset_of!(Spot, e) == 0x5c8);
    assert!(offset_of!(SpotMeta, m) == 0x220 && offset_of!(SpotMeta, c) == 0x268 && offset_of!(SpotMeta, f) == 0x328);
};
// The market table on its own, in the context where the tree of +0x308 is dropped as a by-value iterator.
leaf!(V168c, n115_v168c, U<9>); leaf!(V168d, n115_v168d, U<9>);
pub struct V168x(V168c, V168d);
#[no_mangle] pub static K_META: unsafe fn(*mut SpotMeta<V168x>) = std::ptr::drop_in_place::<SpotMeta<V168x>>;
#[no_mangle] pub static K_SPOT: unsafe fn(*mut Spot) = std::ptr::drop_in_place::<Spot>;
/// The whole state in the context of 0x4dfba20 and 0x5a55f50: market table rows with iterating consumers, like K_META.
#[no_mangle] pub static K_SPOT2: unsafe fn(*mut Spot<V168y>) = std::ptr::drop_in_place::<Spot<V168y>>;
leaf!(V168e, n115_v168e, U<9>); leaf!(V168f, n115_v168f, U<9>);
/// A row type of its own, so the market table drop has one user here and is inlined, with iterating consumers.
pub struct V168y(V168e, V168f);

/// Iterating consumers keep dying_next (and, for V48, the IntoIter drop) of each map out of line, as in the node.
macro_rules! users { ($($a:ident $b:ident $k:ty, $v:ty);* $(;)?) => { $(
    #[inline(never)] pub fn $a(m: BTreeMap<$k, $v>) { for (k, _v) in m { black_box(k); } }
    #[inline(never)] pub fn $b(m: BTreeMap<$k, $v>, n: &mut u64) { for (k, _v) in m { *n += 1; black_box(k); } }
)* pub fn keep_users() { $( black_box($a as fn(_)); black_box($b as fn(_, _)); )* } }; }
users!(a1 a2 User, V48; c1 c2 User, u64; f1 f2 u64, u64; e1 e2 String, User; w1 w2 User, V168x; w3 w4 User, V168y);
#[inline(never)] pub fn t1(m: BTreeSet<User>) { for k in m { black_box(k); } }
#[inline(never)] pub fn t2(m: BTreeSet<User>, n: &mut u64) { for k in m { *n += 1; black_box(k); } }
#[inline(never)] pub fn t3(m: BTreeSet<u64>) { for k in m { black_box(k); } }
#[inline(never)] pub fn t4(m: BTreeSet<u64>, n: &mut u64) { for k in m { *n += 1; black_box(k); } }

fn main() {
    keep_users();
    black_box(t1 as fn(_)); black_box(t2 as fn(_, _)); black_box(t3 as fn(_)); black_box(t4 as fn(_, _));
    unsafe { black_box(std::ptr::read_volatile(&raw const K_SPOT)); black_box(std::ptr::read_volatile(&raw const K_META)); black_box(std::ptr::read_volatile(&raw const K_SPOT2)); }
}
