//! Drop glue of the exchange locus state (layout model). Compiled only, never run.
#![allow(dead_code, non_camel_case_types, static_mut_refs)]
use indexmap::IndexMap;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use std::mem::{offset_of, size_of, ManuallyDrop, MaybeUninit};

/// The allocator has its own unit, so <Box<dyn _> as Drop>::drop is small when the owners are optimised.
mod heap { #[global_allocator] static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc; }

pub type U<const N: usize> = [u64; N];
pub type User = [u8; 20];
type P = *mut u8;

/// L1 map: a ring of pairs or, in the capacity niche, a tree.
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }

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

#[repr(u64)] #[derive(Clone, Copy)] pub enum T64 { A }
pub type Cap = ManuallyDrop<Vec<u8>>;

leaf!(Clearinghouse, n115_230f810, U<162>);          // 0x510-byte vector element
leaf!(SpotClearinghouse, n115_2ac0ff0, (T64, U<189>)); // +0x80
leaf!(BolePool, n115_2ab1850, (T64, U<41>));         // +0x670
leaf!(FeeLeaf, n115_2ab4c70, (Cap, U<47>));          // +0x7d8

pub struct Locus<F, M1, X = ()> {
    meta: (T64, U<15>),
    cls: Vec<Clearinghouse>,
    scl: SpotClearinghouse,
    ftr: F,
    ix96: IndexMap<u64, U<10>>,
    m48: M1,
    blp: BolePool,
    users: BTreeSet<User>,
    ix232: IndexMap<u64, U<27>>,
    m208: L1Map<User, V208>,
    m32: L1Map<User, u64>,
    ext: X,
    tail: (bool, U<35>),
    end: U<2>,
}
leaf!(V208a, n115_v208a, U<4>);
leaf!(V208b, n115_v208b, U<4>);
pub struct V208(V208a, V208b, U<15>);
leaf!(V48a, n115_v48a, U<1>);
leaf!(V48b, n115_v48b, U<2>);
pub struct V48(V48a, V48b);
pub type L1 = Locus<FeeLeaf, L1Map<User, V48>>;
const _: () = {
    assert!(size_of::<L1>() == 0xba0);
    assert!(offset_of!(L1, scl) == 0x80); assert!(offset_of!(L1, blp) == 0x670); assert!(offset_of!(L1, cls) == 0x7c0);
    assert!(offset_of!(L1, ftr) == 0x7d8); assert!(offset_of!(L1, ix96) == 0x968); assert!(offset_of!(L1, ix232) == 0x9b0);
    assert!(offset_of!(L1, m48) == 0x9f8); assert!(offset_of!(L1, m208) == 0xa18); assert!(offset_of!(L1, m32) == 0xa38);
    assert!(offset_of!(L1, users) == 0xb78);
};
#[no_mangle] pub static K_LOCUS: unsafe fn(*mut L1) = std::ptr::drop_in_place::<L1>;


// Second inlining context (0x3031ba0): the +0x9f8 tree has no by-value consumer.
leaf!(V48c, n115_v48c, U<1>);
leaf!(V48d, n115_v48d, U<2>);
pub struct V48x(V48c, V48d);
pub type L2 = Locus<FeeLeaf, L1Map<User, V48x>>;
#[no_mangle] pub static K_LOCUS2: unsafe fn(*mut L2) = std::ptr::drop_in_place::<L2>;

// Fee tracker (field order and types as in RE-004-fees-tracker-drop and RE-004-fees-schedule-drop).
pub struct Tiers { vip: Vec<U<6>>, mm: Vec<U<2>> }
pub struct FeeSchedule { rates: U<4>, tiers: Tiers, referral: U<2>, destination: User, extra: L1Map<User, f64>, stake: Vec<U<2>>, double: bool }
leaf!(Refa, n115_ra, U<4>); leaf!(Refb, n115_rb, U<6>);
pub struct Referrer(Refa, Refb);
leaf!(FeeUserState, n115_5b1f110, (Cap, U<25>));
leaf!(Ba, n115_ba, U<1>); leaf!(Bb, n115_bb, U<1>); leaf!(Bc, n115_bc, U<1>); leaf!(Bd, n115_bd, U<1>);
leaf!(Be, n115_be, U<0>);
leaf!(Bf, n115_bf, U<0>); leaf!(Bg, n115_bg, U<0>); leaf!(Bh, n115_bh, U<0>); leaf!(Bi, n115_bi, U<0>);
pub struct BuilderFees(Ba, Bb, Bc, Bd, Be, Bf, Bg, Bh, Bi);
pub struct FeeTracker {
    schedule: FeeSchedule,
    unrewarded: BTreeSet<User>,
    users: IndexMap<User, FeeUserState>,
    referrers: L1Map<User, Referrer>,
    codes: L1Map<String, User>,
    nums: U<3>,
    builders: L1Map<User, L1Map<u64, u64>>,
    disabled: bool,
}
#[no_mangle] pub static K_FEES: unsafe fn(*mut FeeTracker) = std::ptr::drop_in_place::<FeeTracker>;
const _: () = {
    assert!(size_of::<FeeTracker>() == 0x190); assert!(offset_of!(FeeTracker, users) == 0xb0);
    assert!(offset_of!(FeeTracker, referrers) == 0xf8); assert!(offset_of!(FeeTracker, codes) == 0x118);
    assert!(offset_of!(FeeTracker, builders) == 0x138); assert!(offset_of!(FeeTracker, unrewarded) == 0x158);
};
// ---- exchange state ----
// Class A leaves (T64 first).
leaf!(F6, n115_2aafd80, (T64, U<60>));        // +0xba0   size 0x1e8
leaf!(F8, n115_2ab7b50, (T64, U<111>));       // +0xd88   size 0x380
leaf!(F13h, n115_2ac2800, (T64, U<376>));     // +0x1108  size 0xbc8  (0x2a9ff60: HyperEvm)
leaf!(F25, n115_2ab9540, (T64, U<21>));       // +0x3858  size 0xb0
leaf!(F28, n115_2ab6ad0, (T64, U<54>));       // +0x3908  size 0x1b8
// Class B leaves (capacity first).
leaf!(F3, n115_2ab59f0, (Cap, U<42>));        // +0x3af0  size 0x168
leaf!(F4, n115_2ab81e0, (Cap, U<15>));        // +0x3c58  size 0x90
leaf!(F9, n115_2a9c7d0, (Cap, U<8>));         // +0x3ce8  size 0x58
leaf!(F14, n115_2aa5560, (Cap, U<4>));        // +0x3d40  size 0x38
leaf!(F26, n115_2a94700, (Cap, U<20>));       // +0x3d98  size 0xb8
leaf!(F27, n115_2a9beb0, (Cap, U<20>));       // +0x3e50  size 0xb8
// Class C leaves (capacity with one value taken).
leaf!(F7, n115_2ab0090, (Option<Cap>, U<13>));  // +0x3f08 size 0x80
leaf!(F20, n115_2ab7370, (Option<Cap>, U<12>)); // +0x40c0 size 0x78
// Class D leaf: a bool at +0x18.
#[repr(C)] pub struct D21p(U<3>, bool, [u8; 7], u64);
leaf!(F21, n115_24726c0, D21p);               // +0x4250  size 0x28

// Elements and out-of-line parts of the inline fields.
leaf!(E512, n115_230c6f0, U<64>);             // PerpDex
leaf!(E288, n115_22fb890, U<36>);
// A ring whose <VecDeque<T> as Drop>::drop is out of line (0x24fce00): the callee only reads the header; then the
// buffer is freed. Rb has the ring layout (capacity, buffer, two words) and frees capacity * size_of::<T>().
#[repr(C)] pub struct Rb<T>(Vec<MaybeUninit<T>>, u64);
leaf!(Q24fce00, n115_24fce00, r, Rb<U<7>>);
leaf!(M2479aa0, n115_2479aa0, U<3>);
leaf!(M2479f10, n115_2479f10, U<3>);
leaf!(M2479680, n115_2479680, U<3>);
leaf!(M2470ac0, n115_2470ac0, U<3>);
leaf!(K18, n115_k18, U<30>);
leaf!(V18, n115_v18, U<8>);

pub trait Tr { fn f(&self) -> u64; }

// A ring of pairs or, by capacity niche, a B-tree map.
pub enum Mod<D, M> { D(D), M(M) }
#[repr(C)] pub struct E48(U<3>, String);
#[repr(C)] pub struct E40(U<2>, Vec<MaybeUninit<U<12>>>);
#[repr(C)] pub struct Pad<X, const N: usize>(X, U<N>);
#[repr(C)] pub struct W5(BTreeMap<U<1>, U<1>>, bool, [u8; 7], U<9>);
#[repr(C)] pub struct W22<M>(T64, u64, Mod<VecDeque<U<6>>, M>, U<7>);

// The five map fields whose B-tree drop is out of line in one codegen context and an inline IntoIter loop in the
// other. Fs: 0x2ac3a80, 0x2a9ff60, 0x18802e0 (maps +0x3fa8/+0x3ff8 inline, +0x4038/+0x40a0/+0x37f0 called);
// Gs: 0x3007980 (the reverse).
pub trait Ctx { type D11; type D15; type D16; type D17; type D19; type D22; }
pub struct Fs;
impl Ctx for Fs {
    type D11 = Mod<VecDeque<U<6>>, BTreeMap<U<3>, U<3>>>;
    type D15 = Mod<VecDeque<U<7>>, BTreeMap<U<3>, U<4>>>;
    type D16 = Mod<Q24fce00, M2479aa0>;
    type D17 = Mod<VecDeque<U<10>>, M2479f10>;
    type D19 = Mod<VecDeque<[u8; 41]>, M2479680>;
    type D22 = W22<M2470ac0>;
}
leaf!(M3938130, n115_3938130, U<3>);
leaf!(K16, n115_k16, U<3>);
leaf!(V16, n115_v16, U<4>);
leaf!(M3932310, n115_3932310, U<3>);
pub struct Gs;
impl Ctx for Gs {
    type D11 = Mod<VecDeque<U<6>>, M3938130>;
    type D15 = Mod<VecDeque<U<7>>, M3932310>;
    type D16 = Mod<VecDeque<(K16, V16)>, BTreeMap<K16, V16>>;
    type D17 = Mod<VecDeque<U<10>>, BTreeMap<U<5>, U<5>>>;
    type D19 = Mod<VecDeque<[u8; 41]>, BTreeMap<[u8; 20], [u8; 21]>>;
    type D22 = W22<BTreeMap<U<3>, U<3>>>;
}
#[repr(C)] pub struct W29(Option<Box<dyn Tr>>, U<8>);

pub struct Outer<B, X0, C: Ctx = Fs> {
    d0: X0,
    d1: Vec<E512>,
    d2: Vec<E288>,
    d3: F3,
    d4: F4,
    d5: W5,
    d6: F6,
    d7: F7,
    d8: F8,
    d9: F9,
    d10: Mod<VecDeque<E48>, BTreeMap<String, U<3>>>,
    d11: C::D11,
    d12: Pad<Mod<VecDeque<(u64, (Option<Vec<U<3>>>, u64))>, BTreeMap<u64, (Option<Vec<U<3>>>, u64)>>, 2>,
    d13: B,
    d14: F14,
    d15: C::D15,
    d16: C::D16,
    d17: C::D17,
    d18: Pad<Mod<VecDeque<(K18, V18)>, BTreeMap<K18, V18>>, 5>,
    d19: C::D19,
    d20: F20,
    d21: F21,
    d22: C::D22,
    d23: Pad<Mod<VecDeque<U<4>>, BTreeMap<U<2>, U<2>>>, 18>,
    d24: VecDeque<E40>,
    d25: F25,
    d26: F26,
    d27: F27,
    d28: F28,
    d29: W29,
}


leaf!(FeeLeaf3, n115_2ab4c70, u, (Cap, U<47>));
pub type L3 = Locus<FeeLeaf3, L1Map<User, V48>>;
pub type Ex = Outer<F13h, L3>;
#[no_mangle] pub static K_EX: unsafe fn(*mut Ex) = std::ptr::drop_in_place::<Ex>;
const _: () = assert!(size_of::<Ex>() == 0x27a8);
// The block-building instance: a 0xb70-byte field after the maps of the locus and the 0x26e8-byte context.
leaf!(FeeLeaf4, n115_2ab4c70, u, (Cap, U<47>));
leaf!(Ext, n115_5a4ac60, (T64, U<365>));
leaf!(F13, n115_2ab4180, (T64, U<1244>));
pub type L4 = Locus<FeeLeaf4, L1Map<User, V48>, Ext>;
pub type Ex4 = Outer<F13, L4>;
#[no_mangle] pub static K_EX4: unsafe fn(*mut Ex4) = std::ptr::drop_in_place::<Ex4>;

// The same instance dropped through a by-value box (0x5a52a00), which also frees its 0x4e38 bytes.
leaf!(FeeLeaf5, n115_2ab4c70, u, (Cap, U<47>));
pub type Ex5 = Outer<F13, Locus<FeeLeaf5, L1Map<User, V48>, Ext>>;
#[no_mangle] #[inline(never)] pub fn n115_take_5a52a00(b: Box<Ex5>) { drop(b) }
const _: () = assert!(size_of::<Ex5>() == 0x4e38);
// The block-building instance of the 0x42c8-byte struct with the locus drop out of line (0x5642360).
leaf!(F0, n115_2ac4810, (T64, U<371>));
leaf!(F13o, n115_2ab4180, u, (T64, U<1244>));
pub type Ex6 = Outer<F13o, F0>;
#[no_mangle] pub static K_EX6: unsafe fn(*mut Ex6) = std::ptr::drop_in_place::<Ex6>;

macro_rules! users { ($($a:ident $b:ident $k:ty, $v:ty);* $(;)?) => { $(
    #[inline(never)] pub fn $a(m: BTreeMap<$k, $v>) { for (k, _v) in m { black_box(k); } }
    #[inline(never)] pub fn $b(m: BTreeMap<$k, $v>, n: &mut u64) { for (k, _v) in m { *n += 1; black_box(k); } }
)* pub fn keep_users() { $( black_box($a as fn(_)); black_box($b as fn(_, _)); )* } }; }
users!(a1 a2 User, V48; c1 c2 User, u64; f1 f2 u64, u64; ua1 ua2 U<1>, U<1>; ub1 ub2 U<3>, U<3>; uc1 uc2 U<3>, U<4>; ud1 ud2 U<2>, U<2>; ue1 ue2 u64, (Option<Vec<U<3>>>, u64); uf1 uf2 U<5>, U<5>; ug1 ug2 [u8; 20], [u8; 21]; eat eat2 K18, V18; eat3 eat4 K16, V16);
#[inline(never)] pub fn s1(m: BTreeSet<User>) { for k in m { black_box(k); } }
#[inline(never)] pub fn s2(m: BTreeSet<User>, n: &mut u64) { for k in m { *n += 1; black_box(k); } }
fn main() { keep_users(); black_box(s1 as fn(_)); black_box(s2 as fn(_, _)); unsafe { black_box(std::ptr::read_volatile(&raw const K_LOCUS)); black_box(std::ptr::read_volatile(&raw const K_LOCUS2)); black_box(std::ptr::read_volatile(&raw const K_FEES)); black_box(std::ptr::read_volatile(&raw const K_EX)); black_box(std::ptr::read_volatile(&raw const K_EX4)); black_box(std::ptr::read_volatile(&raw const K_EX6)); black_box(n115_take_5a52a00 as fn(_)); } }
