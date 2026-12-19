// Final crate of the probe, compiled by build.sh and never run. Layout stand-ins for the 0x42c8-byte boxed value
// that node #115 0x2ac3a80 drops (it owns a Vec of PerpDex). Names do not matter, only size, alignment, niche,
// drop glue and declaration order. A field whose node drop is an out-of-line call is a leaf: its Drop calls a
// function named after the node callee (n115_<address>), defined here and kept out of line.
#![allow(dead_code, non_camel_case_types)]
use dep::*;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::mem::{ManuallyDrop, MaybeUninit};

pub type U<const N: usize> = [u64; N];
type P = *mut u8;
extern "Rust" { fn sink(a: u32, p: P); }

macro_rules! leaf {
    ($n:ident, $f:ident, $p:ty) => {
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

// Niche classes. rustc places the fields of a repr(Rust) struct (all 8-aligned here) by largest niche first, then
// by niche offset, then in declaration order. The node offsets fall into four such classes:
// A: a 64-bit tag with one value (2^64 - 1 invalid values); B: a capacity (2^63); C: a capacity with one value
// taken (2^63 - 1); D: a bool at +0x18 (254), or a Box<dyn> option (1).
#[repr(u64)] #[derive(Clone, Copy)] pub enum T64 { A }
pub type Cap = ManuallyDrop<Vec<u8>>;

// Class A leaves (T64 first).
leaf!(F0, n115_2ac4810, (T64, U<371>));       // +0x0     size 0xba0
leaf!(F6, n115_2aafd80, (T64, U<60>));        // +0xba0   size 0x1e8
leaf!(F8, n115_2ab7b50, (T64, U<111>));       // +0xd88   size 0x380
leaf!(F13, n115_2ab4180, (T64, U<1244>));     // +0x1108  size 0x26e8 (0x2ac3a80: block-building context)
leaf!(F13h, n115_2ac2800, (T64, U<376>));     // +0x1108  size 0xbc8  (0x2a9ff60: HyperEvm)
leaf!(F13e, n115_2ac2800, u, (T64, U<376>));  // the same, a second type for the out-of-line copy (0x18802e0)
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

pub struct Outer<B, C: Ctx = Fs> {
    d0: F0,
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

#[cfg(layout)]
pub fn layout() {
    use std::mem::offset_of;
    type O = Outer<F13>;
    let o = [offset_of!(O, d0), offset_of!(O, d1), offset_of!(O, d2), offset_of!(O, d3), offset_of!(O, d4),
             offset_of!(O, d5), offset_of!(O, d6), offset_of!(O, d7), offset_of!(O, d8), offset_of!(O, d9),
             offset_of!(O, d10), offset_of!(O, d11), offset_of!(O, d12), offset_of!(O, d13), offset_of!(O, d14),
             offset_of!(O, d15), offset_of!(O, d16), offset_of!(O, d17), offset_of!(O, d18), offset_of!(O, d19),
             offset_of!(O, d20), offset_of!(O, d21), offset_of!(O, d22), offset_of!(O, d23), offset_of!(O, d24),
             offset_of!(O, d25), offset_of!(O, d26), offset_of!(O, d27), offset_of!(O, d28), offset_of!(O, d29)];
    for (i, x) in o.iter().enumerate() { println!("d{} {:#x}", i, x); }
    println!("size {:#x}", std::mem::size_of::<O>());
}

// The node passes the box pointer itself (argument promotion of the box drop); a by-value box has that ABI.
#[no_mangle] #[inline(never)]
pub fn n115_take_2ac3a80(b: Box<Outer<F13>>) { drop(b) }
#[no_mangle] #[inline(never)]
pub fn n115_take_2a9ff60(b: Box<Outer<F13h>>) { drop(b) }


// 0x18802e0 and its copies: drop_in_place::<Outer<HyperEvm>> itself, out of line (no box to free).
#[no_mangle] #[used]
pub static N115_KEEP_18802E0: unsafe fn(*mut Outer<F13e>) = std::ptr::drop_in_place::<Outer<F13e>>;
// 0x3007980 and its copies: drop_in_place of the HyperEvm instance in the other inlining context.
leaf!(F13g, n115_2ac2800, u, (T64, U<376>));
#[no_mangle] #[used]
pub static N115_KEEP_3007980: unsafe fn(*mut Outer<F13g, Gs>) = std::ptr::drop_in_place::<Outer<F13g, Gs>>;

// Other consumers of the K18/V18 map keep drop_in_place::<btree_map::IntoIter<K18, V18>> out of line, so the
// owner builds the IntoIter on its stack and calls it, as the node does at +0x4058 (without them: 3,368 bytes).
#[inline(never)]
pub fn eat(m: BTreeMap<K18, V18>) { for x in m { black_box(x); } }
#[inline(never)]
pub fn eat2(m: BTreeMap<K18, V18>) { for x in m.into_iter().rev() { black_box(x); } }
#[inline(never)]
pub fn eat3(m: BTreeMap<K16, V16>) { for x in m { black_box(x); } }
#[inline(never)]
pub fn eat4(m: BTreeMap<K16, V16>) { for x in m.into_iter().rev() { black_box(x); } }

// Iterating consumers give dying_next of each Copy-entry map more than one caller, which keeps it out of line as in
// the node; then the map drops inline into the owner as the IntoIter loop.
macro_rules! users { ($($a:ident $b:ident $k:ty, $v:ty);*) => { $(
    #[inline(never)] pub fn $a(m: BTreeMap<$k, $v>) { for (k, _) in m { black_box(k); } }
    #[inline(never)] pub fn $b(m: BTreeMap<$k, $v>, n: &mut u64) { for (k, _) in m { *n += 1; black_box(k); } }
)* }; }
users!(ua1 ua2 U<1>, U<1>; ub1 ub2 U<3>, U<3>; uc1 uc2 U<3>, U<4>; ud1 ud2 U<2>, U<2>; ue1 ue2 u64, (Option<Vec<U<3>>>, u64); uf1 uf2 U<5>, U<5>; ug1 ug2 [u8; 20], [u8; 21]);

fn main() {
    #[cfg(layout)] layout();
    eat(black_box(BTreeMap::new()));
    eat2(black_box(BTreeMap::new()));
    eat3(black_box(BTreeMap::new()));
    eat4(black_box(BTreeMap::new()));
    ua1(black_box(BTreeMap::new())); ua2(black_box(BTreeMap::new()), &mut 0);
    ub1(black_box(BTreeMap::new())); ub2(black_box(BTreeMap::new()), &mut 0);
    uc1(black_box(BTreeMap::new())); uc2(black_box(BTreeMap::new()), &mut 0);
    ud1(black_box(BTreeMap::new())); ud2(black_box(BTreeMap::new()), &mut 0);
    ue1(black_box(BTreeMap::new())); ue2(black_box(BTreeMap::new()), &mut 0);
    uf1(black_box(BTreeMap::new())); uf2(black_box(BTreeMap::new()), &mut 0);
    ug1(black_box(BTreeMap::new())); ug2(black_box(BTreeMap::new()), &mut 0);
    black_box(n115_take_2ac3a80 as fn(Box<Outer<F13>>));
    black_box(n115_take_2a9ff60 as fn(Box<Outer<F13h>>));
}
