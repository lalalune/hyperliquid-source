// Layout stand-ins for the rows whose copies are compared. Field order is the order in which the node clones the
// fields; names are ours. The comment above a type lists the node function that walks rows of that type.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;

// A small map is a ring of pairs, a large one a tree. The tag sits in the ring's capacity.
#[derive(Clone)]
pub enum Rep<K, V> {
    Small(VecDeque<(K, V)>),
    Big(BTreeMap<K, V>),
}
#[derive(Clone)]
pub struct L1Map<K, V>(Rep<K, V>);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct A(pub [u8; 20]);
// No value of this key exists, so the small form can only be empty (clone 0x582dc10 traps otherwise).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Nv {}
type M1 = L1Map<u64, u64>;
type M2 = L1Map<u64, [u64; 3]>;
type MN = L1Map<Nv, ()>;
type B1 = BTreeSet<u64>;

// 0x50f3920 and copies: rows P2; 0x50f2cc0 and copies: rows ([u64; 4], P2)
#[derive(Clone)]
pub struct P2 {
    a: M1,
    b: M2,
}
// Row types added by this packet. Field order is the order in which #115 clones the fields; names are ours.
type MA = L1Map<A, (M1, A)>;
// 0x561d300: rows ([u64; 2], Vec<W4>). The Vec is copied element by element, so W4 is Clone but not Copy.
#[derive(Clone)]
pub struct W4([u64; 4]);
// 0x561c640 and 0x561d770: rows (u64, Q6); 0x561d640: rows ([u64; 4], Q6). #115 copies the 32 bytes only for
// tag 0 and stores tag 1 alone otherwise, which Result's own clone gives and a derived two-variant enum does not.
#[derive(Clone)]
pub struct Q6 {
    e: Result<[u8; 32], ()>,
    m: MA,
}
// 0x561d1c0: rows ([u64; 4], Q7) and 0x5619840: rows ([u64; 8], Q7); the tag is a full word here.
#[derive(Clone)]
pub struct Q7 {
    e: Result<[u64; 4], ()>,
    m: M1,
}
// 0x561d410: rows ([u64; 3], R2); 0x56199a0: rows R2
#[derive(Clone)]
pub struct R2 {
    b: bool,
    m: M1,
}
// 0x5619b40: rows ([u64; 3], T3)
#[derive(Clone)]
pub struct T3 {
    m: M1,
    x: [u64; 3],
}
// 0x5619390: rows ([u64; 3], R5)
#[derive(Clone)]
pub struct R5 {
    x: u64,
    m: M1,
}
// Stand-in for the 0xf0-byte action key of 0x50f8430: 0x86 variants, with maps inside. It is NOT the recovered action;
// src/action.rs of RE-001-node115-alt-vote-ordering has that. Only its size, its tag range and the fact that its clone
// and drop stay separate functions matter here.
#[derive(Clone)]
pub enum Act {
    T0(u32, [u64; 29]),
    TM(M1),
    TN(M2, M1),
    S0(String, Vec<u32>, Option<String>, u64),
    S1(String, Vec<u32>, Option<String>, u64),
    S2(String, Vec<u32>, Option<String>, u64),
    S3(String, Vec<u32>, Option<String>, u64),
    S4(String, Vec<u32>, Option<String>, u64),
    S5(String, Vec<u32>, Option<String>, u64),
    S6(String, Vec<u32>, Option<String>, u64),
    S7(String, Vec<u32>, Option<String>, u64),
    S8(String, Vec<u32>, Option<String>, u64),
    S9(String, Vec<u32>, Option<String>, u64),
    S10(String, Vec<u32>, Option<String>, u64),
    S11(String, Vec<u32>, Option<String>, u64),
    S12(String, Vec<u32>, Option<String>, u64),
    S13(String, Vec<u32>, Option<String>, u64),
    S14(String, Vec<u32>, Option<String>, u64),
    S15(String, Vec<u32>, Option<String>, u64),
    S16(String, Vec<u32>, Option<String>, u64),
    S17(String, Vec<u32>, Option<String>, u64),
    S18(String, Vec<u32>, Option<String>, u64),
    S19(String, Vec<u32>, Option<String>, u64),
    V0(Vec<[u64; 2]>, u32),
    V1(Vec<[u64; 3]>, u32),
    V2(Vec<[u64; 4]>, u32),
    V3(Vec<[u64; 5]>, u32),
    V4(Vec<[u64; 6]>, u32),
    V5(Vec<[u64; 7]>, u32),
    V6(Vec<[u64; 8]>, u32),
    V7(Vec<[u64; 9]>, u32),
    V8(Vec<[u64; 10]>, u32),
    V9(Vec<[u64; 11]>, u32),
    V10(Vec<[u64; 12]>, u32),
    V11(Vec<[u64; 13]>, u32),
    U0, U1, U2, U3, U4, U5, U6, U7, U8, U9, U10, U11, U12, U13,
    U14, U15, U16, U17, U18, U19, U20, U21, U22, U23, U24, U25, U26, U27,
    U28, U29, U30, U31, U32, U33, U34, U35, U36, U37, U38, U39, U40, U41,
    U42, U43, U44, U45, U46, U47, U48, U49, U50, U51, U52, U53, U54, U55,
    U56, U57, U58, U59, U60, U61, U62, U63, U64, U65, U66, U67, U68, U69,
    U70, U71, U72, U73, U74, U75, U76, U77, U78, U79, U80, U81, U82, U83,
    U84, U85, U86, U87, U88, U89, U90, U91, U92, U93, U94, U95, U96, U97,
    U98,
}

// 0x5619a90: three generic groups. A generic group keeps its derived clone field-wise (MIR inlining cannot fold the
// field copies of an unresolved generic into one aggregate copy), its fields are laid out by alignment and cloned in
// declaration order. This gives the #115 load order u8 0x10, u16 0x38, u8 0x3a, f64 0x28, u64 0x30, u64 0x40.
#[derive(Clone)]
pub struct GenK<W, U> { w: W, a: U }
#[derive(Clone)]
pub struct GenG<B, D, E, F, C> { b: B, d: D, e: E, f: F, c: C }
#[derive(Clone)]
pub struct GenT<X, Z> { x: X, z: Z }
#[derive(Clone)]
#[repr(C)]
pub struct S1 { k: GenK<(u64, u64), u8>, g: GenG<(u64, u64), u16, u8, f64, u64>, t: GenT<u64, A> }

// 0x561d8a0: rows ActRow. Same 0xf0-byte action stand-in as Act, but no variant puts a field in bytes 4..8, so the
// tag is stored as a full word (#115 writes the None tag 0x86 as a qword). Only that and the size matter.
#[derive(Clone)]
pub enum ActW {
    T0([u64; 29]),
    TM(M1),
    TN(M2, M1),
    S0(String, Vec<u32>, Option<String>, u64),
    S1(String, Vec<u32>, Option<String>, u64),
    S2(String, Vec<u32>, Option<String>, u64),
    S3(String, Vec<u32>, Option<String>, u64),
    S4(String, Vec<u32>, Option<String>, u64),
    S5(String, Vec<u32>, Option<String>, u64),
    S6(String, Vec<u32>, Option<String>, u64),
    S7(String, Vec<u32>, Option<String>, u64),
    S8(String, Vec<u32>, Option<String>, u64),
    S9(String, Vec<u32>, Option<String>, u64),
    S10(String, Vec<u32>, Option<String>, u64),
    S11(String, Vec<u32>, Option<String>, u64),
    S12(String, Vec<u32>, Option<String>, u64),
    S13(String, Vec<u32>, Option<String>, u64),
    S14(String, Vec<u32>, Option<String>, u64),
    S15(String, Vec<u32>, Option<String>, u64),
    S16(String, Vec<u32>, Option<String>, u64),
    S17(String, Vec<u32>, Option<String>, u64),
    S18(String, Vec<u32>, Option<String>, u64),
    S19(String, Vec<u32>, Option<String>, u64),
    V0(Vec<[u64; 2]>, u64),
    V1(Vec<[u64; 3]>, u64),
    V2(Vec<[u64; 4]>, u64),
    V3(Vec<[u64; 5]>, u64),
    V4(Vec<[u64; 6]>, u64),
    V5(Vec<[u64; 7]>, u64),
    V6(Vec<[u64; 8]>, u64),
    V7(Vec<[u64; 9]>, u64),
    V8(Vec<[u64; 10]>, u64),
    V9(Vec<[u64; 11]>, u64),
    V10(Vec<[u64; 12]>, u64),
    V11(Vec<[u64; 13]>, u64),
    U0, U1, U2, U3, U4, U5, U6, U7, U8, U9, U10, U11, U12, U13,
    U14, U15, U16, U17, U18, U19, U20, U21, U22, U23, U24, U25, U26, U27,
    U28, U29, U30, U31, U32, U33, U34, U35, U36, U37, U38, U39, U40, U41,
    U42, U43, U44, U45, U46, U47, U48, U49, U50, U51, U52, U53, U54, U55,
    U56, U57, U58, U59, U60, U61, U62, U63, U64, U65, U66, U67, U68, U69,
    U70, U71, U72, U73, U74, U75, U76, U77, U78, U79, U80, U81, U82, U83,
    U84, U85, U86, U87, U88, U89, U90, U91, U92, U93, U94, U95, U96, U97,
    U98,
}
#[derive(Clone)]
#[repr(C)]
pub struct ActRow(Option<ActW>, M1);
