#![allow(dead_code)]
// harness-h: crate l1map_rows_ua of RE-010-i3919-exchange-l1map-row-clones (its types.rs inlined, its run() pins and pad()),
// plus the 192-byte row R192 and its first pin. The other pins and pad() only steer how rustc splits the codegen units;
// with them VecDeque<R192>::clone keeps the slice-walk form of node 0x5845e40. R192 and Blob are layout stand-ins.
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

// 0x50f2790: rows (A, C1)
#[derive(Clone)]
pub struct C1 {
    name: String,
    x: u64,
    m: M1,
    y: u64,
    z: u64,
}
// 0x50f4b70: rows (u32, C6)
#[derive(Clone)]
pub struct C6 {
    name: String,
    m: M1,
    x: u64,
}
// 0x50f60e0: rows ([u64; 4], C7)
#[derive(Clone)]
pub struct C7 {
    n: String,
    o: String,
    m: M1,
    x: u64,
    r: [u32; 3],
    a: A,
    b: bool,
}
// 0x50f6bf0: rows (A, C8)
#[derive(Clone)]
pub struct C8 {
    x: u64,
    n: String,
    b: bool,
    m: M1,
    y: [u32; 3],
}
// 0x50f71d0: rows (u64, C9)
#[derive(Clone)]
pub struct C9 {
    m: M1,
    n: M2,
    s: B1,
}
// 0x50f7580: rows (u64, C10)
#[derive(Clone)]
pub struct C10 {
    e: bool,
    m: M1,
    x: u64,
    n: M2,
    a: A,
    b: A,
    c: A,
    d: A,
}
// 0x50f78f0 and 0x50f7e90: rows (A, C11)
#[derive(Clone)]
pub struct C11 {
    s: B1,
    q: VecDeque<u64>,
    n: M2,
}
// 0x50f8180: rows ((u64, u64), (u64, C12))
#[derive(Clone)]
pub struct C12 {
    m: M1,
    s: B1,
}
// 0x50f3920 and copies: rows P2; 0x50f2cc0 and copies: rows ([u64; 4], P2)
#[derive(Clone)]
pub struct P2 {
    a: M1,
    b: M2,
}
// part of the rows behind 0x582dc10 and 0x52357f0
#[derive(Clone)]
pub struct P12 {
    a: M1,
    b: MN,
}
// 0x50f2a30: rows (String, S1)
#[derive(Clone)]
pub struct S1 {
    b: u8,
    x: Option<u64>,
    o: Option<String>,
    w: u16,
}
// 0x50f3bd0: rows (A, S2)
#[derive(Clone)]
pub struct S2 {
    c: u32,
    n: String,
    o: String,
    e: bool,
    x: u64,
    a: A,
}
// parent 0x583fc70: rows (u64, S4)
#[derive(Clone)]
pub struct S4 {
    n: String,
    o: String,
    p: Option<String>,
    v: Vec<String>,
    x: u64,
    y: u32,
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

#[derive(Clone)]
pub struct Blob { h: [u8; 32], a: A, b: bytes::Bytes }
#[derive(Clone)]
pub struct R192 { n: u64, a: A, b: A, k: [u64; 4], c: A, o: Option<Blob> }


#[inline(never)]
pub fn run() {
    black_box(<VecDeque<R192> as Clone>::clone as fn(&VecDeque<R192>) -> VecDeque<R192>);
    black_box(<VecDeque<([u64;4],C7)> as Clone>::clone as fn(&VecDeque<([u64;4],C7)>) -> VecDeque<([u64;4],C7)>);
    black_box(<VecDeque<(u64,S4)> as Clone>::clone as fn(&VecDeque<(u64,S4)>) -> VecDeque<(u64,S4)>);
    black_box(<VecDeque<(A,C1)> as Clone>::clone as fn(&VecDeque<(A,C1)>) -> VecDeque<(A,C1)>);
    black_box(<VecDeque<(u32,C6)> as Clone>::clone as fn(&VecDeque<(u32,C6)>) -> VecDeque<(u32,C6)>);
    black_box(<VecDeque<(A,C8)> as Clone>::clone as fn(&VecDeque<(A,C8)>) -> VecDeque<(A,C8)>);
    black_box(<VecDeque<(u64,C9)> as Clone>::clone as fn(&VecDeque<(u64,C9)>) -> VecDeque<(u64,C9)>);
    black_box(<VecDeque<(u64,C10)> as Clone>::clone as fn(&VecDeque<(u64,C10)>) -> VecDeque<(u64,C10)>);
    black_box(<VecDeque<(A,C11)> as Clone>::clone as fn(&VecDeque<(A,C11)>) -> VecDeque<(A,C11)>);
    black_box(<VecDeque<([u64;3],C12)> as Clone>::clone as fn(&VecDeque<([u64;3],C12)>) -> VecDeque<([u64;3],C12)>);
    black_box(<VecDeque<P2> as Clone>::clone as fn(&VecDeque<P2>) -> VecDeque<P2>);
    black_box(<VecDeque<([u64;4],P2)> as Clone>::clone as fn(&VecDeque<([u64;4],P2)>) -> VecDeque<([u64;4],P2)>);
}

#[inline(never)]
pub fn pad() {
    black_box(<BTreeMap<u32, [u8; 1]> as Clone>::clone as fn(&BTreeMap<u32, [u8; 1]>) -> BTreeMap<u32, [u8; 1]>);
    black_box(<BTreeMap<u32, [u8; 8]> as Clone>::clone as fn(&BTreeMap<u32, [u8; 8]>) -> BTreeMap<u32, [u8; 8]>);
    black_box(VecDeque::<[u8; 3]>::make_contiguous as fn(&mut VecDeque<[u8; 3]>) -> &mut [[u8; 3]]);
    black_box(VecDeque::<[u8; 8]>::make_contiguous as fn(&mut VecDeque<[u8; 8]>) -> &mut [[u8; 8]]);
    black_box(VecDeque::<[u8; 13]>::make_contiguous as fn(&mut VecDeque<[u8; 13]>) -> &mut [[u8; 13]]);
    black_box(VecDeque::<[u8; 18]>::make_contiguous as fn(&mut VecDeque<[u8; 18]>) -> &mut [[u8; 18]]);
    black_box(VecDeque::<[u8; 23]>::make_contiguous as fn(&mut VecDeque<[u8; 23]>) -> &mut [[u8; 23]]);
    black_box(VecDeque::<[u8; 28]>::make_contiguous as fn(&mut VecDeque<[u8; 28]>) -> &mut [[u8; 28]]);
    black_box(VecDeque::<[u8; 33]>::make_contiguous as fn(&mut VecDeque<[u8; 33]>) -> &mut [[u8; 33]]);
    black_box(VecDeque::<[u8; 38]>::make_contiguous as fn(&mut VecDeque<[u8; 38]>) -> &mut [[u8; 38]]);
}
