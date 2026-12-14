#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]
//! Wave-21 lane `im_small` harness: independently authored callers of unmodified
//! `indexmap 2.7.1` code. Harness types below are designed to have the same *layout*
//! (size, field offsets, niche) as inferred from the target's disassembly; they are not
//! claims about the node's real types.

use core::hint::black_box;
use std::collections::hash_map::{DefaultHasher, RandomState};
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hash};

use indexmap::IndexMap;

// ---------------------------------------------------------------------------
// Value shapes for `Entry::or_default` (24-byte niche-free key).
// Field groupings (nested structs) reproduce the observed field offsets; rustc
// sorts niche-carrying fields first, so a plain word between two Vecs needs nesting.
// ---------------------------------------------------------------------------

#[derive(Default, Clone)]
pub struct VW {
    pub v: Vec<u64>,
    pub w: u64,
}
#[derive(Default, Clone)]
pub struct VWW {
    pub v: Vec<u64>,
    pub w: u64,
    pub x: u64,
}

/// 0x50 B: Vec, word, Vec, 3 words.
#[derive(Default, Clone)]
pub struct V50 {
    pub p: VW,
    pub c: Vec<u64>,
    pub d: u64,
    pub e: u64,
    pub f: u64,
}
/// 0x50 B: alternative grouping.
#[derive(Default, Clone)]
pub struct V50b {
    pub p: VW,
    pub q: VW,
    pub e: u64,
    pub f: u64,
}

/// 0xe0 B: tagged Option (0x80), Vec, word, Vec, word, u32, Option<[u8; 20]>.
#[derive(Default, Clone)]
pub struct VE0 {
    pub o: Option<[u64; 15]>,
    pub p: VW,
    pub c: Vec<u64>,
    pub d: u64,
    pub e: u32,
    pub f: Option<[u8; 20]>,
}
/// Same layout, small fields declared first.
#[derive(Default, Clone)]
pub struct VE0b {
    pub f: Option<[u8; 20]>,
    pub o: Option<[u64; 15]>,
    pub p: VW,
    pub e: u32,
    pub q: VW,
}
/// Same layout, two nested pairs.
#[derive(Default, Clone)]
pub struct VE0c {
    pub o: Option<[u64; 15]>,
    pub p: VW,
    pub q: VW,
    pub e: u32,
    pub f: Option<[u8; 20]>,
}

/// 0x38 B: Vec of 32-byte PODs + crates.io hashbrown set with a zero-sized hasher builder.
#[derive(Default, Clone)]
pub struct A38 {
    pub v: Vec<[u64; 4]>,
    pub s: hashbrown::HashSet<u64, BuildHasherDefault<DefaultHasher>>,
}
/// 0x48 B: Vec + crates.io hashbrown map with std RandomState.
#[derive(Default, Clone)]
pub struct B48 {
    pub v: Vec<u64>,
    pub m: hashbrown::HashMap<u64, u64, RandomState>,
}
/// 0x80 B: nested pair.
#[derive(Default, Clone)]
pub struct V80 {
    pub a: A38,
    pub b: B48,
}
/// 0x38 B / 0x48 B std-collections variants (kept for comparison).
#[derive(Default, Clone)]
pub struct A38s {
    pub v: Vec<[u64; 4]>,
    pub s: HashSet<u64, BuildHasherDefault<DefaultHasher>>,
}
#[derive(Default, Clone)]
pub struct B48s {
    pub v: Vec<u64>,
    pub m: HashMap<u64, u64>,
}
#[derive(Default, Clone)]
pub struct V80s {
    pub a: A38s,
    pub b: B48s,
}

/// 0x40 B: six words, a chrono `NaiveDateTime`, bool, Option<bool>, u8.
#[derive(Default, Clone)]
pub struct V40 {
    pub a: u64,
    pub b: u64,
    pub c: u64,
    pub d: u64,
    pub e: u64,
    pub f: u64,
    pub t: chrono::NaiveDateTime,
    pub x: bool,
    pub y: Option<bool>,
    pub z: u8,
}
/// 0x78 B: (Vec, 2 words), Vec, 5 words, `NaiveDateTime`.
#[derive(Default, Clone)]
pub struct V78 {
    pub p: VWW,
    pub c: Vec<u64>,
    pub d: [u64; 5],
    pub t: chrono::NaiveDateTime,
}
#[derive(Default, Clone)]
pub struct V78b {
    pub p: VWW,
    pub c: Vec<u64>,
    pub d0: u64,
    pub d1: u64,
    pub d2: u64,
    pub d3: u64,
    pub d4: u64,
    pub t: chrono::NaiveDateTime,
}
/// 0x18 B: word + `NaiveDateTime`.
#[derive(Default, Clone)]
pub struct WT {
    pub w: u64,
    pub t: chrono::NaiveDateTime,
}
/// 0xc8 B: two (word, NaiveDateTime) pairs and 19 zero words.
#[derive(Default, Clone)]
pub struct VC8 {
    pub a: WT,
    pub b: WT,
    pub r: [u64; 19],
}

/// V78 with the lone words declared first (IR store order follows declaration order).
#[derive(Default, Clone)]
pub struct V78c {
    pub d1: u64,
    pub p: VWW,
    pub q: VW,
    pub t: chrono::NaiveDateTime,
    pub d2: u64,
    pub d3: u64,
    pub d4: u64,
}
#[derive(Default, Clone)]
pub struct V78d {
    pub d1: u64,
    pub p: VWW,
    pub q: VW,
    pub d2: u64,
    pub d3: u64,
    pub d4: u64,
    pub t: chrono::NaiveDateTime,
}
/// (NaiveDateTime, word) declared time-first; same layout as `WT`.
#[derive(Default, Clone)]
pub struct TW {
    pub t: chrono::NaiveDateTime,
    pub w: u64,
}
#[derive(Default, Clone)]
pub struct VC8b {
    pub r: [u64; 19],
    pub a: WT,
    pub b: WT,
}
#[derive(Default, Clone)]
pub struct VC8c {
    pub a: TW,
    pub b: TW,
    pub r: [u64; 19],
}
#[derive(Default, Clone)]
pub struct VC8d {
    pub r: [u64; 19],
    pub a: TW,
    pub b: TW,
}
/// V40 permutations.
#[derive(Default, Clone)]
pub struct V40b {
    pub t: chrono::NaiveDateTime,
    pub x: bool,
    pub y: Option<bool>,
    pub z: u8,
    pub a: u64,
    pub b: u64,
    pub c: u64,
    pub d: u64,
    pub e: u64,
    pub f: u64,
}
#[derive(Default, Clone)]
pub struct V40c {
    pub a: u64,
    pub b: u64,
    pub t: chrono::NaiveDateTime,
    pub x: bool,
    pub y: Option<bool>,
    pub z: u8,
    pub c: u64,
    pub d: u64,
    pub e: u64,
    pub f: u64,
}

/// Time wrappers with the same 12-byte layout as `NaiveDateTime`; their `Default`s
/// are written independently (derived constant vs. computed via chrono functions).
#[derive(Default, Clone, Copy)]
pub struct TD(pub chrono::NaiveDateTime);
#[derive(Clone, Copy)]
pub struct TF(pub chrono::NaiveDateTime);
impl Default for TF {
    fn default() -> Self {
        TF(chrono::DateTime::from_timestamp(0, 0).unwrap().naive_utc())
    }
}
#[derive(Default, Clone, Copy)]
pub struct TU(pub chrono::DateTime<chrono::Utc>);

#[derive(Default, Clone)]
pub struct V40g<T> {
    pub a: u64,
    pub b: u64,
    pub c: u64,
    pub d: u64,
    pub t: T,
    pub x: bool,
    pub y: Option<bool>,
    pub z: u8,
    pub e: u64,
    pub f: u64,
}
#[derive(Default, Clone)]
pub struct V78g<T> {
    pub d1: u64,
    pub p: VWW,
    pub q: VW,
    pub t: T,
    pub d2: u64,
    pub d3: u64,
    pub d4: u64,
}
#[derive(Default, Clone)]
pub struct WTg<T> {
    pub w: u64,
    pub t: T,
}
#[derive(Default, Clone)]
pub struct VC8g<T> {
    pub a: WTg<T>,
    pub b: WTg<T>,
    pub r: [u64; 19],
}

#[derive(Default, Clone)]
pub struct TWg<T> {
    pub t: T,
    pub w: u64,
}
#[derive(Default, Clone)]
pub struct VC8h<T> {
    pub a: TWg<T>,
    pub b: TWg<T>,
    pub r: [u64; 19],
}
#[derive(Default, Clone)]
pub struct VC8i<T> {
    pub r: [u64; 19],
    pub a: WTg<T>,
    pub b: WTg<T>,
}
#[derive(Default, Clone)]
pub struct VC8j<T> {
    pub a: WTg<T>,
    pub r: [u64; 19],
    pub b: WTg<T>,
}

/// VC8 with the 19 trailing words as individual fields.
#[derive(Default, Clone)]
pub struct VC8k<T> {
    pub a: WTg<T>,
    pub b: WTg<T>,
    pub r0: u64,
    pub r1: u64,
    pub r2: u64,
    pub r3: u64,
    pub r4: u64,
    pub r5: u64,
    pub r6: u64,
    pub r7: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub r16: u64,
    pub r17: u64,
    pub r18: u64,
}
/// VC8 with 19 trailing words split into arrays.
#[derive(Default, Clone)]
pub struct VC8m<T> {
    pub a: WTg<T>,
    pub b: WTg<T>,
    pub r: [u64; 8],
    pub s: [u64; 8],
    pub u: [u64; 3],
}

const _: () = {
    assert!(core::mem::size_of::<V50>() == 0x50);
    assert!(core::mem::size_of::<V50b>() == 0x50);
    assert!(core::mem::size_of::<VE0>() == 0xe0);
    assert!(core::mem::size_of::<VE0b>() == 0xe0);
    assert!(core::mem::size_of::<VE0c>() == 0xe0);
    assert!(core::mem::size_of::<V80>() == 0x80);
    assert!(core::mem::size_of::<V40>() == 0x40);
    assert!(core::mem::size_of::<V78>() == 0x78);
    assert!(core::mem::size_of::<VC8>() == 0xc8);
    assert!(core::mem::offset_of!(V50, c) == 0x20);
    assert!(core::mem::offset_of!(VE0, p) == 0x80);
    assert!(core::mem::offset_of!(VE0, c) == 0xa0);
    assert!(core::mem::offset_of!(VE0, e) == 0xc0);
    assert!(core::mem::offset_of!(VE0, f) == 0xc4);
    assert!(core::mem::offset_of!(V78, c) == 0x28);
    assert!(core::mem::offset_of!(V78, t) == 0x68);
    assert!(core::mem::offset_of!(V78c, q) == 0x28);
    assert!(core::mem::offset_of!(V78c, d1) == 0x48);
    assert!(core::mem::offset_of!(V78c, t) == 0x68);
    assert!(core::mem::offset_of!(VC8b, a) == 0x00);
    assert!(core::mem::offset_of!(VC8d, a) == 0x00);
    assert!(core::mem::offset_of!(TW, w) == 0x00);
    assert!(core::mem::offset_of!(V40, t) == 0x30);
};

/// 24-byte keys without a large niche.
#[derive(Default, Clone, PartialEq, Eq, Hash)]
pub struct K24(pub [u64; 3]);
#[derive(Default, Clone, PartialEq, Eq, Hash)]
pub struct K24b(pub [u8; 24]);
/// 20-byte, byte-aligned key (address-like); bucket layout then places it last.
#[derive(Default, Clone, PartialEq, Eq, Hash)]
pub struct K20(pub [u8; 20]);

#[cold]
#[inline(never)]
fn cold_mark() {
    black_box(());
}

#[inline(never)]
fn ex_or_default<K, V>(m: &mut IndexMap<K, V, RandomState>, ks: &[K]) -> usize
where
    K: Hash + Eq + Clone,
    V: Default,
{
    let mut n = 0usize;
    for k in ks {
        let v = m.entry(k.clone()).or_default();
        black_box(&*v);
        n += 1;
    }
    if black_box(n) == 7 {
        cold_mark();
        let v = m.entry(ks[0].clone()).or_default();
        black_box(&*v);
    }
    n
}

#[inline(never)]
fn ex_or_default_cold<K, V>(m: &mut IndexMap<K, V, RandomState>, k: K) -> usize
where
    K: Hash + Eq + Clone,
    V: Default,
{
    if black_box(m.len()) > 3 {
        cold_mark();
        let v = m.entry(k).or_default();
        black_box(&*v);
        return 1;
    }
    0
}

#[inline(never)]
fn run_or_default<K, V>(seed: usize)
where
    K: Hash + Eq + Clone + Default,
    V: Default,
{
    let mut m: IndexMap<K, V, RandomState> = IndexMap::with_capacity_and_hasher(seed, RandomState::new());
    let ks: Vec<K> = (0..seed).map(|_| K::default()).collect();
    black_box(ex_or_default(&mut m, &ks));
    black_box(ex_or_default_cold(&mut m, K::default()));
    black_box(&mut m);
}

// ---------------------------------------------------------------------------
// `IndexMap::get` over 16-byte keys with an 8-byte value.
// ---------------------------------------------------------------------------

#[inline(never)]
fn ex_get<K, V>(seed: usize)
where
    K: Hash + Eq + Default + Clone,
    V: Default,
{
    let mut m: IndexMap<K, V, RandomState> = IndexMap::with_capacity_and_hasher(seed, RandomState::new());
    m.insert(K::default(), V::default());
    let k = black_box(K::default());
    black_box(m.get(&k).is_some());
    black_box(m.get_index_of(&k));
    black_box(m.contains_key(&k));
    black_box(&mut m);
}

#[derive(Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct H16(pub [u8; 16]);
#[derive(Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct U2(pub [u64; 2]);

pub fn run_all(x: &[u8]) -> usize {
    let n = x.len();
    run_or_default::<K24, V50>(n);
    run_or_default::<K24, V50b>(n);
    run_or_default::<K24, VE0>(n);
    run_or_default::<K24, VE0b>(n);
    run_or_default::<K24, VE0c>(n);
    run_or_default::<K24, V80>(n);
    run_or_default::<K24, V80s>(n);
    run_or_default::<K24, V40>(n);
    run_or_default::<K24, V78>(n);
    run_or_default::<K24, V78b>(n);
    run_or_default::<K24, VC8>(n);
    run_or_default::<K20, V40>(n);
    run_or_default::<K20, V40b>(n);
    run_or_default::<K20, V40c>(n);
    run_or_default::<K24, V78c>(n);
    run_or_default::<K24, V78d>(n);
    run_or_default::<K24, VC8b>(n);
    run_or_default::<K24, VC8c>(n);
    run_or_default::<K24, VC8d>(n);
    run_or_default::<K20, V40g<TD>>(n);
    run_or_default::<K20, V40g<TF>>(n);
    run_or_default::<K20, V40g<TU>>(n);
    run_or_default::<K24, V78g<TF>>(n);
    run_or_default::<K24, V78g<TU>>(n);
    run_or_default::<K24, VC8g<TF>>(n);
    run_or_default::<K24, VC8g<TU>>(n);
    run_or_default::<K24, VC8h<TF>>(n);
    run_or_default::<K24, VC8h<TU>>(n);
    run_or_default::<K24, VC8i<TF>>(n);
    run_or_default::<K24, VC8i<TU>>(n);
    run_or_default::<K24, VC8j<TF>>(n);
    run_or_default::<K24, VC8j<TU>>(n);
    run_or_default::<K24, VC8k<TD>>(n);
    run_or_default::<K24, VC8k<TF>>(n);
    run_or_default::<K24, VC8k<TU>>(n);
    run_or_default::<K24, VC8m<TF>>(n);
    run_or_default::<K24, VC8m<TU>>(n);
    ex_get::<u128, u64>(n);
    ex_get::<H16, u64>(n);
    ex_get::<U2, u64>(n);
    ex_get::<[u8; 16], u64>(n);
    black_box(n)
}
