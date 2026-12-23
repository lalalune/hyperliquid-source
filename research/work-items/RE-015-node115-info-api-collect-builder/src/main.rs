#![allow(dead_code)]
// Clean-room layout model of the #115 info-api builder at 0x2b91db0 (479 bytes).
//
// Observed in #115 (static disassembly only): the function reads a Vec of 0xa0-byte rows at +0x168, a Vec of
// 0x78-byte rows at +0x1b0, a two-variant enum at +0x218 whose first word is a VecDeque capacity (niche value
// i64::MIN selects a BTreeMap at +0x220..+0x238; deque rows are 0x68 bytes) and an f64 at +0x248. It returns
// {Vec, Vec, Vec, f64} built by three out-of-line collect calls (0x2371da0, 0x236e390, 0x2374fc0).
// Everything else here is a stand-in: type names, row contents, closure bodies and the padding arrays are
// inferred or invented; only the layouts, the iterator shapes and the drop/unwind structure are fixed by #115.
// The generic col function keeps each collect out of line, as the three collect functions are in #115 (one
// caller each, placed in another part of .text); it has the same signature and ABI as FromIterator::from_iter.

use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
pub struct A160(pub [u64; 20]);
pub struct B120(pub [u64; 15]);
pub struct X90(pub [u64; 27]);
pub enum MapOrDeque<K, V> { Deque(VecDeque<(K, V)>), Map(BTreeMap<K, V>) }
pub enum MIter<'a, K, V> { Map(btree_map::Iter<'a, K, V>), Deque(vec_deque::Iter<'a, (K, V)>) }
impl<'a, K, V> Iterator for MIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self { MIter::Map(i) => i.next(), MIter::Deque(i) => i.next().map(|e| (&e.0, &e.1)) }
    }
}
impl<K, V> MapOrDeque<K, V> {
    #[inline]
    pub fn iter(&self) -> MIter<'_, K, V> {
        match self { MapOrDeque::Deque(d) => MIter::Deque(d.iter()), MapOrDeque::Map(m) => MIter::Map(m.iter()) }
    }
}
#[repr(C)]
pub struct Src {
    pub p0: [u64; 18],
    pub f90: X90,
    pub v1: Vec<A160>,
    pub p1: [u64; 6],
    pub v2: Vec<B120>,
    pub p2: [u64; 10],
    pub m: MapOrDeque<u64, [u64; 12]>,
    pub p3: [u64; 2],
    pub d: f64,
}
pub struct Ctx;
#[inline(never)] pub fn col<T, I: Iterator<Item = T>>(i: I) -> Vec<T> { i.collect() }
pub struct Out { pub a: Vec<RA>, pub b: Vec<RB>, pub c: Vec<RC>, pub d: f64 }
pub struct RA(pub String, pub u64);
pub struct RB(pub String, pub u64);
pub struct RC(pub String, pub u64);
#[inline(never)] pub fn fa(x: &A160, f: &X90, c: &Ctx) -> RA { let _ = c; RA(String::new(), x.0[0] + f.0[1]) }
#[inline(never)] pub fn fb(x: &B120) -> RB { RB(String::new(), x.0[0]) }
#[inline(never)] pub fn fc(k: &u64, v: &[u64; 12]) -> RC { RC(String::new(), *k + v[0]) }
impl Src {
    #[inline(never)]
    pub fn build(&self) -> Out {
        let ctx = Ctx; let r = &ctx; let f90 = &self.f90;
        let ia = self.v1.iter().map(move |x| { let r = r; fa(x, f90, r) });
        let a = col(ia);
        let b = col(self.v2.iter().map(fb));
        let ic = self.m.iter().map(|(k, v)| fc(k, v));
        let c = col(ic);
        Out { a, b, c, d: self.d }
    }
}

#[inline(never)] pub fn ext_drop(p: *mut u8) { std::hint::black_box(p); if std::hint::black_box(false) { panic!() } }

impl Drop for RB { fn drop(&mut self) { ext_drop(self as *mut _ as *mut u8) } }
impl Drop for RC { fn drop(&mut self) { ext_drop(self as *mut _ as *mut u8) } }

fn main() {
    let f: fn(&Src) -> Out = Src::build;
    std::hint::black_box(f);
}
