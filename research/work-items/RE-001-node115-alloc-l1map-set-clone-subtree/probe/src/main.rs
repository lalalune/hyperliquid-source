#![allow(dead_code)]
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use std::cmp::Ordering;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Clone)]
pub enum Rep<K, V> { Small(VecDeque<(K, V)>), Big(BTreeMap<K, V>) }
#[derive(Clone)]
pub struct L1Map<K, V>(Rep<K, V>);
type M1 = L1Map<u64, u64>;
type M2 = L1Map<u64, [u64; 3]>;
#[derive(Clone)]
pub struct P2 { a: M1, b: M2 }
impl PartialEq for P2 { fn eq(&self, _: &Self) -> bool { true } }
impl Eq for P2 {}
impl PartialOrd for P2 { fn partial_cmp(&self, o: &Self) -> Option<Ordering> { Some(self.cmp(o)) } }
impl Ord for P2 { fn cmp(&self, _: &Self) -> Ordering { Ordering::Equal } }
#[inline(never)] pub fn mc(m: &BTreeMap<P2, ()>) -> BTreeMap<P2, ()> { m.clone() }
#[inline(never)] pub fn sc(m: &BTreeSet<P2>) -> BTreeSet<P2> { m.clone() }
#[inline(never)] pub fn pc(p: &P2) -> P2 { p.clone() }
#[inline(never)] pub fn pc2(p: &Vec<P2>) -> Vec<P2> { p.clone() }
#[inline(never)] pub fn pd(p: P2) { drop(p) }
#[derive(Clone)]
pub struct V40 { b: bool, a: L1Map<P2, ()> }
#[inline(never)] pub fn oc(m: &BTreeMap<u64, V40>) -> BTreeMap<u64, V40> { m.clone() }
#[derive(Clone)]
pub struct V72 { o: Result<[u8; 32], ()>, a: L1Map<P2, [u64; 4]> }
#[inline(never)] pub fn oc72(m: &BTreeMap<u64, V72>) -> BTreeMap<u64, V72> { m.clone() }
#[derive(Clone)]
pub struct VB { n: u64, m: L1Map<[u8; 20], [u64; 3]> }
#[inline(never)] pub fn ocb(m: &BTreeMap<[u8; 20], VB>) -> BTreeMap<[u8; 20], VB> { m.clone() }
#[inline(never)] pub fn oc20(m: &BTreeMap<[u8; 20], V40>) -> BTreeMap<[u8; 20], V40> { m.clone() }
#[inline(never)] pub fn oc32(m: &BTreeMap<[u8; 32], V72>) -> BTreeMap<[u8; 32], V72> { m.clone() }
#[derive(Clone)]
pub struct W8 { o: Result<[u64; 4], ()>, a: L1Map<[u64; 4], P2> }
#[inline(never)] pub fn ow32(m: &BTreeMap<[u8; 32], W8>) -> BTreeMap<[u8; 32], W8> { m.clone() }
#[derive(Clone)]
pub struct W8b { o: Result<[u64; 4], ()>, a: L1Map<[u32; 8], P2> }
#[inline(never)] pub fn ow64(m: &BTreeMap<[u8; 64], W8b>) -> BTreeMap<[u8; 64], W8b> { m.clone() }
#[derive(Clone)]
pub struct VS { delegations: L1Map<[u8; 20], (Vec<u8>, L1Map<u64, Vec<u64>>)>, hot: [u8; 20], cold: [u8; 20] }
#[derive(Clone)]
pub struct Tm { d: i32, s: u32, f: u32 }
#[derive(Clone)]
pub struct ES { v: L1Map<[u8; 32], VS>, t: Tm }
#[derive(Clone, Copy)]
pub struct BE(u64);
#[inline(never)] pub fn oes(m: &BTreeMap<BE, ES>) -> BTreeMap<BE, ES> { m.clone() }
#[derive(Clone)]
pub struct R1 { s: BTreeSet<[u8; 20]>, n: u64 }
#[inline(never)] pub fn or1(m: &BTreeMap<[u8; 20], R1>) -> BTreeMap<[u8; 20], R1> { m.clone() }
pub struct PW { a: Vec<u8>, b: Vec<u8>, c: L1Map<u64, [u64; 4]>, d: [u64; 6] }
impl Clone for PW { #[inline(never)] fn clone(&self) -> Self { PW { a: self.a.clone(), b: self.b.clone(), c: self.c.clone(), d: self.d } } }
#[inline(never)] pub fn opw(m: &BTreeMap<[u8; 32], PW>) -> BTreeMap<[u8; 32], PW> { m.clone() }
#[derive(Clone)]
pub enum Rel { Normal, Child, Parent(BTreeSet<[u8; 20]>) }
pub struct VT { rel: Rel, name: String, desc: String, us: L1Map<[u8; 20], [u64; 6]>, tail: [u64; 9] }
impl Clone for VT { #[inline(never)] fn clone(&self) -> Self { VT { rel: self.rel.clone(), name: self.name.clone(), desc: self.desc.clone(), us: self.us.clone(), tail: self.tail } } }
#[inline(never)] pub fn ovt(m: &BTreeMap<[u8; 20], VT>) -> BTreeMap<[u8; 20], VT> { m.clone() }
#[derive(Clone, Copy)]
pub struct K12([u32; 3]);
#[derive(Clone)]
pub struct W4([u64; 4]);
#[inline(never)] pub fn ok12(m: &BTreeMap<K12, Vec<W4>>) -> BTreeMap<K12, Vec<W4>> { m.clone() }
fn main() {
    black_box(ok12(black_box(&BTreeMap::new())));
    black_box(or1(black_box(&BTreeMap::new())));
    black_box(opw(black_box(&BTreeMap::new())));
    black_box(ovt(black_box(&BTreeMap::new())));
    black_box(oes(black_box(&BTreeMap::new())));
    black_box(oc32(black_box(&BTreeMap::new())));
    black_box(ow32(black_box(&BTreeMap::new())));
    black_box(ow64(black_box(&BTreeMap::new())));
    black_box(oc20(black_box(&BTreeMap::new())));
    black_box(ocb(black_box(&BTreeMap::new())));
    black_box(oc72(black_box(&BTreeMap::new())));
    black_box(oc(black_box(&BTreeMap::new())));
    black_box(mc(black_box(&BTreeMap::new())));
    black_box(sc(black_box(&BTreeSet::new())));
    black_box(pc as fn(_) -> _); black_box(pc2 as fn(_) -> _); black_box(pd as fn(_));
}
