#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports, unused_variables)]

use primitive_types::{H160, H256, U256};
use serde::{Serialize, Serializer};
use std::collections::{btree_map, btree_set, vec_deque, BTreeMap, BTreeSet, VecDeque};
use std::fs::File;
use std::hint::black_box;
use std::io::BufWriter;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[inline(never)]
fn diversify_growth(n: usize) -> usize {
    let mut a: Vec<u64> = Vec::new();
    let mut b: Vec<u32> = Vec::new();
    let mut c: Vec<[u8; 3]> = Vec::new();
    let mut d: Vec<(u64, u64, u64)> = Vec::new();
    let mut e: Vec<u16> = Vec::new();
    for i in 0..n {
        a.push(i as u64); b.push(i as u32); c.push([i as u8; 3]);
        d.push((i as u64, 1, 2)); e.push(i as u16);
    }
    a.reserve(n); b.reserve(n); c.reserve(n); d.reserve(n); e.reserve(n);
    black_box((&a, &b, &c, &d, &e));
    a.len() + b.len() + c.len() + d.len() + e.len()
}

#[derive(Clone, Copy)] pub struct A1<const N: usize>(pub [u8; N]);
#[derive(Clone, Copy)] pub struct A2<const N: usize>(pub [u16; N]);
#[derive(Clone, Copy)] pub struct A4<const N: usize>(pub [u32; N]);
#[derive(Clone, Copy)] pub struct A8<const N: usize>(pub [u64; N]);
#[derive(Clone, Copy)] #[repr(align(16))] pub struct A16<const N: usize>(pub [u64; N]);
#[derive(Clone)] pub struct DA8<const N: usize>(pub Vec<u8>, pub [u64; N]);

macro_rules! impl_ser {
    ($ty:ident) => {
        impl<const N: usize> Serialize for $ty<N> {
            #[inline(never)]
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_u64(black_box(N as u64))
            }
        }
    };
}
impl_ser!(A1); impl_ser!(A2); impl_ser!(A4); impl_ser!(A8); impl_ser!(A16); impl_ser!(DA8);

pub enum PairStoreSeq<K, V> { Tree(BTreeMap<K, V>), Deque(VecDeque<(K, V)>) }
pub enum PairIter<'a, K, V> { Deque(vec_deque::Iter<'a, (K, V)>), Tree(btree_map::Iter<'a, K, V>) }
impl<'a, K, V> Iterator for PairIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            PairIter::Tree(it) => tree_next(it),
            PairIter::Deque(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self { PairIter::Deque(it) => it.size_hint(), PairIter::Tree(it) => it.size_hint() }
    }
}
#[inline(never)]
fn tree_next<'a, K, V>(it: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> { it.next() }

impl<K: Serialize, V: Serialize> Serialize for PairStoreSeq<K, V> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let it = match self { PairStoreSeq::Tree(m) => PairIter::Tree(m.iter()), PairStoreSeq::Deque(d) => PairIter::Deque(d.iter()) };
        serializer.collect_seq(it)
    }
}

#[inline(never)]
fn run_pair<K: Serialize, V: Serialize>() {
    let ps: PairStoreSeq<K, V> = black_box(PairStoreSeq::<K, V>::Tree(BTreeMap::new()));
    let _ = black_box(serde_json::to_vec(&ps));
    let _ = black_box(serde_json::to_vec_pretty(&ps));
    let _ = black_box(rmp_serde::to_vec(&ps));
    let _ = black_box(rmp_serde::to_vec_named(&ps));
}


pub enum SetStoreSeq<T> { Tree(BTreeSet<T>), Deque(VecDeque<T>) }
pub enum SetIter<'a, T> { Deque(vec_deque::Iter<'a, T>), Tree(btree_set::Iter<'a, T>) }
impl<'a, T> Iterator for SetIter<'a, T> {
    type Item = &'a T;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            SetIter::Tree(it) => set_tree_next(it),
            SetIter::Deque(it) => it.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self { SetIter::Deque(it) => it.size_hint(), SetIter::Tree(it) => it.size_hint() }
    }
}
#[inline(never)]
fn set_tree_next<'a, T>(it: &mut btree_set::Iter<'a, T>) -> Option<&'a T> { it.next() }
impl<T: Serialize> Serialize for SetStoreSeq<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let it = match self { SetStoreSeq::Tree(m) => SetIter::Tree(m.iter()), SetStoreSeq::Deque(d) => SetIter::Deque(d.iter()) };
        serializer.collect_seq(it)
    }
}
#[inline(never)]
fn run_set<T: Serialize>(bw: &mut BufWriter<File>) {
    let ss: SetStoreSeq<T> = black_box(SetStoreSeq::<T>::Tree(BTreeSet::new()));
    let _ = black_box(serde_json::to_vec(&ss));
    let _ = black_box(serde_json::to_vec_pretty(&ss));
    let _ = black_box(serde_json::to_writer_pretty(&mut *bw, &ss));
    let _ = black_box(rmp_serde::to_vec(&ss));
    let _ = black_box(rmp_serde::to_vec_named(&ss));
    let v: Vec<T> = black_box(Vec::new());
    let _ = black_box(serde_json::to_vec_pretty(&v));
    let _ = black_box(serde_json::to_writer_pretty(&mut *bw, &v));
    let vd: VecDeque<T> = black_box(VecDeque::new());
    let _ = black_box(serde_json::to_vec_pretty(&vd));
    let bs: BTreeSet<T> = black_box(BTreeSet::new());
    let _ = black_box(serde_json::to_vec_pretty(&bs));
}
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 99 { return; }
    black_box(diversify_growth(args.len()));
    let Ok(f) = File::create("/dev/null") else { return; };
    let mut bw = BufWriter::new(f);

    run_set::<u8>(&mut bw);
    run_set::<u16>(&mut bw);
    run_set::<u32>(&mut bw);
    run_set::<u64>(&mut bw);
    run_set::<usize>(&mut bw);
    run_set::<i64>(&mut bw);
    run_set::<String>(&mut bw);
    run_set::<H160>(&mut bw);
    run_set::<H256>(&mut bw);
    run_set::<U256>(&mut bw);
    run_set::<A1<1>>(&mut bw);
    run_set::<A1<2>>(&mut bw);
    run_set::<A1<4>>(&mut bw);
    run_set::<A1<8>>(&mut bw);
    run_set::<A1<16>>(&mut bw);
    run_set::<A1<20>>(&mut bw);
    run_set::<A1<24>>(&mut bw);
    run_set::<A1<32>>(&mut bw);
    run_set::<A4<1>>(&mut bw);
    run_set::<A4<2>>(&mut bw);
    run_set::<A4<3>>(&mut bw);
    run_set::<A4<4>>(&mut bw);
    run_set::<A4<6>>(&mut bw);
    run_set::<A4<8>>(&mut bw);
    run_set::<A8<1>>(&mut bw);
    run_set::<A8<2>>(&mut bw);
    run_set::<A8<3>>(&mut bw);
    run_set::<A8<4>>(&mut bw);
    run_set::<A8<5>>(&mut bw);
    run_set::<A8<6>>(&mut bw);
    run_set::<A8<8>>(&mut bw);
    run_set::<A8<10>>(&mut bw);
    run_set::<A8<12>>(&mut bw);
    run_set::<A8<16>>(&mut bw);
    run_set::<A8<24>>(&mut bw);
    run_set::<A8<32>>(&mut bw);
    run_set::<A16<1>>(&mut bw);
    run_set::<A16<2>>(&mut bw);
    run_set::<A16<4>>(&mut bw);
    run_set::<DA8<0>>(&mut bw);
    run_set::<DA8<1>>(&mut bw);
    run_set::<DA8<2>>(&mut bw);
    run_set::<DA8<4>>(&mut bw);
    run_set::<DA8<8>>(&mut bw);
    run_set::<(u64, u64)>(&mut bw);
    run_set::<(H160, u64)>(&mut bw);
    run_set::<(H160, u32)>(&mut bw);
    run_set::<(String, u64)>(&mut bw);
    run_set::<(u64, A8<2>)>(&mut bw);
    run_set::<(H160, A8<2>)>(&mut bw);
    run_set::<(H160, A8<4>)>(&mut bw);
}