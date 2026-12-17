#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports, unused_variables)]

use std::collections::{btree_map, btree_set, vec_deque, BTreeMap, BTreeSet, VecDeque};
use std::fs::File;
use std::hint::black_box;
use std::io::BufWriter;
use serde::{Serialize, Serializer};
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

#[derive(Clone, Copy)]
pub struct A1<const N: usize>(pub [u8; N]);
#[derive(Clone, Copy)]
pub struct A2<const N: usize>(pub [u16; N]);
#[derive(Clone, Copy)]
pub struct A4<const N: usize>(pub [u32; N]);
#[derive(Clone, Copy)]
pub struct A8<const N: usize>(pub [u64; N]);
#[derive(Clone, Copy)]
#[repr(align(16))]
pub struct A16<const N: usize>(pub [u64; N]);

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
impl_ser!(A1);
impl_ser!(A2);
impl_ser!(A4);
impl_ser!(A8);
impl_ser!(A16);

// PairStore (BTreeMap | VecDeque) serializing via collect_seq
pub enum PairStoreSeq<K, V> {
    Tree(BTreeMap<K, V>),
    Deque(VecDeque<(K, V)>),
}
pub enum PairIter<'a, K, V> {
    Deque(vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Iter<'a, K, V>),
}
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
        match self {
            PairIter::Deque(it) => it.size_hint(),
            PairIter::Tree(it) => it.size_hint(),
        }
    }
}
#[inline(never)]
fn tree_next<'a, K, V>(it: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> { it.next() }

impl<K: Serialize, V: Serialize> Serialize for PairStoreSeq<K, V> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let it = match self {
            PairStoreSeq::Tree(m) => PairIter::Tree(m.iter()),
            PairStoreSeq::Deque(d) => PairIter::Deque(d.iter()),
        };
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

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 { return; }
    black_box(diversify_growth(args.len()));
    run_pair::<A1<1>, A8<10>>();
    run_pair::<A1<1>, A8<12>>();
    run_pair::<A1<1>, A8<16>>();
    run_pair::<A1<1>, A8<1>>();
    run_pair::<A1<1>, A8<20>>();
    run_pair::<A1<1>, A8<24>>();
    run_pair::<A1<1>, A8<2>>();
    run_pair::<A1<1>, A8<32>>();
    run_pair::<A1<1>, A8<3>>();
    run_pair::<A1<1>, A8<4>>();
    run_pair::<A1<1>, A8<5>>();
    run_pair::<A1<1>, A8<6>>();
    run_pair::<A1<1>, A8<8>>();
    run_pair::<A1<20>, A16<10>>();
    run_pair::<A1<20>, A16<12>>();
    run_pair::<A1<20>, A16<14>>();
    run_pair::<A1<20>, A16<16>>();
    run_pair::<A1<20>, A16<18>>();
    run_pair::<A1<20>, A16<20>>();
    run_pair::<A1<20>, A16<22>>();
    run_pair::<A1<20>, A16<24>>();
    run_pair::<A1<20>, A16<26>>();
    run_pair::<A1<20>, A16<28>>();
    run_pair::<A1<20>, A16<2>>();
    run_pair::<A1<20>, A16<30>>();
    run_pair::<A1<20>, A16<32>>();
    run_pair::<A1<20>, A16<4>>();
    run_pair::<A1<20>, A16<6>>();
    run_pair::<A1<20>, A16<8>>();
    run_pair::<A1<20>, A1<12>>();
    run_pair::<A1<20>, A1<16>>();
    run_pair::<A1<20>, A1<1>>();
    run_pair::<A1<20>, A1<20>>();
    run_pair::<A1<20>, A1<24>>();
    run_pair::<A1<20>, A1<2>>();
    run_pair::<A1<20>, A1<32>>();
    run_pair::<A1<20>, A1<4>>();
    run_pair::<A1<20>, A1<8>>();
    run_pair::<A1<20>, A4<10>>();
    run_pair::<A1<20>, A4<11>>();
    run_pair::<A1<20>, A4<12>>();
    run_pair::<A1<20>, A4<13>>();
    run_pair::<A1<20>, A4<14>>();
    run_pair::<A1<20>, A4<15>>();
    run_pair::<A1<20>, A4<16>>();
    run_pair::<A1<20>, A4<1>>();
    run_pair::<A1<20>, A4<2>>();
    run_pair::<A1<20>, A4<3>>();
    run_pair::<A1<20>, A4<4>>();
    run_pair::<A1<20>, A4<5>>();
    run_pair::<A1<20>, A4<6>>();
    run_pair::<A1<20>, A4<7>>();
    run_pair::<A1<20>, A4<8>>();
    run_pair::<A1<20>, A4<9>>();
    run_pair::<A1<20>, A8<10>>();
    run_pair::<A1<20>, A8<11>>();
    run_pair::<A1<20>, A8<12>>();
    run_pair::<A1<20>, A8<13>>();
    run_pair::<A1<20>, A8<14>>();
    run_pair::<A1<20>, A8<15>>();
    run_pair::<A1<20>, A8<16>>();
    run_pair::<A1<20>, A8<17>>();
    run_pair::<A1<20>, A8<18>>();
    run_pair::<A1<20>, A8<19>>();
    run_pair::<A1<20>, A8<1>>();
    run_pair::<A1<20>, A8<20>>();
    run_pair::<A1<20>, A8<21>>();
    run_pair::<A1<20>, A8<22>>();
    run_pair::<A1<20>, A8<23>>();
    run_pair::<A1<20>, A8<24>>();
    run_pair::<A1<20>, A8<25>>();
    run_pair::<A1<20>, A8<26>>();
    run_pair::<A1<20>, A8<27>>();
    run_pair::<A1<20>, A8<28>>();
    run_pair::<A1<20>, A8<29>>();
    run_pair::<A1<20>, A8<2>>();
    run_pair::<A1<20>, A8<30>>();
    run_pair::<A1<20>, A8<31>>();
    run_pair::<A1<20>, A8<32>>();
    run_pair::<A1<20>, A8<33>>();
    run_pair::<A1<20>, A8<34>>();
    run_pair::<A1<20>, A8<35>>();
    run_pair::<A1<20>, A8<36>>();
    run_pair::<A1<20>, A8<37>>();
    run_pair::<A1<20>, A8<38>>();
    run_pair::<A1<20>, A8<39>>();
    run_pair::<A1<20>, A8<3>>();
    run_pair::<A1<20>, A8<40>>();
    run_pair::<A1<20>, A8<41>>();
    run_pair::<A1<20>, A8<42>>();
    run_pair::<A1<20>, A8<43>>();
    run_pair::<A1<20>, A8<44>>();
    run_pair::<A1<20>, A8<45>>();
    run_pair::<A1<20>, A8<46>>();
    run_pair::<A1<20>, A8<47>>();
    run_pair::<A1<20>, A8<48>>();
    run_pair::<A1<20>, A8<4>>();
    run_pair::<A1<20>, A8<5>>();
    run_pair::<A1<20>, A8<6>>();
    run_pair::<A1<20>, A8<7>>();
    run_pair::<A1<20>, A8<8>>();
    run_pair::<A1<20>, A8<9>>();
    run_pair::<A2<1>, A8<10>>();
    run_pair::<A2<1>, A8<12>>();
    run_pair::<A2<1>, A8<16>>();
    run_pair::<A2<1>, A8<1>>();
    run_pair::<A2<1>, A8<20>>();
    run_pair::<A2<1>, A8<24>>();
    run_pair::<A2<1>, A8<2>>();
    run_pair::<A2<1>, A8<32>>();
    run_pair::<A2<1>, A8<3>>();
    run_pair::<A2<1>, A8<4>>();
    run_pair::<A2<1>, A8<5>>();
    run_pair::<A2<1>, A8<6>>();
    run_pair::<A2<1>, A8<8>>();
    run_pair::<A4<1>, A16<10>>();
    run_pair::<A4<1>, A16<12>>();
    run_pair::<A4<1>, A16<14>>();
    run_pair::<A4<1>, A16<16>>();
    run_pair::<A4<1>, A16<18>>();
    run_pair::<A4<1>, A16<20>>();
    run_pair::<A4<1>, A16<22>>();
    run_pair::<A4<1>, A16<24>>();
    run_pair::<A4<1>, A16<26>>();
    run_pair::<A4<1>, A16<28>>();
    run_pair::<A4<1>, A16<2>>();
    run_pair::<A4<1>, A16<30>>();
    run_pair::<A4<1>, A16<32>>();
    run_pair::<A4<1>, A16<4>>();
    run_pair::<A4<1>, A16<6>>();
    run_pair::<A4<1>, A16<8>>();
    run_pair::<A4<1>, A1<10>>();
    run_pair::<A4<1>, A1<12>>();
    run_pair::<A4<1>, A1<16>>();
    run_pair::<A4<1>, A1<1>>();
    run_pair::<A4<1>, A1<20>>();
    run_pair::<A4<1>, A1<24>>();
    run_pair::<A4<1>, A1<2>>();
    run_pair::<A4<1>, A1<32>>();
    run_pair::<A4<1>, A1<3>>();
    run_pair::<A4<1>, A1<4>>();
    run_pair::<A4<1>, A1<5>>();
    run_pair::<A4<1>, A1<6>>();
    run_pair::<A4<1>, A1<8>>();
    run_pair::<A4<1>, A4<10>>();
    run_pair::<A4<1>, A4<11>>();
    run_pair::<A4<1>, A4<12>>();
    run_pair::<A4<1>, A4<13>>();
    run_pair::<A4<1>, A4<14>>();
    run_pair::<A4<1>, A4<15>>();
    run_pair::<A4<1>, A4<16>>();
    run_pair::<A4<1>, A4<17>>();
    run_pair::<A4<1>, A4<18>>();
    run_pair::<A4<1>, A4<19>>();
    run_pair::<A4<1>, A4<1>>();
    run_pair::<A4<1>, A4<20>>();
    run_pair::<A4<1>, A4<21>>();
    run_pair::<A4<1>, A4<22>>();
    run_pair::<A4<1>, A4<23>>();
    run_pair::<A4<1>, A4<24>>();
    run_pair::<A4<1>, A4<2>>();
    run_pair::<A4<1>, A4<3>>();
    run_pair::<A4<1>, A4<4>>();
    run_pair::<A4<1>, A4<5>>();
    run_pair::<A4<1>, A4<6>>();
    run_pair::<A4<1>, A4<7>>();
    run_pair::<A4<1>, A4<8>>();
    run_pair::<A4<1>, A4<9>>();
    run_pair::<A4<1>, A8<10>>();
    run_pair::<A4<1>, A8<11>>();
    run_pair::<A4<1>, A8<12>>();
    run_pair::<A4<1>, A8<13>>();
    run_pair::<A4<1>, A8<14>>();
    run_pair::<A4<1>, A8<15>>();
    run_pair::<A4<1>, A8<16>>();
    run_pair::<A4<1>, A8<17>>();
    run_pair::<A4<1>, A8<18>>();
    run_pair::<A4<1>, A8<19>>();
    run_pair::<A4<1>, A8<1>>();
    run_pair::<A4<1>, A8<20>>();
    run_pair::<A4<1>, A8<21>>();
    run_pair::<A4<1>, A8<22>>();
    run_pair::<A4<1>, A8<23>>();
    run_pair::<A4<1>, A8<24>>();
    run_pair::<A4<1>, A8<25>>();
    run_pair::<A4<1>, A8<26>>();
    run_pair::<A4<1>, A8<27>>();
    run_pair::<A4<1>, A8<28>>();
    run_pair::<A4<1>, A8<29>>();
    run_pair::<A4<1>, A8<2>>();
    run_pair::<A4<1>, A8<30>>();
    run_pair::<A4<1>, A8<31>>();
    run_pair::<A4<1>, A8<32>>();
    run_pair::<A4<1>, A8<33>>();
    run_pair::<A4<1>, A8<34>>();
    run_pair::<A4<1>, A8<35>>();
    run_pair::<A4<1>, A8<36>>();
    run_pair::<A4<1>, A8<3>>();
    run_pair::<A4<1>, A8<4>>();
    run_pair::<A4<1>, A8<5>>();
    run_pair::<A4<1>, A8<6>>();
    run_pair::<A4<1>, A8<7>>();
    run_pair::<A4<1>, A8<8>>();
    run_pair::<A4<1>, A8<9>>();
    run_pair::<A8<1>, A16<10>>();
    run_pair::<A8<1>, A16<12>>();
    run_pair::<A8<1>, A16<14>>();
    run_pair::<A8<1>, A16<16>>();
    run_pair::<A8<1>, A16<18>>();
    run_pair::<A8<1>, A16<20>>();
    run_pair::<A8<1>, A16<22>>();
    run_pair::<A8<1>, A16<24>>();
    run_pair::<A8<1>, A16<26>>();
    run_pair::<A8<1>, A16<28>>();
    run_pair::<A8<1>, A16<2>>();
    run_pair::<A8<1>, A16<30>>();
    run_pair::<A8<1>, A16<32>>();
    run_pair::<A8<1>, A16<4>>();
    run_pair::<A8<1>, A16<6>>();
    run_pair::<A8<1>, A16<8>>();
    run_pair::<A8<1>, A8<10>>();
    run_pair::<A8<1>, A8<11>>();
    run_pair::<A8<1>, A8<12>>();
    run_pair::<A8<1>, A8<13>>();
    run_pair::<A8<1>, A8<14>>();
    run_pair::<A8<1>, A8<15>>();
    run_pair::<A8<1>, A8<16>>();
    run_pair::<A8<1>, A8<17>>();
    run_pair::<A8<1>, A8<18>>();
    run_pair::<A8<1>, A8<19>>();
    run_pair::<A8<1>, A8<1>>();
    run_pair::<A8<1>, A8<20>>();
    run_pair::<A8<1>, A8<21>>();
    run_pair::<A8<1>, A8<22>>();
    run_pair::<A8<1>, A8<23>>();
    run_pair::<A8<1>, A8<24>>();
    run_pair::<A8<1>, A8<25>>();
    run_pair::<A8<1>, A8<26>>();
    run_pair::<A8<1>, A8<27>>();
    run_pair::<A8<1>, A8<28>>();
    run_pair::<A8<1>, A8<29>>();
    run_pair::<A8<1>, A8<2>>();
    run_pair::<A8<1>, A8<30>>();
    run_pair::<A8<1>, A8<31>>();
    run_pair::<A8<1>, A8<32>>();
    run_pair::<A8<1>, A8<33>>();
    run_pair::<A8<1>, A8<34>>();
    run_pair::<A8<1>, A8<35>>();
    run_pair::<A8<1>, A8<36>>();
    run_pair::<A8<1>, A8<37>>();
    run_pair::<A8<1>, A8<38>>();
    run_pair::<A8<1>, A8<39>>();
    run_pair::<A8<1>, A8<3>>();
    run_pair::<A8<1>, A8<40>>();
    run_pair::<A8<1>, A8<41>>();
    run_pair::<A8<1>, A8<42>>();
    run_pair::<A8<1>, A8<43>>();
    run_pair::<A8<1>, A8<44>>();
    run_pair::<A8<1>, A8<45>>();
    run_pair::<A8<1>, A8<46>>();
    run_pair::<A8<1>, A8<47>>();
    run_pair::<A8<1>, A8<48>>();
    run_pair::<A8<1>, A8<49>>();
    run_pair::<A8<1>, A8<4>>();
    run_pair::<A8<1>, A8<50>>();
    run_pair::<A8<1>, A8<51>>();
    run_pair::<A8<1>, A8<52>>();
    run_pair::<A8<1>, A8<53>>();
    run_pair::<A8<1>, A8<54>>();
    run_pair::<A8<1>, A8<55>>();
    run_pair::<A8<1>, A8<56>>();
    run_pair::<A8<1>, A8<57>>();
    run_pair::<A8<1>, A8<58>>();
    run_pair::<A8<1>, A8<59>>();
    run_pair::<A8<1>, A8<5>>();
    run_pair::<A8<1>, A8<60>>();
    run_pair::<A8<1>, A8<61>>();
    run_pair::<A8<1>, A8<62>>();
    run_pair::<A8<1>, A8<63>>();
    run_pair::<A8<1>, A8<6>>();
    run_pair::<A8<1>, A8<7>>();
    run_pair::<A8<1>, A8<8>>();
    run_pair::<A8<1>, A8<9>>();
    run_pair::<A8<2>, A8<10>>();
    run_pair::<A8<2>, A8<11>>();
    run_pair::<A8<2>, A8<12>>();
    run_pair::<A8<2>, A8<13>>();
    run_pair::<A8<2>, A8<14>>();
    run_pair::<A8<2>, A8<15>>();
    run_pair::<A8<2>, A8<16>>();
    run_pair::<A8<2>, A8<17>>();
    run_pair::<A8<2>, A8<18>>();
    run_pair::<A8<2>, A8<19>>();
    run_pair::<A8<2>, A8<1>>();
    run_pair::<A8<2>, A8<20>>();
    run_pair::<A8<2>, A8<21>>();
    run_pair::<A8<2>, A8<22>>();
    run_pair::<A8<2>, A8<23>>();
    run_pair::<A8<2>, A8<24>>();
    run_pair::<A8<2>, A8<25>>();
    run_pair::<A8<2>, A8<26>>();
    run_pair::<A8<2>, A8<27>>();
    run_pair::<A8<2>, A8<28>>();
    run_pair::<A8<2>, A8<29>>();
    run_pair::<A8<2>, A8<2>>();
    run_pair::<A8<2>, A8<30>>();
    run_pair::<A8<2>, A8<31>>();
    run_pair::<A8<2>, A8<32>>();
    run_pair::<A8<2>, A8<33>>();
    run_pair::<A8<2>, A8<34>>();
    run_pair::<A8<2>, A8<35>>();
    run_pair::<A8<2>, A8<36>>();
    run_pair::<A8<2>, A8<37>>();
    run_pair::<A8<2>, A8<38>>();
    run_pair::<A8<2>, A8<3>>();
    run_pair::<A8<2>, A8<4>>();
    run_pair::<A8<2>, A8<5>>();
    run_pair::<A8<2>, A8<6>>();
    run_pair::<A8<2>, A8<7>>();
    run_pair::<A8<2>, A8<8>>();
    run_pair::<A8<2>, A8<9>>();
    run_pair::<A8<3>, A8<10>>();
    run_pair::<A8<3>, A8<11>>();
    run_pair::<A8<3>, A8<12>>();
    run_pair::<A8<3>, A8<13>>();
    run_pair::<A8<3>, A8<14>>();
    run_pair::<A8<3>, A8<15>>();
    run_pair::<A8<3>, A8<16>>();
    run_pair::<A8<3>, A8<17>>();
    run_pair::<A8<3>, A8<18>>();
    run_pair::<A8<3>, A8<19>>();
    run_pair::<A8<3>, A8<1>>();
    run_pair::<A8<3>, A8<20>>();
    run_pair::<A8<3>, A8<21>>();
    run_pair::<A8<3>, A8<22>>();
    run_pair::<A8<3>, A8<23>>();
    run_pair::<A8<3>, A8<24>>();
    run_pair::<A8<3>, A8<25>>();
    run_pair::<A8<3>, A8<26>>();
    run_pair::<A8<3>, A8<27>>();
    run_pair::<A8<3>, A8<28>>();
    run_pair::<A8<3>, A8<29>>();
    run_pair::<A8<3>, A8<2>>();
    run_pair::<A8<3>, A8<30>>();
    run_pair::<A8<3>, A8<31>>();
    run_pair::<A8<3>, A8<32>>();
    run_pair::<A8<3>, A8<33>>();
    run_pair::<A8<3>, A8<34>>();
    run_pair::<A8<3>, A8<35>>();
    run_pair::<A8<3>, A8<36>>();
    run_pair::<A8<3>, A8<37>>();
    run_pair::<A8<3>, A8<3>>();
    run_pair::<A8<3>, A8<4>>();
    run_pair::<A8<3>, A8<5>>();
    run_pair::<A8<3>, A8<6>>();
    run_pair::<A8<3>, A8<7>>();
    run_pair::<A8<3>, A8<8>>();
    run_pair::<A8<3>, A8<9>>();
    run_pair::<A8<4>, A8<10>>();
    run_pair::<A8<4>, A8<11>>();
    run_pair::<A8<4>, A8<12>>();
    run_pair::<A8<4>, A8<13>>();
    run_pair::<A8<4>, A8<14>>();
    run_pair::<A8<4>, A8<15>>();
    run_pair::<A8<4>, A8<16>>();
    run_pair::<A8<4>, A8<17>>();
    run_pair::<A8<4>, A8<18>>();
    run_pair::<A8<4>, A8<19>>();
    run_pair::<A8<4>, A8<1>>();
    run_pair::<A8<4>, A8<20>>();
    run_pair::<A8<4>, A8<21>>();
    run_pair::<A8<4>, A8<22>>();
    run_pair::<A8<4>, A8<23>>();
    run_pair::<A8<4>, A8<24>>();
    run_pair::<A8<4>, A8<25>>();
    run_pair::<A8<4>, A8<26>>();
    run_pair::<A8<4>, A8<27>>();
    run_pair::<A8<4>, A8<28>>();
    run_pair::<A8<4>, A8<29>>();
    run_pair::<A8<4>, A8<2>>();
    run_pair::<A8<4>, A8<30>>();
    run_pair::<A8<4>, A8<31>>();
    run_pair::<A8<4>, A8<32>>();
    run_pair::<A8<4>, A8<33>>();
    run_pair::<A8<4>, A8<34>>();
    run_pair::<A8<4>, A8<35>>();
    run_pair::<A8<4>, A8<36>>();
    run_pair::<A8<4>, A8<3>>();
    run_pair::<A8<4>, A8<4>>();
    run_pair::<A8<4>, A8<5>>();
    run_pair::<A8<4>, A8<6>>();
    run_pair::<A8<4>, A8<7>>();
    run_pair::<A8<4>, A8<8>>();
    run_pair::<A8<4>, A8<9>>();
}
