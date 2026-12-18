// Shared generic harness for serde_json pretty collect_seq over a two-form pair store.
// The K and V types are stand-ins that reproduce layouts; they are not recovered names.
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



macro_rules! hexty {
    ($n:ident, $l:expr) => {
        #[derive(Clone, Copy)]
        pub struct $n(pub [u8; $l]);
        impl Serialize for $n {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                let mut slice = [0u8; 2 + 2 * $l];
                impl_serde::serialize::serialize_raw(&mut slice, &self.0, s)
            }
        }
    };
}
hexty!(H128, 16);
hexty!(H160, 20);

pub struct Disp(pub [u64; 2]);
impl std::fmt::Display for Disp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(black_box("d"))
    }
}
impl Serialize for Disp {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

macro_rules! tagged {
    ($n:ident, $t:ty) => {
        #[derive(Serialize)]
        pub struct $n<const T: usize>(pub $t);
    };
}
macro_rules! direct {
    ($n:ident, $t:ty, $m:ident) => {
        pub struct $n<const T: usize>(pub $t);
        impl<const T: usize> Serialize for $n<T> {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.$m(self.0)
            }
        }
    };
}
direct!(DU64, u64, serialize_u64);
direct!(DI64, i64, serialize_i64);
direct!(DU32, u32, serialize_u32);
direct!(DU8, u8, serialize_u8);
direct!(DBool, bool, serialize_bool);
pub struct Nv<const N: usize>(pub Vec<u8>, pub [u64; N]);
impl<const N: usize> Serialize for Nv<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(black_box(self.0.len() as u64 + N as u64))
    }
}
tagged!(TStr, String);
tagged!(TBox, Box<str>);
tagged!(TU64, u64);
tagged!(TI64, i64);
tagged!(TU32, u32);
tagged!(TU8, u8);
tagged!(TBool, bool);
tagged!(TF64, f64);
tagged!(T160, H160);
tagged!(T128, H128);
tagged!(TDisp, Disp);
tagged!(TUS, (u64, String));

pub struct Twice<'a, K, V>(&'a PairStoreSeq<K, V>);
impl<K: Serialize, V: Serialize> Serialize for Twice<'_, K, V> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let it = match self.0 {
            PairStoreSeq::Tree(m) => PairIter::Tree(m.iter()),
            PairStoreSeq::Deque(d) => PairIter::Deque(d.iter()),
        };
        serializer.collect_seq(it)
    }
}
pub struct SeqOf<C>(pub C);
impl<C> Serialize for SeqOf<C>
where
    for<'a> &'a C: IntoIterator,
    for<'a> <&'a C as IntoIterator>::Item: Serialize,
{
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(&self.0)
    }
}


#[inline(never)]
fn keys() {
    let _ = black_box(serde_json::to_vec_pretty(black_box(&BTreeMap::<u64, u64>::new())));
    let _ = black_box(serde_json::to_vec_pretty(black_box(&BTreeMap::<i64, i64>::new())));
    let _ = black_box(serde_json::to_vec_pretty(black_box(&BTreeMap::<u32, u32>::new())));
    let _ = black_box(serde_json::to_vec_pretty(black_box(&BTreeMap::<u8, u8>::new())));
    let _ = black_box(serde_json::to_vec_pretty(black_box(&BTreeMap::<String, String>::new())));
    let _ = black_box(serde_json::to_vec_pretty(black_box(&BTreeMap::<String, bool>::new())));
}

#[inline(never)]
fn run_pair<K: Serialize, V: Serialize>() {
    let ps: PairStoreSeq<K, V> = black_box(PairStoreSeq::<K, V>::Tree(BTreeMap::new()));
    let _ = black_box(serde_json::to_vec_pretty(&ps));
    let _ = black_box(serde_json::to_vec_pretty(&Twice(&ps)));
}

pub use hl_i11389_role::Role;
