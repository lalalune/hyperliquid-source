use rmp_serde::encode::Error;
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use serde::Serializer as Ser;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
extern crate hex;
use crate::hex::serialize_raw;

macro_rules! fixed {
    ($($name:ident $size:literal),*) => {$(
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $name(pub [u8; $size]);

        impl Serialize for $name {
            fn serialize<S: Ser>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut text = [0; 2 + 2 * $size];
                serialize_raw(&mut text, &self.0, serializer)
            }
        }
    )*};
}
fixed!(H160 20);
#[derive(Serialize, Ord, PartialOrd, Eq, PartialEq)]
#[serde(transparent)]
pub struct Asset(u32);
/// Account address. The target names this wrapper around its 20 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Address(pub H160);

/// Sorted map kept as a ring while small and as a tree when large; written as pairs.
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

/// One of two iterators over the same items.
pub enum Either<L, R> {
    Left(L),
    Right(R),
}

impl<L: Iterator, R: Iterator<Item = L::Item>> Iterator for Either<L, R> {
    type Item = L::Item;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Left(left) => left.next(),
            Self::Right(right) => right.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Left(left) => left.size_hint(),
            Self::Right(right) => right.size_hint(),
        }
    }
}

/// Iterator over either representation of a map.
pub struct Rows<I>(I);

impl<I: Iterator> Iterator for Rows<I> {
    type Item = I::Item;

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        Rows(match self {
            Self::Ring(rows) => Either::Left(rows.iter().map(|(key, value)| (key, value))),
            Self::Tree(rows) => Either::Right(rows.iter()),
        })
    }
}

impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<S: Ser>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

#[derive(Serialize)]
pub enum LiquidateRequest {
    Cross {
        liquidator_to_assets: Option<L1Map<Address, BTreeSet<Asset>>>,
    },
    Isolated {
        asset: Asset,
    },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LiquidateAction {
    pub user: Address,
    pub default_liquidator: Address,
    pub request: LiquidateRequest,
}
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
#[allow(dead_code)]
enum Action {
    Liquidate(LiquidateAction),
    Other(LiquidateAction),
}
fn named(a: &Action) -> Result<Vec<u8>, Error> {
    rmp_serde::to_vec_named(a)
}
fn main() {
    black_box(hex::to_hex_raw as for<'a, 'b> fn(&'a mut [u8], &'b [u8], bool) -> &'a str);
    black_box(named as fn(&_) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
