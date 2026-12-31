// SPDX-License-Identifier: MIT
//! Token genesis payload: two L1Map balances and a blacklist set.
use super::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct H160(pub [u8; 20]);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Address(pub H160);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct User(pub Address);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Token(pub usize);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Wei(pub u64);

pub use l1m::*;
/// The map type and its Serialize impl live in their own module (own codegen unit).
pub mod l1m {
use super::*;
use std::collections::{BTreeMap, VecDeque};
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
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
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}
}

#[derive(Serialize)]
pub struct TokenGenesis {
    pub user_balances: L1Map<User, Wei>,
    pub existing_token_balances: L1Map<Token, Wei>,
    pub blacklist_users: BTreeSet<User>,
}

pub fn exercise(b: &[u8]) {
    let n = b.len();
    let first = b.first().copied().unwrap_or(0);
    let mut r = VecDeque::new();
    r.push_back((User(Address(H160([first; 20]))), Wei(n as u64)));
    let mut t = BTreeMap::new();
    t.insert(Token(n), Wei(1));
    let g = TokenGenesis {
        user_balances: if n > 3 { L1Map::Ring(r) } else { L1Map::Tree(BTreeMap::new()) },
        existing_token_balances: if n > 5 { L1Map::Tree(t) } else { L1Map::Ring(VecDeque::new()) },
        blacklist_users: BTreeSet::new(),
    };
    ser(&g);
    black_box(ser_owned(&g));
    black_box(ser_owned(&[g]));
}

pub fn ser_owned<T: Serialize + ?Sized>(v: &T) -> Vec<u8> {
    let mut s = rmp_serde::Serializer::new(Vec::new());
    let _ = black_box(v.serialize(&mut s));
    s.into_inner()
}
