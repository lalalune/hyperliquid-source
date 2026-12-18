// SPDX-License-Identifier: MIT
//! Hybrid iterator adapted from the MIT RE-012-info-borrow-lend-rows-115 probe.
mod l1map {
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
    use std::collections::{BTreeMap, VecDeque};
    #[derive(Clone)]
    pub enum L1Map<K, V> {
        Ring(VecDeque<(K, V)>),
        Tree(BTreeMap<K, V>),
    }
    pub enum Iter<'a, K, V> {
        Ring(std::collections::vec_deque::Iter<'a, (K, V)>),
        Tree(std::collections::btree_map::Iter<'a, K, V>),
    }
    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Ring(q) => q.next().map(|(k, v)| (k, v)),
                Self::Tree(t) => t.next(),
            }
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            match self {
                Self::Ring(q) => q.size_hint(),
                Self::Tree(t) => t.size_hint(),
            }
        }
    }
    impl<K, V> L1Map<K, V> {
        pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
            Rows(match self {
                Self::Ring(q) => Iter::Ring(q.iter()),
                Self::Tree(t) => Iter::Tree(t.iter()),
            })
        }
    }
}
use l1map::L1Map;

use serde::{Serialize, Serializer};
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}
#[no_mangle]
pub fn categories(
    s: &mut serde_json::Serializer<&mut Vec<u8>>,
    v: &L1Map<Coin, String>,
) -> serde_json::Result<()> {
    v.serialize(s)
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Brief {
    category: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    display_name: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    keywords: Vec<String>,
}
#[no_mangle]
pub fn brief(
    s: &mut serde_json::Serializer<&mut Vec<u8>>,
    v: &L1Map<Coin, Brief>,
) -> serde_json::Result<()> {
    v.serialize(s)
}
#[no_mangle]
pub fn token(
    s: &mut serde_json::Serializer<&mut Vec<u8>>,
    v: &L1Map<Token, Brief>,
) -> serde_json::Result<()> {
    v.serialize(s)
}
#[no_mangle]
pub fn display(s: &mut serde_json::Serializer<&mut Vec<u8>>, v: &u64) -> serde_json::Result<()> {
    s.collect_str(v)
}
#[no_mangle]
pub fn writer(s: &mut Vec<u8>, v: u64) -> serde_json::Result<()> {
    serde_json::to_writer(s, &v)
}
#[no_mangle]
pub fn numbers(s: &mut Vec<u8>, v: &[Token]) -> serde_json::Result<()> {
    serde_json::to_writer(s, v)
}

#[cfg(not(plain))]
#[derive(Serialize)]
pub struct Token(usize);
#[cfg(plain)]
pub type Token = u64;
#[cfg(not(plain))]
#[derive(Serialize)]
pub struct Coin(String);
#[cfg(plain)]
pub type Coin = String;
const _: () = {
    assert!(size_of::<(Coin, String)>() == 48);
    assert!(size_of::<(Coin, Brief)>() == 96);
    assert!(size_of::<(Token, Brief)>() == 80);
    assert!(std::mem::offset_of!(Brief, display_name) == 48);
    assert!(std::mem::offset_of!(Brief, keywords) == 24);
};
