//! Internally tagged action whose payload is an externally tagged enum with map variants (layout stand-ins).
use serde::{Serialize, Serializer};
use std::collections::{BTreeMap, VecDeque};

/// Map kept as a ring of pairs while small and as a tree when large; written as a sequence of pairs.
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
/// One of two iterators over the same pairs.
pub enum Either<L, R> {
    Left(L),
    Right(R),
}
impl<L: Iterator, R: Iterator<Item = L::Item>> Iterator for Either<L, R> {
    type Item = L::Item;
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Left(it) => it.next(),
            Self::Right(it) => it.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Left(it) => it.size_hint(),
            Self::Right(it) => it.size_hint(),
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
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

#[derive(Serialize)]
pub enum Vote {
    #[serde(rename = "a")]
    Flags(L1Map<u64, bool>),
    #[serde(rename = "bb")]
    Limits(L1Map<String, u64>),
    #[serde(rename = "ccc")]
    Named(L1Map<String, bool>),
    #[serde(rename = "dddd")]
    Levels(L1Map<String, u8>),
    #[serde(rename = "eeeee")]
    Texts(L1Map<String, Option<String>>),
    Word(u64),
    Flag(bool),
    Text(String),
    Small(u8),
    Pair { x: u64, y: String },
}
#[derive(Serialize)]
pub enum Deploy {
    #[serde(rename = "ffffff")]
    Caps(L1Map<String, Option<u64>>),
    Text(String),
    Word(u64),
}
/// Second user of every map writer.
#[derive(Serialize)]
pub enum Other {
    A(L1Map<u64, bool>),
    B(L1Map<String, u64>),
    C(L1Map<String, bool>),
    D(L1Map<String, u8>),
    E(L1Map<String, Option<String>>),
    F(L1Map<String, Option<u64>>),
    Word(u64),
    Time(Stamp),
    Label(Label),
}
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Action {
    VoteGlobal(Vote),
    PerpDeploy(Deploy),
    Other(Other),
    Plain { nonce: u64, name: String },
}
/// Keeps the growth routine generic over the element layout.
#[inline(never)]
pub fn grow(a: &mut Vec<u32>, b: &mut Vec<[u64; 3]>, n: usize) {
    a.reserve(n);
    b.reserve(n);
}
/// Written through its text form; keeps serde_json's escape writer a function of its own.
pub struct Stamp(pub u64);
impl std::fmt::Display for Stamp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}s", self.0)
    }
}
impl Serialize for Stamp {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}
/// Writes a pair of texts from this module; gives the text pair writer a caller in another unit.
pub struct Label(pub &'static str);
impl Serialize for Label {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut m = s.serialize_map(None)?;
        m.serialize_entry("name", self.0)?;
        m.end()
    }
}
