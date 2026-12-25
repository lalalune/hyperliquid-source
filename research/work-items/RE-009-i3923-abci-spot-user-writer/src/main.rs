#![forbid(unsafe_code)]
//! RE-009 #3923. Serialize a single spot user value.
use chrono::NaiveDate;
use serde::{Serialize, Serializer};
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
use std::hint::black_box;

#[allow(dead_code)]
enum Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

impl<K, V> Default for Map<K, V> {
    fn default() -> Self {
        Self::Ring(VecDeque::new())
    }
}

enum Pairs<'a, K, V> {
    Ring(vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Iter<'a, K, V>),
}

struct Rows<'a, K, V>(Pairs<'a, K, V>);
impl<'a, K, V> Iterator for Rows<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}
impl<K, V> Map<K, V> {
    fn len(&self) -> usize {
        match self {
            Self::Ring(r) => r.len(),
            Self::Tree(m) => m.len(),
        }
    }

    fn pairs(&self) -> Rows<'_, K, V> {
        Rows(match self {
            Self::Ring(r) => Pairs::Ring(r.iter()),
            Self::Tree(m) => Pairs::Tree(m.iter()),
        })
    }
}

impl<'a, K, V> Iterator for Pairs<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(rows) => rows.next().map(|(key, value)| (key, value)),
            Self::Tree(rows) => rows.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Ring(r) => r.size_hint(),
            Self::Tree(m) => m.size_hint(),
        }
    }
}

impl<K: PartialEq, V: PartialEq> PartialEq for Map<K, V> {
    #[inline(never)]
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.pairs().eq(other.pairs())
    }
}

impl<K: Serialize, V: Serialize> Serialize for Map<K, V> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.pairs())
    }
}

fn omitted<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

#[derive(Default, PartialEq, Serialize)]
struct Balance {
    #[serde(skip_serializing_if = "omitted")]
    t: u64,
    #[serde(skip_serializing_if = "omitted")]
    h: u64,
    #[serde(skip_serializing_if = "omitted")]
    e: u64,
}

#[derive(Default, PartialEq, Serialize)]
struct Daily {
    #[serde(skip_serializing_if = "omitted")]
    a: u64,
    #[serde(skip_serializing_if = "omitted")]
    c: u64,
}

#[derive(Default, PartialEq, Serialize)]
struct Volume {
    #[serde(skip_serializing_if = "omitted")]
    s: u64,
    #[serde(skip_serializing_if = "omitted")]
    r: u64,
}

#[derive(Default, PartialEq, Serialize)]
struct History(Map<NaiveDate, Daily>);
#[derive(Default, PartialEq, Serialize)]
struct SpotUserState {
    #[serde(rename = "b", skip_serializing_if = "omitted")]
    balances: Map<u64, Balance>,
    #[serde(rename = "D", skip_serializing_if = "omitted")]
    daily: History,
    #[serde(rename = "S", skip_serializing_if = "omitted")]
    volume: Volume,
}

type Writer = rmp_serde::Serializer<Vec<u8>>;
fn main() {
    black_box(Vec::<u64>::reserve as *const ());
    black_box(SpotUserState::serialize::<&mut Writer> as *const ());
    black_box(Volume::serialize::<&mut Writer> as *const ());
    black_box(Balance::serialize::<&mut Writer> as *const ());
    black_box(Daily::serialize::<&mut Writer> as *const ());
    black_box(rmp::encode::write_map_len::<Vec<u8>> as *const ());
    black_box(rmp::encode::write_array_len::<Vec<u8>> as *const ());
    black_box(rmp::encode::write_uint::<Vec<u8>> as *const ());
}

#[cfg(test)]
mod tests;
