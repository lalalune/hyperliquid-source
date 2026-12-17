#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]

use serde::ser::{Serialize, Serializer};
use std::collections::{BTreeMap, VecDeque};

/// Hybrid small-VecDeque / large-BTreeMap container matching `base/src/l1_map`
/// used by `Bridge2::finished_deposits_data` and `Bridge2::finished_withdrawal_to_time`.
pub enum HybridMap<K, V> {
    BTree(BTreeMap<K, V>),
    Deque(VecDeque<(K, V)>),
}

enum HybridMapIterInner<'a, K, V> {
    BTree(std::collections::btree_map::Iter<'a, K, V>),
    Deque(std::collections::vec_deque::Iter<'a, (K, V)>),
}

/// Tuple wrapper around the hybrid map iterator enum.
pub struct HybridMapIter<'a, K, V>(HybridMapIterInner<'a, K, V>);

impl<'a, K, V> Iterator for HybridMapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            HybridMapIterInner::BTree(it) => it.next(),
            HybridMapIterInner::Deque(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            HybridMapIterInner::BTree(it) => it.size_hint(),
            HybridMapIterInner::Deque(it) => it.size_hint(),
        }
    }
}

impl<'a, K, V> ExactSizeIterator for HybridMapIter<'a, K, V> {
    fn len(&self) -> usize {
        match &self.0 {
            HybridMapIterInner::BTree(it) => it.len(),
            HybridMapIterInner::Deque(it) => it.len(),
        }
    }
}

impl<K, V> HybridMap<K, V> {
    #[inline]
    pub fn iter(&self) -> HybridMapIter<'_, K, V> {
        let inner = match self {
            HybridMap::BTree(m) => HybridMapIterInner::BTree(m.iter()),
            HybridMap::Deque(d) => HybridMapIterInner::Deque(d.iter()),
        };
        HybridMapIter(inner)
    }
}

impl<K: Serialize, V: Serialize> Serialize for HybridMap<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_map(self.iter())
    }
}

/// Derived `Duration(f64)` newtype (`dvpd` field in `0x291e600` & `0x5afb950`).
#[derive(Clone, Copy, serde::Serialize)]
pub struct DurationDerived(pub f64);

/// Outlined `serialize_f64` `Duration(f64)` shape (`dvpd` field in `0x44d2370`).
#[derive(Clone, Copy)]
pub struct DurationOutlined(pub f64);

impl DurationOutlined {
    #[inline(never)]
    fn ser_val<S: Serializer>(s: S, v: f64) -> Result<S::Ok, S::Error> {
        if core::hint::black_box(v.to_bits()) == 0xdeadbeef {
            return Err(serde::ser::Error::custom("e"));
        }
        s.serialize_f64(v)
    }
}

impl Serialize for DurationOutlined {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        Self::ser_val(s, self.0)
    }
}
