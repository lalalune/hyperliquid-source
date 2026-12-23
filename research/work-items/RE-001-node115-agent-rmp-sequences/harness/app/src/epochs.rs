//! `EpochTracker`: an ordered map from a number to a set of accounts.
use super::User;
use serde::{Serialize, Serializer};
use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};

/// Ordered map that starts as a ring of pairs and grows into a tree.
pub enum Ordered<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub enum OrderedIter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for OrderedIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(i) => i.next().map(|(k, v)| (k, v)),
            Self::Large(i) => i.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(i) => i.size_hint(),
            Self::Large(i) => i.size_hint(),
        }
    }
}
impl<K, V> Ordered<K, V> {
    pub fn iter(&self) -> OrderedIter<'_, K, V> {
        match self {
            Self::Small(d) => OrderedIter::Small(d.iter()),
            Self::Large(m) => OrderedIter::Large(m.iter()),
        }
    }
}
impl<K: Serialize, V: Serialize> Serialize for Ordered<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

#[derive(Serialize)]
pub struct Epochs {
    current: u64,
    by_epoch: Ordered<u64, BTreeSet<User>>,
    users: BTreeSet<User>,
}
#[inline(never)]
pub fn save_epochs(g: &Epochs, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}
