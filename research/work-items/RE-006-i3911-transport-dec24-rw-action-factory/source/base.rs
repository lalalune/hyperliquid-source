//! Hybrid map of the #115 base crate: compact sorted rows or a tree.
use std::borrow::Borrow;
use std::collections::{BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn get<Q: ?Sized + Ord>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
    {
        match self {
            Self::Small(rows) => {
                let index = rows.binary_search_by(|(k, _)| k.borrow().cmp(key)).ok()?;
                Some(&rows.get(index)?.1)
            }
            Self::Large(tree) => tree.get(key),
        }
    }
}
