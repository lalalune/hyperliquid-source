use std::collections::{BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(d) => d.binary_search_by(|(k, _)| k.cmp(key)).ok().map(|i| &d[i].1),
            Self::Large(m) => m.get(key),
        }
    }

    pub fn contains_key(&self, key: &K) -> bool {
        match self {
            Self::Small(d) => d.binary_search_by(|(k, _)| k.cmp(key)).is_ok(),
            Self::Large(m) => m.contains_key(key),
        }
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Address(pub [u8; 20]);
