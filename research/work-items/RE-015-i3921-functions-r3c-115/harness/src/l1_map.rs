//! Sorted map that keeps small contents in a ring of rows and large contents in a tree.
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum Iter<'a, K, V> {
    Large(btree_map::Iter<'a, K, V>),
    Small(vec_deque::Iter<'a, (K, V)>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[cfg_attr(feature = "hint", inline)]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Iter::Large(it) => it.next(),
            Iter::Small(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
    #[cfg_attr(feature = "hint", inline)]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Iter::Large(it) => it.size_hint(),
            Iter::Small(it) => it.size_hint(),
        }
    }
}

impl<K, V> L1Map<K, V> {
    #[cfg_attr(feature = "hint", inline)]
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            L1Map::Large(m) => Iter::Large(m.iter()),
            L1Map::Small(d) => Iter::Small(d.iter()),
        }
    }
}

impl<K, V> L1Map<K, V> {
    #[cfg_attr(feature = "hint", inline)]
    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.iter().map(|(k, _)| k)
    }
}

impl<K: Ord, V> L1Map<K, V> {
    #[cfg_attr(feature = "hint", inline)]
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            L1Map::Large(m) => m.get(key),
            L1Map::Small(d) => {
                let i = d.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
                d.get(i).map(|(_, v)| v)
            }
        }
    }
}

impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut rows: Vec<(K, V)> = iter.into_iter().collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        // the later of two rows with one key wins
        rows.dedup_by(|a, b| {
            if a.0 == b.0 {
                std::mem::swap(a, b);
                true
            } else {
                false
            }
        });
        if rows.len() > 64 {
            L1Map::Large(rows.into_iter().collect())
        } else {
            let mut d = VecDeque::from(rows);
            d.shrink_to_fit();
            L1Map::Small(d)
        }
    }
}

