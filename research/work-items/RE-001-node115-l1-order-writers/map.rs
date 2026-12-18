// Hybrid map and borrowed iterator adapted from src/node115-base/src/l1_map.rs.
use std::collections::{btree_map, BTreeMap, VecDeque};
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum Iter<'a, K, V> {
    Small(std::collections::vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

pub struct Rows<'a, K, V>(Iter<'a, K, V>);
impl<'a, K, V> Iterator for Rows<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            Iter::Small(rows) => rows.next().map(|(key, value)| (key, value)),
            Iter::Large(rows) => rows.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            Iter::Small(rows) => rows.size_hint(),
            Iter::Large(rows) => rows.size_hint(),
        }
    }
}

impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Rows<'_, K, V> {
        Rows(match self {
            Self::Small(rows) => Iter::Small(rows.iter()),
            Self::Large(rows) => Iter::Large(rows.iter()),
        })
    }
}

impl<'a, K, V> IntoIterator for &'a L1Map<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = Rows<'a, K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}
const _: () = assert!(std::mem::size_of::<(Oid, TriggerOrder<SpotMarket>)>() == 208);
const _: () = assert!(std::mem::size_of::<(Oid, TrailingStopOrder<SpotMarket>)>() == 224);
