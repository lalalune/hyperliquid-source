//! Ordered map that keeps few rows in a sorted ring and many in a tree. Names are ours.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

enum Rows<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

pub struct Iter<'a, K, V> {
    rows: Rows<'a, K, V>,
}

/// Out of line in #115 as well (0x5135900).
#[inline(never)]
fn step<'a, K, V>(tree: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    tree.next()
}

impl<'a, K, V> Iterator for Rows<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Rows::Small(ring) => ring.next().map(|(k, v)| (k, v)),
            Rows::Large(tree) => step(tree),
        }
    }
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        self.rows.next()
    }
}

impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        Iter {
            rows: match self {
                L1Map::Small(ring) => Rows::Small(ring.iter()),
                L1Map::Large(tree) => Rows::Large(tree.iter()),
            },
        }
    }
}

/// Unrelated functions that keep the harness modules in separate codegen units.
#[macro_export]
macro_rules! filler {
    ($($name:ident $width:literal)*) => { $(
        #[inline(never)]
        pub fn $name(a: &str, b: f64, c: u64) -> String {
            format!("{a}{b}{c}{a:?}{b:?}{c:?}{a:>1$}{b:.1$}{c:x}{0}", $width, $width)
        }
    )* };
}
