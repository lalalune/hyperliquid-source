//! The positions of one account. This crate has four codegen units, so that
//! the tree step of `Iter` is optimized together with its helpers.
use book::Position;
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

/// A map from asset to value, as a sorted deque or a tree.
pub enum AssetMap<V> {
    Flat(VecDeque<(u64, V)>),
    Tree(BTreeMap<u64, V>),
}

pub enum Iter<'a, V> {
    Flat(vec_deque::Iter<'a, (u64, V)>),
    Tree(btree_map::Iter<'a, u64, V>),
}

impl<V> AssetMap<V> {
    pub fn get(&self, key: &u64) -> Option<&V> {
        match self {
            AssetMap::Tree(tree) => tree.get(key),
            AssetMap::Flat(rows) => {
                let found = rows.binary_search_by(|(asset, _)| asset.cmp(key)).ok();
                found.and_then(|i| rows.get(i)).map(|(_, value)| value)
            }
        }
    }

    #[inline]
    pub fn iter(&self) -> Iter<'_, V> {
        match self {
            AssetMap::Flat(rows) => Iter::Flat(rows.iter()),
            AssetMap::Tree(tree) => Iter::Tree(tree.iter()),
        }
    }
}

impl<'a, V> Iterator for Iter<'a, V> {
    type Item = (&'a u64, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Iter::Flat(rows) => rows.next().map(|(key, value)| (key, value)),
            Iter::Tree(rows) => rows.next(),
        }
    }
}

pub struct Positions(pub AssetMap<Position>);

pub struct PositionIter<'a>(Iter<'a, Position>);

impl Positions {
    pub fn get(&self, asset: u64) -> Option<&Position> {
        self.0.get(&asset)
    }

    #[inline]
    pub fn iter(&self) -> PositionIter<'_> {
        PositionIter(self.0.iter())
    }
}

impl<'a> Iterator for PositionIter<'a> {
    type Item = (&'a u64, &'a Position);

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
}
