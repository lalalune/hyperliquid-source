//! Rows of one user: the ids of orders in status 10, read from an ordered map kept as a ring or a tree.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

pub type User = [u8; 20];

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum Iter<'a, K, V> {
    Tree(btree_map::Iter<'a, K, V>),
    Ring(vec_deque::Iter<'a, (K, V)>),
}

impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Self::Small(d) => Iter::Ring(d.iter()),
            Self::Large(m) => Iter::Tree(m.iter()),
        }
    }
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Tree(it) => it.next(),
            Self::Ring(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
}

#[repr(C)]
pub struct Value {
    pub tag: u32,
    pub pad: u32,
    pub words: [u64; 26],
}

impl Value {
    pub fn status(&self) -> u32 {
        self.words[8 + (self.tag == 2) as usize] as u32
    }
}

#[repr(C)]
pub struct Row(pub User, pub u64);

pub fn user_rows(out: &mut Vec<Row>, map: &L1Map<u64, Value>, user: &User) {
    out.extend(map.iter().filter_map(|(id, v)| (v.status() == 10).then(|| Row(*user, *id))));
}
