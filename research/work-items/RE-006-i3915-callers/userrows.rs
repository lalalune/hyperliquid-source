//! Map and status projections adapted from RE-006-node115-user-status-rows (MIT).
//! Rows of one user: the ids of orders in status 10, read from an ordered map kept as a ring or a tree.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

pub type User = [u8; 20];

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub struct Iter<'a, K, V>(Inner<'a, K, V>);
pub enum Inner<'a, K, V> {
    Ring(vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Iter<'a, K, V>),
}

impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        let inner = match self {
            Self::Small(d) => Inner::Ring(d.iter()),
            Self::Large(m) => Inner::Tree(m.iter()),
        };
        Iter(inner)
    }
}

macro_rules! implement {
    ($key:ty,$val:ty,$func:ident) => {
        impl<'a> Iterator for Iter<'a, $key, $val> {
            type Item = (&'a $key, &'a $val);
            fn next(&mut self) -> Option<Self::Item> {
                match &mut self.0 {
                    Inner::Ring(it) => it.next().map(|(k, v)| (k, v)),
                    Inner::Tree(it) => super::$func(it),
                }
            }
        }
    };
}
implement!(u64, Value, order_next);
implement!(User, super::UserState, user_next);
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
