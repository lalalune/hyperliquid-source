#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
use indexmap::IndexMap;
use rustc_hash::FxBuildHasher;

pub type User = [u8; 20];

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(rows) => rows.binary_search_by(|(k, _)| k.cmp(key)).ok().and_then(|i| rows.get(i)).map(|(_, v)| v),
            Self::Large(tree) => tree.get(key),
        }
    }
    #[inline]
    pub fn contains_key(&self, key: &K) -> bool {
        match self {
            Self::Small(rows) => rows.binary_search_by(|(k, _)| k.cmp(key)).is_ok(),
            Self::Large(tree) => tree.contains_key(key),
        }
    }
}

#[repr(u32)]
pub enum Side { Bid, Ask }

#[repr(C)]
pub struct Order {
    pub side: Side,
    pub body: [u64; 25],
}

pub enum Tracked {
    Waiting { order: Order, at: u64 },
    Triggered(Order),
}

impl Tracked {
    #[inline]
    pub fn order(&self) -> &Order {
        match self {
            Self::Waiting { order, .. } => order,
            Self::Triggered(order) => order,
        }
    }
}

pub struct Node {
    pub prev: Option<usize>,
    pub next: Option<usize>,
    pub order: Order,
    pub at: u64,
    pub user: User,
}

pub enum Entry {
    Vacant(usize),
    Occupied(Node),
}

#[repr(C)]
pub struct UserState {
    pub head: [u64; 4],
    pub orders: L1Map<u64, Tracked>,
    pub tail: [u64; 3],
}

#[repr(C)]
pub struct Book {
    pub oids: IndexMap<u64, usize, FxBuildHasher>,
    pub pad: [u64; 9],
    pub slab: Vec<Entry>,
    pub pad2: [u64; 10],
    pub users: L1Map<User, UserState>,
}

#[derive(Clone, Copy)]
pub enum Kind { Resting, Waiting }
