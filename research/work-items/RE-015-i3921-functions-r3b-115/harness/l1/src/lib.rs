//! Shared rows and lookups. Names are descriptive; only layouts, offsets and call shapes follow the node.
pub mod margin;
pub mod scan;
use chrono::NaiveDateTime;
use indexmap::IndexMap;
use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map, vec_deque};
use std::sync::{LazyLock, atomic::AtomicU64};

pub type Address = [u8; 20];

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    pub fn contains(&self, key: &K) -> bool {
        match self {
            L1Map::Small(rows) => locate(rows, key).is_ok(),
            L1Map::Large(rows) => rows.contains_key(key),
        }
    }
}

pub enum Iter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            L1Map::Small(rows) => Iter::Small(rows.iter()),
            L1Map::Large(rows) => Iter::Large(rows.iter()),
        }
    }
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Iter::Small(rows) => rows.next().map(|(k, v)| (k, v)),
            Iter::Large(rows) => rows.next(),
        }
    }
}

#[inline(never)]
pub fn locate<K: Ord, V>(rows: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
    rows.binary_search_by(|(k, _)| k.cmp(key))
}

#[repr(C)]
pub struct Agent {
    pub valid_until: Option<NaiveDateTime>,
    pub address: Address,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Class {
    Unset = 0,
    Off = 1,
    Dex = 2,
    Portfolio = 3,
}

#[repr(C)]
pub struct UserRow {
    pub words: [u64; 2],
    pub ledger: i64,
    pub rest: [u64; 4],
    pub half: u32,
    pub class: Option<Class>,
}

#[repr(C)]
pub struct Exchange {
    /// Interior mutability somewhere in the state: a shared reference then promises no dereferenceable span to LLVM.
    pub head: [AtomicU64; 12],
    pub time: NaiveDateTime, // +0x60
    pub a: [u32; 375],
    pub quiet: BTreeSet<Address>, // +0x648
    pub b: [u64; 43],
    pub closed: bool, // +0x7b8
    pub plain: bool,   // +0x7b9
    pub c: [u64; 419],
    pub users: IndexMap<Address, UserRow>, // +0x14d8
    pub d: [u64; 13],
    pub vaults: L1Map<Address, [u64; 23]>, // +0x1588
    pub e: [u64; 1559],
    pub agents: IndexMap<Address, Agent>, // +0x4660
}

const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(Exchange, time) == 0x60);
    assert!(offset_of!(Exchange, quiet) == 0x648);
    assert!(offset_of!(Exchange, closed) == 0x7b8);
    assert!(offset_of!(Exchange, users) == 0x14d8);
    assert!(offset_of!(Exchange, vaults) == 0x1588);
    assert!(offset_of!(Exchange, agents) == 0x4660);
    assert!(offset_of!(UserRow, class) == 0x3c);
};

pub static ROW: LazyLock<UserRow> = LazyLock::new(|| UserRow { words: [0; 2], ledger: 0, rest: [0; 4], half: 0, class: None });

pub fn time_millis(t: NaiveDateTime) -> u64 {
    t.and_utc().timestamp_millis().max(0) as u64
}

#[repr(u8)]
pub enum Mode {
    Unset = 0,
    Off = 1,
    Dex = 2,
    Unified = 3,
    Portfolio = 4,
}
